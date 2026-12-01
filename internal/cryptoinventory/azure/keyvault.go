// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package azure

import (
	"context"
	"encoding/base64"
	"errors"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	inv "kryptkeeper/internal/cryptoinventory"
	"kryptkeeper/internal/cryptopolicy"
)

const keyVaultAPI = "7.4"

type vaultItem struct {
	Location   string `json:"location"`
	Properties struct {
		VaultURI              string `json:"vaultUri"`
		EnablePurgeProtection *bool  `json:"enablePurgeProtection"`
	} `json:"properties"`
}

type keyListItem struct {
	Kid string `json:"kid"`
}

// keyBundle is the part of a key the collector reads. The key's public
// parameters (n, crv) give its size and curve; no private member is decoded.
type keyBundle struct {
	Key struct {
		Kid    string   `json:"kid"`
		Kty    string   `json:"kty"`
		Crv    string   `json:"crv"`
		N      string   `json:"n"`
		KeyOps []string `json:"key_ops"`
	} `json:"key"`
	Attributes struct {
		Enabled *bool  `json:"enabled"`
		Created *int64 `json:"created"`
		Exp     *int64 `json:"exp"`
	} `json:"attributes"`
}

type rotationPolicy struct {
	LifetimeActions []struct {
		Trigger struct {
			TimeAfterCreate string `json:"timeAfterCreate"`
		} `json:"trigger"`
		Action struct {
			Type string `json:"type"`
		} `json:"action"`
	} `json:"lifetimeActions"`
}

// keyNative names a key without its version, with the host in lower case, so
// the id a vault lists and the id a resource names compare equal.
func keyNative(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return strings.TrimRight(raw, "/")
	}
	segs := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(segs) >= 2 && segs[0] == "keys" {
		return u.Scheme + "://" + strings.ToLower(u.Host) + "/keys/" + segs[1]
	}
	return u.Scheme + "://" + strings.ToLower(u.Host) + "/" + strings.Trim(u.Path, "/")
}

func keyName(native string) string {
	return native[strings.LastIndex(native, "/")+1:]
}

// custodyFor says who holds a key: an HSM-backed one (the -HSM key types, or a
// Managed HSM vault) or the customer.
func custodyFor(kty, host string) string {
	if strings.HasSuffix(strings.ToUpper(kty), "-HSM") || strings.HasSuffix(strings.ToLower(host), "managedhsm.azure.net") {
		return inv.CustodyHSM
	}
	return inv.CustodyCustomerManaged
}

// rsaBits is the modulus size from the public modulus n, base64url encoded.
func rsaBits(n string) int {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(n, "="))
	if err != nil {
		return 0
	}
	for len(raw) > 0 && raw[0] == 0 {
		raw = raw[1:]
	}
	return len(raw) * 8
}

var durationRe = regexp.MustCompile(`^P(?:(\d+)Y)?(?:(\d+)M)?(?:(\d+)W)?(?:(\d+)D)?$`)

// durationDays reads an ISO 8601 duration of years, months, weeks and days,
// counting 365 days to a year and 30 to a month as Key Vault's own docs do.
func durationDays(iso string) (int, bool) {
	m := durationRe.FindStringSubmatch(iso)
	if m == nil || iso == "P" {
		return 0, false
	}
	days := 0
	for i, per := range [...]int{365, 30, 7, 1} {
		if m[i+1] != "" {
			n, err := strconv.Atoi(m[i+1])
			if err != nil {
				return 0, false
			}
			days += n * per
		}
	}
	return days, days > 0
}

// rotation reads the shortest automatic rotation interval of a policy.
func (p rotationPolicy) rotation() (enabled bool, days int) {
	for _, a := range p.LifetimeActions {
		if !strings.EqualFold(a.Action.Type, "Rotate") {
			continue
		}
		enabled = true
		if d, ok := durationDays(a.Trigger.TimeAfterCreate); ok && (days == 0 || d < days) {
			days = d
		}
	}
	return enabled, days
}

func epoch(n *int64) string {
	if n == nil || *n <= 0 {
		return ""
	}
	return time.Unix(*n, 0).UTC().Format(time.RFC3339)
}

func (r *run) vaultAllowed(u *url.URL) bool {
	if r.src.Scope.FromEnvironment || r.s.anyVault {
		return true
	}
	return u.Scheme == "https" && vaultHostRe.MatchString(u.Host)
}

// keyvault reads every vault the source names, or discovers them through ARM.
func (r *run) keyvault(ctx context.Context) error {
	var vaults []string
	for _, v := range r.src.Scope.VaultURLs {
		vaults = append(vaults, strings.TrimRight(v, "/"))
	}
	if len(vaults) == 0 && !r.src.Scope.FromEnvironment {
		found, err := r.discoverVaults(ctx)
		vaults = found
		if err != nil {
			r.fail("keyvault", "", err)
			if len(vaults) == 0 {
				return nil
			}
		}
	}
	for _, v := range vaults {
		if err := r.vault(ctx, v); err != nil {
			host := v
			if u, perr := url.Parse(v); perr == nil {
				host = u.Host
			}
			r.fail("keyvault", host, err)
		}
	}
	return nil
}

func (r *run) discoverVaults(ctx context.Context) ([]string, error) {
	t, err := r.armT(ctx)
	if err != nil {
		return nil, err
	}
	items, err := list[vaultItem](ctx, r.s, t, r.s.armURL("/subscriptions/"+url.PathEscape(r.sub)+"/providers/Microsoft.KeyVault/vaults", "2022-07-01"))
	var out []string
	var failed = err
	for _, it := range items {
		uri := strings.TrimRight(it.Properties.VaultURI, "/")
		if uri == "" {
			continue
		}
		u, perr := url.Parse(uri)
		if perr != nil || u.Host == "" || !r.vaultAllowed(u) {
			failed = &inv.ClassedError{Class: inv.ClassInvalidSource, Err: errors.New("ARM named a vault outside Azure's Key Vault hosts; it was not contacted")}
			continue
		}
		out = append(out, uri)
		if it.Properties.EnablePurgeProtection != nil {
			r.purge[strings.ToLower(uri)] = *it.Properties.EnablePurgeProtection
		}
	}
	return out, failed
}

func (r *run) vault(ctx context.Context, base string) error {
	u, err := url.Parse(base)
	if err != nil || u.Host == "" || !r.vaultAllowed(u) {
		return &inv.ClassedError{Class: inv.ClassInvalidSource, Err: errors.New("not a Key Vault address; it was not contacted")}
	}
	tok, err := r.s.token(ctx, vaultScope, r.s.creds.Token)
	if err != nil {
		return err
	}
	t := target{u.Scheme, u.Host, tok}
	items, err := list[keyListItem](ctx, r.s, t, base+"/keys?api-version="+keyVaultAPI)
	if err != nil {
		return err
	}
	// A key that cannot be read is left out so its stored facts survive, and
	// the run is partial.
	var failed error
	for _, it := range items {
		a, err := r.key(ctx, t, base, it.Kid)
		if err != nil {
			failed = err
			continue
		}
		r.keys[a.NativeID] = a.Custody
		r.add(a)
	}
	return failed
}

func (r *run) key(ctx context.Context, t target, vault, kid string) (inv.Asset, error) {
	native := keyNative(kid)
	asset := inv.Asset{
		Kind: inv.KindKey, NativeID: native, Name: keyName(native), Subtype: SubtypeKey,
		Attributes: inv.Attributes{"location": vault},
	}
	var b keyBundle
	if err := r.s.get(ctx, t, kid+"?api-version="+keyVaultAPI, &b); err != nil {
		if status(err) != 403 {
			return inv.Asset{}, err
		}
		// The vault's access policy hides the key: say so.
		asset.State, asset.PQCReadiness = inv.StateNotVisible, cryptopolicy.Unknown
		asset.Attributes["unreadable"] = []string{"key"}
		return asset, nil
	}
	kty := b.Key.Kty
	asset.Algorithm = kty
	if b.Key.Crv != "" {
		asset.Algorithm = kty + "-" + b.Key.Crv
	}
	bits := 0
	if strings.HasPrefix(strings.ToUpper(kty), "RSA") {
		bits = rsaBits(b.Key.N)
	}
	judged := cryptopolicy.Default().Evaluate(asset.Algorithm, cryptopolicy.Parameters{Bits: bits, Curve: b.Key.Crv}, r.now())
	asset.StrengthBits, asset.PQCReadiness = judged.StrengthBits, judged.Quantum
	asset.Usage = strings.Join(b.Key.KeyOps, ",")
	asset.State = "Enabled"
	if b.Attributes.Enabled != nil && !*b.Attributes.Enabled {
		asset.State = "Disabled"
	}
	host := strings.TrimPrefix(strings.TrimPrefix(vault, "https://"), "http://")
	asset.Custody = custodyFor(kty, host)
	if b.Key.Kid != "" {
		asset.Attributes["key_id"] = b.Key.Kid
	} else {
		asset.Attributes["key_id"] = kid
	}
	if s := epoch(b.Attributes.Created); s != "" {
		asset.Attributes["created_at"] = s
	}
	if s := epoch(b.Attributes.Exp); s != "" {
		asset.Attributes["valid_to"] = s
	}
	if pp, ok := r.purge[strings.ToLower(vault)]; ok {
		asset.Attributes["purge_protection"] = pp
	}

	var pol rotationPolicy
	err := r.s.get(ctx, t, vault+"/keys/"+url.PathEscape(asset.Name)+"/rotationpolicy?api-version="+keyVaultAPI, &pol)
	switch s := status(err); {
	case err == nil:
		enabled, days := pol.rotation()
		asset.RotationEnabled = &enabled
		if days > 0 {
			asset.RotationDays = &days
			asset.Attributes["rotation_period_days"] = days
		}
	case s == 403:
		asset.Attributes["unreadable"] = []string{"rotation"}
	case s == 400 || s == 404 || s == 405:
		// Managed HSM and some key types have no rotation policy to read.
	default:
		return inv.Asset{}, err
	}
	return asset, nil
}
