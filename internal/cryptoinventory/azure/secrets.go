// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package azure

import (
	"context"
	"errors"
	"net/url"
	"strings"

	inv "kryptkeeper/internal/cryptoinventory"
)

// SubtypeSecret is a Key Vault secret. Only its metadata is read (D-368): the
// list call returns the id and attributes and never a value, and nothing here
// requests a secret by name, so no code path can fetch one.
const SubtypeSecret = "azure-keyvault-secret"

// ServiceKeyVaultSecrets is its own service, not part of "keyvault": a vault
// access policy or role that lists keys need not allow secrets/list, and a
// source made before this read existed must not turn partial on upgrade. A
// source reads it only when its scope names it.
const ServiceKeyVaultSecrets = "keyvault_secrets"

type secretItem struct {
	ID      string `json:"id"`
	Managed bool   `json:"managed"`
	// contentType is read for presence only.
	ContentType string `json:"contentType"`
	Attributes  struct {
		Enabled       *bool  `json:"enabled"`
		Created       *int64 `json:"created"`
		Updated       *int64 `json:"updated"`
		Exp           *int64 `json:"exp"`
		Nbf           *int64 `json:"nbf"`
		RecoveryLevel string `json:"recoveryLevel"`
	} `json:"attributes"`
}

// secretNative names a secret without its version, host in lower case.
func secretNative(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return strings.TrimRight(raw, "/")
	}
	segs := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(segs) >= 2 && segs[0] == "secrets" {
		return u.Scheme + "://" + strings.ToLower(u.Hostname()) + "/secrets/" + segs[1]
	}
	return u.Scheme + "://" + strings.ToLower(u.Hostname()) + "/" + strings.Trim(u.Path, "/")
}

// vaultURLs is the vault set of the source: the ones it names, or the ones
// ARM lists for the subscription.
func (r *run) vaultURLs(ctx context.Context) ([]string, error) {
	var vaults []string
	for _, v := range r.src.Scope.VaultURLs {
		vaults = append(vaults, strings.TrimRight(v, "/"))
	}
	if len(vaults) > 0 || r.src.Scope.FromEnvironment {
		return vaults, nil
	}
	return r.discoverVaults(ctx)
}

func (r *run) keyvaultSecrets(ctx context.Context) error {
	vaults, err := r.vaultURLs(ctx)
	if err != nil {
		r.fail(ServiceKeyVaultSecrets, "", err)
		if len(vaults) == 0 {
			return nil
		}
	}
	for _, v := range vaults {
		if err := r.vaultSecrets(ctx, v); err != nil {
			host := v
			if u, perr := url.Parse(v); perr == nil {
				host = u.Host
			}
			r.fail(ServiceKeyVaultSecrets, host, err)
		}
	}
	return nil
}

// nextSecretsPage turns the service's nextLink into an address the session
// accepts: Key Vault writes the default port into it (":443"), which the
// same-host check would otherwise take for a different host.
func nextSecretsPage(link string, t target) (string, error) {
	u, err := url.Parse(link)
	if err != nil || u.User != nil || u.Scheme != t.scheme {
		return "", errForeignHost
	}
	host := u.Host
	if u.Port() == "443" && u.Scheme == "https" {
		host = u.Hostname()
	}
	if !strings.EqualFold(host, t.host) {
		return "", errForeignHost
	}
	u.Host = t.host
	return u.String(), nil
}

func (r *run) vaultSecrets(ctx context.Context, base string) error {
	u, err := url.Parse(base)
	if err != nil || u.Host == "" || !r.vaultAllowed(u) {
		return &inv.ClassedError{Class: inv.ClassInvalidSource, Err: errors.New("not a Key Vault address; it was not contacted")}
	}
	tok, err := r.s.token(ctx, vaultScope, r.s.creds.Token)
	if err != nil {
		return err
	}
	t := target{u.Scheme, u.Host, tok}
	next := base + "/secrets?api-version=" + keyVaultAPI
	seen := map[string]bool{}
	for range maxPages {
		var page struct {
			Value    []secretItem `json:"value"`
			NextLink string       `json:"nextLink"`
		}
		if err := r.s.get(ctx, t, next, &page); err != nil {
			return err
		}
		for _, it := range page.Value {
			if it.ID != "" {
				r.add(r.secretAsset(base, it))
			}
		}
		if page.NextLink == "" {
			return nil
		}
		n, err := nextSecretsPage(page.NextLink, t)
		if err != nil {
			return err
		}
		if seen[n] || n == next {
			return errTooManyPages
		}
		seen[n], next = true, n
	}
	return errTooManyPages
}

func (r *run) secretAsset(vault string, it secretItem) inv.Asset {
	native := secretNative(it.ID)
	a := inv.Asset{
		Kind: inv.KindSecret, NativeID: native, Name: keyName(native), Subtype: SubtypeSecret, State: "Enabled",
		Attributes: inv.Attributes{"location": vault, "managed": it.Managed, "content_type_present": it.ContentType != ""},
	}
	if it.Attributes.Enabled != nil && !*it.Attributes.Enabled {
		a.State = "Disabled"
	}
	// created_at and last_changed_at are the names secret.stale reads.
	for attr, v := range map[string]*int64{
		"created_at": it.Attributes.Created, "last_changed_at": it.Attributes.Updated,
		"expires_at": it.Attributes.Exp, "not_before": it.Attributes.Nbf,
	} {
		if s := epoch(v); s != "" {
			a.Attributes[attr] = s
		}
	}
	if it.Attributes.RecoveryLevel != "" {
		a.Attributes["recovery_level"] = it.Attributes.RecoveryLevel
	}
	return a
}
