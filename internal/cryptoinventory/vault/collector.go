// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package vault inventories the posture of a HashiCorp Vault or OpenBao server
// (W44-11, D-366): how it seals, how its keyring ages, whether it audits, and
// the KV v2 secrets and transit keys it holds, as metadata. Every request goes
// through one allowlist (allowlist.go) of GET and LIST calls on metadata paths
// plus the AppRole login: nothing here can read a secret value, export or back
// up a key, or call encrypt or decrypt, and no response is decoded into more
// than the narrow structs in decode.go.
//
// The JSON shapes follow the published Vault API reference and the OpenBao
// policy documentation (the two share one API); they have not been proven
// against a live server.
package vault

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	inv "kryptkeeper/internal/cryptoinventory"
)

// Subtypes of the assets this collector reports.
const (
	SubtypeServer  = "vault-server"
	SubtypeKV      = "vault-kv2-secret"
	SubtypeTransit = "vault-transit-key"
	SubtypeSealKey = "vault-seal-key"
)

const defaultServiceTimeout = 15 * time.Minute

// maxFolders bounds the LIST calls of one run: folders are not secrets, so the
// secret cap alone would not stop a tree of empty folders.
const maxFolders = 20000

// Options are test seams; the zero value builds the egress-guarded client.
type Options struct {
	HTTPClient *http.Client
}

// Collector implements inv.Collector for Vault and OpenBao.
type Collector struct {
	// ServiceTimeout bounds one service; 0 means fifteen minutes.
	ServiceTimeout time.Duration
	// Now is a test seam.
	Now  func() time.Time
	opts Options
}

// New returns a collector that talks to a Vault or OpenBao server.
func New() *Collector { return &Collector{} }

// NewWithOptions returns a collector with its HTTP client replaced.
func NewWithOptions(o Options) *Collector { return &Collector{opts: o} }

func (c *Collector) Provider() string { return inv.ProviderVault }

func (c *Collector) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// hostOf is the identity a source is pinned to: the lower-case host and port
// of its endpoint. A Vault credential is not scoped to an account, so the
// address is what keeps a token from being tried against another server after
// the source is edited.
func hostOf(src inv.Source) (string, error) {
	u, err := url.Parse(src.EndpointURL)
	if err != nil || u.Host == "" {
		return "", &inv.ClassedError{Class: inv.ClassInvalidSource, Err: errors.New("invalid Vault address")}
	}
	return strings.ToLower(u.Host), nil
}

func (c *Collector) sealStatus(ctx context.Context, src inv.Source) (*api, sealStatus, error) {
	a, err := newAPI(c.opts.HTTPClient, src.EndpointURL)
	if err != nil {
		return nil, sealStatus{}, err
	}
	var st sealStatus
	if err := a.do(ctx, methodGet, "sys/seal-status", nil, &st); err != nil {
		return nil, st, &inv.ClassedError{Class: classify(err, inv.ClassIdentity), Err: err}
	}
	if st.Type == "" && st.Version == "" {
		return nil, st, &inv.ClassedError{Class: inv.ClassIdentity, Err: errors.New("the address did not answer like a Vault or OpenBao server")}
	}
	return a, st, nil
}

// Identity names the server the source reads, after proving it answers.
func (c *Collector) Identity(ctx context.Context, src inv.Source, _ inv.Credentials) (string, error) {
	host, err := hostOf(src)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, requestTimeout*2)
	defer cancel()
	if _, _, err := c.sealStatus(ctx, src); err != nil {
		return "", err
	}
	return host, nil
}

type run struct {
	c      *Collector
	a      *api
	scope  inv.SourceScope
	host   string
	server string // native id of the server asset
	result inv.Result
	seen   map[string]bool
	// unreadable names the optional reads the server refused.
	unreadable []string
	// secrets counts KV secrets read, against max.
	secrets, max int
	// refusal is the HTTP error of the last optional read that was refused.
	refusal error
}

func (r *run) add(a inv.Asset) {
	key := a.Kind + "\x00" + a.NativeID
	if r.seen[key] {
		return
	}
	r.seen[key] = true
	a.Account = r.host
	r.result.Assets = append(r.result.Assets, a)
}

func (r *run) fail(service string, err error) {
	r.result.ServiceErrors = append(r.result.ServiceErrors, inv.ServiceError{
		Service: service, Class: classify(err, inv.ClassInternal), Detail: err.Error(),
	})
}

func (r *run) failClass(service, class, detail string) {
	r.result.ServiceErrors = append(r.result.ServiceErrors, inv.ServiceError{Service: service, Class: class, Detail: detail})
}

// optional reads a path the server may refuse. A refusal (or any HTTP error
// status) leaves the fact unknown; only a transport failure is an error.
func (r *run) optional(ctx context.Context, name, path string, out any) (bool, error) {
	err := r.a.do(ctx, methodGet, path, nil, out)
	switch {
	case err == nil:
		return true, nil
	case status(err) != 0:
		r.unreadable = append(r.unreadable, name)
		r.refusal = err
		return false, nil
	default:
		return false, err
	}
}

// Collect reads the server's posture, then its KV and transit metadata. A
// service that fails is reported and the others carry on; an unreadable
// optional fact is "unknown" and not a failure.
func (c *Collector) Collect(ctx context.Context, src inv.Source, creds inv.Credentials) (inv.Result, error) {
	host, err := hostOf(src)
	if err != nil {
		return inv.Result{}, err
	}
	a, st, err := c.sealStatus(ctx, src)
	if err != nil {
		return inv.Result{}, err
	}
	r := &run{c: c, a: a, scope: src.Scope, host: host, server: "vault:" + host, seen: map[string]bool{}, max: src.Scope.MaxSecrets}
	if r.max <= 0 {
		r.max = inv.DefaultMaxVaultSecrets
	}
	server := r.serverAsset(st)

	// A sealed or uninitialized server answers nothing else; what lives in it
	// is unknown, so the run is partial and retires nothing.
	if st.Sealed || !st.Initialized {
		r.finishServer(server, st)
		r.failClass("server", inv.ClassUnreachable, "the server is sealed or not initialized; its keys and secrets were not read")
		return r.result, nil
	}
	if err := a.login(ctx, creds); err != nil {
		return inv.Result{}, err
	}
	timeout := c.ServiceTimeout
	if timeout <= 0 {
		timeout = defaultServiceTimeout
	}
	step := func(service string, read func(context.Context) error) {
		if !src.Scope.Wants(service) {
			return
		}
		sctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		if err := read(sctx); err != nil {
			r.fail(service, err)
		}
	}
	var kvMounts, transitMounts []string
	step("server", func(ctx context.Context) error { return r.posture(ctx, server) })
	if src.Scope.Wants("kv") || src.Scope.Wants("transit") {
		var err error
		kvMounts, transitMounts, err = r.mounts(ctx, server)
		if err != nil {
			r.fail("server", err)
		}
	}
	a.allow = allowlist{kv: kvMounts, transit: transitMounts}
	step("kv", func(ctx context.Context) error { return r.kv(ctx, kvMounts) })
	step("transit", func(ctx context.Context) error { return r.transit(ctx, transitMounts) })
	r.finishServer(server, st)
	return r.result, nil
}

// serverKind says which of the two a server is, only when its version string
// does: Vault is 1.x, OpenBao's own numbering starts at 2.0 and its builds can
// name themselves, so a bare 2.x is reported as unknown rather than guessed.
func serverKind(version string) string {
	v := strings.ToLower(version)
	switch {
	case strings.Contains(v, "openbao"):
		return "openbao"
	case strings.Contains(v, "+ent") || strings.Contains(v, "+hsm") || strings.HasPrefix(v, "1."):
		return "vault"
	default:
		return "unknown"
	}
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func (r *run) serverAsset(st sealStatus) inv.Asset {
	attrs := inv.Attributes{
		"server_kind":    serverKind(st.Version),
		"version":        truncate(st.Version, 64),
		"seal_type":      truncate(st.Type, 64),
		"seal_threshold": st.Threshold,
		"seal_shares":    st.Shares,
		"sealed":         st.Sealed,
		"initialized":    st.Initialized,
		"storage_type":   truncate(st.StorageType, 64),
	}
	if st.ClusterID != "" {
		attrs["cluster_id"] = truncate(st.ClusterID, 128)
	}
	state := "unsealed"
	if st.Sealed {
		state = "sealed"
	}
	return inv.Asset{
		Kind: inv.KindResource, NativeID: r.server, Name: r.host, Subtype: SubtypeServer, State: state,
		Custody: inv.CustodyCustomerManaged, Attributes: attrs,
	}
}

// finishServer adds the server asset last, once the optional reads have said
// what they could not read, and the seal key placeholder for an auto-unseal.
func (r *run) finishServer(server inv.Asset, st sealStatus) {
	if len(r.unreadable) > 0 {
		server.Attributes["unreadable"] = slices.Clone(r.unreadable)
	}
	r.add(server)
	if st.Type != "" && st.Type != "shamir" {
		// The key that wraps the root key lives in an external KMS or HSM this
		// source cannot describe; a cloud source that sees the same key
		// supersedes the placeholder.
		seal := "seal:" + r.host
		r.add(inv.Asset{
			Kind: inv.KindKey, NativeID: seal, Name: "seal key (" + truncate(st.Type, 64) + ")", Subtype: SubtypeSealKey,
			State: inv.StateNotVisible, Custody: inv.CustodyExternal, PQCReadiness: "unknown",
			Attributes: inv.Attributes{"seal_type": truncate(st.Type, 64)},
		})
		r.result.Links = append(r.result.Links, inv.Link{
			From: inv.Endpoint{Kind: inv.KindKey, NativeID: seal}, Relation: inv.RelProtects,
			To: inv.Endpoint{Kind: inv.KindResource, NativeID: r.server},
		})
	}
}

// posture reads the keyring, rotation and audit facts into the server asset.
func (r *run) posture(ctx context.Context, server inv.Asset) error {
	var firstErr error
	note := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	var ks keyStatus
	if ok, err := r.optional(ctx, "key_status", "sys/key-status", &ks); ok {
		server.Attributes["keyring_term"] = ks.Term
		if t, err := time.Parse(time.RFC3339, ks.InstallTime); err == nil {
			server.Attributes["keyring_installed_at"] = t.UTC().Format(time.RFC3339)
		}
	} else {
		note(err)
	}
	var rc dataEnvelope[rotateConfig]
	if ok, err := r.optional(ctx, "rotate_config", "sys/rotate/config", &rc); ok {
		server.Attributes["keyring_auto_rotate"] = rc.Data.Enabled
		if days := int(rc.Data.Interval.D / (24 * time.Hour)); days > 0 {
			server.Attributes["keyring_auto_rotate_days"] = days
		}
		if rc.Data.MaxOperations > 0 {
			server.Attributes["keyring_max_operations"] = rc.Data.MaxOperations
		}
	} else {
		note(err)
	}
	var audit mapEnvelope
	if ok, err := r.optional(ctx, "audit", "sys/audit", &audit); ok {
		types := []string{}
		count := 0
		for _, raw := range audit.entries() {
			var dev auditDevice
			if err := json.Unmarshal(raw, &dev); err != nil || dev.Type == "" {
				continue
			}
			count++
			if !slices.Contains(types, dev.Type) {
				types = append(types, truncate(dev.Type, 64))
			}
		}
		slices.Sort(types)
		server.Attributes["audit_devices"] = count
		server.Attributes["audit_device_types"] = types
	} else {
		note(err)
	}
	return firstErr
}

// mounts reads sys/mounts and returns the KV v2 and transit mounts to read:
// the scope's list when it has one, else every such mount the server shows.
func (r *run) mounts(ctx context.Context, server inv.Asset) (kv, transit []string, err error) {
	kv, transit = slices.Clone(r.scope.KVMounts), slices.Clone(r.scope.TransitMounts)
	var env mapEnvelope
	ok, err := r.optional(ctx, "mounts", "sys/mounts", &env)
	if err != nil {
		return kv, transit, err
	}
	if !ok {
		if len(kv) == 0 && len(transit) == 0 {
			r.fail("server", fmt.Errorf("sys/mounts was not readable and the source lists no mounts: %w", r.refusal))
		}
		return kv, transit, nil
	}
	var kv2, tr int
	var wrapped, engines []string
	for name, raw := range env.entries() {
		var m mountInfo
		if json.Unmarshal(raw, &m) != nil || m.Type == "" {
			continue
		}
		name = strings.TrimSuffix(name, "/")
		if !slices.Contains(engines, truncate(m.Type, 64)) {
			engines = append(engines, truncate(m.Type, 64))
		}
		if m.SealWrap {
			wrapped = append(wrapped, name)
		}
		if !inv.ValidVaultMount(name) {
			continue
		}
		switch {
		case m.Type == "kv" && m.Options.Version == "2":
			kv2++
			if len(r.scope.KVMounts) == 0 {
				kv = append(kv, name)
			}
		case m.Type == "transit":
			tr++
			if len(r.scope.TransitMounts) == 0 {
				transit = append(transit, name)
			}
		}
	}
	slices.Sort(kv)
	slices.Sort(transit)
	slices.Sort(engines)
	slices.Sort(wrapped)
	server.Attributes["kv2_mounts"] = kv2
	server.Attributes["transit_mounts"] = tr
	server.Attributes["secret_engine_types"] = truncateList(engines, 40)
	if len(wrapped) > 0 {
		server.Attributes["seal_wrap_mounts"] = truncateList(wrapped, 20)
	}
	return kv, transit, nil
}

func truncateList(l []string, n int) []string {
	if len(l) > n {
		return l[:n]
	}
	return l
}
