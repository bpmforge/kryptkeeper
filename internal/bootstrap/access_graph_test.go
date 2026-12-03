// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

const accessTestSecret = "TOP-SECRET-PAYLOAD-9f3a"

// fakeAccessDeps returns every row regardless of the tenant argument, so the
// tests prove BuildAccessGraph filters by itself.
type fakeAccessDeps struct {
	creds   []OutboundCredentialMeta
	targets []AccessTargetRow
	files   []AccessFileRow
	refs    []AccessReferenceRow
	csrcs   []AccessCryptoSourceRow
	ssh     []AccessSSHKeyRow
	roles   []RoleHolders
}

func (f fakeAccessDeps) AccessCredentials(context.Context, string) ([]OutboundCredentialMeta, error) {
	return f.creds, nil
}
func (f fakeAccessDeps) AccessTargets(context.Context, string) ([]AccessTargetRow, error) {
	return f.targets, nil
}
func (f fakeAccessDeps) AccessFiles(context.Context, string) ([]AccessFileRow, error) {
	return f.files, nil
}
func (f fakeAccessDeps) AccessReferences(context.Context, string) ([]AccessReferenceRow, error) {
	return f.refs, nil
}
func (f fakeAccessDeps) AccessCryptoSources(context.Context, string) ([]AccessCryptoSourceRow, error) {
	return f.csrcs, nil
}
func (f fakeAccessDeps) AccessSSHKeys(context.Context, string) ([]AccessSSHKeyRow, error) {
	return f.ssh, nil
}
func (f fakeAccessDeps) AccessRoles(context.Context, string) ([]RoleHolders, error) {
	return f.roles, nil
}

func twoTenantDeps() fakeAccessDeps {
	secretMeta := func(id, name, tenant string) OutboundCredentialMeta {
		return OutboundCredentialMeta{ID: id, Name: name, CredentialType: "ssh_key", Tenant: tenant, Source: "local",
			Static: map[string]string{"k": accessTestSecret}, Reference: map[string]string{"k": accessTestSecret}}
	}
	return fakeAccessDeps{
		creds: []OutboundCredentialMeta{secretMeta("ca", "acme-key", "acme"), secretMeta("cb", "beta-key", "beta")},
		targets: []AccessTargetRow{
			{ID: "ta", Name: "web", Host: "shared.example.com", Tenant: "acme", InstallMode: "ssh", InstallServerType: "nginx", CredentialRef: "ca", LastPrivilegeClass: "root"},
			{ID: "tb", Name: "web", Host: "shared.example.com", Tenant: "beta", InstallMode: "ssh", CredentialRef: "cb", LastPrivilegeClass: "sudo_all"},
			// acme credential named by a beta target: not acme's reach, not beta's account.
			{ID: "tx", Name: "stray", Host: "other.example.com", Tenant: "beta", InstallMode: "ssh", CredentialRef: "ca"},
		},
		files: []AccessFileRow{
			{ID: "fa", Tenant: "acme", TargetID: "ta", Host: "shared.example.com", Path: "/etc/ssl/a.key", Kind: "key", Mode: "600", Owner: "root", Fingerprints: []string{"AAAAAAAAAAAAAAAA"}},
			{ID: "fb", Tenant: "beta", Host: "shared.example.com", Path: "/etc/ssl/b.key", Kind: "key", Mode: "600"},
		},
		refs: []AccessReferenceRow{
			{Kind: AccessRefITSM, ID: "i1", Name: "jira", Purpose: "tickets", Tenant: "acme", CredentialRef: "ca"},
			{Kind: AccessRefITSM, ID: "i2", Name: "jira-b", Purpose: "tickets", Tenant: "beta", CredentialRef: "ca"},
		},
		csrcs: []AccessCryptoSourceRow{
			{ID: "s1", Tenant: "acme", Provider: "aws", Name: "prod", CredentialRef: "ca", Assets: []AccessCryptoAssetRow{{ID: "k1", Name: "key1"}}},
			{ID: "s2", Tenant: "beta", Provider: "aws", Name: "prod", CredentialRef: "cb", Assets: []AccessCryptoAssetRow{{ID: "k2", Name: "key2"}}},
		},
		roles: []RoleHolders{{Role: "pki-operator", Permissions: []string{"certificate.renew"}, UserCount: 2}},
	}
}

func TestAccessGraphTenantIsolation(t *testing.T) {
	d := twoTenantDeps()
	ga, err := BuildAccessGraph(context.Background(), d, "acme")
	if err != nil {
		t.Fatal(err)
	}
	if len(ga.Accounts) != 1 || ga.Accounts[0].CredentialID != "ca" {
		t.Fatalf("acme accounts = %+v", ga.Accounts)
	}
	a := ga.Accounts[0]
	if len(a.Hosts) != 1 || a.Hosts[0].TargetID != "ta" || a.Hosts[0].PrivilegeClass != "root" {
		t.Fatalf("hosts = %+v", a.Hosts)
	}
	for _, it := range a.Hosts[0].Items {
		if it.ID == "fb" {
			t.Fatalf("beta file leaked into acme: %+v", it)
		}
	}
	if len(a.Connectors) != 1 || a.Connectors[0].ID != "i1" {
		t.Fatalf("connectors = %+v", a.Connectors)
	}
	if len(a.CryptoSources) != 1 || a.CryptoSources[0].SourceID != "s1" || a.CryptoSources[0].AssetCount != 1 {
		t.Fatalf("crypto sources = %+v", a.CryptoSources)
	}
	if _, ok := ga.ByAccount("cb"); ok {
		t.Fatal("beta credential visible to acme")
	}
	if _, ok := ga.ByItem(AccessItemCryptoAsset, "k2"); ok {
		t.Fatal("beta asset visible to acme")
	}
	if _, ok := ga.ByItem(AccessItemTargetFile, "fb"); ok {
		t.Fatal("beta file visible to acme")
	}

	gb, _ := BuildAccessGraph(context.Background(), d, "beta")
	if len(gb.Accounts) != 1 || gb.Accounts[0].CredentialID != "cb" || len(gb.Accounts[0].Hosts) != 1 || gb.Accounts[0].Hosts[0].TargetID != "tb" {
		t.Fatalf("beta graph = %+v", gb.Accounts)
	}
	if got := gb.Accounts[0].Hosts[0].Items; len(got) != 1 || got[0].ID != "fb" {
		t.Fatalf("beta items = %+v", got)
	}
	// An empty or default tenant must not see named tenants.
	gd, _ := BuildAccessGraph(context.Background(), d, "")
	if len(gd.Accounts) != 0 || gd.Tenant != DefaultTenant {
		t.Fatalf("default tenant graph = %+v", gd)
	}
}

func TestAccessGraphByItemAndRoles(t *testing.T) {
	g, _ := BuildAccessGraph(context.Background(), twoTenantDeps(), "acme")
	it, ok := g.ByItem(AccessItemCertificate, "AAAAAAAAAAAAAAAA")
	if !ok || len(it.Accounts) != 1 || it.Accounts[0].PrivilegeClass != "root" || it.Accounts[0].TargetID != "ta" {
		t.Fatalf("cert item = %+v ok=%v", it, ok)
	}
	if len(it.Roles) != 1 || it.Roles[0].UserCount != 2 {
		t.Fatalf("roles = %+v", it.Roles)
	}
	asset, ok := g.ByItem(AccessItemCryptoAsset, "k1")
	if !ok || len(asset.Roles) != 0 || asset.Accounts[0].PrivilegeClass != "read_only" {
		t.Fatalf("asset = %+v", asset)
	}
	// The key file is both a certificate carrier and a key file.
	if _, ok := g.ByItem(AccessItemTargetFile, "fa"); !ok {
		t.Fatal("key file missing")
	}
	if g.Accounts[0].ItemCount != 3 {
		t.Fatalf("item count = %d", g.Accounts[0].ItemCount)
	}
	// A graph decoded from JSON has no index but still answers.
	raw, _ := json.Marshal(g)
	var back AccessGraph
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if _, ok := back.ByItem(AccessItemCertificate, "AAAAAAAAAAAAAAAA"); !ok {
		t.Fatal("decoded graph lookup failed")
	}
}

func TestAccessGraphNeverCarriesSecrets(t *testing.T) {
	g, _ := BuildAccessGraph(context.Background(), twoTenantDeps(), "acme")
	raw, _ := json.Marshal(g)
	plan, _ := json.Marshal(ComputePrivilegePlan(g, nil, fixedNow))
	for _, b := range [][]byte{raw, plan} {
		if strings.Contains(string(b), accessTestSecret) {
			t.Fatal("secret value reached output")
		}
	}
	// No field of any output type may be shaped like secret material.
	// DefaultPassword is a boolean fact (a default password opened a keystore,
	// W44-13), not the password.
	allowed := map[string]bool{"SecretChangedAt": true, "SecretChangedApprox": true, "DefaultPassword": true}
	bad := []string{"secret", "envelope", "token", "password", "passphrase", "privatekey", "plaintext", "payload", "static", "reference"}
	seen := map[reflect.Type]bool{}
	var walk func(reflect.Type)
	walk = func(ty reflect.Type) {
		for ty.Kind() == reflect.Slice || ty.Kind() == reflect.Ptr || ty.Kind() == reflect.Map {
			ty = ty.Elem()
		}
		if ty.Kind() != reflect.Struct || seen[ty] {
			return
		}
		seen[ty] = true
		for i := 0; i < ty.NumField(); i++ {
			f := ty.Field(i)
			if f.IsExported() && !allowed[f.Name] {
				for _, b := range bad {
					if strings.Contains(strings.ToLower(f.Name), b) {
						t.Errorf("%s.%s looks like secret material", ty.Name(), f.Name)
					}
				}
			}
			walk(f.Type)
		}
	}
	for _, ty := range []reflect.Type{reflect.TypeOf(AccessGraph{}), reflect.TypeOf(PrivilegePlan{})} {
		walk(ty)
	}
}

func TestAccessGraphDBDeps(t *testing.T) {
	s := newMigratedDiscoveryStore(t)
	db := s.db
	ctx := context.Background()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(`INSERT INTO managed_targets (id, name, host, install_mode, credential_ref, tenant, created_at, updated_at, last_privilege_class, last_privilege_checked_at)
 VALUES ('t1', 'web', 'h1', 'ssh', 'c1', 'acme', 'x', 'x', 'root', '2026-01-01T00:00:00Z'), ('t2', 'web', 'h1', 'ssh', 'c2', 'beta', 'x', 'x', 'none', '')`)
	exec(`INSERT INTO discovered_files (id, tenant, target_id, host, path, kind, mode, posture) VALUES
 ('f1', 'acme', 't1', 'h1', '/etc/ssl/a.pem', 'pem', '644', 'standard'), ('f2', 'beta', 't2', 'h1', '/etc/ssl/b.pem', 'pem', '644', 'standard')`)
	exec(`INSERT INTO certificate_files (certificate_fingerprint, file_id) VALUES ('fpa', 'f1'), ('fpb', 'f2')`)
	exec(`INSERT INTO itsm_connections (id, kind, name, base_url, credential_ref, tenant, created_at, updated_at) VALUES ('i1', 'jira', 'j', 'https://x', 'c1', 'acme', 'x', 'x')`)
	exec(`INSERT INTO crypto_sources (id, tenant, provider, name, scope, credential_ref, created_at, updated_at) VALUES ('s1', 'acme', 'aws', 'prod', 'r', 'c1', 'x', 'x')`)
	exec(`INSERT INTO crypto_assets (id, tenant, kind, source_id, native_id, first_seen_at, last_seen_at) VALUES ('a1', 'acme', 'key', 's1', 'n1', 'x', 'x')`)

	creds := stubCredList{{ID: "c1", Name: "one", CredentialType: "ssh_key", Tenant: "acme", Source: "local"}, {ID: "c2", Name: "two", CredentialType: "ssh_key", Tenant: "beta", Source: "local"}}
	d := newDBAccessGraphDeps(db, false, creds, nil, nil, nil)
	g, err := BuildAccessGraph(ctx, d, "acme")
	if err != nil {
		t.Fatal(err)
	}
	a, ok := g.ByAccount("c1")
	if !ok || len(g.Accounts) != 1 {
		t.Fatalf("accounts = %+v", g.Accounts)
	}
	if len(a.Hosts) != 1 || a.Hosts[0].PrivilegeClass != "root" || len(a.Hosts[0].Items) != 1 {
		t.Fatalf("hosts = %+v", a.Hosts)
	}
	if len(a.Connectors) != 1 || a.Connectors[0].Kind != AccessRefITSM {
		t.Fatalf("connectors = %+v", a.Connectors)
	}
	if len(a.CryptoSources) != 1 || a.CryptoSources[0].AssetCount != 1 {
		t.Fatalf("sources = %+v", a.CryptoSources)
	}
	if _, ok := g.ByItem(AccessItemCertificate, "fpb"); ok {
		t.Fatal("beta certificate leaked through SQL path")
	}
}

type stubCredList []OutboundCredentialMeta

func (s stubCredList) EnsureSchema(context.Context) error { return nil }
func (s stubCredList) Create(context.Context, string, string, string, string, []byte) (OutboundCredentialMeta, error) {
	return OutboundCredentialMeta{}, nil
}
func (s stubCredList) Get(context.Context, string) (OutboundCredentialMeta, error) {
	return OutboundCredentialMeta{}, nil
}
func (s stubCredList) List(context.Context) ([]OutboundCredentialMeta, error) { return s, nil }
func (s stubCredList) Delete(context.Context, string) error                   { return nil }
func (s stubCredList) Resolve(context.Context, string) ([]byte, error) {
	panic("the access graph must never resolve a credential")
}
