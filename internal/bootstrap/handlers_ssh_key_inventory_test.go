// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"kryptkeeper/internal/keyinventory"
	"kryptkeeper/internal/sshkeys"
)

// W47-01: GET /api/v1/inventory/ssh-keys.

// tenantSSHDiscovery returns the SSH endpoints of the tenant in the context's
// discovery scope, the way the stored provider filters.
type tenantSSHDiscovery struct {
	DiscoveryProvider
	byTenant map[string][]DiscoveryEndpoint
}

func (d tenantSSHDiscovery) ListEndpoints(ctx context.Context, _ DiscoveryEndpointQuery) (DiscoveryEndpointResult, error) {
	sc := discoveryScopeFrom(ctx)
	if !sc.filter {
		var all []DiscoveryEndpoint
		for _, eps := range d.byTenant {
			all = append(all, eps...)
		}
		return DiscoveryEndpointResult{Endpoints: all}, nil
	}
	return DiscoveryEndpointResult{Endpoints: d.byTenant[sc.tenant]}, nil
}

type sshKeysBody struct {
	Data struct {
		Keys       []keyinventory.Key `json:"keys"`
		NextCursor string             `json:"next_cursor"`
		Errors     []string           `json:"errors"`
	} `json:"data"`
}

func sshKeysEnv(t *testing.T, disc DiscoveryProvider) (*http.ServeMux, *Authenticator) {
	t.Helper()
	t.Setenv("AUTH_MODE", "bootstrap")
	t.Setenv("APP_BOOTSTRAP_TOKEN", "test-token")
	t.Setenv("APP_API_KEY_PEPPER", "test-pepper-32chars-minimum!!!!!")
	t.Setenv("APP_API_KEY_AUTH_ENABLED", "true")
	t.Setenv("KRYPTKEEPER_DATA_DIR", t.TempDir())
	auth := NewAuthenticatorFromEnv()
	roles, _ := newCustomRoleStore(t)
	if _, err := roles.CreateRole(CustomRole{Name: "cert-only", Permissions: []string{"certificate.read"}}); err != nil {
		t.Fatal(err)
	}
	prev := keyInventoryDiscovery
	keyInventoryDiscovery = disc
	t.Cleanup(func() { keyInventoryDiscovery = prev })
	mux := http.NewServeMux()
	registerSSHKeyInventoryHandler(mux, auth, roles, stubAuditProvider{})
	return mux, auth
}

func getSSHKeys(t *testing.T, mux *http.ServeMux, token, query string) (int, sshKeysBody) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/inventory/ssh-keys"+query, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	var body sshKeysBody
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	return rec.Code, body
}

func sshEP(host string, algs ...string) DiscoveryEndpoint {
	return DiscoveryEndpoint{Hostname: host, Port: 22, Protocol: "ssh", SSHHostKeyAlgorithms: algs}
}

func TestSSHKeyInventoryPermissionGate(t *testing.T) {
	mux, auth := sshKeysEnv(t, sshEndpointsDiscovery{eps: []DiscoveryEndpoint{sshEP("h1", "ssh-ed25519")}})
	withSSHUserInventory(t, sshkeys.NewInventory())
	if code, _ := getSSHKeys(t, mux, "", ""); code != http.StatusUnauthorized {
		t.Fatalf("no credentials: %d", code)
	}
	for role, want := range map[string]int{
		"viewer": 200, "pki-viewer": 200, "auditor": 200, "pki-admin": 200,
		RoleMCPAgent: 403, "cert-only": 403, "service-account": 403,
	} {
		_, tok, err := auth.CreateAPIKey("k-"+role, "p-"+role, role, nil, "", "", time.Now())
		if err != nil {
			t.Fatalf("%s: %v", role, err)
		}
		if code, _ := getSSHKeys(t, mux, tok, ""); code != want {
			t.Errorf("role %s: got %d, want %d", role, code, want)
		}
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/inventory/ssh-keys", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST: %d", rec.Code)
	}
}

func TestSSHKeyInventoryServesHostAndUserKeys(t *testing.T) {
	mux, auth := sshKeysEnv(t, sshEndpointsDiscovery{eps: []DiscoveryEndpoint{sshEP("h1", "ssh-ed25519", "ssh-rsa"), sshEP("h3")}})
	inv := sshkeys.NewInventory()
	inv.Add(sshkeys.SSHKey{Fingerprint: "SHA256:u1", KeyType: sshkeys.RSA, BitSize: 2048, Host: "h2", IsAuthorized: true})
	withSSHUserInventory(t, inv)
	_, tok, _ := auth.CreateAPIKey("k", "p", "viewer", nil, "", "", time.Now())
	code, body := getSSHKeys(t, mux, tok, "")
	if code != 200 || len(body.Data.Keys) != 3 || body.Data.NextCursor != "" {
		t.Fatalf("%d %+v", code, body.Data)
	}
	// Sorted by provider: host keys first, then the user key.
	if body.Data.Keys[0].Provider != "ssh-host" || body.Data.Keys[2].Provider != "ssh-user" || !body.Data.Keys[2].Stale {
		t.Fatalf("rows: %+v", body.Data.Keys)
	}
}

func TestSSHKeyInventoryEmpty(t *testing.T) {
	mux, auth := sshKeysEnv(t, nil)
	withSSHUserInventory(t, sshkeys.NewInventory())
	_, tok, _ := auth.CreateAPIKey("k", "p", "viewer", nil, "", "", time.Now())
	req := httptest.NewRequest(http.MethodGet, "/api/v1/inventory/ssh-keys", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != 200 || !json.Valid(rec.Body.Bytes()) {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	var raw struct {
		Data struct {
			Keys json.RawMessage `json:"keys"`
		} `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &raw)
	if string(raw.Data.Keys) != "[]" {
		t.Fatalf("an empty inventory is [], got %s", raw.Data.Keys)
	}
}

func TestSSHKeyInventoryPagination(t *testing.T) {
	var eps []DiscoveryEndpoint
	for i := 0; i < 7; i++ {
		eps = append(eps, sshEP(fmt.Sprintf("h%d", i), "ssh-ed25519"))
	}
	mux, auth := sshKeysEnv(t, sshEndpointsDiscovery{eps: eps})
	withSSHUserInventory(t, sshkeys.NewInventory())
	_, tok, _ := auth.CreateAPIKey("k", "p", "viewer", nil, "", "", time.Now())
	var seen []string
	cursor := ""
	for pages := 0; pages < 10; pages++ {
		code, body := getSSHKeys(t, mux, tok, "?limit=3&cursor="+cursor)
		if code != 200 || len(body.Data.Keys) > 3 {
			t.Fatalf("%d %+v", code, body.Data)
		}
		for _, k := range body.Data.Keys {
			seen = append(seen, k.KeyID)
		}
		if body.Data.NextCursor == "" {
			break
		}
		cursor = body.Data.NextCursor
	}
	if len(seen) != 7 || seen[0] != "h0:22/ssh-ed25519" || seen[6] != "h6:22/ssh-ed25519" {
		t.Fatalf("pages gave %v", seen)
	}
	if code, _ := getSSHKeys(t, mux, tok, "?cursor=abc"); code != http.StatusBadRequest {
		t.Errorf("bad cursor: %d", code)
	}
	if code, body := getSSHKeys(t, mux, tok, "?cursor=99"); code != 200 || len(body.Data.Keys) != 0 {
		t.Errorf("past the end: %d %+v", code, body.Data)
	}
}

func TestSSHKeyInventoryIsTenantScoped(t *testing.T) {
	t.Setenv("MULTI_TENANCY", "on")
	disc := tenantSSHDiscovery{byTenant: map[string][]DiscoveryEndpoint{
		"acme":   {sshEP("acme-host", "ssh-ed25519")},
		"globex": {sshEP("globex-host", "ssh-rsa")},
	}}
	mux, auth := sshKeysEnv(t, disc)
	inv := sshkeys.NewInventory()
	inv.Add(sshkeys.SSHKey{Fingerprint: "SHA256:hubwide", KeyType: sshkeys.Ed25519, Host: "hub", IsAuthorized: true})
	withSSHUserInventory(t, inv)

	_, acme, err := auth.CreateAPIKey("acme", "p-acme", "viewer", nil, "", "acme", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	code, body := getSSHKeys(t, mux, acme, "")
	if code != 200 || len(body.Data.Keys) != 1 || body.Data.Keys[0].Location != "acme-host:22" {
		t.Fatalf("acme sees %d %+v", code, body.Data.Keys)
	}
	// Another tenant's name in X-Tenant is refused, not re-pinned.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/inventory/ssh-keys", nil)
	req.Header.Set("Authorization", "Bearer "+acme)
	req.Header.Set("X-Tenant", "globex")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code == http.StatusOK {
		t.Fatalf("cross-tenant read allowed: %s", rec.Body.String())
	}

	// The unscoped root token sees every tenant and the hub-wide user keys.
	code, body = getSSHKeys(t, mux, "test-token", "")
	if code != 200 || len(body.Data.Keys) != 3 {
		t.Fatalf("root sees %d %+v", code, body.Data.Keys)
	}
}
