// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"kryptkeeper/internal/cryptoinventory"
	cryptovault "kryptkeeper/internal/cryptoinventory/vault"
)

func TestCryptoVaultCredentialTypes(t *testing.T) {
	creds := &upstreamTestCreds{
		payloads: map[string]string{
			"tok": "s.raw-token-marker", "json": `{"token":"s.json-token"}`, "role": `{"client_id":"r","client_secret":"s"}`,
			"other": "s.x", "blank": "  ",
		},
		meta: map[string]OutboundCredentialMeta{
			"tok":   {ID: "tok", CredentialType: CredentialTypeAPIToken, Tenant: "acme"},
			"json":  {ID: "json", CredentialType: CredentialTypeAPIToken, Tenant: "acme"},
			"role":  {ID: "role", CredentialType: CredentialTypeCloudIAM, Tenant: "acme"},
			"other": {ID: "other", CredentialType: CredentialTypeAPIToken, Tenant: "globex"},
			"blank": {ID: "blank", CredentialType: CredentialTypeAPIToken, Tenant: "acme"},
		},
	}
	ctx := context.Background()
	for _, ref := range []string{"tok", "json", "role"} {
		if err := cryptoCredentialUsable(ctx, creds, "acme", cryptoinventory.ProviderVault, ref); err != nil {
			t.Errorf("vault %s: %v", ref, err)
		}
	}
	// api_token is for Vault only; another tenant's credential is refused uniformly.
	if err := cryptoCredentialUsable(ctx, creds, "acme", cryptoinventory.ProviderAWS, "tok"); err == nil {
		t.Error("api_token must not bind to a cloud provider")
	}
	if err := cryptoCredentialUsable(ctx, creds, "acme", cryptoinventory.ProviderVault, "other"); err == nil {
		t.Error("foreign credential accepted")
	}
	resolve := cryptoCredentialResolver(creds)
	src := func(ref string) cryptoinventory.Source {
		return cryptoinventory.Source{Tenant: "acme", Provider: cryptoinventory.ProviderVault, CredentialRef: ref}
	}
	if c, err := resolve(ctx, src("tok")); err != nil || c.Token != "s.raw-token-marker" {
		t.Errorf("raw token: %v", err)
	}
	if c, err := resolve(ctx, src("json")); err != nil || c.Token != "s.json-token" {
		t.Errorf("json token: %v", err)
	}
	if c, err := resolve(ctx, src("role")); err != nil || c.ClientID != "r" || c.ClientSecret != "s" {
		t.Errorf("approle: %v", err)
	}
	if _, err := resolve(ctx, src("blank")); err == nil {
		t.Error("blank token accepted")
	}
}

// TestCryptoVaultSourceRuns drives a Vault source through the API against an
// httptest TLS server and checks the token reached it and the asset appeared.
func TestCryptoVaultSourceRuns(t *testing.T) {
	var mu sync.Mutex
	var tokens []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/sys/seal-status" {
			_, _ = w.Write([]byte(`{"initialized":true,"sealed":false,"type":"shamir","version":"1.17.0","t":3,"n":5}`))
			return
		}
		mu.Lock()
		tokens = append(tokens, r.Header.Get("X-Vault-Token"))
		mu.Unlock()
		http.Error(w, "denied", http.StatusForbidden)
	}))
	defer srv.Close()

	e := newCryptoEnv(t)
	creds := e.svc.creds.(*upstreamTestCreds)
	creds.payloads["vtok"] = "s.vault-marker-token"
	creds.meta["vtok"] = OutboundCredentialMeta{ID: "vtok", CredentialType: CredentialTypeAPIToken, Tenant: DefaultTenant}
	e.svc.Runner.Collectors[cryptoinventory.ProviderVault] = cryptovault.NewWithOptions(cryptovault.Options{HTTPClient: srv.Client()})

	admin := "crypto-test-token"
	rec := e.do(admin, http.MethodPost, "/api/v1/crypto/sources", map[string]any{
		"provider": "vault", "name": "bao", "endpoint_url": srv.URL, "credential_ref": "vtok",
		"scope": map[string]any{"services": []string{"server"}, "kv_mounts": []string{"secret"}, "max_secrets": 10},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	src := decode[cryptoSourceView](t, rec)
	if src.Provider != "vault" || src.EndpointURL != srv.URL || len(src.Scope.KVMounts) != 1 || src.Scope.MaxSecrets != 10 {
		t.Fatalf("created: %+v", src)
	}
	if strings.Contains(rec.Body.String(), "marker-token") {
		t.Fatal("token reached the response")
	}
	// A cloud provider may not bind the api_token credential.
	rec = e.do(admin, http.MethodPost, "/api/v1/crypto/sources", map[string]any{
		"provider": "aws", "name": "x", "scope": map[string]any{"regions": []string{"us-east-1"}}, "credential_ref": "vtok",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("aws with api_token: %d", rec.Code)
	}
	// Plain http and a missing credential are refused.
	for name, mut := range map[string]map[string]any{
		"http": {"endpoint_url": "http://127.0.0.1:1"}, "no cred": {"credential_ref": ""},
		"system mount": {"scope": map[string]any{"kv_mounts": []string{"sys"}}},
	} {
		body := map[string]any{"provider": "vault", "name": "v-" + name, "endpoint_url": srv.URL, "credential_ref": "vtok"}
		for k, v := range mut {
			body[k] = v
		}
		if rec := e.do(admin, http.MethodPost, "/api/v1/crypto/sources", body); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, rec.Code)
		}
	}

	if rec := e.do(admin, http.MethodPost, "/api/v1/crypto/sources/"+src.ID+"/refresh", nil); rec.Code != http.StatusAccepted {
		t.Fatalf("refresh: %d %s", rec.Code, rec.Body.String())
	}
	deadline := time.Now().Add(10 * time.Second)
	var done cryptoSourceView
	for time.Now().Before(deadline) {
		done = decode[cryptoSourceView](t, e.do(admin, http.MethodGet, "/api/v1/crypto/sources/"+src.ID, nil))
		if done.LastStatus != "" && !done.Running {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if done.AssetCount < 1 || done.LastStatus == cryptoinventory.StatusFailed {
		t.Fatalf("after refresh: %+v", done)
	}
	page := decode[assetPage](t, e.do(admin, http.MethodGet, "/api/v1/crypto/assets?subtype=vault-server", nil))
	if len(page.Assets) != 1 {
		t.Fatalf("vault-server assets: %d", len(page.Assets))
	}
	mu.Lock()
	defer mu.Unlock()
	if len(tokens) == 0 || tokens[0] != "s.vault-marker-token" {
		t.Errorf("the credential did not reach the server as the token: %v", len(tokens))
	}
}
