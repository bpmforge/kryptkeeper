// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"kryptkeeper/internal/cryptoact"
	inv "kryptkeeper/internal/cryptoinventory"
)

func plainHC(inv.Source) *http.Client { return &http.Client{} }

func azureCreds() inv.Credentials {
	return inv.Credentials{TenantID: "tenant-1", ClientID: "client-1", ClientSecret: actMarker}
}

func saJSON(t *testing.T, tokenURI string) string {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	b, _ := json.Marshal(map[string]string{
		"client_email": "sa@proj.iam.gserviceaccount.com", "token_uri": tokenURI,
		"private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})) + actMarker,
	})
	return string(b)
}

func TestAzureTokenSourceLogsInForVaultScopeAndCaches(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_ = r.ParseForm()
		if r.URL.Path != "/tenant-1/oauth2/v2.0/token" || r.Form.Get("scope") != "https://vault.azure.net/.default" ||
			r.Form.Get("client_secret") != actMarker || r.Form.Get("grant_type") != "client_credentials" {
			w.WriteHeader(400)
			return
		}
		_, _ = w.Write([]byte(`{"access_token":"vault-tok"}`))
	}))
	defer srv.Close()
	c := &actClients{hc: plainHC, azureLoginBase: srv.URL}
	ts, release, err := c.azureTokenSource(inv.Source{Provider: inv.ProviderAzure}, azureCreds())
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if tok, err := ts(context.Background()); err != nil || tok != "vault-tok" {
			t.Fatalf("token %q %v", tok, err)
		}
	}
	if hits.Load() != 1 {
		t.Errorf("login hit %d times, want 1", hits.Load())
	}
	release()

	// A stored vault token is used as is; nothing stored is refused; other provider refused.
	ts, _, err = c.azureTokenSource(inv.Source{Provider: inv.ProviderAzure}, inv.Credentials{Token: "static"})
	if tok, _ := ts(context.Background()); err != nil || tok != "static" {
		t.Errorf("static token %q %v", tok, err)
	}
	if _, _, err = c.azureTokenSource(inv.Source{Provider: inv.ProviderAzure}, inv.Credentials{}); !errors.Is(err, errActNoCred) {
		t.Errorf("empty: %v", err)
	}
	if _, _, err = c.azureTokenSource(inv.Source{Provider: inv.ProviderGCP}, azureCreds()); !errors.Is(err, errActProvider) {
		t.Errorf("provider: %v", err)
	}
}

func TestGCPTokenSourceSignsAssertionForCloudPlatform(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		parts := strings.Split(r.Form.Get("assertion"), ".")
		if r.Form.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" || len(parts) != 3 {
			w.WriteHeader(400)
			return
		}
		_, _ = w.Write([]byte(`{"access_token":"g-tok"}`))
	}))
	defer srv.Close()
	c := &actClients{hc: plainHC, gcpTokenURL: srv.URL}
	ts, _, err := c.gcpTokenSource(inv.Source{Provider: inv.ProviderGCP}, inv.Credentials{ServiceAccountJSON: saJSON(t, "")})
	if err != nil {
		t.Fatal(err)
	}
	if tok, err := ts(context.Background()); err != nil || tok != "g-tok" {
		t.Fatalf("token %q %v", tok, err)
	}
	if _, _, err := c.gcpTokenSource(inv.Source{Provider: inv.ProviderAzure}, inv.Credentials{Token: "x"}); !errors.Is(err, errActProvider) {
		t.Errorf("provider: %v", err)
	}
	if _, _, err := c.gcpTokenSource(inv.Source{Provider: inv.ProviderGCP}, inv.Credentials{}); !errors.Is(err, errActNoCred) {
		t.Errorf("empty: %v", err)
	}
	ts, _, _ = c.gcpTokenSource(inv.Source{Provider: inv.ProviderGCP}, inv.Credentials{Token: "static"})
	if tok, _ := ts(context.Background()); tok != "static" {
		t.Errorf("static %q", tok)
	}
}

// The key file's own text never reaches an error, and a refused login does not
// echo its answer.
func TestCloudTokenErrorsDoNotLeakCredential(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(401)
		_, _ = w.Write([]byte(`{"error":"` + actMarker + `"}`))
	}))
	defer srv.Close()
	c := &actClients{hc: plainHC, azureLoginBase: srv.URL, gcpTokenURL: srv.URL}
	az, _, _ := c.azureTokenSource(inv.Source{Provider: inv.ProviderAzure}, azureCreds())
	gc, _, _ := c.gcpTokenSource(inv.Source{Provider: inv.ProviderGCP}, inv.Credentials{ServiceAccountJSON: saJSON(t, "")})
	badKey := inv.Credentials{ServiceAccountJSON: `{"client_email":"a","private_key":"` + actMarker + `"}`}
	gb, _, _ := c.gcpTokenSource(inv.Source{Provider: inv.ProviderGCP}, badKey)
	for name, ts := range map[string]func(context.Context) (string, error){"azure": az, "gcp": gc, "gcp bad key": gb} {
		_, err := ts(context.Background())
		if err == nil || strings.Contains(err.Error(), actMarker) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// With the real egress guard a token request to a host the policy does not
// allow (a loopback listener here) is refused before a byte is sent.
func TestCloudTokenRequestsAreEgressGuarded(t *testing.T) {
	var hit atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit.Add(1)
		_, _ = w.Write([]byte(`{"access_token":"t"}`))
	}))
	defer srv.Close()
	c := &actClients{azureLoginBase: srv.URL, gcpTokenURL: srv.URL} // hc nil: the real guard
	az, _, _ := c.azureTokenSource(inv.Source{Provider: inv.ProviderAzure}, azureCreds())
	gc, _, _ := c.gcpTokenSource(inv.Source{Provider: inv.ProviderGCP}, inv.Credentials{ServiceAccountJSON: saJSON(t, "")})
	for name, ts := range map[string]func(context.Context) (string, error){"azure": az, "gcp": gc} {
		if tok, err := ts(context.Background()); err == nil || tok != "" {
			t.Errorf("%s: token request to a loopback host was not refused (%q)", name, tok)
		}
	}
	if hit.Load() != 0 {
		t.Errorf("the guarded client reached the listener %d times", hit.Load())
	}
}

func TestRegisteredCloudTypesAreRoutedAndPreview(t *testing.T) {
	c := &actClients{creds: nil}
	reg, err := c.registerProviders()
	if err != nil {
		t.Fatal(err)
	}
	provider := inv.ProviderAzure
	for _, tc := range []struct {
		prov, typ string
		preview   bool
		ok        bool
	}{
		{inv.ProviderAzure, "crypto.key.enable_rotation", true, true},
		{inv.ProviderAzure, "crypto.default_encryption.set", false, false}, // no Azure bucket executor
		{inv.ProviderGCP, "crypto.key.enable_rotation", true, true},
		{inv.ProviderGCP, "crypto.default_encryption.set", true, true},
		{inv.ProviderAWS, "crypto.key.enable_rotation", false, true},
	} {
		provider = tc.prov
		a, _ := reg.Get(tc.typ)
		a.(*providerRouter).providerOf = func(context.Context, string, string) (string, error) { return provider, nil }
		got, err := actionPreview(context.Background(), reg, tc.typ, "t", "s")
		if tc.ok != (err == nil) || got != tc.preview {
			t.Errorf("%s %s: preview %v err %v", tc.prov, tc.typ, got, err)
		}
		if !tc.ok && !errors.Is(err, cryptoact.ErrUnknownType) {
			t.Errorf("%s %s: %v", tc.prov, tc.typ, err)
		}
	}
}

func TestBucketKeyComesFromTargetsOnly(t *testing.T) {
	req := cryptoact.PlanRequest{Tenant: "t", SourceID: "s", ResourceID: "b1"}
	c := &actClients{}
	if _, err := c.bucketKey(context.Background(), req); !errors.Is(err, errActNoTarget) {
		t.Errorf("no loader: %v", err)
	}
	c.targets = func(_ context.Context, tenant, src string) (actTargets, error) {
		if tenant != "t" || src != "s" {
			t.Errorf("loader args %s %s", tenant, src)
		}
		return actTargets{BucketKeys: map[string]string{"b1": "projects/p/locations/eu/keyRings/r/cryptoKeys/k"}}, nil
	}
	if k, err := c.bucketKey(context.Background(), req); err != nil || !strings.HasSuffix(k, "/cryptoKeys/k") {
		t.Errorf("key %q %v", k, err)
	}
	req.ResourceID = "other"
	if _, err := c.bucketKey(context.Background(), req); !errors.Is(err, errActNoTarget) {
		t.Errorf("unchosen bucket: %v", err)
	}
}

// actionPreview (a test helper; the API asks the router per source) looks up the routed type in reg and reports its Preview label
// for one source. A type or source that does not route is an error.
func actionPreview(ctx context.Context, reg *cryptoact.Registry, actionType, tenant, sourceID string) (bool, error) {
	a, err := reg.Get(actionType)
	if err != nil {
		return false, err
	}
	r, ok := a.(*providerRouter)
	if !ok {
		return false, fmt.Errorf("%w: %s is not routed", cryptoact.ErrUnknownType, actionType)
	}
	return r.PreviewFor(ctx, tenant, sourceID)
}
