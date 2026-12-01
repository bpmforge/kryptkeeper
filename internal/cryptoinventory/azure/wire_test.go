// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package azure

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	inv "kryptkeeper/internal/cryptoinventory"
)

// loginServer plays the OAuth2 v2.0 token endpoint of one tenant.
type loginServer struct {
	*httptest.Server
	mu     sync.Mutex
	scopes []string
	paths  []string
}

func newLogin(t *testing.T, secret string) *loginServer {
	l := &loginServer{}
	l.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		form, _ := url.ParseQuery(string(body))
		l.mu.Lock()
		l.scopes = append(l.scopes, form.Get("scope"))
		l.paths = append(l.paths, r.Method+" "+r.URL.Path)
		l.mu.Unlock()
		if r.Method != http.MethodPost || form.Get("grant_type") != "client_credentials" || form.Get("client_id") != "client-1" || form.Get("client_secret") != secret {
			// Real error documents repeat the request, secret included.
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":"invalid_client","error_description":"bad secret `+form.Get("client_secret")+`"}`)
			return
		}
		tok := map[string]string{vaultScope: vaultToken, armScope: armToken}[form.Get("scope")]
		_ = json.NewEncoder(w).Encode(map[string]any{"token_type": "Bearer", "expires_in": 3599, "access_token": tok})
	}))
	t.Cleanup(l.Close)
	return l
}

func TestClientCredentialsLoginIsDoneOncePerAudience(t *testing.T) {
	fx := newFixture(t)
	login := newLogin(t, clientToken)
	creds := inv.Credentials{TenantID: "tenant-1", ClientID: "client-1", ClientSecret: clientToken}
	c := fx.collector(Options{LoginBase: login.URL})

	id, err := c.Identity(context.Background(), fx.source(), creds)
	if err != nil || id != sub {
		t.Fatalf("%q %v", id, err)
	}
	res, err := c.Collect(context.Background(), fx.source(), creds)
	if err != nil || len(res.ServiceErrors) != 0 || len(res.Assets) != 13 {
		t.Fatalf("%v %+v %d", err, res.ServiceErrors, len(res.Assets))
	}

	login.mu.Lock()
	defer login.mu.Unlock()
	// One login for Identity (ARM), then one per audience for the run: the
	// token is reused for every vault and every ARM page.
	if len(login.scopes) != 3 || login.scopes[0] != armScope || login.paths[0] != "POST /tenant-1/oauth2/v2.0/token" {
		t.Errorf("logins: %v %v", login.scopes, login.paths)
	}
	// The secret reached the login endpoint and no other host, in no header or URL.
	for name, f := range map[string]*fake{"arm": fx.arm, "a": fx.vaultA, "b": fx.vaultB, "evil": fx.evil} {
		for _, r := range f.requests() {
			if strings.Contains(r.path+r.query+r.auth, clientToken) {
				t.Errorf("%s saw the client secret", name)
			}
		}
	}
	b, _ := json.Marshal(res)
	if strings.Contains(string(b), clientToken) || strings.Contains(string(b), vaultToken) || strings.Contains(string(b), armToken) {
		t.Error("a credential reached the result")
	}
}

func TestLoginFailureNamesNoSecret(t *testing.T) {
	fx := newFixture(t)
	login := newLogin(t, "the-right-secret")
	creds := inv.Credentials{TenantID: "tenant-1", ClientID: "client-1", ClientSecret: clientToken}
	c := fx.collector(Options{LoginBase: login.URL})
	_, err := c.Identity(context.Background(), fx.source(), creds)
	if classOf(err) != inv.ClassCredential || err == nil || strings.Contains(err.Error(), clientToken) {
		t.Fatalf("%v", err)
	}
	res, err := c.Collect(context.Background(), fx.source(), creds)
	if err != nil || len(res.Assets) != 0 || len(res.ServiceErrors) != 5 {
		t.Fatalf("%v %d %+v", err, len(res.Assets), res.ServiceErrors)
	}
	for _, e := range res.ServiceErrors {
		if e.Class != inv.ClassCredential || strings.Contains(e.Detail, clientToken) {
			t.Errorf("%+v", e)
		}
	}
	if n := len(fx.arm.requests()) + len(fx.vaultA.requests()); n != 0 {
		t.Errorf("a host was asked with no token: %d requests", n)
	}
}

func TestTenantIsNotAPathInjection(t *testing.T) {
	fx := newFixture(t)
	login := newLogin(t, clientToken)
	creds := inv.Credentials{TenantID: "../evil", ClientID: "client-1", ClientSecret: clientToken}
	_, err := fx.collector(Options{LoginBase: login.URL}).Identity(context.Background(), fx.source(), creds)
	if classOf(err) != inv.ClassCredential || len(login.scopes) != 0 {
		t.Errorf("%v, %d logins", err, len(login.scopes))
	}
}

func TestVaultAudienceFailureIsOneService(t *testing.T) {
	fx := newFixture(t)
	// Only the ARM audience can log in: a token for the vault is refused.
	creds := inv.Credentials{ManagementToken: armToken, TenantID: "tenant-1", ClientID: "client-1", ClientSecret: "wrong"}
	res, err := fx.collector(Options{LoginBase: newLogin(t, clientToken).URL}).Collect(context.Background(), fx.source(), creds)
	if err != nil {
		t.Fatal(err)
	}
	got := serviceErrors(res)
	if len(got) != 1 || got["keyvault"] != inv.ClassCredential {
		t.Fatalf("%+v", res.ServiceErrors)
	}
	for _, e := range res.ServiceErrors {
		if strings.Contains(e.Detail, "wrong") {
			t.Errorf("detail %q", e.Detail)
		}
	}
	if len(res.Assets) != 8 {
		t.Errorf("the resource services still ran: %d assets", len(res.Assets))
	}
}
