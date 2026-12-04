// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	inv "kryptkeeper/internal/cryptoinventory"
)

// Every request is a GET on a metadata path. A decrypt, a signature, a public
// key, a MAC or any key version operation is not reachable.
var allowedPaths = []*regexp.Regexp{
	regexp.MustCompile(`^/v3/projects/[a-z0-9-]+$`),
	regexp.MustCompile(`^/v1/projects/[a-z0-9-]+/locations$`),
	regexp.MustCompile(`^/v1/projects/[a-z0-9-]+/locations/[a-z0-9-]+/keyRings$`),
	regexp.MustCompile(`^/v1/projects/[a-z0-9-]+/locations/[a-z0-9-]+/keyRings/[A-Za-z0-9_-]+/cryptoKeys$`),
	regexp.MustCompile(`^/storage/v1/b$`),
	regexp.MustCompile(`^/compute/v1/projects/[a-z0-9-]+/aggregated/disks$`),
	regexp.MustCompile(`^/bigquery/v2/projects/[a-z0-9-]+/datasets(/[A-Za-z0-9_]+)?$`),
	regexp.MustCompile(`^/v1/projects/[a-z0-9-]+/instances$`),
}

func TestOnlyMetadataReadsOnTheWire(t *testing.T) {
	f := newFixture(t)
	collect(t, f, source(), tokenCreds())
	if len(f.paths()) < 20 {
		t.Fatalf("only %d calls", len(f.paths()))
	}
	for _, call := range f.paths() {
		method, rest, _ := strings.Cut(call, " ")
		u, err := url.Parse(rest)
		if err != nil {
			t.Fatal(err)
		}
		ok := false
		for _, re := range allowedPaths {
			ok = ok || re.MatchString(u.Path)
		}
		if method != http.MethodGet || !ok {
			t.Errorf("request outside the metadata reads: %s", call)
		}
		for _, bad := range []string{"cryptoKeyVersions", ":decrypt", ":encrypt", ":asymmetricSign", ":macSign", "publicKey"} {
			if strings.Contains(call, bad) {
				t.Errorf("%s reaches %s", call, bad)
			}
		}
	}
	if len(f.auth) != 1 || !f.auth["Bearer "+token] {
		t.Errorf("authorization values seen: %v", f.auth)
	}
}

// A URL inside a response is data. The token goes to the configured bases only.
func TestResponseURLsAreNeverFollowed(t *testing.T) {
	var hits atomic.Int32
	evil := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	t.Cleanup(evil.Close)
	f := newFixture(t)
	f.evil = evil.URL
	res := collect(t, f, source(), tokenCreds())
	if hits.Load() != 0 {
		t.Fatalf("the collector called a host named by a response %d times", hits.Load())
	}
	a := byNative(t, res, inv.KindResource, "projects/"+project+"/zones/us-central1-a/disks/boot")
	if strings.Contains(a.NativeID, "://") {
		t.Errorf("native id keeps a host: %s", a.NativeID)
	}
}

// Sentinels that must be nowhere in anything the collector returns.
func containsAny(t *testing.T, what string, v any, needles ...string) {
	t.Helper()
	text := fmt.Sprintf("%+v", v)
	if b, err := json.Marshal(v); err == nil {
		text += string(b)
	}
	for _, n := range needles {
		if strings.Contains(text, n) {
			t.Errorf("%s contains %q", what, n)
		}
	}
}

func TestTokenNeverInResultOrErrors(t *testing.T) {
	f := newFixture(t)
	f.status["/storage/v1/b"] = 403 // the fixture echoes the token in this body
	f.status["/compute/"] = 500
	res := collect(t, f, source(), tokenCreds())
	if len(res.ServiceErrors) != 2 {
		t.Fatalf("errors: %+v", res.ServiceErrors)
	}
	containsAny(t, "result", res, token, "Bearer", "ya29")

	f2 := newFixture(t)
	f2.status["/v3/projects/"] = 403
	_, err := f2.collector().Collect(context.Background(), source(), tokenCreds())
	if err == nil {
		t.Fatal("expected an identity failure")
	}
	containsAny(t, "identity error", err.Error(), token, "Bearer")

	// A transport failure names the URL, never the header.
	c := f.collector()
	c.Options.StorageBase = "http://127.0.0.1:1"
	res2, _ := c.Collect(context.Background(), source(), tokenCreds())
	containsAny(t, "transport error", res2, token)
}

const privateSentinel = "SENTINEL-PRIVATE-KEY-BYTES"

func newServiceAccount(t *testing.T) (saJSON string, pub *rsa.PublicKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	pemKey := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	b, _ := json.Marshal(map[string]string{
		"type": "service_account", "project_id": project, "client_email": "kk@" + project + ".iam.gserviceaccount.com",
		"private_key": pemKey, "token_uri": "https://oauth2.googleapis.com/token",
	})
	return string(b), &key.PublicKey
}

func TestServiceAccountTokenIsMintedAndUsed(t *testing.T) {
	sa, pub := newServiceAccount(t)
	f := newFixture(t)
	f.wantTk = "minted-token-1"
	var verified atomic.Int32
	inner := f.srv.Config.Handler
	f.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/token" {
			inner.ServeHTTP(w, r)
			return
		}
		if r.Method != http.MethodPost {
			t.Errorf("token request method %s", r.Method)
		}
		_ = r.ParseForm()
		if r.PostForm.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
			t.Errorf("grant_type %q", r.PostForm.Get("grant_type"))
		}
		parts := strings.Split(r.PostForm.Get("assertion"), ".")
		if len(parts) != 3 {
			t.Errorf("assertion has %d parts", len(parts))
			w.WriteHeader(400)
			return
		}
		sig, err := base64.RawURLEncoding.DecodeString(parts[2])
		digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
		if err != nil || rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig) != nil {
			t.Error("assertion signature does not verify")
			w.WriteHeader(401)
			return
		}
		var hdr, claims map[string]any
		for i, dst := range []*map[string]any{&hdr, &claims} {
			raw, _ := base64.RawURLEncoding.DecodeString(parts[i])
			_ = json.Unmarshal(raw, dst)
		}
		exp, _ := claims["exp"].(float64)
		iat, _ := claims["iat"].(float64)
		if hdr["alg"] != "RS256" || claims["scope"] != "https://www.googleapis.com/auth/cloud-platform" ||
			claims["iss"] != "kk@"+project+".iam.gserviceaccount.com" || claims["aud"] != f.srv.URL+"/token" ||
			exp-iat != 3600 || int64(iat) != testNow.Unix() {
			t.Errorf("claims: %v %v", hdr, claims)
		}
		verified.Add(1)
		reply(w, `{"access_token":"minted-token-1","expires_in":3599,"token_type":"Bearer"}`)
	})

	src := source()
	creds := inv.Credentials{ServiceAccountJSON: sa}
	res := collect(t, f, src, creds)
	if verified.Load() != 1 {
		t.Errorf("token minted %d times for one run", verified.Load())
	}
	if res.Partial() || len(res.Assets) != 16 {
		t.Errorf("assets %d, errors %+v", len(res.Assets), res.ServiceErrors)
	}
	if len(f.auth) != 1 || !f.auth["Bearer minted-token-1"] {
		t.Errorf("authorization values seen: %v", f.auth)
	}
	var pk serviceAccountKey
	_ = json.Unmarshal([]byte(sa), &pk)
	containsAny(t, "result", res, "minted-token-1", "PRIVATE KEY", pk.PrivateKey[40:80])
	got, err := f.collector().Identity(context.Background(), src, creds)
	if err != nil || got != project {
		t.Errorf("identity %q %v", got, err)
	}
}

func TestBadServiceAccountJSONNeverEchoes(t *testing.T) {
	_, pub := newServiceAccount(t)
	_ = pub
	f := newFixture(t)
	notPEM, _ := json.Marshal(map[string]string{"client_email": "a@b", "private_key": privateSentinel})
	rsaless, _ := json.Marshal(map[string]string{"client_email": "a@b", "private_key": "-----BEGIN PRIVATE KEY-----\n" + base64.StdEncoding.EncodeToString([]byte(privateSentinel)) + "\n-----END PRIVATE KEY-----\n"})
	for name, js := range map[string]string{
		"not json":  "{" + privateSentinel,
		"empty":     `{"client_email":"","private_key":"` + privateSentinel + `"}`,
		"not pem":   string(notPEM),
		"not pkcs8": string(rsaless),
	} {
		_, err := f.collector().Identity(context.Background(), source(), inv.Credentials{ServiceAccountJSON: js})
		var ce *inv.ClassedError
		if !errors.As(err, &ce) || ce.Class != inv.ClassCredential {
			t.Errorf("%s: %v", name, err)
			continue
		}
		containsAny(t, name+" error", err.Error(), privateSentinel, base64.StdEncoding.EncodeToString([]byte(privateSentinel)))
	}
}

func TestRefusedTokenRequestIsCredentialError(t *testing.T) {
	sa, _ := newServiceAccount(t)
	f := newFixture(t)
	f.status["/token"] = 400
	_, err := f.collector().Identity(context.Background(), source(), inv.Credentials{ServiceAccountJSON: sa})
	var ce *inv.ClassedError
	if !errors.As(err, &ce) || ce.Class != inv.ClassCredential {
		t.Fatalf("%v", err)
	}
	containsAny(t, "error", err.Error(), token)
}

// The key file is the tenant's. Its token_uri must not turn the hub into a relay.
func TestTokenEndpointChoice(t *testing.T) {
	s := &session{}
	for from, want := range map[string]string{
		"https://oauth2.googleapis.com/token":        "https://oauth2.googleapis.com/token",
		"https://accounts.google.com/o/oauth2/token": "https://accounts.google.com/o/oauth2/token",
		"https://attacker.example/token":             DefaultTokenURL,
		"http://oauth2.googleapis.com/token":         DefaultTokenURL,
		"https://x.googleapis.com.evil.example/t":    DefaultTokenURL,
		"http://169.254.169.254/":                    DefaultTokenURL,
		"":                                           DefaultTokenURL,
	} {
		if got := tokenEndpoint(s.opts.TokenURL, from); got != want {
			t.Errorf("token_uri %q -> %q, want %q", from, got, want)
		}
	}
	s.opts.TokenURL = "https://override.example/token"
	if got := tokenEndpoint(s.opts.TokenURL, "https://attacker.example/t"); got != s.opts.TokenURL {
		t.Errorf("override ignored: %q", got)
	}
}

func TestDefaultsArePublicGoogleHosts(t *testing.T) {
	o := Options{}.withDefaults()
	for got, want := range map[string]string{
		o.KMSBase: "https://cloudkms.googleapis.com", o.StorageBase: "https://storage.googleapis.com",
		o.ComputeBase: "https://compute.googleapis.com", o.BigQueryBase: "https://bigquery.googleapis.com",
		o.SQLBase: "https://sqladmin.googleapis.com", o.CRMBase: "https://cloudresourcemanager.googleapis.com",
	} {
		if got != want {
			t.Errorf("default %q, want %q", got, want)
		}
	}
	if (Options{KMSBase: "http://x/"}).withDefaults().KMSBase != "http://x" {
		t.Error("trailing slash kept")
	}
}

// With no injected client the guarded one is used: plain http to a loopback
// stand-in is refused for a tenant's source and allowed for the operator's own.
func TestGuardedClientLoopbackRules(t *testing.T) {
	f := newFixture(t)
	c := &Collector{Options: Options{KMSBase: f.srv.URL, CRMBase: f.srv.URL, StorageBase: f.srv.URL, ComputeBase: f.srv.URL,
		BigQueryBase: f.srv.URL, SQLBase: f.srv.URL}, Now: func() time.Time { return testNow }}

	_, err := c.Identity(context.Background(), source(), tokenCreds())
	var ce *inv.ClassedError
	if !errors.As(err, &ce) || ce.Class != inv.ClassIdentity && ce.Class != inv.ClassUnreachable {
		t.Errorf("tenant source reached loopback: %v", err)
	}
	if f.called("/v3/") {
		t.Error("the guard let a tenant source's request through")
	}

	env := inv.Source{ID: "e", Provider: inv.ProviderGCP, Name: "e",
		Scope: inv.SourceScope{FromEnvironment: true, KeyRings: []string{ringGlobal}}}
	res, err := c.Collect(context.Background(), env, tokenCreds())
	if err != nil || res.Partial() || len(res.Assets) != 2 {
		t.Fatalf("from-environment source: %v %+v", err, res.ServiceErrors)
	}
}
