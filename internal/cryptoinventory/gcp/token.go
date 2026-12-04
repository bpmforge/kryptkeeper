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
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	inv "kryptkeeper/internal/cryptoinventory"
)

const cloudPlatformScope = "https://www.googleapis.com/auth/cloud-platform"

type serviceAccountKey struct {
	ClientEmail string `json:"client_email"`
	PrivateKey  string `json:"private_key"`
	TokenURI    string `json:"token_uri"`
}

// tokenEndpoint chooses where the signed assertion goes. A tenant wrote the
// key file, so its token_uri is honoured only when it names a Google host;
// anything else would turn the collector into a request relay.
func tokenEndpoint(override, fromKey string) string {
	if override != "" {
		return override
	}
	if u, err := url.Parse(fromKey); err == nil && u.Scheme == "https" && u.User == nil {
		h := strings.ToLower(u.Hostname())
		if h == "accounts.google.com" || strings.HasSuffix(h, ".googleapis.com") {
			return fromKey
		}
	}
	return DefaultTokenURL
}

// mintToken is the RFC 7523 JWT bearer grant: an RS256 assertion over the
// key's private_key. No text of the key file reaches an error.
// https://developers.google.com/identity/protocols/oauth2/service-account#httprest
func (s *session) mintToken(ctx context.Context, saJSON string, now time.Time) (string, error) {
	return MintToken(ctx, s.http, s.opts.TokenURL, saJSON, cloudPlatformScope, now)
}

// CloudPlatformScope covers Cloud KMS and Cloud Storage, so the acting
// executors use it for both.
const CloudPlatformScope = cloudPlatformScope

// MintToken signs an assertion with the service account key and exchanges it
// at the token endpoint for a short-lived access token for scope. hc must be
// the caller's egress-guarded client; tokenURL overrides the endpoint (tests
// and the operator's stand-in), otherwise a Google host named in the key or
// the public endpoint is used. No text of the key file reaches an error.
func MintToken(ctx context.Context, hc *http.Client, tokenURL, saJSON, scope string, now time.Time) (string, error) {
	var key serviceAccountKey
	if err := json.Unmarshal([]byte(saJSON), &key); err != nil {
		return "", classed(inv.ClassCredential, "service account JSON is not valid JSON")
	}
	if key.ClientEmail == "" || key.PrivateKey == "" {
		return "", classed(inv.ClassCredential, "service account JSON lacks client_email or private_key")
	}
	block, _ := pem.Decode([]byte(key.PrivateKey))
	if block == nil {
		return "", classed(inv.ClassCredential, "service account private_key is not PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return "", classed(inv.ClassCredential, "service account private_key is not PKCS#8")
	}
	rsaKey, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return "", classed(inv.ClassCredential, "service account private_key is not RSA")
	}
	endpoint := tokenEndpoint(tokenURL, key.TokenURI)

	hdr, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT"})
	claims, _ := json.Marshal(map[string]any{
		"iss": key.ClientEmail, "scope": scope, "aud": endpoint,
		"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
	})
	b64 := base64.RawURLEncoding
	signing := b64.EncodeToString(hdr) + "." + b64.EncodeToString(claims)
	digest := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, digest[:])
	if err != nil {
		return "", classed(inv.ClassCredential, "signing the assertion failed")
	}
	form := url.Values{
		"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
		"assertion":  {signing + "." + b64.EncodeToString(sig)},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", classed(inv.ClassCredential, "token endpoint is not a URL")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := hc.Do(req)
	if err != nil {
		return "", &inv.ClassedError{Class: classify(err, inv.ClassCredential), Err: err}
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		// The body of a refusal is not logged: it can name the account.
		return "", classed(inv.ClassCredential, "token endpoint answered HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", classed(inv.ClassCredential, "token response unreadable")
	}
	var tr struct {
		AccessToken string `json:"access_token"`
	}
	if json.Unmarshal(raw, &tr) != nil || tr.AccessToken == "" {
		return "", classed(inv.ClassCredential, "token endpoint returned no access_token")
	}
	return tr.AccessToken, nil
}
