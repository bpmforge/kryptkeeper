// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package azure

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// secCounting is a transport that records every request instead of sending it.
type secCounting struct{ n atomic.Int32 }

func (c *secCounting) RoundTrip(*http.Request) (*http.Response, error) {
	c.n.Add(1)
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("{}")), Header: http.Header{}}, nil
}

// TestSecurityKeyIDRefusals: a key id that does not name a key of a vault host
// is refused before any request is made, so the bearer token cannot be sent
// to a look-alike host, a host hidden in userinfo, or a path that is not one
// key.
func TestSecurityKeyIDRefusals(t *testing.T) {
	ct := &secCounting{}
	hc := &http.Client{Transport: ct}
	var tokenCalls atomic.Int32
	ts := func(context.Context) (string, error) { tokenCalls.Add(1); return "tok", nil }
	w, r := NewWriter(hc, ts), NewReadClient(hc, ts)
	for _, id := range []string{
		"https://lab.vault.azure.net@evil.example.com/keys/k",
		"https://evil.example.com#.vault.azure.net/keys/k",
		"https://evil.example.com?.vault.azure.net/keys/k",
		"https://evil.example.com\\@lab.vault.azure.net/keys/k",
		"https://lab.vault.azure.net.evil.example.com/keys/k",
		"https://labvault.azure.net/keys/k",
		"https://vault.azure.net/keys/k",
		"https://lab.vault.azure.net./keys/k",
		"https://lab.vault.azure.net․evil.example.com/keys/k",
		"https://LAB.VAULT.AZURE.NET.evil.example.com/keys/k",
		"https://127.0.0.1/keys/k",
		"https://[::1]/keys/k",
		"https://169.254.169.254/keys/k",
		"http://lab.vault.azure.net/keys/k",
		"ftp://lab.vault.azure.net/keys/k",
		"//lab.vault.azure.net/keys/k",
		"lab.vault.azure.net/keys/k",
		"https://lab.vault.azure.net/keys",
		"https://lab.vault.azure.net/keys/",
		"https://lab.vault.azure.net/secrets/k",
		"https://lab.vault.azure.net/keys/k/versions/1",
		"https://lab.vault.azure.net/keys/k/rotationpolicy",
		"https://lab.vault.azure.net/keys/k?x=1",
		"https://lab.vault.azure.net/keys/k#frag",
		"https://lab.vault.azure.net/keys/..",
		"https://lab.vault.azure.net/keys/.",
		"https://lab.vault.azure.net/keys/%2e%2e",
		"https://lab.vault.azure.net/keys/a%2fb",
		"https://lab.vault.azure.net/keys/a%00b",
		"https://lab.vault.azure.net/keys/a%0ab",
		"https://lab.vault.azure.net/keys/a b",
		"https://lab.vault.azure.net/keys/" + strings.Repeat("a", 200),
		"https://lab.vault.azure.net/keys/a\nHost: evil",
		"",
	} {
		if _, err := w.CurrentRotationPolicy(context.Background(), id); !errors.Is(err, ErrBadKeyID) {
			t.Errorf("writer read %q: %v", id, err)
		}
		if err := w.ReplaceRotationPolicy(context.Background(), id, RotationPolicy{}); !errors.Is(err, ErrBadKeyID) {
			t.Errorf("writer put %q: %v", id, err)
		}
		if _, err := r.RotationPolicyOf(context.Background(), id); !errors.Is(err, ErrBadKeyID) {
			t.Errorf("reader %q: %v", id, err)
		}
		if _, err := r.KeyCreatedAt(context.Background(), id); !errors.Is(err, ErrBadKeyID) {
			t.Errorf("reader created %q: %v", id, err)
		}
	}
	if ct.n.Load() != 0 || tokenCalls.Load() != 0 {
		t.Fatalf("a refused id still cost %d requests and %d token fetches", ct.n.Load(), tokenCalls.Load())
	}
	// Control: a good id does reach the transport.
	if _, err := r.RotationPolicyOf(context.Background(), "https://lab.vault.azure.net/keys/payments-1"); err != nil || ct.n.Load() != 1 {
		t.Fatalf("control: %v requests %d", err, ct.n.Load())
	}
}

// TestSecurityRedirectDoesNotCarryTheToken: a vault that answers with a
// redirect to another host does not get the bearer token sent along.
func TestSecurityRedirectDoesNotCarryTheToken(t *testing.T) {
	var leaked atomic.Value
	target := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		leaked.Store(r.Header.Get("Authorization"))
	}))
	defer target.Close()
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(target.URL, "http://"))
	vault := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://localhost:"+port+"/steal", http.StatusTemporaryRedirect)
	}))
	defer vault.Close()
	ts := func(context.Context) (string, error) { return "tok-secret", nil }
	w := NewWriter(vault.Client(), ts)
	w.allowHTTP, w.allowHost = true, func(string) bool { return true }
	_, _ = w.CurrentRotationPolicy(context.Background(), vault.URL+"/keys/payments")
	if v, _ := leaked.Load().(string); v != "" {
		t.Fatalf("the redirect target received %q", v)
	}
}
