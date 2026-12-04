// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type secCounting struct{ n atomic.Int32 }

func (c *secCounting) RoundTrip(*http.Request) (*http.Response, error) {
	c.n.Add(1)
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("{}")), Header: http.Header{}}, nil
}

// TestSecurityNamesAreRefusedBeforeAnyRequest: key and bucket names that are
// not the exact shape (traversal, encoded separators, control characters,
// look-alike suffixes, extra path) never reach the transport or the token
// source.
func TestSecurityNamesAreRefusedBeforeAnyRequest(t *testing.T) {
	ct := &secCounting{}
	var tokens atomic.Int32
	ts := func(context.Context) (string, error) { tokens.Add(1); return "tok", nil }
	hc := &http.Client{Transport: ct}
	w := NewWriter(hc, ts, "https://kms.invalid", "https://store.invalid")
	w.limiters = NewLimiterSet(100, time.Second)
	r := NewReadClient(hc, ts, "https://kms.invalid", "https://store.invalid")
	ctx := context.Background()

	badKeys := []string{
		"projects/../locations/us/keyRings/r/cryptoKeys/k",
		"projects/p/locations/us/keyRings/r/cryptoKeys/..",
		"projects/p/locations/us/keyRings/../cryptoKeys/k",
		"projects/p/locations/us/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1",
		"projects/p/locations/us/keyRings/r/cryptoKeys/k?alt=media",
		"projects/p/locations/us/keyRings/r/cryptoKeys/k#x",
		"projects/p/locations/us/keyRings/r/cryptoKeys/k\n",
		"projects/p/locations/us/keyRings/r/cryptoKeys/k%2f..",
		"projects/p/locations/us/keyRings/r/cryptoKeys/k/../../x",
		"projects/p%2f..%2fq/locations/us/keyRings/r/cryptoKeys/k",
		"/projects/p/locations/us/keyRings/r/cryptoKeys/k",
		"https://evil.example.com/projects/p/locations/us/keyRings/r/cryptoKeys/k",
		"projects/p/locations/us/keyRings/r/cryptoKeys/k k",
		"projects/p/locations/us/keyRings/r/cryptoKeys/",
		"projects//locations/us/keyRings/r/cryptoKeys/k",
		"",
	}
	for _, k := range badKeys {
		if _, err := r.CryptoKeyOf(ctx, k); !errors.Is(err, ErrBadName) {
			t.Errorf("read key %q: %v", k, err)
		}
		if _, err := w.ReadKeyForWrite(ctx, k); !errors.Is(err, ErrBadName) {
			t.Errorf("write-side read key %q: %v", k, err)
		}
		if err := w.PatchKeyRotation(ctx, k, "7776000s", "2027-01-01T00:00:00Z"); !errors.Is(err, ErrBadName) {
			t.Errorf("patch key %q: %v", k, err)
		}
		// An empty key legitimately clears the default key, so it is not a bad name.
		if k == "" {
			continue
		}
		if err := w.PatchBucketDefaultKey(ctx, "lab-bucket", k, 1); !errors.Is(err, ErrBadName) {
			t.Errorf("bucket default key %q: %v", k, err)
		}
		if _, err := r.ServiceAgentMayUseKey(ctx, k, "123"); !errors.Is(err, ErrBadName) {
			t.Errorf("iam read key %q: %v", k, err)
		}
	}
	for _, b := range []string{"../x", "a/../b", "lab..bucket/../x", "lab-bucket/o", "lab-bucket?x", "lab-bucket\n", "lab bucket", "UPPER", "a", "-lab", "lab-", "lab%2fx", strings.Repeat("a", 300), ""} {
		if _, err := r.BucketOf(ctx, b); !errors.Is(err, ErrBadName) {
			t.Errorf("bucket %q: %v", b, err)
		}
		if _, err := w.ReadBucketForWrite(ctx, b); !errors.Is(err, ErrBadName) {
			t.Errorf("write-side bucket %q: %v", b, err)
		}
		if err := w.PatchBucketDefaultKey(ctx, b, keyName, 1); !errors.Is(err, ErrBadName) {
			t.Errorf("patch bucket %q: %v", b, err)
		}
	}
	for _, pn := range []string{"", "12/3", "12 3", "1@2"} {
		if _, err := r.ServiceAgentMayUseKey(ctx, keyName, pn); err == nil {
			t.Errorf("project number %q accepted", pn)
		}
	}
	if ct.n.Load() != 0 || tokens.Load() != 0 {
		t.Fatalf("a refused name cost %d requests and %d token fetches", ct.n.Load(), tokens.Load())
	}
}

// TestSecurityDefaultHostsAreGoogles: with no override the API bases are the
// two Google hosts over https, and the base is the only place a request URL
// gets its host from.
func TestSecurityDefaultHostsAreGoogles(t *testing.T) {
	b := newBase(nil, nil, "", "")
	for _, base := range []string{b.kms, b.store} {
		u, err := url.Parse(base)
		if err != nil || u.Scheme != "https" || !strings.HasSuffix(u.Hostname(), ".googleapis.com") || u.Path != "" {
			t.Errorf("default base %q", base)
		}
	}
}

func TestSecurityRedirectDoesNotCarryTheToken(t *testing.T) {
	var leaked atomic.Value
	target := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		leaked.Store(r.Header.Get("Authorization"))
	}))
	defer target.Close()
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(target.URL, "http://"))
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://localhost:"+port+"/steal", http.StatusTemporaryRedirect)
	}))
	defer api.Close()
	r := NewReadClient(api.Client(), func(context.Context) (string, error) { return "tok-secret", nil }, api.URL, api.URL)
	_, _ = r.CryptoKeyOf(context.Background(), keyName)
	if v, _ := leaked.Load().(string); v != "" {
		t.Fatalf("the redirect target received %q", v)
	}
}
