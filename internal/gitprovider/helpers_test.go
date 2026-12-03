// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package gitprovider

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	inv "kryptkeeper/internal/cryptoinventory"
	"kryptkeeper/internal/egress"
)

const secretToken = "tok-SECRET-9f3a7c1d"

type route struct {
	status int
	file   string // under testdata/<provider>/
	body   string
	hdr    map[string]string
}

// fakeNet is the recording transport: it answers from fixtures, and fails
// the test on any method other than GET or any API path off the provider's
// list.
type fakeNet struct {
	t        *testing.T
	provider string
	apiHost  string
	prefix   string
	patterns []*regexp.Regexp
	routes   map[string]route // key: host + escaped path [+ "?page=N"]
	mu       sync.Mutex
	log      []string
	hdrs     map[string]http.Header
}

func newFake(t *testing.T, provider, apiHost, prefix string, patterns []string, routes map[string]route) *fakeNet {
	f := &fakeNet{t: t, provider: provider, apiHost: apiHost, prefix: prefix, routes: routes, hdrs: map[string]http.Header{}}
	for _, p := range patterns {
		f.patterns = append(f.patterns, regexp.MustCompile("^"+p+"$"))
	}
	return f
}

func (f *fakeNet) RoundTrip(req *http.Request) (*http.Response, error) {
	key := req.URL.Host + req.URL.EscapedPath()
	f.mu.Lock()
	f.log = append(f.log, req.Method+" "+key)
	f.hdrs[key] = req.Header.Clone()
	f.mu.Unlock()
	if req.Method != http.MethodGet {
		f.t.Errorf("non-GET request: %s %s", req.Method, key)
	}
	if req.URL.Host == f.apiHost {
		rel := strings.TrimPrefix(req.URL.EscapedPath(), f.prefix)
		ok := false
		for _, re := range f.patterns {
			ok = ok || re.MatchString(rel)
		}
		if !ok {
			f.t.Errorf("request to an unlisted path: %s", rel)
		}
	}
	rt, found := f.routes[key+"?page="+req.URL.Query().Get("page")]
	if !found {
		rt, found = f.routes[key]
	}
	if !found {
		f.t.Errorf("no fixture for %s", key)
		rt = route{status: 404, body: "{}"}
	}
	body := rt.body
	if rt.file != "" {
		b, err := os.ReadFile(filepath.Join("testdata", f.provider, rt.file))
		if err != nil {
			f.t.Fatal(err)
		}
		body = string(b)
	}
	h := http.Header{}
	for k, v := range rt.hdr {
		h.Set(k, v)
	}
	st := rt.status
	if st == 0 {
		st = 200
	}
	return &http.Response{StatusCode: st, Header: h, Body: io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)), Request: req}, nil
}

func (f *fakeNet) requested(key string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, l := range f.log {
		if l == "GET "+key {
			return true
		}
	}
	return false
}

func fakeClient(f *fakeNet) *http.Client {
	hc := egress.NewClient(egress.Policy{RequireHTTPS: true, MaxRedirects: 3})
	hc.Transport = f
	return hc
}

func gz(t *testing.T, s string) string {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write([]byte(s))
	_ = w.Close()
	return b.String()
}

func classOf(t *testing.T, err error) string {
	t.Helper()
	var ce *inv.ClassedError
	if !errors.As(err, &ce) {
		t.Fatalf("error is not a ClassedError: %v", err)
	}
	return ce.Class
}

func noSecret(t *testing.T, err error) {
	t.Helper()
	if err != nil && (strings.Contains(err.Error(), secretToken) || strings.Contains(err.Error(), "token=")) {
		t.Errorf("error leaks a secret: %q", err)
	}
}
