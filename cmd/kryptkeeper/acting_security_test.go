// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"kryptkeeper/internal/cryptoact"
	inv "kryptkeeper/internal/cryptoinventory"
)

// TestSecurityShippedActionTypesAreExactlyTwoClassA: the registry the daemon
// ships knows two action types, both class A. A new type (rotate_now, a class C
// delete) has to be added on purpose and breaks this test.
func TestSecurityShippedActionTypesAreExactlyTwoClassA(t *testing.T) {
	c := &actClients{}
	reg, err := c.registerProviders()
	if err != nil {
		t.Fatal(err)
	}
	got := reg.Types()
	want := map[string]bool{"crypto.key.enable_rotation": true, "crypto.default_encryption.set": true}
	if len(got) != len(want) {
		t.Fatalf("shipped types %v", got)
	}
	for _, typ := range got {
		if !want[typ] {
			t.Errorf("unexpected action type %q", typ)
		}
		a, err := reg.Get(typ)
		if err != nil || a.Class() != cryptoact.ClassA {
			t.Errorf("%s: class %v err %v", typ, a.Class(), err)
		}
	}
	for _, typ := range []string{"crypto.key.rotate_now", "crypto.key.delete", "crypto.key.disable", "crypto.key.schedule_deletion", ""} {
		if _, err := reg.Get(typ); err == nil {
			t.Errorf("%q is registered", typ)
		}
	}
}

// TestSecurityActionHTTPClientEgress: the client that carries provider
// credentials refuses loopback and the cloud metadata address unless a
// loopback endpoint was configured on the source, and even then never
// the metadata address.
func TestSecurityActionHTTPClientEgress(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits++ }))
	defer srv.Close()
	c := &actClients{}
	get := func(src inv.Source, url string) error {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
		resp, err := c.httpClient(src).Do(req)
		if resp != nil {
			resp.Body.Close()
		}
		return err
	}
	if err := get(inv.Source{}, srv.URL); err == nil || hits != 0 {
		t.Fatalf("a default source reached loopback: err=%v hits=%d", err, hits)
	}
	if err := get(inv.Source{}, "https://169.254.169.254/latest/meta-data/"); err == nil {
		t.Fatal("metadata address reachable with no custom endpoint")
	}
	if err := get(inv.Source{EndpointURL: srv.URL}, "http://169.254.169.254/latest/meta-data/"); err == nil {
		t.Fatal("metadata address reachable with a loopback custom endpoint")
	}
	if err := get(inv.Source{EndpointURL: srv.URL}, srv.URL); err != nil || hits != 1 {
		t.Fatalf("control: the configured loopback endpoint: err=%v hits=%d", err, hits)
	}
}
