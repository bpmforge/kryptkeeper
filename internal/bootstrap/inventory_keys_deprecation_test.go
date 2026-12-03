// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func newTestKeyUseStore(t *testing.T) *dbKeyInventoryUseStore {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "use.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	s := &dbKeyInventoryUseStore{db: db, ph: sqlitePlaceholder}
	if err := s.EnsureSchema(context.Background()); err != nil {
		t.Fatalf("schema: %v", err)
	}
	return s
}

func withKeyUseStore(t *testing.T, s KeyInventoryUseStore) {
	t.Helper()
	keyInventoryUsage.mu.Lock()
	prevStore, prevTried := keyInventoryUsage.store, keyInventoryUsage.tried
	keyInventoryUsage.store, keyInventoryUsage.tried = s, true
	keyInventoryUsage.mu.Unlock()
	t.Cleanup(func() {
		keyInventoryUsage.mu.Lock()
		keyInventoryUsage.store, keyInventoryUsage.tried = prevStore, prevTried
		keyInventoryUsage.mu.Unlock()
	})
}

func TestKeyInventoryDeprecationHeaders(t *testing.T) {
	withKeySources(t)
	withKeyUseStore(t, newTestKeyUseStore(t))
	rec := httptest.NewRecorder()
	keyInventoryMux(t).ServeHTTP(rec, authedReq(http.MethodGet, "/api/v1/inventory/keys", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	h := rec.Header()
	if got := h.Get("Deprecation"); got != "@1796256000" {
		t.Errorf("Deprecation = %q", got)
	}
	sunset, err := time.Parse(http.TimeFormat, h.Get("Sunset"))
	if err != nil {
		t.Fatalf("Sunset not an HTTP-date: %v", err)
	}
	if sunset.Before(time.Unix(keyInventoryDeprecatedAt, 0).Add(90 * 24 * time.Hour)) {
		t.Errorf("sunset %v is less than 90 days after deprecation", sunset)
	}
	if got := h.Get("Link"); got != `</api/v1/crypto/assets?kind=key>; rel="successor-version"` {
		t.Errorf("Link = %q", got)
	}
	if !strings.Contains(rec.Body.String(), `"data"`) {
		t.Errorf("body changed: %s", rec.Body.String())
	}
}

func TestKeyInventoryRouteCountsAPIKeyOnly(t *testing.T) {
	store := newTestKeyUseStore(t)
	withKeyUseStore(t, store)
	ctx := context.Background()
	now := time.Now()

	// A bootstrap-token (non API key) caller is served but not counted.
	withKeySources(t)
	rec := httptest.NewRecorder()
	keyInventoryMux(t).ServeHTTP(rec, authedReq(http.MethodGet, "/api/v1/inventory/keys", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	got, err := store.CountsByKeySince(ctx, "", now.Add(-24*time.Hour))
	if err != nil || len(got) != 0 {
		t.Fatalf("session caller counted: %v %v", got, err)
	}

	pd := AuthPrincipal{AuthType: AuthTypeAPIKey, Kid: "key-1", Tenant: "t1"}
	recordKeyInventoryUse(ctx, pd, now)
	recordKeyInventoryUse(ctx, pd, now)
	recordKeyInventoryUse(ctx, AuthPrincipal{AuthType: AuthTypeAPIKey, Kid: "key-2", Tenant: "t2"}, now)
	recordKeyInventoryUse(ctx, AuthPrincipal{AuthType: AuthTypeAPIKey, Tenant: "t1"}, now) // no kid

	got, err = store.CountsByKeySince(ctx, "t1", now.Add(-24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].KeyID != "key-1" || got[0].Calls != 2 {
		t.Fatalf("t1 counts = %+v", got)
	}
	if other, _ := store.CountsByKeySince(ctx, "t2", now.Add(-24*time.Hour)); len(other) != 1 || other[0].KeyID != "key-2" {
		t.Fatalf("t2 counts = %+v", other)
	}
}

func TestKeyInventoryUseStoreDaysAndPrune(t *testing.T) {
	s := newTestKeyUseStore(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	old := now.Add(-100 * 24 * time.Hour)
	if err := s.Record(ctx, "t", "k", old); err != nil {
		t.Fatal(err)
	}
	if err := s.Record(ctx, "t", "k", now.Add(-48*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := s.Record(ctx, "t", "k", now); err != nil { // prunes the 100-day-old row
		t.Fatal(err)
	}
	all, err := s.CountsByKeySince(ctx, "t", old.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 1 || all[0].Calls != 2 || all[0].LastDay != "2026-12-03" {
		t.Fatalf("after prune = %+v", all)
	}
	recent, _ := s.CountsByKeySince(ctx, "t", now)
	if len(recent) != 1 || recent[0].Calls != 1 {
		t.Fatalf("since today = %+v", recent)
	}
}
