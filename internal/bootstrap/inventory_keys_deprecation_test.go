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

// keyInventoryGoneMux mounts only the removed route.
func keyInventoryGoneMux() *http.ServeMux {
	mux := http.NewServeMux()
	registerKeyInventoryHandler(mux, nil)
	return mux
}

func TestKeyInventoryRouteIsGone(t *testing.T) {
	withKeyUseStore(t, newTestKeyUseStore(t))
	for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodHead} {
		rec := httptest.NewRecorder()
		keyInventoryGoneMux().ServeHTTP(rec, httptest.NewRequest(method, "/api/v1/inventory/keys", nil))
		if rec.Code != http.StatusGone {
			t.Fatalf("%s: status %d: %s", method, rec.Code, rec.Body.String())
		}
		h := rec.Header()
		if got := h.Get("Deprecation"); got != "@1796256000" {
			t.Errorf("Deprecation = %q", got)
		}
		if got := h.Get("Sunset"); got != "" {
			t.Errorf("Sunset = %q, want none", got)
		}
		if got := h.Get("Link"); got != `</api/v1/crypto/assets?kind=key>; rel="successor-version"` {
			t.Errorf("Link = %q", got)
		}
	}
	rec := httptest.NewRecorder()
	keyInventoryGoneMux().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/inventory/keys", nil))
	body := rec.Body.String()
	if !strings.Contains(body, "/api/v1/crypto/assets?kind=key") || strings.Contains(body, `"keys"`) {
		t.Errorf("body: %s", body)
	}
}

// The 1.2 shape is gone and nothing counts calls any more: a call to the
// removed route writes no row.
func TestKeyInventoryGoneWritesNoCounter(t *testing.T) {
	store := newTestKeyUseStore(t)
	withKeyUseStore(t, store)
	rec := httptest.NewRecorder()
	req := authedReq(http.MethodGet, "/api/v1/inventory/keys", nil)
	keyInventoryGoneMux().ServeHTTP(rec, req)
	if rec.Code != http.StatusGone {
		t.Fatalf("status %d", rec.Code)
	}
	got, err := store.CountsByKeySince(context.Background(), "", time.Now().Add(-24*time.Hour))
	if err != nil || len(got) != 0 {
		t.Fatalf("counter written: %v %v", got, err)
	}
}

// seedKeyUse writes a counter row the way 1.7 to 1.9 hubs did, so the
// readiness report still reads upgraded databases.
func seedKeyUse(t *testing.T, s *dbKeyInventoryUseStore, tenant, keyID, day string, calls int) {
	t.Helper()
	if _, err := s.db.Exec(`INSERT INTO key_inventory_route_calls (tenant, api_key_id, day, calls) VALUES (?, ?, ?, ?)`,
		tenant, keyID, day, calls); err != nil {
		t.Fatal(err)
	}
}

func TestKeyInventoryUseStoreStillReadsOldCounts(t *testing.T) {
	s := newTestKeyUseStore(t)
	ctx := context.Background()
	seedKeyUse(t, s, "t1", "key-1", "2026-12-01", 2)
	seedKeyUse(t, s, "t1", "key-1", "2026-12-03", 1)
	seedKeyUse(t, s, "t2", "key-2", "2026-12-03", 1)
	got, err := s.CountsByKeySince(ctx, "t1", time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC))
	if err != nil || len(got) != 1 || got[0].KeyID != "key-1" || got[0].Calls != 1 || got[0].LastDay != "2026-12-03" {
		t.Fatalf("t1 counts = %+v %v", got, err)
	}
	all, _ := s.CountsByKeySince(ctx, "t1", time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC))
	if len(all) != 1 || all[0].Calls != 3 {
		t.Fatalf("t1 all = %+v", all)
	}
	if other, _ := s.CountsByKeySince(ctx, "t2", time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)); len(other) != 1 || other[0].KeyID != "key-2" {
		t.Fatalf("t2 counts = %+v", other)
	}
}
