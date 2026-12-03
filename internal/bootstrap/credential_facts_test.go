// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"kryptkeeper/internal/discovery/scanner"
)

const factsSecret = "FAKE-FACTS-SECRET-VALUE-5c1d"

func TestCredentialFactsCreateSetsSecretChangedAt(t *testing.T) {
	e := newExtEnv(t)
	ctx := context.Background()
	meta, err := e.store.Create(ctx, "cred-f1", "facts", CredentialTypeAPIToken, DefaultTenant, []byte(factsSecret))
	if err != nil {
		t.Fatal(err)
	}
	if meta.SecretChangedAt == "" || meta.SecretChangedApprox {
		t.Fatalf("create meta: %+v", meta)
	}
	got, err := e.store.Get(ctx, "cred-f1")
	if err != nil || got.SecretChangedAt != meta.SecretChangedAt || got.SecretChangedApprox || got.LastUsedAt != "" {
		t.Fatalf("get: %+v err %v", got, err)
	}
}

// A row that predates the column is backfilled from updated_at and stays
// approximate until its envelope next changes. The store has no update path
// today, so the "moves it" case is the approximate flag clearing on a
// recreate, which is how an envelope change reaches the table.
func TestCredentialFactsBackfilledRowIsApproximate(t *testing.T) {
	e := newExtEnv(t)
	ctx := context.Background()
	if _, err := e.store.Create(ctx, "cred-old", "old", CredentialTypeAPIToken, DefaultTenant, []byte(factsSecret)); err != nil {
		t.Fatal(err)
	}
	if _, err := e.db.Exec(`UPDATE outbound_credentials SET secret_changed_at = updated_at, secret_changed_approx = 1 WHERE id = 'cred-old'`); err != nil {
		t.Fatal(err)
	}
	got, _ := e.store.Get(ctx, "cred-old")
	if !got.SecretChangedApprox || got.SecretChangedAt == "" {
		t.Fatalf("backfilled row: %+v", got)
	}
	if err := e.store.Delete(ctx, "cred-old"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.Create(ctx, "cred-old", "old", CredentialTypeAPIToken, DefaultTenant, []byte(factsSecret+"-2")); err != nil {
		t.Fatal(err)
	}
	if got, _ = e.store.Get(ctx, "cred-old"); got.SecretChangedApprox {
		t.Fatalf("a new envelope must clear approximate: %+v", got)
	}
}

func TestCredentialFactsResolveWritesLastUsedHourly(t *testing.T) {
	e := newExtEnv(t)
	ctx := context.Background()
	if _, err := e.store.Create(ctx, "cred-use", "use", CredentialTypeAPIToken, DefaultTenant, []byte(factsSecret)); err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 12, 2, 9, 0, 0, 0, time.UTC)
	now := base
	e.store.usage.now = func() time.Time { return now }

	// Count writes through a trigger-free probe: the stored value changes only
	// when a write happens.
	lastUsed := func() string {
		var s string
		if err := e.db.QueryRow(`SELECT COALESCE(last_used_at, '') FROM outbound_credentials WHERE id = 'cred-use'`).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	resolve := func() {
		t.Helper()
		if _, err := e.store.Resolve(ctx, "cred-use"); err != nil {
			t.Fatal(err)
		}
	}
	resolve()
	if got := lastUsed(); got != base.Format(time.RFC3339) {
		t.Fatalf("first resolve stored %q", got)
	}
	now = base.Add(59 * time.Minute)
	resolve()
	if got := lastUsed(); got != base.Format(time.RFC3339) {
		t.Fatalf("resolve inside the hour wrote %q", got)
	}
	now = base.Add(61 * time.Minute)
	resolve()
	if got := lastUsed(); got != base.Add(61*time.Minute).Format(time.RFC3339) {
		t.Fatalf("resolve after the hour stored %q", got)
	}

	// A fresh store (restart) trusts the stored value instead of rewriting.
	fresh := &sqliteOutboundCredentialStore{db: e.db, passphrase: e.store.passphrase}
	fresh.usage.now = func() time.Time { return base.Add(70 * time.Minute) }
	if _, err := fresh.Resolve(ctx, "cred-use"); err != nil {
		t.Fatal(err)
	}
	if got := lastUsed(); got != base.Add(61*time.Minute).Format(time.RFC3339) {
		t.Fatalf("restart rewrote a fresh value: %q", got)
	}
}

func TestCredentialFactsLastUsedWriteFailureDoesNotFailResolve(t *testing.T) {
	e := newExtEnv(t)
	ctx := context.Background()
	if _, err := e.store.Create(ctx, "cred-ro", "ro", CredentialTypeAPIToken, DefaultTenant, []byte(factsSecret)); err != nil {
		t.Fatal(err)
	}
	if _, err := e.db.Exec(`CREATE TRIGGER no_use BEFORE UPDATE OF last_used_at ON outbound_credentials BEGIN SELECT RAISE(ABORT, 'read only'); END`); err != nil {
		t.Fatal(err)
	}
	got, err := e.store.Resolve(ctx, "cred-ro")
	if err != nil || string(got) != factsSecret {
		t.Fatalf("resolve = %q, %v", got, err)
	}
}

func TestCredentialFactsListCarriesNoSecret(t *testing.T) {
	e := newExtEnv(t)
	ctx := context.Background()
	if _, err := e.store.Create(ctx, "cred-j", "json", CredentialTypeAPIToken, DefaultTenant, []byte(factsSecret)); err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.Resolve(ctx, "cred-j"); err != nil {
		t.Fatal(err)
	}
	var envelope string
	if err := e.db.QueryRow(`SELECT envelope FROM outbound_credentials WHERE id = 'cred-j'`).Scan(&envelope); err != nil || envelope == "" {
		t.Fatalf("envelope %q err %v", envelope, err)
	}
	metas, err := e.store.List(ctx)
	if err != nil || len(metas) == 0 {
		t.Fatalf("list: %v", err)
	}
	raw, _ := json.Marshal(metas)
	for _, banned := range []string{factsSecret, envelope, `"envelope"`} {
		if strings.Contains(string(raw), banned) {
			t.Fatalf("list JSON carries %q: %s", banned, raw)
		}
	}
	if !strings.Contains(string(raw), `"secret_changed_at"`) || !strings.Contains(string(raw), `"last_used_at"`) {
		t.Fatalf("facts missing from list JSON: %s", raw)
	}
}

func TestVaultSecretChangedAtReadsMetadataOnly(t *testing.T) {
	var mu sync.Mutex
	var paths []string
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		if strings.Contains(r.URL.Path, "/data/") {
			http.Error(w, "the data endpoint must not be read", http.StatusTeapot)
			return
		}
		if r.URL.Path != "/v1/secret/metadata/ssh/web1" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"data":{"current_version":3,"updated_time":"2026-11-20T08:30:00.123456Z","versions":{
			"2":{"created_time":"2026-09-01T00:00:00Z"},"3":{"created_time":"2026-11-20T08:30:00Z"}}}}`))
	}))
	defer ts.Close()

	e := newExtEnv(t)
	e.store.external().vaultClient = func(CredentialSourceConfig) (*http.Client, error) { return ts.Client(), nil }
	src := e.source(DefaultTenant, `{"token":"`+fakeKVToken+`"}`, func(c *CredentialSourceConfig) { c.BaseURL = ts.URL })
	r := e.store.external()

	row := func(ref map[string]string) externalRow {
		return externalRow{ID: "c", Type: CredentialTypeSSHKey, Tenant: DefaultTenant, SourceID: src.ID, Ref: ExternalReference{Reference: ref}}
	}
	got, err := r.secretChangedAt(context.Background(), row(map[string]string{"path": "ssh/web1"}))
	if err != nil || got != "2026-11-20T08:30:00Z" {
		t.Fatalf("current version: %q, %v", got, err)
	}
	got, err = r.secretChangedAt(context.Background(), row(map[string]string{"path": "ssh/web1", "version": "2"}))
	if err != nil || got != "2026-09-01T00:00:00Z" {
		t.Fatalf("pinned version: %q, %v", got, err)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, p := range paths {
		if strings.Contains(p, "/data/") {
			t.Fatalf("data endpoint requested: %v", paths)
		}
	}
	if len(paths) == 0 {
		t.Fatal("no request reached the vault")
	}
}

func TestScanRecordsPrivilegeClassOnTarget(t *testing.T) {
	e := newExtEnv(t)
	ctx := context.Background()
	ts := &sqliteManagedTargetStore{db: e.db}
	if _, err := ts.Create(ctx, ManagedTarget{ID: "t-class", Name: "t", Host: "h.example", DiscoveryMode: "network", InstallMode: "ssh", RenewalMethod: "manual"}); err != nil {
		t.Fatal(err)
	}
	recordTargetScanState(ctx, e.db, false, &scanner.HostObservations{TargetID: "t-class", PrivilegeMode: "nopasswd", PrivilegeClass: "sudo_broad"})
	var class, checked string
	if err := e.db.QueryRow(`SELECT COALESCE(last_privilege_class,''), COALESCE(last_privilege_checked_at,'') FROM managed_targets WHERE id = 't-class'`).Scan(&class, &checked); err != nil {
		t.Fatal(err)
	}
	if class != "sudo_broad" || checked == "" {
		t.Fatalf("class %q checked %q", class, checked)
	}
	// A scan whose probe did not run keeps the earlier observation.
	recordTargetScanState(ctx, e.db, false, &scanner.HostObservations{TargetID: "t-class", PrivilegeMode: "none"})
	_ = e.db.QueryRow(`SELECT last_privilege_class FROM managed_targets WHERE id = 't-class'`).Scan(&class)
	if class != "sudo_broad" {
		t.Fatalf("class overwritten: %q", class)
	}
}

func TestWinRMScanRecordsPrivilegeClassWithoutMode(t *testing.T) {
	e := newExtEnv(t)
	ctx := context.Background()
	ts := &sqliteManagedTargetStore{db: e.db}
	if _, err := ts.Create(ctx, ManagedTarget{ID: "t-win", Name: "w", Host: "w.example", DiscoveryMode: "winrm", InstallMode: "iis", RenewalMethod: "manual"}); err != nil {
		t.Fatal(err)
	}
	recordTargetScanState(ctx, e.db, false, &scanner.HostObservations{TargetID: "t-win", PrivilegeClass: "limited"})
	var class string
	if err := e.db.QueryRow(`SELECT COALESCE(last_privilege_class,'') FROM managed_targets WHERE id = 't-win'`).Scan(&class); err != nil {
		t.Fatal(err)
	}
	if class != "limited" {
		t.Fatalf("class %q", class)
	}
}
