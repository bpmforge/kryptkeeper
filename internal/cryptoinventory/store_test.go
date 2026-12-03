// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package cryptoinventory

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"

	kkdb "kryptkeeper/internal/db"
)

// forEachEngine runs a store test on SQLite and, when a disposable Postgres is
// configured, on Postgres, both built from the real migrations.
func forEachEngine(t *testing.T, test func(t *testing.T, s *Store)) {
	t.Helper()
	t.Run("sqlite", func(t *testing.T) {
		db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "crypto.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		migrate(t, db, "sqlite")
		test(t, NewStore(db, false))
	})
	t.Run("postgres", func(t *testing.T) {
		db := freshPostgres(t)
		migrate(t, db, "postgres")
		test(t, NewStore(db, true))
	})
}

func migrate(t *testing.T, db *sql.DB, engine string) {
	t.Helper()
	if err := kkdb.RunMigrations(db, engine); err != nil {
		t.Fatalf("migrate %s: %v", engine, err)
	}
}

func freshPostgres(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("KRYPTKEEPER_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("KRYPTKEEPER_TEST_POSTGRES_DSN not set — skipping live Postgres integration test")
	}
	u, err := url.Parse(dsn)
	if err != nil || !strings.Contains(strings.ToLower(u.Path), "test") {
		t.Fatalf("refusing to reset a database whose name lacks \"test\"")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Exec(`DROP SCHEMA IF EXISTS public CASCADE; CREATE SCHEMA public;`); err != nil {
		t.Fatalf("reset postgres schema: %v", err)
	}
	return db
}

func boolPtr(b bool) *bool { return &b }

func sample() Result {
	days := 365
	return Result{
		Assets: []Asset{
			{Kind: KindKey, NativeID: "arn:key/1", Name: "alias/app", Subtype: "aws-kms-key", Algorithm: "SYMMETRIC_DEFAULT",
				StrengthBits: 256, Custody: CustodyCustomerManaged, State: "Enabled", RotationEnabled: boolPtr(true),
				RotationDays: &days, PQCReadiness: "quantum_safe",
				Attributes: Attributes{"grant_count": 2, "policy_allows_any_principal": false, "aliases": []string{"alias/app"}}},
			{Kind: KindResource, NativeID: "arn:s3:::logs", Name: "logs", Subtype: "s3-bucket", Encryption: EncryptionKMS},
		},
		Links: []Link{{From: KeyEnd("arn:key/1"), Relation: RelProtects, To: Endpoint{Kind: KindResource, NativeID: "arn:s3:::logs"}}},
	}
}

var t0 = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func apply(t *testing.T, s *Store, tenant string, r Result, at time.Time) Stats {
	t.Helper()
	stats, err := s.Apply(context.Background(), Refresh{Tenant: tenant, SourceID: "src-1", Result: r, At: at})
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	return stats
}

func list(t *testing.T, s *Store, f Filter) []Asset {
	t.Helper()
	out, err := s.List(context.Background(), f)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	return out
}

func relations(t *testing.T, s *Store, scope Scope, id string) []Relation {
	t.Helper()
	out, err := s.Relations(context.Background(), scope, id)
	if err != nil {
		t.Fatalf("relations: %v", err)
	}
	return out
}

func byNative(assets []Asset) map[string]Asset {
	out := map[string]Asset{}
	for _, a := range assets {
		out[a.NativeID] = a
	}
	return out
}

func TestApplyRerunAddsNothing(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *Store) {
		first := apply(t, s, "", sample(), t0)
		if first.Added != 2 || first.Relations != 1 {
			t.Fatalf("first run: %+v", first)
		}
		before := byNative(list(t, s, Filter{}))
		second := apply(t, s, "", sample(), t0.Add(time.Hour))
		if second.Added != 0 || second.Retired != 0 || second.RelationsRetired != 0 {
			t.Fatalf("rerun changed the inventory: %+v", second)
		}
		after := byNative(list(t, s, Filter{}))
		if len(after) != 2 || len(relations(t, s, Scope{}, "")) != 1 {
			t.Fatalf("rerun left %d assets", len(after))
		}
		k, was := after["arn:key/1"], before["arn:key/1"]
		if k.ID != was.ID || k.FirstSeenAt != was.FirstSeenAt || k.LastSeenAt <= was.LastSeenAt {
			t.Fatalf("identity not kept: was %+v now %+v", was, k)
		}
		if k.RotationEnabled == nil || !*k.RotationEnabled || k.RotationDays == nil || *k.RotationDays != 365 {
			t.Fatalf("rotation facts lost: %+v", k)
		}
		if k.Attributes["policy_allows_any_principal"] != false || k.StrengthBits != 256 {
			t.Fatalf("facts lost: %+v", k)
		}
		if b := after["arn:s3:::logs"]; b.RotationEnabled != nil || b.RotationDays != nil || b.PQCReadiness != "unknown" {
			t.Fatalf("not-applicable rotation must stay null: %+v", b)
		}
	})
}

func TestApplyRetiresOnlyAfterACompleteRun(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *Store) {
		apply(t, s, "", sample(), t0)

		partial := Result{Assets: sample().Assets[:1], ServiceErrors: []ServiceError{{Service: "s3", Class: "access_denied"}}}
		if got := apply(t, s, "", partial, t0.Add(time.Hour)); !got.Partial || got.Retired != 0 || got.RelationsRetired != 0 {
			t.Fatalf("partial run retired: %+v", got)
		}
		if len(list(t, s, Filter{})) != 2 || len(relations(t, s, Scope{}, "")) != 1 {
			t.Fatal("partial run removed rows")
		}

		complete := Result{Assets: sample().Assets[:1]}
		if got := apply(t, s, "", complete, t0.Add(2*time.Hour)); got.Retired != 1 || got.RelationsRetired != 1 {
			t.Fatalf("complete run: %+v", got)
		}
		all := byNative(list(t, s, Filter{IncludeRetired: true}))
		gone := all["arn:s3:::logs"]
		if gone.CurrentlyActive || gone.RemovedAt == "" || len(list(t, s, Filter{})) != 1 {
			t.Fatalf("not retired: %+v", gone)
		}

		apply(t, s, "", sample(), t0.Add(3*time.Hour))
		back := byNative(list(t, s, Filter{}))["arn:s3:::logs"]
		if back.ID != gone.ID || back.FirstSeenAt != gone.FirstSeenAt || back.RemovedAt != "" {
			t.Fatalf("reappearing asset must reactivate: %+v", back)
		}
	})
}

func TestApplyStaysInsideTenantAndSource(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *Store) {
		apply(t, s, "acme", sample(), t0)
		apply(t, s, "globex", sample(), t0)
		other := Refresh{Tenant: "acme", SourceID: "src-2", Result: sample(), At: t0}
		if _, err := s.Apply(context.Background(), other); err != nil {
			t.Fatal(err)
		}

		if got := apply(t, s, "acme", Result{}, t0.Add(time.Hour)); got.Retired != 2 || got.RelationsRetired != 1 {
			t.Fatalf("empty complete run: %+v", got)
		}
		if n := len(list(t, s, Filter{Scope: Scope{Tenant: "globex"}})); n != 2 {
			t.Fatalf("another tenant lost rows: %d", n)
		}
		if n := len(list(t, s, Filter{Scope: Scope{Tenant: "acme"}, SourceID: "src-2"})); n != 2 {
			t.Fatalf("another source lost rows: %d", n)
		}
		if n := len(list(t, s, Filter{Scope: Scope{All: true}})); n != 4 {
			t.Fatalf("all-tenant list: %d", n)
		}
		if n := len(list(t, s, Filter{})); n != 0 {
			t.Fatalf("zero scope must mean the default tenant only: %d", n)
		}

		theirs := list(t, s, Filter{Scope: Scope{Tenant: "globex"}})[0]
		if _, err := s.Get(context.Background(), Scope{Tenant: "acme"}, theirs.ID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("cross-tenant get: %v", err)
		}
		if n := len(relations(t, s, Scope{Tenant: "acme"}, theirs.ID)); n != 0 {
			t.Fatalf("cross-tenant relations: %d", n)
		}

		if err := s.DeleteInventory(context.Background(), "acme", "src-2"); err != nil {
			t.Fatal(err)
		}
		if n := len(list(t, s, Filter{Scope: Scope{All: true}, SourceID: "src-2"})); n != 0 {
			t.Fatalf("source not deleted: %d", n)
		}
		if n := len(relations(t, s, Scope{Tenant: "globex"}, "")); n != 1 {
			t.Fatalf("delete crossed tenants: %d relations", n)
		}
	})
}

func TestApplyPlaceholderForAKeyNotListed(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *Store) {
		r := sample()
		onlyResource := Result{Assets: r.Assets[1:], Links: r.Links}
		if got := apply(t, s, "", onlyResource, t0); got.Placeholders != 1 {
			t.Fatalf("placeholders: %+v", got)
		}
		key := byNative(list(t, s, Filter{Kind: KindKey}))["arn:key/1"]
		if key.State != StateNotVisible || len(relations(t, s, Scope{}, key.ID)) != 1 {
			t.Fatalf("placeholder: %+v", key)
		}

		// The key becomes visible: same row, real facts.
		apply(t, s, "", sample(), t0.Add(time.Hour))
		real := byNative(list(t, s, Filter{Kind: KindKey}))["arn:key/1"]
		if real.ID != key.ID || real.State != "Enabled" {
			t.Fatalf("placeholder not upgraded: %+v", real)
		}

		// A partial run that could not list the key keeps its facts.
		blind := onlyResource
		blind.ServiceErrors = []ServiceError{{Service: "kms", Class: "access_denied"}}
		apply(t, s, "", blind, t0.Add(2*time.Hour))
		if k := byNative(list(t, s, Filter{Kind: KindKey}))["arn:key/1"]; k.State != "Enabled" {
			t.Fatalf("partial run overwrote key facts: %+v", k)
		}

		// A complete run that no longer lists it says so.
		apply(t, s, "", onlyResource, t0.Add(3*time.Hour))
		if k := byNative(list(t, s, Filter{Kind: KindKey}))["arn:key/1"]; k.State != StateNotVisible {
			t.Fatalf("complete run kept a stale state: %+v", k)
		}
	})
}

func TestApplyRefusesMaterialAndPolicyDocuments(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *Store) {
		pem := "-----BEGIN " + "PRIVATE KEY-----"
		policy := `{"Version":"2012-10-17","Statement":[]}`
		cases := map[string]Asset{
			"pem in name":         {Kind: KindKey, NativeID: "k", Name: pem},
			"policy in attribute": {Kind: KindKey, NativeID: "k", Attributes: Attributes{"policy": policy}},
			"policy in list":      {Kind: KindKey, NativeID: "k", Attributes: Attributes{"x": []string{policy}}},
			"nested map":          {Kind: KindKey, NativeID: "k", Attributes: Attributes{"x": map[string]any{"a": 1}}},
			"raw bytes":           {Kind: KindKey, NativeID: "k", Attributes: Attributes{"x": []byte{1, 2}}},
			"long attribute":      {Kind: KindKey, NativeID: "k", Attributes: Attributes{"x": strings.Repeat("a", maxAttrStringLen+1)}},
			"long column":         {Kind: KindKey, NativeID: "k", Name: strings.Repeat("a", maxColumnLen+1)},
			"unknown kind":        {Kind: "firmware", NativeID: "k"},
			"missing native id":   {Kind: KindKey},
		}
		for name, a := range cases {
			r := sample()
			r.Assets = append(r.Assets, a)
			if _, err := s.Apply(context.Background(), Refresh{SourceID: "src-1", Result: r, At: t0}); err == nil {
				t.Errorf("%s was accepted", name)
			}
		}
		if n := len(list(t, s, Filter{IncludeRetired: true})); n != 0 {
			t.Fatalf("a refused refresh wrote %d rows", n)
		}
		bad := sample()
		bad.Links = append(bad.Links, Link{From: KeyEnd("arn:key/1"), Relation: RelProtects, To: Endpoint{Kind: KindResource, NativeID: "missing"}})
		if _, err := s.Apply(context.Background(), Refresh{SourceID: "src-1", Result: bad, At: t0}); err == nil {
			t.Error("a relation to a resource that was not listed was accepted")
		}
		if _, err := s.Apply(context.Background(), Refresh{Result: sample(), At: t0}); err == nil {
			t.Error("a refresh without a source was accepted")
		}
	})
}

func TestListFiltersAndPaging(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *Store) {
		r := Result{}
		for _, n := range []string{"alpha_1", "alphaX1", "beta"} {
			r.Assets = append(r.Assets, Asset{Kind: KindResource, NativeID: "id/" + n, Name: n, Subtype: "s3-bucket", Encryption: EncryptionNone})
		}
		r.Assets = append(r.Assets, sample().Assets[0])
		apply(t, s, "", r, t0)
		if n := len(list(t, s, Filter{Kind: KindResource, Encryption: EncryptionNone})); n != 3 {
			t.Fatalf("kind+encryption: %d", n)
		}
		if n := len(list(t, s, Filter{Query: "ALPHA_"})); n != 1 {
			t.Fatalf("underscore must be literal: %d", n)
		}
		if n := len(list(t, s, Filter{Custody: CustodyCustomerManaged, Subtype: "aws-kms-key"})); n != 1 {
			t.Fatalf("custody: %d", n)
		}
		page := list(t, s, Filter{Limit: 3})
		rest := list(t, s, Filter{Limit: 3, AfterID: page[2].ID})
		if len(page) != 3 || len(rest) != 1 || rest[0].ID <= page[2].ID {
			t.Fatalf("paging: %d then %d", len(page), len(rest))
		}
	})
}

func TestCertificateEndOfARelation(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *Store) {
		r := sample()
		r.Links = []Link{{From: KeyEnd("arn:key/1"), Relation: RelWraps, To: Endpoint{CertificateID: "cert-1"}}}
		apply(t, s, "", r, t0)
		got := relations(t, s, Scope{}, "")
		if len(got) != 1 || got[0].ToType != TypeCertificate || got[0].ToID != "cert-1" {
			t.Fatalf("certificate relation: %+v", got)
		}
	})
}

func TestStoreSchemaMatchesMigrationsAndRollsBack(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *Store) {
		engine := "sqlite"
		if s.postgres {
			engine = "postgres"
		}
		if err := s.EnsureSchema(context.Background()); err != nil {
			t.Fatalf("ensure over migrations: %v", err)
		}
		if err := kkdb.RollbackMigration(s.db, engine, 388); err != nil {
			t.Fatalf("down: %v", err)
		}
		if _, err := s.List(context.Background(), Filter{}); err == nil {
			t.Fatal("table survived rollback")
		}
		// A store on a database without the migrations heals itself.
		if err := s.EnsureSchema(context.Background()); err != nil {
			t.Fatalf("self-heal: %v", err)
		}
		apply(t, s, "", sample(), t0)
	})
}

func TestNewIDSortsByTime(t *testing.T) {
	a, _ := newID(t0)
	b, _ := newID(t0.Add(time.Millisecond))
	if len(a) != 26 || a >= b || a == b {
		t.Fatalf("ids: %q %q", a, b)
	}
}

func TestApplyScopeLimitsRetirement(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		res := Result{
			Assets: []Asset{
				{Kind: KindResource, NativeID: "a", Subtype: "scoped-a"},
				{Kind: KindResource, NativeID: "b", Subtype: "scoped-b"},
				{Kind: KindResource, NativeID: "o", Subtype: "other"},
			},
			Links: []Link{
				{From: Endpoint{Kind: KindResource, NativeID: "a"}, Relation: RelStoredIn, To: Endpoint{Kind: KindResource, NativeID: "b"}},
				{From: Endpoint{Kind: KindResource, NativeID: "o"}, Relation: RelStoredIn, To: Endpoint{Kind: KindResource, NativeID: "o"}},
			},
		}
		apply(t, s, "", res, t0)
		// A scoped run that sees nothing retires its own subtypes and relations only.
		stats, err := s.Apply(ctx, Refresh{SourceID: "src-1", At: t0.Add(time.Hour), Subtypes: []string{"scoped-a", "scoped-b"}})
		if err != nil {
			t.Fatal(err)
		}
		if stats.Retired != 2 || stats.RelationsRetired != 1 {
			t.Errorf("scoped run: %+v", stats)
		}
		if got := list(t, s, Filter{}); len(got) != 1 || got[0].NativeID != "o" {
			t.Errorf("active after scoped retire: %+v", got)
		}
		if rels := relations(t, s, Scope{}, ""); len(rels) != 1 {
			t.Errorf("%d relations survive, want the out-of-scope one", len(rels))
		}
		// The unscoped run still retires the whole source.
		stats = apply(t, s, "", Result{}, t0.Add(2*time.Hour))
		if stats.Retired != 1 || stats.RelationsRetired != 1 {
			t.Errorf("whole-source run: %+v", stats)
		}
	})
}
