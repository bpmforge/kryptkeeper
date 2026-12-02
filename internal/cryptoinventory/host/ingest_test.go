// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package host

import (
	"context"
	"database/sql"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"

	"kryptkeeper/internal/btposture"
	"kryptkeeper/internal/cryptoinventory"
	"kryptkeeper/internal/cryptopolicy"
	kkdb "kryptkeeper/internal/db"
)

func forEachEngine(t *testing.T, test func(t *testing.T, s *cryptoinventory.Store)) {
	t.Helper()
	t.Run("sqlite", func(t *testing.T) {
		db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "crypto.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		if err := kkdb.RunMigrations(db, "sqlite"); err != nil {
			t.Fatal(err)
		}
		test(t, cryptoinventory.NewStore(db, false))
	})
	t.Run("postgres", func(t *testing.T) {
		dsn := os.Getenv("KRYPTKEEPER_TEST_POSTGRES_DSN")
		if dsn == "" {
			t.Skip("KRYPTKEEPER_TEST_POSTGRES_DSN not set")
		}
		if u, err := url.Parse(dsn); err != nil || !strings.Contains(strings.ToLower(u.Path), "test") {
			t.Fatal(`refusing to reset a database whose name lacks "test"`)
		}
		db, err := sql.Open("pgx", dsn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		if _, err := db.Exec(`DROP SCHEMA IF EXISTS public CASCADE; CREATE SCHEMA public;`); err != nil {
			t.Fatal(err)
		}
		if err := kkdb.RunMigrations(db, "postgres"); err != nil {
			t.Fatal(err)
		}
		test(t, cryptoinventory.NewStore(db, true))
	})
}

func ip(v int) *int     { return &v }
func bp(v bool) *bool   { return &v }
func ref(c byte) string { return strings.Repeat(string(c), 32) }

var t0 = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func report(status string, bonds ...btposture.Bond) btposture.Report {
	return btposture.Report{
		Status: status, CollectedAt: t0.Format(time.RFC3339),
		Adapters: []btposture.Adapter{{Index: 0, SCSupported: bp(true), DebugKeys: bp(false), MinEncryptKeySize: ip(7)}},
		Bonds:    bonds,
	}
}

func bondOf(c byte, classic *int) btposture.Bond {
	return btposture.Bond{DeviceRef: ref(c), AdapterIndex: 0, Technologies: []string{btposture.TechBREDR},
		ClassicKeyType: classic, MajorClass: btposture.ClassAudio, LastChangedAt: t0.Format(time.RFC3339)}
}

func active(t *testing.T, s *cryptoinventory.Store, tenant string) map[string]cryptoinventory.Asset {
	t.Helper()
	all, err := s.List(context.Background(), cryptoinventory.Filter{Scope: cryptoinventory.Scope{Tenant: tenant}, Kind: cryptoinventory.KindRadioLink})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]cryptoinventory.Asset{}
	for _, a := range all {
		if a.CurrentlyActive {
			out[a.NativeID] = a
		}
	}
	return out
}

func TestToResultMapping(t *testing.T) {
	r := report(btposture.StatusOK, bondOf('a', ip(8)), bondOf('b', ip(5)), bondOf('c', ip(0)))
	r.Bonds[0].LEKeyType = ip(3)
	r.Bonds = append(r.Bonds, btposture.Bond{DeviceRef: ref('d'), AdapterIndex: 3, ClassicKeyType: ip(8)}) // adapter not reported
	res, retire, err := ToResult(r, cryptopolicy.Default(), t0)
	if err != nil || !retire || res.Partial() {
		t.Fatalf("retire=%v partial=%v err=%v", retire, res.Partial(), err)
	}
	if len(res.Assets) != 5 || len(res.Links) != 3 {
		t.Fatalf("%d assets, %d links", len(res.Assets), len(res.Links))
	}
	by := map[string]cryptoinventory.Asset{}
	for _, a := range res.Assets {
		by[a.NativeID] = a
		if a.Kind != cryptoinventory.KindRadioLink {
			t.Errorf("kind %s", a.Kind)
		}
	}
	ad := by["hci0"]
	if ad.Subtype != "bt-adapter" || ad.Name != "hci0" || ad.Attributes["min_encrypt_key_size"] != float64(7) || ad.Attributes["sc_supported"] != true {
		t.Errorf("adapter %+v", ad)
	}
	if _, present := ad.Attributes["sc_only"]; present {
		t.Error("an unknown fact became an attribute")
	}
	for c, want := range map[byte]struct {
		alg  string
		bits int
	}{'a': {"ECDH-P256", 128}, 'b': {"ECDH-P192", 80}, 'c': {"legacy", 0}} {
		b := by[ref(c)]
		if b.Subtype != "bt-bond" || b.Name != strings.Repeat(string(c), 8) || b.Algorithm != want.alg || b.StrengthBits != want.bits {
			t.Errorf("bond %c: %+v", c, b)
		}
		if _, leaked := b.Attributes["device_ref"]; leaked {
			t.Error("device_ref duplicated into attributes")
		}
	}
	if by[ref('a')].PQCReadiness != cryptopolicy.Vulnerable {
		t.Errorf("readiness %s", by[ref('a')].PQCReadiness)
	}
	for _, l := range res.Links {
		if l.Relation != cryptoinventory.RelPairedWith || l.To.NativeID != "hci0" {
			t.Errorf("link %+v", l)
		}
	}
	for _, st := range []string{btposture.StatusPartial, btposture.StatusFailed, btposture.StatusNotPermitted, btposture.StatusNoAdapter} {
		res, retire, _ := ToResult(report(st), cryptopolicy.Default(), t0)
		if retire || !res.Partial() {
			t.Errorf("%s retires", st)
		}
	}
}

func TestIngestLifecycle(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *cryptoinventory.Store) {
		ctx := context.Background()
		var applied int
		in := Ingester{Store: s, Applied: func(context.Context, cryptoinventory.Source) { applied++ }}
		agent := Agent{ID: "agent-1", Name: "laptop", Tenant: "acme"}

		// Not opted in: no source at all.
		if src, _, err := in.Ingest(ctx, agent, btposture.Report{Status: btposture.StatusDisabled}, t0); err != nil || src.ID != "" {
			t.Fatalf("disabled: %+v %v", src, err)
		}
		if _, _, err := in.Ingest(ctx, agent, btposture.Report{Status: btposture.StatusUnsupported}, t0); err != nil {
			t.Fatal(err)
		}
		if srcs, _ := s.ListSources(ctx, cryptoinventory.Scope{All: true}); len(srcs) != 0 {
			t.Fatalf("disabled created %d sources", len(srcs))
		}

		// First ok report: source, assets, relations.
		src, stats, err := in.Ingest(ctx, agent, report(btposture.StatusOK, bondOf('a', ip(8)), bondOf('b', ip(0))), t0)
		if err != nil {
			t.Fatal(err)
		}
		if src.Provider != cryptoinventory.ProviderHost || src.Tenant != "acme" || src.Name != "laptop" || src.Scope.AgentID != "agent-1" ||
			src.CredentialRef != "" || cryptoinventory.Due(src, t0.Add(48*time.Hour)) {
			t.Errorf("source %+v", src)
		}
		if stats.Seen != 3 || stats.Added != 3 || stats.Relations != 2 || applied != 1 {
			t.Errorf("stats %+v applied %d", stats, applied)
		}
		if got := active(t, s, "acme"); len(got) != 3 {
			t.Fatalf("%d assets", len(got))
		}
		if other := active(t, s, "other"); len(other) != 0 {
			t.Errorf("tenant leak: %d assets", len(other))
		}
		stored, _ := s.GetSource(ctx, cryptoinventory.Scope{Tenant: "acme"}, src.ID)
		if stored.LastStatus != cryptoinventory.StatusOK {
			t.Errorf("last status %q", stored.LastStatus)
		}

		// Partial retires nothing, even though the bond is missing.
		if _, stats, err = in.Ingest(ctx, agent, report(btposture.StatusPartial, bondOf('a', ip(8))), t0.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		if stats.Retired != 0 || len(active(t, s, "acme")) != 3 {
			t.Errorf("partial retired: %+v", stats)
		}
		// So does a failed collection that carries nothing.
		if _, stats, err = in.Ingest(ctx, agent, btposture.Report{Status: btposture.StatusNotPermitted}, t0.Add(2*time.Hour)); err != nil {
			t.Fatal(err)
		}
		if stats.Retired != 0 || len(active(t, s, "acme")) != 3 {
			t.Errorf("not_permitted retired: %+v", stats)
		}

		// A later ok report without the bond retires it and its relation.
		if _, stats, err = in.Ingest(ctx, agent, report(btposture.StatusOK, bondOf('a', ip(8))), t0.Add(3*time.Hour)); err != nil {
			t.Fatal(err)
		}
		got := active(t, s, "acme")
		if stats.Retired != 1 || stats.RelationsRetired != 1 || len(got) != 2 {
			t.Errorf("stats %+v, %d active", stats, len(got))
		}
		if _, ok := got[ref('b')]; ok {
			t.Error("the missing bond is still active")
		}

		// One source per agent, however many reports.
		if srcs, _ := s.ListSources(ctx, cryptoinventory.Scope{All: true}); len(srcs) != 1 {
			t.Errorf("%d sources", len(srcs))
		}
		// A second agent with the same name gets its own source.
		if src2, _, err := in.Ingest(ctx, Agent{ID: "agent-2", Name: "laptop", Tenant: "acme"}, report(btposture.StatusOK), t0); err != nil || src2.ID == src.ID {
			t.Errorf("second agent: %+v %v", src2, err)
		}
	})
}

func TestIngestedFindings(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *cryptoinventory.Store) {
		in := Ingester{Store: s}
		r := report(btposture.StatusOK, bondOf('a', ip(3)), bondOf('b', ip(7)))
		r.Adapters[0].DebugKeys = bp(true)
		if _, _, err := in.Ingest(context.Background(), Agent{ID: "a", Name: "n"}, r, t0); err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, a := range active(t, s, "") {
			for _, f := range cryptoinventory.Evaluate(a, cryptoinventory.EvalContext{Now: t0, Settings: cryptopolicy.DefaultSettings()}) {
				got = append(got, f.Code)
			}
		}
		slices.Sort(got)
		want := []string{"bt.adapter_min_key_size_low", "bt.debug_key", "bt.debug_keys_enabled", "bt.quantum_vulnerable", "bt.quantum_vulnerable", "bt.unauthenticated_pairing"}
		if !slices.Equal(got, want) {
			t.Errorf("%v, want %v", got, want)
		}
	})
}
