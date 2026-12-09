// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package credversions

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"

	kkdb "kryptkeeper/internal/db"
)

// forEachEngine runs a test on SQLite and, when a disposable Postgres is
// configured, on Postgres, both built from the real migrations.
func forEachEngine(t *testing.T, test func(t *testing.T, db *sql.DB, postgres bool)) {
	t.Helper()
	t.Run("sqlite", func(t *testing.T) {
		dsn := "file:" + filepath.Join(t.TempDir(), "cv.db") + "?_txlock=immediate&_pragma=busy_timeout(20000)"
		db, err := sql.Open("sqlite", dsn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		if err := kkdb.RunMigrations(db, "sqlite"); err != nil {
			t.Fatalf("migrate sqlite: %v", err)
		}
		test(t, db, false)
	})
	t.Run("postgres", func(t *testing.T) {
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
		if err := kkdb.RunMigrations(db, "postgres"); err != nil {
			t.Fatalf("migrate postgres: %v", err)
		}
		test(t, db, true)
	})
}

// sealed returns a well-formed stand-in for a sealed envelope. Its content is
// random: the store never opens one unless it is given a check.
func sealed(t testing.TB) string {
	t.Helper()
	b := make([]byte, 72)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

const tenantA, tenantB = "acme", "globex"

func addCred(t testing.TB, db *sql.DB, postgres bool, tenant, id, source, envelope string) {
	t.Helper()
	q := `INSERT INTO outbound_credentials (id, name, credential_type, tenant, envelope, created_at, updated_at, source)
		VALUES (?, ?, 'ssh_key', ?, ?, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z', ?)`
	if postgres {
		q = `INSERT INTO outbound_credentials (id, name, credential_type, tenant, envelope, created_at, updated_at, source)
		VALUES ($1, $2, 'ssh_key', $3, $4, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z', $5)`
	}
	if _, err := db.Exec(q, id, id, tenant, envelope, source); err != nil {
		t.Fatalf("insert credential: %v", err)
	}
}

func baseEnvelope(t testing.TB, db *sql.DB, postgres bool, id string) string {
	t.Helper()
	q := `SELECT envelope FROM outbound_credentials WHERE id = ?`
	if postgres {
		q = `SELECT envelope FROM outbound_credentials WHERE id = $1`
	}
	var e string
	if err := db.QueryRow(q, id).Scan(&e); err != nil {
		t.Fatal(err)
	}
	return e
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type env struct {
	s        *Store
	db       *sql.DB
	postgres bool
	clk      *clock
	base     string
}

func newEnv(t *testing.T, db *sql.DB, postgres bool, opts ...Option) *env {
	t.Helper()
	clk := &clock{t: time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)}
	e := &env{db: db, postgres: postgres, clk: clk, base: sealed(t)}
	e.s = NewStore(db, postgres, append([]Option{WithClock(clk.now)}, opts...)...)
	addCred(t, db, postgres, tenantA, "c1", "local", e.base)
	return e
}

func mustCurrent(t *testing.T, e *env, want string) Version {
	t.Helper()
	v, err := e.s.Current(context.Background(), tenantA, "c1")
	if err != nil {
		t.Fatalf("Current: %v", err)
	}
	if want != "" && v.Envelope != want {
		t.Fatalf("Current resolved a different envelope than expected (version %d)", v.Number)
	}
	return v
}

func TestLifecycleSwitchVerifyPurge(t *testing.T) {
	forEachEngine(t, func(t *testing.T, db *sql.DB, pg bool) {
		ctx := context.Background()
		e := newEnv(t, db, pg)
		if v := mustCurrent(t, e, e.base); v.Number != 0 {
			t.Fatalf("never-rotated credential resolves from outbound_credentials: version %d", v.Number)
		}
		n := sealed(t)
		pend, err := e.s.BeginRotation(ctx, tenantA, "c1", n)
		if err != nil || pend.Status != StatusPending || pend.Number != 2 {
			t.Fatalf("BeginRotation: %v %v", pend, err)
		}
		if v := mustCurrent(t, e, e.base); v.Number != 1 {
			t.Fatalf("a pending version must not be current; got version %d", v.Number)
		}
		if v, err := e.s.Switch(ctx, tenantA, "c1", time.Hour); err != nil || v.Envelope != n || v.Number != 2 || !v.VerifiedAt.IsZero() {
			t.Fatalf("Switch: %v %v", v, err)
		}
		if got := baseEnvelope(t, db, pg, "c1"); got != n {
			t.Fatal("outbound_credentials.envelope not moved with the switch")
		}
		vs, _ := e.s.Versions(ctx, tenantA, "c1")
		if len(vs) != 2 || vs[1].Status != StatusPrevious || vs[1].Envelope != e.base || !vs[1].GraceExpiresAt.Equal(e.clk.now().Add(time.Hour)) {
			t.Fatalf("after switch: %v", vs)
		}
		if err := e.s.Purge(ctx, tenantA, "c1"); !errors.Is(err, ErrNotVerified) {
			t.Fatalf("purge before verify = %v", err)
		}
		if err := e.s.MarkVerified(ctx, tenantA, "c1"); err != nil {
			t.Fatal(err)
		}
		if err := e.s.Purge(ctx, tenantA, "c1"); !errors.Is(err, ErrGraceActive) {
			t.Fatalf("purge inside grace = %v", err)
		}
		e.clk.add(time.Hour)
		if err := e.s.Purge(ctx, tenantA, "c1"); err != nil {
			t.Fatalf("purge after verify and grace: %v", err)
		}
		if err := e.s.Purge(ctx, tenantA, "c1"); !errors.Is(err, ErrNoPrevious) {
			t.Fatalf("second purge = %v", err)
		}
		if vs, _ = e.s.Versions(ctx, tenantA, "c1"); len(vs) != 1 || vs[0].Status != StatusCurrent {
			t.Fatalf("after purge: %v", vs)
		}
		mustCurrent(t, e, n)
	})
}

func TestBeginRotationNeedsFreePreviousSlot(t *testing.T) {
	forEachEngine(t, func(t *testing.T, db *sql.DB, pg bool) {
		ctx := context.Background()
		e := newEnv(t, db, pg)
		if _, err := e.s.BeginRotation(ctx, tenantA, "c1", sealed(t)); err != nil {
			t.Fatal(err)
		}
		if _, err := e.s.BeginRotation(ctx, tenantA, "c1", sealed(t)); !errors.Is(err, ErrPreviousBusy) {
			t.Fatalf("second begin while pending = %v", err)
		}
		if _, err := e.s.Switch(ctx, tenantA, "c1", 0); err != nil {
			t.Fatal(err)
		}
		if _, err := e.s.BeginRotation(ctx, tenantA, "c1", sealed(t)); !errors.Is(err, ErrPreviousBusy) {
			t.Fatalf("begin while previous is held = %v", err)
		}
		// The database itself refuses a second occupant of a slot.
		ins := `INSERT INTO credential_versions (tenant, ref, version, status, envelope, created_at) VALUES ('acme', 'c1', 9, 'previous', 'x', 't')`
		if _, err := db.Exec(ins); err == nil {
			t.Fatal("database accepted a second previous version")
		}
		if err := e.s.MarkVerified(ctx, tenantA, "c1"); err != nil {
			t.Fatal(err)
		}
		e.clk.add(DefaultGrace)
		if err := e.s.Purge(ctx, tenantA, "c1"); err != nil {
			t.Fatal(err)
		}
		if _, err := e.s.BeginRotation(ctx, tenantA, "c1", sealed(t)); err != nil {
			t.Fatalf("begin after purge: %v", err)
		}
		if err := e.s.Abort(ctx, tenantA, "c1"); err != nil {
			t.Fatal(err)
		}
		if err := e.s.Abort(ctx, tenantA, "c1"); !errors.Is(err, ErrNoPending) {
			t.Fatalf("abort with nothing pending = %v", err)
		}
		if _, err := e.s.Switch(ctx, tenantA, "c1", 0); !errors.Is(err, ErrNoPending) {
			t.Fatalf("switch with nothing pending = %v", err)
		}
	})
}

func TestSwitchBack(t *testing.T) {
	forEachEngine(t, func(t *testing.T, db *sql.DB, pg bool) {
		ctx := context.Background()
		e := newEnv(t, db, pg)
		if _, err := e.s.SwitchBack(ctx, tenantA, "c1"); !errors.Is(err, ErrNoPrevious) {
			t.Fatalf("switch back with no previous = %v", err)
		}
		n := sealed(t)
		if _, err := e.s.BeginRotation(ctx, tenantA, "c1", n); err != nil {
			t.Fatal(err)
		}
		if _, err := e.s.Switch(ctx, tenantA, "c1", 0); err != nil {
			t.Fatal(err)
		}
		v, err := e.s.SwitchBack(ctx, tenantA, "c1")
		if err != nil || v.Envelope != e.base || v.Status != StatusCurrent || !v.GraceExpiresAt.IsZero() {
			t.Fatalf("SwitchBack: %v %v", v, err)
		}
		if baseEnvelope(t, db, pg, "c1") != e.base {
			t.Fatal("outbound_credentials.envelope not restored")
		}
		if vs, _ := e.s.Versions(ctx, tenantA, "c1"); len(vs) != 1 {
			t.Fatalf("the failed version must be dropped: %v", vs)
		}
		if _, err := e.s.BeginRotation(ctx, tenantA, "c1", sealed(t)); err != nil {
			t.Fatalf("a new rotation after switch back: %v", err)
		}
	})
}

// A crash at any point inside Switch or SwitchBack leaves the credential
// exactly as it was, and it resolves the whole time.
func TestCrashBetweenStepsLeavesACurrentCredential(t *testing.T) {
	forEachEngine(t, func(t *testing.T, db *sql.DB, pg bool) {
		ctx := context.Background()
		e := newEnv(t, db, pg)
		if _, err := e.s.BeginRotation(ctx, tenantA, "c1", sealed(t)); err != nil {
			t.Fatal(err)
		}
		snapshot := func() string {
			vs, _ := e.s.Versions(ctx, tenantA, "c1")
			var b strings.Builder
			for _, v := range vs {
				fmt.Fprintf(&b, "%d|%s|%s|%s;", v.Number, v.Status, v.Envelope, v.GraceExpiresAt)
			}
			return b.String() + baseEnvelope(t, db, pg, "c1")
		}
		crash := errors.New("simulated crash")
		for _, at := range []string{"demoted", "promoted", "base"} {
			before := snapshot()
			cur := mustCurrent(t, e, "").Envelope
			e.s.step = func(name string) error {
				if name == at {
					return crash
				}
				// Whatever the failing statement left behind, a reader on
				// another connection still sees the committed current version.
				return nil
			}
			if _, err := e.s.Switch(ctx, tenantA, "c1", 0); !errors.Is(err, crash) {
				t.Fatalf("Switch crash at %s = %v", at, err)
			}
			e.s.step = nil
			if snapshot() != before || mustCurrent(t, e, "").Envelope != cur {
				t.Fatalf("Switch crash at %s changed state", at)
			}
		}
		if _, err := e.s.Switch(ctx, tenantA, "c1", 0); err != nil {
			t.Fatal(err)
		}
		for _, at := range []string{"dropped", "restored", "base"} {
			before := snapshot()
			cur := mustCurrent(t, e, "").Envelope
			e.s.step = func(name string) error {
				if name == at {
					return crash
				}
				return nil
			}
			if _, err := e.s.SwitchBack(ctx, tenantA, "c1"); !errors.Is(err, crash) {
				t.Fatalf("SwitchBack crash at %s = %v", at, err)
			}
			e.s.step = nil
			if snapshot() != before || mustCurrent(t, e, "").Envelope != cur {
				t.Fatalf("SwitchBack crash at %s changed state", at)
			}
		}
	})
}

// Readers never see "no credential" while writers cycle through every move,
// and concurrent switches have one winner.
func TestConcurrentMovesNeverLeaveNoCredential(t *testing.T) {
	forEachEngine(t, func(t *testing.T, db *sql.DB, pg bool) {
		ctx := context.Background()
		e := newEnv(t, db, pg)
		other := NewStore(db, pg, WithClock(e.clk.now)) // a second hub process: no shared mutex
		stop := make(chan struct{})
		var wg sync.WaitGroup
		var reads, bad atomic.Int64
		for i := 0; i < 4; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					select {
					case <-stop:
						return
					default:
					}
					v, err := e.s.Current(ctx, tenantA, "c1")
					reads.Add(1)
					if err != nil || v.Envelope == "" {
						bad.Add(1)
						t.Errorf("a target resolved to no credential: %v", err)
						return
					}
					var base string
					q := `SELECT envelope FROM outbound_credentials WHERE id = 'c1'`
					if err := db.QueryRow(q).Scan(&base); err != nil || base == "" {
						bad.Add(1)
						t.Errorf("outbound_credentials envelope empty: %v", err)
						return
					}
				}
			}()
		}
		for round := 0; round < 12; round++ {
			s := e.s
			if round%2 == 1 {
				s = other
			}
			if _, err := s.BeginRotation(ctx, tenantA, "c1", sealed(t)); err != nil {
				t.Fatalf("round %d begin: %v", round, err)
			}
			var winners atomic.Int64
			var sw sync.WaitGroup
			for i := 0; i < 6; i++ {
				sw.Add(1)
				go func(i int) {
					defer sw.Done()
					st := e.s
					if i%2 == 1 {
						st = other
					}
					_, err := st.Switch(ctx, tenantA, "c1", time.Minute)
					switch {
					case err == nil:
						winners.Add(1)
					case errors.Is(err, ErrNoPending):
					default:
						t.Errorf("switch: %v", err)
					}
				}(i)
			}
			sw.Wait()
			if winners.Load() != 1 {
				t.Fatalf("round %d: %d switches won, want 1", round, winners.Load())
			}
			if round%3 == 0 {
				if _, err := s.SwitchBack(ctx, tenantA, "c1"); err != nil {
					t.Fatalf("round %d switch back: %v", round, err)
				}
				continue
			}
			if err := s.MarkVerified(ctx, tenantA, "c1"); err != nil {
				t.Fatal(err)
			}
			e.clk.add(time.Minute)
			if err := s.Purge(ctx, tenantA, "c1"); err != nil {
				t.Fatalf("round %d purge: %v", round, err)
			}
		}
		close(stop)
		wg.Wait()
		if bad.Load() != 0 || reads.Load() == 0 {
			t.Fatalf("reads=%d bad=%d", reads.Load(), bad.Load())
		}
	})
}

func TestTenantIsolationAndNotRotatable(t *testing.T) {
	forEachEngine(t, func(t *testing.T, db *sql.DB, pg bool) {
		ctx := context.Background()
		e := newEnv(t, db, pg)
		if _, err := e.s.Current(ctx, tenantB, "c1"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("other tenant Current = %v", err)
		}
		if _, err := e.s.BeginRotation(ctx, tenantB, "c1", sealed(t)); !errors.Is(err, ErrNotFound) {
			t.Fatalf("other tenant BeginRotation = %v", err)
		}
		if _, err := e.s.Switch(ctx, tenantB, "c1", 0); !errors.Is(err, ErrNoPending) {
			t.Fatalf("other tenant Switch = %v", err)
		}
		if _, err := e.s.GetPolicy(ctx, tenantB, "c1"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("other tenant GetPolicy = %v", err)
		}
		addCred(t, db, pg, tenantA, "ext", "external", "")
		addCred(t, db, pg, tenantA, "gone", "local", "EXPIRED")
		for _, id := range []string{"ext", "gone"} {
			if _, err := e.s.BeginRotation(ctx, tenantA, id, sealed(t)); err == nil || (!errors.Is(err, ErrNotFound) && !errors.Is(err, ErrNotRotatable)) {
				t.Fatalf("%s must not be rotatable: %v", id, err)
			}
		}
		if _, err := e.s.Current(ctx, tenantA, "ext"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("external credential has no envelope to resolve: %v", err)
		}
	})
}

func TestNoPlaintextAndNoLeak(t *testing.T) {
	forEachEngine(t, func(t *testing.T, db *sql.DB, pg bool) {
		ctx := context.Background()
		const marker = "PLANTED-SECRET-MARKER-9f31"
		auth := func(env string) error { // stands in for opening the envelope with the store key
			if !strings.HasPrefix(env, "AAAA") {
				return errors.New("does not authenticate " + marker)
			}
			return nil
		}
		e := newEnv(t, db, pg, WithEnvelopeCheck(auth))
		// The seeded base envelope does not authenticate either, so a credential
		// that is not sealed data cannot be versioned at all.
		if _, err := e.s.BeginRotation(ctx, tenantA, "c1", sealed(t)); err == nil {
			t.Fatal("an envelope the check rejects was stored")
		}
		e.s = NewStore(db, pg, WithClock(e.clk.now))
		for _, bad := range []string{marker, base64.StdEncoding.EncodeToString([]byte(marker)), "", strings.Repeat("A", 40)} {
			_, err := e.s.BeginRotation(ctx, tenantA, "c1", bad)
			if !errors.Is(err, ErrInvalidEnvelope) {
				t.Fatalf("plaintext-shaped value accepted or wrong error: %v", err)
			}
			if err != nil && strings.Contains(err.Error(), marker) {
				t.Fatal("error echoed the value")
			}
		}
		good := sealed(t)
		v, err := e.s.BeginRotation(ctx, tenantA, "c1", good)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range []string{v.String(), v.GoString(), fmt.Sprintf("%v %+v %#v %s", v, v, v, v)} {
			if strings.Contains(s, good) || strings.Contains(s, e.base) {
				t.Fatal("Version printed its envelope")
			}
		}
		var dump strings.Builder
		rows, err := db.Query(`SELECT tenant, ref, status, envelope, created_at, verified_at, grace_expires_at FROM credential_versions`)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var a, b, c, d, f, g, h string
			_ = rows.Scan(&a, &b, &c, &d, &f, &g, &h)
			dump.WriteString(a + b + c + d + f + g + h)
		}
		rows.Close()
		if strings.Contains(dump.String(), marker) {
			t.Fatal("a planted marker reached credential_versions")
		}
	})
}

func TestPolicy(t *testing.T) {
	forEachEngine(t, func(t *testing.T, db *sql.DB, pg bool) {
		ctx := context.Background()
		e := newEnv(t, db, pg)
		p, err := e.s.GetPolicy(ctx, tenantA, "c1")
		if err != nil || p.MaxAgeDays != 90 || p.Stored || p.Owner != "" {
			t.Fatalf("default policy: %+v %v", p, err)
		}
		if _, err := e.s.GetPolicy(ctx, tenantA, "nope"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("unknown credential = %v", err)
		}
		if p, err = e.s.SetPolicy(ctx, tenantA, "c1", 30, "ops-team"); err != nil || p.MaxAgeDays != 30 || p.Owner != "ops-team" || !p.Stored {
			t.Fatalf("SetPolicy: %+v %v", p, err)
		}
		for _, bad := range []struct {
			days  int
			owner string
		}{{-1, "x"}, {3651, "x"}, {10, strings.Repeat("o", 129)}, {10, "a\nb"}} {
			if _, err := e.s.SetPolicy(ctx, tenantA, "c1", bad.days, bad.owner); !errors.Is(err, ErrInvalidPolicy) {
				t.Fatalf("SetPolicy(%d, %q) = %v", bad.days, bad.owner, err)
			}
		}
		if err := e.s.RecordResult(ctx, tenantA, "c1", ResultRolledBack); err != nil {
			t.Fatal(err)
		}
		if err := e.s.RecordResult(ctx, tenantA, "c1", Result("it worked, password hunter2")); !errors.Is(err, ErrInvalidPolicy) {
			t.Fatalf("free-text result accepted: %v", err)
		}
		p, _ = e.s.GetPolicy(ctx, tenantA, "c1")
		if p.LastResult != ResultRolledBack || p.LastResultAt.IsZero() || p.MaxAgeDays != 30 || p.Owner != "ops-team" {
			t.Fatalf("RecordResult must keep the policy: %+v", p)
		}
		if p, err = e.s.SetPolicy(ctx, tenantA, "c1", 0, ""); err != nil || p.MaxAgeDays != 90 || p.LastResult != ResultRolledBack {
			t.Fatalf("zero days means the default and keeps the last result: %+v %v", p, err)
		}
		addCred(t, db, pg, tenantA, "c2", "local", sealed(t))
		if err := e.s.RecordResult(ctx, tenantA, "c2", ResultSucceeded); err != nil {
			t.Fatal(err)
		}
		if p, _ = e.s.GetPolicy(ctx, tenantA, "c2"); p.MaxAgeDays != 90 || p.LastResult != ResultSucceeded {
			t.Fatalf("result on a credential with no policy: %+v", p)
		}
	})
}

func TestPurgeDue(t *testing.T) {
	forEachEngine(t, func(t *testing.T, db *sql.DB, pg bool) {
		ctx := context.Background()
		e := newEnv(t, db, pg)
		addCred(t, db, pg, tenantA, "c2", "local", sealed(t))
		for _, id := range []string{"c1", "c2"} {
			if _, err := e.s.BeginRotation(ctx, tenantA, id, sealed(t)); err != nil {
				t.Fatal(err)
			}
			if _, err := e.s.Switch(ctx, tenantA, id, time.Hour); err != nil {
				t.Fatal(err)
			}
		}
		if err := e.s.MarkVerified(ctx, tenantA, "c1"); err != nil { // c2 stays unverified
			t.Fatal(err)
		}
		if n, err := e.s.PurgeDue(ctx); err != nil || n != 0 {
			t.Fatalf("PurgeDue inside grace = %d %v", n, err)
		}
		e.clk.add(2 * time.Hour)
		if n, err := e.s.PurgeDue(ctx); err != nil || n != 1 {
			t.Fatalf("PurgeDue = %d %v, want only the verified credential", n, err)
		}
		if vs, _ := e.s.Versions(ctx, tenantA, "c2"); len(vs) != 2 {
			t.Fatalf("unverified credential lost its previous version: %v", vs)
		}
	})
}
