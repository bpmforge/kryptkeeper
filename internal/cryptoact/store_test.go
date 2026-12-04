// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package cryptoact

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

// forEachEngine runs a test on SQLite and, when a disposable Postgres is
// configured, on Postgres, both built from the real migrations.
func forEachEngine(t *testing.T, test func(t *testing.T, db *sql.DB, engine string)) {
	t.Helper()
	t.Run("sqlite", func(t *testing.T) {
		db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "act.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		if err := kkdb.RunMigrations(db, "sqlite"); err != nil {
			t.Fatalf("migrate sqlite: %v", err)
		}
		test(t, db, "sqlite")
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
		test(t, db, "postgres")
	})
}

func newStore(db *sql.DB, engine string) *Store { return NewStore(db, engine == "postgres") }

func mustCreate(t *testing.T, s *Store, resource string) (Run, string) {
	t.Helper()
	p := testPlan("crypto.key.enable_rotation", resource)
	r, err := s.Create(context.Background(), CreateInput{Tenant: "acme", Plan: p, ApprovalID: "appr-1"}, t0)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	h, _ := p.Hash()
	if r.PlanHash != h || r.State != StateApproved {
		t.Fatalf("created run: hash %q state %s", r.PlanHash, r.State)
	}
	return r, h
}

func TestCreateRefusals(t *testing.T) {
	forEachEngine(t, func(t *testing.T, db *sql.DB, engine string) {
		s, ctx := newStore(db, engine), context.Background()
		p := testPlan("a.b", "key-1")
		for _, id := range []string{"", "   "} {
			if _, err := s.Create(ctx, CreateInput{Tenant: "acme", Plan: p, ApprovalID: id}, t0); !errors.Is(err, ErrNoApproval) {
				t.Errorf("approval %q: %v", id, err)
			}
		}
		// The schema itself refuses an empty approval id and a short hash.
		_, err := db.Exec(s.q(`INSERT INTO action_runs (id, source_id, resource_kind, resource_id, action_type, class, plan, plan_hash, approval_id, state, plan_created_at, created_at)
			VALUES ('x', 's', 'k', 'r', 't', 'A', '{}', ?, '', 'approved', 'a', 'a')`), strings.Repeat("a", 64))
		if err == nil {
			t.Error("table accepted an empty approval id")
		}
		_, err = db.Exec(s.q(`INSERT INTO action_runs (id, source_id, resource_kind, resource_id, action_type, class, plan, plan_hash, approval_id, state, plan_created_at, created_at)
			VALUES ('y', 's', 'k', 'r', 't', 'C', '{}', ?, 'a', 'approved', 'a', 'a')`), strings.Repeat("a", 64))
		if err == nil {
			t.Error("table accepted class C")
		}
		p.Class = ClassC
		if _, err := s.Create(ctx, CreateInput{Tenant: "acme", Plan: p, ApprovalID: "a"}, t0); !errors.Is(err, ErrIrreversible) {
			t.Errorf("class C plan: %v", err)
		}
		// One active run per resource; a different resource is fine.
		mustCreate(t, s, "key-1")
		if _, err := s.Create(ctx, CreateInput{Tenant: "acme", Plan: testPlan("a.b", "key-1"), ApprovalID: "appr-2"}, t0); !errors.Is(err, ErrResourceBusy) {
			t.Errorf("second run on one resource: %v", err)
		}
		mustCreate(t, s, "key-2")
		if _, err := s.Get(ctx, "other-tenant", "nope"); !errors.Is(err, ErrRunNotFound) {
			t.Errorf("get: %v", err)
		}
	})
}

func TestStartRefusals(t *testing.T) {
	forEachEngine(t, func(t *testing.T, db *sql.DB, engine string) {
		s, ctx := newStore(db, engine), context.Background()

		r, h := mustCreate(t, s, "key-1")
		if err := s.Start(ctx, "acme", r.ID, strings.Repeat("0", 64), t0); !errors.Is(err, ErrPlanHashMismatch) {
			t.Fatalf("wrong approved hash: %v", err)
		}
		if got, _ := s.Get(ctx, "acme", r.ID); got.State != StateCancelled || got.ErrorClass != "plan_hash_mismatch" {
			t.Fatalf("after mismatch: %s %s", got.State, got.ErrorClass)
		}

		// A stored plan altered behind the store's back no longer matches its hash.
		r, h = mustCreate(t, s, "key-1")
		if _, err := db.Exec(s.q(`UPDATE action_runs SET plan = ? WHERE id = ?`), strings.Replace(string(r.PlanJSON), "SetPeriod", "DeleteKey", 1), r.ID); err != nil {
			t.Fatal(err)
		}
		if err := s.Start(ctx, "acme", r.ID, h, t0); !errors.Is(err, ErrPlanHashMismatch) {
			t.Fatalf("tampered plan: %v", err)
		}

		r, h = mustCreate(t, s, "key-1")
		if err := s.Start(ctx, "acme", r.ID, h, t0.Add(DefaultFreshness+time.Second)); !errors.Is(err, ErrPlanStale) {
			t.Fatalf("stale plan: %v", err)
		}

		r, h = mustCreate(t, s, "key-1")
		if err := s.Start(ctx, "acme", r.ID, h, t0.Add(time.Minute)); err != nil {
			t.Fatalf("start: %v", err)
		}
		if err := s.Start(ctx, "acme", r.ID, h, t0.Add(time.Minute)); !errors.Is(err, ErrBadTransition) {
			t.Fatalf("second start: %v", err)
		}
		if err := s.Start(ctx, "other-tenant", r.ID, h, t0); !errors.Is(err, ErrRunNotFound) {
			t.Fatalf("foreign tenant: %v", err)
		}
	})
}

func ok(phase string, n int) StepRecord { return StepRecord{Phase: phase, N: n, State: StepOK} }

// TestTransitions drives every legal path and checks the illegal moves from
// each state are refused by the store.
func TestTransitions(t *testing.T) {
	forEachEngine(t, func(t *testing.T, db *sql.DB, engine string) {
		s, ctx := newStore(db, engine), context.Background()
		now := t0.Add(time.Minute)

		type path struct {
			name  string
			drive func(t *testing.T, id, hash string)
			want  State
		}
		paths := []path{
			{"cancel before start", func(t *testing.T, id, h string) {
				must(t, s.Cancel(ctx, "acme", id, "switch_off", now))
			}, StateCancelled},
			{"precondition failed before any step", func(t *testing.T, id, h string) {
				must(t, s.Start(ctx, "acme", id, h, now))
				must(t, s.FailPrecondition(ctx, "acme", id, now))
			}, StatePreconditionFailed},
			{"happy path", func(t *testing.T, id, h string) {
				must(t, s.Start(ctx, "acme", id, h, now))
				must(t, s.RecordStep(ctx, "acme", id, ok(PhaseExecute, 1), now))
				must(t, s.RecordStep(ctx, "acme", id, ok(PhaseExecute, 2), now))
				must(t, s.BeginVerify(ctx, "acme", id, now))
				must(t, s.RecordVerify(ctx, "acme", id, VerifyResult{OK: true}, now))
			}, StateDone},
			{"verify failed then undo ok", func(t *testing.T, id, h string) {
				must(t, s.Start(ctx, "acme", id, h, now))
				must(t, s.BeginVerify(ctx, "acme", id, now))
				must(t, s.RecordVerify(ctx, "acme", id, VerifyResult{Mismatches: []string{"rotation"}}, now))
				must(t, s.RecordStep(ctx, "acme", id, ok(PhaseUndo, 1), now))
				must(t, s.FinishRollback(ctx, "acme", id, true, now))
			}, StateRolledBack},
			{"failed step then undo fails", func(t *testing.T, id, h string) {
				must(t, s.Start(ctx, "acme", id, h, now))
				must(t, s.RecordStep(ctx, "acme", id, ok(PhaseExecute, 1), now))
				must(t, s.RecordStep(ctx, "acme", id, StepRecord{Phase: PhaseExecute, N: 2, State: StepFailed, ErrorClass: "provider_error"}, now))
				must(t, s.BeginRollback(ctx, "acme", id, "step_failed", now))
				must(t, s.RecordStep(ctx, "acme", id, StepRecord{Phase: PhaseUndo, N: 1, State: StepFailed, ErrorClass: "provider_error"}, now))
				must(t, s.FinishRollback(ctx, "acme", id, false, now))
			}, StateNeedsAttention},
		}
		for i, p := range paths {
			r, h := mustCreate(t, s, "key-"+string(rune('a'+i)))
			p.drive(t, r.ID, h)
			got, err := s.Get(ctx, "acme", r.ID)
			if err != nil || got.State != p.want {
				t.Fatalf("%s: state %s err %v, want %s", p.name, got.State, err, p.want)
			}
			if !got.State.Terminal() || got.FinishedAt == nil {
				t.Errorf("%s: not finished", p.name)
			}
			// Terminal runs accept nothing and free the resource.
			if err := s.BeginRollback(ctx, "acme", r.ID, "x", now); !errors.Is(err, ErrBadTransition) {
				t.Errorf("%s: terminal run moved: %v", p.name, err)
			}
			if err := s.RecordStep(ctx, "acme", r.ID, ok(PhaseExecute, 9), now); !errors.Is(err, ErrBadTransition) {
				t.Errorf("%s: terminal run took a step: %v", p.name, err)
			}
			if _, err := s.Create(ctx, CreateInput{Tenant: "acme", Plan: testPlan("a.b", "key-"+string(rune('a'+i))), ApprovalID: "again"}, now); err != nil {
				t.Errorf("%s: resource still held: %v", p.name, err)
			}
		}

		// Illegal moves from each live state.
		r, h := mustCreate(t, s, "live-1")
		for name, err := range map[string]error{
			"verify from approved":   s.BeginVerify(ctx, "acme", r.ID, now),
			"rollback from approved": s.BeginRollback(ctx, "acme", r.ID, "x", now),
			"step from approved":     s.RecordStep(ctx, "acme", r.ID, ok(PhaseExecute, 1), now),
			"verify result early":    s.RecordVerify(ctx, "acme", r.ID, VerifyResult{OK: true}, now),
			"finish rollback early":  s.FinishRollback(ctx, "acme", r.ID, true, now),
		} {
			if !errors.Is(err, ErrBadTransition) {
				t.Errorf("%s: %v", name, err)
			}
		}
		must(t, s.Start(ctx, "acme", r.ID, h, now))
		must(t, s.RecordStep(ctx, "acme", r.ID, ok(PhaseExecute, 1), now))
		if err := s.FailPrecondition(ctx, "acme", r.ID, now); !errors.Is(err, ErrBadTransition) {
			t.Errorf("precondition failure after a step: %v", err)
		}
		if err := s.RecordStep(ctx, "acme", r.ID, ok(PhaseUndo, 1), now); !errors.Is(err, ErrBadTransition) {
			t.Errorf("undo step while running: %v", err)
		}
		if err := s.Cancel(ctx, "acme", r.ID, "x", now); !errors.Is(err, ErrBadTransition) {
			t.Errorf("cancel while running: %v", err)
		}
		if err := s.RecordVerify(ctx, "acme", r.ID, VerifyResult{OK: true}, now); !errors.Is(err, ErrBadTransition) {
			t.Errorf("verify result while running: %v", err)
		}
	})
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestStepsAreIdempotentAndResume(t *testing.T) {
	forEachEngine(t, func(t *testing.T, db *sql.DB, engine string) {
		s, ctx := newStore(db, engine), context.Background()
		r, h := mustCreate(t, s, "key-1")
		must(t, s.Start(ctx, "acme", r.ID, h, t0))
		must(t, s.RecordStep(ctx, "acme", r.ID, ok(PhaseExecute, 1), t0))
		must(t, s.RecordStep(ctx, "acme", r.ID, ok(PhaseExecute, 1), t0.Add(time.Second)))
		got, _ := s.Get(ctx, "acme", r.ID)
		if len(got.Steps) != 1 || got.NextStep() != 2 {
			t.Fatalf("steps %d next %d, want 1 and 2", len(got.Steps), got.NextStep())
		}
		// A failed step may be retried and then recorded ok.
		must(t, s.RecordStep(ctx, "acme", r.ID, StepRecord{Phase: PhaseExecute, N: 2, State: StepFailed, ErrorClass: "throttled"}, t0))
		if got, _ = s.Get(ctx, "acme", r.ID); got.NextStep() != 2 {
			t.Fatalf("next after failure = %d", got.NextStep())
		}
		must(t, s.RecordStep(ctx, "acme", r.ID, ok(PhaseExecute, 2), t0))
		if got, _ = s.Get(ctx, "acme", r.ID); got.NextStep() != 3 {
			t.Fatalf("next = %d", got.NextStep())
		}
	})
}

// TestPlanNeverChanges runs a whole run and checks the plan, hash and
// approval id are byte-identical at the end, and that nothing in the store
// issues an UPDATE of those columns.
func TestPlanNeverChanges(t *testing.T) {
	forEachEngine(t, func(t *testing.T, db *sql.DB, engine string) {
		s, ctx := newStore(db, engine), context.Background()
		r, h := mustCreate(t, s, "key-1")
		must(t, s.Start(ctx, "acme", r.ID, h, t0))
		must(t, s.RecordStep(ctx, "acme", r.ID, ok(PhaseExecute, 1), t0))
		must(t, s.BeginVerify(ctx, "acme", r.ID, t0))
		must(t, s.RecordVerify(ctx, "acme", r.ID, VerifyResult{OK: true}, t0))
		got, _ := s.Get(ctx, "acme", r.ID)
		if string(got.PlanJSON) != string(r.PlanJSON) || got.PlanHash != r.PlanHash || got.ApprovalID != "appr-1" {
			t.Fatal("plan, hash or approval id changed during a run")
		}
		if HashBytes(got.PlanJSON) != got.PlanHash {
			t.Fatal("stored hash does not match stored plan")
		}
		p, err := got.Plan()
		if err != nil || p.Resource.ID != "key-1" {
			t.Fatalf("decode: %v", err)
		}
	})
	src, err := os.ReadFile("store.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, col := range []string{"plan =", "plan_hash =", "approval_id ="} {
		for _, line := range strings.Split(string(src), "\n") {
			if strings.Contains(line, "UPDATE action_runs") && strings.Contains(line, col) {
				t.Errorf("store.go updates %q", col)
			}
		}
	}
}

// TestMigration000407RoundTrip rolls the table back and applies it again.
func TestMigration000407RoundTrip(t *testing.T) {
	forEachEngine(t, func(t *testing.T, db *sql.DB, engine string) {
		s := newStore(db, engine)
		r, _ := mustCreate(t, s, "key-1")
		_ = r
		if err := kkdb.RollbackMigration(db, engine, 406); err != nil {
			t.Fatalf("rollback: %v", err)
		}
		if _, err := db.Exec(`SELECT COUNT(*) FROM action_runs`); err == nil {
			t.Fatal("action_runs survived its rollback")
		}
		if err := kkdb.RunMigrations(db, engine); err != nil {
			t.Fatalf("re-apply: %v", err)
		}
		var n int
		if err := db.QueryRow(`SELECT COUNT(*) FROM action_runs`).Scan(&n); err != nil || n != 0 {
			t.Fatalf("after re-apply: n=%d err=%v", n, err)
		}
		mustCreate(t, s, "key-1")
	})
}
