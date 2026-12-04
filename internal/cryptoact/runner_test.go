// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package cryptoact

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func newRunner(e *workerEnv) *Runner {
	e.w.Now = func() time.Time { return t0.Add(time.Minute) }
	return &Runner{Store: e.store, Worker: e.w, MaxConcurrent: 2}
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if ok() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestRunnerDrivesApprovedAndResumesCrashedRuns(t *testing.T) {
	forEachEngine(t, func(t *testing.T, db *sql.DB, engine string) {
		e := newWorkerEnv(t, db, engine)
		r := newRunner(e)
		r.Logf = t.Logf
		ctx := context.Background()

		// A second run a crash left in running with its first step recorded.
		crashed, h2 := mustCreate(t, e.store, "key-2")
		if err := e.store.Start(ctx, "acme", crashed.ID, h2, t0.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		if err := e.store.RecordStep(ctx, "acme", crashed.ID, StepRecord{Phase: PhaseExecute, N: 1, State: StepOK}, t0); err != nil {
			t.Fatal(err)
		}
		e.act.applied[1] = true // the step the crashed run had already carried out
		refs, err := e.store.ListActive(ctx, 0)
		if err != nil || len(refs) != 2 {
			t.Fatalf("active: %v %v", refs, err)
		}
		// The fake is one shared resource, so the runs are driven one at a time.
		r.MaxConcurrent = 1
		for i := 0; i < 2; i++ {
			n, err := r.Poll(ctx)
			if err != nil || n != 1 {
				t.Fatalf("poll %d started %d: %v", i, n, err)
			}
			r.Wait()
		}
		for _, id := range []string{e.run.ID, crashed.ID} {
			got, _ := e.store.Get(ctx, "acme", id)
			if got.State != StateDone {
				t.Errorf("run %s: %s", id, got.State)
			}
		}
		// The resumed run skipped its recorded step 1: only the first run executed it.
		if e.act.count("x1") != 1 || e.act.count("x2") != 2 {
			t.Errorf("x1 %d x2 %d", e.act.count("x1"), e.act.count("x2"))
		}
		if refs, _ := e.store.ListActive(ctx, 0); len(refs) != 0 {
			t.Errorf("terminal runs still listed: %v (e.run %s, crashed %s)", refs, e.run.ID, crashed.ID)
		}
		if n, _ := r.Poll(ctx); n != 0 {
			t.Errorf("nothing left to start, got %d", n)
		}
	})
}

func TestRunnerBoundsConcurrencyAndNeverDoubleDispatches(t *testing.T) {
	forEachEngine(t, func(t *testing.T, db *sql.DB, engine string) {
		e := newWorkerEnv(t, db, engine)
		r := newRunner(e)
		r.MaxConcurrent = 1
		mustCreate(t, e.store, "key-2")
		release := make(chan struct{})
		var running, peak atomic.Int32
		e.act.beforeExec = func(int) {
			cur := running.Add(1)
			for {
				p := peak.Load()
				if cur <= p || peak.CompareAndSwap(p, cur) {
					break
				}
			}
			<-release
			running.Add(-1)
		}
		ctx := context.Background()
		if n, _ := r.Poll(ctx); n != 1 {
			t.Fatalf("first poll started %d, want 1 (bound)", n)
		}
		waitFor(t, "first run executing", func() bool { return running.Load() == 1 })
		if n, _ := r.Poll(ctx); n != 0 {
			t.Fatalf("second poll started %d while at the bound", n)
		}
		close(release)
		r.Wait()
		if n, _ := r.Poll(ctx); n != 1 {
			t.Fatalf("next poll started %d, want the second run", n)
		}
		r.Wait()
		if peak.Load() != 1 {
			t.Errorf("peak concurrency %d", peak.Load())
		}
	})
}

func TestRunnerLeaderGate(t *testing.T) {
	forEachEngine(t, func(t *testing.T, db *sql.DB, engine string) {
		e := newWorkerEnv(t, db, engine)
		r := newRunner(e)
		lead := false
		r.Leader = func(context.Context) bool { return lead }
		if n, _ := r.Poll(context.Background()); n != 0 {
			t.Fatal("a follower drove a run")
		}
		lead = true
		if n, _ := r.Poll(context.Background()); n != 1 {
			t.Fatal("the leader did not")
		}
		r.Wait()
	})
}

// A persistent error (unknown action type) backs off instead of spinning.
func TestRunnerBacksOffOnPersistentError(t *testing.T) {
	forEachEngine(t, func(t *testing.T, db *sql.DB, engine string) {
		e := newWorkerEnv(t, db, engine)
		r := newRunner(e)
		e.w.Registry = NewRegistry() // nothing registered: ErrUnknownType
		clock := t0.Add(time.Minute)
		r.now = func() time.Time { return clock }
		var logged []string
		var mu sync.Mutex
		r.Logf = func(f string, a ...any) { mu.Lock(); logged = append(logged, f); mu.Unlock() }
		ctx := context.Background()
		if n, _ := r.Poll(ctx); n != 1 {
			t.Fatal("first poll")
		}
		r.Wait()
		if n, _ := r.Poll(ctx); n != 0 {
			t.Fatal("polled again inside the backoff")
		}
		clock = clock.Add(10 * time.Minute)
		if n, _ := r.Poll(ctx); n != 1 {
			t.Fatal("did not retry after the backoff")
		}
		r.Wait()
		if ErrorKind(errors.New("x")) != "worker_error" || ErrorKind(ErrUnknownType) != "unknown_type" || ErrorKind(context.Canceled) != "interrupted" {
			t.Error("error kinds")
		}
	})
}

// Run stops on cancel after in-flight runs finish within the grace period.
func TestRunnerRunStopsGracefully(t *testing.T) {
	forEachEngine(t, func(t *testing.T, db *sql.DB, engine string) {
		e := newWorkerEnv(t, db, engine)
		r := newRunner(e)
		r.Interval = 10 * time.Millisecond
		r.Grace = 2 * time.Second
		gate := make(chan struct{})
		var started atomic.Bool
		e.act.beforeExec = func(int) { started.Store(true); <-gate }
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { r.Run(ctx); close(done) }()
		waitFor(t, "run executing", started.Load)
		cancel()
		select {
		case <-done:
			t.Fatal("Run returned while a step was still running inside the grace period")
		case <-time.After(100 * time.Millisecond):
		}
		close(gate)
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("Run did not return after the step finished")
		}
		got, _ := e.store.Get(context.Background(), "acme", e.run.ID)
		if got.State != StateDone && got.State.Terminal() == false && got.State != StateVerifying && got.State != StateRunning {
			t.Errorf("state %s", got.State)
		}
	})
}

func TestInvertedPlan(t *testing.T) {
	p := testPlan("crypto.key.enable_rotation", "key-1")
	inv, err := InvertedPlan(p, t0.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if inv.Steps[0].Call != "DisableKeyRotation" || inv.Undo[0].Call != "EnableKeyRotation" || len(inv.Undo) != 2 {
		t.Errorf("steps %+v undo %+v", inv.Steps, inv.Undo)
	}
	if inv.Before["rotation"] != "on" || inv.After["rotation"] != "off" || inv.PlannedAt != t0.Add(time.Hour).Format(TimeFormat) {
		t.Errorf("states %+v %+v %s", inv.Before, inv.After, inv.PlannedAt)
	}
	inv.Before["rotation"] = "changed"
	if p.After["rotation"] != "on" {
		t.Error("inverted plan shares maps with the original")
	}
	back, err := InvertedPlan(inv, t0)
	if err != nil || back.Steps[0].Call != "EnableKeyRotation" {
		t.Errorf("double inversion: %v", err)
	}
	b := p
	b.Class, b.RetainUntil = ClassB, t0.Format(TimeFormat)
	if _, err := InvertedPlan(b, t0); !errors.Is(err, ErrNotUndoable) {
		t.Errorf("class B: %v", err)
	}
	n := p
	n.Undo = nil
	if _, err := InvertedPlan(n, t0); !errors.Is(err, ErrInvalidPlan) {
		t.Errorf("no undo steps: %v", err)
	}
}

// The approval handler creates a run and starts it in two steps; the runner
// leaves a young approved run alone so it cannot start it in between.
func TestRunnerLeavesYoungApprovedRunsAlone(t *testing.T) {
	forEachEngine(t, func(t *testing.T, db *sql.DB, engine string) {
		e := newWorkerEnv(t, db, engine)
		r := newRunner(e)
		r.now = func() time.Time { return t0.Add(5 * time.Second) } // run created at t0
		if n, _ := r.Poll(context.Background()); n != 0 {
			t.Fatal("started a run created 5s ago")
		}
		r.now = func() time.Time { return t0.Add(time.Minute) }
		if n, _ := r.Poll(context.Background()); n != 1 {
			t.Fatal("did not start it once it was old enough")
		}
		r.Wait()
	})
}
