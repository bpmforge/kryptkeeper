// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package cryptoact

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

// scriptAction is a fake action. Steps are idempotent by run id and step
// number, like a real executor must be, and the "resource" is the set of
// applied steps.
type scriptAction struct {
	mu      sync.Mutex
	applied map[int]bool // execute steps in effect
	undone  map[int]bool
	calls   map[string]int // "x1", "u1": number of times invoked

	failExec  map[int]error
	failUndo  map[int]error
	verifyErr error
	verifyBad int // verify returns not-ok this many times first
	// hooks run at the start of Execute(n) / after applying it, before the
	// worker can record it.
	beforeExec func(n int)
	afterExec  func(n int)
	// verifyHook / undoHook run at the start of Verify / Undo.
	verifyHook func()
	undoHook   func()
	// rollbackSeen / execRollback record whether the context of Undo / Execute carried the rollback mark.
	rollbackSeen, execRollback bool
}

func newScript() *scriptAction {
	return &scriptAction{applied: map[int]bool{}, undone: map[int]bool{}, calls: map[string]int{},
		failExec: map[int]error{}, failUndo: map[int]error{}}
}

func (a *scriptAction) Type() string { return "crypto.key.enable_rotation" }
func (a *scriptAction) Class() Class { return ClassA }
func (a *scriptAction) Plan(context.Context, PlanRequest) (Plan, error) {
	return testPlan(a.Type(), "key-1"), nil
}

func (a *scriptAction) Execute(ctx context.Context, in StepInput) error {
	a.mu.Lock()
	a.execRollback = a.execRollback || IsRollback(ctx)
	a.calls[fmt.Sprintf("x%d", in.Step.N)]++
	hook, after := a.beforeExec, a.afterExec
	a.mu.Unlock()
	if hook != nil {
		hook(in.Step.N)
	}
	a.mu.Lock()
	if err := a.failExec[in.Step.N]; err != nil {
		a.mu.Unlock()
		return err
	}
	a.applied[in.Step.N] = true
	a.mu.Unlock()
	if after != nil {
		after(in.Step.N)
	}
	return nil
}

func (a *scriptAction) Undo(ctx context.Context, in StepInput) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.rollbackSeen = a.rollbackSeen || IsRollback(ctx)
	a.calls[fmt.Sprintf("u%d", in.Step.N)]++
	if a.undoHook != nil {
		a.undoHook()
	}
	if err := a.failUndo[in.Step.N]; err != nil {
		return err
	}
	a.undone[in.Step.N] = true
	a.applied = map[int]bool{} // the single undo step restores the prior state
	return nil
}

func (a *scriptAction) Verify(_ context.Context, p Plan) (VerifyResult, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls["v"]++
	if a.verifyHook != nil {
		a.verifyHook()
	}
	if a.verifyErr != nil {
		return VerifyResult{}, a.verifyErr
	}
	if a.verifyBad > 0 {
		a.verifyBad--
		return VerifyResult{OK: false, Mismatches: []string{"rotation"}}, nil
	}
	if len(a.applied) != len(p.Steps) {
		return VerifyResult{OK: false, Mismatches: []string{"rotation"}}, nil
	}
	return VerifyResult{OK: true}, nil
}

func (a *scriptAction) pristine() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.applied) == 0
}

func (a *scriptAction) count(k string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.calls[k]
}

type workerEnv struct {
	store *Store
	w     *Worker
	act   *scriptAction
	run   Run
	hash  string
	clock time.Time
	attn  []Run
}

func newWorkerEnv(t *testing.T, db *sql.DB, engine string) *workerEnv {
	t.Helper()
	e := &workerEnv{store: newStore(db, engine), act: newScript(), clock: t0}
	reg := NewRegistry()
	if err := reg.Register(e.act); err != nil {
		t.Fatal(err)
	}
	e.w = &Worker{Store: e.store, Registry: reg,
		Now:         func() time.Time { e.clock = e.clock.Add(time.Millisecond); return e.clock },
		Sleep:       func(context.Context, time.Duration) {},
		OnAttention: func(_ context.Context, r Run) { e.attn = append(e.attn, r) },
	}
	e.run, e.hash = mustCreate(t, e.store, "key-1")
	return e
}

func (e *workerEnv) go_(t *testing.T) Run {
	t.Helper()
	r, err := e.w.Run(context.Background(), "acme", e.run.ID, e.hash)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	return r
}

func okRecs(recs []StepRecord) int {
	n := 0
	for _, r := range recs {
		if r.State == StepOK {
			n++
		}
	}
	return n
}

func TestWorkerHappyPath(t *testing.T) {
	forEachEngine(t, func(t *testing.T, db *sql.DB, engine string) {
		e := newWorkerEnv(t, db, engine)
		r := e.go_(t)
		if r.State != StateDone || okRecs(r.Steps) != 2 || r.Verify == nil || !r.Verify.OK {
			t.Fatalf("state %s steps %+v verify %+v", r.State, r.Steps, r.Verify)
		}
		if len(r.Undo) != 0 || e.act.count("u1") != 0 {
			t.Fatal("undo ran on a good run")
		}
		// A finished run is returned as is, nothing runs again.
		r2 := e.go_(t)
		if r2.State != StateDone || e.act.count("x1") != 1 {
			t.Fatal("terminal run was re-run")
		}
	})
}

func TestWorkerVerifyFailureUndoes(t *testing.T) {
	forEachEngine(t, func(t *testing.T, db *sql.DB, engine string) {
		e := newWorkerEnv(t, db, engine)
		e.act.verifyBad = 1000
		r := e.go_(t)
		if r.State != StateRolledBack || r.ErrorClass != "verify_failed" || r.Verify == nil || r.Verify.OK {
			t.Fatalf("state %s class %q verify %+v", r.State, r.ErrorClass, r.Verify)
		}
		if okRecs(r.Undo) != 1 || !e.act.pristine() || len(e.attn) != 0 {
			t.Fatalf("undo %+v pristine %v attn %d", r.Undo, e.act.pristine(), len(e.attn))
		}
	})
}

func TestWorkerVerifyRetryWindow(t *testing.T) {
	forEachEngine(t, func(t *testing.T, db *sql.DB, engine string) {
		e := newWorkerEnv(t, db, engine)
		e.w.VerifyWindow = time.Hour
		var slept int
		e.w.Sleep = func(context.Context, time.Duration) { slept++; e.clock = e.clock.Add(10 * time.Second) }
		e.act.verifyBad = 2 // eventually consistent: matches on the third read
		r := e.go_(t)
		if r.State != StateDone || e.act.count("v") != 3 || slept != 2 {
			t.Fatalf("state %s reads %d sleeps %d", r.State, e.act.count("v"), slept)
		}
		// Window runs out: fails and rolls back.
		e2 := newWorkerEnv(t, db, engine)
		e2.w.VerifyWindow = 25 * time.Second
		e2.w.Sleep = func(context.Context, time.Duration) { e2.clock = e2.clock.Add(10 * time.Second) }
		e2.act.verifyBad = 1000
		if r := e2.go_(t); r.State != StateRolledBack {
			t.Fatalf("state %s", r.State)
		}
	})
}

func TestWorkerVerifyErrorIsClassOnly(t *testing.T) {
	forEachEngine(t, func(t *testing.T, db *sql.DB, engine string) {
		e := newWorkerEnv(t, db, engine)
		e.act.verifyErr = errors.New("read failed AKIA-SECRET-VALUE")
		r := e.go_(t)
		if r.State != StateRolledBack || r.Verify == nil || len(r.Verify.Mismatches) != 1 || r.Verify.Mismatches[0] != ClassVerifyError {
			t.Fatalf("state %s verify %+v", r.State, r.Verify)
		}
		assertNoLeak(t, r)
	})
}

func assertNoLeak(t *testing.T, r Run) {
	t.Helper()
	dump := fmt.Sprintf("%+v", r.Steps) + fmt.Sprintf("%+v", r.Undo) + fmt.Sprintf("%+v", r.Verify) + r.ErrorClass
	if strings.Contains(dump, "SECRET") || strings.Contains(dump, "AKIA") {
		t.Fatalf("provider error text reached the run record: %s", dump)
	}
}

func TestWorkerFailedStepUndoes(t *testing.T) {
	forEachEngine(t, func(t *testing.T, db *sql.DB, engine string) {
		e := newWorkerEnv(t, db, engine)
		e.act.failExec[2] = errors.New("boom SECRET")
		r := e.go_(t)
		if r.State != StateRolledBack || r.ErrorClass != ClassStepError {
			t.Fatalf("state %s class %q", r.State, r.ErrorClass)
		}
		if okRecs(r.Steps) != 1 || len(r.Steps) != 2 || r.Steps[1].State != StepFailed || r.Steps[1].ErrorClass != ClassStepError {
			t.Fatalf("steps %+v", r.Steps)
		}
		if okRecs(r.Undo) != 1 || !e.act.pristine() || e.act.count("v") != 0 {
			t.Fatalf("undo %+v verify calls %d", r.Undo, e.act.count("v"))
		}
		assertNoLeak(t, r)
	})
}

func TestWorkerPreconditionFirstStepChangesNothing(t *testing.T) {
	forEachEngine(t, func(t *testing.T, db *sql.DB, engine string) {
		e := newWorkerEnv(t, db, engine)
		e.act.failExec[1] = fmt.Errorf("drift: %w", ErrPrecondition)
		r := e.go_(t)
		if r.State != StatePreconditionFailed || len(r.Steps) != 0 || len(r.Undo) != 0 || e.act.count("u1") != 0 {
			t.Fatalf("state %s steps %+v", r.State, r.Steps)
		}
	})
}

func TestWorkerPreconditionLaterStepUndoes(t *testing.T) {
	forEachEngine(t, func(t *testing.T, db *sql.DB, engine string) {
		e := newWorkerEnv(t, db, engine)
		e.act.failExec[2] = ErrPrecondition
		r := e.go_(t)
		if r.State != StateRolledBack || r.ErrorClass != ClassPrecond || !e.act.pristine() {
			t.Fatalf("state %s class %s", r.State, r.ErrorClass)
		}
	})
}

func TestWorkerUndoFailureNeedsAttention(t *testing.T) {
	forEachEngine(t, func(t *testing.T, db *sql.DB, engine string) {
		e := newWorkerEnv(t, db, engine)
		e.act.verifyBad = 1000
		e.act.failUndo[1] = errors.New("undo denied SECRET")
		r := e.go_(t)
		if r.State != StateNeedsAttention || len(r.Undo) != 1 || r.Undo[0].ErrorClass != ClassUndoError {
			t.Fatalf("state %s undo %+v", r.State, r.Undo)
		}
		if len(e.attn) != 1 || e.attn[0].State != StateNeedsAttention || e.attn[0].ID != r.ID {
			t.Fatalf("attention hook calls %d", len(e.attn))
		}
		assertNoLeak(t, r)
		if again := e.go_(t); again.State != StateNeedsAttention || len(e.attn) != 1 {
			t.Fatal("terminal run re-notified")
		}
	})
}

func TestWorkerUndoFailureAfterStepFailure(t *testing.T) {
	forEachEngine(t, func(t *testing.T, db *sql.DB, engine string) {
		e := newWorkerEnv(t, db, engine)
		e.act.failExec[1] = errors.New("x")
		e.act.failUndo[1] = errors.New("y")
		if r := e.go_(t); r.State != StateNeedsAttention || r.ErrorClass != ClassStepError {
			t.Fatalf("state %s class %s", r.State, r.ErrorClass)
		}
	})
}

// errCrash marks the simulated kill of the hub process.
var errCrash = errors.New("simulated crash")

// crashRun runs the worker in a context that the hook cancels, as a killed
// process would stop, and returns the error.
func (e *workerEnv) crashRun(t *testing.T, arm func(cancel context.CancelFunc)) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	arm(cancel)
	r, err := e.w.Run(ctx, "acme", e.run.ID, e.hash)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("crash did not stop the worker: state %s err %v", r.State, err)
	}
	if r.State.Terminal() {
		t.Fatalf("crashed run is terminal: %s", r.State)
	}
}

func TestWorkerResumeAtEveryStepBoundary(t *testing.T) {
	steps := len(testPlan("x", "key-1").Steps)
	type point struct {
		name string
		arm  func(e *workerEnv, n int, cancel context.CancelFunc)
	}
	points := []point{
		{"before step", func(e *workerEnv, n int, cancel context.CancelFunc) {
			e.act.beforeExec = func(k int) {
				if k == n {
					cancel()
				}
			}
			// The worker's ctx check happens after Execute returns, so make
			// the step itself fail the way a killed call would.
			e.act.failExec[n] = errCrash
		}},
		{"applied but not recorded", func(e *workerEnv, n int, cancel context.CancelFunc) {
			e.act.afterExec = func(k int) {
				if k == n {
					cancel()
				}
			}
			e.act.beforeExec = func(k int) {
				if k == n {
					cancel() // process dies as the call returns; ctx is gone before the record
				}
			}
		}},
	}
	for _, p := range points {
		for n := 1; n <= steps; n++ {
			t.Run(fmt.Sprintf("%s %d", p.name, n), func(t *testing.T) {
				forEachEngine(t, func(t *testing.T, db *sql.DB, engine string) {
					e := newWorkerEnv(t, db, engine)
					e.crashRun(t, func(cancel context.CancelFunc) { p.arm(e, n, cancel) })
					cur, _ := e.store.Get(context.Background(), "acme", e.run.ID)
					if cur.State != StateRunning || cur.NextStep() > n {
						t.Fatalf("after crash: state %s next %d", cur.State, cur.NextStep())
					}
					// Fresh hub, fresh worker, same store; the fault is gone.
					e.act.beforeExec, e.act.afterExec = nil, nil
					delete(e.act.failExec, n)
					r := e.go_(t)
					if r.State != StateDone || okRecs(r.Steps) != steps || len(r.Steps) != steps {
						t.Fatalf("state %s steps %+v", r.State, r.Steps)
					}
					for k := 1; k < n; k++ {
						if got := e.act.count(fmt.Sprintf("x%d", k)); got != 1 {
							t.Fatalf("step %d already recorded but ran %d times", k, got)
						}
					}
					if !r.Verify.OK || len(e.act.applied) != steps {
						t.Fatal("resource not in the plan state")
					}
				})
			})
		}
	}
}

func TestWorkerResumeAfterLastStepVerifies(t *testing.T) {
	forEachEngine(t, func(t *testing.T, db *sql.DB, engine string) {
		e := newWorkerEnv(t, db, engine)
		// The hub dies on the first Verify: all steps recorded, state verifying.
		e.crashRun(t, func(cancel context.CancelFunc) { e.act.verifyHook = cancel })
		cur, _ := e.store.Get(context.Background(), "acme", e.run.ID)
		if cur.State != StateVerifying || cur.NextStep() != 3 {
			t.Fatalf("state %s next %d", cur.State, cur.NextStep())
		}
		e.act.verifyHook = nil
		r := e.go_(t)
		if r.State != StateDone || e.act.count("x1") != 1 || e.act.count("x2") != 1 {
			t.Fatalf("state %s", r.State)
		}
	})
}

func TestWorkerResumeDuringRollback(t *testing.T) {
	forEachEngine(t, func(t *testing.T, db *sql.DB, engine string) {
		e := newWorkerEnv(t, db, engine)
		e.act.failExec[2] = errors.New("x")
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		e.act.undoHook = cancel
		if _, err := e.w.Run(ctx, "acme", e.run.ID, e.hash); !errors.Is(err, context.Canceled) {
			t.Fatalf("err %v", err)
		}
		cur, _ := e.store.Get(context.Background(), "acme", e.run.ID)
		if cur.State != StateRollingBack {
			t.Fatalf("state %s", cur.State)
		}
		e.act.undoHook = nil
		r := e.go_(t)
		if r.State != StateRolledBack || !e.act.pristine() {
			t.Fatalf("state %s", r.State)
		}
	})
}

func TestWorkerKillSwitchMidRun(t *testing.T) {
	forEachEngine(t, func(t *testing.T, db *sql.DB, engine string) {
		e := newWorkerEnv(t, db, engine)
		var off bool
		e.w.Killed = func() bool { return off }
		e.act.afterExec = func(n int) {
			if n == 1 {
				off = true // flipped while step 1 is in flight
			}
		}
		r := e.go_(t)
		if r.State != StateRolledBack || r.ErrorClass != ClassKillSwitch {
			t.Fatalf("state %s class %s", r.State, r.ErrorClass)
		}
		// Step 1 finished and was recorded, step 2 never started, undo ran.
		if okRecs(r.Steps) != 1 || e.act.count("x2") != 0 || okRecs(r.Undo) != 1 || !e.act.pristine() || e.act.count("v") != 0 {
			t.Fatalf("steps %+v undo %+v", r.Steps, r.Undo)
		}
	})
}

func TestWorkerKillSwitchBeforeFirstStep(t *testing.T) {
	forEachEngine(t, func(t *testing.T, db *sql.DB, engine string) {
		e := newWorkerEnv(t, db, engine)
		e.w.Killed = func() bool { return true }
		r := e.go_(t)
		if r.State != StateRolledBack || r.ErrorClass != ClassKillSwitch || e.act.count("x1") != 0 || e.act.count("u1") != 0 {
			t.Fatalf("state %s", r.State)
		}
	})
}

func TestWorkerKillSwitchIgnoredDuringRollback(t *testing.T) {
	forEachEngine(t, func(t *testing.T, db *sql.DB, engine string) {
		e := newWorkerEnv(t, db, engine)
		e.act.verifyBad = 1000
		e.w.Killed = func() bool { return e.act.count("v") > 0 } // flips once verify ran
		if r := e.go_(t); r.State != StateRolledBack {
			t.Fatalf("state %s", r.State)
		}
	})
}

func TestWorkerStartRefusals(t *testing.T) {
	forEachEngine(t, func(t *testing.T, db *sql.DB, engine string) {
		e := newWorkerEnv(t, db, engine)
		_, err := e.w.Run(context.Background(), "acme", e.run.ID, "wrong-hash")
		if !errors.Is(err, ErrPlanHashMismatch) || e.act.count("x1") != 0 {
			t.Fatalf("err %v", err)
		}
		cur, _ := e.store.Get(context.Background(), "acme", e.run.ID)
		if cur.State != StateCancelled {
			t.Fatalf("state %s", cur.State)
		}
		if _, err := e.w.Run(context.Background(), "other", e.run.ID, e.hash); !errors.Is(err, ErrRunNotFound) {
			t.Fatalf("cross-tenant: %v", err)
		}
	})
}

func TestWorkerUnregisteredTypeStaysResumable(t *testing.T) {
	forEachEngine(t, func(t *testing.T, db *sql.DB, engine string) {
		e := newWorkerEnv(t, db, engine)
		e.w.Registry = NewRegistry()
		if _, err := e.w.Run(context.Background(), "acme", e.run.ID, e.hash); !errors.Is(err, ErrUnknownType) {
			t.Fatalf("err %v", err)
		}
	})
}

// The worker marks the context of every undo step as a rollback, and of no
// forward step.
func TestWorkerMarksRollbackContext(t *testing.T) {
	forEachEngine(t, func(t *testing.T, db *sql.DB, engine string) {
		e := newWorkerEnv(t, db, engine)
		e.act.failExec[2] = errors.New("boom")
		r := e.go_(t)
		if r.State != StateRolledBack {
			t.Fatalf("state %s", r.State)
		}
		if !e.act.rollbackSeen || e.act.execRollback {
			t.Fatalf("undo marked = %v, execute marked = %v", e.act.rollbackSeen, e.act.execRollback)
		}
	})
}
