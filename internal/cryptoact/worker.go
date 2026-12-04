// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package cryptoact

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// Error classes the worker records. They are short codes; a provider error
// message never reaches a run record, a log line or a hook (D-383).
const (
	ClassStepError   = "step_error"
	ClassPrecond     = "precondition_failed"
	ClassKillSwitch  = "kill_switch"
	ClassVerifyError = "verify_error"
	ClassUndoError   = "undo_error"
)

// DefaultVerifyWindow is the total time Verify may keep disagreeing before the
// run is verify_failed, for eventually consistent providers (W46-01 section 9).
const DefaultVerifyWindow = 30 * time.Second

// ErrUnknownState is returned for a stored run in a state the worker cannot move.
var ErrUnknownState = errors.New("run is in a state the worker cannot continue")

// Worker executes approved runs. Every field but Store and Registry is
// optional. The worker keeps no state of its own: all progress is in the
// Store, so a fresh Worker resumes any run after a crash.
type Worker struct {
	Store    *Store
	Registry *Registry
	// Killed is the kill switch, read before every execute step. Once it
	// reads true the run stops after the current step and rolls back. It is
	// not read during rollback, because an undo must be allowed to finish.
	Killed func() bool
	// Now is the clock; time.Now when nil.
	Now func() time.Time
	// Sleep waits between verify attempts; a context-aware sleep when nil.
	Sleep func(ctx context.Context, d time.Duration)
	// VerifyWindow is the total retry time for a mismatching or failing
	// Verify. Zero means a single attempt; use DefaultVerifyWindow in production.
	VerifyWindow time.Duration
	// VerifyInterval is the pause between verify attempts (default 2s).
	VerifyInterval time.Duration
	// OnAttention is called once when a run ends needs_attention, so the
	// caller can raise the high finding and the notification. The run it
	// receives carries error classes only.
	OnAttention func(ctx context.Context, run Run)
}

func (w *Worker) now() time.Time {
	if w.Now != nil {
		return w.Now()
	}
	return time.Now()
}

func (w *Worker) killed() bool { return w.Killed != nil && w.Killed() }

func (w *Worker) sleep(ctx context.Context, d time.Duration) {
	if w.Sleep != nil {
		w.Sleep(ctx, d)
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// Run drives one run to a terminal state, or resumes it from wherever a crash
// left it. approvedHash is the hash the approver approved and is only used to
// start a run still in approved. The returned run is the stored final state.
// An error means the worker could not continue (context done, store failure);
// the run stays where it is and a later call resumes it.
func (w *Worker) Run(ctx context.Context, tenant, runID, approvedHash string) (Run, error) {
	for {
		r, err := w.Store.Get(ctx, tenant, runID)
		if err != nil {
			return Run{}, err
		}
		if r.State.Terminal() {
			return r, nil
		}
		if err := ctx.Err(); err != nil {
			return r, err
		}
		switch r.State {
		case StateApproved:
			err = w.Store.Start(ctx, tenant, runID, approvedHash, w.now())
		case StateRunning:
			err = w.execute(ctx, r)
		case StateVerifying:
			err = w.verify(ctx, r)
		case StateRollingBack:
			err = w.rollback(ctx, r)
		default:
			err = fmt.Errorf("%w: %s", ErrUnknownState, r.State)
		}
		if err != nil {
			// A start refusal cancels the run; report its final state.
			if cur, gerr := w.Store.Get(ctx, tenant, runID); gerr == nil && cur.State.Terminal() {
				return cur, err
			}
			return r, err
		}
	}
}

func (w *Worker) action(r Run) (Action, Plan, error) {
	// The approver approved one plan. A stored plan that no longer hashes to
	// its stored hash (edited behind the store, W46-14) is never executed,
	// verified or undone in any phase; the run stays where it is for an
	// operator, not for the executor, to deal with.
	if HashBytes(r.PlanJSON) != r.PlanHash {
		return nil, Plan{}, ErrPlanHashMismatch
	}
	p, err := r.Plan()
	if err != nil {
		return nil, Plan{}, err
	}
	a, err := w.Registry.Get(p.ActionType)
	return a, p, err
}

func errorClass(err error) string {
	if errors.Is(err, ErrPrecondition) {
		return ClassPrecond
	}
	return ClassStepError
}

// execute runs the remaining execute steps. It returns nil after moving the
// run to verifying or rolling_back (or a terminal state), so Run re-reads it.
func (w *Worker) execute(ctx context.Context, r Run) error {
	act, plan, err := w.action(r)
	if err != nil {
		return err
	}
	// A failed record with no ok record after it means a crash between the
	// failure and BeginRollback: finish that decision instead of retrying.
	for _, s := range r.Steps {
		if s.State == StepFailed && s.N >= r.NextStep() {
			return w.Store.BeginRollback(ctx, r.Tenant, r.ID, s.ErrorClass, w.now())
		}
	}
	for n := r.NextStep(); n <= len(plan.Steps); n++ {
		if w.killed() {
			return w.stop(ctx, r, n, ClassKillSwitch)
		}
		in := StepInput{Tenant: r.Tenant, RunID: r.ID, Plan: plan, Step: plan.Steps[n-1]}
		if err := act.Execute(ctx, in); err != nil {
			if ctx.Err() != nil {
				return ctx.Err() // shutdown, not a failure: resume later
			}
			class := errorClass(err)
			if class == ClassPrecond && n == 1 && len(r.Steps) == 0 {
				// Nothing was changed and nothing is recorded.
				return w.Store.FailPrecondition(ctx, r.Tenant, r.ID, w.now())
			}
			rec := StepRecord{Phase: PhaseExecute, N: n, State: StepFailed, ErrorClass: class}
			if err := w.Store.RecordStep(ctx, r.Tenant, r.ID, rec, w.now()); err != nil {
				return err
			}
			return w.Store.BeginRollback(ctx, r.Tenant, r.ID, class, w.now())
		}
		rec := StepRecord{Phase: PhaseExecute, N: n, State: StepOK}
		if err := w.Store.RecordStep(ctx, r.Tenant, r.ID, rec, w.now()); err != nil {
			return err
		}
	}
	return w.Store.BeginVerify(ctx, r.Tenant, r.ID, w.now())
}

// stop ends the execute phase early. When no step ran there is nothing to
// undo, so the run goes straight through rolling_back to rolled_back.
func (w *Worker) stop(ctx context.Context, r Run, next int, class string) error {
	if err := w.Store.BeginRollback(ctx, r.Tenant, r.ID, class, w.now()); err != nil {
		return err
	}
	if next == 1 && len(r.Steps) == 0 {
		return w.Store.FinishRollback(ctx, r.Tenant, r.ID, true, w.now())
	}
	return nil
}

// verify reads the resource back, retrying within VerifyWindow, and records
// the result: done on a match, rolling_back otherwise.
func (w *Worker) verify(ctx context.Context, r Run) error {
	act, plan, err := w.action(r)
	if err != nil {
		return err
	}
	start := w.now()
	var res VerifyResult
	for {
		v, verr := act.Verify(ctx, plan)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		switch {
		case verr != nil:
			res = VerifyResult{OK: false, Mismatches: []string{ClassVerifyError}}
		default:
			res = VerifyResult{OK: v.OK, Mismatches: v.Mismatches}
		}
		if res.OK || w.now().Sub(start) >= w.VerifyWindow {
			break
		}
		interval := w.VerifyInterval
		if interval <= 0 {
			interval = 2 * time.Second
		}
		w.sleep(ctx, interval)
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	if res.OK {
		res.Mismatches = nil
	}
	return w.Store.RecordVerify(ctx, r.Tenant, r.ID, res, w.now())
}

// rollback runs the remaining undo steps. The first failing undo step ends
// the run needs_attention; success ends it rolled_back.
func (w *Worker) rollback(ctx context.Context, r Run) error {
	act, plan, err := w.action(r)
	if err != nil {
		return err
	}
	for n := r.NextUndoStep(); n <= len(plan.Undo); n++ {
		in := StepInput{Tenant: r.Tenant, RunID: r.ID, Plan: plan, Step: plan.Undo[n-1]}
		if err := act.Undo(WithRollback(ctx), in); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			rec := StepRecord{Phase: PhaseUndo, N: n, State: StepFailed, ErrorClass: ClassUndoError}
			if err := w.Store.RecordStep(ctx, r.Tenant, r.ID, rec, w.now()); err != nil {
				return err
			}
			return w.attention(ctx, r)
		}
		rec := StepRecord{Phase: PhaseUndo, N: n, State: StepOK}
		if err := w.Store.RecordStep(ctx, r.Tenant, r.ID, rec, w.now()); err != nil {
			return err
		}
	}
	return w.Store.FinishRollback(ctx, r.Tenant, r.ID, true, w.now())
}

func (w *Worker) attention(ctx context.Context, r Run) error {
	if err := w.Store.FinishRollback(ctx, r.Tenant, r.ID, false, w.now()); err != nil {
		return err
	}
	if w.OnAttention != nil {
		if cur, err := w.Store.Get(ctx, r.Tenant, r.ID); err == nil {
			w.OnAttention(ctx, cur)
		}
	}
	return nil
}
