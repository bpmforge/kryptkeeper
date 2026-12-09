// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package cryptoact

import (
	"context"
	"errors"
	"fmt"
)

// ErrUndoOfUndo is what Undo answers for the plan of an undo run: an undo that
// fails part-way is left to an operator (the run ends needs_attention), it is
// never rolled forward by re-running the original steps.
var ErrUndoOfUndo = errors.New("an undo run is not rolled back")

// Invertible is implemented by a class B action that defines its own undo, so
// the run API may offer an undo proposal for one of its done runs.
type Invertible interface {
	Action
	// InvertsClassB reports that InvertedPlanFor may invert this type's plans.
	InvertsClassB() bool
}

// IsInvertibleB reports whether a is an action whose done class B runs may be
// undone through a new proposal.
func IsInvertibleB(a Action) bool {
	i, ok := a.(Invertible)
	return ok && a.Class() == ClassB && i.InvertsClassB()
}

// ReversibleB wraps a class B action whose Undo steps are safe to run as the
// steps of a separately approved run. The inverted plan (InvertedPlanFor) lists
// the action's undo steps as its steps; the wrapper hands each one to the
// action's Undo with the plan in its original form, and verifies the reverted
// state with VerifyReverted. Everything else passes through untouched.
type ReversibleB struct {
	Action
	// VerifyReverted reads the resource back after an undo run. The plan is in
	// the form of the run that was undone.
	VerifyReverted func(ctx context.Context, original Plan) (VerifyResult, error)
	// CanUndo, when set, is asked before the first step of an undo run whether
	// there is still something to go back to (the previous version is kept, the
	// privileged credential still exists). An error stops the run before it
	// changes anything: it ends precondition_failed. original is the plan of the
	// run that is being undone.
	CanUndo func(ctx context.Context, tenant string, original Plan) error
}

// InvertsClassB marks the wrapped type as invertible.
func (ReversibleB) InvertsClassB() bool { return true }

func (w ReversibleB) Execute(ctx context.Context, in StepInput) error {
	if !IsInverted(in.Plan) {
		return w.Action.Execute(ctx, in)
	}
	orig := Uninverted(in.Plan)
	n := in.Step.N
	if n < 1 || n > len(orig.Undo) || orig.Undo[n-1].Call != in.Step.Call || orig.Undo[n-1].Target != in.Step.Target {
		return fmt.Errorf("%w: step does not belong to the plan", ErrInvalidPlan)
	}
	if n == 1 && w.CanUndo != nil {
		if err := w.CanUndo(ctx, in.Tenant, orig); err != nil {
			return fmt.Errorf("%w: %v", ErrPrecondition, err)
		}
	}
	in.Plan, in.Step = orig, orig.Undo[n-1]
	return w.Action.Undo(ctx, in)
}

func (w ReversibleB) Verify(ctx context.Context, plan Plan) (VerifyResult, error) {
	if !IsInverted(plan) {
		return w.Action.Verify(ctx, plan)
	}
	if w.VerifyReverted == nil {
		return VerifyResult{}, ErrInvalidPlan
	}
	return w.VerifyReverted(ctx, Uninverted(plan))
}

func (w ReversibleB) Undo(ctx context.Context, in StepInput) error {
	if IsInverted(in.Plan) {
		return ErrUndoOfUndo
	}
	return w.Action.Undo(ctx, in)
}
