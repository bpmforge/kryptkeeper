// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package cryptoact

import (
	"errors"
	"fmt"
	"maps"
	"time"
)

// ErrNotUndoable is returned when a run cannot be undone after it is done.
var ErrNotUndoable = errors.New("run cannot be undone")

// InvertedPlan is the plan of an undo proposal for a finished run (D-383:
// after done, undo is a new proposal that needs its own approval). It is the
// run's plan turned around: the undo steps become the steps, the steps become
// the undo, and before and after swap. The action type is unchanged, so the
// same executor, class and approval rules apply; the executors' Execute and
// Undo take the same step shape, and Verify compares the read-back state with
// After, which is now the state before the first run. Only class A plans are
// inverted here; see InvertedPlanFor for class B. now stamps PlannedAt so the
// new plan is fresh.
func InvertedPlan(p Plan, now time.Time) (Plan, error) {
	return InvertedPlanFor(p, now, nil)
}

// InvertedMarker is the key an inverted class B plan carries in Before, so an
// executor can tell the plan of an undo run from the plan of a forward run.
const InvertedMarker = "inverted_run"

// InvertedRetain is how long the inverted class B plan stays valid: it has no
// old object to keep, but Validate wants a retention time on every class B plan.
const InvertedRetain = 24 * time.Hour

// InvertedPlanFor is InvertedPlan with a decision for class B: a class B plan
// is inverted only when invertible(p.ActionType) says the action defines its
// own undo (see ReversibleB), and the plan has undo steps. A class B plan
// keeps its old object for a stated period, so the inverse is the action's own
// undo steps run as a new, separately approved run (D-383); the inverted plan
// is marked in Before so the wrapper routes its steps to the action's Undo.
func InvertedPlanFor(p Plan, now time.Time, invertible func(actionType string) bool) (Plan, error) {
	switch {
	case p.Class == ClassA:
	case p.Class == ClassB && invertible != nil && invertible(p.ActionType):
	default:
		return Plan{}, fmt.Errorf("%w: this class is not inverted", ErrNotUndoable)
	}
	inv := Plan{
		ActionType: p.ActionType,
		Class:      p.Class,
		Resource:   p.Resource,
		Before:     maps.Clone(p.After),
		After:      maps.Clone(p.Before),
		Steps:      cloneSteps(p.Undo),
		Undo:       cloneSteps(p.Steps),
		PlannedAt:  now.UTC().Format(TimeFormat),
	}
	if p.Class == ClassB {
		if IsInverted(p) {
			return Plan{}, fmt.Errorf("%w: an undo run is not undone again", ErrNotUndoable)
		}
		if inv.Before == nil {
			inv.Before = map[string]string{}
		}
		inv.Before[InvertedMarker] = "true"
		inv.RetainUntil = now.UTC().Add(InvertedRetain).Format(TimeFormat)
	}
	if err := inv.Validate(); err != nil {
		return Plan{}, err
	}
	return inv, nil
}

// IsInverted reports whether p is the inverted plan of a class B run.
func IsInverted(p Plan) bool { return p.Class == ClassB && p.Before[InvertedMarker] == "true" }

// Uninverted turns an inverted class B plan back into the form of the run it
// undoes: the steps and the undo steps swap again and the marker goes. The
// action's own Undo and Verify read that form.
func Uninverted(p Plan) Plan {
	out := p
	out.Before, out.After = maps.Clone(p.After), maps.Clone(p.Before)
	delete(out.After, InvertedMarker)
	out.Steps, out.Undo = cloneSteps(p.Undo), cloneSteps(p.Steps)
	return out
}

func cloneSteps(in []PlannedStep) []PlannedStep {
	out := make([]PlannedStep, len(in))
	for i, s := range in {
		s.Params, s.Precondition, s.Expect = maps.Clone(s.Params), maps.Clone(s.Precondition), maps.Clone(s.Expect)
		out[i] = s
	}
	return out
}
