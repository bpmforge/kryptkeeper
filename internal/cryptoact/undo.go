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
// inverted; a class B plan keeps its old object for a stated period and its
// undo is a different operation. now stamps PlannedAt so the new plan is fresh.
func InvertedPlan(p Plan, now time.Time) (Plan, error) {
	if p.Class != ClassA {
		return Plan{}, fmt.Errorf("%w: only class A runs are inverted", ErrNotUndoable)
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
	if err := inv.Validate(); err != nil {
		return Plan{}, err
	}
	return inv, nil
}

func cloneSteps(in []PlannedStep) []PlannedStep {
	out := make([]PlannedStep, len(in))
	for i, s := range in {
		s.Params, s.Precondition, s.Expect = maps.Clone(s.Params), maps.Clone(s.Precondition), maps.Clone(s.Expect)
		out[i] = s
	}
	return out
}
