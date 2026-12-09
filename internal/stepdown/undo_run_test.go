// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package stepdown

import (
	"context"
	"errors"
	"testing"
	"time"

	"kryptkeeper/internal/cryptoact"
)

// undoRunSteps runs an inverted plan the way the worker does: each step through
// the wrapper the hub registers, after its one precondition check.
func undoRunSteps(f *fix, inv cryptoact.Plan) (cryptoact.ReversibleB, error) {
	rev := cryptoact.ReversibleB{Action: f.act, VerifyReverted: f.act.VerifyReverted, CanUndo: f.act.UndoAllowed}
	for _, s := range inv.Steps {
		if err := rev.Execute(context.Background(), stepIn(inv, s)); err != nil {
			return rev, err
		}
	}
	return rev, nil
}

func TestUndoOfADoneStepdownAsANewRun(t *testing.T) {
	f := newFix(t)
	before := f.state()
	p := f.plan(t)
	if n, err := f.exec(p); err != nil {
		t.Fatalf("step %d: %v", n, err)
	}
	if f.state() == before {
		t.Fatal("the step-down changed nothing")
	}
	inv, err := cryptoact.InvertedPlanFor(p, tNow.Add(time.Hour), func(typ string) bool { return typ == TypeApply })
	if err != nil {
		t.Fatal(err)
	}
	rev, err := undoRunSteps(f, inv)
	if err != nil {
		t.Fatalf("undo run: %v", err)
	}
	res, err := rev.Verify(context.Background(), inv)
	if err != nil || !res.OK {
		t.Fatalf("verify reverted: %v %+v", err, res)
	}
	if got := f.state(); got != before {
		t.Fatalf("the undo run did not restore the host.\nbefore:\n%s\nafter:\n%s", before, got)
	}
	// The forward verify now disagrees: the target no longer uses the narrow account.
	if res, _ := f.act.Verify(context.Background(), p); res.OK {
		t.Fatal("the forward verify still passes after the undo")
	}
	// A run of the undo is not itself rolled back by re-running the step-down.
	if err := rev.Undo(context.Background(), stepIn(inv, inv.Undo[0])); !errors.Is(err, cryptoact.ErrUndoOfUndo) {
		t.Fatalf("undo of an undo run: %v", err)
	}
}

func TestUndoRunRefusedAfterThePrivilegedCopyWasRetired(t *testing.T) {
	f := newFix(t)
	p := f.plan(t)
	if n, err := f.exec(p); err != nil {
		t.Fatalf("step %d: %v", n, err)
	}
	f.creds.meta[tPriv].BootstrapState = "retired"
	inv, err := cryptoact.InvertedPlanFor(p, tNow, func(string) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	snapshot := f.state()
	if _, err := undoRunSteps(f, inv); !errors.Is(err, cryptoact.ErrPrecondition) {
		t.Fatalf("undo after retire: %v", err)
	}
	if f.state() != snapshot {
		t.Fatal("a refused undo run changed the host")
	}
}

func TestStepdownApplyIsInvertibleAndRetireIsNot(t *testing.T) {
	apply := cryptoact.ReversibleB{Action: &Apply{}}
	if !cryptoact.IsInvertibleB(apply) || cryptoact.IsInvertibleB(&Retire{}) {
		t.Fatal("apply must be invertible and retire must not")
	}
	p := cryptoact.Plan{ActionType: TypeRetire, Class: cryptoact.ClassB}
	if _, err := cryptoact.InvertedPlanFor(p, tNow, func(typ string) bool { return false }); !errors.Is(err, cryptoact.ErrNotUndoable) {
		t.Fatalf("retire inverted: %v", err)
	}
}
