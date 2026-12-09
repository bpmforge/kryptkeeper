// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package cryptoact

import (
	"context"
	"errors"
	"testing"
	"time"
)

func classBPlan() Plan {
	p := testPlan("access.stepdown.apply", "host-1")
	p.Class = ClassB
	p.RetainUntil = t0.Add(24 * time.Hour).Format(TimeFormat)
	return p
}

func always(string) bool { return true }

func TestInvertedPlanForClassB(t *testing.T) {
	p := classBPlan()
	inv, err := InvertedPlanFor(p, t0.Add(time.Hour), always)
	if err != nil {
		t.Fatal(err)
	}
	if !IsInverted(inv) || inv.Class != ClassB || inv.Steps[0].Call != "DisableKeyRotation" || inv.Undo[0].Call != "EnableKeyRotation" {
		t.Fatalf("inverted: %+v", inv)
	}
	if inv.RetainUntil != t0.Add(time.Hour+InvertedRetain).Format(TimeFormat) {
		t.Errorf("retain until %s", inv.RetainUntil)
	}
	if IsInverted(p) {
		t.Error("the original plan is marked inverted")
	}
	// The wrapper's view of it is the original run's plan again.
	back := Uninverted(inv)
	if IsInverted(back) || back.Before["rotation"] != "off" || back.After["rotation"] != "on" || back.Steps[0].Call != "EnableKeyRotation" || len(back.Steps) != 2 {
		t.Errorf("uninverted: %+v", back)
	}
	if _, ok := back.After[InvertedMarker]; ok {
		t.Error("the marker survived")
	}
	// An undo run is never undone again.
	if _, err := InvertedPlanFor(inv, t0, always); !errors.Is(err, ErrNotUndoable) {
		t.Errorf("double inversion of class B: %v", err)
	}
	// Only where the action says it defines an undo.
	for name, f := range map[string]func(string) bool{"nil": nil, "no": func(string) bool { return false }} {
		if _, err := InvertedPlanFor(p, t0, f); !errors.Is(err, ErrNotUndoable) {
			t.Errorf("%s: class B inverted without consent: %v", name, err)
		}
	}
	n := p
	n.Undo = nil
	if _, err := InvertedPlanFor(n, t0, always); !errors.Is(err, ErrInvalidPlan) {
		t.Errorf("class B with no undo steps: %v", err)
	}
	c := p
	c.Class = ClassC
	if _, err := InvertedPlanFor(c, t0, always); !errors.Is(err, ErrNotUndoable) {
		t.Errorf("class C: %v", err)
	}
}

type recAction struct {
	fakeAction
	calls []string
}

func (r *recAction) Execute(_ context.Context, in StepInput) error {
	r.calls = append(r.calls, "execute:"+in.Step.Call)
	return nil
}
func (r *recAction) Undo(_ context.Context, in StepInput) error {
	r.calls = append(r.calls, "undo:"+in.Step.Call+":"+in.Plan.Steps[0].Call)
	return nil
}
func (r *recAction) Verify(_ context.Context, p Plan) (VerifyResult, error) {
	r.calls = append(r.calls, "verify:"+p.Steps[0].Call)
	return VerifyResult{OK: true}, nil
}

func TestReversibleBRoutesAnInvertedRunToTheActionsUndo(t *testing.T) {
	act := &recAction{fakeAction: fakeAction{"access.stepdown.apply", ClassB}}
	asked := 0
	rev := ReversibleB{Action: act,
		VerifyReverted: func(_ context.Context, p Plan) (VerifyResult, error) {
			act.calls = append(act.calls, "reverted:"+p.Steps[0].Call)
			return VerifyResult{OK: true}, nil
		},
		CanUndo: func(context.Context, string, Plan) error { asked++; return nil }}
	if !IsInvertibleB(rev) || IsInvertibleB(act) || IsInvertibleB(fakeAction{"x", ClassA}) {
		t.Fatal("IsInvertibleB")
	}
	p := classBPlan()
	// A forward run is untouched.
	if err := rev.Execute(context.Background(), StepInput{Plan: p, Step: p.Steps[0]}); err != nil {
		t.Fatal(err)
	}
	if _, err := rev.Verify(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	inv, _ := InvertedPlanFor(p, t0, always)
	for _, s := range inv.Steps {
		if err := rev.Execute(context.Background(), StepInput{Tenant: "default", Plan: inv, Step: s}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := rev.Verify(context.Background(), inv); err != nil {
		t.Fatal(err)
	}
	want := []string{"execute:EnableKeyRotation", "verify:EnableKeyRotation", "undo:DisableKeyRotation:EnableKeyRotation", "reverted:EnableKeyRotation"}
	if len(act.calls) != len(want) {
		t.Fatalf("calls %v, want %v", act.calls, want)
	}
	for i := range want {
		if act.calls[i] != want[i] {
			t.Errorf("call %d = %s, want %s", i, act.calls[i], want[i])
		}
	}
	if asked != 1 {
		t.Errorf("CanUndo asked %d times, want once (before the first step)", asked)
	}
	// A step that is not in the plan, and an undo of an undo run, are refused.
	bad := inv.Steps[0]
	bad.Call = "Other"
	if err := rev.Execute(context.Background(), StepInput{Plan: inv, Step: bad}); !errors.Is(err, ErrInvalidPlan) {
		t.Errorf("foreign step: %v", err)
	}
	if err := rev.Undo(context.Background(), StepInput{Plan: inv, Step: inv.Undo[0]}); !errors.Is(err, ErrUndoOfUndo) {
		t.Errorf("undo of undo: %v", err)
	}
}

func TestReversibleBStopsBeforeTheFirstStepWhenThereIsNothingToGoBackTo(t *testing.T) {
	act := &recAction{fakeAction: fakeAction{"access.stepdown.apply", ClassB}}
	rev := ReversibleB{Action: act, CanUndo: func(context.Context, string, Plan) error { return errors.New("kept version is gone") }}
	inv, _ := InvertedPlanFor(classBPlan(), t0, always)
	err := rev.Execute(context.Background(), StepInput{Plan: inv, Step: inv.Steps[0]})
	if !errors.Is(err, ErrPrecondition) || len(act.calls) != 0 {
		t.Fatalf("err %v calls %v", err, act.calls)
	}
}
