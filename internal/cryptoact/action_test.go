// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package cryptoact

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

type fakeAction struct {
	typ   string
	class Class
}

func (f fakeAction) Type() string { return f.typ }
func (f fakeAction) Class() Class { return f.class }
func (f fakeAction) Plan(context.Context, PlanRequest) (Plan, error) {
	return testPlan(f.typ, "key-1"), nil
}
func (f fakeAction) Execute(context.Context, StepInput) error { return nil }
func (f fakeAction) Verify(context.Context, Plan) (VerifyResult, error) {
	return VerifyResult{OK: true}, nil
}
func (f fakeAction) Undo(context.Context, StepInput) error { return nil }

var t0 = time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)

func testPlan(typ, resource string) Plan {
	step := func(n int, call string) PlannedStep {
		return PlannedStep{N: n, Call: call, Target: resource,
			Precondition: map[string]string{"rotation": "off"}, Expect: map[string]string{"rotation": "on"}}
	}
	return Plan{
		ActionType: typ, Class: ClassA,
		Resource:  Resource{SourceID: "src-1", Kind: "kms_key", ID: resource},
		Before:    map[string]string{"rotation": "off"},
		After:     map[string]string{"rotation": "on"},
		Steps:     []PlannedStep{step(1, "EnableKeyRotation"), step(2, "SetPeriod")},
		Undo:      []PlannedStep{step(1, "DisableKeyRotation")},
		PlannedAt: t0.Format(TimeFormat),
	}
}

func TestRegistry(t *testing.T) {
	r := NewRegistry()
	if err := r.Register(fakeAction{"crypto.key.enable_rotation", ClassA}); err != nil {
		t.Fatal(err)
	}
	if err := r.Register(fakeAction{"crypto.key.rotate_now", ClassB}); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		a    Action
		want error
	}{
		{"class C refused", fakeAction{"crypto.key.destroy", ClassC}, ErrIrreversible},
		{"no class refused", fakeAction{"x.y", ""}, ErrInvalidAction},
		{"unknown class refused", fakeAction{"x.y", "D"}, ErrInvalidAction},
		{"empty type refused", fakeAction{"", ClassA}, ErrInvalidAction},
		{"duplicate refused", fakeAction{"crypto.key.rotate_now", ClassB}, ErrDuplicateType},
	}
	for _, c := range cases {
		if err := r.Register(c.a); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
	}
	if a, err := r.Get("crypto.key.rotate_now"); err != nil || a.Class() != ClassB {
		t.Fatalf("get: %v", err)
	}
	if _, err := r.Get("crypto.key.destroy"); !errors.Is(err, ErrUnknownType) {
		t.Fatalf("class C type must not be reachable: %v", err)
	}
	if got := strings.Join(r.Types(), ","); got != "crypto.key.enable_rotation,crypto.key.rotate_now" {
		t.Fatalf("types = %s", got)
	}
}

func TestPlanValidate(t *testing.T) {
	mut := func(f func(p *Plan)) Plan { p := testPlan("a.b", "key-1"); f(&p); return p }
	cases := []struct {
		name string
		plan Plan
		want error
	}{
		{"ok", mut(func(*Plan) {}), nil},
		{"class C", mut(func(p *Plan) { p.Class = ClassC }), ErrIrreversible},
		{"no class", mut(func(p *Plan) { p.Class = "" }), ErrInvalidPlan},
		{"no resource", mut(func(p *Plan) { p.Resource.ID = "" }), ErrInvalidPlan},
		{"second resource in a step", mut(func(p *Plan) { p.Steps[1].Target = "key-2" }), ErrInvalidPlan},
		{"second resource in undo", mut(func(p *Plan) { p.Undo[0].Target = "key-2" }), ErrInvalidPlan},
		{"no steps", mut(func(p *Plan) { p.Steps = nil }), ErrInvalidPlan},
		{"no undo", mut(func(p *Plan) { p.Undo = nil }), ErrInvalidPlan},
		{"step numbers skip", mut(func(p *Plan) { p.Steps[1].N = 3 }), ErrInvalidPlan},
		{"secret-named key", mut(func(p *Plan) { p.Steps[0].Params = map[string]string{"client_secret": "x"} }), ErrInvalidPlan},
		{"pem value", mut(func(p *Plan) { p.Before["note"] = "-----BEGIN PRIVATE KEY-----" }), ErrInvalidPlan},
		{"long value", mut(func(p *Plan) { p.After["blob"] = strings.Repeat("A", 300) }), ErrInvalidPlan},
		{"class B without retention", mut(func(p *Plan) { p.Class = ClassB }), ErrInvalidPlan},
		{"class B with retention", mut(func(p *Plan) { p.Class = ClassB; p.RetainUntil = t0.Add(72 * time.Hour).Format(TimeFormat) }), nil},
		{"bad planned_at", mut(func(p *Plan) { p.PlannedAt = "yesterday" }), ErrInvalidPlan},
	}
	for _, c := range cases {
		err := c.plan.Validate()
		if c.want == nil && err != nil || c.want != nil && !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
	}
}

func TestPlanHashIsStableAndSensitive(t *testing.T) {
	p := testPlan("a.b", "key-1")
	h1, _ := p.Hash()
	h2, _ := testPlan("a.b", "key-1").Hash()
	if h1 != h2 || len(h1) != 64 {
		t.Fatalf("hash not stable: %q %q", h1, h2)
	}
	p.After["rotation"] = "off"
	if h3, _ := p.Hash(); h3 == h1 {
		t.Fatal("a changed plan kept its hash")
	}
}

func TestStateTable(t *testing.T) {
	all := []State{StateApproved, StateRunning, StateVerifying, StateDone, StateRollingBack, StateRolledBack, StateNeedsAttention, StatePreconditionFailed, StateCancelled}
	legal := map[[2]State]bool{
		{StateApproved, StateRunning}:           true,
		{StateApproved, StateCancelled}:         true,
		{StateRunning, StateVerifying}:          true,
		{StateRunning, StateRollingBack}:        true,
		{StateRunning, StatePreconditionFailed}: true,
		{StateVerifying, StateDone}:             true,
		{StateVerifying, StateRollingBack}:      true,
		{StateRollingBack, StateRolledBack}:     true,
		{StateRollingBack, StateNeedsAttention}: true,
	}
	for _, from := range all {
		for _, to := range all {
			if got := CanMove(from, to); got != legal[[2]State{from, to}] {
				t.Errorf("CanMove(%s,%s) = %v", from, to, got)
			}
		}
	}
	for _, s := range []State{StateDone, StateRolledBack, StateNeedsAttention, StatePreconditionFailed, StateCancelled} {
		if !s.Terminal() || s.Active() {
			t.Errorf("%s must be terminal and inactive", s)
		}
	}
}
