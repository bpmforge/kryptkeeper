// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"

	"kryptkeeper/internal/bootstrap"
	"kryptkeeper/internal/cryptoact"
)

// W47-14: the gate that every forward step of a host or credential run
// re-checks, so a tenant that switches actions off, a kill switch or a Blocked
// target stops the run at the next step boundary.

const gateLeakMarker = "KK-PLANTED-GATE-LEAK-93bd"

type gateResources struct {
	mu      sync.Mutex
	blocked bool
	err     error
}

func (g *gateResources) set(blocked bool, err error) {
	g.mu.Lock()
	g.blocked, g.err = blocked, err
	g.mu.Unlock()
}

func (g *gateResources) Lookup(context.Context, string, string, string) (bootstrap.HostResource, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return bootstrap.HostResource{Blocked: g.blocked}, g.err
}

type countingAction struct {
	scriptedAction
	execs, undos int
}

func (c *countingAction) Execute(context.Context, cryptoact.StepInput) error { c.execs++; return nil }
func (c *countingAction) Undo(context.Context, cryptoact.StepInput) error    { c.undos++; return nil }

func gateInput(kind, typ string) cryptoact.StepInput {
	plan := cryptoact.Plan{ActionType: typ, Class: cryptoact.ClassB,
		Resource: cryptoact.Resource{SourceID: "host-1", Kind: kind, ID: "host-1"},
		Steps:    []cryptoact.PlannedStep{{N: 1, Call: "x", Target: "host-1", Params: map[string]string{"secret": gateLeakMarker}}}}
	return cryptoact.StepInput{Tenant: "acme", RunID: "run-1", Plan: plan, Step: plan.Steps[0]}
}

func newGateFixture(t *testing.T) (*bootstrap.HostGate, *gateResources, *bootstrap.ActionSettingsStore) {
	t.Helper()
	t.Setenv(bootstrap.ActionsDisabledEnv, "")
	db := actingTestDB(t)
	settings := bootstrap.NewActionSettingsStore(db, false)
	res := &gateResources{}
	if err := settings.SetTenantEnabled(context.Background(), "acme", true, "alice", "approval-1"); err != nil {
		t.Fatal(err)
	}
	return &bootstrap.HostGate{Settings: settings, Resources: res}, res, settings
}

func TestSecurityGatedActionStopsAtTheNextStepBoundary(t *testing.T) {
	gate, res, settings := newGateFixture(t)
	inner := &countingAction{}
	act := gateAction(inner, gate)
	in := gateInput("linux_host", "access.stepdown.apply")
	ctx := context.Background()

	if err := act.Execute(ctx, in); err != nil || inner.execs != 1 {
		t.Fatalf("an open gate refused: %v (%d)", err, inner.execs)
	}
	// The tenant switches actions off in the middle of the run.
	if err := settings.SetTenantEnabled(ctx, "acme", false, "alice", ""); err != nil {
		t.Fatal(err)
	}
	err := act.Execute(ctx, in)
	if !errors.Is(err, cryptoact.ErrPrecondition) || inner.execs != 1 {
		t.Fatalf("the tenant switch was not honoured: %v (%d)", err, inner.execs)
	}
	// The rollback of the run is not gated: a refused rollback strands the target.
	if err := act.Undo(ctx, in); err != nil || inner.undos != 1 {
		t.Fatalf("the rollback was gated: %v (%d)", err, inner.undos)
	}
	// Another tenant's switch does not open this one.
	if err := settings.SetTenantEnabled(ctx, "other", true, "bob", "approval-2"); err != nil {
		t.Fatal(err)
	}
	if err := act.Execute(ctx, in); err == nil || inner.execs != 1 {
		t.Fatal("another tenant's switch opened the gate")
	}
	if err := settings.SetTenantEnabled(ctx, "acme", true, "alice", "approval-3"); err != nil {
		t.Fatal(err)
	}
	// A Blocked target stops the run too.
	res.set(true, nil)
	if err := act.Execute(ctx, in); !errors.Is(err, cryptoact.ErrPrecondition) || inner.execs != 1 {
		t.Fatalf("a Blocked target ran: %v", err)
	}
	// So does an unreadable resource.
	res.set(false, errors.New("db down "+gateLeakMarker))
	err = act.Execute(ctx, in)
	if err == nil || inner.execs != 1 {
		t.Fatalf("an unreadable gate ran: %v", err)
	}
	if strings.Contains(err.Error(), gateLeakMarker) {
		t.Errorf("the gate error carries the backend's text: %v", err)
	}
	res.set(false, nil)
	if err := act.Execute(ctx, in); err != nil || inner.execs != 2 {
		t.Fatalf("a restored gate refused: %v", err)
	}
}

func TestSecurityGatedActionKillSwitchAndMissingGateFailClosed(t *testing.T) {
	gate, _, _ := newGateFixture(t)
	inner := &countingAction{}
	in := gateInput("linux_host", "access.stepdown.apply")
	ctx := context.Background()

	t.Setenv(bootstrap.ActionsDisabledEnv, "true")
	if err := gateAction(inner, gate).Execute(ctx, in); !errors.Is(err, cryptoact.ErrPrecondition) || inner.execs != 0 {
		t.Fatalf("the kill switch did not stop the step: %v", err)
	}
	t.Setenv(bootstrap.ActionsDisabledEnv, "")
	if err := gateAction(inner, nil).Execute(ctx, in); !errors.Is(err, cryptoact.ErrPrecondition) || inner.execs != 0 {
		t.Fatalf("a nil gate let a step through: %v", err)
	}
	if err := gateAction(inner, &bootstrap.HostGate{}).Execute(ctx, in); err == nil || inner.execs != 0 {
		t.Fatalf("an empty gate let a step through: %v", err)
	}
	// A plan whose resource kind does not match its type is refused.
	bad := gateInput("credential", "access.stepdown.apply")
	if err := gateAction(inner, gate).Execute(ctx, bad); err == nil || inner.execs != 0 {
		t.Fatalf("a mismatched kind ran: %v", err)
	}
	bad = gateInput("linux_host", "crypto.rotate")
	if err := gateAction(inner, gate).Execute(ctx, bad); err == nil || inner.execs != 0 {
		t.Fatalf("a foreign type ran through the host gate: %v", err)
	}
}

func TestSecurityGatedActionKeepsTypeClassAndInvertibility(t *testing.T) {
	gate, _, _ := newGateFixture(t)
	plain := gateAction(scriptedAction{}, gate)
	if plain.Type() != "access.stepdown.apply" || plain.Class() != cryptoact.ClassB {
		t.Error("the gate wrapper changed the type or class")
	}
	if cryptoact.IsInvertibleB(plain) {
		t.Error("the gate wrapper made a plain action invertible")
	}
	inv := gateAction(invertibleScripted{}, gate)
	if !cryptoact.IsInvertibleB(inv) || !cryptoact.IsInvertibleB(auditAction(inv, &captureAudit{})) {
		t.Error("the gate wrapper hides invertibility")
	}
}

// All three host and credential registrations go through gateAction, inside
// the audit wrapper, and the gate is built before the registrations.
func TestSecurityEveryHostActionIsGated(t *testing.T) {
	read := func(p string) string {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	rot, sd, q := read("acting_credrotate.go"), read("acting_stepdown.go"), read("acting_queue.go")
	for name, src := range map[string]string{"rotate": rot, "apply": sd} {
		if !strings.Contains(src, "auditAction(gateAction(") {
			t.Errorf("%s is not registered as auditAction(gateAction(...))", name)
		}
	}
	if !strings.Contains(sd, "auditAction(gateAction(retire, gate)") {
		t.Error("retire is not gated")
	}
	if i, j := strings.Index(q, "d.Gate = hosts"), strings.Index(q, "registerCredRotate(reg, d)"); i < 0 || j < 0 || i > j {
		t.Error("the gate is not built before the registrations")
	}
	if i, j := strings.Index(q, "d.Gate = hosts"), strings.Index(q, "registerStepdown(reg, d, runs)"); i < 0 || j < 0 || i > j {
		t.Error("the gate is not built before the step-down registration")
	}
}
