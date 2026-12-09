// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"strings"
	"testing"

	"kryptkeeper/internal/bootstrap"
	"kryptkeeper/internal/cryptoact"
)

const auditLeakMarker = "KK-PLANTED-AUDIT-LEAK-7e41"

type scriptedAction struct {
	execErr, verifyErr error
	verify             cryptoact.VerifyResult
}

func (scriptedAction) Type() string           { return "access.stepdown.apply" }
func (scriptedAction) Class() cryptoact.Class { return cryptoact.ClassB }
func (s scriptedAction) Execute(context.Context, cryptoact.StepInput) error {
	return s.execErr
}
func (scriptedAction) Undo(context.Context, cryptoact.StepInput) error { return nil }
func (s scriptedAction) Verify(context.Context, cryptoact.Plan) (cryptoact.VerifyResult, error) {
	return s.verify, s.verifyErr
}
func (scriptedAction) Plan(context.Context, cryptoact.PlanRequest) (cryptoact.Plan, error) {
	return cryptoact.Plan{}, nil
}

type invertibleScripted struct{ scriptedAction }

func (invertibleScripted) InvertsClassB() bool { return true }

func TestAuditedActionWritesRowsWithoutPlanOrErrorText(t *testing.T) {
	a := &captureAudit{}
	plan := cryptoact.Plan{ActionType: "access.stepdown.apply", Class: cryptoact.ClassB,
		Resource: cryptoact.Resource{ID: "host-1", Kind: "linux_host"},
		Steps:    []cryptoact.PlannedStep{{N: 1, Call: "do", Params: map[string]string{"tenant": "acme", "secret": auditLeakMarker}}}}
	in := cryptoact.StepInput{Tenant: "acme", RunID: "run-1", Plan: plan, Step: plan.Steps[0]}

	failing := auditAction(scriptedAction{execErr: errors.New("boom " + auditLeakMarker), verifyErr: errors.New("v " + auditLeakMarker)}, a)
	if err := failing.Execute(context.Background(), in); err == nil {
		t.Fatal("error swallowed")
	}
	_, _ = failing.Verify(context.Background(), plan)
	ok := auditAction(scriptedAction{verify: cryptoact.VerifyResult{OK: true}}, a)
	if err := ok.Execute(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	_, _ = ok.Verify(context.Background(), plan)
	bad := auditAction(scriptedAction{verify: cryptoact.VerifyResult{Mismatches: []string{"narrow_ref"}}}, a)
	_, _ = bad.Verify(context.Background(), plan)

	want := []string{auditRunStepFailed, auditRunVerifyFailed, auditRunVerified, auditRunVerifyFailed}
	if len(a.entries) != len(want) {
		t.Fatalf("%d rows, want %d: %+v", len(a.entries), len(want), a.entries)
	}
	for i, e := range a.entries {
		if e.Action != want[i] || e.Tenant != "acme" {
			t.Errorf("row %d: %s tenant %q", i, e.Action, e.Tenant)
		}
		if strings.Contains(e.ChangeSummary, auditLeakMarker) || strings.Contains(e.ResourceID+e.ActorID, auditLeakMarker) {
			t.Errorf("row %d leaks: %+v", i, e)
		}
	}
	if a.entries[0].Outcome != bootstrap.AuditOutcomeFailure || a.entries[2].Outcome != bootstrap.AuditOutcomeSuccess {
		t.Errorf("outcomes: %v %v", a.entries[0].Outcome, a.entries[2].Outcome)
	}
}

func TestAuditedActionKeepsInvertibility(t *testing.T) {
	a := &captureAudit{}
	if i, ok := auditAction(invertibleScripted{}, a).(cryptoact.Invertible); !ok || !i.InvertsClassB() || !cryptoact.IsInvertibleB(auditAction(invertibleScripted{}, a)) {
		t.Error("the audit wrapper hides invertibility")
	}
	if cryptoact.IsInvertibleB(auditAction(scriptedAction{}, a)) {
		t.Error("the audit wrapper makes a plain action invertible")
	}
	if got := auditAction(scriptedAction{}, nil); got.Type() != "access.stepdown.apply" {
		t.Error("nil audit must return the action unchanged")
	}
}
