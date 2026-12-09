// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"kryptkeeper/internal/bootstrap"
	"kryptkeeper/internal/cryptoact"
	"kryptkeeper/internal/logging"
)

// Audit rows for the runs of the 1.9 host and credential types (W47). 1.8 wrote
// action.run.needs_attention and the proposal and approval rows; a rotation or
// step-down also shows what happened inside the run. The detail is ids, short
// state words and error classes: never a plan value, a credential, or an
// executor's error text.
//
// The SIEM forwards every audit action under its own name; a failed row is a
// warning, and the actions in bootstrap's siemCriticalActions are critical.
const (
	auditRunStepFailed   = "action.run.step_failed"
	auditRunVerified     = "action.run.verified"
	auditRunVerifyFailed = "action.run.verify_failed"
)

// auditedAction wraps one of the three host and credential actions and writes a
// row for a failed step and for the verify result. The wrapped action keeps its
// type, class and, when it has one, its invertibility.
type auditedAction struct {
	cryptoact.Action
	audit bootstrap.AuditProvider
}

func auditAction(a cryptoact.Action, audit bootstrap.AuditProvider) cryptoact.Action {
	if audit == nil {
		return a
	}
	return auditedAction{Action: a, audit: audit}
}

// InvertsClassB passes the wrapped action's answer through.
func (a auditedAction) InvertsClassB() bool {
	i, ok := a.Action.(cryptoact.Invertible)
	return ok && i.InvertsClassB()
}

// PreviewPlan passes the wrapped action's answer through.
func (a auditedAction) PreviewPlan(ctx context.Context, tenant string, p cryptoact.Plan) bool {
	return cryptoact.IsPreview(ctx, a.Action, tenant, p)
}

func (a auditedAction) Execute(ctx context.Context, in cryptoact.StepInput) error {
	err := a.Action.Execute(ctx, in)
	if err != nil {
		class := cryptoact.ClassStepError
		if errors.Is(err, cryptoact.ErrPrecondition) {
			class = cryptoact.ClassPrecond
		}
		a.emit(ctx, in.Tenant, auditRunStepFailed, in.RunID, bootstrap.AuditOutcomeFailure, map[string]string{
			"action_type": in.Plan.ActionType, "resource": in.Plan.Resource.ID, "step": strconv.Itoa(in.Step.N), "call": in.Step.Call, "error_class": class,
		})
	}
	return err
}

func (a auditedAction) Verify(ctx context.Context, plan cryptoact.Plan) (cryptoact.VerifyResult, error) {
	res, err := a.Action.Verify(ctx, plan)
	tenant := ""
	if len(plan.Steps) > 0 {
		tenant = plan.Steps[0].Params["tenant"]
	}
	detail := map[string]string{"action_type": plan.ActionType, "resource": plan.Resource.ID}
	switch {
	case err != nil:
		detail["error_class"] = cryptoact.ClassVerifyError
		a.emit(ctx, tenant, auditRunVerifyFailed, plan.Resource.ID, bootstrap.AuditOutcomeFailure, detail)
	case !res.OK:
		for _, m := range res.Mismatches {
			detail["mismatch_"+m] = "true" // field names only
		}
		a.emit(ctx, tenant, auditRunVerifyFailed, plan.Resource.ID, bootstrap.AuditOutcomeFailure, detail)
	default:
		a.emit(ctx, tenant, auditRunVerified, plan.Resource.ID, bootstrap.AuditOutcomeSuccess, detail)
	}
	return res, err
}

func (a auditedAction) emit(ctx context.Context, tenant, action, resourceID string, outcome bootstrap.AuditOutcome, detail map[string]string) {
	if tenant == "" {
		tenant = bootstrap.DefaultTenant
	}
	summary, _ := json.Marshal(detail)
	if err := a.audit.AppendEntry(context.WithoutCancel(ctx), bootstrap.AuditEntry{
		Timestamp: time.Now().UTC().Format(time.RFC3339), Action: action, ActorType: "system", ActorID: "action-worker",
		ResourceType: "action-run", ResourceID: resourceID, Outcome: outcome, ChangeSummary: string(summary), Tenant: tenant,
	}); err != nil {
		logging.Warnf("%s: audit append failed: %v", action, err)
	}
}
