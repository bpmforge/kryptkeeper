// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"time"

	"kryptkeeper/internal/bootstrap"
	"kryptkeeper/internal/credversions"
	"kryptkeeper/internal/cryptoact"
	"kryptkeeper/internal/logging"
	"kryptkeeper/internal/stepdown"
)

// Wiring for the 1.9 step-down actions (W47-07, W47-08): access.stepdown.apply
// and access.credential.retire, both class B. They are registered into the same
// registry the 1.8 acting code builds, so the approval queue, the plan hash,
// the run worker and every refusal that matches the access.* prefix (no
// break-glass approval, no MCP approval) apply to them unchanged.
//
// acting_queue.go calls registerStepdown(reg, d, runs) once the run store exists
// and stops it after the run worker has drained. The renewal and deployment
// paths report each finished attempt with bootstrap.RecordStepdownOutcome
// (renewal_executor.go, installSSHMaterial). The types stay off unless the
// tenant has switched actions on (bootstrap.HostGate).

// registerStepdown wires the two types. It returns a no-op stop func and a nil
// error when the stores the executor needs are not configured: step-down is
// then simply absent, as acting is without a credential store.
func registerStepdown(reg *cryptoact.Registry, d actingDeps, runs *cryptoact.Store) (func(), error) {
	noop := func() {}
	if reg == nil || d.DB == nil || runs == nil {
		return noop, nil
	}
	b := bootstrap.NewStepdownBackends(d.DB, d.IsPostgres)
	if b == nil {
		logging.Info("step-down disabled: no credential store or target store is configured")
		return noop, nil
	}
	return registerStepdownWith(reg, b, credversions.NewStore(d.DB, d.IsPostgres), stepdown.NewMarkStore(d.DB, d.IsPostgres), runs, stepdownAudit(d.Audit), d.Audit, d.Gate, bootstrap.ActionObservationWindow(d.Config))
}

func registerStepdownWith(reg *cryptoact.Registry, b *bootstrap.StepdownBackends, versions stepdown.Versions, marks stepdown.Marks, runs stepdown.RunLister, audit stepdown.Audit, runAudit bootstrap.AuditProvider, gate *bootstrap.HostGate, window func(context.Context) time.Duration) (func(), error) {
	apply := &stepdown.Apply{Plans: b.Plans, Targets: b.Targets, Creds: b.Creds, Hosts: b.Hosts, Version: versions, Audit: audit, WindowSetting: window}
	obs := &stepdown.Observer{Runs: runs, Targets: b.Targets, Creds: b.Creds, Version: versions, Marks: marks, Apply: apply, Audit: audit}
	retire := &stepdown.Retire{Targets: b.Targets, Creds: b.Creds, Observer: obs, Audit: audit}
	// access.stepdown.apply defines its own undo, so a done run can be undone
	// through a new proposal (cryptoact.ReversibleB). Retire cannot be undone:
	// the stored copy it destroys does not come back.
	if err := reg.Register(auditAction(gateAction(cryptoact.ReversibleB{Action: apply, VerifyReverted: apply.VerifyReverted, CanUndo: apply.UndoAllowed}, gate), runAudit)); err != nil {
		return func() {}, err
	}
	if err := reg.Register(auditAction(gateAction(retire, gate), runAudit)); err != nil {
		return func() {}, err
	}
	bootstrap.SetStepdownStates(obs.States)
	bootstrap.SetStepdownOutcomeRecorder(obs.RecordOutcome)
	return func() {
		bootstrap.SetStepdownStates(nil)
		bootstrap.SetStepdownOutcomeRecorder(nil)
	}, nil
}

// stepdownAudit writes the executor's events to the audit log. Detail strings
// are built by the executor from ids and short words; none holds a secret.
func stepdownAudit(audit bootstrap.AuditProvider) stepdown.Audit {
	if audit == nil {
		return nil
	}
	return func(ctx context.Context, tenant, action, resourceID, detail string) {
		if err := audit.AppendEntry(context.WithoutCancel(ctx), bootstrap.AuditEntry{
			Timestamp: time.Now().UTC().Format(time.RFC3339), Action: action, ActorType: "system", ActorID: "stepdown",
			ResourceType: "target", ResourceID: resourceID, Outcome: stepdownOutcome(action), ChangeSummary: detail, Tenant: tenant,
		}); err != nil {
			logging.Warnf("step-down audit append failed action=%s: %v", action, err)
		}
	}
}

// stepdownOutcome is the audit outcome of a step-down event. A switch back to
// the privileged credential is a failure of the narrow account (it reaches the
// SIEM as a warning); every other event is a success.
func stepdownOutcome(action string) bootstrap.AuditOutcome {
	if action == "access.stepdown.switched_back" {
		return bootstrap.AuditOutcomeFailure
	}
	return bootstrap.AuditOutcomeSuccess
}
