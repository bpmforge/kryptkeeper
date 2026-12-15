// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package stepdown

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"kryptkeeper/internal/cryptoact"
)

// RecommendedQuorum is the approval quorum the plan advises for retiring a
// privileged credential (D-384): two of three approvers. It is advice shown in
// the plan; the tenant's APPROVAL_QUORUM_POLICY decides what is enforced.
const RecommendedQuorum = "2-of-3"

const (
	callRetire = "stepdown.credential.retire"
	undoRetire = "stepdown.credential.retire.undo"
)

// ErrNotRestorable is returned by the retire undo when the stored copy has
// already been destroyed. It ends a rollback as needs_attention: the
// administrator stores the credential again.
var ErrNotRestorable = fmt.Errorf("the retired credential's stored copy cannot be restored")

// Retire is the access.credential.retire action. It deletes Kryptkeeper's
// stored copy of a privileged credential that no target uses any more, through
// the D-357 mechanism, after a verified step-down.
//
// It holds no Hosts: it never contacts a source host, so it cannot disable,
// lock or delete an account there. account.bootstrap_not_disabled stays open
// until an administrator confirms the account is disabled at its source
// (ConfirmSourceDisabled); nothing here calls it.
type Retire struct {
	Targets  Targets
	Creds    Credentials
	Observer *Observer
	Audit    Audit
	Now      func() time.Time
}

func (r *Retire) Type() string           { return TypeRetire }
func (r *Retire) Class() cryptoact.Class { return cryptoact.ClassB }

// Preview is true: retire follows a step-down, which is Preview.
func (r *Retire) Preview() bool { return true }

func (r *Retire) now() time.Time {
	if r.Now != nil {
		return r.Now().UTC()
	}
	return time.Now().UTC()
}

// check is the shared precondition of Plan and Execute. It returns how many
// hosts were stepped down from the credential.
func (r *Retire) check(ctx context.Context, tenant, ref string) (int, error) {
	if r.Targets == nil || r.Creds == nil || r.Observer == nil {
		return 0, ErrNotConfigured
	}
	m, err := r.Creds.Meta(ctx, tenant, ref)
	if err != nil {
		return 0, scrub("credential lookup", err)
	}
	if m.BootstrapState == "retired" || m.BootstrapState == "expired" {
		return 0, ErrNothingToDo
	}
	users, err := r.Targets.CredentialUsers(ctx, tenant, ref)
	if err != nil {
		return 0, scrub("target lookup", err)
	}
	if len(users) > 0 {
		return 0, fmt.Errorf("%w: %d targets", ErrStillInUse, len(users))
	}
	states, err := r.Observer.States(ctx, tenant)
	if err != nil {
		return 0, scrub("step-down state", err)
	}
	covered := 0
	for _, hs := range states {
		if hs.PreviousRef != ref {
			continue
		}
		switch hs.State {
		case StateVerified, StateRetired:
			covered++
		default:
			// Observing (no real use has proved the narrow account yet, however
			// long ago the switch was), switched back or moved: not proven.
			return 0, fmt.Errorf("%w: a host is %s, not verified by a real renewal or deployment", ErrNotVerified, hs.State)
		}
	}
	if covered == 0 {
		return 0, ErrNotVerified
	}
	return covered, nil
}

// Plan is the dry run. The undo cannot bring the copy back, and the plan says
// so in its before and after.
func (r *Retire) Plan(ctx context.Context, req cryptoact.PlanRequest) (cryptoact.Plan, error) {
	if req.Tenant == "" || req.ResourceID == "" {
		return cryptoact.Plan{}, fmt.Errorf("%w: tenant and credential are required", cryptoact.ErrInvalidPlan)
	}
	n, err := r.check(ctx, req.Tenant, req.ResourceID)
	if err != nil {
		return cryptoact.Plan{}, err
	}
	m, _ := r.Creds.Meta(ctx, req.Tenant, req.ResourceID) // check above read it; a failure here only blanks the Before display
	now := r.now()
	prm := map[string]string{"tenant": req.Tenant, "credential_ref": req.ResourceID, "stepped_down_hosts": strconv.Itoa(n),
		"recommended_quorum": RecommendedQuorum}
	plan := cryptoact.Plan{
		ActionType: TypeRetire, Class: cryptoact.ClassB,
		Resource: cryptoact.Resource{SourceID: firstNonEmpty(req.SourceID, req.ResourceID), Kind: "credential", ID: req.ResourceID},
		Before:   map[string]string{"stored_copy": "present", "bootstrap_state": m.BootstrapState},
		After:    map[string]string{"stored_copy": "deleted", "bootstrap_state": "retired", "source_account": "not_touched"},
		Steps: []cryptoact.PlannedStep{{N: 1, Call: callRetire, Target: req.ResourceID, Params: prm,
			Precondition: map[string]string{"targets_using": "0", "stepped_down_hosts": strconv.Itoa(n)},
			Expect:       map[string]string{"bootstrap_state": "retired"}}},
		Undo: []cryptoact.PlannedStep{{N: 1, Call: undoRetire, Target: req.ResourceID, Params: prm,
			Precondition: map[string]string{"bootstrap_state": "active"}}},
		RetainUntil: now.Add(RetireRetention).Format(cryptoact.TimeFormat),
		PlannedAt:   now.Format(cryptoact.TimeFormat),
	}
	if err := plan.Validate(); err != nil {
		return cryptoact.Plan{}, err
	}
	return plan, nil
}

func (r *Retire) tenantOf(in cryptoact.StepInput) (string, string, error) {
	prm := in.Step.Params
	if prm["tenant"] != in.Tenant || prm["credential_ref"] != in.Plan.Resource.ID || in.Step.Target != in.Plan.Resource.ID {
		return "", "", cryptoact.ErrInvalidPlan
	}
	return in.Tenant, in.Plan.Resource.ID, nil
}

// Execute re-checks the precondition and retires the stored copy. The row is
// kept as retired and every target still using it would be Blocked, but the
// precondition guarantees none is.
func (r *Retire) Execute(ctx context.Context, in cryptoact.StepInput) error {
	tenant, ref, err := r.tenantOf(in)
	if err != nil {
		return err
	}
	if in.Step.Call != callRetire {
		return fmt.Errorf("%w: unknown step", cryptoact.ErrInvalidPlan)
	}
	if _, err := r.check(ctx, tenant, ref); err != nil {
		if errors.Is(err, ErrNothingToDo) {
			return nil // a resumed run: already retired
		}
		return precond("%v", scrub("retire precondition", err))
	}
	changed, err := r.Creds.Retire(ctx, tenant, ref, r.now())
	if err != nil {
		return fmt.Errorf("retire failed")
	}
	if changed {
		r.Audit.emit(ctx, tenant, "access.credential.retired", ref, "stored copy deleted; source account not touched")
	}
	return nil
}

// Verify reads the row back: it is retired and nothing uses it.
func (r *Retire) Verify(ctx context.Context, plan cryptoact.Plan) (cryptoact.VerifyResult, error) {
	if r.Targets == nil || r.Creds == nil || len(plan.Steps) == 0 {
		return cryptoact.VerifyResult{}, ErrNotConfigured
	}
	tenant, ref := plan.Steps[0].Params["tenant"], plan.Resource.ID
	m, err := r.Creds.Meta(ctx, tenant, ref)
	if err != nil {
		return cryptoact.VerifyResult{}, scrub("credential lookup", err)
	}
	var bad []string
	if m.BootstrapState != "retired" && m.BootstrapState != "expired" {
		bad = append(bad, "bootstrap_state")
	}
	if users, err := r.Targets.CredentialUsers(ctx, tenant, ref); err != nil || len(users) > 0 {
		bad = append(bad, "targets_using")
	}
	return cryptoact.VerifyResult{OK: len(bad) == 0, Mismatches: bad}, nil
}

// Undo succeeds while the copy is still there (the retire step never took
// effect) and fails once it has been destroyed, because a destroyed secret
// cannot be restored: the run then ends needs_attention.
func (r *Retire) Undo(ctx context.Context, in cryptoact.StepInput) error {
	tenant, ref, err := r.tenantOf(in)
	if err != nil {
		return err
	}
	if in.Step.Call != undoRetire {
		return fmt.Errorf("%w: unknown undo step", cryptoact.ErrInvalidPlan)
	}
	m, err := r.Creds.Meta(ctx, tenant, ref)
	if err != nil {
		return scrub("credential lookup", err)
	}
	if m.BootstrapState == "retired" || m.BootstrapState == "expired" {
		return ErrNotRestorable
	}
	return nil
}
