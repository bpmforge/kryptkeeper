// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package aws

import (
	"context"
	"fmt"
	"maps"
	"strconv"

	"kryptkeeper/internal/cryptoact"
)

// TypeEnableRotation is the registry key of the KMS rotation action.
const TypeEnableRotation = "crypto.key.enable_rotation"

const (
	callEnableRotation  = "kms:EnableKeyRotation"
	callDisableRotation = "kms:DisableKeyRotation"
	defaultPeriodDays   = 365
	minPeriodDays       = 90
	maxPeriodDays       = 2560
)

// EnableRotation turns on automatic rotation of one customer-managed
// symmetric KMS key at the policy's period (W46-01 section 2.1). Class A: the
// prior setting is recorded and the undo restores it. The next rotation date
// is recalculated by AWS on every enable and is not restorable, so Verify
// compares enabled and period only, and a restored period starts a new
// schedule.
type EnableRotation struct{ e *env }

func (EnableRotation) Type() string           { return TypeEnableRotation }
func (EnableRotation) Class() cryptoact.Class { return cryptoact.ClassA }

func rotationMap(s RotationState) map[string]string {
	return map[string]string{"rotation_enabled": b2s(s.Enabled), "rotation_period": strconv.Itoa(s.PeriodDays)}
}

func normRotation(s RotationState) RotationState {
	if !s.Enabled {
		s.PeriodDays = 0
	}
	return s
}

func parseRotation(m map[string]string) (RotationState, error) {
	en, e1 := strconv.ParseBool(m["rotation_enabled"])
	p, e2 := strconv.Atoi(m["rotation_period"])
	if e1 != nil || e2 != nil {
		return RotationState{}, fmt.Errorf("%w: rotation state is malformed", cryptoact.ErrInvalidPlan)
	}
	return normRotation(RotationState{Enabled: en, PeriodDays: p}), nil
}

func checkKeyEligible(k KeyDetails) error {
	switch {
	case k.State != "Enabled":
		return fmt.Errorf("%w: key is %s", ErrKeyUnusable, "not enabled")
	case k.Manager != "CUSTOMER":
		return fmt.Errorf("%w: not a customer-managed key", ErrIneligible)
	case k.Spec != "SYMMETRIC_DEFAULT" || k.Usage != "ENCRYPT_DECRYPT":
		return fmt.Errorf("%w: not a symmetric encryption key", ErrIneligible)
	case k.Origin != "AWS_KMS" || k.CustomKeyStore:
		return fmt.Errorf("%w: imported or custom key store key", ErrIneligible)
	case k.MultiRegionCopy:
		return fmt.Errorf("%w: multi-Region replica, act on the primary", ErrIneligible)
	}
	return nil
}

// Plan reads the key and its rotation status through the read credential.
func (a EnableRotation) Plan(ctx context.Context, req cryptoact.PlanRequest) (cryptoact.Plan, error) {
	if err := reqCheck(req); err != nil {
		return cryptoact.Plan{}, err
	}
	region, err := keyRegion(req.ResourceID)
	if err != nil {
		return cryptoact.Plan{}, err
	}
	period := defaultPeriodDays
	if a.e.pol.RotationPeriodDays != nil {
		if period, err = a.e.pol.RotationPeriodDays(ctx, req.Tenant, req.SourceID); err != nil {
			return cryptoact.Plan{}, scrub("policy", err)
		}
	}
	if period < minPeriodDays || period > maxPeriodDays {
		return cryptoact.Plan{}, fmt.Errorf("%w: rotation period must be %d to %d days", ErrIneligible, minPeriodDays, maxPeriodDays)
	}
	rd, err := a.e.f.Read(ctx, Target{Tenant: req.Tenant, SourceID: req.SourceID, Region: region})
	if err != nil {
		return cryptoact.Plan{}, scrub("connect", err)
	}
	var kd KeyDetails
	if err := a.e.retry(ctx, "kms:DescribeKey", func() (e error) { kd, e = rd.KeyDetails(ctx, req.ResourceID); return }); err != nil {
		return cryptoact.Plan{}, err
	}
	if err := checkKeyEligible(kd); err != nil {
		return cryptoact.Plan{}, err
	}
	var cur RotationState
	if err := a.e.retry(ctx, "kms:GetKeyRotationStatus", func() (e error) { cur, e = rd.RotationOf(ctx, req.ResourceID); return }); err != nil {
		return cryptoact.Plan{}, err
	}
	cur = normRotation(cur)
	cur.NextDatePresent = false
	want := RotationState{Enabled: true, PeriodDays: period}
	if cur == want {
		return cryptoact.Plan{}, ErrNothingToDo
	}

	before, after := rotationMap(cur), rotationMap(want)
	// Undo: was off, switch off; was on with period P, enable again with P.
	undoCall, undoParams := callDisableRotation, map[string]string{"tenant": req.Tenant, "region": region}
	if cur.Enabled {
		undoCall = callEnableRotation
		undoParams["period_days"] = strconv.Itoa(cur.PeriodDays)
	}
	plan := cryptoact.Plan{
		ActionType: TypeEnableRotation,
		Class:      cryptoact.ClassA,
		Resource:   cryptoact.Resource{SourceID: req.SourceID, Kind: "kms_key", ID: req.ResourceID},
		Before:     maps.Clone(before),
		After:      maps.Clone(after),
		Steps: []cryptoact.PlannedStep{{
			N: 1, Call: callEnableRotation, Target: req.ResourceID,
			Params:       map[string]string{"tenant": req.Tenant, "region": region, "period_days": strconv.Itoa(period)},
			Precondition: maps.Clone(before), Expect: maps.Clone(after),
		}},
		Undo: []cryptoact.PlannedStep{{
			N: 1, Call: undoCall, Target: req.ResourceID,
			Params: undoParams, Precondition: maps.Clone(after), Expect: maps.Clone(before),
		}},
		PlannedAt: a.e.now().UTC().Format(cryptoact.TimeFormat),
	}
	if err := plan.Validate(); err != nil {
		return cryptoact.Plan{}, err
	}
	return plan, nil
}

// Execute re-reads the rotation setting and writes only if it still equals
// the plan's precondition. A setting already equal to the expected state is a
// completed step (a retry after a crash), not an error.
func (a EnableRotation) Execute(ctx context.Context, in cryptoact.StepInput) error {
	return a.apply(ctx, in)
}

// Undo restores the prior setting with the same guard, run on the undo step.
func (a EnableRotation) Undo(ctx context.Context, in cryptoact.StepInput) error {
	return a.apply(ctx, in)
}

func (a EnableRotation) apply(ctx context.Context, in cryptoact.StepInput) error {
	if err := stepGuard(in); err != nil {
		return err
	}
	pre, err := parseRotation(in.Step.Precondition)
	if err != nil {
		return err
	}
	exp, err := parseRotation(in.Step.Expect)
	if err != nil {
		return err
	}
	cl, err := a.e.f.Write(ctx, Target{Tenant: in.Tenant, SourceID: in.Plan.Resource.SourceID, Region: in.Step.Params["region"]})
	if err != nil {
		return scrub("connect", err)
	}
	key := in.Step.Target
	var cur RotationState
	if err := a.e.retry(ctx, "kms:GetKeyRotationStatus", func() (e error) { cur, e = cl.CurrentRotation(ctx, key); return }); err != nil {
		return err
	}
	cur = normRotation(cur)
	cur.NextDatePresent = false // the schedule date is not part of the compared state
	switch cur {
	case exp:
		return nil // already applied
	case pre:
	default:
		return precondErr("key rotation setting")
	}
	switch in.Step.Call {
	case callEnableRotation:
		p, err := strconv.Atoi(in.Step.Params["period_days"])
		if err != nil || p < minPeriodDays || p > maxPeriodDays || p != exp.PeriodDays {
			return fmt.Errorf("%w: rotation period", cryptoact.ErrInvalidPlan)
		}
		return a.e.retry(ctx, callEnableRotation, func() error { return cl.TurnOnRotation(ctx, key, p) })
	case callDisableRotation:
		return a.e.retry(ctx, callDisableRotation, func() error { return cl.TurnOffRotation(ctx, key) })
	}
	return fmt.Errorf("%w: unknown call", cryptoact.ErrInvalidPlan)
}

// Verify reads the key back through the read credential: enabled, the planned
// period, and a next rotation date present. The worker retries a mismatch
// within its window, so one read is made here.
func (a EnableRotation) Verify(ctx context.Context, plan cryptoact.Plan) (cryptoact.VerifyResult, error) {
	want, err := parseRotation(plan.After)
	if err != nil {
		return cryptoact.VerifyResult{}, err
	}
	region, err := keyRegion(plan.Resource.ID)
	if err != nil {
		return cryptoact.VerifyResult{}, err
	}
	rd, err := a.e.f.Read(ctx, Target{Tenant: tenantOf(plan), SourceID: plan.Resource.SourceID, Region: region})
	if err != nil {
		return cryptoact.VerifyResult{}, scrub("connect", err)
	}
	var got RotationState
	if err := a.e.retry(ctx, "kms:GetKeyRotationStatus", func() (e error) { got, e = rd.RotationOf(ctx, plan.Resource.ID); return }); err != nil {
		return cryptoact.VerifyResult{}, err
	}
	bad := map[string]bool{
		"rotation_enabled":   got.Enabled != want.Enabled,
		"rotation_period":    normRotation(got).PeriodDays != want.PeriodDays,
		"next_rotation_date": want.Enabled && got.Enabled && !got.NextDatePresent,
	}
	mm := mismatchList(bad)
	return cryptoact.VerifyResult{OK: len(mm) == 0, Mismatches: mm}, nil
}
