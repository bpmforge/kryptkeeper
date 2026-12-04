// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package azure

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"kryptkeeper/internal/cryptoact"
)

// TypeEnableRotation is the registry key.
const TypeEnableRotation = "crypto.key.enable_rotation"

const (
	kindKey        = "azure_key"
	callPolicy     = "UpdateKeyRotationPolicy"
	minRotateDays  = 7
	minExpiryDays  = 28
	stRotateAfter  = "rotate_after"
	stNotifyBefore = "notify_before"
	stExpiry       = "expiry_time"
)

// Errors from planning. Messages carry no values.
var (
	ErrNoChange          = errors.New("azure: the key already has this rotation policy")
	ErrRotateDue         = errors.New("azure: rotate time is not later than the current version's age, the vault could rotate at once")
	ErrBadDuration       = errors.New("azure: rotate time is not a valid ISO 8601 duration of at least 7 days")
	ErrUnsupportedPolicy = errors.New("azure: the key has a lifetime action this executor does not handle")
	ErrBadStep           = errors.New("azure: step is not one this action planned")
)

// NewWriteClient resolves the write credential for one run and returns the
// client and a release function that zeroes it. A revoked or disabled
// credential is an error here, before any call.
type NewWriteClient func(ctx context.Context, tenant, sourceID string) (WriteClient, func(), error)

// NewReader resolves the read credential. Verify has no tenant in its
// signature, so it passes tenant "" and the factory must resolve by source id
// alone then.
type NewReader func(ctx context.Context, tenant, sourceID string) (Reader, error)

// Options tune the action. Zero values are the defaults.
type Options struct {
	// RotateAfter is the ISO 8601 duration after creation; default P90D.
	RotateAfter string
	Now         func() time.Time
}

// EnableRotation is crypto.key.enable_rotation on Azure Key Vault (class A).
type EnableRotation struct {
	newClient NewWriteClient
	newReader NewReader
	opts      Options
}

// Register adds the Azure types to reg.
func Register(reg *cryptoact.Registry, newClient NewWriteClient, newReader NewReader, opts Options) error {
	return reg.Register(&EnableRotation{newClient: newClient, newReader: newReader, opts: opts})
}

func (a *EnableRotation) Type() string           { return TypeEnableRotation }
func (a *EnableRotation) Class() cryptoact.Class { return cryptoact.ClassA }

// Preview reports the Preview label state of the type (D-380).
func (a *EnableRotation) Preview() bool { return Preview }

func (a *EnableRotation) now() time.Time {
	if a.opts.Now != nil {
		return a.opts.Now().UTC()
	}
	return time.Now().UTC()
}

func (a *EnableRotation) rotateAfter() string {
	if a.opts.RotateAfter != "" {
		return a.opts.RotateAfter
	}
	return "P90D"
}

// parseDays reads PnY, PnM, PnW, PnD (and combinations) as days, using 365
// and 30 for years and months.
func parseDays(s string) (int, bool) {
	if len(s) < 3 || s[0] != 'P' {
		return 0, false
	}
	total, num := 0, ""
	for _, r := range s[1:] {
		switch {
		case r >= '0' && r <= '9':
			num += string(r)
		case num != "":
			n, err := strconv.Atoi(num)
			if err != nil {
				return 0, false
			}
			switch r {
			case 'Y':
				total += n * 365
			case 'M':
				total += n * 30
			case 'W':
				total += n * 7
			case 'D':
				total += n
			default:
				return 0, false
			}
			num = ""
		default:
			return 0, false
		}
	}
	return total, num == ""
}

func durEqual(a, b string) bool {
	if a == b {
		return true
	}
	da, oka := parseDays(a)
	db, okb := parseDays(b)
	return oka && okb && da == db
}

// stateOf reduces a policy to the three values the plan records. A policy
// with more than one Rotate or Notify, or another type, is refused.
func stateOf(p RotationPolicy) (map[string]string, error) {
	st := map[string]string{stRotateAfter: "", stNotifyBefore: "", stExpiry: p.ExpiryTime}
	seen := map[string]bool{}
	for _, la := range p.Actions {
		if seen[la.Type] {
			return nil, ErrUnsupportedPolicy
		}
		seen[la.Type] = true
		switch la.Type {
		case "Rotate":
			st[stRotateAfter] = la.TimeAfterCreate
		case "Notify":
			st[stNotifyBefore] = la.TimeBeforeExpiry
		default:
			return nil, ErrUnsupportedPolicy
		}
	}
	return st, nil
}

func policyOf(st map[string]string) RotationPolicy {
	p := RotationPolicy{ExpiryTime: st[stExpiry]}
	if v := st[stRotateAfter]; v != "" {
		p.Actions = append(p.Actions, LifetimeAction{Type: "Rotate", TimeAfterCreate: v})
	}
	if v := st[stNotifyBefore]; v != "" {
		p.Actions = append(p.Actions, LifetimeAction{Type: "Notify", TimeBeforeExpiry: v})
	}
	return p
}

func statesEqual(a, b map[string]string) bool {
	for _, k := range []string{stRotateAfter, stNotifyBefore, stExpiry} {
		if !durEqual(a[k], b[k]) {
			return false
		}
	}
	return true
}

func copyMap(m map[string]string) map[string]string {
	o := make(map[string]string, len(m))
	for k, v := range m {
		o[k] = v
	}
	return o
}

// Plan reads the key and its policy with the read credential and builds the
// frozen plan. It refuses a rotate time that is not later than the current
// version's age (W46-01 section 3.1: the vault might rotate at once, which
// cannot be undone).
func (a *EnableRotation) Plan(ctx context.Context, req cryptoact.PlanRequest) (cryptoact.Plan, error) {
	rd, err := a.newReader(ctx, req.Tenant, req.SourceID)
	if err != nil {
		return cryptoact.Plan{}, err
	}
	created, err := rd.KeyCreatedAt(ctx, req.ResourceID)
	if err != nil {
		return cryptoact.Plan{}, err
	}
	pol, err := rd.RotationPolicyOf(ctx, req.ResourceID)
	if err != nil {
		return cryptoact.Plan{}, err
	}
	before, err := stateOf(pol)
	if err != nil {
		return cryptoact.Plan{}, err
	}
	want := a.rotateAfter()
	wd, ok := parseDays(want)
	if !ok || wd < minRotateDays {
		return cryptoact.Plan{}, ErrBadDuration
	}
	if exp := before[stExpiry]; exp != "" {
		ed, ok := parseDays(exp)
		if !ok || ed < minExpiryDays || ed-wd < minRotateDays {
			return cryptoact.Plan{}, ErrBadDuration
		}
	}
	now := a.now()
	if time.Duration(wd)*24*time.Hour <= now.Sub(created) {
		return cryptoact.Plan{}, ErrRotateDue
	}
	if durEqual(before[stRotateAfter], want) {
		return cryptoact.Plan{}, ErrNoChange
	}
	after := copyMap(before)
	after[stRotateAfter] = want
	plan := cryptoact.Plan{
		ActionType: TypeEnableRotation,
		Class:      cryptoact.ClassA,
		Resource:   cryptoact.Resource{SourceID: req.SourceID, Kind: kindKey, ID: req.ResourceID},
		Before:     before,
		After:      after,
		Steps: []cryptoact.PlannedStep{{N: 1, Call: callPolicy, Target: req.ResourceID,
			Params: copyMap(after), Precondition: copyMap(before), Expect: copyMap(after)}},
		Undo: []cryptoact.PlannedStep{{N: 1, Call: callPolicy, Target: req.ResourceID,
			Params: copyMap(before), Precondition: copyMap(after), Expect: copyMap(before)}},
		PlannedAt: now.Format(cryptoact.TimeFormat),
	}
	if err := plan.Validate(); err != nil {
		return cryptoact.Plan{}, err
	}
	return plan, nil
}

// apply writes step.Params after re-reading: current equal to the step's
// precondition means write; current equal to its expected state means a
// resumed or repeated step and is a no-op; anything else is ErrPrecondition.
func (a *EnableRotation) apply(ctx context.Context, in cryptoact.StepInput, step cryptoact.PlannedStep) error {
	if step.Call != callPolicy || step.Target != in.Plan.Resource.ID {
		return ErrBadStep
	}
	c, release, err := a.newClient(ctx, in.Tenant, in.Plan.Resource.SourceID)
	if err != nil {
		return err
	}
	if release != nil {
		defer release()
	}
	cur, err := c.CurrentRotationPolicy(ctx, step.Target)
	if err != nil {
		return err
	}
	curSt, err := stateOf(cur)
	if err != nil {
		return fmt.Errorf("%w: %w", cryptoact.ErrPrecondition, err)
	}
	switch {
	case statesEqual(curSt, step.Expect):
		return nil
	case !statesEqual(curSt, step.Precondition):
		return fmt.Errorf("%w: rotation policy changed since the plan", cryptoact.ErrPrecondition)
	}
	return c.ReplaceRotationPolicy(ctx, step.Target, policyOf(step.Params))
}

// Execute runs the one planned step.
func (a *EnableRotation) Execute(ctx context.Context, in cryptoact.StepInput) error {
	if in.Step.N != 1 || len(in.Plan.Steps) != 1 {
		return ErrBadStep
	}
	return a.apply(ctx, in, in.Step)
}

// Undo restores the captured policy. If a failed Execute changed nothing the
// policy already equals the prior state and the call is skipped.
func (a *EnableRotation) Undo(ctx context.Context, in cryptoact.StepInput) error {
	if in.Step.N != 1 || len(in.Plan.Undo) != 1 {
		return ErrBadStep
	}
	return a.apply(ctx, in, in.Step)
}

// Verify reads the policy back through the read credential and compares it
// with the plan's After state (W46-01 section 9). It also verifies an undo,
// because a caller may pass a plan whose After equals the restored state.
func (a *EnableRotation) Verify(ctx context.Context, plan cryptoact.Plan) (cryptoact.VerifyResult, error) {
	rd, err := a.newReader(ctx, "", plan.Resource.SourceID)
	if err != nil {
		return cryptoact.VerifyResult{}, err
	}
	pol, err := rd.RotationPolicyOf(ctx, plan.Resource.ID)
	if err != nil {
		return cryptoact.VerifyResult{}, err
	}
	var miss []string
	rotates := 0
	for _, la := range pol.Actions {
		if la.Type == "Rotate" {
			rotates++
		}
	}
	if rotates != 1 {
		miss = append(miss, "rotate_action_count")
	}
	st, serr := stateOf(pol)
	if serr != nil {
		miss = append(miss, "policy_shape")
	} else {
		// The Notify action is not compared: the service may add its own.
		for _, k := range []string{stRotateAfter, stExpiry} {
			if !durEqual(st[k], plan.After[k]) {
				miss = append(miss, k)
			}
		}
	}
	return cryptoact.VerifyResult{OK: len(miss) == 0, Mismatches: dedupe(miss)}, nil
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
