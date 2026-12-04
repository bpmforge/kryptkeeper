// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"kryptkeeper/internal/cryptoact"
)

// Action types.
const (
	TypeEnableRotation = "crypto.key.enable_rotation"
	TypeDefaultEncrypt = "crypto.default_encryption.set"
)

const (
	callPatchKey = "PatchCryptoKeyRotation"
	kindKMSKey   = "gcp_kms_key"

	stPeriod  = "rotation_period"
	stNext    = "next_rotation_time"
	stPurpose = "purpose"

	minPeriodSecs = 24 * 3600
	maxPeriodSecs = 876000 * 3600
	purposeSym    = "ENCRYPT_DECRYPT"
)

// Errors from planning. Messages carry no values.
var (
	ErrNoChange       = errors.New("gcp: the resource already has this setting")
	ErrBadPeriod      = errors.New("gcp: rotation period must be between 24 hours and 876000 hours, in seconds")
	ErrUnsupportedKey = errors.New("gcp: only symmetric encrypt/decrypt keys support automatic rotation")
	ErrBadStep        = errors.New("gcp: step is not one this action planned")
)

// KMSWriteClient is what the rotation executor may do with the write credential.
type KMSWriteClient interface {
	cryptoact.WriteClient
	ReadKeyForWrite(ctx context.Context, name string) (CryptoKey, error)
	PatchKeyRotation(ctx context.Context, name, period, next string) error
}

// KMSReader is the read credential's view of a key.
type KMSReader interface {
	CryptoKeyOf(ctx context.Context, name string) (CryptoKey, error)
}

// NewKMSWriteClient resolves the write credential for one run and returns the
// client and a release function that zeroes it. A revoked or disabled
// credential is an error here, before any call.
type NewKMSWriteClient func(ctx context.Context, tenant, sourceID string) (KMSWriteClient, func(), error)

// NewKMSReader resolves the read credential. Verify has no tenant in its
// signature, so it passes tenant "" and the factory must resolve by source id
// alone then.
type NewKMSReader func(ctx context.Context, tenant, sourceID string) (KMSReader, error)

// RotationOptions tune the KMS action. Zero values are the defaults.
type RotationOptions struct {
	// PeriodSeconds is the rotation period; default 90 days.
	PeriodSeconds int64
	Now           func() time.Time
}

// EnableRotation is crypto.key.enable_rotation on Cloud KMS (class A).
type EnableRotation struct {
	newClient NewKMSWriteClient
	newReader NewKMSReader
	opts      RotationOptions
}

// RegisterKMS adds crypto.key.enable_rotation to reg.
func RegisterKMS(reg *cryptoact.Registry, newClient NewKMSWriteClient, newReader NewKMSReader, opts RotationOptions) error {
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

func parseSecs(s string) (int64, bool) {
	if !strings.HasSuffix(s, "s") {
		return 0, false
	}
	n, err := strconv.ParseInt(strings.TrimSuffix(s, "s"), 10, 64)
	return n, err == nil && n > 0
}

func periodEqual(a, b string) bool {
	if a == b {
		return true
	}
	x, ok1 := parseSecs(a)
	y, ok2 := parseSecs(b)
	return ok1 && ok2 && x == y
}

func copyMap(m map[string]string) map[string]string {
	o := make(map[string]string, len(m))
	for k, v := range m {
		o[k] = v
	}
	return o
}

func futureTime(s string, now time.Time) bool {
	t, err := time.Parse(time.RFC3339Nano, s)
	return err == nil && t.After(now)
}

// Plan reads the key with the read credential and builds the frozen plan.
func (a *EnableRotation) Plan(ctx context.Context, req cryptoact.PlanRequest) (cryptoact.Plan, error) {
	rd, err := a.newReader(ctx, req.Tenant, req.SourceID)
	if err != nil {
		return cryptoact.Plan{}, err
	}
	key, err := rd.CryptoKeyOf(ctx, req.ResourceID)
	if err != nil {
		return cryptoact.Plan{}, err
	}
	if key.Purpose != purposeSym {
		return cryptoact.Plan{}, ErrUnsupportedKey
	}
	secs := a.opts.PeriodSeconds
	if secs == 0 {
		secs = 90 * 24 * 3600
	}
	if secs < minPeriodSecs || secs > maxPeriodSecs {
		return cryptoact.Plan{}, ErrBadPeriod
	}
	want := strconv.FormatInt(secs, 10) + "s"
	now := a.now()
	if periodEqual(key.RotationPeriod, want) && key.NextRotationTime != "" {
		return cryptoact.Plan{}, ErrNoChange
	}
	before := map[string]string{stPeriod: key.RotationPeriod, stNext: key.NextRotationTime, stPurpose: key.Purpose}
	after := map[string]string{stPeriod: want, stNext: now.Add(time.Duration(secs) * time.Second).Format(time.RFC3339), stPurpose: key.Purpose}
	plan := cryptoact.Plan{
		ActionType: TypeEnableRotation,
		Class:      cryptoact.ClassA,
		Resource:   cryptoact.Resource{SourceID: req.SourceID, Kind: kindKMSKey, ID: req.ResourceID},
		Before:     before,
		After:      after,
		Steps: []cryptoact.PlannedStep{{N: 1, Call: callPatchKey, Target: req.ResourceID,
			Params: copyMap(after), Precondition: map[string]string{stPeriod: key.RotationPeriod, stPurpose: key.Purpose},
			Expect: map[string]string{stPeriod: want, stPurpose: key.Purpose}}},
		Undo: []cryptoact.PlannedStep{{N: 1, Call: callPatchKey, Target: req.ResourceID,
			Params: copyMap(before), Precondition: map[string]string{stPeriod: want, stPurpose: key.Purpose},
			Expect: map[string]string{stPeriod: key.RotationPeriod, stPurpose: key.Purpose}}},
		PlannedAt: now.Format(cryptoact.TimeFormat),
	}
	if err := plan.Validate(); err != nil {
		return cryptoact.Plan{}, err
	}
	return plan, nil
}

// apply patches the key to step.Params after re-reading it. The next rotation
// time moves on its own, so only the period and the purpose are compared. A
// key already at the step's expected period (with a next time when one is
// set) is a resumed step and a no-op.
func (a *EnableRotation) apply(ctx context.Context, in cryptoact.StepInput, step cryptoact.PlannedStep) error {
	if step.Call != callPatchKey || step.Target != in.Plan.Resource.ID {
		return ErrBadStep
	}
	c, release, err := a.newClient(ctx, in.Tenant, in.Plan.Resource.SourceID)
	if err != nil {
		return err
	}
	if release != nil {
		defer release()
	}
	cur, err := c.ReadKeyForWrite(ctx, step.Target)
	if err != nil {
		return err
	}
	if cur.Purpose != step.Precondition[stPurpose] {
		return fmt.Errorf("%w: key purpose changed", cryptoact.ErrPrecondition)
	}
	wantPeriod := step.Params[stPeriod]
	if periodEqual(cur.RotationPeriod, step.Expect[stPeriod]) && (wantPeriod == "" || cur.NextRotationTime != "") {
		return nil
	}
	if !periodEqual(cur.RotationPeriod, step.Precondition[stPeriod]) {
		return fmt.Errorf("%w: rotation period changed since the plan", cryptoact.ErrPrecondition)
	}
	if wantPeriod == "" {
		return c.PatchKeyRotation(ctx, step.Target, "", "")
	}
	next := step.Params[stNext]
	if !futureTime(next, a.now()) {
		secs, ok := parseSecs(wantPeriod)
		if !ok {
			return ErrBadPeriod
		}
		next = a.now().Add(time.Duration(secs) * time.Second).Format(time.RFC3339)
	}
	return c.PatchKeyRotation(ctx, step.Target, wantPeriod, next)
}

// Execute runs the one planned step.
func (a *EnableRotation) Execute(ctx context.Context, in cryptoact.StepInput) error {
	if in.Step.N != 1 || len(in.Plan.Steps) != 1 {
		return ErrBadStep
	}
	return a.apply(ctx, in, in.Step)
}

// Undo restores the captured period and next time, or clears both when the
// key had none. If the captured next time has passed, it is set a full period
// ahead, because the API wants a future time.
func (a *EnableRotation) Undo(ctx context.Context, in cryptoact.StepInput) error {
	if in.Step.N != 1 || len(in.Plan.Undo) != 1 {
		return ErrBadStep
	}
	return a.apply(ctx, in, in.Step)
}

// Verify reads the key back through the read credential: the period equals
// the plan, the next rotation time is present and in the future, the purpose
// is unchanged (W46-01 section 9).
func (a *EnableRotation) Verify(ctx context.Context, plan cryptoact.Plan) (cryptoact.VerifyResult, error) {
	rd, err := a.newReader(ctx, "", plan.Resource.SourceID)
	if err != nil {
		return cryptoact.VerifyResult{}, err
	}
	key, err := rd.CryptoKeyOf(ctx, plan.Resource.ID)
	if err != nil {
		return cryptoact.VerifyResult{}, err
	}
	var miss []string
	if !periodEqual(key.RotationPeriod, plan.After[stPeriod]) {
		miss = append(miss, stPeriod)
	}
	if plan.After[stPeriod] != "" && !futureTime(key.NextRotationTime, a.now()) {
		miss = append(miss, stNext)
	}
	if key.Purpose != plan.After[stPurpose] {
		miss = append(miss, stPurpose)
	}
	return cryptoact.VerifyResult{OK: len(miss) == 0, Mismatches: miss}, nil
}
