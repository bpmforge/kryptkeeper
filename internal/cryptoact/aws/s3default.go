// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package aws

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"kryptkeeper/internal/cryptoact"
)

// TypeDefaultEncryption is the registry key of the S3 default key action.
const TypeDefaultEncryption = "crypto.default_encryption.set"

const (
	callPutEncryption = "s3:PutBucketEncryption"
	algAES            = "AES256"
	algKMS            = "aws:kms"
)

// DefaultEncryption sets one bucket's default encryption to a named
// customer-managed KMS key (W46-01 section 2.3). Class A. New writes only;
// existing objects are not touched. PutBucketEncryption replaces the whole
// rule, so every field the plan does not mean to change (bucket key flag,
// blocked types) is copied from the state read at plan time. The undo is a
// Put of the captured state; DeleteBucketEncryption is not used.
type DefaultEncryption struct{ e *env }

func (DefaultEncryption) Type() string           { return TypeDefaultEncryption }
func (DefaultEncryption) Class() cryptoact.Class { return cryptoact.ClassA }

func encMap(b BucketEncryption) map[string]string {
	return map[string]string{
		"algorithm":     b.Algorithm,
		"key_arn":       b.KeyARN,
		"bucket_key":    b2s(b.BucketKey),
		"blocked_types": joinTypes(b.BlockedTypes),
	}
}

func parseEnc(m map[string]string) (BucketEncryption, error) {
	bk, err := strconv.ParseBool(m["bucket_key"])
	if err != nil || (m["algorithm"] != algAES && m["algorithm"] != algKMS) {
		return BucketEncryption{}, fmt.Errorf("%w: bucket encryption state is malformed", cryptoact.ErrInvalidPlan)
	}
	var blocked []string
	if m["blocked_types"] != "" {
		blocked = strings.Split(m["blocked_types"], ",")
	}
	return normEnc(BucketEncryption{Algorithm: m["algorithm"], KeyARN: m["key_arn"], BucketKey: bk, BlockedTypes: blocked}), nil
}

func normEnc(b BucketEncryption) BucketEncryption {
	if b.Algorithm != algKMS {
		b.KeyARN = ""
	}
	b.BlockedTypes = append([]string(nil), b.BlockedTypes...)
	slices.Sort(b.BlockedTypes)
	if len(b.BlockedTypes) == 0 {
		b.BlockedTypes = nil
	}
	return b
}

func encEqual(a, b BucketEncryption) bool {
	a, b = normEnc(a), normEnc(b)
	return a.Algorithm == b.Algorithm && a.KeyARN == b.KeyARN && a.BucketKey == b.BucketKey && slices.Equal(a.BlockedTypes, b.BlockedTypes)
}

// Plan checks the key, then records the bucket's current default.
func (a DefaultEncryption) Plan(ctx context.Context, req cryptoact.PlanRequest) (cryptoact.Plan, error) {
	if err := reqCheck(req); err != nil {
		return cryptoact.Plan{}, err
	}
	if !bucketRe.MatchString(req.ResourceID) {
		return cryptoact.Plan{}, fmt.Errorf("%w: not a bucket name", ErrIneligible)
	}
	if a.e.pol.DefaultKeyARN == nil {
		return cryptoact.Plan{}, ErrNotConfigured
	}
	keyARN, err := a.e.pol.DefaultKeyARN(ctx, req.Tenant, req.SourceID, req.ResourceID)
	if err != nil {
		return cryptoact.Plan{}, scrub("policy", err)
	}
	keyRgn, err := keyRegion(keyARN) // refuses an alias or a bare key id
	if err != nil {
		return cryptoact.Plan{}, err
	}
	rd, err := a.e.f.Read(ctx, Target{Tenant: req.Tenant, SourceID: req.SourceID})
	if err != nil {
		return cryptoact.Plan{}, scrub("connect", err)
	}
	var bucketRgn string
	if err := a.e.retry(ctx, "s3:GetBucketLocation", func() (e error) { bucketRgn, e = rd.BucketRegionOf(ctx, req.ResourceID); return }); err != nil {
		return cryptoact.Plan{}, err
	}
	if !regionRe.MatchString(bucketRgn) {
		return cryptoact.Plan{}, fmt.Errorf("%w: bucket region unknown", ErrProvider)
	}
	if keyRgn != bucketRgn {
		return cryptoact.Plan{}, fmt.Errorf("%w: key and bucket are in different regions", ErrIneligible)
	}
	if rd, err = a.e.f.Read(ctx, Target{Tenant: req.Tenant, SourceID: req.SourceID, Region: bucketRgn}); err != nil {
		return cryptoact.Plan{}, scrub("connect", err)
	}
	var kd KeyDetails
	if err := a.e.retry(ctx, "kms:DescribeKey", func() (e error) { kd, e = rd.KeyDetails(ctx, keyARN); return }); err != nil {
		return cryptoact.Plan{}, err
	}
	if err := checkKeyEligible(kd); err != nil {
		return cryptoact.Plan{}, err
	}
	use := KeyUseUnconfirmed
	if err := a.e.retry(ctx, "kms:GetKeyPolicy", func() (e error) { use, e = rd.WritersCanUse(ctx, keyARN); return }); err != nil {
		// A read credential that cannot see the policy is the documented
		// "cannot confirm" case, not a refusal; anything else is real.
		if !errorsIsAny(err, ErrAccessDenied, ErrNotFound) {
			return cryptoact.Plan{}, err
		}
		use = KeyUseUnconfirmed
	}
	var cur BucketEncryption
	if err := a.e.retry(ctx, "s3:GetBucketEncryption", func() (e error) { cur, e = rd.BucketDefaultOf(ctx, req.ResourceID); return }); err != nil {
		return cryptoact.Plan{}, err
	}
	cur = normEnc(cur)
	if cur.Algorithm != algAES && cur.Algorithm != algKMS {
		return cryptoact.Plan{}, fmt.Errorf("%w: current default encryption type is out of scope", ErrIneligible)
	}
	want := cur
	want.Algorithm, want.KeyARN = algKMS, keyARN
	if encEqual(cur, want) {
		return cryptoact.Plan{}, ErrNothingToDo
	}

	before, after := encMap(cur), encMap(want)
	common := map[string]string{"tenant": req.Tenant, "region": bucketRgn}
	putParams := func(b BucketEncryption) map[string]string {
		p := encMap(b)
		for k, v := range common {
			p[k] = v
		}
		return p
	}
	plan := cryptoact.Plan{
		ActionType: TypeDefaultEncryption,
		Class:      cryptoact.ClassA,
		Resource:   cryptoact.Resource{SourceID: req.SourceID, Kind: "s3_bucket", ID: req.ResourceID},
		Before:     maps.Clone(before),
		After:      maps.Clone(after),
		Steps: []cryptoact.PlannedStep{{
			N: 1, Call: callPutEncryption, Target: req.ResourceID,
			Params: putParams(want), Precondition: maps.Clone(before), Expect: maps.Clone(after),
		}},
		Undo: []cryptoact.PlannedStep{{
			N: 1, Call: callPutEncryption, Target: req.ResourceID,
			Params: putParams(cur), Precondition: maps.Clone(after), Expect: maps.Clone(before),
		}},
		PlannedAt: a.e.now().UTC().Format(cryptoact.TimeFormat),
	}
	if use != KeyUseConfirmed {
		// Blocking warning for the approver (W46-01 section 2.3): the read
		// credential could not see a statement or grant naming S3 or the
		// writers, and a writer without kms use on this key fails to upload.
		plan.Before["warning"] = "cannot_confirm_writers_can_use_key"
		plan.After["warning"] = "cannot_confirm_writers_can_use_key"
		plan.Steps[0].Params["warning"] = "cannot_confirm_writers_can_use_key"
	}
	if err := plan.Validate(); err != nil {
		return cryptoact.Plan{}, err
	}
	return plan, nil
}

func errorsIsAny(err error, targets ...error) bool {
	for _, t := range targets {
		if errors.Is(err, t) {
			return true
		}
	}
	return false
}

// Execute re-reads the bucket default and puts only if it still equals the
// plan's precondition. A default already equal to the expected state is a
// completed step.
func (a DefaultEncryption) Execute(ctx context.Context, in cryptoact.StepInput) error {
	return a.apply(ctx, in)
}

// Undo puts the captured prior state with the same guard.
func (a DefaultEncryption) Undo(ctx context.Context, in cryptoact.StepInput) error {
	return a.apply(ctx, in)
}

func (a DefaultEncryption) apply(ctx context.Context, in cryptoact.StepInput) error {
	if err := stepGuard(in); err != nil {
		return err
	}
	if in.Step.Call != callPutEncryption {
		return fmt.Errorf("%w: unknown call", cryptoact.ErrInvalidPlan)
	}
	pre, err := parseEnc(in.Step.Precondition)
	if err != nil {
		return err
	}
	exp, err := parseEnc(in.Step.Expect)
	if err != nil {
		return err
	}
	put, err := parseEnc(in.Step.Params)
	if err != nil {
		return err
	}
	if !encEqual(put, exp) {
		return fmt.Errorf("%w: body differs from expected state", cryptoact.ErrInvalidPlan)
	}
	cl, err := a.e.f.Write(ctx, Target{Tenant: in.Tenant, SourceID: in.Plan.Resource.SourceID, Region: in.Step.Params["region"]})
	if err != nil {
		return scrub("connect", err)
	}
	bucket := in.Step.Target
	var cur BucketEncryption
	if err := a.e.retry(ctx, "s3:GetBucketEncryption", func() (e error) { cur, e = cl.CurrentBucketDefault(ctx, bucket); return }); err != nil {
		return err
	}
	switch {
	case encEqual(cur, exp):
		return nil // already applied
	case !encEqual(cur, pre):
		return precondErr("bucket default encryption")
	}
	return a.e.retry(ctx, callPutEncryption, func() error { return cl.ReplaceBucketDefault(ctx, bucket, exp) })
}

// Verify reads the default back through the read credential: algorithm,
// key ARN, bucket key flag and blocked types equal the plan's expected state
// (which copies the last two from the pre-state).
func (a DefaultEncryption) Verify(ctx context.Context, plan cryptoact.Plan) (cryptoact.VerifyResult, error) {
	want, err := parseEnc(plan.After)
	if err != nil {
		return cryptoact.VerifyResult{}, err
	}
	rd, err := a.e.f.Read(ctx, Target{Tenant: tenantOf(plan), SourceID: plan.Resource.SourceID, Region: plan.Steps[0].Params["region"]})
	if err != nil {
		return cryptoact.VerifyResult{}, scrub("connect", err)
	}
	var got BucketEncryption
	if err := a.e.retry(ctx, "s3:GetBucketEncryption", func() (e error) { got, e = rd.BucketDefaultOf(ctx, plan.Resource.ID); return }); err != nil {
		return cryptoact.VerifyResult{}, err
	}
	got = normEnc(got)
	mm := mismatchList(map[string]bool{
		"algorithm":     got.Algorithm != want.Algorithm,
		"key_arn":       got.KeyARN != want.KeyARN,
		"bucket_key":    got.BucketKey != want.BucketKey,
		"blocked_types": !slices.Equal(got.BlockedTypes, want.BlockedTypes),
	})
	return cryptoact.VerifyResult{OK: len(mm) == 0, Mismatches: mm}, nil
}
