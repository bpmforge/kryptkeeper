// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package aws

import (
	"context"
	"errors"
	"strings"
	"testing"

	"kryptkeeper/internal/cryptoact"
)

// must unwraps a result in a test; a failure panics, which fails the test with a stack.
func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func TestRegister(t *testing.T) {
	reg := cryptoact.NewRegistry()
	if err := Register(reg, newWorld().factories(), Policy{}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(reg.Types(), ","); got != "crypto.default_encryption.set,crypto.key.enable_rotation" {
		t.Fatalf("types = %s", got)
	}
	for _, ty := range reg.Types() {
		a, err := reg.Get(ty)
		if err != nil {
			t.Fatal(err)
		}
		if a.Class() != cryptoact.ClassA {
			t.Errorf("%s class %s", ty, a.Class())
		}
	}
	if _, err := reg.Get("crypto.key.rotate_now"); !errors.Is(err, cryptoact.ErrUnknownType) {
		t.Fatalf("rotate_now must not be registered: %v", err)
	}
	if err := Register(cryptoact.NewRegistry(), Factories{}, Policy{}); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("missing factories: %v", err)
	}
}

// ---- crypto.key.enable_rotation ----

func TestRotationSuccessVerifyUndo(t *testing.T) {
	h := newHarness(newWorld())
	ctx := context.Background()
	plan := must(h.rot.Plan(ctx, req(keyARN)))
	if err := plan.Validate(); err != nil {
		t.Fatal(err)
	}
	if plan.Class != cryptoact.ClassA || plan.Before["rotation_enabled"] != "false" || plan.After["rotation_period"] != "365" {
		t.Fatalf("plan = %+v", plan)
	}
	if plan.Undo[0].Call != callDisableRotation {
		t.Fatalf("undo call = %s", plan.Undo[0].Call)
	}
	if len(h.w.writes) != 0 {
		t.Fatal("Plan must not write")
	}
	if err := h.rot.Execute(ctx, stepIn(plan, false)); err != nil {
		t.Fatal(err)
	}
	if v := must(h.rot.Verify(ctx, plan)); !v.OK {
		t.Fatalf("verify: %+v", v)
	}
	// Execute again (a retry after a crash) must not write twice.
	if err := h.rot.Execute(ctx, stepIn(plan, false)); err != nil || len(h.w.writes) != 1 {
		t.Fatalf("retry wrote again: %v %v", err, h.w.writes)
	}
	if err := h.rot.Undo(ctx, stepIn(plan, true)); err != nil {
		t.Fatal(err)
	}
	if h.w.rot.Enabled {
		t.Fatal("undo left rotation on")
	}
}

func TestRotationUndoRestoresPriorPeriod(t *testing.T) {
	w := newWorld()
	w.rot = RotationState{Enabled: true, PeriodDays: 730, NextDatePresent: true}
	h := newHarness(w)
	ctx := context.Background()
	plan := must(h.rot.Plan(ctx, req(keyARN)))
	if plan.Undo[0].Call != callEnableRotation || plan.Undo[0].Params["period_days"] != "730" {
		t.Fatalf("undo = %+v", plan.Undo[0])
	}
	if err := h.rot.Execute(ctx, stepIn(plan, false)); err != nil || w.rot.PeriodDays != 365 {
		t.Fatalf("exec: %v %+v", err, w.rot)
	}
	if err := h.rot.Undo(ctx, stepIn(plan, true)); err != nil || w.rot.PeriodDays != 730 || !w.rot.Enabled {
		t.Fatalf("undo: %v %+v", err, w.rot)
	}
}

func TestRotationPlanRefusals(t *testing.T) {
	cases := []struct {
		name string
		mut  func(w *world, h *harness)
		id   string
		want error
	}{
		{"disabled key", func(w *world, _ *harness) { w.key.State = "Disabled" }, keyARN, ErrKeyUnusable},
		{"pending deletion", func(w *world, _ *harness) { w.key.State = "PendingDeletion" }, keyARN, ErrKeyUnusable},
		{"aws managed", func(w *world, _ *harness) { w.key.Manager = "AWS" }, keyARN, ErrIneligible},
		{"asymmetric", func(w *world, _ *harness) { w.key.Spec = "RSA_2048" }, keyARN, ErrIneligible},
		{"hmac usage", func(w *world, _ *harness) { w.key.Usage = "GENERATE_VERIFY_MAC" }, keyARN, ErrIneligible},
		{"imported", func(w *world, _ *harness) { w.key.Origin = "EXTERNAL" }, keyARN, ErrIneligible},
		{"custom key store", func(w *world, _ *harness) { w.key.CustomKeyStore = true }, keyARN, ErrIneligible},
		{"replica", func(w *world, _ *harness) { w.key.MultiRegionCopy = true }, keyARN, ErrIneligible},
		{"alias", nil, "alias/prod", ErrIneligible},
		{"bare key id", nil, "11111111-2222-3333-4444-555555555555", ErrIneligible},
		{"period too short", func(_ *world, h *harness) { h.period = 30 }, keyARN, ErrIneligible},
		{"period too long", func(_ *world, h *harness) { h.period = 3000 }, keyARN, ErrIneligible},
		{"already as wanted", func(w *world, _ *harness) { w.rot = RotationState{Enabled: true, PeriodDays: 365} }, keyARN, ErrNothingToDo},
		{"key not found", func(w *world, _ *harness) { w.faults["KeyDetails"] = []error{ErrNotFound} }, keyARN, ErrNotFound},
	}
	for _, c := range cases {
		w := newWorld()
		h := newHarness(w)
		if c.mut != nil {
			c.mut(w, h)
		}
		if _, err := h.rot.Plan(context.Background(), req(c.id)); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
	}
}

func TestRotationAccessDenied(t *testing.T) {
	w := newWorld()
	h := newHarness(w)
	plan := must(h.rot.Plan(context.Background(), req(keyARN)))
	w.faults["TurnOnRotation"] = []error{ErrAccessDenied}
	err := h.rot.Execute(context.Background(), stepIn(plan, false))
	if !errors.Is(err, ErrAccessDenied) || w.rot.Enabled || len(w.writes) != 0 {
		t.Fatalf("err=%v state=%+v writes=%v", err, w.rot, w.writes)
	}
}

func TestRotationPreconditionMismatch(t *testing.T) {
	w := newWorld()
	h := newHarness(w)
	plan := must(h.rot.Plan(context.Background(), req(keyARN)))
	w.rot = RotationState{Enabled: true, PeriodDays: 180} // someone else changed it
	err := h.rot.Execute(context.Background(), stepIn(plan, false))
	if !errors.Is(err, cryptoact.ErrPrecondition) || len(w.writes) != 0 {
		t.Fatalf("err=%v writes=%v", err, w.writes)
	}
}

func TestRotationThrottle(t *testing.T) {
	w := newWorld()
	h := newHarness(w)
	plan := must(h.rot.Plan(context.Background(), req(keyARN)))
	w.faults["TurnOnRotation"] = []error{ErrThrottled, ErrThrottled}
	if err := h.rot.Execute(context.Background(), stepIn(plan, false)); err != nil {
		t.Fatal(err)
	}
	if len(h.sleeps) != 2 || h.sleeps[1] <= h.sleeps[0] {
		t.Fatalf("backoff = %v", h.sleeps)
	}
	// A throttle that never clears ends in ErrThrottled after bounded tries.
	w2 := newWorld()
	h2 := newHarness(w2)
	plan2 := must(h2.rot.Plan(context.Background(), req(keyARN)))
	w2.faults["TurnOnRotation"] = []error{ErrThrottled, ErrThrottled, ErrThrottled, ErrThrottled, ErrThrottled}
	if err := h2.rot.Execute(context.Background(), stepIn(plan2, false)); !errors.Is(err, ErrThrottled) || len(h2.sleeps) != retryAttempts-1 || w2.rot.Enabled {
		t.Fatalf("err=%v sleeps=%v", err, h2.sleeps)
	}
}

func TestRotationRevokedCredential(t *testing.T) {
	w := newWorld()
	h := newHarness(w)
	plan := must(h.rot.Plan(context.Background(), req(keyARN)))
	// Revoked before the run: the factory cannot build a client.
	w.writeFactoryErr = errors.New("sts: " + marker)
	if err := h.rot.Execute(context.Background(), stepIn(plan, false)); err == nil || strings.Contains(err.Error(), marker) {
		t.Fatalf("factory failure must be an error without its text: %v", err)
	}
	// Revoked mid-run: the provider rejects the signature.
	w.writeFactoryErr = nil
	w.faults["TurnOnRotation"] = []error{ErrCredentialRejected}
	if err := h.rot.Execute(context.Background(), stepIn(plan, false)); !errors.Is(err, ErrCredentialRejected) {
		t.Fatalf("err = %v", err)
	}
	if w.rot.Enabled {
		t.Fatal("a rejected credential changed state")
	}
}

func TestRotationPartialFailureThenUndo(t *testing.T) {
	// The provider applied the write but the reply was lost. The worker sees
	// an error, rolls back, and the undo must find the applied state.
	w := newWorld()
	w.lieAfterWrite = true
	h := newHarness(w)
	ctx := context.Background()
	plan := must(h.rot.Plan(ctx, req(keyARN)))
	if err := h.rot.Execute(ctx, stepIn(plan, false)); err == nil {
		t.Fatal("want the lost-reply error")
	}
	if !w.rot.Enabled {
		t.Fatal("fixture: write should have applied")
	}
	if err := h.rot.Undo(ctx, stepIn(plan, true)); err != nil || w.rot.Enabled {
		t.Fatalf("undo: %v %+v", err, w.rot)
	}
	// And when the write did not apply, undo finds the prior state and does nothing.
	w2 := newWorld()
	h2 := newHarness(w2)
	plan2 := must(h2.rot.Plan(ctx, req(keyARN)))
	w2.faults["TurnOnRotation"] = []error{ErrProvider}
	_ = h2.rot.Execute(ctx, stepIn(plan2, false))
	if err := h2.rot.Undo(ctx, stepIn(plan2, true)); err != nil || len(w2.writes) != 0 {
		t.Fatalf("undo of an unapplied step: %v %v", err, w2.writes)
	}
	// If the world moved to a third state, undo refuses.
	w3 := newWorld()
	h3 := newHarness(w3)
	plan3 := must(h3.rot.Plan(ctx, req(keyARN)))
	w3.rot = RotationState{Enabled: true, PeriodDays: 90}
	if err := h3.rot.Undo(ctx, stepIn(plan3, true)); !errors.Is(err, cryptoact.ErrPrecondition) {
		t.Fatalf("undo on a third state: %v", err)
	}
}

func TestRotationVerifyMismatchThenUndo(t *testing.T) {
	w := newWorld()
	h := newHarness(w)
	ctx := context.Background()
	plan := must(h.rot.Plan(ctx, req(keyARN)))
	if err := h.rot.Execute(ctx, stepIn(plan, false)); err != nil {
		t.Fatal(err)
	}
	// Stale read: the old state keeps showing, which is a verify mismatch.
	w.staleReads = 100
	v := must(h.rot.Verify(ctx, plan))
	if v.OK || strings.Join(v.Mismatches, ",") != "rotation_enabled,rotation_period" {
		t.Fatalf("verify = %+v", v)
	}
	// A key with rotation on but no next date also fails, by field name.
	w.staleReads = 0
	w.rot.NextDatePresent = false
	if v := must(h.rot.Verify(ctx, plan)); v.OK || strings.Join(v.Mismatches, ",") != "next_rotation_date" {
		t.Fatalf("verify = %+v", v)
	}
	w.rot.NextDatePresent = true
	if err := h.rot.Undo(ctx, stepIn(plan, true)); err != nil || w.rot.Enabled {
		t.Fatalf("undo: %v %+v", err, w.rot)
	}
	// Eventual consistency: one stale read, then the new state.
	w2 := newWorld()
	h2 := newHarness(w2)
	plan2 := must(h2.rot.Plan(ctx, req(keyARN)))
	_ = h2.rot.Execute(ctx, stepIn(plan2, false))
	w2.staleReads = 1
	if v := must(h2.rot.Verify(ctx, plan2)); v.OK {
		t.Fatal("first read is stale")
	}
	if v := must(h2.rot.Verify(ctx, plan2)); !v.OK {
		t.Fatalf("second read: %+v", v)
	}
}

func TestStepGuardRefusesAnotherTenantOrResource(t *testing.T) {
	h := newHarness(newWorld())
	plan := must(h.rot.Plan(context.Background(), req(keyARN)))
	in := stepIn(plan, false)
	in.Tenant = "tenant-2"
	if err := h.rot.Execute(context.Background(), in); !errors.Is(err, cryptoact.ErrInvalidPlan) || len(h.w.writes) != 0 {
		t.Fatalf("cross-tenant replay: %v", err)
	}
	in = stepIn(plan, false)
	in.Step.Target = key2ARN
	if err := h.rot.Execute(context.Background(), in); !errors.Is(err, cryptoact.ErrInvalidPlan) {
		t.Fatalf("second resource: %v", err)
	}
}

// ---- crypto.default_encryption.set ----

func TestEncryptionSuccessCopiesFieldsVerifyUndo(t *testing.T) {
	w := newWorld()
	w.bucket = BucketEncryption{Algorithm: algAES, BucketKey: true, BlockedTypes: []string{"SSE-C"}}
	h := newHarness(w)
	ctx := context.Background()
	plan := must(h.enc.Plan(ctx, req(bucket)))
	if err := plan.Validate(); err != nil {
		t.Fatal(err)
	}
	if plan.After["algorithm"] != algKMS || plan.After["key_arn"] != key2ARN || plan.After["bucket_key"] != "true" || plan.After["blocked_types"] != "SSE-C" {
		t.Fatalf("after = %v", plan.After)
	}
	if _, warn := plan.Before["warning"]; warn {
		t.Fatal("confirmed writers must not warn")
	}
	if err := h.enc.Execute(ctx, stepIn(plan, false)); err != nil {
		t.Fatal(err)
	}
	if !encEqual(w.bucket, BucketEncryption{Algorithm: algKMS, KeyARN: key2ARN, BucketKey: true, BlockedTypes: []string{"SSE-C"}}) {
		t.Fatalf("bucket = %+v", w.bucket)
	}
	if v := must(h.enc.Verify(ctx, plan)); !v.OK {
		t.Fatalf("verify: %+v", v)
	}
	if err := h.enc.Undo(ctx, stepIn(plan, true)); err != nil {
		t.Fatal(err)
	}
	if !encEqual(w.bucket, BucketEncryption{Algorithm: algAES, BucketKey: true, BlockedTypes: []string{"SSE-C"}}) {
		t.Fatalf("undo left %+v", w.bucket)
	}
	for _, tg := range w.factoryTargets {
		if tg.Region != "" && tg.Region != "us-east-1" {
			t.Errorf("target region %q", tg.Region)
		}
	}
}

func TestEncryptionUndoRestoresPriorKmsKey(t *testing.T) {
	w := newWorld()
	w.bucket = BucketEncryption{Algorithm: algKMS, KeyARN: keyARN}
	h := newHarness(w)
	ctx := context.Background()
	plan := must(h.enc.Plan(ctx, req(bucket)))
	_ = h.enc.Execute(ctx, stepIn(plan, false))
	if err := h.enc.Undo(ctx, stepIn(plan, true)); err != nil || w.bucket.KeyARN != keyARN {
		t.Fatalf("undo: %v %+v", err, w.bucket)
	}
}

func TestEncryptionPreflightRefusals(t *testing.T) {
	cases := []struct {
		name string
		mut  func(w *world, h *harness)
		id   string
		want error
	}{
		{"key disabled", func(w *world, _ *harness) { w.key.State = "Disabled" }, bucket, ErrKeyUnusable},
		{"asymmetric key", func(w *world, _ *harness) { w.key.Spec = "RSA_2048" }, bucket, ErrIneligible},
		{"aws managed key", func(w *world, _ *harness) { w.key.Manager = "AWS" }, bucket, ErrIneligible},
		{"key in another region", func(w *world, _ *harness) { w.region = "eu-west-1" }, bucket, ErrIneligible},
		{"key not found", func(w *world, _ *harness) { w.faults["KeyDetails"] = []error{ErrNotFound} }, bucket, ErrNotFound},
		{"dsse prior state", func(w *world, _ *harness) { w.bucket = BucketEncryption{Algorithm: "aws:kms:dsse", KeyARN: keyARN} }, bucket, ErrIneligible},
		{"already set", func(w *world, _ *harness) { w.bucket = BucketEncryption{Algorithm: algKMS, KeyARN: key2ARN} }, bucket, ErrNothingToDo},
		{"bad bucket name", nil, "Not_A_Bucket", ErrIneligible},
	}
	for _, c := range cases {
		w := newWorld()
		h := newHarness(w)
		if c.mut != nil {
			c.mut(w, h)
		}
		if _, err := h.enc.Plan(context.Background(), req(c.id)); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
	}
	// An alias from policy is refused, and a policy that is not wired.
	h := newHarness(newWorld())
	h.enc.e.pol.DefaultKeyARN = func(context.Context, string, string, string) (string, error) { return "alias/prod", nil }
	if _, err := h.enc.Plan(context.Background(), req(bucket)); !errors.Is(err, ErrIneligible) {
		t.Fatalf("alias: %v", err)
	}
	h.enc.e.pol.DefaultKeyARN = nil
	if _, err := h.enc.Plan(context.Background(), req(bucket)); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("no policy: %v", err)
	}
}

func TestEncryptionWarnsWhenWritersUnconfirmed(t *testing.T) {
	for name, set := range map[string]func(w *world){
		"no statement or grant": func(w *world) { w.use = KeyUseUnconfirmed },
		"policy not readable":   func(w *world) { w.use, w.useErr = KeyUseUnconfirmed, ErrAccessDenied },
	} {
		w := newWorld()
		set(w)
		h := newHarness(w)
		plan := must(h.enc.Plan(context.Background(), req(bucket)))
		if plan.Before["warning"] == "" || plan.After["warning"] == "" || plan.Steps[0].Params["warning"] == "" {
			t.Errorf("%s: no warning in %+v", name, plan.Before)
		}
		if _, bad := plan.Steps[0].Expect["warning"]; bad {
			t.Errorf("%s: warning leaked into the expected state", name)
		}
		if err := h.enc.Execute(context.Background(), stepIn(plan, false)); err != nil {
			t.Errorf("%s: warning must not break execute: %v", name, err)
		}
	}
	// A real error from the read is not a warning.
	w := newWorld()
	w.useErr = ErrProvider
	if _, err := newHarness(w).enc.Plan(context.Background(), req(bucket)); !errors.Is(err, ErrProvider) {
		t.Fatalf("provider error: %v", err)
	}
}

func TestEncryptionFailureModes(t *testing.T) {
	ctx := context.Background()
	t.Run("access denied", func(t *testing.T) {
		w := newWorld()
		h := newHarness(w)
		plan := must(h.enc.Plan(ctx, req(bucket)))
		w.faults["ReplaceBucketDefault"] = []error{ErrAccessDenied}
		if err := h.enc.Execute(ctx, stepIn(plan, false)); !errors.Is(err, ErrAccessDenied) || w.bucket.Algorithm != algAES {
			t.Fatalf("%v %+v", err, w.bucket)
		}
	})
	t.Run("precondition mismatch", func(t *testing.T) {
		w := newWorld()
		h := newHarness(w)
		plan := must(h.enc.Plan(ctx, req(bucket)))
		w.bucket = BucketEncryption{Algorithm: algKMS, KeyARN: keyARN} // moved
		if err := h.enc.Execute(ctx, stepIn(plan, false)); !errors.Is(err, cryptoact.ErrPrecondition) || len(w.writes) != 0 {
			t.Fatalf("%v %v", err, w.writes)
		}
	})
	t.Run("throttle", func(t *testing.T) {
		w := newWorld()
		h := newHarness(w)
		plan := must(h.enc.Plan(ctx, req(bucket)))
		w.faults["ReplaceBucketDefault"] = []error{ErrThrottled}
		w.faults["CurrentBucketDefault"] = []error{ErrThrottled}
		if err := h.enc.Execute(ctx, stepIn(plan, false)); err != nil || len(h.sleeps) != 2 || w.bucket.Algorithm != algKMS {
			t.Fatalf("%v %v", err, h.sleeps)
		}
	})
	t.Run("revoked credential", func(t *testing.T) {
		w := newWorld()
		h := newHarness(w)
		plan := must(h.enc.Plan(ctx, req(bucket)))
		w.faults["CurrentBucketDefault"] = []error{ErrCredentialRejected}
		if err := h.enc.Execute(ctx, stepIn(plan, false)); !errors.Is(err, ErrCredentialRejected) || len(w.writes) != 0 {
			t.Fatalf("%v", err)
		}
	})
	t.Run("partial failure then undo", func(t *testing.T) {
		w := newWorld()
		w.lieAfterWrite = true
		h := newHarness(w)
		plan := must(h.enc.Plan(ctx, req(bucket)))
		if err := h.enc.Execute(ctx, stepIn(plan, false)); err == nil || w.bucket.Algorithm != algKMS {
			t.Fatalf("fixture: %v %+v", err, w.bucket)
		}
		w.lieAfterWrite = false
		if err := h.enc.Undo(ctx, stepIn(plan, true)); err != nil || w.bucket.Algorithm != algAES {
			t.Fatalf("undo: %v %+v", err, w.bucket)
		}
	})
	t.Run("verify mismatch then undo", func(t *testing.T) {
		w := newWorld()
		h := newHarness(w)
		plan := must(h.enc.Plan(ctx, req(bucket)))
		if err := h.enc.Execute(ctx, stepIn(plan, false)); err != nil {
			t.Fatal(err)
		}
		w.staleReads = 100
		v := must(h.enc.Verify(ctx, plan))
		if v.OK || strings.Join(v.Mismatches, ",") != "algorithm,key_arn" {
			t.Fatalf("verify = %+v", v)
		}
		// Someone flips the bucket key flag under us: named by field only.
		w.staleReads = 0
		w.bucket.BucketKey = true
		if v := must(h.enc.Verify(ctx, plan)); v.OK || strings.Join(v.Mismatches, ",") != "bucket_key" {
			t.Fatalf("verify = %+v", v)
		}
		w.bucket.BucketKey = false
		if err := h.enc.Undo(ctx, stepIn(plan, true)); err != nil || w.bucket.Algorithm != algAES {
			t.Fatalf("undo: %v %+v", err, w.bucket)
		}
	})
}

// ---- leak test ----

func TestNoMarkerInPlanStepsOrErrors(t *testing.T) {
	// Everything the provider or the factory can say carries the marker; none
	// of it may appear in a plan, a step or an error returned by any method.
	leak := errors.New("provider says: " + marker)
	w := newWorld()
	w.key.ARN = keyARN
	h := newHarness(w)
	ctx := context.Background()
	var seen []string
	note := func(err error) {
		if err != nil {
			seen = append(seen, err.Error())
		}
	}

	rp := must(h.rot.Plan(ctx, req(keyARN)))
	ep := must(h.enc.Plan(ctx, req(bucket)))
	for _, p := range []cryptoact.Plan{rp, ep} {
		j := must(p.Marshal())
		if strings.Contains(string(j), marker) {
			t.Fatalf("plan carries the marker: %s", j)
		}
	}

	for _, call := range []string{"KeyDetails", "RotationOf", "BucketDefaultOf", "CurrentRotation", "CurrentBucketDefault", "TurnOnRotation", "TurnOffRotation", "ReplaceBucketDefault"} {
		w.faults[call] = []error{leak}
	}
	_, e := h.rot.Plan(ctx, req(keyARN))
	note(e)
	_, e = h.enc.Plan(ctx, req(bucket))
	note(e)
	note(h.rot.Execute(ctx, stepIn(rp, false)))
	note(h.rot.Undo(ctx, stepIn(rp, true)))
	note(h.enc.Execute(ctx, stepIn(ep, false)))
	note(h.enc.Undo(ctx, stepIn(ep, true)))
	// Faults left for the second-level calls.
	for _, call := range []string{"CurrentRotation", "TurnOnRotation", "CurrentBucketDefault", "ReplaceBucketDefault", "RotationOf", "BucketDefaultOf"} {
		w.faults[call] = []error{leak}
	}
	_, e = h.rot.Verify(ctx, rp)
	note(e)
	_, e = h.enc.Verify(ctx, ep)
	note(e)
	w.writeFactoryErr, w.readFactoryErr = leak, leak
	note(h.rot.Execute(ctx, stepIn(rp, false)))
	note(h.enc.Execute(ctx, stepIn(ep, false)))
	_, e = h.rot.Verify(ctx, rp)
	note(e)
	_, e = h.enc.Plan(ctx, req(bucket))
	note(e)
	h.enc.e.pol.DefaultKeyARN = func(context.Context, string, string, string) (string, error) { return "", leak }
	_, e = h.enc.Plan(ctx, req(bucket))
	note(e)

	if len(seen) < 8 {
		t.Fatalf("only %d errors exercised: %v", len(seen), seen)
	}
	for _, s := range seen {
		if strings.Contains(s, marker) || strings.Contains(s, "LEAKMARKER") {
			t.Errorf("error carries the marker: %q", s)
		}
	}
	// The write client's credential is a field of the fake; it is not
	// reachable from anything a Plan stores. A step map holds only these keys.
	for _, p := range []cryptoact.Plan{rp, ep} {
		for _, m := range []map[string]string{p.Steps[0].Params, p.Steps[0].Precondition, p.Steps[0].Expect, p.Before, p.After} {
			for k, v := range m {
				if strings.Contains(strings.ToLower(k+v), "secret") || strings.Contains(v, "AKIA") || strings.Contains(v, "BEGIN") {
					t.Errorf("suspect step content %q=%q", k, v)
				}
			}
		}
	}
}
