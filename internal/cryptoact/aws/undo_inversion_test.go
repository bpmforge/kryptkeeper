// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package aws

import (
	"context"
	"testing"
	"time"

	"kryptkeeper/internal/cryptoact"
)

// W46-10: after a run is done, undo is a new proposal of the same type whose
// plan is the run's plan inverted (cryptoact.InvertedPlan). These round trips
// prove the real executors run and verify such a plan against their fakes.
func TestInvertedPlanRunsAndVerifies(t *testing.T) {
	now := time.Date(2026, 12, 3, 11, 0, 0, 0, time.UTC)
	ctx := context.Background()

	t.Run("rotation, was off", func(t *testing.T) {
		w := newWorld()
		h := newHarness(w)
		plan := must(h.rot.Plan(ctx, req(keyARN)))
		if err := h.rot.Execute(ctx, stepIn(plan, false)); err != nil || !w.rot.Enabled {
			t.Fatalf("exec: %v %+v", err, w.rot)
		}
		inv, err := cryptoact.InvertedPlan(plan, now)
		if err != nil {
			t.Fatal(err)
		}
		if err := h.rot.Execute(ctx, stepIn(inv, false)); err != nil || w.rot.Enabled {
			t.Fatalf("inverse exec: %v %+v", err, w.rot)
		}
		if v := must(h.rot.Verify(ctx, inv)); !v.OK {
			t.Fatalf("verify: %+v", v)
		}
		// The inverted plan's own undo puts the change back.
		if err := h.rot.Undo(ctx, stepIn(inv, true)); err != nil || !w.rot.Enabled {
			t.Fatalf("inverse undo: %v %+v", err, w.rot)
		}
	})

	t.Run("rotation, was on with another period", func(t *testing.T) {
		w := newWorld()
		w.rot = RotationState{Enabled: true, PeriodDays: 730, NextDatePresent: true}
		h := newHarness(w)
		plan := must(h.rot.Plan(ctx, req(keyARN)))
		_ = h.rot.Execute(ctx, stepIn(plan, false))
		inv, _ := cryptoact.InvertedPlan(plan, now)
		if err := h.rot.Execute(ctx, stepIn(inv, false)); err != nil || w.rot.PeriodDays != 730 {
			t.Fatalf("inverse exec: %v %+v", err, w.rot)
		}
		if v := must(h.rot.Verify(ctx, inv)); !v.OK {
			t.Fatalf("verify: %+v", v)
		}
	})

	t.Run("bucket default", func(t *testing.T) {
		w := newWorld()
		w.bucket = BucketEncryption{Algorithm: algAES, BucketKey: true}
		h := newHarness(w)
		plan := must(h.enc.Plan(ctx, req(bucket)))
		if err := h.enc.Execute(ctx, stepIn(plan, false)); err != nil {
			t.Fatal(err)
		}
		inv, _ := cryptoact.InvertedPlan(plan, now)
		if err := h.enc.Execute(ctx, stepIn(inv, false)); err != nil || w.bucket.Algorithm != algAES {
			t.Fatalf("inverse exec: %v %+v", err, w.bucket)
		}
		if v := must(h.enc.Verify(ctx, inv)); !v.OK {
			t.Fatalf("verify: %+v", v)
		}
		if err := h.enc.Undo(ctx, stepIn(inv, true)); err != nil || w.bucket.Algorithm != algKMS {
			t.Fatalf("inverse undo: %v %+v", err, w.bucket)
		}
	})
}
