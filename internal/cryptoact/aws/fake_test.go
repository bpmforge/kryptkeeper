// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package aws

import (
	"context"
	"sync"
	"time"

	"kryptkeeper/internal/cryptoact"
)

const (
	keyARN   = "arn:aws:kms:us-east-1:123456789012:key/11111111-2222-3333-4444-555555555555"
	key2ARN  = "arn:aws:kms:us-east-1:123456789012:key/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	bucket   = "acme-data-bucket"
	tenantID = "tenant-1"
	srcID    = "src-1"
	marker   = "LEAKMARKER-AKIAZZZZ-s3cr3t-PRIVATE-KEY-MATERIAL"
)

// world is the fake AWS account: one key, one bucket, a call log and
// injectable faults. The fake clients below are the whole provider.
type world struct {
	mu sync.Mutex

	key    KeyDetails
	rot    RotationState
	bucket BucketEncryption
	region string // bucket region
	use    KeyUse
	useErr error

	writes []string // names of write calls that reached the provider
	reads  int

	// faults: queued errors per call name, returned (and consumed) first.
	faults map[string][]error
	// lieAfterWrite applies the write, then returns the error anyway (a
	// timeout after the provider accepted the call).
	lieAfterWrite bool
	// staleReads makes this many reads through the reader show the state
	// from before the last write (eventual consistency).
	staleReads int
	staleRot   RotationState
	staleEnc   BucketEncryption

	writeFactoryErr error
	readFactoryErr  error
	factoryTargets  []Target
}

func newWorld() *world {
	return &world{
		key:    KeyDetails{ARN: keyARN, State: "Enabled", Spec: "SYMMETRIC_DEFAULT", Usage: "ENCRYPT_DECRYPT", Origin: "AWS_KMS", Manager: "CUSTOMER"},
		region: "us-east-1",
		use:    KeyUseConfirmed,
		bucket: BucketEncryption{Algorithm: algAES},
		faults: map[string][]error{},
	}
}

func (w *world) fault(call string) error {
	q := w.faults[call]
	if len(q) == 0 {
		return nil
	}
	w.faults[call] = q[1:]
	return q[0]
}

func (w *world) factories() Factories {
	return Factories{
		Write: func(_ context.Context, t Target) (WriteClient, error) {
			w.mu.Lock()
			defer w.mu.Unlock()
			w.factoryTargets = append(w.factoryTargets, t)
			if w.writeFactoryErr != nil {
				return nil, w.writeFactoryErr
			}
			return fakeWrite{w}, nil
		},
		Read: func(_ context.Context, t Target) (Reader, error) {
			w.mu.Lock()
			defer w.mu.Unlock()
			w.factoryTargets = append(w.factoryTargets, t)
			if w.readFactoryErr != nil {
				return nil, w.readFactoryErr
			}
			return fakeRead{w}, nil
		},
	}
}

type fakeWrite struct{ w *world }

func (fakeWrite) IsWriteClient() {}

func (c fakeWrite) CurrentRotation(_ context.Context, _ string) (RotationState, error) {
	c.w.mu.Lock()
	defer c.w.mu.Unlock()
	if err := c.w.fault("CurrentRotation"); err != nil {
		return RotationState{}, err
	}
	return c.w.rot, nil
}

func (c fakeWrite) TurnOnRotation(_ context.Context, _ string, days int) error {
	c.w.mu.Lock()
	defer c.w.mu.Unlock()
	if err := c.w.fault("TurnOnRotation"); err != nil {
		return err
	}
	c.w.staleRot = c.w.rot
	c.w.rot = RotationState{Enabled: true, PeriodDays: days, NextDatePresent: true}
	c.w.writes = append(c.w.writes, "EnableKeyRotation")
	if c.w.lieAfterWrite {
		return context.DeadlineExceeded
	}
	return nil
}

func (c fakeWrite) TurnOffRotation(_ context.Context, _ string) error {
	c.w.mu.Lock()
	defer c.w.mu.Unlock()
	if err := c.w.fault("TurnOffRotation"); err != nil {
		return err
	}
	c.w.rot = RotationState{}
	c.w.writes = append(c.w.writes, "DisableKeyRotation")
	return nil
}

func (c fakeWrite) CurrentBucketDefault(_ context.Context, _ string) (BucketEncryption, error) {
	c.w.mu.Lock()
	defer c.w.mu.Unlock()
	if err := c.w.fault("CurrentBucketDefault"); err != nil {
		return BucketEncryption{}, err
	}
	return c.w.bucket, nil
}

func (c fakeWrite) ReplaceBucketDefault(_ context.Context, _ string, enc BucketEncryption) error {
	c.w.mu.Lock()
	defer c.w.mu.Unlock()
	if err := c.w.fault("ReplaceBucketDefault"); err != nil {
		return err
	}
	c.w.staleEnc = c.w.bucket
	c.w.bucket = normEnc(enc)
	c.w.writes = append(c.w.writes, "PutBucketEncryption")
	if c.w.lieAfterWrite {
		return context.DeadlineExceeded
	}
	return nil
}

type fakeRead struct{ w *world }

func (c fakeRead) KeyDetails(_ context.Context, _ string) (KeyDetails, error) {
	c.w.mu.Lock()
	defer c.w.mu.Unlock()
	if err := c.w.fault("KeyDetails"); err != nil {
		return KeyDetails{}, err
	}
	return c.w.key, nil
}

func (c fakeRead) RotationOf(_ context.Context, _ string) (RotationState, error) {
	c.w.mu.Lock()
	defer c.w.mu.Unlock()
	c.w.reads++
	if err := c.w.fault("RotationOf"); err != nil {
		return RotationState{}, err
	}
	if c.w.staleReads > 0 {
		c.w.staleReads--
		return c.w.staleRot, nil
	}
	return c.w.rot, nil
}

func (c fakeRead) BucketDefaultOf(_ context.Context, _ string) (BucketEncryption, error) {
	c.w.mu.Lock()
	defer c.w.mu.Unlock()
	c.w.reads++
	if err := c.w.fault("BucketDefaultOf"); err != nil {
		return BucketEncryption{}, err
	}
	if c.w.staleReads > 0 {
		c.w.staleReads--
		return c.w.staleEnc, nil
	}
	return c.w.bucket, nil
}

func (c fakeRead) BucketRegionOf(_ context.Context, _ string) (string, error) {
	c.w.mu.Lock()
	defer c.w.mu.Unlock()
	return c.w.region, nil
}

func (c fakeRead) WritersCanUse(_ context.Context, _ string) (KeyUse, error) {
	c.w.mu.Lock()
	defer c.w.mu.Unlock()
	return c.w.use, c.w.useErr
}

// harness builds the two actions against a world with a recording sleep.
type harness struct {
	w      *world
	rot    EnableRotation
	enc    DefaultEncryption
	sleeps []time.Duration
	period int
}

func newHarness(w *world) *harness {
	h := &harness{w: w, period: 365}
	e := newEnv(w.factories(), Policy{
		RotationPeriodDays: func(context.Context, string, string) (int, error) { return h.period, nil },
		DefaultKeyARN:      func(context.Context, string, string, string) (string, error) { return key2ARN, nil },
	})
	e.now = func() time.Time { return time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC) }
	e.sleep = func(_ context.Context, d time.Duration) { h.sleeps = append(h.sleeps, d) }
	e.jitter = func(d time.Duration) time.Duration { return d }
	h.rot, h.enc = EnableRotation{e}, DefaultEncryption{e}
	return h
}

func stepIn(plan cryptoact.Plan, undo bool) cryptoact.StepInput {
	s := plan.Steps[0]
	if undo {
		s = plan.Undo[0]
	}
	return cryptoact.StepInput{Tenant: tenantID, RunID: "run-1", Plan: plan, Step: s}
}

func req(id string) cryptoact.PlanRequest {
	return cryptoact.PlanRequest{Tenant: tenantID, SourceID: srcID, ResourceID: id}
}
