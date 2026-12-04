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

const (
	callPatchBucket = "PatchBucketDefaultKey"
	kindBucket      = "gcs_bucket"
	stDefaultKey    = "default_key"
	stMetagen       = "metageneration"
)

// Errors from planning. Messages carry no values.
var (
	ErrNoKey                = errors.New("gcp: no target key was chosen for the bucket")
	ErrKeyLocation          = errors.New("gcp: the key is not in the bucket's location")
	ErrDualRegion           = errors.New("gcp: dual-region buckets are not supported by this executor")
	ErrServiceAgentNoUse    = errors.New("gcp: the Cloud Storage service agent cannot use the key; Kryptkeeper never grants it")
	ErrBucketPlanIncomplete = errors.New("gcp: bucket answer lacks a field the plan needs")
)

// BucketWriteClient is what the bucket executor may do with the write credential.
type BucketWriteClient interface {
	cryptoact.WriteClient
	ReadBucketForWrite(ctx context.Context, name string) (Bucket, error)
	PatchBucketDefaultKey(ctx context.Context, bucket, key string, ifMetagen int64) error
}

// BucketReader is the read credential's view of a bucket and of the key's IAM.
type BucketReader interface {
	BucketOf(ctx context.Context, name string) (Bucket, error)
	ServiceAgentMayUseKey(ctx context.Context, keyName, projectNumber string) (bool, error)
}

// NewBucketWriteClient resolves the write credential for one run; see NewKMSWriteClient.
type NewBucketWriteClient func(ctx context.Context, tenant, sourceID string) (BucketWriteClient, func(), error)

// NewBucketReader resolves the read credential; see NewKMSReader for tenant "".
type NewBucketReader func(ctx context.Context, tenant, sourceID string) (BucketReader, error)

// BucketOptions tune the bucket action.
type BucketOptions struct {
	// KeyFor names the full Cloud KMS key resource to make the default for
	// the bucket named by req.ResourceID. Required: a PlanRequest carries no key.
	KeyFor func(ctx context.Context, req cryptoact.PlanRequest) (string, error)
	Now    func() time.Time
}

// DefaultEncryption is crypto.default_encryption.set on Cloud Storage (class A).
type DefaultEncryption struct {
	newClient NewBucketWriteClient
	newReader NewBucketReader
	opts      BucketOptions
}

// RegisterBucket adds crypto.default_encryption.set to reg.
func RegisterBucket(reg *cryptoact.Registry, newClient NewBucketWriteClient, newReader NewBucketReader, opts BucketOptions) error {
	return reg.Register(&DefaultEncryption{newClient: newClient, newReader: newReader, opts: opts})
}

func (a *DefaultEncryption) Type() string           { return TypeDefaultEncrypt }
func (a *DefaultEncryption) Class() cryptoact.Class { return cryptoact.ClassA }

// Preview reports the Preview label state of the type (D-380).
func (a *DefaultEncryption) Preview() bool { return Preview }

func (a *DefaultEncryption) now() time.Time {
	if a.opts.Now != nil {
		return a.opts.Now().UTC()
	}
	return time.Now().UTC()
}

// normKey drops a version suffix: the reply may show the key with or without one.
func normKey(k string) string {
	if i := strings.Index(k, "/cryptoKeyVersions/"); i >= 0 {
		return k[:i]
	}
	return k
}

func keyLocation(key string) string {
	p := strings.Split(key, "/")
	if len(p) >= 4 {
		return strings.ToLower(p[3])
	}
	return ""
}

// Plan reads the bucket and the key's IAM with the read credential. It
// refuses a key outside the bucket's location, a dual-region bucket, and a
// key the bucket's service agent cannot use (W46-01 section 4.2).
func (a *DefaultEncryption) Plan(ctx context.Context, req cryptoact.PlanRequest) (cryptoact.Plan, error) {
	if a.opts.KeyFor == nil {
		return cryptoact.Plan{}, ErrNoKey
	}
	key, err := a.opts.KeyFor(ctx, req)
	if err != nil {
		return cryptoact.Plan{}, err
	}
	if !keyNameRE.MatchString(key) {
		return cryptoact.Plan{}, ErrBadName
	}
	rd, err := a.newReader(ctx, req.Tenant, req.SourceID)
	if err != nil {
		return cryptoact.Plan{}, err
	}
	b, err := rd.BucketOf(ctx, req.ResourceID)
	if err != nil {
		return cryptoact.Plan{}, err
	}
	if b.Metageneration <= 0 || b.ProjectNumber == "" {
		return cryptoact.Plan{}, ErrBucketPlanIncomplete
	}
	if strings.EqualFold(b.LocationType, "dual-region") {
		return cryptoact.Plan{}, ErrDualRegion
	}
	if keyLocation(key) != strings.ToLower(b.Location) {
		return cryptoact.Plan{}, ErrKeyLocation
	}
	if normKey(b.DefaultKmsKeyName) == key {
		return cryptoact.Plan{}, ErrNoChange
	}
	ok, err := rd.ServiceAgentMayUseKey(ctx, key, b.ProjectNumber)
	if err != nil {
		return cryptoact.Plan{}, err
	}
	if !ok {
		return cryptoact.Plan{}, ErrServiceAgentNoUse
	}
	mg := strconv.FormatInt(b.Metageneration, 10)
	prior := normKey(b.DefaultKmsKeyName)
	plan := cryptoact.Plan{
		ActionType: TypeDefaultEncrypt,
		Class:      cryptoact.ClassA,
		Resource:   cryptoact.Resource{SourceID: req.SourceID, Kind: kindBucket, ID: req.ResourceID},
		Before:     map[string]string{stDefaultKey: prior, stMetagen: mg},
		After:      map[string]string{stDefaultKey: key},
		Steps: []cryptoact.PlannedStep{{N: 1, Call: callPatchBucket, Target: req.ResourceID,
			Params:       map[string]string{stDefaultKey: key, stMetagen: mg},
			Precondition: map[string]string{stDefaultKey: prior, stMetagen: mg},
			Expect:       map[string]string{stDefaultKey: key}}},
		Undo: []cryptoact.PlannedStep{{N: 1, Call: callPatchBucket, Target: req.ResourceID,
			Params:       map[string]string{stDefaultKey: prior},
			Precondition: map[string]string{stDefaultKey: key},
			Expect:       map[string]string{stDefaultKey: prior}}},
		PlannedAt: a.now().Format(cryptoact.TimeFormat),
	}
	if err := plan.Validate(); err != nil {
		return cryptoact.Plan{}, err
	}
	return plan, nil
}

// apply patches the default key after re-reading the bucket. A bucket already
// at the expected key is a resumed step. The write carries the metageneration
// just read (equal to the plan's for Execute, checked here), so a change in
// between fails with a 412 that maps to ErrPrecondition.
func (a *DefaultEncryption) apply(ctx context.Context, in cryptoact.StepInput, step cryptoact.PlannedStep) error {
	if step.Call != callPatchBucket || step.Target != in.Plan.Resource.ID {
		return ErrBadStep
	}
	c, release, err := a.newClient(ctx, in.Tenant, in.Plan.Resource.SourceID)
	if err != nil {
		return err
	}
	if release != nil {
		defer release()
	}
	cur, err := c.ReadBucketForWrite(ctx, step.Target)
	if err != nil {
		return err
	}
	have := normKey(cur.DefaultKmsKeyName)
	if have == step.Expect[stDefaultKey] {
		return nil
	}
	if have != step.Precondition[stDefaultKey] {
		return fmt.Errorf("%w: bucket default key changed since the plan", cryptoact.ErrPrecondition)
	}
	if want := step.Precondition[stMetagen]; want != "" && want != strconv.FormatInt(cur.Metageneration, 10) {
		return fmt.Errorf("%w: bucket changed since the plan", cryptoact.ErrPrecondition)
	}
	return c.PatchBucketDefaultKey(ctx, step.Target, step.Params[stDefaultKey], cur.Metageneration)
}

// Execute runs the one planned step.
func (a *DefaultEncryption) Execute(ctx context.Context, in cryptoact.StepInput) error {
	if in.Step.N != 1 || len(in.Plan.Steps) != 1 {
		return ErrBadStep
	}
	return a.apply(ctx, in, in.Step)
}

// Undo restores the captured default key, or removes it when there was none.
func (a *DefaultEncryption) Undo(ctx context.Context, in cryptoact.StepInput) error {
	if in.Step.N != 1 || len(in.Plan.Undo) != 1 {
		return ErrBadStep
	}
	return a.apply(ctx, in, in.Step)
}

// Verify reads the bucket back through the read credential: the default key
// equals the plan's key (W46-01 section 9).
func (a *DefaultEncryption) Verify(ctx context.Context, plan cryptoact.Plan) (cryptoact.VerifyResult, error) {
	rd, err := a.newReader(ctx, "", plan.Resource.SourceID)
	if err != nil {
		return cryptoact.VerifyResult{}, err
	}
	b, err := rd.BucketOf(ctx, plan.Resource.ID)
	if err != nil {
		return cryptoact.VerifyResult{}, err
	}
	if normKey(b.DefaultKmsKeyName) != plan.After[stDefaultKey] {
		return cryptoact.VerifyResult{OK: false, Mismatches: []string{stDefaultKey}}, nil
	}
	return cryptoact.VerifyResult{OK: true}, nil
}
