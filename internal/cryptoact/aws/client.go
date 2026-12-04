// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package aws holds the AWS executors of the action engine (W46-06): turn on
// KMS key rotation and set an S3 bucket's default encryption key. Both are
// class A. A plan names a key ARN or a bucket and short state strings only;
// the write credential reaches nothing but the WriteClient the factory builds
// for one step, and no error or plan carries a provider message.
//
// crypto.key.rotate_now is not built here: RotateKeyOnDemand has no undo
// (D-383, W46-01 section 2.2).
package aws

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"kryptkeeper/internal/cryptoact"
)

// Errors an executor returns. Messages are fixed text; a provider's own
// message is never copied into them.
var (
	ErrAccessDenied       = errors.New("provider refused the write (access denied)")
	ErrThrottled          = errors.New("provider throttled the request")
	ErrCredentialRejected = errors.New("provider rejected the credential (revoked, expired or unknown)")
	ErrNotFound           = errors.New("resource not found")
	ErrKeyUnusable        = errors.New("key is in a state that refuses the call")
	ErrIneligible         = errors.New("resource is not eligible for this action")
	ErrNothingToDo        = errors.New("resource already has the requested state")
	ErrProvider           = errors.New("provider call failed")
	ErrNotConfigured      = errors.New("action policy is not configured")
)

// Target names the account view a client is built for. The factory resolves
// the source's credential from Tenant and SourceID; Region is empty when the
// caller does not know it yet (the factory then uses the source's first
// region). Verify has no tenant in hand, so it may pass the one recorded in
// the plan's steps.
type Target struct {
	Tenant   string
	SourceID string
	Region   string
}

// RotationState is what GetKeyRotationStatus reports, trimmed to what a plan
// compares. PeriodDays is 0 when rotation is off.
type RotationState struct {
	Enabled         bool
	PeriodDays      int
	NextDatePresent bool
}

// KeyDetails is the part of DescribeKey the eligibility rules need.
type KeyDetails struct {
	ARN             string
	State           string // "Enabled", "Disabled", "PendingDeletion", ...
	Spec            string // "SYMMETRIC_DEFAULT" for a symmetric encryption key
	Usage           string // "ENCRYPT_DECRYPT"
	Origin          string // "AWS_KMS" unless imported or in a custom store
	Manager         string // "CUSTOMER" or "AWS"
	CustomKeyStore  bool
	MultiRegionCopy bool // a multi-Region replica; act on the primary
}

// BucketEncryption is one bucket's default encryption rule. Algorithm is
// "AES256" or "aws:kms"; any other value is out of scope and refused.
type BucketEncryption struct {
	Algorithm    string
	KeyARN       string // empty unless Algorithm is aws:kms
	BucketKey    bool
	BlockedTypes []string // sorted; S3 supports only "SSE-C" today
}

// KeyUse says whether the read credential could see a statement or grant that
// lets S3 or its writers use a key.
type KeyUse string

const (
	KeyUseConfirmed   KeyUse = "confirmed"
	KeyUseUnconfirmed KeyUse = "unconfirmed"
)

// WriteClient is the whole write surface of this package. Method names are
// deliberately unlike the read calls used elsewhere in the tree, because the
// tree-walk test matches by name. Each call also re-reads the one thing it is
// about to change (the precondition), which is the single read the write
// credential is allowed (W46-01 section 9).
type WriteClient interface {
	cryptoact.WriteClient
	CurrentRotation(ctx context.Context, keyARN string) (RotationState, error)
	TurnOnRotation(ctx context.Context, keyARN string, periodDays int) error
	TurnOffRotation(ctx context.Context, keyARN string) error
	CurrentBucketDefault(ctx context.Context, bucket string) (BucketEncryption, error)
	ReplaceBucketDefault(ctx context.Context, bucket string, enc BucketEncryption) error
}

// Reader is the read-credential surface used by Plan and Verify. It cannot
// change anything.
type Reader interface {
	KeyDetails(ctx context.Context, keyARN string) (KeyDetails, error)
	RotationOf(ctx context.Context, keyARN string) (RotationState, error)
	BucketDefaultOf(ctx context.Context, bucket string) (BucketEncryption, error)
	BucketRegionOf(ctx context.Context, bucket string) (string, error)
	WritersCanUse(ctx context.Context, keyARN string) (KeyUse, error)
}

// Factories build the per-call clients. The write one resolves the source's
// write credential for this call only; the caller drops the client when the
// call ends. Neither may log or return the credential.
type Factories struct {
	Write func(ctx context.Context, t Target) (WriteClient, error)
	Read  func(ctx context.Context, t Target) (Reader, error)
}

// Policy supplies what a PlanRequest does not carry. W46-04 wires it from the
// finding and the tenant's policy; nothing here reads a model or free text.
type Policy struct {
	// RotationPeriodDays is the period to set; nil means 365 (the AWS default).
	RotationPeriodDays func(ctx context.Context, tenant, sourceID string) (int, error)
	// DefaultKeyARN is the customer-managed key ARN a bucket should default to.
	DefaultKeyARN func(ctx context.Context, tenant, sourceID, bucket string) (string, error)
}

// scrub reduces any error to a sentinel plus the name of the call. A provider
// or client message is dropped, so nothing it echoed (a credential, a policy
// document, a key id it was handed) can reach a run record or a log line.
func scrub(call string, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	for _, s := range []error{cryptoact.ErrPrecondition, ErrAccessDenied, ErrThrottled, ErrCredentialRejected,
		ErrNotFound, ErrKeyUnusable, ErrIneligible, ErrNothingToDo, ErrNotConfigured} {
		if errors.Is(err, s) {
			return fmt.Errorf("aws %s: %w", call, s)
		}
	}
	return fmt.Errorf("aws %s: %w", call, ErrProvider)
}

func joinTypes(t []string) string {
	c := append([]string(nil), t...)
	sortStrings(c)
	return strings.Join(c, ",")
}
