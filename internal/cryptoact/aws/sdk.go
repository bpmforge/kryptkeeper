// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package aws

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
)

// kmsAPI and s3API are the SDK calls this package may use. Nothing else on
// the SDK clients is reachable through them.
type kmsAPI interface {
	DescribeKey(context.Context, *kms.DescribeKeyInput, ...func(*kms.Options)) (*kms.DescribeKeyOutput, error)
	GetKeyRotationStatus(context.Context, *kms.GetKeyRotationStatusInput, ...func(*kms.Options)) (*kms.GetKeyRotationStatusOutput, error)
	GetKeyPolicy(context.Context, *kms.GetKeyPolicyInput, ...func(*kms.Options)) (*kms.GetKeyPolicyOutput, error)
	ListGrants(context.Context, *kms.ListGrantsInput, ...func(*kms.Options)) (*kms.ListGrantsOutput, error)
}

type kmsWriteAPI interface {
	kmsAPI
	EnableKeyRotation(context.Context, *kms.EnableKeyRotationInput, ...func(*kms.Options)) (*kms.EnableKeyRotationOutput, error)
	DisableKeyRotation(context.Context, *kms.DisableKeyRotationInput, ...func(*kms.Options)) (*kms.DisableKeyRotationOutput, error)
}

type s3API interface {
	GetBucketEncryption(context.Context, *s3.GetBucketEncryptionInput, ...func(*s3.Options)) (*s3.GetBucketEncryptionOutput, error)
	GetBucketLocation(context.Context, *s3.GetBucketLocationInput, ...func(*s3.Options)) (*s3.GetBucketLocationOutput, error)
}

type s3WriteAPI interface {
	s3API
	PutBucketEncryption(context.Context, *s3.PutBucketEncryptionInput, ...func(*s3.Options)) (*s3.PutBucketEncryptionOutput, error)
}

// maxGrantPages bounds ListGrants paging.
const maxGrantPages = 20

// classify maps an SDK or transport error to a sentinel. It looks only at the
// API error code and never copies the provider's message.
func classify(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	var ae smithy.APIError
	if errors.As(err, &ae) {
		switch ae.ErrorCode() {
		case "AccessDeniedException", "AccessDenied", "UnauthorizedOperation", "AllAccessDisabled":
			return ErrAccessDenied
		case "ThrottlingException", "Throttling", "ThrottledException", "RequestLimitExceeded", "SlowDown",
			"TooManyRequestsException", "ServiceUnavailable", "RequestThrottled":
			return ErrThrottled
		case "InvalidClientTokenId", "ExpiredToken", "ExpiredTokenException", "UnrecognizedClientException",
			"InvalidAccessKeyId", "SignatureDoesNotMatch", "AuthFailure", "InvalidToken", "InvalidSignatureException",
			"MissingAuthenticationToken", "TokenRefreshRequired":
			return ErrCredentialRejected
		case "NotFoundException", "NoSuchBucket", "NoSuchKey", "ServerSideEncryptionConfigurationNotFoundError":
			return ErrNotFound
		case "DisabledException", "KMSInvalidStateException", "InvalidKeyUsageException", "UnsupportedOperationException":
			return ErrKeyUnusable
		}
	}
	var re interface{ HTTPStatusCode() int }
	if errors.As(err, &re) {
		switch re.HTTPStatusCode() {
		case http.StatusTooManyRequests, http.StatusServiceUnavailable:
			return ErrThrottled
		case http.StatusForbidden:
			return ErrAccessDenied
		}
	}
	return ErrProvider
}

type sdkReader struct {
	k kmsAPI
	s s3API
}

// NewSDKReader wraps SDK clients built with the source's read credential.
func NewSDKReader(k kmsAPI, s s3API) Reader { return sdkReader{k: k, s: s} }

func (r sdkReader) KeyDetails(ctx context.Context, keyARN string) (KeyDetails, error) {
	out, err := r.k.DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: sdk.String(keyARN)})
	if err != nil {
		return KeyDetails{}, classify(err)
	}
	m := out.KeyMetadata
	if m == nil {
		return KeyDetails{}, ErrProvider
	}
	d := KeyDetails{
		ARN:            sdk.ToString(m.Arn),
		State:          string(m.KeyState),
		Spec:           string(m.KeySpec),
		Usage:          string(m.KeyUsage),
		Origin:         string(m.Origin),
		Manager:        string(m.KeyManager),
		CustomKeyStore: sdk.ToString(m.CustomKeyStoreId) != "",
	}
	if m.MultiRegion != nil && *m.MultiRegion && m.MultiRegionConfiguration != nil {
		d.MultiRegionCopy = m.MultiRegionConfiguration.MultiRegionKeyType != kmstypes.MultiRegionKeyTypePrimary
	}
	return d, nil
}

func (r sdkReader) RotationOf(ctx context.Context, keyARN string) (RotationState, error) {
	return rotationOf(ctx, r.k, keyARN)
}

func rotationOf(ctx context.Context, k kmsAPI, keyARN string) (RotationState, error) {
	out, err := k.GetKeyRotationStatus(ctx, &kms.GetKeyRotationStatusInput{KeyId: sdk.String(keyARN)})
	if err != nil {
		return RotationState{}, classify(err)
	}
	st := RotationState{Enabled: out.KeyRotationEnabled, NextDatePresent: out.NextRotationDate != nil}
	if out.RotationPeriodInDays != nil {
		st.PeriodDays = int(*out.RotationPeriodInDays)
	}
	return normRotation(st), nil
}

func bucketDefaultOf(ctx context.Context, s s3API, bucket, owner string) (BucketEncryption, error) {
	in := &s3.GetBucketEncryptionInput{Bucket: sdk.String(bucket)}
	if owner != "" {
		in.ExpectedBucketOwner = sdk.String(owner)
	}
	out, err := s.GetBucketEncryption(ctx, in)
	if err != nil {
		return BucketEncryption{}, classify(err)
	}
	cfg := out.ServerSideEncryptionConfiguration
	if cfg == nil || len(cfg.Rules) == 0 {
		return BucketEncryption{}, ErrProvider
	}
	rule := cfg.Rules[0]
	b := BucketEncryption{BucketKey: sdk.ToBool(rule.BucketKeyEnabled)}
	if d := rule.ApplyServerSideEncryptionByDefault; d != nil {
		b.Algorithm = string(d.SSEAlgorithm)
		b.KeyARN = sdk.ToString(d.KMSMasterKeyID)
	}
	if rule.BlockedEncryptionTypes != nil {
		for _, t := range rule.BlockedEncryptionTypes.EncryptionType {
			b.BlockedTypes = append(b.BlockedTypes, string(t))
		}
	}
	return normEnc(b), nil
}

func (r sdkReader) BucketDefaultOf(ctx context.Context, bucket string) (BucketEncryption, error) {
	return bucketDefaultOf(ctx, r.s, bucket, "")
}

func (r sdkReader) BucketRegionOf(ctx context.Context, bucket string) (string, error) {
	out, err := r.s.GetBucketLocation(ctx, &s3.GetBucketLocationInput{Bucket: sdk.String(bucket)})
	if err != nil {
		return "", classify(err)
	}
	loc := string(out.LocationConstraint)
	switch loc {
	case "":
		return "us-east-1", nil
	case "EU":
		return "eu-west-1", nil
	}
	return loc, nil
}

// WritersCanUse is a heuristic over what the read credential can see: the
// key policy names the S3 service principal, or a grant allows
// GenerateDataKey or Encrypt. Anything else is "unconfirmed", which the plan
// shows the approver as a blocking warning.
func (r sdkReader) WritersCanUse(ctx context.Context, keyARN string) (KeyUse, error) {
	pol, err := r.k.GetKeyPolicy(ctx, &kms.GetKeyPolicyInput{KeyId: sdk.String(keyARN), PolicyName: sdk.String("default")})
	if err != nil {
		return KeyUseUnconfirmed, classify(err)
	}
	if policyNamesS3(sdk.ToString(pol.Policy)) {
		return KeyUseConfirmed, nil
	}
	var marker *string
	for i := 0; i < maxGrantPages; i++ {
		out, err := r.k.ListGrants(ctx, &kms.ListGrantsInput{KeyId: sdk.String(keyARN), Marker: marker})
		if err != nil {
			return KeyUseUnconfirmed, classify(err)
		}
		for _, g := range out.Grants {
			for _, op := range g.Operations {
				if op == kmstypes.GrantOperationGenerateDataKey || op == kmstypes.GrantOperationEncrypt {
					return KeyUseConfirmed, nil
				}
			}
		}
		if !out.Truncated || out.NextMarker == nil {
			break
		}
		marker = out.NextMarker
	}
	return KeyUseUnconfirmed, nil
}

// policyNamesS3 reports whether an Allow statement in a key policy names the
// S3 service principal.
func policyNamesS3(doc string) bool {
	var p struct {
		Statement json.RawMessage `json:"Statement"`
	}
	if json.Unmarshal([]byte(doc), &p) != nil {
		return false
	}
	type stmt struct {
		Effect    string          `json:"Effect"`
		Principal json.RawMessage `json:"Principal"`
	}
	var list []stmt
	if json.Unmarshal(p.Statement, &list) != nil {
		var one stmt
		if json.Unmarshal(p.Statement, &one) != nil {
			return false
		}
		list = []stmt{one}
	}
	for _, s := range list {
		if s.Effect == "Allow" && strings.Contains(string(s.Principal), "s3.amazonaws.com") {
			return true
		}
	}
	return false
}

type sdkWriter struct {
	k     kmsWriteAPI
	s     s3WriteAPI
	owner string
}

// NewSDKWriter wraps SDK clients built with the source's write credential.
// owner is the account id sent as the expected bucket owner on every S3 call,
// so a wrong account fails with 403 (W46-01 section 2.3).
func NewSDKWriter(k kmsWriteAPI, s s3WriteAPI, owner string) WriteClient {
	return sdkWriter{k: k, s: s, owner: owner}
}

func (sdkWriter) IsWriteClient() {}

func (w sdkWriter) CurrentRotation(ctx context.Context, keyARN string) (RotationState, error) {
	return rotationOf(ctx, w.k, keyARN)
}

func (w sdkWriter) TurnOnRotation(ctx context.Context, keyARN string, days int) error {
	_, err := w.k.EnableKeyRotation(ctx, &kms.EnableKeyRotationInput{KeyId: sdk.String(keyARN), RotationPeriodInDays: sdk.Int32(int32(days))})
	return classify(err)
}

func (w sdkWriter) TurnOffRotation(ctx context.Context, keyARN string) error {
	_, err := w.k.DisableKeyRotation(ctx, &kms.DisableKeyRotationInput{KeyId: sdk.String(keyARN)})
	return classify(err)
}

func (w sdkWriter) CurrentBucketDefault(ctx context.Context, bucket string) (BucketEncryption, error) {
	return bucketDefaultOf(ctx, w.s, bucket, w.owner)
}

func (w sdkWriter) ReplaceBucketDefault(ctx context.Context, bucket string, enc BucketEncryption) error {
	enc = normEnc(enc)
	def := &s3types.ServerSideEncryptionByDefault{SSEAlgorithm: s3types.ServerSideEncryption(enc.Algorithm)}
	if enc.Algorithm == algKMS {
		def.KMSMasterKeyID = sdk.String(enc.KeyARN)
	}
	rule := s3types.ServerSideEncryptionRule{ApplyServerSideEncryptionByDefault: def, BucketKeyEnabled: sdk.Bool(enc.BucketKey)}
	if len(enc.BlockedTypes) > 0 {
		bt := &s3types.BlockedEncryptionTypes{}
		for _, t := range enc.BlockedTypes {
			bt.EncryptionType = append(bt.EncryptionType, s3types.EncryptionType(t))
		}
		rule.BlockedEncryptionTypes = bt
	}
	in := &s3.PutBucketEncryptionInput{
		Bucket:                            sdk.String(bucket),
		ServerSideEncryptionConfiguration: &s3types.ServerSideEncryptionConfiguration{Rules: []s3types.ServerSideEncryptionRule{rule}},
	}
	if w.owner != "" {
		in.ExpectedBucketOwner = sdk.String(w.owner)
	}
	_, err := w.s.PutBucketEncryption(ctx, in)
	return classify(err)
}
