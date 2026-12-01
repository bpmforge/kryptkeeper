// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package aws

import (
	"context"
	"strings"
	"time"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	dynamotypes "github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/efs"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	smtypes "github.com/aws/aws-sdk-go-v2/service/secretsmanager/types"
	"github.com/aws/aws-sdk-go-v2/service/sns"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	sqstypes "github.com/aws/aws-sdk-go-v2/service/sqs/types"

	inv "kryptkeeper/internal/cryptoinventory"
)

// Subtypes of the resources the collector reports.
const (
	SubtypeBucket     = "s3-bucket"
	SubtypeVolume     = "ebs-volume"
	SubtypeDBInstance = "rds-instance"
	SubtypeDBCluster  = "rds-cluster"
	SubtypeTable      = "dynamodb-table"
	SubtypeSecret     = "secretsmanager-secret"
	SubtypeQueue      = "sqs-queue"
	SubtypeTopic      = "sns-topic"
	SubtypeFileSystem = "efs-filesystem"
)

// protected records a resource and, when a KMS key protects it, the relation.
// With a key the encryption defaults to kms.
func (r *run) protected(a inv.Asset, keys *keyIndex, keyRef string) {
	if keyRef != "" {
		if a.Encryption == "" {
			a.Encryption = inv.EncryptionKMS
		}
		a.Custody = keys.custodyOf(keyRef)
		to := inv.Endpoint{Kind: a.Kind, NativeID: a.NativeID}
		r.result.Links = append(r.result.Links, inv.Link{From: inv.KeyEnd(keys.resolve(keyRef)), Relation: inv.RelProtects, To: to})
	}
	r.add(a)
}

func resource(subtype, nativeID, name string) inv.Asset {
	return inv.Asset{Kind: inv.KindResource, Subtype: subtype, NativeID: nativeID, Name: name, Attributes: inv.Attributes{}}
}

func unencrypted(a inv.Asset) inv.Asset {
	a.Encryption = inv.EncryptionNone
	return a
}

// providerOwned marks the default encryption AWS applies with a key it owns:
// the absence of key metadata is encryption, not its lack.
func providerOwned(a inv.Asset) inv.Asset {
	a.Encryption, a.Custody = inv.EncryptionProviderDefault, inv.CustodyProviderOwned
	return a
}

func unreadable(a inv.Asset) inv.Asset {
	a.Encryption = inv.EncryptionUnknown
	a.Attributes["unreadable"] = []string{"encryption"}
	return a
}

func (r *run) buckets(ctx context.Context, api s3API, keys *keyIndex) error {
	var buckets []s3types.Bucket
	if err := pages(func(token *string) (*string, error) {
		out, err := api.ListBuckets(ctx, &s3.ListBucketsInput{
			BucketRegion: &r.region, ContinuationToken: token, MaxBuckets: sdk.Int32(1000),
		})
		if err != nil {
			return nil, err
		}
		buckets = append(buckets, out.Buckets...)
		return out.ContinuationToken, nil
	}); err != nil {
		return err
	}
	var failed error
	for _, b := range buckets {
		name := sdk.ToString(b.Name)
		if home := sdk.ToString(b.BucketRegion); home != "" && home != r.region {
			continue
		}
		a := resource(SubtypeBucket, "arn:"+partition(r.region)+":s3:::"+name, name)
		if r.seen[a.Kind+"\x00"+a.NativeID] {
			continue
		}
		out, err := api.GetBucketEncryption(ctx, &s3.GetBucketEncryptionInput{Bucket: &name})
		switch {
		case apiCode(err) == "ServerSideEncryptionConfigurationNotFoundError":
			r.add(unencrypted(a))
		case err != nil && denied(err):
			r.add(unreadable(a))
		case err != nil:
			failed = err
		default:
			var rule s3types.ServerSideEncryptionRule
			if c := out.ServerSideEncryptionConfiguration; c != nil && len(c.Rules) > 0 {
				rule = c.Rules[0]
			}
			def := rule.ApplyServerSideEncryptionByDefault
			if def == nil {
				r.add(unencrypted(a))
				continue
			}
			a.Attributes["algorithm"] = string(def.SSEAlgorithm)
			a.Attributes["bucket_key"] = sdk.ToBool(rule.BucketKeyEnabled)
			if def.SSEAlgorithm == s3types.ServerSideEncryptionAes256 {
				r.add(providerOwned(a))
				continue
			}
			if strings.HasSuffix(string(def.SSEAlgorithm), ":dsse") {
				a.Encryption = inv.EncryptionDSSE
			}
			key := sdk.ToString(def.KMSMasterKeyID)
			if key == "" {
				key = "alias/aws/s3"
			}
			r.protected(a, keys, key)
		}
	}
	return failed
}

// volumes reports the region's EBS volumes and whether new ones are encrypted
// by default.
func (r *run) volumes(ctx context.Context, api ec2API, keys *keyIndex) (bool, error) {
	byDefault, defaultKnown := false, false
	setting, err := api.GetEbsEncryptionByDefault(ctx, &ec2.GetEbsEncryptionByDefaultInput{})
	switch {
	case err == nil:
		byDefault, defaultKnown = sdk.ToBool(setting.EbsEncryptionByDefault), true
	case !denied(err) && classify(err, "") != inv.ClassNotSupported:
		return false, err
	}
	var defaultKey string
	if out, err := api.GetEbsDefaultKmsKeyId(ctx, &ec2.GetEbsDefaultKmsKeyIdInput{}); err == nil {
		defaultKey = sdk.ToString(out.KmsKeyId)
	} else if !denied(err) && classify(err, "") != inv.ClassNotSupported {
		return false, err
	}
	err = pages(func(token *string) (*string, error) {
		out, err := api.DescribeVolumes(ctx, &ec2.DescribeVolumesInput{NextToken: token})
		if err != nil {
			return nil, err
		}
		for _, v := range out.Volumes {
			id := sdk.ToString(v.VolumeId)
			arn := "arn:" + partition(r.region) + ":ec2:" + r.region + ":" + r.account + ":volume/" + id
			a := resource(SubtypeVolume, arn, id)
			a.State = string(v.State)
			if defaultKnown {
				a.Attributes["account_encrypts_by_default"] = byDefault
			}
			if !sdk.ToBool(v.Encrypted) {
				r.add(unencrypted(a))
				continue
			}
			key := sdk.ToString(v.KmsKeyId)
			if key == "" {
				// Encrypted with the account's default key: name it if AWS
				// does, else record that there is a key we cannot see.
				a.Attributes["key_from_account_default"] = true
				if key = defaultKey; key == "" {
					key = "aws-ebs-default-key:" + r.account + ":" + r.region
					a.Encryption = inv.EncryptionKMS
					r.result.Links = append(r.result.Links, inv.Link{From: inv.KeyEnd(key), Relation: inv.RelProtects,
						To: inv.Endpoint{Kind: a.Kind, NativeID: a.NativeID}})
					r.add(a)
					continue
				}
			}
			r.protected(a, keys, key)
		}
		return out.NextToken, nil
	})
	return byDefault, err
}

func (r *run) databases(ctx context.Context, api rdsAPI, keys *keyIndex) error {
	add := func(subtype, arn, name, engine, key string, encrypted bool) {
		a := resource(subtype, arn, name)
		a.Attributes["engine"] = engine
		if !encrypted {
			r.add(unencrypted(a))
			return
		}
		a.Encryption = inv.EncryptionKMS
		r.protected(a, keys, key)
	}
	if err := pages(func(token *string) (*string, error) {
		out, err := api.DescribeDBInstances(ctx, &rds.DescribeDBInstancesInput{Marker: token})
		if err != nil {
			return nil, err
		}
		for _, d := range out.DBInstances {
			add(SubtypeDBInstance, sdk.ToString(d.DBInstanceArn), sdk.ToString(d.DBInstanceIdentifier),
				sdk.ToString(d.Engine), sdk.ToString(d.KmsKeyId), sdk.ToBool(d.StorageEncrypted))
		}
		return out.Marker, nil
	}); err != nil {
		return err
	}
	return pages(func(token *string) (*string, error) {
		out, err := api.DescribeDBClusters(ctx, &rds.DescribeDBClustersInput{Marker: token})
		if err != nil {
			return nil, err
		}
		for _, d := range out.DBClusters {
			add(SubtypeDBCluster, sdk.ToString(d.DBClusterArn), sdk.ToString(d.DBClusterIdentifier),
				sdk.ToString(d.Engine), sdk.ToString(d.KmsKeyId), sdk.ToBool(d.StorageEncrypted))
		}
		return out.Marker, nil
	})
}

func (r *run) tables(ctx context.Context, api dynamoAPI, keys *keyIndex) error {
	var names []string
	var start *string
	if err := pages(func(*string) (*string, error) {
		out, err := api.ListTables(ctx, &dynamodb.ListTablesInput{ExclusiveStartTableName: start})
		if err != nil {
			return nil, err
		}
		names = append(names, out.TableNames...)
		start = out.LastEvaluatedTableName
		return start, nil
	}); err != nil {
		return err
	}
	var failed error
	for _, name := range names {
		arn := "arn:" + partition(r.region) + ":dynamodb:" + r.region + ":" + r.account + ":table/" + name
		a := resource(SubtypeTable, arn, name)
		out, err := api.DescribeTable(ctx, &dynamodb.DescribeTableInput{TableName: &name})
		switch {
		case err != nil && denied(err):
			r.add(unreadable(a))
		case err != nil || out.Table == nil:
			if err != nil {
				failed = err
			}
		default:
			if got := sdk.ToString(out.Table.TableArn); got != "" {
				a.NativeID = got
			}
			sse := out.Table.SSEDescription
			if sse == nil || sse.SSEType != dynamotypes.SSETypeKms {
				r.add(providerOwned(a))
				continue
			}
			a.Encryption = inv.EncryptionKMS
			r.protected(a, keys, sdk.ToString(sse.KMSMasterKeyArn))
		}
	}
	return failed
}

const (
	stageCurrent = "AWSCURRENT"
	stagePending = "AWSPENDING"
)

// pendingVersion is the version a rotation left waiting: staged AWSPENDING and
// not yet AWSCURRENT.
func pendingVersion(stages map[string][]string) string {
	for version, s := range stages {
		pending, current := false, false
		for _, stage := range s {
			pending = pending || stage == stagePending
			current = current || stage == stageCurrent
		}
		if pending && !current {
			return version
		}
	}
	return ""
}

func (r *run) secrets(ctx context.Context, api secretsAPI, keys *keyIndex) error {
	var failed error
	err := pages(func(token *string) (*string, error) {
		out, err := api.ListSecrets(ctx, &secretsmanager.ListSecretsInput{NextToken: token})
		if err != nil {
			return nil, err
		}
		for _, s := range out.SecretList {
			a, err := r.secret(ctx, api, s)
			if err != nil {
				failed = err
				continue
			}
			if key := sdk.ToString(s.KmsKeyId); key != "" {
				r.protected(a, keys, key)
			} else {
				// No key id means the aws/secretsmanager key.
				r.add(providerOwned(a))
			}
		}
		return out.NextToken, nil
	})
	if err != nil {
		return err
	}
	return failed
}

func (r *run) secret(ctx context.Context, api secretsAPI, s smtypes.SecretListEntry) (inv.Asset, error) {
	arn := sdk.ToString(s.ARN)
	a := inv.Asset{Kind: inv.KindSecret, Subtype: SubtypeSecret, NativeID: arn, Name: sdk.ToString(s.Name),
		Attributes: inv.Attributes{}}
	a.RotationEnabled = sdk.Bool(sdk.ToBool(s.RotationEnabled))
	if s.RotationRules != nil {
		if d := s.RotationRules.AutomaticallyAfterDays; d != nil && *d > 0 {
			days := int(*d)
			a.RotationDays = &days
		}
	}
	for attr, t := range map[string]*time.Time{
		"created_at": s.CreatedDate, "last_rotated_at": s.LastRotatedDate, "last_changed_at": s.LastChangedDate,
		"last_accessed_at": s.LastAccessedDate, "deletion_date": s.DeletedDate,
	} {
		if v := stamp(t); v != "" {
			a.Attributes[attr] = v
		}
	}
	if owner := sdk.ToString(s.OwningService); owner != "" {
		a.Attributes["owning_service"] = owner
	}
	// A rotation that never finished leaves its version staged; the last
	// rotated date cannot be trusted to show it.
	version := pendingVersion(s.SecretVersionsToStages)
	if version == "" {
		return a, nil
	}
	a.Attributes["rotation_pending"] = true
	err := pages(func(token *string) (*string, error) {
		out, err := api.ListSecretVersionIds(ctx, &secretsmanager.ListSecretVersionIdsInput{SecretId: &arn, NextToken: token})
		if err != nil {
			return nil, err
		}
		for _, v := range out.Versions {
			if sdk.ToString(v.VersionId) == version {
				if at := stamp(v.CreatedDate); at != "" {
					a.Attributes["pending_since"] = at
				}
				return nil, nil
			}
		}
		return out.NextToken, nil
	})
	switch {
	case err != nil && denied(err):
		a.Attributes["unreadable"] = []string{"versions"}
	case err != nil:
		return inv.Asset{}, err
	}
	return a, nil
}

func lastSegment(s, sep string) string { return s[strings.LastIndex(s, sep)+1:] }

func (r *run) queues(ctx context.Context, api sqsAPI, keys *keyIndex) error {
	var urls []string
	if err := pages(func(token *string) (*string, error) {
		out, err := api.ListQueues(ctx, &sqs.ListQueuesInput{NextToken: token, MaxResults: sdk.Int32(1000)})
		if err != nil {
			return nil, err
		}
		urls = append(urls, out.QueueUrls...)
		return out.NextToken, nil
	}); err != nil {
		return err
	}
	var failed error
	for _, u := range urls {
		name := lastSegment(u, "/")
		a := resource(SubtypeQueue, "arn:"+partition(r.region)+":sqs:"+r.region+":"+r.account+":"+name, name)
		// The URL is sent as a parameter; the request goes to the configured
		// endpoint whatever host it names.
		out, err := api.GetQueueAttributes(ctx, &sqs.GetQueueAttributesInput{QueueUrl: &u, AttributeNames: []sqstypes.QueueAttributeName{
			sqstypes.QueueAttributeNameQueueArn, sqstypes.QueueAttributeNameKmsMasterKeyId, sqstypes.QueueAttributeNameSqsManagedSseEnabled,
		}})
		switch {
		case err != nil && denied(err):
			r.add(unreadable(a))
		case err != nil:
			failed = err
		default:
			if arn := out.Attributes[string(sqstypes.QueueAttributeNameQueueArn)]; arn != "" {
				a.NativeID = arn
			}
			key := out.Attributes[string(sqstypes.QueueAttributeNameKmsMasterKeyId)]
			switch {
			case key != "":
				r.protected(a, keys, key)
			case out.Attributes[string(sqstypes.QueueAttributeNameSqsManagedSseEnabled)] == "true":
				r.add(providerOwned(a))
			default:
				r.add(unencrypted(a))
			}
		}
	}
	return failed
}

func (r *run) topics(ctx context.Context, api snsAPI, keys *keyIndex) error {
	var arns []string
	if err := pages(func(token *string) (*string, error) {
		out, err := api.ListTopics(ctx, &sns.ListTopicsInput{NextToken: token})
		if err != nil {
			return nil, err
		}
		for _, t := range out.Topics {
			arns = append(arns, sdk.ToString(t.TopicArn))
		}
		return out.NextToken, nil
	}); err != nil {
		return err
	}
	var failed error
	for _, arn := range arns {
		a := resource(SubtypeTopic, arn, lastSegment(arn, ":"))
		out, err := api.GetTopicAttributes(ctx, &sns.GetTopicAttributesInput{TopicArn: &arn})
		switch {
		case err != nil && denied(err):
			r.add(unreadable(a))
		case err != nil:
			failed = err
		case out.Attributes["KmsMasterKeyId"] != "":
			r.protected(a, keys, out.Attributes["KmsMasterKeyId"])
		default:
			r.add(unencrypted(a))
		}
	}
	return failed
}

func (r *run) fileSystems(ctx context.Context, api efsAPI, keys *keyIndex) error {
	return pages(func(token *string) (*string, error) {
		out, err := api.DescribeFileSystems(ctx, &efs.DescribeFileSystemsInput{Marker: token})
		if err != nil {
			return nil, err
		}
		for _, f := range out.FileSystems {
			id := sdk.ToString(f.FileSystemId)
			arn := sdk.ToString(f.FileSystemArn)
			if arn == "" {
				arn = "arn:" + partition(r.region) + ":elasticfilesystem:" + r.region + ":" + r.account + ":file-system/" + id
			}
			name := sdk.ToString(f.Name)
			if name == "" {
				name = id
			}
			a := resource(SubtypeFileSystem, arn, name)
			if !sdk.ToBool(f.Encrypted) {
				r.add(unencrypted(a))
				continue
			}
			a.Encryption = inv.EncryptionKMS
			r.protected(a, keys, sdk.ToString(f.KmsKeyId))
		}
		return out.NextMarker, nil
	})
}
