// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package aws

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	dynamotypes "github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/efs"
	efstypes "github.com/aws/aws-sdk-go-v2/service/efs/types"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	rdstypes "github.com/aws/aws-sdk-go-v2/service/rds/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	smtypes "github.com/aws/aws-sdk-go-v2/service/secretsmanager/types"
	"github.com/aws/aws-sdk-go-v2/service/sns"
	snstypes "github.com/aws/aws-sdk-go-v2/service/sns/types"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"
	_ "modernc.org/sqlite"

	inv "kryptkeeper/internal/cryptoinventory"
)

// 123456789012 and 210987654321 are AWS's documentation account ids.
const (
	account = "123456789012"
	region  = "us-east-1"
	arnKMS  = "arn:aws:kms:us-east-1:123456789012:"
	cmk     = arnKMS + "key/cmk"
)

func apiErr(code string) error { return &smithy.GenericAPIError{Code: code, Message: "m"} }

// fake is one region of an account with the four emulator gaps switchable.
type fake struct {
	fail  map[string]error // operation -> error
	calls []string

	ebsDefaultKey string
	noPeriod      bool
}

func (f *fake) call(op string) error {
	f.calls = append(f.calls, op)
	return f.fail[op]
}

func (f *fake) GetCallerIdentity(context.Context, *sts.GetCallerIdentityInput, ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error) {
	return &sts.GetCallerIdentityOutput{Account: sdk.String(account)}, f.call("GetCallerIdentity")
}

func (f *fake) ListKeys(_ context.Context, in *kms.ListKeysInput, _ ...func(*kms.Options)) (*kms.ListKeysOutput, error) {
	if err := f.call("ListKeys"); err != nil {
		return nil, err
	}
	entry := func(id string) types.KeyListEntry {
		return types.KeyListEntry{KeyId: sdk.String(id), KeyArn: sdk.String(arnKMS + "key/" + id)}
	}
	if in.Marker == nil {
		return &kms.ListKeysOutput{Keys: []types.KeyListEntry{entry("cmk"), entry("rsa"), entry("hidden")}, Truncated: true, NextMarker: sdk.String("2")}, nil
	}
	return &kms.ListKeysOutput{Keys: []types.KeyListEntry{entry("awss3"), entry("imported"), entry("hmac")}}, nil
}

func (f *fake) ListAliases(context.Context, *kms.ListAliasesInput, ...func(*kms.Options)) (*kms.ListAliasesOutput, error) {
	alias := func(name, id string) types.AliasListEntry {
		return types.AliasListEntry{AliasName: sdk.String(name), TargetKeyId: sdk.String(id)}
	}
	return &kms.ListAliasesOutput{Aliases: []types.AliasListEntry{alias("alias/app", "cmk"), alias("alias/aws/s3", "awss3")}}, f.call("ListAliases")
}

var created = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

func (f *fake) DescribeKey(_ context.Context, in *kms.DescribeKeyInput, _ ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
	id := *in.KeyId
	if err := f.call("DescribeKey " + id); err != nil {
		return nil, err
	}
	if id == "hidden" {
		return nil, apiErr("AccessDeniedException")
	}
	m := &types.KeyMetadata{
		KeyId: &id, Arn: sdk.String(arnKMS + "key/" + id), AWSAccountId: sdk.String(account), KeySpec: types.KeySpecSymmetricDefault,
		KeyUsage: types.KeyUsageTypeEncryptDecrypt, Origin: types.OriginTypeAwsKms, KeyManager: types.KeyManagerTypeCustomer,
		KeyState: types.KeyStateEnabled, CreationDate: &created, MultiRegion: sdk.Bool(false),
	}
	switch id {
	case "rsa":
		m.KeySpec = types.KeySpecRsa2048
	case "awss3":
		m.KeyManager = types.KeyManagerTypeAws
	case "imported":
		m.Origin, m.ValidTo = types.OriginTypeExternal, &created
	case "hmac":
		m.KeySpec, m.KeyUsage = types.KeySpecHmac256, types.KeyUsageTypeGenerateVerifyMac
	}
	return &kms.DescribeKeyOutput{KeyMetadata: m}, nil
}

func (f *fake) GetKeyRotationStatus(_ context.Context, in *kms.GetKeyRotationStatusInput, _ ...func(*kms.Options)) (*kms.GetKeyRotationStatusOutput, error) {
	if err := f.call("GetKeyRotationStatus " + *in.KeyId); err != nil {
		return nil, err
	}
	out := &kms.GetKeyRotationStatusOutput{KeyRotationEnabled: *in.KeyId == "awss3"}
	if out.KeyRotationEnabled && !f.noPeriod {
		out.RotationPeriodInDays = sdk.Int32(365)
	}
	return out, nil
}

const openPolicy = `{"Version":"2012-10-17","Statement":[
 {"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::123456789012:root"},"Action":"kms:*","Resource":"*"},
 {"Effect":"Allow","Principal":{"AWS":["*"]},"Action":["kms:Decrypt"],"Resource":"*"},
 {"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::210987654321:role/reader"},"Action":"kms:Encrypt","Resource":"*"}]}`

func (f *fake) GetKeyPolicy(_ context.Context, in *kms.GetKeyPolicyInput, _ ...func(*kms.Options)) (*kms.GetKeyPolicyOutput, error) {
	if err := f.call("GetKeyPolicy " + *in.KeyId); err != nil {
		return nil, err
	}
	doc := `{"Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::123456789012:root"},"Action":"kms:*","Resource":"*"}]}`
	if *in.KeyId == "cmk" {
		doc = openPolicy
	}
	return &kms.GetKeyPolicyOutput{Policy: &doc}, nil
}

func (f *fake) ListGrants(_ context.Context, in *kms.ListGrantsInput, _ ...func(*kms.Options)) (*kms.ListGrantsOutput, error) {
	out := &kms.ListGrantsOutput{}
	if *in.KeyId == "cmk" {
		out.Grants = []types.GrantListEntry{{GranteePrincipal: sdk.String("arn:aws:iam::210987654321:role/x")}, {GranteePrincipal: sdk.String("rds.amazonaws.com")}}
	}
	return out, f.call("ListGrants " + *in.KeyId)
}

func (f *fake) ListBuckets(context.Context, *s3.ListBucketsInput, ...func(*s3.Options)) (*s3.ListBucketsOutput, error) {
	var b []s3types.Bucket
	for _, n := range []string{"sse-s3", "sse-kms", "sse-kms-default", "dsse", "plain", "locked"} {
		b = append(b, s3types.Bucket{Name: sdk.String(n)})
	}
	b = append(b, s3types.Bucket{Name: sdk.String("elsewhere"), BucketRegion: sdk.String("eu-west-1")})
	return &s3.ListBucketsOutput{Buckets: b}, f.call("ListBuckets")
}

func (f *fake) GetBucketEncryption(_ context.Context, in *s3.GetBucketEncryptionInput, _ ...func(*s3.Options)) (*s3.GetBucketEncryptionOutput, error) {
	rule := func(alg s3types.ServerSideEncryption, key string) (*s3.GetBucketEncryptionOutput, error) {
		def := &s3types.ServerSideEncryptionByDefault{SSEAlgorithm: alg}
		if key != "" {
			def.KMSMasterKeyID = &key
		}
		return &s3.GetBucketEncryptionOutput{ServerSideEncryptionConfiguration: &s3types.ServerSideEncryptionConfiguration{
			Rules: []s3types.ServerSideEncryptionRule{{ApplyServerSideEncryptionByDefault: def, BucketKeyEnabled: sdk.Bool(true)}}}}, nil
	}
	if err := f.call("GetBucketEncryption " + *in.Bucket); err != nil {
		return nil, err
	}
	switch *in.Bucket {
	case "sse-s3":
		return rule(s3types.ServerSideEncryptionAes256, "")
	case "sse-kms":
		return rule(s3types.ServerSideEncryptionAwsKms, "alias/app")
	case "sse-kms-default":
		return rule(s3types.ServerSideEncryptionAwsKms, "")
	case "dsse":
		return rule(s3types.ServerSideEncryptionAwsKmsDsse, "cmk")
	case "locked":
		return nil, apiErr("AccessDenied")
	}
	return nil, apiErr("ServerSideEncryptionConfigurationNotFoundError")
}

func (f *fake) GetEbsEncryptionByDefault(context.Context, *ec2.GetEbsEncryptionByDefaultInput, ...func(*ec2.Options)) (*ec2.GetEbsEncryptionByDefaultOutput, error) {
	return &ec2.GetEbsEncryptionByDefaultOutput{EbsEncryptionByDefault: sdk.Bool(true)}, f.call("GetEbsEncryptionByDefault")
}

func (f *fake) GetEbsDefaultKmsKeyId(context.Context, *ec2.GetEbsDefaultKmsKeyIdInput, ...func(*ec2.Options)) (*ec2.GetEbsDefaultKmsKeyIdOutput, error) {
	if err := f.call("GetEbsDefaultKmsKeyId"); err != nil {
		return nil, err
	}
	return &ec2.GetEbsDefaultKmsKeyIdOutput{KmsKeyId: &f.ebsDefaultKey}, nil
}

func (f *fake) DescribeVolumes(context.Context, *ec2.DescribeVolumesInput, ...func(*ec2.Options)) (*ec2.DescribeVolumesOutput, error) {
	return &ec2.DescribeVolumesOutput{Volumes: []ec2types.Volume{
		{VolumeId: sdk.String("vol-own"), Encrypted: sdk.Bool(true), KmsKeyId: sdk.String(cmk)},
		{VolumeId: sdk.String("vol-default"), Encrypted: sdk.Bool(true)},
		{VolumeId: sdk.String("vol-plain"), Encrypted: sdk.Bool(false)},
		{VolumeId: sdk.String("vol-foreign"), Encrypted: sdk.Bool(true), KmsKeyId: sdk.String("arn:aws:kms:us-east-1:210987654321:key/theirs")},
	}}, f.call("DescribeVolumes")
}

func (f *fake) DescribeDBInstances(context.Context, *rds.DescribeDBInstancesInput, ...func(*rds.Options)) (*rds.DescribeDBInstancesOutput, error) {
	return &rds.DescribeDBInstancesOutput{DBInstances: []rdstypes.DBInstance{
		{DBInstanceArn: sdk.String("arn:aws:rds:us-east-1:123456789012:db:orders"), DBInstanceIdentifier: sdk.String("orders"), StorageEncrypted: sdk.Bool(true), KmsKeyId: sdk.String(cmk), Engine: sdk.String("postgres")},
		{DBInstanceArn: sdk.String("arn:aws:rds:us-east-1:123456789012:db:legacy"), DBInstanceIdentifier: sdk.String("legacy"), StorageEncrypted: sdk.Bool(false)},
	}}, f.call("DescribeDBInstances")
}

func (f *fake) DescribeDBClusters(context.Context, *rds.DescribeDBClustersInput, ...func(*rds.Options)) (*rds.DescribeDBClustersOutput, error) {
	return &rds.DescribeDBClustersOutput{DBClusters: []rdstypes.DBCluster{
		{DBClusterArn: sdk.String("arn:aws:rds:us-east-1:123456789012:cluster:agg"), DBClusterIdentifier: sdk.String("agg"), StorageEncrypted: sdk.Bool(true), KmsKeyId: sdk.String(cmk)},
	}}, f.call("DescribeDBClusters")
}

func (f *fake) ListTables(_ context.Context, in *dynamodb.ListTablesInput, _ ...func(*dynamodb.Options)) (*dynamodb.ListTablesOutput, error) {
	if in.ExclusiveStartTableName == nil {
		return &dynamodb.ListTablesOutput{TableNames: []string{"owned"}, LastEvaluatedTableName: sdk.String("owned")}, f.call("ListTables")
	}
	return &dynamodb.ListTablesOutput{TableNames: []string{"keyed"}}, f.call("ListTables")
}

func (f *fake) DescribeTable(_ context.Context, in *dynamodb.DescribeTableInput, _ ...func(*dynamodb.Options)) (*dynamodb.DescribeTableOutput, error) {
	if err := f.call("DescribeTable " + *in.TableName); err != nil {
		return nil, err
	}
	d := &dynamotypes.TableDescription{TableArn: sdk.String("arn:aws:dynamodb:us-east-1:123456789012:table/" + *in.TableName)}
	if *in.TableName == "keyed" {
		d.SSEDescription = &dynamotypes.SSEDescription{SSEType: dynamotypes.SSETypeKms, KMSMasterKeyArn: sdk.String(cmk)}
	}
	return &dynamodb.DescribeTableOutput{Table: d}, nil
}

const secretARN = "arn:aws:secretsmanager:us-east-1:123456789012:secret:"

func (f *fake) ListSecrets(context.Context, *secretsmanager.ListSecretsInput, ...func(*secretsmanager.Options)) (*secretsmanager.ListSecretsOutput, error) {
	return &secretsmanager.ListSecretsOutput{SecretList: []smtypes.SecretListEntry{
		{ARN: sdk.String(secretARN + "default"), Name: sdk.String("default"), SecretVersionsToStages: map[string][]string{"v1": {"AWSCURRENT", "AWSPENDING"}}},
		{ARN: sdk.String(secretARN + "stuck"), Name: sdk.String("stuck"), KmsKeyId: sdk.String("alias/app"), RotationEnabled: sdk.Bool(true),
			RotationRules: &smtypes.RotationRulesType{AutomaticallyAfterDays: sdk.Int64(30)}, LastRotatedDate: sdk.Time(created.AddDate(0, 10, 0)),
			SecretVersionsToStages: map[string][]string{"v1": {"AWSCURRENT"}, "v2": {"AWSPENDING"}}},
	}}, f.call("ListSecrets")
}

func (f *fake) ListSecretVersionIds(context.Context, *secretsmanager.ListSecretVersionIdsInput, ...func(*secretsmanager.Options)) (*secretsmanager.ListSecretVersionIdsOutput, error) {
	return &secretsmanager.ListSecretVersionIdsOutput{Versions: []smtypes.SecretVersionsListEntry{
		{VersionId: sdk.String("v1"), CreatedDate: &created}, {VersionId: sdk.String("v2"), CreatedDate: sdk.Time(created.AddDate(0, 1, 0))},
	}}, f.call("ListSecretVersionIds")
}

const queueHost = "https://sqs.us-east-1.amazonaws.com/123456789012/"

func (f *fake) ListQueues(context.Context, *sqs.ListQueuesInput, ...func(*sqs.Options)) (*sqs.ListQueuesOutput, error) {
	return &sqs.ListQueuesOutput{QueueUrls: []string{queueHost + "managed", queueHost + "keyed", queueHost + "open"}}, f.call("ListQueues")
}

func (f *fake) GetQueueAttributes(_ context.Context, in *sqs.GetQueueAttributesInput, _ ...func(*sqs.Options)) (*sqs.GetQueueAttributesOutput, error) {
	name := lastSegment(*in.QueueUrl, "/")
	attrs := map[string]string{"QueueArn": "arn:aws:sqs:us-east-1:123456789012:" + name}
	switch name {
	case "managed":
		attrs["SqsManagedSseEnabled"] = "true"
	case "keyed":
		attrs["KmsMasterKeyId"] = "alias/aws/sqs" // never listed: created lazily
	}
	return &sqs.GetQueueAttributesOutput{Attributes: attrs}, f.call("GetQueueAttributes " + name)
}

func (f *fake) ListTopics(context.Context, *sns.ListTopicsInput, ...func(*sns.Options)) (*sns.ListTopicsOutput, error) {
	return &sns.ListTopicsOutput{Topics: []snstypes.Topic{
		{TopicArn: sdk.String("arn:aws:sns:us-east-1:123456789012:keyed")}, {TopicArn: sdk.String("arn:aws:sns:us-east-1:123456789012:open")},
	}}, f.call("ListTopics")
}

func (f *fake) GetTopicAttributes(_ context.Context, in *sns.GetTopicAttributesInput, _ ...func(*sns.Options)) (*sns.GetTopicAttributesOutput, error) {
	attrs := map[string]string{}
	if strings.HasSuffix(*in.TopicArn, "keyed") {
		attrs["KmsMasterKeyId"] = "cmk"
	}
	return &sns.GetTopicAttributesOutput{Attributes: attrs}, f.call("GetTopicAttributes")
}

func (f *fake) DescribeFileSystems(context.Context, *efs.DescribeFileSystemsInput, ...func(*efs.Options)) (*efs.DescribeFileSystemsOutput, error) {
	return &efs.DescribeFileSystemsOutput{FileSystems: []efstypes.FileSystemDescription{
		{FileSystemId: sdk.String("fs-1"), Encrypted: sdk.Bool(true), KmsKeyId: sdk.String(cmk)},
		{FileSystemId: sdk.String("fs-2"), Encrypted: sdk.Bool(false)},
	}}, f.call("DescribeFileSystems")
}

func collector(f *fake) *Collector {
	return &Collector{connect: func(context.Context, inv.Source, inv.Credentials, string) (clients, error) {
		return clients{kms: f, s3: f, ec2: f, rds: f, dynamo: f, secrets: f, sqs: f, sns: f, efs: f, sts: f}, nil
	}}
}

func source() inv.Source {
	return inv.Source{ID: "s", Provider: inv.ProviderAWS, Scope: inv.SourceScope{Regions: []string{region}}}
}

func collect(t *testing.T, f *fake, src inv.Source) (inv.Result, map[string]inv.Asset, map[string]string) {
	t.Helper()
	res, err := collector(f).Collect(context.Background(), src, inv.Credentials{})
	if err != nil {
		t.Fatal(err)
	}
	assets := map[string]inv.Asset{}
	for _, a := range res.Assets {
		assets[lastSegment(lastSegment(a.NativeID, ":"), "/")] = a
	}
	protectedBy := map[string]string{}
	for _, l := range res.Links {
		if l.Relation != inv.RelProtects || l.From.Kind != inv.KindKey {
			t.Errorf("unexpected link %+v", l)
		}
		protectedBy[lastSegment(lastSegment(l.To.NativeID, ":"), "/")] = l.From.NativeID
	}
	return res, assets, protectedBy
}

func TestCollectKeys(t *testing.T) {
	f := &fake{ebsDefaultKey: cmk}
	res, assets, _ := collect(t, f, source())
	if res.Partial() {
		t.Fatalf("service errors: %+v", res.ServiceErrors)
	}
	c := assets["cmk"]
	if c.Name != "alias/app" || c.Custody != inv.CustodyCustomerManaged || c.State != "Enabled" || c.Algorithm != "SYMMETRIC_DEFAULT" ||
		c.StrengthBits != 256 || c.PQCReadiness != "quantum_safe" || c.RotationEnabled == nil || *c.RotationEnabled ||
		c.Account != account || c.Region != region || c.Attributes["key_id"] != "cmk" {
		t.Errorf("customer key: %+v", c)
	}
	if c.Attributes["policy_allows_any_principal"] != true || c.Attributes["policy_cross_account"] != true ||
		c.Attributes["grant_count"] != 2 || c.Attributes["grant_cross_account"] != true {
		t.Errorf("policy facts: %+v", c.Attributes)
	}
	rsa := assets["rsa"]
	if rsa.RotationEnabled != nil || rsa.PQCReadiness != "vulnerable" || rsa.StrengthBits != 112 ||
		rsa.Attributes["policy_allows_any_principal"] != false || rsa.Attributes["grant_count"] != 0 {
		t.Errorf("asymmetric key: %+v", rsa)
	}
	aws3 := assets["awss3"]
	if aws3.Custody != inv.CustodyProviderManaged || aws3.RotationDays == nil || *aws3.RotationDays != 365 ||
		aws3.Attributes["grant_count"] != nil || aws3.Attributes["policy_allows_any_principal"] != nil {
		t.Errorf("aws managed key: %+v", aws3)
	}
	if imp := assets["imported"]; imp.Custody != inv.CustodyImported || imp.RotationEnabled != nil || imp.Attributes["valid_to"] == nil {
		t.Errorf("imported key: %+v", imp)
	}
	if h := assets["hidden"]; h.State != inv.StateNotVisible || h.Algorithm != "" {
		t.Errorf("hidden key: %+v", h)
	}
	for _, id := range []string{"rsa", "imported", "hmac", "hidden"} {
		if slices.Contains(f.calls, "GetKeyRotationStatus "+id) {
			t.Errorf("rotation asked of %s", id)
		}
	}
	if slices.Contains(f.calls, "GetKeyPolicy awss3") {
		t.Error("policy of an AWS managed key read")
	}
}

func TestCollectResources(t *testing.T) {
	res, assets, by := collect(t, &fake{ebsDefaultKey: cmk}, source())
	aliasSQS := arnKMS + "alias/aws/sqs"
	for name, want := range map[string]struct{ encryption, custody, key string }{
		"sse-s3":          {inv.EncryptionProviderDefault, inv.CustodyProviderOwned, ""},
		"sse-kms":         {inv.EncryptionKMS, inv.CustodyCustomerManaged, cmk},
		"sse-kms-default": {inv.EncryptionKMS, inv.CustodyProviderManaged, arnKMS + "key/awss3"},
		"dsse":            {inv.EncryptionDSSE, inv.CustodyCustomerManaged, cmk},
		"plain":           {inv.EncryptionNone, "", ""},
		"locked":          {inv.EncryptionUnknown, "", ""},
		"vol-own":         {inv.EncryptionKMS, inv.CustodyCustomerManaged, cmk},
		"vol-default":     {inv.EncryptionKMS, inv.CustodyCustomerManaged, cmk},
		"vol-plain":       {inv.EncryptionNone, "", ""},
		"vol-foreign":     {inv.EncryptionKMS, "", "arn:aws:kms:us-east-1:210987654321:key/theirs"},
		"orders":          {inv.EncryptionKMS, inv.CustodyCustomerManaged, cmk},
		"legacy":          {inv.EncryptionNone, "", ""},
		"agg":             {inv.EncryptionKMS, inv.CustodyCustomerManaged, cmk},
		"owned":           {inv.EncryptionProviderDefault, inv.CustodyProviderOwned, ""},
		"keyed":           {"", "", ""}, // checked by name below
		"default":         {inv.EncryptionProviderDefault, inv.CustodyProviderOwned, ""},
		"stuck":           {inv.EncryptionKMS, inv.CustodyCustomerManaged, cmk},
		"managed":         {inv.EncryptionProviderDefault, inv.CustodyProviderOwned, ""},
		"fs-1":            {inv.EncryptionKMS, inv.CustodyCustomerManaged, cmk},
		"fs-2":            {inv.EncryptionNone, "", ""},
	} {
		if name == "keyed" {
			continue
		}
		a, ok := assets[name]
		if !ok || a.Encryption != want.encryption || a.Custody != want.custody || by[name] != want.key {
			t.Errorf("%s: encryption %q custody %q key %q (found %v), want %+v", name, a.Encryption, a.Custody, by[name], ok, want)
		}
	}
	if _, ok := assets["elsewhere"]; ok {
		t.Error("a bucket of a region outside the scope was reported")
	}
	var keyedQueue, keyedTable, keyedTopic bool
	for _, l := range res.Links {
		switch {
		case strings.HasSuffix(l.To.NativeID, ":sqs:us-east-1:123456789012:keyed"):
			keyedQueue = l.From.NativeID == aliasSQS
		case strings.HasSuffix(l.To.NativeID, "table/keyed"):
			keyedTable = l.From.NativeID == cmk
		case strings.HasSuffix(l.To.NativeID, ":sns:us-east-1:123456789012:keyed"):
			keyedTopic = l.From.NativeID == cmk
		}
	}
	if !keyedQueue || !keyedTable || !keyedTopic {
		t.Errorf("relations: queue %v table %v topic %v", keyedQueue, keyedTable, keyedTopic)
	}
	for _, a := range res.Assets {
		if strings.HasSuffix(a.NativeID, ":sqs:us-east-1:123456789012:keyed") && a.Custody != inv.CustodyProviderManaged {
			t.Errorf("unlisted aws alias custody: %+v", a)
		}
	}
	if got, ok := res.Facts["ebs_encrypts_by_default"].([]string); !ok || !slices.Equal(got, []string{region}) {
		t.Errorf("facts: %+v", res.Facts)
	}
}

func TestStuckRotationComesFromVersionStages(t *testing.T) {
	f := &fake{}
	_, assets, _ := collect(t, f, source())
	s := assets["stuck"]
	if s.Kind != inv.KindSecret || s.Attributes["rotation_pending"] != true || s.Attributes["pending_since"] != "2026-02-02T03:04:05Z" ||
		s.RotationDays == nil || *s.RotationDays != 30 || !*s.RotationEnabled {
		t.Errorf("stuck secret: %+v %+v", s, s.Attributes)
	}
	// A version staged current and pending is a finished rotation.
	if d := assets["default"]; d.Attributes["rotation_pending"] != nil || *d.RotationEnabled {
		t.Errorf("finished secret: %+v", d.Attributes)
	}
	if n := len(slices.DeleteFunc(slices.Clone(f.calls), func(c string) bool { return c != "ListSecretVersionIds" })); n != 1 {
		t.Errorf("versions listed %d times", n)
	}
}

// The emulator gaps recorded by the 2026-12-01 spike.
func TestEmulatorGaps(t *testing.T) {
	f := &fake{fail: map[string]error{"GetEbsDefaultKmsKeyId": apiErr("NotImplemented")}}
	res, assets, by := collect(t, f, source())
	if res.Partial() {
		t.Fatalf("a missing default-key lookup must not make the run partial: %+v", res.ServiceErrors)
	}
	v := assets["vol-default"]
	if v.Encryption != inv.EncryptionKMS || v.Attributes["key_from_account_default"] != true ||
		by["vol-default"] != "aws-ebs-default-key:"+account+":"+region {
		t.Errorf("default-encrypted volume: %+v key %q", v, by["vol-default"])
	}
}

func TestFailuresStayInTheirService(t *testing.T) {
	f := &fake{ebsDefaultKey: cmk, fail: map[string]error{
		"ListBuckets":             apiErr("AccessDenied"),
		"DescribeTable keyed":     errors.New("connection reset"),
		"GetKeyPolicy rsa":        apiErr("AccessDeniedException"),
		"DescribeKey hmac":        apiErr("ThrottlingException"),
		"ListGrants imported":     apiErr("AccessDeniedException"),
		"GetQueueAttributes open": apiErr("AWS.SimpleQueueService.NonExistentQueue"),
	}}
	res, assets, _ := collect(t, f, source())
	failed := map[string]string{}
	for _, e := range res.ServiceErrors {
		failed[e.Service] = e.Class
	}
	want := map[string]string{"s3": "access_denied", "dynamodb": "internal", "kms": "internal", "sqs": "internal"}
	if !reflect.DeepEqual(failed, want) {
		t.Fatalf("service errors: %v", failed)
	}
	for _, skipped := range []string{"hmac", "sse-s3"} {
		if _, ok := assets[skipped]; ok {
			t.Errorf("%s was recorded with unread facts", skipped)
		}
	}
	for _, kept := range []string{"cmk", "vol-own", "owned", "fs-1", "managed"} {
		if _, ok := assets[kept]; !ok {
			t.Errorf("%s lost to another service's failure", kept)
		}
	}
	if got := assets["rsa"].Attributes["unreadable"]; !reflect.DeepEqual(got, []string{"policy"}) {
		t.Errorf("denied policy: %v", got)
	}
	if res.Facts == nil {
		t.Error("ebs facts were read")
	}
}

func TestScopeLimitsTheServices(t *testing.T) {
	f := &fake{}
	src := source()
	src.Scope.Services = []string{"kms"}
	res, _, _ := collect(t, f, src)
	for _, c := range f.calls {
		if op, _, _ := strings.Cut(c, " "); !slices.Contains([]string{"GetCallerIdentity", "ListKeys", "ListAliases", "DescribeKey", "GetKeyRotationStatus", "GetKeyPolicy", "ListGrants"}, op) {
			t.Errorf("kms-only source called %s", c)
		}
	}
	if len(res.Links) != 0 || res.Facts != nil {
		t.Errorf("kms only: %d links, facts %v", len(res.Links), res.Facts)
	}
}

// What the collector produces must pass the store's guard, whole.
func TestResultIsStorable(t *testing.T) {
	res, _, _ := collect(t, &fake{fail: map[string]error{"GetEbsDefaultKmsKeyId": apiErr("NotImplemented")}}, source())
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "c.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	store := inv.NewStore(db, false)
	if err := store.EnsureSchema(context.Background()); err != nil {
		t.Fatal(err)
	}
	first, err := store.Apply(context.Background(), inv.Refresh{SourceID: "s", Result: res, At: created})
	if err != nil {
		t.Fatal(err)
	}
	// theirs, the aws/sqs alias and the EBS default key were never listed.
	if first.Placeholders < 3 || first.Relations != len(res.Links) {
		t.Errorf("stats: %+v of %d links", first, len(res.Links))
	}
	second, err := store.Apply(context.Background(), inv.Refresh{SourceID: "s", Result: res, At: created.Add(time.Hour)})
	if err != nil || second.Added != 0 || second.Retired != 0 {
		t.Errorf("rerun: %+v %v", second, err)
	}
}

// The client interfaces are everything the collector can call.
func TestOnlyMetadataOperationsAreReachable(t *testing.T) {
	allowed := []string{"ListKeys", "ListAliases", "DescribeKey", "GetKeyRotationStatus", "GetKeyPolicy", "ListGrants",
		"ListBuckets", "GetBucketEncryption", "DescribeVolumes", "GetEbsEncryptionByDefault", "GetEbsDefaultKmsKeyId",
		"DescribeDBInstances", "DescribeDBClusters", "ListTables", "DescribeTable", "ListSecrets", "ListSecretVersionIds",
		"ListQueues", "GetQueueAttributes", "ListTopics", "GetTopicAttributes", "DescribeFileSystems", "GetCallerIdentity"}
	set := reflect.TypeOf(clients{})
	var got int
	for i := range set.NumField() {
		iface := set.Field(i).Type
		if iface.Kind() != reflect.Interface {
			t.Fatalf("%s is not an interface: a concrete client could call anything", set.Field(i).Name)
		}
		for j := range iface.NumMethod() {
			got++
			if name := iface.Method(j).Name; !slices.Contains(allowed, name) {
				t.Errorf("%s is reachable", name)
			}
		}
	}
	if got != len(allowed) {
		t.Errorf("%d methods, %d allowed", got, len(allowed))
	}
}

func TestPolicyFacts(t *testing.T) {
	st := func(s string) string { return `{"Statement":` + s + `}` }
	for name, c := range map[string]struct {
		doc        string
		any, cross bool
		ok         bool
	}{
		"root only":     {st(`[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::123456789012:root"},"Action":"kms:*"}]`), false, false, true},
		"star":          {st(`[{"Effect":"Allow","Principal":"*","Action":"kms:*"}]`), true, false, true},
		"single object": {st(`{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"kms:Decrypt"}`), true, false, true},
		"account wide": {st(`[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"kms:Decrypt",
			"Condition":{"StringEquals":{"kms:CallerAccount":"123456789012"}}}]`), true, false, true},
		"via service": {st(`[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"kms:Decrypt",
			"Condition":{"StringEquals":{"kms:ViaService":"s3.us-east-1.amazonaws.com"}}}]`), false, false, true},
		"org": {st(`[{"Effect":"Allow","Principal":"*","Action":"kms:Decrypt",
			"Condition":{"StringEquals":{"aws:PrincipalOrgID":"o-example"}}}]`), false, false, true},
		"negated condition": {st(`[{"Effect":"Allow","Principal":"*","Action":"kms:Decrypt",
			"Condition":{"StringNotEquals":{"aws:PrincipalOrgID":"o-example"}}}]`), true, false, true},
		"optional condition": {st(`[{"Effect":"Allow","Principal":"*","Action":"kms:Decrypt",
			"Condition":{"StringEqualsIfExists":{"aws:SourceVpc":"vpc-1"}}}]`), true, false, true},
		"read only star": {st(`[{"Effect":"Allow","Principal":"*","Action":["kms:DescribeKey","kms:GetKeyPolicy"]}]`), false, false, true},
		"not principal":  {st(`[{"Effect":"Allow","NotPrincipal":{"AWS":"arn:aws:iam::123456789012:root"},"Action":"kms:*"}]`), true, false, true},
		"deny star":      {st(`[{"Effect":"Deny","Principal":"*","Action":"kms:*"}]`), false, false, true},
		"other account":  {st(`[{"Effect":"Allow","Principal":{"AWS":["210987654321"]},"Action":"kms:*"}]`), false, true, true},
		"service":        {st(`[{"Effect":"Allow","Principal":{"Service":"logs.amazonaws.com"},"Action":"kms:Encrypt"}]`), false, false, true},
		"garbage":        {`nonsense`, false, false, false},
		"no statement":   {`{}`, false, false, false},
	} {
		anyp, cross, ok := policyFacts(c.doc, account)
		if anyp != c.any || cross != c.cross || ok != c.ok {
			t.Errorf("%s: any %v cross %v ok %v", name, anyp, cross, ok)
		}
	}
}

func TestKeyReferences(t *testing.T) {
	k := newKeyIndex(account, region)
	k.byID["cmk"], k.aliases["alias/app"] = cmk, "cmk"
	for ref, want := range map[string]string{
		"":                   "",
		"cmk":                cmk,
		cmk:                  cmk,
		"alias/app":          cmk,
		arnKMS + "alias/app": cmk,
		"arn:aws:kms:us-east-1:210987654321:alias/app": "arn:aws:kms:us-east-1:210987654321:alias/app",
		"alias/aws/ebs": arnKMS + "alias/aws/ebs",
		"unknown-id":    arnKMS + "key/unknown-id",
	} {
		if got := k.resolve(ref); got != want {
			t.Errorf("resolve(%q) = %q, want %q", ref, got, want)
		}
	}
	for r, want := range map[string]string{"cn-north-1": "aws-cn", "us-gov-west-1": "aws-us-gov", "eu-west-1": "aws"} {
		if got := partition(r); got != want {
			t.Errorf("partition(%s) = %s", r, got)
		}
	}
}
