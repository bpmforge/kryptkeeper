// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package aws inventories the keys of an AWS account and the data-at-rest
// settings of the resources they protect (W41-04). It calls list, describe and
// get-configuration operations only: nothing here can decrypt, read a secret
// value or read an object, and the client interfaces below are the whole
// surface it is able to use.
package aws

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/efs"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/sns"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"

	inv "kryptkeeper/internal/cryptoinventory"
	"kryptkeeper/internal/egress"
)

const (
	defaultServiceTimeout = 2 * time.Minute
	requestTimeout        = 30 * time.Second
	// maxPages stops a provider that keeps handing out the same page.
	maxPages = 1000
)

type kmsAPI interface {
	ListKeys(context.Context, *kms.ListKeysInput, ...func(*kms.Options)) (*kms.ListKeysOutput, error)
	ListAliases(context.Context, *kms.ListAliasesInput, ...func(*kms.Options)) (*kms.ListAliasesOutput, error)
	DescribeKey(context.Context, *kms.DescribeKeyInput, ...func(*kms.Options)) (*kms.DescribeKeyOutput, error)
	GetKeyRotationStatus(context.Context, *kms.GetKeyRotationStatusInput, ...func(*kms.Options)) (*kms.GetKeyRotationStatusOutput, error)
	GetKeyPolicy(context.Context, *kms.GetKeyPolicyInput, ...func(*kms.Options)) (*kms.GetKeyPolicyOutput, error)
	ListGrants(context.Context, *kms.ListGrantsInput, ...func(*kms.Options)) (*kms.ListGrantsOutput, error)
}

type s3API interface {
	ListBuckets(context.Context, *s3.ListBucketsInput, ...func(*s3.Options)) (*s3.ListBucketsOutput, error)
	GetBucketEncryption(context.Context, *s3.GetBucketEncryptionInput, ...func(*s3.Options)) (*s3.GetBucketEncryptionOutput, error)
}

type ec2API interface {
	DescribeVolumes(context.Context, *ec2.DescribeVolumesInput, ...func(*ec2.Options)) (*ec2.DescribeVolumesOutput, error)
	GetEbsEncryptionByDefault(context.Context, *ec2.GetEbsEncryptionByDefaultInput, ...func(*ec2.Options)) (*ec2.GetEbsEncryptionByDefaultOutput, error)
	GetEbsDefaultKmsKeyId(context.Context, *ec2.GetEbsDefaultKmsKeyIdInput, ...func(*ec2.Options)) (*ec2.GetEbsDefaultKmsKeyIdOutput, error)
}

type rdsAPI interface {
	DescribeDBInstances(context.Context, *rds.DescribeDBInstancesInput, ...func(*rds.Options)) (*rds.DescribeDBInstancesOutput, error)
	DescribeDBClusters(context.Context, *rds.DescribeDBClustersInput, ...func(*rds.Options)) (*rds.DescribeDBClustersOutput, error)
}

type dynamoAPI interface {
	ListTables(context.Context, *dynamodb.ListTablesInput, ...func(*dynamodb.Options)) (*dynamodb.ListTablesOutput, error)
	DescribeTable(context.Context, *dynamodb.DescribeTableInput, ...func(*dynamodb.Options)) (*dynamodb.DescribeTableOutput, error)
}

type secretsAPI interface {
	ListSecrets(context.Context, *secretsmanager.ListSecretsInput, ...func(*secretsmanager.Options)) (*secretsmanager.ListSecretsOutput, error)
	ListSecretVersionIds(context.Context, *secretsmanager.ListSecretVersionIdsInput, ...func(*secretsmanager.Options)) (*secretsmanager.ListSecretVersionIdsOutput, error)
}

type sqsAPI interface {
	ListQueues(context.Context, *sqs.ListQueuesInput, ...func(*sqs.Options)) (*sqs.ListQueuesOutput, error)
	GetQueueAttributes(context.Context, *sqs.GetQueueAttributesInput, ...func(*sqs.Options)) (*sqs.GetQueueAttributesOutput, error)
}

type snsAPI interface {
	ListTopics(context.Context, *sns.ListTopicsInput, ...func(*sns.Options)) (*sns.ListTopicsOutput, error)
	GetTopicAttributes(context.Context, *sns.GetTopicAttributesInput, ...func(*sns.Options)) (*sns.GetTopicAttributesOutput, error)
}

type efsAPI interface {
	DescribeFileSystems(context.Context, *efs.DescribeFileSystemsInput, ...func(*efs.Options)) (*efs.DescribeFileSystemsOutput, error)
}

type stsAPI interface {
	GetCallerIdentity(context.Context, *sts.GetCallerIdentityInput, ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error)
}

// clients is one region's view of the account.
type clients struct {
	kms     kmsAPI
	s3      s3API
	ec2     ec2API
	rds     rdsAPI
	dynamo  dynamoAPI
	secrets secretsAPI
	sqs     sqsAPI
	sns     snsAPI
	efs     efsAPI
	sts     stsAPI
}

// Collector implements inv.Collector for AWS.
type Collector struct {
	// ServiceTimeout bounds one service in one region; 0 means two minutes.
	ServiceTimeout time.Duration
	// Now is a test seam.
	Now     func() time.Time
	connect func(ctx context.Context, src inv.Source, creds inv.Credentials, region string) (clients, error)
	// connectEKS is separate from clients: EKS has no SDK module here, and a
	// source reads it only when its scope names "eks".
	connectEKS func(ctx context.Context, src inv.Source, creds inv.Credentials, region string) (eksAPI, error)
}

// New returns a collector that talks to AWS.
func New() *Collector { return &Collector{connect: connect} }

func (c *Collector) Provider() string { return inv.ProviderAWS }

func isLoopbackURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	if strings.EqualFold(u.Hostname(), "localhost") {
		return true
	}
	ip := net.ParseIP(u.Hostname())
	return ip != nil && ip.IsLoopback()
}

// httpClient guards every call. Loopback is reachable only for an endpoint the
// operator allowed: a source's listed endpoint_url, or the hub's own
// AWS_ENDPOINT_URL for the from-environment source.
func httpClient(src inv.Source) *http.Client {
	custom := src.EndpointURL
	if src.Scope.FromEnvironment {
		custom = os.Getenv("AWS_ENDPOINT_URL")
	}
	return egress.NewClient(egress.PolicyFromEnv(egress.Policy{
		AllowPrivate:  true,
		AllowLoopback: custom != "" && isLoopbackURL(custom),
		RequireHTTPS:  custom == "",
		Timeout:       requestTimeout,
	}))
}

// awsConfig builds a region's configuration. A tenant's source takes nothing
// from the hub's environment but, when it has no credential, the identity.
func awsConfig(ctx context.Context, src inv.Source, creds inv.Credentials, region string) (sdk.Config, error) {
	client := httpClient(src)
	if src.Scope.FromEnvironment {
		cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(region))
		if err != nil {
			return sdk.Config{}, fmt.Errorf("load aws config: %w", err)
		}
		cfg.HTTPClient = client
		return cfg, nil
	}
	cfg := sdk.Config{Region: region, HTTPClient: client, RetryMaxAttempts: 3}
	switch {
	case creds.AccessKeyID != "" && creds.SecretAccessKey != "":
		cfg.Credentials = credentials.NewStaticCredentialsProvider(creds.AccessKeyID, creds.SecretAccessKey, creds.SessionToken)
	case src.CredentialRef != "":
		return sdk.Config{}, &inv.ClassedError{Class: inv.ClassCredential,
			Err: errors.New("credential holds no access_key_id and secret_access_key")}
	case src.EndpointURL != "":
		return sdk.Config{}, &inv.ClassedError{Class: inv.ClassCredential,
			Err: errors.New("an ambient identity is never sent to a custom endpoint")}
	default:
		loaded, err := config.LoadDefaultConfig(ctx, config.WithRegion(region))
		if err != nil {
			return sdk.Config{}, fmt.Errorf("load ambient aws identity: %w", err)
		}
		cfg.Credentials = loaded.Credentials
	}
	if src.EndpointURL != "" {
		cfg.BaseEndpoint = sdk.String(strings.TrimRight(src.EndpointURL, "/"))
	}
	return cfg, nil
}

func connect(ctx context.Context, src inv.Source, creds inv.Credentials, region string) (clients, error) {
	cfg, err := awsConfig(ctx, src, creds, region)
	if err != nil {
		return clients{}, err
	}
	return clients{
		kms: kms.NewFromConfig(cfg),
		s3: s3.NewFromConfig(cfg, func(o *s3.Options) {
			// An emulator has no bucket subdomains.
			o.UsePathStyle = cfg.BaseEndpoint != nil
		}),
		ec2:     ec2.NewFromConfig(cfg),
		rds:     rds.NewFromConfig(cfg),
		dynamo:  dynamodb.NewFromConfig(cfg),
		secrets: secretsmanager.NewFromConfig(cfg),
		sqs:     sqs.NewFromConfig(cfg),
		sns:     sns.NewFromConfig(cfg),
		efs:     efs.NewFromConfig(cfg),
		sts:     sts.NewFromConfig(cfg),
	}, nil
}

// Identity is the account the credentials act in.
func (c *Collector) Identity(ctx context.Context, src inv.Source, creds inv.Credentials) (string, error) {
	if len(src.Scope.Regions) == 0 {
		return "", &inv.ClassedError{Class: inv.ClassInvalidSource, Err: errors.New("no region")}
	}
	ctx, cancel := context.WithTimeout(ctx, requestTimeout*2)
	defer cancel()
	cl, err := c.connect(ctx, src, creds, src.Scope.Regions[0])
	if err != nil {
		return "", err
	}
	out, err := cl.sts.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return "", &inv.ClassedError{Class: classify(err, inv.ClassIdentity), Err: err}
	}
	return sdk.ToString(out.Account), nil
}

// run accumulates one refresh.
type run struct {
	account string
	region  string
	result  inv.Result
	seen    map[string]bool // kind + native id
}

func (r *run) add(a inv.Asset) {
	key := a.Kind + "\x00" + a.NativeID
	if r.seen[key] {
		return
	}
	r.seen[key] = true
	if a.Account == "" {
		a.Account = r.account
	}
	if a.Region == "" {
		a.Region = r.region
	}
	r.result.Assets = append(r.result.Assets, a)
}

func (r *run) fail(service string, err error) {
	r.result.ServiceErrors = append(r.result.ServiceErrors, inv.ServiceError{
		Service: service, Region: r.region, Class: classify(err, inv.ClassInternal), Detail: err.Error(),
	})
}

var deniedCodes = []string{
	"AccessDenied", "AccessDeniedException", "AuthorizationError", "AuthorizationErrorException",
	"UnauthorizedOperation", "UnrecognizedClientException", "InvalidClientTokenId", "AuthFailure", "KMSAccessDeniedException",
}

func apiCode(err error) string {
	var api smithy.APIError
	if errors.As(err, &api) {
		return api.ErrorCode()
	}
	return ""
}

func denied(err error) bool { return slices.Contains(deniedCodes, apiCode(err)) }

func classify(err error, fallback string) string {
	var netErr net.Error
	switch {
	case denied(err):
		return inv.ClassAccessDenied
	case errors.Is(err, context.DeadlineExceeded):
		return inv.ClassTimeout
	case errors.Is(err, egress.ErrBlockedDestination):
		return inv.ClassUnreachable
	case errors.As(err, &netErr):
		if netErr.Timeout() {
			return inv.ClassTimeout
		}
		return inv.ClassUnreachable
	case apiCode(err) == "NotImplemented" || apiCode(err) == "UnknownOperationException":
		return inv.ClassNotSupported
	default:
		return fallback
	}
}

// Collect reads every wanted service in every region. A service that fails is
// reported and the others carry on.
func (c *Collector) Collect(ctx context.Context, src inv.Source, creds inv.Credentials) (inv.Result, error) {
	account, err := c.Identity(ctx, src, creds)
	if err != nil {
		return inv.Result{}, err
	}
	timeout := c.ServiceTimeout
	if timeout <= 0 {
		timeout = defaultServiceTimeout
	}
	now := time.Now
	if c.Now != nil {
		now = c.Now
	}
	r := &run{account: account, seen: map[string]bool{}}
	var defaultEncrypted []string
	ebsRead := false
	for _, region := range src.Scope.Regions {
		r.region = region
		cl, err := c.connect(ctx, src, creds, region)
		if err != nil {
			return inv.Result{}, err
		}
		keys := newKeyIndex(account, region)
		steps := []struct {
			service string
			read    func(context.Context) error
		}{
			// Keys come first: every other service resolves its references.
			{"kms", func(ctx context.Context) error { return r.keys(ctx, cl.kms, keys, now()) }},
			{"s3", func(ctx context.Context) error { return r.buckets(ctx, cl.s3, keys) }},
			{"ebs", func(ctx context.Context) error {
				on, err := r.volumes(ctx, cl.ec2, keys)
				if err == nil {
					ebsRead = true
					if on {
						defaultEncrypted = append(defaultEncrypted, region)
					}
				}
				return err
			}},
			{"rds", func(ctx context.Context) error { return r.databases(ctx, cl.rds, keys) }},
			{"dynamodb", func(ctx context.Context) error { return r.tables(ctx, cl.dynamo, keys) }},
			{"secretsmanager", func(ctx context.Context) error { return r.secrets(ctx, cl.secrets, keys) }},
			{"sqs", func(ctx context.Context) error { return r.queues(ctx, cl.sqs, keys) }},
			{"sns", func(ctx context.Context) error { return r.topics(ctx, cl.sns, keys) }},
			{"efs", func(ctx context.Context) error { return r.fileSystems(ctx, cl.efs, keys) }},
		}
		for _, step := range steps {
			if !src.Scope.Wants(step.service) {
				continue
			}
			sctx, cancel := context.WithTimeout(ctx, timeout)
			if err := step.read(sctx); err != nil {
				r.fail(step.service, err)
			}
			cancel()
		}
		// Opt-in: a source created before EKS was read has no eks:ListClusters
		// permission, and a refused call would make every run partial.
		if slices.Contains(src.Scope.Services, "eks") {
			sctx, cancel := context.WithTimeout(ctx, timeout)
			if err := r.readEKS(sctx, c, src, creds, keys); err != nil {
				r.fail("eks", err)
			}
			cancel()
		}
	}
	if ebsRead {
		r.result.Facts = inv.Attributes{"ebs_encrypts_by_default": slices.Clip(append([]string{}, defaultEncrypted...))}
	}
	return r.result, nil
}

func (r *run) readEKS(ctx context.Context, c *Collector, src inv.Source, creds inv.Credentials, keys *keyIndex) error {
	connect := c.connectEKS
	if connect == nil {
		connect = connectEKS
	}
	api, err := connect(ctx, src, creds, r.region)
	if err != nil {
		return err
	}
	return r.clusters(ctx, api, keys)
}

func (c *Collector) nowFunc() func() time.Time {
	if c.Now != nil {
		return c.Now
	}
	return time.Now
}

var errTooManyPages = errors.New("more pages than the collector reads")

// pages drives a token-paged listing.
func pages(next func(token *string) (*string, error)) error {
	var token *string
	for range maxPages {
		t, err := next(token)
		if err != nil {
			return err
		}
		if t == nil || *t == "" || (token != nil && *t == *token) {
			return nil
		}
		token = t
	}
	return errTooManyPages
}
