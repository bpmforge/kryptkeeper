// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/s3"

	"kryptkeeper/internal/bootstrap"
	"kryptkeeper/internal/cryptoact"
	actaws "kryptkeeper/internal/cryptoact/aws"
	inv "kryptkeeper/internal/cryptoinventory"
	"kryptkeeper/internal/egress"
)

// Provider client factories for the action executors (W46-10). Each resolves
// the credential for one call through bootstrap.ActionCredentials (the write
// credential through ResolveWriteCredential, so the kill switch, tenant and
// source switches and the D-380 rules apply on every call; the read credential
// the way the collectors resolve it), builds the one client it needs over the
// hub's egress-guarded HTTP client, and keeps nothing.
//
// Credential handling: the decrypted bytes are zeroed as soon as they are
// parsed. The parsed strings cannot be overwritten; the AWS SDK and the token
// closures hold them for the life of the one client, which is dropped when the
// call returns.

var (
	errActProvider    = errors.New("the source belongs to another provider")
	errActNoCred      = errors.New("the credential holds no usable secret for this provider")
	errActNoAWSRegion = errors.New("the source names no region")
)

// actClients builds the factories over one credential resolver.
type actClients struct {
	creds *bootstrap.ActionCredentials
	hc    func(src inv.Source) *http.Client // test seam

	// targets supplies the operator's chosen bucket keys; nil refuses them.
	targets actTargetLoader
	// Test seams for the Azure login host and the Google endpoints; empty
	// means the public ones.
	azureLoginBase, gcpTokenURL, gcpKMSBase, gcpStorageBase string
}

func (c *actClients) httpClient(src inv.Source) *http.Client {
	if c.hc != nil {
		return c.hc(src)
	}
	custom := src.EndpointURL
	return egress.NewClient(egress.PolicyFromEnv(egress.Policy{
		AllowPrivate:  true,
		AllowLoopback: custom != "" && isLoopbackURL(custom),
		RequireHTTPS:  custom == "",
		Timeout:       30 * time.Second,
	}))
}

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

// providerOf is the router's lookup.
func (c *actClients) providerOf(ctx context.Context, tenant, sourceID string) (string, error) {
	src, err := c.creds.Source(ctx, tenant, sourceID)
	if err != nil {
		return "", err
	}
	return src.Provider, nil
}

// ---- AWS ----

var awsAccountRe = regexp.MustCompile(`^\d{12}$`)

func (c *actClients) awsConfig(src inv.Source, cr inv.Credentials, region string) (sdk.Config, string, error) {
	if src.Provider != inv.ProviderAWS {
		return sdk.Config{}, "", errActProvider
	}
	if cr.AccessKeyID == "" || cr.SecretAccessKey == "" {
		return sdk.Config{}, "", errActNoCred // an ambient identity is never used for actions
	}
	if region == "" && len(src.Scope.Regions) > 0 {
		region = src.Scope.Regions[0]
	}
	if region == "" {
		return sdk.Config{}, "", errActNoAWSRegion
	}
	cfg := sdk.Config{
		Region:           region,
		HTTPClient:       c.httpClient(src),
		RetryMaxAttempts: 1, // the executor retries a throttle itself, with backoff
		Credentials:      credentials.NewStaticCredentialsProvider(cr.AccessKeyID, cr.SecretAccessKey, cr.SessionToken),
	}
	if src.EndpointURL != "" {
		cfg.BaseEndpoint = sdk.String(strings.TrimRight(src.EndpointURL, "/"))
	}
	owner := ""
	if awsAccountRe.MatchString(src.CloudIdentity) {
		owner = src.CloudIdentity
	}
	return cfg, owner, nil
}

func (c *actClients) awsFactories() actaws.Factories {
	return actaws.Factories{
		Write: func(ctx context.Context, t actaws.Target) (actaws.WriteClient, error) {
			src, cr, err := c.creds.WriteCreds(ctx, t.Tenant, t.SourceID)
			if err != nil {
				return nil, err
			}
			cfg, owner, err := c.awsConfig(src, cr, t.Region)
			if err != nil {
				return nil, err
			}
			return actaws.NewSDKWriter(kms.NewFromConfig(cfg), s3.NewFromConfig(cfg), owner), nil
		},
		Read: func(ctx context.Context, t actaws.Target) (actaws.Reader, error) {
			src, cr, err := c.creds.Read(ctx, t.Tenant, t.SourceID)
			if err != nil {
				return nil, err
			}
			cfg, _, err := c.awsConfig(src, cr, t.Region)
			if err != nil {
				return nil, err
			}
			return actaws.NewSDKReader(kms.NewFromConfig(cfg), s3.NewFromConfig(cfg)), nil
		},
	}
}

// registerProviders builds one registry per provider and the routed registry
// the approval queue and worker use. AWS, Azure and Google are registered; a
// source of any other provider answers "unknown action type". The Azure and
// Google executors are Preview (D-380); see providerRouter.PreviewFor.
func (c *actClients) registerProviders() (*cryptoact.Registry, error) {
	by := map[string]*cryptoact.Registry{}

	awsReg := cryptoact.NewRegistry()
	// DefaultKeyARN is left unset: the key an S3 default points at comes from
	// the key suggestion (W46-04), which is not wired here. crypto.default_encryption.set
	// on AWS therefore refuses to plan until it is. RotationPeriodDays nil means 365.
	if err := actaws.Register(awsReg, c.awsFactories(), c.awsPolicy()); err != nil {
		return nil, err
	}
	by[inv.ProviderAWS] = awsReg

	azReg := cryptoact.NewRegistry()
	if err := c.registerAzure(azReg); err != nil {
		return nil, err
	}
	by[inv.ProviderAzure] = azReg

	gcpReg := cryptoact.NewRegistry()
	if err := c.registerGCP(gcpReg); err != nil {
		return nil, err
	}
	by[inv.ProviderGCP] = gcpReg

	return buildRoutedRegistry(by, c.providerOf)
}

// awsPolicy supplies the operator's per-source rotation period and default key
// (actions.source_targets); unset means the AWS default period and no key.
func (c *actClients) awsPolicy() actaws.Policy {
	return actaws.Policy{
		RotationPeriodDays: func(ctx context.Context, tenant, sourceID string) (int, error) {
			t, err := c.creds.LoadActionTargets(ctx, tenant, sourceID)
			if err != nil {
				return 0, err
			}
			if t.RotationPeriodDays == 0 {
				return 365, nil
			}
			return t.RotationPeriodDays, nil
		},
		DefaultKeyARN: func(ctx context.Context, tenant, sourceID, _ string) (string, error) {
			t, err := c.creds.LoadActionTargets(ctx, tenant, sourceID)
			if err != nil {
				return "", err
			}
			return t.KeyRef, nil
		},
	}
}
