// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"sync"
	"time"

	"kryptkeeper/internal/cryptoact"
	actazure "kryptkeeper/internal/cryptoact/azure"
	actgcp "kryptkeeper/internal/cryptoact/gcp"
	inv "kryptkeeper/internal/cryptoinventory"
	azinv "kryptkeeper/internal/cryptoinventory/azure"
	gcpinv "kryptkeeper/internal/cryptoinventory/gcp"
)

// Azure and Google client factories (W46-10). Like AWS, the write credential
// comes only through ActionCredentials.WriteCreds (ResolveWriteCredential: kill
// switch, tenant and source switches, D-380 rules) and the read credential the
// way the collectors resolve it. A short-lived bearer token is minted from the
// stored credential with the collectors' own login code, over the egress-guarded
// client; the token is fetched once per client and the client is dropped when
// the call returns. Both executors are Preview.

// actTargets is what an operator chose for a source: the Cloud KMS key to make
// the default of each bucket, and the rotation period. It mirrors the planned
// bootstrap.LoadActionTargets; until that exists the loader is nil and a
// bucket default refuses to plan (no key chosen).
type actTargets struct {
	BucketKeys         map[string]string // bucket name -> full Cloud KMS key name
	RotationPeriodDays int               // 0 means the executor default
}

// actTargetLoader returns the chosen targets of one source.
type actTargetLoader func(ctx context.Context, tenant, sourceID string) (actTargets, error)

var errActNoTarget = errors.New("no target key was chosen for the resource")

// tokenCache fetches a token once and reuses it for the life of one client.
type tokenCache struct {
	mu    sync.Mutex
	mint  func(ctx context.Context) (string, error)
	tok   string
	until time.Time
}

func (t *tokenCache) get(ctx context.Context) (string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.tok != "" && time.Now().Before(t.until) {
		return t.tok, nil
	}
	tok, err := t.mint(ctx)
	if err != nil {
		return "", err
	}
	t.tok, t.until = tok, time.Now().Add(45*time.Minute)
	return tok, nil
}

// azureTokenSource logs in with the stored client secret for the Key Vault
// audience, or uses a stored vault token when no login is stored. The secret
// strings are held by the closure until release drops them.
func (c *actClients) azureTokenSource(src inv.Source, cr inv.Credentials) (actazure.TokenSource, func(), error) {
	if src.Provider != inv.ProviderAzure {
		return nil, nil, errActProvider
	}
	hasLogin := cr.TenantID != "" && cr.ClientID != "" && cr.ClientSecret != ""
	if !hasLogin && cr.Token == "" {
		return nil, nil, errActNoCred
	}
	hc := c.httpClient(src)
	tc := &tokenCache{mint: func(ctx context.Context) (string, error) {
		if !hasLogin {
			return cr.Token, nil
		}
		return azinv.MintToken(ctx, hc, c.azureLoginBase, cr, azinv.VaultScope)
	}}
	release := func() { cr = inv.Credentials{} }
	return tc.get, release, nil
}

// gcpTokenSource signs a service-account assertion for cloud-platform (which
// covers Cloud KMS and Cloud Storage) or uses a stored access token.
func (c *actClients) gcpTokenSource(src inv.Source, cr inv.Credentials) (actgcp.TokenSource, func(), error) {
	if src.Provider != inv.ProviderGCP {
		return nil, nil, errActProvider
	}
	if cr.ServiceAccountJSON == "" && cr.Token == "" {
		return nil, nil, errActNoCred
	}
	hc := c.httpClient(src)
	tc := &tokenCache{mint: func(ctx context.Context) (string, error) {
		if cr.ServiceAccountJSON == "" {
			return cr.Token, nil
		}
		return gcpinv.MintToken(ctx, hc, c.gcpTokenURL, cr.ServiceAccountJSON, gcpinv.CloudPlatformScope, time.Now())
	}}
	release := func() { cr = inv.Credentials{} }
	return tc.get, release, nil
}

func (c *actClients) azureWriter(ctx context.Context, tenant, sourceID string) (actazure.WriteClient, func(), error) {
	src, cr, err := c.creds.WriteCreds(ctx, tenant, sourceID)
	if err != nil {
		return nil, nil, err
	}
	ts, release, err := c.azureTokenSource(src, cr)
	if err != nil {
		return nil, nil, err
	}
	return actazure.NewWriter(c.httpClient(src), ts), release, nil
}

func (c *actClients) azureReader(ctx context.Context, tenant, sourceID string) (actazure.Reader, error) {
	src, cr, err := c.creds.Read(ctx, tenant, sourceID)
	if err != nil {
		return nil, err
	}
	ts, _, err := c.azureTokenSource(src, cr)
	if err != nil {
		return nil, err
	}
	return actazure.NewReadClient(c.httpClient(src), ts), nil
}

func (c *actClients) registerAzure(reg *cryptoact.Registry) error {
	return actazure.Register(reg, c.azureWriter, c.azureReader, actazure.Options{})
}

func (c *actClients) gcpWriter(ctx context.Context, tenant, sourceID string) (*actgcp.Writer, func(), error) {
	src, cr, err := c.creds.WriteCreds(ctx, tenant, sourceID)
	if err != nil {
		return nil, nil, err
	}
	ts, release, err := c.gcpTokenSource(src, cr)
	if err != nil {
		return nil, nil, err
	}
	return actgcp.NewWriter(c.httpClient(src), ts, c.gcpKMSBase, c.gcpStorageBase), release, nil
}

func (c *actClients) gcpReader(ctx context.Context, tenant, sourceID string) (*actgcp.ReadClient, error) {
	src, cr, err := c.creds.Read(ctx, tenant, sourceID)
	if err != nil {
		return nil, err
	}
	ts, _, err := c.gcpTokenSource(src, cr)
	if err != nil {
		return nil, err
	}
	return actgcp.NewReadClient(c.httpClient(src), ts, c.gcpKMSBase, c.gcpStorageBase), nil
}

// bucketKey is the chosen default key of one bucket.
func (c *actClients) bucketKey(ctx context.Context, req cryptoact.PlanRequest) (string, error) {
	if c.targets != nil {
		t, err := c.targets(ctx, req.Tenant, req.SourceID)
		if err != nil {
			return "", err
		}
		if k := t.BucketKeys[req.ResourceID]; k != "" {
			return k, nil
		}
		return "", errActNoTarget
	}
	// The operator's per-source choice (actions.source_targets): one default
	// key for every bucket of the source.
	t, err := c.creds.LoadActionTargets(ctx, req.Tenant, req.SourceID)
	if err != nil {
		return "", err
	}
	if t.KeyRef != "" {
		return t.KeyRef, nil
	}
	return "", errActNoTarget
}

func (c *actClients) registerGCP(reg *cryptoact.Registry) error {
	err := actgcp.RegisterKMS(reg,
		func(ctx context.Context, tenant, sourceID string) (actgcp.KMSWriteClient, func(), error) {
			return c.gcpWriter(ctx, tenant, sourceID)
		},
		func(ctx context.Context, tenant, sourceID string) (actgcp.KMSReader, error) {
			return c.gcpReader(ctx, tenant, sourceID)
		}, actgcp.RotationOptions{})
	if err != nil {
		return err
	}
	return actgcp.RegisterBucket(reg,
		func(ctx context.Context, tenant, sourceID string) (actgcp.BucketWriteClient, func(), error) {
			return c.gcpWriter(ctx, tenant, sourceID)
		},
		func(ctx context.Context, tenant, sourceID string) (actgcp.BucketReader, error) {
			return c.gcpReader(ctx, tenant, sourceID)
		}, actgcp.BucketOptions{KeyFor: c.bucketKey})
}
