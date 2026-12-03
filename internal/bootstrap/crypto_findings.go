// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"sort"
	"time"

	"kryptkeeper/internal/cryptoinventory"
	"kryptkeeper/internal/cryptopolicy"
	"kryptkeeper/internal/logging"
)

// W41-07 (D-338): findings on crypto assets. They are a pure function of the
// stored facts, so one clears the moment the fact that raised it changes; the
// identity store only remembers when each was first seen.

// CryptoFinding is a finding as the API shows it.
type CryptoFinding struct {
	cryptoinventory.Finding
	Tenant string `json:"tenant"`
	// TargetType is "credential" for an account finding (W43-11, asset_id is
	// then the credential id); empty means a crypto asset.
	TargetType string `json:"target_type,omitempty"`
	FirstSeen  string `json:"first_seen,omitempty"`
	// Suppressed is true while an accepted-risk exception covers the finding.
	Suppressed  bool   `json:"suppressed"`
	ExceptionID string `json:"exception_id,omitempty"`
}

type cryptoSettingsCache struct {
	svc *CryptoInventoryService
	by  map[string]cryptopolicy.Settings
}

func (c *cryptoSettingsCache) get(ctx context.Context, tenant string) cryptopolicy.Settings {
	if s, ok := c.by[tenant]; ok {
		return s
	}
	s, err := c.svc.Store.Policy(ctx, tenant)
	if err != nil {
		logging.Warnf("crypto policy of a tenant unreadable, defaults apply: %v", err)
		s = cryptopolicy.DefaultSettings()
	}
	c.by[tenant] = s
	return s
}

// evaluateAll raises the findings of every active asset in scope.
func (s *CryptoInventoryService) evaluateAll(ctx context.Context, scope cryptoinventory.Scope, now time.Time) ([]CryptoFinding, error) {
	assets, err := s.Store.List(ctx, cryptoinventory.Filter{Scope: scope})
	if err != nil {
		return nil, err
	}
	relations, err := s.Store.Relations(ctx, scope, "")
	if err != nil {
		return nil, err
	}
	protected := cryptoinventory.ProtectedCounts(assets, relations)
	// A swap is judged against the volumes of its own host source.
	hostEnc := cryptoinventory.HostEncryptedSources(assets)
	settings := &cryptoSettingsCache{svc: s, by: map[string]cryptopolicy.Settings{}}
	var out []CryptoFinding
	for _, a := range assets {
		ctxEval := cryptoinventory.EvalContext{Now: now, Settings: settings.get(ctx, a.Tenant), Protected: protected, HostEncrypted: hostEnc}
		for _, f := range cryptoinventory.Evaluate(a, ctxEval) {
			out = append(out, CryptoFinding{Finding: f, Tenant: a.Tenant})
		}
	}
	return append(out, s.accountFindings(ctx, scope, now)...), nil
}

// findingTargetType is the exception and identity target type of a finding.
func (f CryptoFinding) findingTargetType() string {
	if f.TargetType != "" {
		return f.TargetType
	}
	return cryptoinventory.TargetType
}

// Findings returns the findings in scope with first-seen dates and exception
// state, most severe first.
func (s *CryptoInventoryService) Findings(ctx context.Context, scope cryptoinventory.Scope, now time.Time) ([]CryptoFinding, error) {
	found, err := s.evaluateAll(ctx, scope, now)
	if err != nil {
		return nil, err
	}
	var covered map[string]FindingException
	if s.exceptions != nil {
		active, err := s.exceptions.ListActive(ctx, now)
		if err != nil {
			logging.Warnf("crypto findings: exceptions unavailable, none applied: %v", err)
		}
		covered = make(map[string]FindingException, len(active))
		for _, e := range active {
			if e.TargetType == FindingExceptionTargetCryptoAsset || e.TargetType == FindingExceptionTargetCredential {
				covered[findingExceptionKey(e.TargetType, e.TargetID, e.FindingCode)] = e
			}
		}
	}
	first := map[string]FindingIdentity{}
	if s.identities != nil && len(found) > 0 {
		ids := make([]string, len(found))
		for i, f := range found {
			ids[i] = FindingIdentityID(cryptoTenantStamp(f.Tenant), f.findingTargetType(), f.AssetID, f.Code)
		}
		if bulk, ok := s.identities.(findingIdentityBulk); ok {
			if first, err = bulk.GetMany(ctx, ids); err != nil {
				logging.Warnf("crypto findings: first-seen dates unavailable: %v", err)
				first = map[string]FindingIdentity{}
			}
		}
	}
	for i := range found {
		f := &found[i]
		if e, ok := covered[findingExceptionKey(f.findingTargetType(), f.AssetID, f.Code)]; ok {
			f.Suppressed, f.ExceptionID = true, e.ID
		}
		f.FirstSeen = first[FindingIdentityID(cryptoTenantStamp(f.Tenant), f.findingTargetType(), f.AssetID, f.Code)].FirstSeen
	}
	rank := map[string]int{cryptoinventory.SeverityCritical: 0, cryptoinventory.SeverityHigh: 1, cryptoinventory.SeverityMedium: 2,
		cryptoinventory.SeverityLow: 3, cryptoinventory.SeverityInfo: 4}
	sort.SliceStable(found, func(i, j int) bool {
		if rank[found[i].Severity] != rank[found[j].Severity] {
			return rank[found[i].Severity] < rank[found[j].Severity]
		}
		if found[i].Code != found[j].Code {
			return found[i].Code < found[j].Code
		}
		return found[i].AssetID < found[j].AssetID
	})
	return found, nil
}

// cryptoTenantStamp is the tenant of a finding identity: the default tenant is
// "", as in every other finding the hub keeps.
func cryptoTenantStamp(tenant string) string { return cryptoTenant(tenant) }

// observeFindings records the identities of a source's tenant after a refresh.
func (s *CryptoInventoryService) observeFindings(ctx context.Context, src cryptoinventory.Source) {
	if s.identities == nil {
		return
	}
	found, err := s.evaluateAll(ctx, cryptoinventory.Scope{Tenant: src.Tenant}, time.Now())
	if err != nil {
		logging.Warnf("crypto findings not recorded: %v", err)
		return
	}
	keys := make([]FindingKey, 0, len(found))
	for _, f := range found {
		keys = append(keys, FindingKey{Tenant: cryptoTenantStamp(f.Tenant), TargetType: f.findingTargetType(), TargetID: f.AssetID, Code: f.Code})
	}
	observeFindingIdentities(ctx, s.identities, keys)
}
