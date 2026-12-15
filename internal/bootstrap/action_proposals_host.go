// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"kryptkeeper/internal/cryptoact"
	"kryptkeeper/internal/cryptoinventory"
	"kryptkeeper/internal/logging"
)

// Proposals of the 1.9 host and credential types (W47). They share the routes
// and the plan, hash and approval rules of the 1.8 types, but name a managed
// target or a stored credential instead of an inventory asset, and are gated
// by HostGate instead of the gate of a crypto source.

func (t actionTarget) auditID() string {
	if t.host {
		return t.resourceID
	}
	return t.asset.ID
}

// resolveHostTarget finds the target or credential inside the caller's tenant.
// A resource of another tenant is indistinguishable from an unknown one.
func (d *ActionProposalDeps) resolveHostTarget(ctx context.Context, scope cryptoinventory.Scope, id, actionType string) (actionTarget, *actionProposalError) {
	id = strings.TrimSpace(id)
	if id == "" || len(id) > 200 {
		return actionTarget{}, apErr(http.StatusBadRequest, "bad_request", "resource_id is required")
	}
	if d.Hosts == nil || d.Hosts.Resources == nil {
		return actionTarget{}, apUnavailable()
	}
	t := actionTarget{tenant: actionTenant(scope.Tenant), resourceID: id, sourceID: id, host: true}
	if _, err := d.Hosts.Resources.Lookup(ctx, t.tenant, hostActionKinds[actionType], id); err != nil {
		if errors.Is(err, errHostNotFound) {
			return t, apErr(http.StatusNotFound, "not_found", "resource not found")
		}
		logging.Warnf("action proposals: host lookup failed: %T", err)
		return t, apUnavailable()
	}
	return t, nil
}

// hostPlanStub is the part of a plan the gate reads, before any plan exists.
func hostPlanStub(t actionTarget, actionType string) cryptoact.Plan {
	return cryptoact.Plan{ActionType: actionType, Resource: cryptoact.Resource{SourceID: t.sourceID, Kind: hostActionKinds[actionType], ID: t.resourceID}}
}

// hostGate answers not_enabled, blocked or busy for a host or credential.
func (d *ActionProposalDeps) hostGate(ctx context.Context, t actionTarget, actionType string, caps bool) *actionProposalError {
	err := d.Hosts.Check(ctx, t.tenant, hostPlanStub(t, actionType), d.now(), caps)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, errHostNotFound):
		return apErr(http.StatusNotFound, "not_found", "resource not found")
	case errors.Is(err, errHostBlocked):
		return apErr(http.StatusConflict, "blocked", "the target is Blocked; clear the block before acting on it")
	case errors.Is(err, errHostBusy):
		return capRefusal(capOnePerRes, 1, "this resource, or one it overlaps, already has an open proposal or an active run")
	case errors.Is(err, errActingCapReached):
		lim, _ := LoadActionLimits(ctx, d.Config) // an error reads as the defaults, as at the cap check
		return capRefusal(capRunsPerDay, lim.MaxRunsPerDay, "this resource has had too many runs in the last 24 hours")
	case errors.Is(err, errActingNotEnabled):
		missing := strings.TrimPrefix(err.Error(), errActingNotEnabled.Error()+": ")
		return apErr(http.StatusConflict, "not_enabled", "not_enabled ("+missing+")")
	case errors.Is(err, errHostNotAvailable), errors.Is(err, errHostKind):
		return apUnavailable()
	}
	logging.Warnf("action proposals: host gate: %T", err)
	return apUnavailable()
}

// checkHostCaps is checkCaps for a host or credential: at most hostOpenPerTenant
// open proposals of these types in the tenant, none already open on the same
// resource, and the run cap and busy rules of the gate. The caller holds
// actionProposeMu.
func (d *ActionProposalDeps) checkHostCaps(ctx context.Context, t actionTarget, actionType string) *actionProposalError {
	pending, err := d.Pending.List(ctx, "pending")
	if err != nil {
		logging.Warnf("action proposals: pending list failed: %T", err)
		return apUnavailable()
	}
	open, same := 0, false
	for _, p := range pending {
		if !hostActingType(p.ActionType) || actionTenant(p.Tenant) != t.tenant {
			continue
		}
		open++
		if ap, perr := parseActingParams(p.Params); perr == nil && ap.Plan.Resource.ID == t.resourceID {
			same = true
		}
	}
	if open >= hostOpenPerTenant {
		return capRefusal(capOpenPerSource, hostOpenPerTenant, "this tenant has too many open host and credential proposals; approve or reject some first")
	}
	if same {
		return capRefusal(capOnePerRes, 1, "this resource already has an open proposal or an active run")
	}
	return d.hostGate(ctx, t, actionType, true)
}

// auditSafeRef is a caller-named id as the audit log may record it. A refused
// request names an id the hub never stored, so it is attacker text: a newline
// or a control character in it would forge a line in a forwarded log, and a
// long one would bloat every row. Anything outside the characters real ids
// use is recorded as "invalid".
func auditSafeRef(ref string) string {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return ""
	}
	if len(ref) > 200 {
		return "invalid"
	}
	for _, r := range ref {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', strings.ContainsRune("._:@/=+-", r):
		default:
			return "invalid"
		}
	}
	return ref
}
