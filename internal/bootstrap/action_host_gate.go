// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"kryptkeeper/internal/cryptoact"
	"kryptkeeper/internal/logging"
)

// W47 (D-379, D-384, D-385, D-341): the 1.9 acting types act on a managed
// Linux host (access.stepdown.apply) or on a credential Kryptkeeper stores
// (access.credential.rotate, access.credential.retire). They have no crypto
// source and no write credential: the gate of a source (source switch, write
// credential) does not apply, and the gate below replaces it. A rotation or
// step-down resource passes only when the kill switch is off, the tenant has
// switched actions on, the resource exists in the tenant, nothing it touches
// is Blocked, the resource's daily run cap has room and no other run holds the
// resource or one it overlaps. Every read that fails refuses: acting fails
// closed.

// The 1.9 acting types. The string values equal stepdown.TypeApply,
// stepdown.TypeRetire and credrotate.ActionType (a test pins that).
const (
	ActionStepdownApply    = "access.stepdown.apply"
	ActionCredentialRetire = "access.credential.retire"
	ActionCredentialRotate = "access.credential.rotate"

	// hostOpenPerTenant is the open-proposal cap of the host and credential
	// types (W46-00 Part 2: at most 10 rotation proposals are open per tenant).
	hostOpenPerTenant = 10
)

// Resource kinds the plans of the three types carry.
const (
	hostKindLinuxHost  = "linux_host"
	hostKindCredential = "credential"
	hostKindOutbound   = "outbound_credential"
)

// hostActionKinds maps each host or credential acting type to the resource kind
// its plan must carry.
var hostActionKinds = map[string]string{
	ActionStepdownApply:    hostKindLinuxHost,
	ActionCredentialRetire: hostKindCredential,
	ActionCredentialRotate: hostKindOutbound,
}

// hostActingType reports whether t acts on a host or a stored credential, and
// so is gated by HostGate instead of the gate of a crypto source.
func hostActingType(t string) bool {
	_, ok := hostActionKinds[t]
	return ok
}

// Refusals of the host gate. Messages carry no plan value.
var (
	errHostNotAvailable = errors.New("host and credential actions are not configured on this hub")
	errHostNotFound     = errors.New("the host or credential was not found")
	errHostBlocked      = errors.New("the target is Blocked; clear the block first")
	errHostBusy         = errors.New("another run or proposal already holds this resource")
	errHostKind         = errors.New("the plan names a resource kind this action does not act on")
)

// HostResource is what the gate learns about one host or credential.
type HostResource struct {
	// Blocked is true when the host, or any host that uses the credential, is Blocked.
	Blocked bool
	// Related lists other resource ids an active run on which overlaps this
	// one: the credential a host logs in with, the hosts that use a credential.
	Related []string
}

// HostResources looks a host or a credential up inside one tenant. A resource
// of another tenant is not found.
type HostResources interface {
	Lookup(ctx context.Context, tenant, kind, id string) (HostResource, error)
}

// ManagedHostResources reads the managed target and outbound credential
// stores. Tenants are compared as the stores keep them (the default tenant is
// ” or "default").
type ManagedHostResources struct {
	Targets ManagedTargetStore
	Creds   OutboundCredentialStore
}

// NewManagedHostResourcesFromEnv builds the lookup over the hub's stores. It
// returns nil when either store is not configured.
func NewManagedHostResourcesFromEnv() *ManagedHostResources {
	targets, creds := newManagedTargetStoreFromEnv(), newOutboundCredentialStoreFromEnv()
	if targets == nil || creds == nil {
		return nil
	}
	return &ManagedHostResources{Targets: targets, Creds: creds}
}

func (m *ManagedHostResources) blockedSet(ctx context.Context) (map[string]bool, error) {
	ss, ok := m.Targets.(targetStateStore)
	if !ok {
		return nil, errHostNotAvailable
	}
	states, err := ss.TargetStates(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]bool, len(states))
	for id, st := range states {
		out[id] = st.BlockedKind != ""
	}
	return out, nil
}

// Lookup implements HostResources.
func (m *ManagedHostResources) Lookup(ctx context.Context, tenant, kind, id string) (HostResource, error) {
	if m == nil || m.Targets == nil || m.Creds == nil {
		return HostResource{}, errHostNotAvailable
	}
	tenant = normalizeTenant(tenant)
	blocked, err := m.blockedSet(ctx)
	if err != nil {
		return HostResource{}, err
	}
	switch kind {
	case hostKindLinuxHost:
		t, err := m.Targets.Get(ctx, id)
		if errors.Is(err, errManagedTargetNotFound) || (err == nil && normalizeTenant(t.Tenant) != tenant) {
			return HostResource{}, errHostNotFound
		}
		if err != nil {
			return HostResource{}, err
		}
		res := HostResource{Blocked: blocked[id]}
		if t.CredentialRef != "" {
			res.Related = []string{t.CredentialRef}
		}
		return res, nil
	case hostKindCredential, hostKindOutbound:
		meta, err := m.Creds.Get(ctx, id)
		if errors.Is(err, errOutboundCredentialNotFound) || (err == nil && normalizeTenant(meta.Tenant) != tenant) {
			return HostResource{}, errHostNotFound
		}
		if err != nil {
			return HostResource{}, err
		}
		list, err := m.Targets.List(ctx)
		if err != nil {
			return HostResource{}, err
		}
		var res HostResource
		for _, t := range list {
			if t.CredentialRef == id && normalizeTenant(t.Tenant) == tenant {
				res.Related = append(res.Related, t.ID)
				res.Blocked = res.Blocked || blocked[t.ID]
			}
		}
		return res, nil
	}
	return HostResource{}, errHostKind
}

// HostGate is the approve-time and propose-time gate of the three types.
type HostGate struct {
	Settings  *ActionSettingsStore
	Resources HostResources
	// Config supplies the D-384 limits; nil means the defaults.
	Config ConfigStore
}

// Check refuses unless the plan's resource may be acted on now. caps adds the
// daily run cap and the one-run-per-resource rule, which approve and propose
// enforce; the undo route checks the rest only.
func (g *HostGate) Check(ctx context.Context, tenant string, plan cryptoact.Plan, now time.Time, caps bool) error {
	if ActionsKilled() {
		return fmt.Errorf("%w: %s", errActingNotEnabled, ActionKillSwitch)
	}
	if g == nil || g.Settings == nil || g.Resources == nil {
		return errHostNotAvailable
	}
	if want, ok := hostActionKinds[plan.ActionType]; !ok || plan.Resource.Kind != want {
		return errHostKind
	}
	on, err := g.Settings.TenantEnabled(ctx, tenant)
	if err != nil {
		logging.Warnf("host action gate: tenant switch unreadable: %v", err)
		return fmt.Errorf("%w: gate unreadable", errActingNotEnabled)
	}
	if !on {
		return fmt.Errorf("%w: %s", errActingNotEnabled, ActionTenantOff)
	}
	res, err := g.Resources.Lookup(ctx, tenant, plan.Resource.Kind, plan.Resource.ID)
	switch {
	case errors.Is(err, errHostNotFound):
		return errHostNotFound
	case err != nil:
		logging.Warnf("host action gate: lookup failed: %T", err)
		return fmt.Errorf("%w: resource unreadable", errActingNotEnabled)
	}
	if res.Blocked {
		return errHostBlocked
	}
	if !caps {
		return nil
	}
	lim, lerr := LoadActionLimits(ctx, g.Config)
	if lerr != nil {
		logging.Warnf("host action gate: limits unreadable, defaults apply: %v", lerr)
	}
	runs, _, err := g.Settings.runCounts(ctx, tenant, plan.Resource.SourceID, "", now.Add(-24*time.Hour))
	if err != nil {
		logging.Warnf("host action gate: run count failed: %v", err)
		return fmt.Errorf("%w: run count unreadable", errActingCapReached)
	}
	if runs >= lim.MaxRunsPerDay {
		return fmt.Errorf("%w (limit %d)", errActingCapReached, lim.MaxRunsPerDay)
	}
	busy, err := g.Settings.activeRunOn(ctx, tenant, append([]string{plan.Resource.ID}, res.Related...))
	if err != nil {
		logging.Warnf("host action gate: active run lookup failed: %v", err)
		return fmt.Errorf("%w: run lookup unreadable", errActingNotEnabled)
	}
	if busy {
		return errHostBusy
	}
	return nil
}

// activeRunOn reports whether an active run of the tenant holds any of the
// resource ids, whatever its kind: a credential rotation and a step-down of a
// host that uses that credential must not overlap, and the credential's
// retire and rotate share one id.
func (s *ActionSettingsStore) activeRunOn(ctx context.Context, tenant string, ids []string) (bool, error) {
	t := actionTenant(tenant)
	for _, id := range ids {
		if strings.TrimSpace(id) == "" {
			continue
		}
		var n int
		err := s.db.QueryRowContext(ctx, s.q(`SELECT COUNT(*) FROM action_runs WHERE `+actionTenantClause+` AND resource_id = ?
			AND state IN ('approved', 'running', 'verifying', 'rolling_back')`), t, t, id).Scan(&n)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return false, err
		}
		if n > 0 {
			return true, nil
		}
	}
	return false, nil
}
