// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package credrotate

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"kryptkeeper/internal/credversions"
	"kryptkeeper/internal/cryptoact"
)

// Scheduled rotation (W47-06, D-341, D-384, D-385). The scheduler never
// rotates anything. When a stored credential is older than its policy it
// proposes a rotation to the approval queue as kryptkeeper-system, one
// proposal per credential, each its own approval; there is no approve-all. At
// most MaxOpenPerTenant rotation proposals are open in a tenant. A credential
// the scheduler leaves alone is reported with the reason, so the console can
// show why.

// MaxOpenPerTenant is the cap on open rotation proposals in one tenant.
const MaxOpenPerTenant = 10

// SystemProposer is the principal of Kryptkeeper's own proposals. It holds no
// approver role.
const SystemProposer = "kryptkeeper-system"

// Skip says why a credential got no proposal.
type Skip string

const (
	SkipKillSwitch       Skip = "kill_switch"
	SkipActionsDisabled  Skip = "actions_disabled" // the tenant has not enabled actions (D-379)
	SkipGateUnreadable   Skip = "gate_unreadable"
	SkipNotLocal         Skip = "not_local" // the secret lives in another manager; Kryptkeeper does not rotate it
	SkipAgeUnknown       Skip = "age_unknown"
	SkipOpenProposal     Skip = "open_proposal"
	SkipActiveRun        Skip = "active_run"
	SkipTargetBlocked    Skip = "target_blocked"
	SkipSharedCred       Skip = "shared_credential"
	SkipNoTarget         Skip = "no_target"
	SkipPreviousBusy     Skip = "previous_busy"
	SkipNotRotatable     Skip = "not_rotatable"
	SkipCapReached       Skip = "cap_reached"
	SkipPlanFailed       Skip = "plan_failed"
	SkipProposeFailed    Skip = "propose_failed"
	SkipPolicyUnreadable Skip = "policy_unreadable"
)

// Credential is one stored credential the scheduler may rotate.
type Credential struct {
	Tenant string
	Ref    string
	// SecretChangedAt is when the secret last changed; zero when unknown.
	SecretChangedAt time.Time
	// Approx is true while SecretChangedAt is a backfill from updated_at.
	Approx bool
	// Local is false for a credential whose secret is in an external manager.
	Local bool
}

// Inventory lists the credentials of every tenant.
type Inventory interface {
	Credentials(ctx context.Context) ([]Credential, error)
}

// Gate says whether a tenant has enabled actions (D-379). A tenant that has
// not gets no proposals.
type Gate interface {
	Enabled(ctx context.Context, tenant string) (bool, error)
}

// Queue is the approval queue as the scheduler sees it.
type Queue interface {
	// OpenRotations lists the credential refs that have a pending rotation
	// proposal in the tenant.
	OpenRotations(ctx context.Context, tenant string) ([]string, error)
	// Propose stores a proposal made by SystemProposer and returns its id.
	Propose(ctx context.Context, tenant string, plan cryptoact.Plan, rationale string) (string, error)
}

// Runs says whether a rotation run is active on a credential.
type Runs interface {
	Active(ctx context.Context, tenant, ref string) (bool, error)
}

// Planner makes the dry run; the Action is one.
type Planner interface {
	Plan(ctx context.Context, req cryptoact.PlanRequest) (cryptoact.Plan, error)
}

// Policies reads a credential's rotation policy.
type Policies interface {
	GetPolicy(ctx context.Context, tenant, ref string) (credversions.Policy, error)
}

// Scheduler proposes rotations. All fields but Killed, Now, Finalize and
// MaxOpen are required.
type Scheduler struct {
	Inventory Inventory
	Gate      Gate
	Queue     Queue
	Runs      Runs
	Planner   Planner
	Policies  Policies
	// Killed is the kill switch (KRYPTKEEPER_ACTIONS_DISABLED).
	Killed func() bool
	Now    func() time.Time
	// MaxOpen overrides MaxOpenPerTenant downwards only.
	MaxOpen int
	// Finalize retires previous versions whose grace period has ended
	// (Rotator.Finalize). It runs for every local credential on each pass,
	// before any proposal, and is not gated by the tenant's setting: a
	// rotation that already happened must finish.
	Finalize func(ctx context.Context, tenant, ref string) (bool, error)

	mu   sync.Mutex // the cap check and the create happen under it
	last Report
}

// Decision is what the scheduler did with one credential.
type Decision struct {
	Tenant     string `json:"tenant"`
	Ref        string `json:"ref,omitempty"`
	Proposed   bool   `json:"proposed"`
	ProposalID string `json:"proposal_id,omitempty"`
	Skip       Skip   `json:"skip,omitempty"`
	AgeDays    int    `json:"age_days,omitempty"`
	LimitDays  int    `json:"limit_days,omitempty"`
}

// Report is the result of one pass. NotDue counts credentials inside their
// policy, which are not listed.
type Report struct {
	At        time.Time  `json:"at"`
	Decisions []Decision `json:"decisions"`
	NotDue    int        `json:"not_due"`
	Finalized int        `json:"finalized"`
}

// Last is the report of the latest pass, for the console.
func (s *Scheduler) Last() Report {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.last
}

func (s *Scheduler) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Scheduler) maxOpen() int {
	if s.MaxOpen > 0 && s.MaxOpen < MaxOpenPerTenant {
		return s.MaxOpen
	}
	return MaxOpenPerTenant
}

// ageDays is whole days since t, like the account finding it matches.
func ageDays(t, now time.Time) int {
	if now.Before(t) {
		return 0
	}
	return int(now.Sub(t) / (24 * time.Hour))
}

// classify turns a planning error into a skip reason.
func classify(err error) Skip {
	switch {
	case errors.Is(err, ErrTargetBlocked):
		return SkipTargetBlocked
	case errors.Is(err, ErrSharedCredential):
		return SkipSharedCred
	case errors.Is(err, ErrNoTarget):
		return SkipNoTarget
	case errors.Is(err, credversions.ErrPreviousBusy):
		return SkipPreviousBusy
	case errors.Is(err, ErrNotRotatable), errors.Is(err, credversions.ErrNotRotatable):
		return SkipNotRotatable
	}
	return SkipPlanFailed
}

// RunOnce makes one pass. It returns an error only when the inventory cannot
// be read; everything else is a decision in the report. Credentials are taken
// oldest secret first, so when the cap leaves some out the oldest go first.
func (s *Scheduler) RunOnce(ctx context.Context) (Report, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	rep := Report{At: now}
	finish := func() (Report, error) { s.last = rep; return rep, nil }

	if s.Killed != nil && s.Killed() {
		rep.Decisions = append(rep.Decisions, Decision{Skip: SkipKillSwitch})
		return finish()
	}
	all, err := s.Inventory.Credentials(ctx)
	if err != nil {
		return Report{}, fmt.Errorf("credrotate: list credentials: %w", err)
	}
	byTenant := map[string][]Credential{}
	for _, c := range all {
		byTenant[c.Tenant] = append(byTenant[c.Tenant], c)
	}
	tenants := make([]string, 0, len(byTenant))
	for t := range byTenant {
		tenants = append(tenants, t)
	}
	sort.Strings(tenants)

	for _, tenant := range tenants {
		creds := byTenant[tenant]
		sort.SliceStable(creds, func(i, j int) bool {
			a, b := creds[i], creds[j]
			if a.SecretChangedAt.Equal(b.SecretChangedAt) {
				return a.Ref < b.Ref
			}
			return a.SecretChangedAt.Before(b.SecretChangedAt)
		})
		if s.Finalize != nil {
			for _, c := range creds {
				if c.Local {
					if done, err := s.Finalize(ctx, tenant, c.Ref); err == nil && done {
						rep.Finalized++
					}
				}
			}
		}
		on, err := s.Gate.Enabled(ctx, tenant)
		switch {
		case err != nil:
			rep.Decisions = append(rep.Decisions, Decision{Tenant: tenant, Skip: SkipGateUnreadable})
			continue
		case !on:
			rep.Decisions = append(rep.Decisions, Decision{Tenant: tenant, Skip: SkipActionsDisabled})
			continue
		}
		open, err := s.Queue.OpenRotations(ctx, tenant)
		if err != nil {
			rep.Decisions = append(rep.Decisions, Decision{Tenant: tenant, Skip: SkipProposeFailed})
			continue
		}
		openSet := map[string]bool{}
		for _, r := range open {
			openSet[r] = true
		}
		count := len(openSet)
		for _, c := range creds {
			d, proposed := s.one(ctx, c, now, openSet, count)
			if d != nil {
				rep.Decisions = append(rep.Decisions, *d)
			} else {
				rep.NotDue++
			}
			if proposed {
				count++
				openSet[c.Ref] = true
			}
		}
	}
	return finish()
}

// one decides about one credential. A nil decision means not due.
func (s *Scheduler) one(ctx context.Context, c Credential, now time.Time, open map[string]bool, count int) (*Decision, bool) {
	d := Decision{Tenant: c.Tenant, Ref: c.Ref}
	skip := func(r Skip) (*Decision, bool) { d.Skip = r; return &d, false }
	if !c.Local {
		return skip(SkipNotLocal)
	}
	pol, err := s.Policies.GetPolicy(ctx, c.Tenant, c.Ref)
	if err != nil {
		return skip(SkipPolicyUnreadable)
	}
	d.LimitDays = pol.MaxAgeDays
	if c.SecretChangedAt.IsZero() {
		return skip(SkipAgeUnknown)
	}
	d.AgeDays = ageDays(c.SecretChangedAt, now)
	if d.AgeDays <= pol.MaxAgeDays {
		return nil, false
	}
	if open[c.Ref] {
		return skip(SkipOpenProposal)
	}
	if active, err := s.Runs.Active(ctx, c.Tenant, c.Ref); err != nil || active {
		return skip(SkipActiveRun)
	}
	if count >= s.maxOpen() {
		return skip(SkipCapReached)
	}
	plan, err := s.Planner.Plan(ctx, cryptoact.PlanRequest{Tenant: c.Tenant, SourceID: c.Ref, ResourceID: c.Ref})
	if err != nil {
		return skip(classify(err))
	}
	why := fmt.Sprintf("The secret of this credential last changed %d days ago; its limit is %d days.", d.AgeDays, pol.MaxAgeDays)
	if c.Approx {
		why = fmt.Sprintf("The secret of this credential last changed approximately %d days ago (the date is estimated); its limit is %d days.", d.AgeDays, pol.MaxAgeDays)
	}
	id, err := s.Queue.Propose(ctx, c.Tenant, plan, why)
	if err != nil {
		return skip(SkipProposeFailed)
	}
	d.Proposed, d.ProposalID = true, id
	return &d, true
}
