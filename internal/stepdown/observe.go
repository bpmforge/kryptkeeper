// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package stepdown

import (
	"context"
	"sort"
	"strconv"
	"time"

	"kryptkeeper/internal/credversions"
	"kryptkeeper/internal/cryptoact"
)

// Observation states of one host.
const (
	StateObserving    = "observing"       // switched; no real renewal or deployment has reported yet
	StateVerified     = "verified"        // the first real renewal or deployment succeeded with the narrow account
	StateSwitchedBack = "switched_back"   // the first use failed (or an undo ran) and the reference went back
	StateChanged      = "reference_moved" // someone pointed the target at another credential
	StateRetired      = "retired"         // verified, and the privileged copy is gone
	// StateExpiredUnverified: the privileged copy is gone (its bootstrap expiry,
	// D-357) before any renewal or deployment proved the narrow account.
	StateExpiredUnverified = "privileged_expired_unverified"
)

// HostState is the step-down state of one host, for the report and for retire.
type HostState struct {
	TargetID    string    `json:"target_id"`
	Account     string    `json:"account"`
	State       string    `json:"state"`
	RunID       string    `json:"run_id"`
	NarrowRef   string    `json:"narrow_credential_id"`
	PreviousRef string    `json:"privileged_credential_id"`
	SwitchedAt  time.Time `json:"switched_at"`
	WindowEnds  time.Time `json:"observation_ends"`
	// AwaitingFirstUse is set on an observing host whose window has passed with
	// no renewal or deployment. The window never ends observation by itself.
	AwaitingFirstUse bool `json:"awaiting_first_use,omitempty"`
}

const (
	runPageSize = 200
	maxRunPages = 50
)

// RunLister lists a tenant's runs; *cryptoact.Store is one.
type RunLister interface {
	List(ctx context.Context, tenant string, state cryptoact.State, limit, offset int) ([]cryptoact.Run, error)
}

// Observer reads the observation state from the finished runs and the target's
// reference, so it needs no table of its own, and switches the reference back
// when the first real use with the narrow account fails.
type Observer struct {
	Runs    RunLister
	Targets Targets
	Creds   Credentials
	Version Versions
	Marks   Marks  // nil: no host is ever verified
	Apply   *Apply // for the switch back; nil disables it
	Audit   Audit
	Now     func() time.Time
}

func (o *Observer) now() time.Time {
	if o.Now != nil {
		return o.Now().UTC()
	}
	return time.Now().UTC()
}

// States returns the newest finished step-down of each target of the tenant.
func (o *Observer) States(ctx context.Context, tenant string) ([]HostState, error) {
	if o == nil || o.Runs == nil || o.Targets == nil {
		return nil, ErrNotConfigured
	}
	// Every finished run is read, newest first, a page at a time: a host
	// stepped down long ago must still hold a retire back, however many runs of
	// other actions have finished since.
	var runs []cryptoact.Run
	for page := 0; page < maxRunPages; page++ {
		got, err := o.Runs.List(ctx, tenant, cryptoact.StateDone, runPageSize, page*runPageSize)
		if err != nil {
			return nil, err
		}
		runs = append(runs, got...)
		if len(got) < runPageSize {
			break
		}
	}
	seen := map[string]bool{}
	var out []HostState
	for _, r := range runs { // newest first
		plan, err := r.Plan()
		if err != nil || plan.ActionType != TypeApply || len(plan.Steps) == 0 || seen[plan.Resource.ID] {
			continue
		}
		seen[plan.Resource.ID] = true
		hs, ok := o.stateOf(ctx, tenant, r, plan)
		if ok {
			out = append(out, hs)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].TargetID < out[j].TargetID })
	return out, nil
}

func (o *Observer) stateOf(ctx context.Context, tenant string, r cryptoact.Run, plan cryptoact.Plan) (HostState, bool) {
	last := plan.Steps[len(plan.Steps)-1]
	prm := last.Params
	hours, err := strconv.Atoi(prm["observe_hours"])
	if err != nil || hours <= 0 {
		hours = int(DefaultObserveWindow / time.Hour)
	}
	switched := r.CreatedAt
	if r.FinishedAt != nil {
		switched = *r.FinishedAt
	}
	hs := HostState{
		TargetID: plan.Resource.ID, Account: prm["account"], RunID: r.ID, NarrowRef: prm["narrow_ref"],
		PreviousRef: prm["previous_ref"], SwitchedAt: switched, WindowEnds: switched.Add(time.Duration(hours) * time.Hour),
	}
	t, err := o.Targets.Get(ctx, tenant, plan.Resource.ID)
	if err != nil {
		return HostState{}, false // the target is gone
	}
	switch {
	case t.CredentialRef == hs.PreviousRef:
		hs.State = StateSwitchedBack
	case t.CredentialRef != hs.NarrowRef:
		hs.State = StateChanged
	default:
		hs.State = o.onNarrow(ctx, tenant, hs)
	}
	hs.AwaitingFirstUse = hs.State == StateObserving && !o.now().Before(hs.WindowEnds)
	return hs, true
}

func (o *Observer) onNarrow(ctx context.Context, tenant string, hs HostState) string {
	verified := false
	if o.Marks != nil {
		ok, err := o.Marks.Verified(ctx, tenant, hs)
		verified = err == nil && ok // unreadable is unproven: retire stays refused
	}
	if o.Creds != nil {
		if m, err := o.Creds.Meta(ctx, tenant, hs.PreviousRef); err == nil &&
			(m.BootstrapState == "retired" || m.BootstrapState == "expired") {
			if verified {
				return StateRetired
			}
			return StateExpiredUnverified
		}
	}
	if verified {
		return StateVerified
	}
	return StateObserving
}

// RecordOutcome is called when a renewal or deployment to the target finishes.
// Only the first outcome after the switch counts, however late it comes: a
// success marks the credential verified, a failure switches the reference back
// to the privileged credential, which is still stored. Where that copy has
// already expired there is nothing to switch back to, and only a success is
// recorded.
func (o *Observer) RecordOutcome(ctx context.Context, tenant, targetID string, ok bool, at time.Time) error {
	states, err := o.States(ctx, tenant)
	if err != nil {
		return err
	}
	for _, hs := range states {
		expired := hs.State == StateExpiredUnverified
		if hs.TargetID != targetID || (hs.State != StateObserving && !expired) || at.Before(hs.SwitchedAt) {
			continue
		}
		if ok {
			if o.Marks == nil {
				return ErrNotConfigured
			}
			if err := o.Marks.MarkVerified(ctx, tenant, hs, at); err != nil {
				return err
			}
			if o.Version != nil {
				if err := o.Version.RecordResult(ctx, tenant, hs.NarrowRef, credversions.ResultSucceeded); err != nil {
					return err
				}
			}
			o.Audit.emit(ctx, tenant, "access.stepdown.verified", targetID, "account="+hs.Account)
			return nil
		}
		if expired {
			return nil
		}
		if o.Apply == nil {
			return ErrNotConfigured
		}
		return o.Apply.switchBack(ctx, tenant, targetID, hs.Account, hs.NarrowRef, hs.PreviousRef, true)
	}
	return nil
}
