// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"net/http"
	"sort"
	"sync"
	"time"

	"kryptkeeper/internal/logging"
	"kryptkeeper/internal/stepdown"
)

// W47-08 (D-341, D-357): the standing super-admin and step-down progress
// report. GET /api/v1/access/stepdown lists the accounts that still hold root
// or unrestricted sudo outside a bootstrap window, the hosts that have been
// stepped down with their observation state, and the retired credentials whose
// source account nobody has confirmed disabled. It reads the access graph and
// the finished step-down runs; it contacts no host and resolves no credential.

const stepdownNotStarted = "not_stepped_down"

// stepdownStates supplies the observation state per host. It is set once by
// the acting wiring (SetStepdownStates); without it the report still lists the
// standing super-admin accounts and says observation is unavailable.
var stepdownStates struct {
	sync.RWMutex
	fn func(ctx context.Context, tenant string) ([]stepdown.HostState, error)
}

// SetStepdownStates installs the observation-state source of the report.
func SetStepdownStates(fn func(ctx context.Context, tenant string) ([]stepdown.HostState, error)) {
	stepdownStates.Lock()
	stepdownStates.fn = fn
	stepdownStates.Unlock()
}

// stepdownOutcome receives the result of a renewal or deployment to a target
// (SetStepdownOutcomeRecorder). The first outcome after a step-down switch
// decides whether the narrow account is verified or the reference goes back.
var stepdownOutcome struct {
	sync.RWMutex
	fn func(ctx context.Context, tenant, targetID string, ok bool, at time.Time) error
}

// SetStepdownOutcomeRecorder installs the observation window's input.
func SetStepdownOutcomeRecorder(fn func(ctx context.Context, tenant, targetID string, ok bool, at time.Time) error) {
	stepdownOutcome.Lock()
	stepdownOutcome.fn = fn
	stepdownOutcome.Unlock()
}

// RecordStepdownOutcome is called by the renewal and deployment paths when an
// attempt for a target finishes. It is a no-op when step-down is not wired and
// never fails the caller.
func RecordStepdownOutcome(ctx context.Context, tenant, targetID string, ok bool, at time.Time) {
	stepdownOutcome.RLock()
	fn := stepdownOutcome.fn
	stepdownOutcome.RUnlock()
	if fn == nil {
		return
	}
	if err := fn(ctx, normalizeTenant(tenant), targetID, ok, at); err != nil {
		logging.Warnf("step-down observation for target %s: %v", targetID, err)
	}
}

func currentStepdownStates() func(ctx context.Context, tenant string) ([]stepdown.HostState, error) {
	stepdownStates.RLock()
	defer stepdownStates.RUnlock()
	return stepdownStates.fn
}

// StepdownStandingAccount is an account that holds root or unrestricted sudo.
type StepdownStandingAccount struct {
	CredentialID   string   `json:"credential_id"`
	Name           string   `json:"name"`
	BootstrapState string   `json:"bootstrap_state,omitempty"`
	TopClass       string   `json:"top_privilege_class"`
	Hosts          []string `json:"hosts"`
}

// StepdownHostRow is one host in the report.
type StepdownHostRow struct {
	TargetID         string `json:"target_id"`
	TargetName       string `json:"target_name,omitempty"`
	State            string `json:"state"`
	Account          string `json:"account,omitempty"`
	PrivilegedCredID string `json:"privileged_credential_id,omitempty"`
	NarrowCredID     string `json:"narrow_credential_id,omitempty"`
	SwitchedAt       string `json:"switched_at,omitempty"`
	ObservationEnds  string `json:"observation_ends,omitempty"`
	AwaitingFirstUse bool   `json:"awaiting_first_use,omitempty"`
	PrivilegeClass   string `json:"privilege_class,omitempty"`
}

// StepdownAwaitingDisable is a retired credential whose source account is not
// yet confirmed disabled (account.bootstrap_not_disabled stays open).
type StepdownAwaitingDisable struct {
	CredentialID string `json:"credential_id"`
	Name         string `json:"name"`
	State        string `json:"bootstrap_state"`
}

// StepdownSummary counts the report.
type StepdownSummary struct {
	StandingSuperAdmin int `json:"standing_super_admin_accounts"`
	SteppedDown        int `json:"hosts_stepped_down"`
	Observing          int `json:"hosts_observing"`
	Verified           int `json:"hosts_verified"`
	SwitchedBack       int `json:"hosts_switched_back"`
	Retired            int `json:"hosts_retired"`
	AwaitingDisable    int `json:"awaiting_source_disable"`
}

// StepdownReport is the response body.
type StepdownReport struct {
	GeneratedAt     string                    `json:"generated_at"`
	ObservationData bool                      `json:"observation_available"`
	Standing        []StepdownStandingAccount `json:"standing_super_admin"`
	Hosts           []StepdownHostRow         `json:"hosts"`
	Awaiting        []StepdownAwaitingDisable `json:"awaiting_source_disable"`
	Summary         StepdownSummary           `json:"summary"`
}

// BuildStepdownReport is a pure function of the graph and the step-down states.
func BuildStepdownReport(g AccessGraph, states []stepdown.HostState, haveStates bool, now time.Time) StepdownReport {
	r := StepdownReport{GeneratedAt: now.UTC().Format(time.RFC3339), ObservationData: haveStates,
		Standing: []StepdownStandingAccount{}, Hosts: []StepdownHostRow{}, Awaiting: []StepdownAwaitingDisable{}}
	hostName := map[string]string{}
	hostClass := map[string]string{}
	for _, a := range g.Accounts {
		var super []string
		top := ""
		for _, h := range a.Hosts {
			hostName[h.TargetID] = h.TargetName
			if h.PrivilegeClass != "" {
				hostClass[h.TargetID] = h.PrivilegeClass
			}
			if h.PrivilegeClass == "root" || h.PrivilegeClass == "sudo_all" {
				super = append(super, h.TargetID)
				if accessClassRank[h.PrivilegeClass] > accessClassRank[top] {
					top = h.PrivilegeClass
				}
			}
		}
		// A bootstrap credential inside its window is meant to be broad (D-357).
		if len(super) > 0 && a.BootstrapState != BootstrapStateActive {
			sort.Strings(super)
			r.Standing = append(r.Standing, StepdownStandingAccount{CredentialID: a.CredentialID, Name: a.Name,
				BootstrapState: a.BootstrapState, TopClass: top, Hosts: super})
		}
		if (a.BootstrapState == BootstrapStateExpired || a.BootstrapState == BootstrapStateRetired) && a.SourceDisabledConfirmedAt == "" {
			r.Awaiting = append(r.Awaiting, StepdownAwaitingDisable{CredentialID: a.CredentialID, Name: a.Name, State: a.BootstrapState})
		}
	}
	sort.Slice(r.Standing, func(i, j int) bool { return r.Standing[i].CredentialID < r.Standing[j].CredentialID })
	sort.Slice(r.Awaiting, func(i, j int) bool { return r.Awaiting[i].CredentialID < r.Awaiting[j].CredentialID })
	for _, s := range states {
		r.Hosts = append(r.Hosts, StepdownHostRow{TargetID: s.TargetID, TargetName: hostName[s.TargetID], State: s.State, Account: s.Account,
			PrivilegedCredID: s.PreviousRef, NarrowCredID: s.NarrowRef, PrivilegeClass: hostClass[s.TargetID],
			SwitchedAt: s.SwitchedAt.UTC().Format(time.RFC3339), ObservationEnds: s.WindowEnds.UTC().Format(time.RFC3339),
			AwaitingFirstUse: s.AwaitingFirstUse})
		r.Summary.SteppedDown++
		switch s.State {
		case stepdown.StateObserving:
			r.Summary.Observing++
		case stepdown.StateVerified:
			r.Summary.Verified++
		case stepdown.StateSwitchedBack:
			r.Summary.SwitchedBack++
		case stepdown.StateRetired:
			r.Summary.Retired++
		}
	}
	// Hosts of a standing super-admin that have not been stepped down.
	covered := map[string]bool{}
	for _, s := range states {
		covered[s.TargetID] = true
	}
	for _, a := range r.Standing {
		for _, id := range a.Hosts {
			if !covered[id] {
				r.Hosts = append(r.Hosts, StepdownHostRow{TargetID: id, TargetName: hostName[id], State: stepdownNotStarted,
					PrivilegedCredID: a.CredentialID, PrivilegeClass: hostClass[id]})
			}
		}
	}
	sort.Slice(r.Hosts, func(i, j int) bool { return r.Hosts[i].TargetID < r.Hosts[j].TargetID })
	r.Summary.StandingSuperAdmin = len(r.Standing)
	r.Summary.AwaitingDisable = len(r.Awaiting)
	return r
}

// stepdownReport serves GET /api/v1/access/stepdown.
func (h *accessHandlers) stepdownReport(w http.ResponseWriter, r *http.Request) {
	const action = "access.stepdown.report"
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w, http.MethodGet)
		return
	}
	pd, ok := h.gate(w, r, action, "stepdown_report", "-")
	if !ok {
		return
	}
	g, err := h.graph(r, pd)
	if err != nil {
		h.unavailable(w, r, pd, action, "stepdown_report", "-", err)
		return
	}
	var states []stepdown.HostState
	fn := currentStepdownStates()
	if fn != nil {
		if states, err = fn(r.Context(), g.Tenant); err != nil {
			logging.Warnf("stepdown report: observation state: %v", err)
			states, fn = nil, nil
		}
	}
	emitAuditEvent(r, h.audit, pd.ID, action, "stepdown_report", "-", AuditOutcomeSuccess)
	writeJSONData(w, BuildStepdownReport(g, states, fn != nil, h.now()))
}
