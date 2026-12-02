// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"kryptkeeper/internal/cryptoinventory"
	"kryptkeeper/internal/cryptopolicy"
	"kryptkeeper/internal/logging"
)

// W43-15 (D-355, D-356): the automation-accounts section the access-review
// report and the executive summary share, the latest privilege plan snapshot in
// the evidence pack, and credential exceptions in its accepted-risk list. All
// of it is built from the same graph and plan the access API serves, so a
// number here is a number there. Nothing reads a credential's payload.

const (
	planSourceSnapshot = "snapshot"
	planSourceComputed = "computed"
	// noPrivilegePlanNote is what the evidence pack says when a tenant has not
	// taken a snapshot yet.
	noPrivilegePlanNote = "no privilege plan snapshot"
)

// AutomationAccountsSection counts a tenant's automation accounts and what the
// privilege plan would change.
type AutomationAccountsSection struct {
	Accounts int `json:"accounts"`
	// StandingSuperuser is the open account.standing_superuser findings: the
	// accounts that hold root or unrestricted sudo outside a bootstrap window.
	StandingSuperuser int `json:"standing_superuser"`
	// HostsLosingRoot is the plan's count of hosts whose account would drop
	// from root or unrestricted sudo.
	HostsLosingRoot int `json:"hosts_losing_root"`
	// PlanSource is "snapshot" when the latest stored plan supplied the count,
	// "computed" when none is stored and the plan was computed for this report.
	PlanSource    string `json:"plan_source"`
	PlanID        string `json:"plan_id,omitempty"`
	PlanCreatedAt string `json:"plan_created_at,omitempty"`
	// OpenFindings counts the findings no accepted-risk exception covers, by code.
	OpenFindings map[string]int `json:"open_findings"`
}

// planReference names the plan a section's plan figures came from.
type planReference struct {
	source, id, createdAt string
}

// buildAutomationAccountsSection is a pure function of its inputs. Suppressed
// findings are the caller's to drop before this.
func buildAutomationAccountsSection(g AccessGraph, open []AccountFinding, plan PlanSummary, ref planReference) AutomationAccountsSection {
	s := AutomationAccountsSection{
		Accounts: len(g.Accounts), HostsLosingRoot: plan.HostsLosingRoot,
		PlanSource: ref.source, PlanID: ref.id, PlanCreatedAt: ref.createdAt, OpenFindings: map[string]int{},
	}
	for _, f := range open {
		s.OpenFindings[f.Code]++
		if f.Code == AccountStandingSuperuser {
			s.StandingSuperuser++
		}
	}
	return s
}

// automationAccountsLines is the section as report text, shared by the PDFs.
func automationAccountsLines(s AutomationAccountsSection) []string {
	plan := "computed now"
	if s.PlanSource == planSourceSnapshot {
		plan = "snapshot " + s.PlanID
	}
	lines := []string{
		fmt.Sprintf("Automation accounts: %d, %d with standing super-admin", s.Accounts, s.StandingSuperuser),
		fmt.Sprintf("Privilege plan (%s) removes root from %d hosts", plan, s.HostsLosingRoot),
	}
	codes := make([]string, 0, len(s.OpenFindings))
	for c := range s.OpenFindings {
		codes = append(codes, c)
	}
	sort.Strings(codes)
	parts := make([]string, 0, len(codes))
	for _, c := range codes {
		parts = append(parts, fmt.Sprintf("%s %d", strings.TrimPrefix(c, "account."), s.OpenFindings[c]))
	}
	if len(parts) == 0 {
		return append(lines, "Open account findings: none")
	}
	return append(lines, "Open account findings: "+strings.Join(parts, ", "))
}

// automationAccountsSource reads the graph, plan snapshots and exceptions. Any
// part may be nil; deps nil means no section.
type automationAccountsSource struct {
	deps  accessGraphDeps
	plans *PrivilegePlanStore
	svc   *CryptoInventoryService
}

// automationAccounts is the source the reports read at request time. It is set
// where the access API is wired, like keyInventoryCrypto.
var automationAccounts *automationAccountsSource

func newAutomationAccountsSource(deps accessGraphDeps, plans *PrivilegePlanStore, svc *CryptoInventoryService) *automationAccountsSource {
	if deps == nil {
		return nil
	}
	return &automationAccountsSource{deps: deps, plans: plans, svc: svc}
}

// accountPolicyFor is the tenant's account-finding ages, or the defaults.
func accountPolicyFor(ctx context.Context, svc *CryptoInventoryService, tenant string) AccountPolicy {
	if svc == nil {
		return AccountPolicyFrom(cryptopolicy.DefaultSettings())
	}
	cache := &cryptoSettingsCache{svc: svc, by: map[string]cryptopolicy.Settings{}}
	return AccountPolicyFrom(cache.get(ctx, cryptoTenant(tenant)))
}

// Section returns the principal's section, or nil when the data is unreadable:
// this is context for a report, never a reason to fail it.
func (s *automationAccountsSource) Section(ctx context.Context, pd AuthPrincipal, now time.Time) *AutomationAccountsSection {
	if s == nil || s.deps == nil {
		return nil
	}
	g, err := BuildAccessGraph(ctx, s.deps, pd.Tenant)
	if err != nil {
		logging.Warnf("automation accounts section: %v", err)
		return nil
	}
	plan := ComputePrivilegePlan(g, ModePosture{}, now)
	found := EvaluateAccountFindings(g, plan, accountPolicyFor(ctx, s.svc, g.Tenant), now)

	covered := map[string]bool{}
	if s.svc != nil && s.svc.exceptions != nil {
		if active, err := s.svc.exceptions.ListActive(ctx, now); err == nil {
			for _, e := range active {
				if e.TargetType == FindingExceptionTargetCredential {
					covered[findingExceptionKey(e.TargetType, e.TargetID, e.FindingCode)] = true
				}
			}
		}
	}
	open := found[:0]
	for _, f := range found {
		if !covered[findingExceptionKey(FindingExceptionTargetCredential, f.CredentialID, f.Code)] {
			open = append(open, f)
		}
	}

	summary, ref := plan.Summary, planReference{source: planSourceComputed}
	if rec, ok := s.latestPlanRecord(ctx, g.Tenant); ok && rec.Summary != nil {
		summary, ref = *rec.Summary, planReference{source: planSourceSnapshot, id: rec.ID, createdAt: rec.CreatedAt}
	}
	out := buildAutomationAccountsSection(g, open, summary, ref)
	return &out
}

// latestPlanRecord is the tenant's newest snapshot, without its body.
func (s *automationAccountsSource) latestPlanRecord(ctx context.Context, tenant string) (PrivilegePlanRecord, bool) {
	if s.plans == nil {
		return PrivilegePlanRecord{}, false
	}
	recs, err := s.plans.List(ctx, tenant)
	if err != nil || len(recs) == 0 {
		if err != nil {
			logging.Warnf("automation accounts section: plan snapshots unreadable: %v", err)
		}
		return PrivilegePlanRecord{}, false
	}
	return recs[0], true
}

// EvidencePrivilegePlan is the evidence pack's privilege plan block: the
// tenant's latest snapshot with the SHA-256 that identifies it, or a note.
type EvidencePrivilegePlan struct {
	ID        string         `json:"id,omitempty"`
	CreatedAt string         `json:"created_at,omitempty"`
	SHA256    string         `json:"sha256,omitempty"`
	Snapshot  *PrivilegePlan `json:"snapshot,omitempty"`
	Note      string         `json:"note,omitempty"`
}

// EvidencePlan returns the block for a tenant. The snapshot is read with its
// integrity check, so a tampered row yields a note and no plan. It is never nil.
func (s *automationAccountsSource) EvidencePlan(ctx context.Context, tenant string) *EvidencePrivilegePlan {
	if s == nil || s.plans == nil {
		return &EvidencePrivilegePlan{Note: noPrivilegePlanNote}
	}
	latest, ok := s.latestPlanRecord(ctx, tenant)
	if !ok {
		return &EvidencePrivilegePlan{Note: noPrivilegePlanNote}
	}
	rec, err := s.plans.Get(ctx, latest.ID)
	if err != nil || rec.Plan == nil {
		logging.Warnf("evidence pack: privilege plan %s unreadable: %v", latest.ID, err)
		return &EvidencePrivilegePlan{Note: "privilege plan snapshot unavailable: it did not pass its integrity check"}
	}
	return &EvidencePrivilegePlan{ID: rec.ID, CreatedAt: rec.CreatedAt, SHA256: rec.SHA256, Snapshot: rec.Plan}
}

// credentialAcceptedRisks lists the active credential exceptions whose account
// is in scope. Scope is read from the credential's own tenant, so a tenant's
// pack never names another tenant's account.
func (s *automationAccountsSource) credentialAcceptedRisks(ctx context.Context, store FindingExceptionStore, scope cryptoinventory.Scope, now time.Time) []AcceptedRisk {
	if s == nil || s.deps == nil || store == nil {
		return nil
	}
	active, err := store.ListActive(ctx, now)
	if err != nil {
		return nil
	}
	var wanted []FindingException
	for _, e := range active {
		if e.TargetType == FindingExceptionTargetCredential {
			wanted = append(wanted, e)
		}
	}
	if len(wanted) == 0 {
		return nil
	}
	creds, err := s.deps.AccessCredentials(ctx, "")
	if err != nil {
		logging.Warnf("accepted risks: credentials unreadable, none listed: %v", err)
		return nil
	}
	names := map[string]string{}
	for _, c := range creds {
		if scope.All || normalizeTenant(c.Tenant) == normalizeTenant(scope.Tenant) {
			names[c.ID] = c.Name
		}
	}
	var out []AcceptedRisk
	for _, e := range wanted {
		name, ok := names[e.TargetID]
		if !ok {
			continue
		}
		out = append(out, AcceptedRisk{
			ID: e.ID, TargetType: e.TargetType, TargetID: e.TargetID, FindingCode: e.FindingCode,
			JustificationCode: e.JustificationCode, JustificationNote: e.JustificationNote, TargetLabel: name,
			CreatedBy: e.CreatedBy, CreatedAt: e.CreatedAt, ExpiresAt: e.ExpiresAt,
		})
	}
	return out
}
