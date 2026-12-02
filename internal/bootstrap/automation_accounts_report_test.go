// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"kryptkeeper/internal/cryptoinventory"
)

func acmeSection(t *testing.T) AutomationAccountsSection {
	t.Helper()
	g, err := BuildAccessGraph(context.Background(), acctDeps(), "acme")
	if err != nil {
		t.Fatal(err)
	}
	plan := ComputePrivilegePlan(g, ModePosture{}, acctNow)
	found := EvaluateAccountFindings(g, plan, AccountPolicy{}, acctNow)
	return buildAutomationAccountsSection(g, found, plan.Summary, planReference{source: planSourceComputed})
}

// TestAutomationAccountsSectionGolden pins the section's JSON and its report
// text. Run with -update to rewrite.
func TestAutomationAccountsSectionGolden(t *testing.T) {
	s := acmeSection(t)
	raw, err := json.MarshalIndent(struct {
		Section AutomationAccountsSection `json:"section"`
		Lines   []string                  `json:"lines"`
	}{s, automationAccountsLines(s)}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, '\n')
	const path = "testdata/automation_accounts_section_golden.json"
	if *updateCBOMGolden {
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden (run with -update): %v", err)
	}
	if !bytes.Equal(raw, want) {
		t.Fatalf("section changed:\n got: %s\nwant: %s", raw, want)
	}
	if s.Accounts != 1 || s.StandingSuperuser != 1 || s.HostsLosingRoot == 0 {
		t.Fatalf("fixture no longer exercises the section: %+v", s)
	}
}

func newPlanStore(t *testing.T) *PrivilegePlanStore {
	t.Helper()
	return NewPrivilegePlanStore(newMigratedDiscoveryStore(t).db, false)
}

func snapshot(t *testing.T, ps *PrivilegePlanStore, tenant string, losing int) PrivilegePlanRecord {
	t.Helper()
	rec, err := ps.Create(context.Background(), tenant, "u", PrivilegePlan{PlanVersion: 1, Tenant: tenant,
		Summary: PlanSummary{Accounts: 1, Hosts: 2, HostsLosingRoot: losing, Removals: []string{}}})
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

func TestAutomationAccountsSourceIsTenantScopedAndPrefersSnapshot(t *testing.T) {
	ctx := context.Background()
	ps := newPlanStore(t)
	src := newAutomationAccountsSource(acctDeps(), ps, nil)

	acme := src.Section(ctx, AuthPrincipal{Tenant: "acme"}, acctNow)
	if acme == nil || acme.Accounts != 1 || acme.PlanSource != planSourceComputed || acme.PlanID != "" {
		t.Fatalf("no snapshot yet, plan is computed: %+v", acme)
	}
	snapshot(t, ps, "beta", 9)
	if got := src.Section(ctx, AuthPrincipal{Tenant: "acme"}, acctNow); got.PlanSource != planSourceComputed {
		t.Fatalf("another tenant's snapshot used: %+v", got)
	}
	old := snapshot(t, ps, "acme", 3)
	time.Sleep(2 * time.Millisecond)
	latest := snapshot(t, ps, "acme", 5)
	got := src.Section(ctx, AuthPrincipal{Tenant: "acme"}, acctNow)
	if got.PlanSource != planSourceSnapshot || got.PlanID != latest.ID || got.PlanID == old.ID || got.HostsLosingRoot != 5 {
		t.Fatalf("the latest snapshot should supply the plan figures: %+v", got)
	}
	beta := src.Section(ctx, AuthPrincipal{Tenant: "beta"}, acctNow)
	if beta.Accounts != 1 || beta.HostsLosingRoot != 9 {
		t.Fatalf("beta: %+v", beta)
	}

	raw, _ := json.Marshal([]*AutomationAccountsSection{acme, got, beta})
	if strings.Contains(string(raw), accessTestSecret) {
		t.Fatal("a credential secret reached the section")
	}
	var nilSrc *automationAccountsSource
	if nilSrc.Section(ctx, AuthPrincipal{}, acctNow) != nil || newAutomationAccountsSource(nil, ps, nil) != nil {
		t.Fatal("no graph, no section")
	}
}

func TestAutomationAccountsSectionDropsExceptedFindings(t *testing.T) {
	e := newExceptionEnv(t)
	svc := acctService(t, e, acctDeps())
	src := newAutomationAccountsSource(acctDeps(), nil, svc)
	ctx := context.Background()
	if s := src.Section(ctx, AuthPrincipal{Tenant: "acme"}, acctNow); s.StandingSuperuser != 1 {
		t.Fatalf("before: %+v", s)
	}
	if err := e.store.Create(ctx, FindingException{
		ID: "exc-1", TargetType: FindingExceptionTargetCredential, TargetID: "ca", FindingCode: AccountStandingSuperuser,
		JustificationCode: JustificationRiskAccepted, CreatedBy: "x", CreatedAt: acctNow.Format(time.RFC3339),
		ExpiresAt: acctNow.Add(24 * time.Hour).Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	s := src.Section(ctx, AuthPrincipal{Tenant: "acme"}, acctNow)
	if s.StandingSuperuser != 0 || s.OpenFindings[AccountStandingSuperuser] != 0 {
		t.Fatalf("an accepted risk is not open: %+v", s)
	}

	risks := src.credentialAcceptedRisks(ctx, e.store, cryptoinventory.Scope{Tenant: "acme"}, acctNow)
	if len(risks) != 1 || risks[0].TargetLabel != "acme-key" || risks[0].TargetType != FindingExceptionTargetCredential {
		t.Fatalf("acme risks: %+v", risks)
	}
	if got := src.credentialAcceptedRisks(ctx, e.store, cryptoinventory.Scope{Tenant: "beta"}, acctNow); len(got) != 0 {
		t.Fatalf("beta pack names acme's account: %+v", got)
	}
	if got := src.credentialAcceptedRisks(ctx, e.store, cryptoinventory.Scope{All: true}, acctNow); len(got) != 1 {
		t.Fatalf("fleet pack: %+v", got)
	}
	if got := (*automationAccountsSource)(nil).credentialAcceptedRisks(ctx, e.store, cryptoinventory.Scope{All: true}, acctNow); got != nil {
		t.Fatalf("no source: %+v", got)
	}
}

func TestEvidencePlanSnapshotAndNote(t *testing.T) {
	ctx := context.Background()
	ps := newPlanStore(t)
	src := newAutomationAccountsSource(acctDeps(), ps, nil)

	if p := src.EvidencePlan(ctx, "acme"); p == nil || p.Note != "no privilege plan snapshot" || p.Snapshot != nil || p.SHA256 != "" {
		t.Fatalf("none yet: %+v", p)
	}
	if p := (*automationAccountsSource)(nil).EvidencePlan(ctx, "acme"); p == nil || p.Note != noPrivilegePlanNote {
		t.Fatalf("no source: %+v", p)
	}
	snapshot(t, ps, "beta", 9)
	if p := src.EvidencePlan(ctx, "acme"); p.Snapshot != nil {
		t.Fatalf("another tenant's snapshot in the pack: %+v", p)
	}
	rec := snapshot(t, ps, "acme", 5)
	p := src.EvidencePlan(ctx, "acme")
	if p.ID != rec.ID || p.SHA256 != rec.SHA256 || p.Snapshot == nil || p.Snapshot.Summary.HostsLosingRoot != 5 || p.Note != "" {
		t.Fatalf("snapshot: %+v", p)
	}

	// A tampered row yields a note and no plan, never the altered body.
	if _, err := ps.db.Exec(`UPDATE privilege_plans SET snapshot_json = replace(snapshot_json, 'acme', 'evil') WHERE id = ?`, rec.ID); err != nil {
		t.Fatal(err)
	}
	if p := src.EvidencePlan(ctx, "acme"); p.Snapshot != nil || p.SHA256 != "" || !strings.Contains(p.Note, "integrity") {
		t.Fatalf("tampered: %+v", p)
	}
}

func TestEvidenceAndExecutiveSummaryPDFsRenderTheNewSections(t *testing.T) {
	s := acmeSection(t)
	if b, err := renderExecutiveSummaryPDF(ExecutiveSummary{Org: "Example", AutomationAccounts: &s}, acctNow); err != nil || len(b) == 0 {
		t.Fatalf("executive summary pdf: %v", err)
	}
	plan := &EvidencePrivilegePlan{ID: "plan-1", CreatedAt: "2026-12-01T00:00:00Z", SHA256: strings.Repeat("a", 64),
		Snapshot: &PrivilegePlan{Summary: PlanSummary{Accounts: 1, Hosts: 2}}}
	for _, p := range []*EvidencePrivilegePlan{nil, {Note: noPrivilegePlanNote}, plan} {
		if b, err := renderComplianceEvidencePDF(ComplianceEvidenceReport{Framework: "soc2", PrivilegePlan: p}, 0, acctNow); err != nil || len(b) == 0 {
			t.Fatalf("evidence pdf: %v", err)
		}
	}
}

func TestAccessReviewReportCarriesAutomationAccounts(t *testing.T) {
	src := newAutomationAccountsSource(acctDeps(), nil, nil)
	d := accessReviewDeps{users: &stubUserProvider{}, audit: &memAuditProvider{}, automation: src}
	rep, err := BuildAccessReport(context.Background(), d, AuthPrincipal{ID: "t", Tenant: "beta"}, arNow.AddDate(0, 0, -90), arNow, arNow, 90)
	if err != nil {
		t.Fatal(err)
	}
	if rep.AutomationAccounts == nil || rep.AutomationAccounts.Accounts != 1 {
		t.Fatalf("beta section: %+v", rep.AutomationAccounts)
	}
	d.automation = nil
	rep, _ = BuildAccessReport(context.Background(), d, arAdmin(), arNow.AddDate(0, 0, -90), arNow, arNow, 90)
	if rep.AutomationAccounts != nil {
		t.Fatal("no source, no section")
	}
}

func TestEstateCountsStandForAccountFindingsWithoutAssets(t *testing.T) {
	e := newExceptionEnv(t)
	svc := acctService(t, e, acctDeps())
	ctx := context.Background()
	counts, err := svc.EstateCounts(ctx, cryptoinventory.Scope{Tenant: "acme"}, acctNow)
	if err != nil {
		t.Fatal(err)
	}
	if counts == nil || counts.OpenHigh != 1 || counts.OpenFindings == 0 || counts.Keys != 0 || counts.Sources != 0 {
		t.Fatalf("a tenant with accounts but no crypto assets still gets counts: %+v", counts)
	}
	if got, err := svc.EstateCounts(ctx, cryptoinventory.Scope{Tenant: "initech"}, acctNow); err != nil || got != nil {
		t.Fatalf("a tenant with nothing gets no block: %+v %v", got, err)
	}
}

func TestPrivilegedCredentialRowCarriesAccountFacts(t *testing.T) {
	targets, creds := winrmTestStores(t)
	ctx := context.Background()
	if _, err := creds.Create(ctx, "c-a", "c-a", CredentialTypeSSHKey, "tenant-a", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	_ = creds.SetPrivileged(ctx, "c-a", true, "uid 0", "auto:preflight")
	meta, err := creds.Get(ctx, "c-a")
	if err != nil {
		t.Fatal(err)
	}
	got := buildPrivilegedCredentialsSummary(ctx, AuthPrincipal{Tenant: "tenant-a", SuperAdmin: true}, creds, targets)
	if got == nil || len(got.Credentials) != 1 {
		t.Fatalf("%+v", got)
	}
	row := got.Credentials[0]
	if row.SecretChangedAt != meta.SecretChangedAt || row.SecretChangedApprox != meta.SecretChangedApprox || row.LastUsedAt != meta.LastUsedAt || row.BootstrapState != meta.BootstrapState {
		t.Fatalf("row %+v differs from meta %+v", row, meta)
	}
	raw, _ := json.Marshal(got)
	if !strings.Contains(string(raw), "secret_changed_at") && meta.SecretChangedAt != "" {
		t.Fatalf("secret age missing from %s", raw)
	}
}
