// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"kryptkeeper/internal/cryptoinventory"
	"kryptkeeper/internal/cryptopolicy"
	"kryptkeeper/internal/privexec"
)

var acctNow = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func daysAgo(n int) string {
	return acctNow.Add(-time.Duration(n) * 24 * time.Hour).Format(time.RFC3339)
}

func acctCodes(fs []AccountFinding) []string {
	out := make([]string, len(fs))
	for i, f := range fs {
		out[i] = f.Code
	}
	return out
}

func hasCode(fs []AccountFinding, code string) bool {
	for _, f := range fs {
		if f.Code == code {
			return true
		}
	}
	return false
}

// healthy is an account that raises nothing.
func healthyAccount() AccessAccount {
	return AccessAccount{
		CredentialID: "c1", Name: "deploy", Type: CredentialTypeSSHKey, Tenant: DefaultTenant, Source: "local",
		CreatedAt: daysAgo(100), SecretChangedAt: daysAgo(10), LastUsedAt: daysAgo(1),
		Hosts: []AccessHost{{TargetID: "t1", TargetName: "web", Platform: AccessPlatformLinux, PrivilegeClass: privexec.ClassHelper}},
	}
}

func planFor(credID, targetID, proposed string) PrivilegePlan {
	return PrivilegePlan{Hosts: []PlanHost{{CurrentCredentialID: credID, TargetID: targetID, ProposedClass: proposed}}}
}

func TestEvaluateAccountFindingsTable(t *testing.T) {
	pol := AccountPolicy{SecretMaxAgeDays: 365, UnusedDays: 90}
	cases := []struct {
		name   string
		mutate func(a *AccessAccount)
		plan   PrivilegePlan
		want   []string // exact set of codes
		sev    map[string]string
	}{
		{"healthy", func(a *AccessAccount) {}, planFor("c1", "t1", privexec.ClassHelper), nil, nil},
		{"standing root", func(a *AccessAccount) { a.Hosts[0].PrivilegeClass = privexec.ClassRoot },
			planFor("c1", "t1", privexec.ClassRoot), []string{AccountStandingSuperuser}, map[string]string{AccountStandingSuperuser: "high"}},
		{"standing sudo_all and broader than needed", func(a *AccessAccount) { a.Hosts[0].PrivilegeClass = privexec.ClassSudoAll },
			planFor("c1", "t1", privexec.ClassHelper), []string{AccountBroaderThanNeeded, AccountStandingSuperuser}, map[string]string{AccountBroaderThanNeeded: "medium"}},
		{"sudo_broad is broader but not standing superuser", func(a *AccessAccount) { a.Hosts[0].PrivilegeClass = privexec.ClassSudoBroad },
			planFor("c1", "t1", privexec.ClassHelper), []string{AccountBroaderThanNeeded}, nil},
		{"windows admin is a standing superuser and broader than the plan", func(a *AccessAccount) { a.Hosts[0].PrivilegeClass = "admin" },
			planFor("c1", "t1", "limited"), []string{AccountBroaderThanNeeded, AccountStandingSuperuser}, nil},
		{"windows limited matches the plan", func(a *AccessAccount) { a.Hosts[0].PrivilegeClass = "limited" },
			planFor("c1", "t1", "limited"), nil, nil},
		{"bootstrap active in window", func(a *AccessAccount) {
			a.Hosts[0].PrivilegeClass = privexec.ClassRoot
			a.BootstrapState, a.BootstrapExpiresAt = BootstrapStateActive, acctNow.Add(time.Hour).Format(time.RFC3339)
		}, planFor("c1", "t1", privexec.ClassHelper), []string{AccountBroaderThanNeeded}, nil},
		{"bootstrap active but past expiry", func(a *AccessAccount) {
			a.Hosts[0].PrivilegeClass = privexec.ClassRoot
			a.BootstrapState, a.BootstrapExpiresAt = BootstrapStateActive, acctNow.Add(-time.Hour).Format(time.RFC3339)
		}, planFor("c1", "t1", privexec.ClassRoot), []string{AccountStandingSuperuser}, nil},
		{"bootstrap expired, source not confirmed", func(a *AccessAccount) { a.BootstrapState = BootstrapStateExpired },
			PrivilegePlan{}, []string{AccountBootstrapNotDisabled}, map[string]string{AccountBootstrapNotDisabled: "high"}},
		{"bootstrap retired, source confirmed", func(a *AccessAccount) {
			a.BootstrapState, a.SourceDisabledConfirmedAt = BootstrapStateRetired, daysAgo(1)
		}, PrivilegePlan{}, nil, nil},
		{"never rotated, exact", func(a *AccessAccount) { a.CreatedAt, a.SecretChangedAt = daysAgo(400), daysAgo(400) },
			PrivilegePlan{}, []string{AccountNeverRotated}, nil},
		{"never rotated, approximate backfill", func(a *AccessAccount) {
			a.CreatedAt, a.SecretChangedAt, a.SecretChangedApprox = daysAgo(500), daysAgo(400), true
		}, PrivilegePlan{}, []string{AccountNeverRotated}, nil},
		{"never rotated but young", func(a *AccessAccount) { a.CreatedAt, a.SecretChangedAt = daysAgo(30), daysAgo(30) },
			PrivilegePlan{}, nil, nil},
		{"secret age exceeded", func(a *AccessAccount) { a.CreatedAt, a.SecretChangedAt = daysAgo(900), daysAgo(400) },
			PrivilegePlan{}, []string{AccountSecretAgeExceeded}, nil},
		{"PAM-backed account gets no rotation finding", func(a *AccessAccount) {
			a.Source, a.CreatedAt, a.SecretChangedAt = "vault_kv2", daysAgo(900), daysAgo(900)
		}, PrivilegePlan{}, nil, nil},
		{"unused: old last use", func(a *AccessAccount) { a.LastUsedAt = daysAgo(120) },
			PrivilegePlan{}, []string{AccountUnused}, map[string]string{AccountUnused: "low"}},
		{"unused: never used and old", func(a *AccessAccount) { a.LastUsedAt, a.CreatedAt, a.SecretChangedAt = "", daysAgo(120), daysAgo(120) },
			PrivilegePlan{}, []string{AccountUnused}, nil},
		{"never used but new", func(a *AccessAccount) { a.LastUsedAt, a.CreatedAt, a.SecretChangedAt = "", daysAgo(5), daysAgo(5) },
			PrivilegePlan{}, nil, nil},
		{"orphaned", func(a *AccessAccount) { a.Hosts = nil }, PrivilegePlan{}, []string{AccountOrphaned}, map[string]string{AccountOrphaned: "low"}},
		{"connector keeps it referenced", func(a *AccessAccount) {
			a.Hosts = nil
			a.Connectors = []AccessConnectorRef{{Kind: AccessRefITSM, ID: "i", Name: "jira"}}
		}, PrivilegePlan{}, nil, nil},
		{"long lived cloud key", func(a *AccessAccount) {
			a.Type, a.Hosts = CredentialTypeCloudIAM, nil
			a.CryptoSources = []AccessSourceRef{{SourceID: "s1", Provider: "aws"}}
		}, PrivilegePlan{}, []string{AccountLongLivedCloudKey}, map[string]string{AccountLongLivedCloudKey: "medium"}},
		{"external cloud credential is not a stored key", func(a *AccessAccount) {
			a.Type, a.Hosts, a.Source = CredentialTypeCloudIAM, nil, "vault_kv2"
			a.CryptoSources = []AccessSourceRef{{SourceID: "s1", Provider: "aws"}}
		}, PrivilegePlan{}, nil, nil},
		{"cloud key no source uses is only orphaned", func(a *AccessAccount) { a.Type, a.Hosts = CredentialTypeCloudIAM, nil },
			PrivilegePlan{}, []string{AccountOrphaned}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a := healthyAccount()
			c.mutate(&a)
			got := EvaluateAccountFindings(AccessGraph{Tenant: DefaultTenant, Accounts: []AccessAccount{a}}, c.plan, pol, acctNow)
			codes := acctCodes(got)
			if len(codes) != len(c.want) {
				t.Fatalf("codes = %v, want %v", codes, c.want)
			}
			for _, w := range c.want {
				if !hasCode(got, w) {
					t.Fatalf("codes = %v, want %v", codes, c.want)
				}
			}
			for _, f := range got {
				if want, ok := c.sev[f.Code]; ok && f.Severity != want {
					t.Errorf("%s severity = %s, want %s", f.Code, f.Severity, want)
				}
				if f.Today != (f.Severity == "high" || f.Severity == "critical") {
					t.Errorf("%s today = %v at severity %s", f.Code, f.Today, f.Severity)
				}
			}
		})
	}
}

func TestAccountFindingsApproximateWording(t *testing.T) {
	a := healthyAccount()
	a.CreatedAt, a.SecretChangedAt, a.SecretChangedApprox = daysAgo(500), daysAgo(400), true
	got := EvaluateAccountFindings(AccessGraph{Accounts: []AccessAccount{a}}, PrivilegePlan{}, AccountPolicy{}, acctNow)
	if len(got) != 1 || !strings.Contains(got[0].Message, "approximately") {
		t.Fatalf("got %+v", got)
	}
	exact := healthyAccount()
	exact.CreatedAt, exact.SecretChangedAt = daysAgo(400), daysAgo(400)
	got = EvaluateAccountFindings(AccessGraph{Accounts: []AccessAccount{exact}}, PrivilegePlan{}, AccountPolicy{}, acctNow)
	if len(got) != 1 || strings.Contains(got[0].Message, "approximately") {
		t.Fatalf("exact secret age must not say approximate: %+v", got)
	}
}

func TestAccountPolicyFromDefaultsAndLimits(t *testing.T) {
	if p := AccountPolicyFrom(cryptopolicy.Settings{}); p.SecretMaxAgeDays != 365 || p.UnusedDays != 90 {
		t.Fatalf("zero settings must take defaults: %+v", p)
	}
	if p := AccountPolicyFrom(cryptopolicy.Settings{AccountSecretMaxAgeDays: 30, AccountUnusedDays: 7}); p.SecretMaxAgeDays != 30 || p.UnusedDays != 7 {
		t.Fatalf("explicit settings kept: %+v", p)
	}
	// A shorter limit raises what the default would not.
	a := healthyAccount()
	a.CreatedAt, a.SecretChangedAt = daysAgo(200), daysAgo(100)
	if got := EvaluateAccountFindings(AccessGraph{Accounts: []AccessAccount{a}}, PrivilegePlan{}, AccountPolicy{SecretMaxAgeDays: 30, UnusedDays: 90}, acctNow); !hasCode(got, AccountSecretAgeExceeded) {
		t.Fatalf("30 day limit not applied: %+v", got)
	}
}

// acctService wires the findings view over the fake graph.
func acctService(t *testing.T, e *exceptionEnv, deps fakeAccessDeps) *CryptoInventoryService {
	t.Helper()
	return &CryptoInventoryService{
		Store: e.cryptoStore(t), exceptions: e.store,
		accounts: &graphAccountFindings{deps: deps},
	}
}

func acctDeps() fakeAccessDeps {
	d := twoTenantDeps()
	for i := range d.creds {
		d.creds[i].CreatedAt = daysAgo(10)
	}
	return d
}

func TestAccountFindingsReachCryptoViewsTenantScopedAndLeakNothing(t *testing.T) {
	e := newExceptionEnv(t)
	svc := acctService(t, e, acctDeps())
	ctx := context.Background()

	acme, err := svc.Findings(ctx, cryptoinventory.Scope{Tenant: "acme"}, acctNow)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range acme {
		if f.TargetType != FindingExceptionTargetCredential || f.AssetID != "ca" || f.Tenant != "acme" {
			t.Fatalf("acme scope shows %+v", f)
		}
	}
	if len(acme) == 0 || acme[0].Code != AccountStandingSuperuser || !acme[0].Today {
		t.Fatalf("expected a Today standing_superuser for acme: %+v", acme)
	}

	all, err := svc.Findings(ctx, cryptoinventory.Scope{All: true}, acctNow)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, f := range all {
		seen[f.AssetID] = true
	}
	if !seen["ca"] || !seen["cb"] {
		t.Fatalf("all-tenant scope lost a tenant: %v", seen)
	}

	// Counts feed the summary, and so the report and trend snapshot.
	sum := buildCryptoSummary(nil, acme, nil, acctNow)
	if sum.Findings.BySeverity["high"] == 0 || sum.Findings.Today == 0 {
		t.Fatalf("summary does not count account findings: %+v", sum.Findings)
	}

	raw, _ := json.Marshal(all)
	if strings.Contains(string(raw), accessTestSecret) {
		t.Fatal("a credential secret reached the findings output")
	}
}

func TestAccountFindingExceptionSuppresses(t *testing.T) {
	e := newExceptionEnv(t)
	svc := acctService(t, e, acctDeps())
	ctx := context.Background()
	if err := e.store.Create(ctx, FindingException{
		ID: "exc-1", TargetType: FindingExceptionTargetCredential, TargetID: "ca", FindingCode: AccountStandingSuperuser,
		JustificationCode: JustificationRiskAccepted, CreatedBy: "x", CreatedAt: acctNow.Format(time.RFC3339),
		ExpiresAt: time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	got, err := svc.Findings(ctx, cryptoinventory.Scope{All: true}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range got {
		switch {
		case f.AssetID == "ca" && f.Code == AccountStandingSuperuser:
			if !f.Suppressed || f.ExceptionID == "" {
				t.Fatalf("exception did not suppress: %+v", f)
			}
		case f.AssetID == "cb" && f.Code == AccountStandingSuperuser:
			if f.Suppressed {
				t.Fatalf("another account's finding suppressed: %+v", f)
			}
		}
	}
	// The exception does not cover another code on the same account.
	sum := buildCryptoSummary(nil, got, nil, time.Now())
	if sum.Findings.Suppressed == 0 {
		t.Fatalf("suppressed not counted: %+v", sum.Findings)
	}
}

func credExcBody(id, code string) []byte {
	b, _ := json.Marshal(exceptionRequest{
		TargetType: FindingExceptionTargetCredential, TargetID: id, FindingCode: code,
		JustificationCode: JustificationRiskAccepted, JustificationNote: "bootstrap window",
		ExpiresAt: time.Now().UTC().Add(30 * 24 * time.Hour).Format(time.RFC3339),
	})
	return b
}

func TestCredentialExceptionRoutesTenantGate(t *testing.T) {
	e := newExceptionEnv(t)
	acme, acme2, globex := setupExceptionTenants(t, e)
	ctx := context.Background()
	creds := &sqliteOutboundCredentialStore{db: e.store.db, passphrase: []byte("exception-test-passphrase-32by!!")}
	if err := creds.EnsureSchema(ctx); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ id, tenant string }{{"cred-acme", "acme"}, {"cred-globex", "globex"}} {
		if _, err := creds.Create(ctx, c.id, c.id, CredentialTypeSSHKey, c.tenant, []byte(accessTestSecret)); err != nil {
			t.Fatal(err)
		}
	}

	foreign := e.do(tenantReq(acme, "acme", http.MethodPost, "/api/v1/exceptions", credExcBody("cred-globex", AccountStandingSuperuser)))
	missing := e.do(tenantReq(acme, "acme", http.MethodPost, "/api/v1/exceptions", credExcBody("no-such-cred", AccountStandingSuperuser)))
	if foreign.Code != http.StatusNotFound || missing.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant %d, missing %d", foreign.Code, missing.Code)
	}
	if strings.ReplaceAll(foreign.Body.String(), "cred-globex", "X") != strings.ReplaceAll(missing.Body.String(), "no-such-cred", "X") {
		t.Fatalf("refusal differs: %q vs %q", foreign.Body.String(), missing.Body.String())
	}
	if c := e.do(tenantReq(acme, "acme", http.MethodPost, "/api/v1/exceptions", credExcBody("cred-acme", "account.*"))).Code; c != http.StatusBadRequest {
		t.Fatalf("wildcard code: %d", c)
	}

	pid := e.propose(t, acme, credExcBody("cred-acme", AccountStandingSuperuser))
	if rec := e.do(tenantReq(globex, "globex", http.MethodPost, "/api/v1/pending-actions/"+pid+"/approve", nil)); rec.Code != http.StatusNotFound {
		t.Fatalf("globex approving acme's proposal: %d", rec.Code)
	}
	if rec := e.do(tenantReq(acme2, "acme", http.MethodPost, "/api/v1/pending-actions/"+pid+"/approve", nil)); rec.Code != http.StatusOK {
		t.Fatalf("acme approve: %d %s", rec.Code, rec.Body.String())
	}
	rec := e.do(tenantReq(acme, "acme", http.MethodGet, "/api/v1/exceptions", nil))
	var list struct{ Data []exceptionView }
	_ = json.Unmarshal(rec.Body.Bytes(), &list)
	if len(list.Data) != 1 || list.Data[0].TargetLabel != "cred-acme" || list.Data[0].TargetType != FindingExceptionTargetCredential {
		t.Fatalf("list: %s", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), accessTestSecret) {
		t.Fatal("secret in exception list")
	}
	tenants, _ := e.store.TenantsByID(ctx)
	for _, stamp := range tenants {
		if stamp != "acme" {
			t.Fatalf("stamp = %v", tenants)
		}
	}
}
