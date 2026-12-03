// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"time"

	"kryptkeeper/internal/cryptoinventory"
	"kryptkeeper/internal/cryptopolicy"
	"kryptkeeper/internal/logging"
	"kryptkeeper/internal/privexec"
)

// W43-11 (D-355): findings on automation accounts. Like crypto findings they
// are a pure function of stored facts (the access graph, the privilege plan
// and the tenant's policy), so one clears the moment the fact behind it
// changes. Nothing here reads a credential's payload.

// Account finding codes.
const (
	AccountStandingSuperuser    = "account.standing_superuser"
	AccountBroaderThanNeeded    = "account.broader_than_needed"
	AccountBootstrapNotDisabled = "account.bootstrap_not_disabled"
	AccountNeverRotated         = "account.never_rotated"
	AccountSecretAgeExceeded    = "account.secret_age_exceeded"
	AccountUnused               = "account.unused"
	AccountOrphaned             = "account.orphaned"
	AccountLongLivedCloudKey    = "account.long_lived_cloud_key"
)

// AccountFindingCodes lists every account finding code.
var AccountFindingCodes = []string{
	AccountStandingSuperuser, AccountBroaderThanNeeded, AccountBootstrapNotDisabled, AccountNeverRotated,
	AccountSecretAgeExceeded, AccountUnused, AccountOrphaned, AccountLongLivedCloudKey,
}

var accountSeverities = map[string]string{
	AccountStandingSuperuser: cryptoinventory.SeverityHigh, AccountBroaderThanNeeded: cryptoinventory.SeverityMedium,
	AccountBootstrapNotDisabled: cryptoinventory.SeverityHigh, AccountNeverRotated: cryptoinventory.SeverityMedium,
	AccountSecretAgeExceeded: cryptoinventory.SeverityMedium, AccountUnused: cryptoinventory.SeverityLow,
	AccountOrphaned: cryptoinventory.SeverityLow, AccountLongLivedCloudKey: cryptoinventory.SeverityMedium,
}

// AccountPolicy carries the two ages findings need.
type AccountPolicy struct {
	SecretMaxAgeDays int
	UnusedDays       int
}

// AccountPolicyFrom reads the ages from a tenant's crypto policy; zero values
// (a policy row from before they existed) take the defaults.
func AccountPolicyFrom(s cryptopolicy.Settings) AccountPolicy {
	d := cryptopolicy.DefaultSettings()
	p := AccountPolicy{SecretMaxAgeDays: s.AccountSecretMaxAgeDays, UnusedDays: s.AccountUnusedDays}
	if p.SecretMaxAgeDays <= 0 {
		p.SecretMaxAgeDays = d.AccountSecretMaxAgeDays
	}
	if p.UnusedDays <= 0 {
		p.UnusedDays = d.AccountUnusedDays
	}
	return p
}

// AccountFinding is one finding on one automation account.
type AccountFinding struct {
	Code         string `json:"code"`
	Severity     string `json:"severity"`
	CredentialID string `json:"credential_id"`
	Tenant       string `json:"tenant"`
	Message      string `json:"message"`
	// Today says the finding is shown on the Today page (critical and high).
	Today bool `json:"today"`
}

// accountClassRank orders the privilege classes a scan records. Classes outside
// the table (the Windows and Kubernetes proposals) never compare.
var accountClassRank = map[string]int{
	"limited": 0, "admin": 4, privexec.ClassNone: 0, privexec.ClassHelper: 1, privexec.ClassSudoBroad: 2, privexec.ClassSudoAll: 3, privexec.ClassRoot: 4,
}

func parseAccountTime(s string) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339, s)
	return t, err == nil
}

func ageDays(from, now time.Time) int { return int(now.Sub(from).Hours() / 24) }

// EvaluateAccountFindings raises the findings of every account in g. plan must
// be the plan computed from g. The result is sorted by credential then code.
func EvaluateAccountFindings(g AccessGraph, plan PrivilegePlan, pol AccountPolicy, now time.Time) []AccountFinding {
	if pol.SecretMaxAgeDays <= 0 {
		pol.SecretMaxAgeDays = 365
	}
	if pol.UnusedDays <= 0 {
		pol.UnusedDays = 90
	}
	proposed := map[[2]string]string{}
	for _, h := range plan.Hosts {
		proposed[[2]string{h.CurrentCredentialID, h.TargetID}] = h.ProposedClass
	}

	var out []AccountFinding
	for _, a := range g.Accounts {
		add := func(code, msg string) {
			sev := accountSeverities[code]
			out = append(out, AccountFinding{Code: code, Severity: sev, CredentialID: a.CredentialID, Tenant: g.Tenant,
				Message: msg, Today: cryptoinventory.ReachesToday(sev)})
		}

		// A bootstrap account inside its window is meant to be broad (D-357).
		inWindow := false
		if exp, ok := parseAccountTime(a.BootstrapExpiresAt); a.BootstrapState == BootstrapStateActive && ok && now.Before(exp) {
			inWindow = true
		}
		var superHosts []string
		for _, h := range a.Hosts {
			if h.PrivilegeClass == privexec.ClassRoot || h.PrivilegeClass == privexec.ClassSudoAll || h.PrivilegeClass == "admin" {
				superHosts = append(superHosts, h.TargetName)
			}
		}
		if len(superHosts) > 0 && !inWindow {
			add(AccountStandingSuperuser, fmt.Sprintf("%s holds root or unrestricted sudo on %d host(s), for example %s.", a.Name, len(superHosts), superHosts[0]))
		}

		for _, h := range a.Hosts {
			want, ok := proposed[[2]string{a.CredentialID, h.TargetID}]
			cur, curKnown := accountClassRank[h.PrivilegeClass]
			need, needKnown := accountClassRank[want]
			if ok && curKnown && needKnown && cur > need {
				add(AccountBroaderThanNeeded, fmt.Sprintf("%s holds %s on %s; the plan needs %s.", a.Name, h.PrivilegeClass, h.TargetName, want))
				break
			}
		}

		if a.BootstrapState == BootstrapStateExpired || a.BootstrapState == BootstrapStateRetired {
			if a.SourceDisabledConfirmedAt == "" {
				add(AccountBootstrapNotDisabled, fmt.Sprintf("%s is %s here, but nobody has confirmed the account is disabled at its source.", a.Name, a.BootstrapState))
			}
		}

		if a.Source == "local" {
			evaluateAccountRotation(a, pol, now, add)
		}

		evaluateAccountUse(a, pol, now, add)

		if len(a.Hosts) == 0 && len(a.Connectors) == 0 && len(a.CryptoSources) == 0 {
			add(AccountOrphaned, fmt.Sprintf("Nothing references %s: no target, connector or crypto source uses it.", a.Name))
		}

		// The payload is never read, so the credential type stands in for the
		// key shape: a stored cloud_iam secret is a static key. A credential
		// fetched from an external manager each use is left out.
		if a.Type == CredentialTypeCloudIAM && a.Source == "local" && len(a.CryptoSources) > 0 {
			add(AccountLongLivedCloudKey, fmt.Sprintf("%s is a stored cloud access key that does not expire; prefer an assumed role or a federated, short-lived token.", a.Name))
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].CredentialID != out[j].CredentialID {
			return out[i].CredentialID < out[j].CredentialID
		}
		return out[i].Code < out[j].Code
	})
	return out
}

func evaluateAccountRotation(a AccessAccount, pol AccountPolicy, now time.Time, add func(code, msg string)) {
	created, haveCreated := parseAccountTime(a.CreatedAt)
	changed, haveChanged := parseAccountTime(a.SecretChangedAt)
	approx := a.SecretChangedApprox
	if !haveChanged {
		if !haveCreated {
			return
		}
		changed, approx = created, true
	}
	never := approx || (haveCreated && changed.Equal(created))
	days := ageDays(changed, now)
	if days <= pol.SecretMaxAgeDays {
		return
	}
	word := ""
	if approx {
		word = "approximately "
	}
	if never {
		add(AccountNeverRotated, fmt.Sprintf("The secret of %s has not changed since it was created, %s%d days ago (limit %d).", a.Name, word, days, pol.SecretMaxAgeDays))
		return
	}
	add(AccountSecretAgeExceeded, fmt.Sprintf("The secret of %s last changed %s%d days ago (limit %d).", a.Name, word, days, pol.SecretMaxAgeDays))
}

func evaluateAccountUse(a AccessAccount, pol AccountPolicy, now time.Time, add func(code, msg string)) {
	if used, ok := parseAccountTime(a.LastUsedAt); ok {
		if days := ageDays(used, now); days > pol.UnusedDays {
			add(AccountUnused, fmt.Sprintf("%s was last used %d days ago (limit %d).", a.Name, days, pol.UnusedDays))
		}
		return
	}
	if created, ok := parseAccountTime(a.CreatedAt); ok {
		if days := ageDays(created, now); days > pol.UnusedDays {
			add(AccountUnused, fmt.Sprintf("%s has not been used since it was created %d days ago (limit %d).", a.Name, days, pol.UnusedDays))
		}
	}
}

// accountFindingSource computes the account findings of one tenant.
type accountFindingSource interface {
	// Tenants lists the tenants that own at least one account.
	Tenants(ctx context.Context) ([]string, error)
	AccountFindings(ctx context.Context, tenant string, pol AccountPolicy, now time.Time) ([]AccountFinding, error)
}

// graphAccountFindings builds the graph and plan per tenant from the same
// store reads the access API uses.
type graphAccountFindings struct {
	deps    accessGraphDeps
	posture PostureLookup
}

func (s *graphAccountFindings) Tenants(ctx context.Context) ([]string, error) {
	creds, err := s.deps.AccessCredentials(ctx, "")
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []string
	for _, c := range creds {
		if t := normalizeTenant(c.Tenant); !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	sort.Strings(out)
	return out, nil
}

func (s *graphAccountFindings) AccountFindings(ctx context.Context, tenant string, pol AccountPolicy, now time.Time) ([]AccountFinding, error) {
	g, err := BuildAccessGraph(ctx, s.deps, tenant)
	if err != nil {
		return nil, err
	}
	return EvaluateAccountFindings(g, ComputePrivilegePlan(g, s.posture, now), pol, now), nil
}

// newAccountFindingsFromEnv opens the account findings source on the targets
// database, where outbound credentials and managed targets live. A nil result
// leaves crypto findings working without account findings.
func newAccountFindingsFromEnv(creds OutboundCredentialStore) accountFindingSource {
	if creds == nil {
		return nil
	}
	state := newDBProviderState[*dbAccessGraphDeps](
		"account-findings",
		func() (string, error) {
			return resolveSQLiteDSNFromEnv("APP_TARGETS_DB_DSN", "KRYPTKEEPER_DATA_DIR", "kryptkeeper.db")
		},
		func() string {
			return resolvePostgresDSNFromEnv("APP_TARGETS_DB_DSN", "KRYPTKEEPER_DB_DSN", "DATABASE_URL")
		},
		fmt.Errorf("postgres mode requires APP_TARGETS_DB_DSN, KRYPTKEEPER_DB_DSN, or DATABASE_URL"),
		func(db *sql.DB) *dbAccessGraphDeps { return newDBAccessGraphDeps(db, false, creds, nil, nil, nil) },
		func(db *sql.DB) *dbAccessGraphDeps { return newDBAccessGraphDeps(db, true, creds, nil, nil, nil) },
	)
	if state.openErr != nil || state.store == nil {
		logging.Warnf("account findings unavailable: %v", state.openErr)
		return nil
	}
	return &graphAccountFindings{deps: state.store}
}

// accountFindings evaluates the account findings in scope as CryptoFindings,
// so they flow through the same suppression, first-seen, summary, Today and
// trend paths as every other crypto finding.
func (s *CryptoInventoryService) accountFindings(ctx context.Context, scope cryptoinventory.Scope, now time.Time) []CryptoFinding {
	if s.accounts == nil {
		return nil
	}
	var tenants []string
	if scope.All {
		var err error
		if tenants, err = s.accounts.Tenants(ctx); err != nil {
			logging.Warnf("account findings: tenants unreadable, none raised: %v", err)
			return nil
		}
	} else {
		tenants = []string{normalizeTenant(scope.Tenant)}
	}
	settings := &cryptoSettingsCache{svc: s, by: map[string]cryptopolicy.Settings{}}
	var out []CryptoFinding
	for _, t := range tenants {
		found, err := s.accounts.AccountFindings(ctx, t, AccountPolicyFrom(settings.get(ctx, cryptoTenant(t))), now)
		if err != nil {
			logging.Warnf("account findings: a tenant's accounts are unreadable, none raised: %v", err)
			continue
		}
		for _, f := range found {
			out = append(out, CryptoFinding{
				Finding:    cryptoinventory.Finding{Code: f.Code, Severity: f.Severity, AssetID: f.CredentialID, Message: f.Message, Today: f.Today},
				Tenant:     cryptoTenant(f.Tenant),
				TargetType: FindingExceptionTargetCredential,
			})
		}
	}
	return out
}
