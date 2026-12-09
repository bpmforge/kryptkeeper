// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"kryptkeeper/internal/logging"
)

// W43-13 (D-355, D-356): the access API. It exposes the computed access graph
// (who reaches what) and immutable privilege plan snapshots. Reading needs
// report.read AND credential.list: the report reveals which account reaches
// which host. Nothing here resolves a credential, and no response type has a
// field that could hold a secret or an envelope.

const (
	permCredentialList = "credential.list"
	permReportRead     = "report.read"
)

// accessFindingsFunc returns the open finding codes per credential id for a
// tenant's accounts. It is injected so the account findings (W43-11) plug in
// without this file knowing them; nil or a nil result means none.
type accessFindingsFunc func(ctx context.Context, tenant string, accounts []AccessAccount) map[string][]string

type accessHandlers struct {
	auth     *Authenticator
	roles    *CustomRoleStore
	deps     accessGraphDeps
	plans    *PrivilegePlanStore
	audit    AuditProvider
	findings accessFindingsFunc
	now      func() time.Time
}

// accessAccountSummary is one row of the account list.
type accessAccountSummary struct {
	CredentialID        string   `json:"credential_id"`
	Name                string   `json:"name"`
	Type                string   `json:"type"`
	Source              string   `json:"source"`
	Privileged          bool     `json:"privileged"`
	PrivilegedReason    string   `json:"privileged_reason,omitempty"`
	SecretChangedAt     string   `json:"secret_changed_at,omitempty"`
	SecretChangedApprox bool     `json:"secret_changed_approx,omitempty"`
	LastUsedAt          string   `json:"last_used_at,omitempty"`
	BootstrapState      string   `json:"bootstrap_state,omitempty"`
	BootstrapExpiresAt  string   `json:"bootstrap_expires_at,omitempty"`
	HostCount           int      `json:"host_count"`
	ConnectorCount      int      `json:"connector_count"`
	CryptoSourceCount   int      `json:"crypto_source_count"`
	ItemCount           int      `json:"item_count"`
	TopPrivilegeClass   string   `json:"top_privilege_class,omitempty"`
	Findings            []string `json:"findings"`
}

type accessAccountDetail struct {
	AccessAccount
	Findings []string `json:"findings"`
}

func (h *accessHandlers) findingsFor(ctx context.Context, tenant string, accounts []AccessAccount) map[string][]string {
	if h.findings == nil {
		return nil
	}
	return h.findings(ctx, tenant, accounts)
}

func codesOf(m map[string][]string, id string) []string {
	out := append([]string{}, m[id]...)
	sort.Strings(out)
	return out
}

// accessClassRank orders privilege classes so a list row can show the widest.
var accessClassRank = map[string]int{"": 0, "none": 1, "limited": 1, "read_only": 2, "helper": 3, "sudo_limited": 4, "sudo_broad": 5, "sudo_all": 6, "admin": 6, "root": 7}

func topClass(a AccessAccount) string {
	best := ""
	for _, h := range a.Hosts {
		if accessClassRank[h.PrivilegeClass] > accessClassRank[best] {
			best = h.PrivilegeClass
		}
	}
	return best
}

// gate authenticates and requires report.read and credential.list. It writes
// the refusal and audits it itself.
func (h *accessHandlers) gate(w http.ResponseWriter, r *http.Request, action, resType, resID string, extra ...string) (AuthPrincipal, bool) {
	pd, err := h.auth.AuthenticatePrincipalDetails(r, time.Now())
	if err != nil {
		emitAuditEvent(r, h.audit, "", action, resType, resID, AuditOutcomeDenied)
		writeUnauthorized(w)
		return AuthPrincipal{}, false
	}
	perms, admin := principalPermissions(pd, h.roles)
	need := append([]string{permReportRead, permCredentialList}, extra...)
	for _, p := range need {
		if !admin && !perms[p] {
			emitAuditEventDetail(r, h.audit, pd.ID, action, resType, resID, AuditOutcomeDenied, "needs="+p)
			writeForbidden(w, "report.read and credential.list permissions required")
			return AuthPrincipal{}, false
		}
	}
	if h.deps == nil {
		emitAuditEvent(r, h.audit, pd.ID, action, resType, resID, AuditOutcomeFailure)
		writeServiceUnavailable(w, "access data unavailable")
		return AuthPrincipal{}, false
	}
	return pd, true
}

func (h *accessHandlers) unavailable(w http.ResponseWriter, r *http.Request, pd AuthPrincipal, action, resType, resID string, err error) {
	logging.Warnf("access %s: %v", action, err)
	emitAuditEvent(r, h.audit, pd.ID, action, resType, resID, AuditOutcomeFailure)
	writeServiceUnavailable(w, "access data unavailable")
}

func (h *accessHandlers) graph(r *http.Request, pd AuthPrincipal) (AccessGraph, error) {
	return BuildAccessGraph(r.Context(), h.deps, pd.Tenant)
}

func (h *accessHandlers) accounts(w http.ResponseWriter, r *http.Request) {
	const action = "access.account.list"
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w, http.MethodGet)
		return
	}
	pd, ok := h.gate(w, r, action, "access_account", "-")
	if !ok {
		return
	}
	g, err := h.graph(r, pd)
	if err != nil {
		h.unavailable(w, r, pd, action, "access_account", "-", err)
		return
	}
	found := h.findingsFor(r.Context(), g.Tenant, g.Accounts)
	out := make([]accessAccountSummary, 0, len(g.Accounts))
	for _, a := range g.Accounts {
		out = append(out, accessAccountSummary{
			CredentialID: a.CredentialID, Name: a.Name, Type: a.Type, Source: a.Source,
			Privileged: a.Privileged, PrivilegedReason: a.PrivilegedReason,
			SecretChangedAt: a.SecretChangedAt, SecretChangedApprox: a.SecretChangedApprox, LastUsedAt: a.LastUsedAt,
			BootstrapState: a.BootstrapState, BootstrapExpiresAt: a.BootstrapExpiresAt,
			HostCount: len(a.Hosts), ConnectorCount: len(a.Connectors), CryptoSourceCount: len(a.CryptoSources),
			ItemCount: a.ItemCount, TopPrivilegeClass: topClass(a), Findings: codesOf(found, a.CredentialID),
		})
	}
	emitAuditEvent(r, h.audit, pd.ID, action, "access_account", "-", AuditOutcomeSuccess)
	writeJSONData(w, map[string]any{"accounts": out})
}

func (h *accessHandlers) account(w http.ResponseWriter, r *http.Request) {
	const action = "access.account.get"
	id := r.PathValue("id")
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w, http.MethodGet)
		return
	}
	pd, ok := h.gate(w, r, action, "access_account", id)
	if !ok {
		return
	}
	g, err := h.graph(r, pd)
	if err != nil {
		h.unavailable(w, r, pd, action, "access_account", id, err)
		return
	}
	a, found := g.ByAccount(id)
	if !found {
		emitAuditEvent(r, h.audit, pd.ID, action, "access_account", id, AuditOutcomeFailure)
		writeNotFound(w, "account not found")
		return
	}
	f := h.findingsFor(r.Context(), g.Tenant, []AccessAccount{a})
	emitAuditEvent(r, h.audit, pd.ID, action, "access_account", id, AuditOutcomeSuccess)
	writeJSONData(w, accessAccountDetail{AccessAccount: a, Findings: codesOf(f, id)})
}

func (h *accessHandlers) items(w http.ResponseWriter, r *http.Request) {
	const action = "access.item.get"
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w, http.MethodGet)
		return
	}
	q := r.URL.Query()
	typ, id := q.Get("type"), q.Get("id")
	pd, ok := h.gate(w, r, action, "access_item", id)
	if !ok {
		return
	}
	switch typ {
	case AccessItemCertificate, AccessItemCryptoAsset, AccessItemTargetFile:
	default:
		emitAuditEvent(r, h.audit, pd.ID, action, "access_item", id, AuditOutcomeFailure)
		writeBadRequest(w, "type must be certificate, crypto_asset or target_file")
		return
	}
	if id == "" || len(id) > 512 {
		emitAuditEvent(r, h.audit, pd.ID, action, "access_item", id, AuditOutcomeFailure)
		writeBadRequest(w, "id is required")
		return
	}
	g, err := h.graph(r, pd)
	if err != nil {
		h.unavailable(w, r, pd, action, "access_item", id, err)
		return
	}
	ia, found := g.ByItem(typ, id)
	if !found {
		emitAuditEvent(r, h.audit, pd.ID, action, "access_item", id, AuditOutcomeFailure)
		writeNotFound(w, "item not found")
		return
	}
	emitAuditEvent(r, h.audit, pd.ID, action, "access_item", id, AuditOutcomeSuccess)
	writeJSONData(w, ia)
}

func (h *accessHandlers) plansRoot(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		h.listPlans(w, r)
	case http.MethodPost:
		h.createPlan(w, r)
	default:
		writeMethodNotAllowed(w, http.MethodGet+", "+http.MethodPost)
	}
}

func (h *accessHandlers) planStoreReady(w http.ResponseWriter, r *http.Request, pd AuthPrincipal, action, id string) bool {
	if h.plans != nil {
		return true
	}
	emitAuditEvent(r, h.audit, pd.ID, action, "privilege_plan", id, AuditOutcomeFailure)
	writeServiceUnavailable(w, "privilege plans unavailable")
	return false
}

func (h *accessHandlers) listPlans(w http.ResponseWriter, r *http.Request) {
	const action = "privilege_plan.list"
	pd, ok := h.gate(w, r, action, "privilege_plan", "-")
	if !ok || !h.planStoreReady(w, r, pd, action, "-") {
		return
	}
	recs, err := h.plans.List(r.Context(), pd.Tenant)
	if err != nil {
		h.unavailable(w, r, pd, action, "privilege_plan", "-", err)
		return
	}
	emitAuditEvent(r, h.audit, pd.ID, action, "privilege_plan", "-", AuditOutcomeSuccess)
	writeJSONData(w, map[string]any{"plans": recs})
}

func (h *accessHandlers) createPlan(w http.ResponseWriter, r *http.Request) {
	const action = "privilege_plan.create"
	// The write gate has already required a write permission; the handler
	// checks the two read permissions again so it is safe without the gate.
	pd, ok := h.gate(w, r, action, "privilege_plan", "-")
	if !ok || !h.planStoreReady(w, r, pd, action, "-") {
		return
	}
	g, err := h.graph(r, pd)
	if err != nil {
		h.unavailable(w, r, pd, action, "privilege_plan", "-", err)
		return
	}
	plan := ComputePrivilegePlan(g, ModePosture{}, h.now())
	rec, err := h.plans.Create(r.Context(), g.Tenant, pd.ID, plan)
	if err != nil {
		h.unavailable(w, r, pd, action, "privilege_plan", "-", err)
		return
	}
	detail, _ := json.Marshal(map[string]any{
		"sha256": rec.SHA256, "plan_version": rec.PlanVersion, "accounts": plan.Summary.Accounts, "hosts": plan.Summary.Hosts,
		"standing_superuser": plan.Summary.StandingSuperuser, "hosts_losing_root": plan.Summary.HostsLosingRoot,
		"items_covered": plan.Summary.ItemsCovered,
	})
	emitAuditEventDetail(r, h.audit, pd.ID, action, "privilege_plan", rec.ID, AuditOutcomeSuccess, string(detail))
	rec.Plan = &plan
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(struct {
		Data any `json:"data"`
	}{Data: rec})
}

func (h *accessHandlers) plan(w http.ResponseWriter, r *http.Request) {
	const action = "privilege_plan.export"
	id := r.PathValue("id")
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w, http.MethodGet)
		return
	}
	pd, ok := h.gate(w, r, action, "privilege_plan", id)
	if !ok || !h.planStoreReady(w, r, pd, action, id) {
		return
	}
	format := r.URL.Query().Get("format")
	if format == "" {
		format = "json"
	}
	if format != "json" && format != "csv" && format != "md" {
		emitAuditEvent(r, h.audit, pd.ID, action, "privilege_plan", id, AuditOutcomeFailure)
		writeBadRequest(w, "format must be json, csv or md")
		return
	}
	rec, err := h.plans.Get(r.Context(), id)
	switch {
	case errors.Is(err, ErrPlanNotFound):
		emitAuditEvent(r, h.audit, pd.ID, action, "privilege_plan", id, AuditOutcomeFailure)
		writeNotFound(w, "privilege plan not found")
		return
	case errors.Is(err, ErrPlanIntegrity):
		logging.Warnf("privilege plan %s failed its integrity check", id)
		emitAuditEventDetail(r, h.audit, pd.ID, action, "privilege_plan", id, AuditOutcomeFailure, "reason=integrity")
		writeErrorEnvelope(w, http.StatusInternalServerError, "integrity_error", "plan integrity check failed")
		return
	case err != nil:
		h.unavailable(w, r, pd, action, "privilege_plan", id, err)
		return
	}
	// A snapshot of another tenant answers 404, the same as a missing one.
	if !stampedTenantVisible(pd, rec.Tenant) {
		emitAuditEvent(r, h.audit, pd.ID, action, "privilege_plan", id, AuditOutcomeDenied)
		writeNotFound(w, "privilege plan not found")
		return
	}
	detail, _ := json.Marshal(map[string]string{"format": format, "sha256": rec.SHA256})
	emitAuditEventDetail(r, h.audit, pd.ID, action, "privilege_plan", id, AuditOutcomeSuccess, string(detail))
	w.Header().Set("X-Plan-SHA256", rec.SHA256)
	switch format {
	case "csv":
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="privilege-plan-`+rec.ID+`.csv"`)
		writePlanCSV(w, *rec.Plan)
	case "md":
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="privilege-plan-`+rec.ID+`.md"`)
		_, _ = fmt.Fprint(w, planMarkdown(rec))
	default:
		writeJSONData(w, rec)
	}
}

// csvCell stops a spreadsheet reading a cell as a formula.
func csvCell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

func planPurposes(cmds []PlanCommand) string {
	p := make([]string, 0, len(cmds))
	for _, c := range cmds {
		p = append(p, c.Purpose)
	}
	return strings.Join(p, "; ")
}

func writePlanCSV(w http.ResponseWriter, p PrivilegePlan) {
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"host", "platform", "current_class", "proposed_class", "item_type", "item", "command_purposes"})
	for _, ph := range p.Hosts {
		row := func(typ, item string) {
			_ = cw.Write([]string{csvCell(ph.TargetName), ph.Platform, ph.CurrentClass, ph.ProposedClass, typ, csvCell(item), csvCell(planPurposes(ph.Commands))})
		}
		if len(ph.Items) == 0 {
			row("", "")
		}
		for _, it := range ph.Items {
			row(it.Type, firstNonEmpty(it.Label, it.ID))
		}
	}
	cw.Flush()
}

func mdEscape(s string) string {
	s = strings.NewReplacer("|", `\|`, "\n", " ", "\r", " ").Replace(s)
	return s
}

func planMarkdown(rec PrivilegePlanRecord) string {
	p := *rec.Plan
	var b strings.Builder
	fmt.Fprintf(&b, "# Privilege plan %s\n\n", mdEscape(rec.ID))
	fmt.Fprintf(&b, "Status: %s (a proposal; Kryptkeeper runs none of it)\n\nGenerated: %s by %s\n\nSHA-256: `%s`\n\n", rec.Status, p.GeneratedAt, mdEscape(rec.CreatedBy), rec.SHA256)
	s := p.Summary
	fmt.Fprintf(&b, "## Summary\n\n- Accounts: %d\n- Hosts: %d\n- Accounts with standing super-admin: %d\n- Hosts losing root: %d\n- Items covered: %d\n", s.Accounts, s.Hosts, s.StandingSuperuser, s.HostsLosingRoot, s.ItemsCovered)
	for _, r := range s.Removals {
		fmt.Fprintf(&b, "- %s\n", mdEscape(r))
	}
	b.WriteString("\n## Hosts\n\n")
	for _, ph := range p.Hosts {
		fmt.Fprintf(&b, "### %s (%s)\n\n- Current: %s\n- Proposed account: %s\n- Proposed class: %s\n", mdEscape(ph.TargetName), ph.Platform,
			firstNonEmpty(ph.CurrentClass, "unknown"), firstNonEmpty(ph.ProposedAccount, "-"), firstNonEmpty(ph.ProposedClass, "-"))
		if ph.NotLabProven {
			b.WriteString("- Not lab proven\n")
		}
		if len(ph.Items) > 0 {
			b.WriteString("\n| Type | Item |\n|---|---|\n")
			for _, it := range ph.Items {
				fmt.Fprintf(&b, "| %s | %s |\n", it.Type, mdEscape(firstNonEmpty(it.Label, it.ID)))
			}
		}
		for _, c := range ph.Commands {
			fmt.Fprintf(&b, "\n%s:\n\n```\n%s\n```\n", mdEscape(c.Purpose), strings.ReplaceAll(c.Text, "```", "'''"))
		}
		for _, g := range ph.Guidance {
			fmt.Fprintf(&b, "\n- %s", mdEscape(g))
		}
		b.WriteString("\n\n")
	}
	if len(p.Connectors) > 0 {
		b.WriteString("## Connectors\n\n| Kind | Name | Advice |\n|---|---|---|\n")
		for _, c := range p.Connectors {
			fmt.Fprintf(&b, "| %s | %s | %s |\n", c.Kind, mdEscape(c.Name), mdEscape(c.Advice))
		}
		b.WriteString("\n")
	}
	if len(p.CloudSources) > 0 {
		b.WriteString("## Cloud sources\n\n| Provider | Name | Policy |\n|---|---|---|\n")
		for _, c := range p.CloudSources {
			fmt.Fprintf(&b, "| %s | %s | %s |\n", c.Provider, mdEscape(c.Name), mdEscape(c.PolicyName))
		}
	}
	return b.String()
}

// registerAccessHandlers mounts the access API. deps or plans may be nil: the
// routes then answer 503 after authenticating. findings may be nil.
func registerAccessHandlers(mux *http.ServeMux, auth *Authenticator, roles *CustomRoleStore, deps accessGraphDeps, plans *PrivilegePlanStore, audit AuditProvider, findings accessFindingsFunc) {
	h := &accessHandlers{auth: auth, roles: roles, deps: deps, plans: plans, audit: audit, findings: findings, now: time.Now}
	mux.HandleFunc("/api/v1/access/accounts", h.accounts)
	mux.HandleFunc("/api/v1/access/accounts/{id}", h.account)
	mux.HandleFunc("/api/v1/access/items", h.items)
	mux.HandleFunc("/api/v1/access/privilege-plans", h.plansRoot)
	mux.HandleFunc("/api/v1/access/privilege-plans/{id}", h.plan)
	mux.HandleFunc("/api/v1/access/stepdown", h.stepdownReport)
}

// accessAPIFromEnv opens the hub database once for the graph's reads and the
// plan snapshots. Either is nil when the store behind it cannot open.
func accessAPIFromEnv(creds OutboundCredentialStore, users UserProvider, roles *CustomRoleStore, config ConfigStore) (accessGraphDeps, *PrivilegePlanStore) {
	type handle struct {
		db       *sql.DB
		postgres bool
	}
	state := newDBProviderState[handle](
		"access",
		func() (string, error) {
			return resolveSQLiteDSNFromEnv("APP_TARGETS_DB_DSN", "KRYPTKEEPER_DATA_DIR", "kryptkeeper.db")
		},
		func() string {
			return resolvePostgresDSNFromEnv("APP_TARGETS_DB_DSN", "KRYPTKEEPER_DB_DSN", "DATABASE_URL")
		},
		fmt.Errorf("postgres mode requires APP_TARGETS_DB_DSN, KRYPTKEEPER_DB_DSN, or DATABASE_URL"),
		func(db *sql.DB) handle { return handle{db: db} },
		func(db *sql.DB) handle { return handle{db: db, postgres: true} },
	)
	if state.openErr != nil || state.store.db == nil {
		logging.Warnf("access db mode unavailable: %v", state.openErr)
		return nil, nil
	}
	hd := state.store
	plans := NewPrivilegePlanStore(hd.db, hd.postgres)
	if err := plans.EnsureSchema(context.Background()); err != nil {
		logging.Warnf("privilege plans unavailable: %v", err)
		plans = nil
	}
	if creds == nil {
		return nil, plans
	}
	return newDBAccessGraphDeps(hd.db, hd.postgres, creds, users, roles, config), plans
}

// accountFindingsFunc wires the account findings (W43-11) into the account
// list: the same evaluator the crypto findings use, grouped by credential. svc
// supplies the tenant's policy ages and may be nil (defaults). Exceptions are
// not applied here; the crypto findings list owns suppression.
func accountFindingsFunc(deps accessGraphDeps, svc *CryptoInventoryService) accessFindingsFunc {
	if deps == nil {
		return nil
	}
	return func(ctx context.Context, tenant string, _ []AccessAccount) map[string][]string {
		g, err := BuildAccessGraph(ctx, deps, tenant)
		if err != nil {
			logging.Warnf("account findings for the access list: %v", err)
			return nil
		}
		pol := accountPolicyFor(ctx, svc, g.Tenant)
		now := time.Now()
		out := map[string][]string{}
		for _, f := range EvaluateAccountFindings(g, ComputePrivilegePlan(g, ModePosture{}, now), pol, now) {
			out[f.CredentialID] = append(out[f.CredentialID], f.Code)
		}
		return out
	}
}
