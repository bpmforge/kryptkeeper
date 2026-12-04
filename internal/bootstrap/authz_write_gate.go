// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"net/http"
	"strings"
	"time"

	"kryptkeeper/internal/logging"
)

// The write gate: one check in front of every handler, so a principal can
// change only what its permissions cover, even where a handler forgot its
// own role check. Probes of a real hub on 2026-10-09 found viewer and
// mcp-agent keys creating root CAs, templates, targets and SSH certificates
// for any user (W20-26), and a pki-operator inviting a new pki-admin user
// (W20-27), because those handlers only authenticated the caller. Handler
// checks stay (defense in depth); this gate only ever refuses.
//
// Every API write is classified by writeRoutes into the one permission it
// needs, from the closed vocabulary in authz_custom_roles.go. A write no
// rule matches is admin-only, and authz_write_gate_test.go fails when a
// route the server, the API spec or the UI uses has no explicit rule.

const (
	// permSelf: the route authenticates its callers its own way (login,
	// agent tokens, SCIM bearer) and the gate stays out of it.
	permSelf = "self"
	// permQuery: a POST that computes and changes nothing; any signed-in
	// principal may call it.
	permQuery = "query"
	// permAdmin: pki-admin (or the bootstrap token) only.
	permAdmin = "admin"
	// permPropose: a proposal into the human approval queue, which every
	// principal that may write, mcp-agent included, may make (D-029).
	permPropose = "propose"
)

// writeRoute classifies writes to paths matching pattern: segments, where
// "*" is one segment and a trailing "**" is any remainder (including none).
type writeRoute struct {
	pattern string
	perm    string
}

// writeRoutes is first-match-wins, so specific rules precede broader ones.
var writeRoutes = []writeRoute{
	// Self-authenticating. (SCIM is mounted at /scim/v2, outside /api/v1 and
	// so outside this gate, behind its own bearer token.)
	{"/api/v1/auth/**", permSelf},
	{"/api/v1/agent/**", permSelf},
	// W32-21: Slack authenticates by request signature; the identity map is admin-only.
	{"/api/v1/chatops/slack/interactions", permSelf},
	// W32-23: Teams authenticates by Bot Framework JWT.
	{"/api/v1/chatops/teams/activities", permSelf},
	{"/api/v1/chatops/identity-map", permAdmin},

	// Pure computations sent as POST.
	{"/api/v1/crypto-agility/roadmap", permQuery},
	{"/api/v1/inventory/code-signing/policy-check", permQuery},
	// W29-12: the OIDC token authenticates the exchange; trust rules are admin-only
	// (creation is still dual-control via the approval queue).
	{"/api/v1/codesign/issue", permSelf},
	{"/api/v1/codesign/oidc-trust-rules/**", permAdmin},
	// W29-14: the handler authenticates (Bearer, or anonymous when the operator opts in).
	{"/api/v1/tsa", permSelf},

	// The approval queue.
	{"/api/v1/pending-actions", permPropose},
	{"/api/v1/pending-actions/*/approve", "action.approve"},
	{"/api/v1/pending-actions/*/reject", "action.approve"},
	// W46-10: undo of a done run is a new proposal into the approval queue.
	{"/api/v1/actions/runs/*/undo", permPropose},
	// W46-04: a dry run and a proposal need no more than any proposal into the
	// queue; "Test write access" reads a provider policy with a write
	// credential, which is key management.
	{"/api/v1/actions/dry-run", permPropose},
	{"/api/v1/actions/proposals", permPropose},
	{"/api/v1/actions/test-write-access", "key.manage"},
	// W46 settings: the tenant switch is admin-only (turning it on files an
	// actions.enable proposal a second person approves); source switches and
	// write credential references are key management.
	{"/api/v1/actions/settings", permAdmin},
	{"/api/v1/actions/sources/**", "key.manage"},
	// W22-38: break-glass override. The caller is a non-admin holder; the handler
	// authenticates itself and requires the live two-holder window.
	{"/api/v1/pending-actions/*/override", permSelf},
	{"/api/v1/approvals/**", "action.approve"},
	// Accepted-risk exceptions: proposing and removing one is an approver-level
	// risk decision (W22-28); mcp-agent can never hold action.approve.
	{"/api/v1/exceptions/**", "action.approve"},
	// W30-08: anomaly remediations are proposals into the approval queue.
	{"/api/v1/anomalies/**", permPropose},

	// Certificates.
	{"/api/v1/certificates", "certificate.issue"},
	{"/api/v1/certificate-requests", "certificate.issue"}, // W33-23
	{"/api/v1/codesign/requests", "certificate.issue"},
	{"/api/v1/certificates/import", "certificate.issue"},
	{"/api/v1/certificates/bulk-import", "certificate.issue"},
	{"/api/v1/certificates/bulk-reissue", "certificate.renew"},
	{"/api/v1/certificates/bulk-revoke", "certificate.revoke"},
	{"/api/v1/certificates/*/revoke", "certificate.revoke"},
	{"/api/v1/certificates/*/renew", "certificate.renew"},
	{"/api/v1/certificates/*/ownership", "certificate.renew"},
	{"/api/v1/ownership/**", "certificate.renew"},
	{"/api/v1/renewal/**", "certificate.renew"},
	{"/api/v1/estate/**", "certificate.renew"},
	{"/api/v1/ssh/certificates", "certificate.issue"},
	{"/api/v1/spiffe/svid", "certificate.issue"},
	{"/api/v1/spiffe/workload-svid", "certificate.issue"},
	// PQC waves plan and propose renewals; execution itself goes through
	// the approval queue.
	{"/api/v1/reports/pqc-waves/*/execute/*/approve", "action.approve"},
	{"/api/v1/reports/pqc-waves/**", "certificate.renew"},

	// CAs and issuance policy. Workload registration and AD template
	// publishing are guarded in their handlers by canApproveActions
	// (pki-admin, pki-operator); action.approve keeps that set.
	{"/api/v1/cas/**", "ca.manage"},
	{"/api/v1/templates/**", "ca.manage"},
	{"/api/v1/migration/**", "ca.manage"},
	// W30-09: NL drafting. Neither route activates anything; submit only files
	// a pending approval, so mcp-agent may call it.
	{"/api/v1/policies/draft", permQuery},
	{"/api/v1/policies/draft/submit", permPropose},
	{"/api/v1/policies/**", permAdmin},
	{"/api/v1/team-policies/**", permAdmin}, // W33-20
	{"/api/v1/spiffe/**", "action.approve"},
	{"/api/v1/adsync/**", "action.approve"},

	// Keys.
	{"/api/v1/keys/byok/**", "action.approve"},
	{"/api/v1/keys/**", "key.manage"},
	{"/api/v1/ceremonies/**", "key.manage"},

	// Estate discovery and its plumbing.
	{"/api/v1/discovery/**", "discovery.manage"},
	{"/api/v1/inventory-sources/**", "discovery.manage"},
	{"/api/v1/inventory/**", "discovery.manage"},
	// W41-08: crypto sources hold credential references like connectors do; the
	// tenant policy decides what counts as a finding, so it is an administrator's.
	{"/api/v1/crypto/policy", permAdmin},
	{"/api/v1/crypto/**", "discovery.manage"},
	// W43-13: the privilege plan POST stores a snapshot of what the estate's
	// automation accounts reach; the handler also needs report.read and credential.list.
	{"/api/v1/access/**", "discovery.manage"},
	// W42-12 (D-346): the one write a code-scanner key may make. Every other
	// write under /api/v1/code is admin-only by default.
	{"/api/v1/code/scans", permCodeScanUpload},
	// W45-06: Git connections hold a credential reference and start scans of
	// repositories; key.manage as for the key inventory they feed.
	{"/api/v1/code/connections/**", "key.manage"},
	{"/api/v1/code/jobs", "key.manage"}, // read-only; ruled so no write path is left to the admin-only default
	{"/api/v1/targets/**", "discovery.manage"},
	{"/api/v1/target-groups/**", permAdmin}, // W27-04: fleet renewal policy
	{"/api/v1/connectors/**", "discovery.manage"},
	{"/api/v1/nhi/**", "action.approve"},

	// Notifications, evidence delivery, integrations.
	{"/api/v1/notifications/**", "notification.manage"},
	{"/api/v1/reports/evidence/**", "notification.manage"},
	{"/api/v1/reports/schedules/**", "notification.manage"},
	{"/api/v1/integrations/**", "notification.manage"},

	// CT findings triage (W24-19): the handler allows pki-admin, pki-operator
	// and the ops:write / * scopes, which is exactly who holds dashboard.manage.
	{"/api/v1/ct/findings/**", "dashboard.manage"},

	// Protocols, dashboard.
	{"/api/v1/protocols/**", "protocol.manage"},
	{"/api/v1/scep/labels/**", permAdmin}, // W20-23: names an Entra credential; admin only, like EST labels
	{"/api/v1/scep/**", "protocol.manage"},
	{"/api/v1/acme/**", permAdmin}, // W26-01: EAB credentials; W40-02: device inventory
	{"/api/v1/est/**", permAdmin},  // W26-06 (rule lands with the first ACME/EST/CMP admin API)
	{"/api/v1/cmp/**", permAdmin},  // W26-07/09
	{"/api/v1/dashboard/**", "dashboard.manage"},

	// Identity and tenancy.
	// W33-03: a caller edits only its own prefs row (keyed on the principal), so
	// any signed-in principal may write it; must precede /users/**.
	{"/api/v1/users/me/prefs", permQuery},
	{"/api/v1/users/**", "user.manage"},
	{"/api/v1/roles/**", "user.manage"},
	{"/api/v1/tenants/**", "tenant.manage"},

	// Admin-only, named so the coverage test sees them as decided.
	// W40-03: a trust bundle is only ever a proposal into the approval queue
	// (Critical: a second human approves), so mcp-agent may propose it (D-029).
	{"/api/v1/trust-bundles", permPropose},
	{"/api/v1/agents/*", permAdmin}, // DELETE: remove an agent and revoke its token (W24-13)
	{"/api/v1/api-keys/**", permAdmin},
	{"/api/v1/credentials/**", permAdmin},
	{"/api/v1/credential-sources/**", permAdmin}, // W38-07: where external credentials fetch their secrets from
	{"/api/v1/config/**", permAdmin},
	{"/api/v1/admin/**", permAdmin},
	{"/api/v1/delivery-plugins/**", permAdmin},
	{"/api/v1/plugin-catalogue/**", permAdmin},             // W38-11: install from the signed catalogue; High/Critical still need the enable approval
	{"/api/v1/reports/compliance-attestations", permAdmin}, // W28-11: attesting a manual control is an administrator act
	{"/api/v1/est/**", permAdmin},                          // EST Basic users (W26-07)
	{"/api/v1/audit/archive", permAdmin},                   // W22-07: proposes deleting audit rows; a second admin must approve
	{"/api/v1/itsm/**", permAdmin},                         // W32-10: ITSM connections hold a credential reference
}

// matchWriteRoute returns the rule for path, or ok=false (admin-only).
func matchWriteRoute(path string) (writeRoute, bool) {
	segs := strings.Split(strings.Trim(path, "/"), "/")
	for _, rt := range writeRoutes {
		if routeMatches(strings.Split(strings.Trim(rt.pattern, "/"), "/"), segs) {
			return rt, true
		}
	}
	return writeRoute{}, false
}

func routeMatches(pattern, segs []string) bool {
	for i, p := range pattern {
		if p == "**" {
			return true
		}
		if i >= len(segs) || (p != "*" && p != segs[i]) {
			return false
		}
	}
	return len(pattern) == len(segs)
}

// legacyRolePermissions are the compiled roles fixedRolePermissions does not
// list, as their handlers already treat them (authz_ops.go).
var legacyRolePermissions = map[string][]string{
	"discovery-operator":    {"certificate.read", "report.read", "discovery.manage", "dashboard.manage"},
	"notification-operator": {"certificate.read", "report.read", "notification.manage", "dashboard.manage"},
	"protocol-operator":     {"certificate.read", "report.read", "protocol.manage"},
	// The names the UI, SCIM default and API docs use for the read-only roles.
	"pki-viewer":  {"certificate.read", "report.read"},
	"pki-auditor": {"certificate.read", "report.read", "audit.read"},
	// W33-22: no action.approve/action.propose, so it can never approve (SoD)
	// or park a pending action. writeDecision further confines its writes to
	// POST /api/v1/certificates, because certificate.issue alone would also
	// open import, SSH, SPIFFE and code-signing issuance.
	RoleRequester: {"certificate.read", "certificate.issue"},
}

// requesterWritePath is the single write a requester may make.
const requesterWritePath = "/api/v1/certificates"

// operatorExtras are what authz_ops.go's canManage* helpers grant
// pki-operator beyond fixedRolePermissions.
var operatorExtras = []string{"notification.manage", "dashboard.manage", "protocol.manage"}

// scopePermissions maps API-key scopes onto the vocabulary, mirroring the
// scope checks in authz_ops.go. Those helpers treat "*" exactly like
// ops:write; it never meant users, tenants, CAs or keys, and must not here.
var scopePermissions = map[string][]string{
	"audit:read":          {"audit.read"},
	"*":                   {"discovery.manage", "notification.manage", "dashboard.manage", "protocol.manage"},
	"ops:write":           {"discovery.manage", "notification.manage", "dashboard.manage", "protocol.manage"},
	"discovery:write":     {"discovery.manage"},
	"notifications:write": {"notification.manage"},
	"dashboard:write":     {"dashboard.manage"},
	"protocol:write":      {"protocol.manage"},
	// W42-12: listed per scope like the others, never reached through "*".
	ScopeCodeScanUpload: {permCodeScanUpload},
}

// principalPermissions is everything pd may do. Unknown roles hold
// nothing; mcp-agent holds nothing beyond proposing, whatever its scopes.
func principalPermissions(pd AuthPrincipal, roles *CustomRoleStore) (perms map[string]bool, admin bool) {
	role := strings.TrimSpace(pd.Role)
	perms = map[string]bool{}
	if role == RoleMCPAgent {
		return perms, false
	}
	if role == RoleCodeScanner {
		// A single-purpose key: whatever else its record says, only the upload
		// scope counts, so a mis-minted key cannot carry another scope's power.
		for _, s := range pd.Scopes {
			if strings.TrimSpace(s) == ScopeCodeScanUpload {
				perms[permCodeScanUpload] = true
			}
		}
		return perms, false
	}
	if role == "pki-admin" || role == "bootstrap" {
		admin = true
	}
	add := func(ps ...string) {
		for _, p := range ps {
			perms[p] = true
		}
	}
	if fixed := fixedRolePermissions(role); fixed != nil {
		add(fixed...)
		if role == "pki-operator" {
			add(operatorExtras...)
		}
	} else if legacy, ok := legacyRolePermissions[role]; ok {
		add(legacy...)
	} else if roles != nil && !fixedRoles[role] {
		if custom, found, err := roles.GetRole(role); err == nil && found {
			add(custom.Permissions...)
		}
	}
	for _, s := range pd.Scopes {
		if strings.TrimSpace(s) == ScopeCodeScanUpload {
			continue // only the code-scanner role holds it
		}
		add(scopePermissions[strings.TrimSpace(s)]...)
	}
	return perms, admin
}

func isWriteMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	}
	return false
}

// writeDecision says whether pd may make this write, and if not, the
// permission it lacks.
func writeDecision(pd AuthPrincipal, roles *CustomRoleStore, path string) (allowed bool, need string) {
	rt, ok := matchWriteRoute(path)
	need = permAdmin
	if ok {
		need = rt.perm
	}
	perms, admin := principalPermissions(pd, roles)
	switch need {
	case permSelf, permQuery:
		return true, need
	}
	if strings.TrimSpace(pd.Role) == RoleRequester {
		if strings.TrimRight(path, "/") == requesterWritePath {
			return perms[need], need
		}
		return false, need
	}
	switch need {
	case permPropose:
		if strings.TrimSpace(pd.Role) == RoleMCPAgent || admin {
			return true, need
		}
		for p := range perms {
			if !strings.HasSuffix(p, ".read") {
				return true, need
			}
		}
		return false, need
	case permAdmin:
		return admin, need
	}
	return admin || perms[need], need
}

// withWriteAuthorization refuses API writes the principal's permissions do
// not cover. Self-authenticating routes, and requests that fail
// authentication, pass through: the handler answers 401 or authenticates
// the caller its own way.
func withWriteAuthorization(next http.Handler, auth *Authenticator, roles *CustomRoleStore, auditProvider AuditProvider) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if refuseCodeScanner(w, r, auth, auditProvider) {
			return
		}
		if !isWriteMethod(r.Method) || !strings.HasPrefix(path, "/api/v1/") {
			next.ServeHTTP(w, r)
			return
		}
		if rt, ok := matchWriteRoute(path); ok && rt.perm == permSelf {
			next.ServeHTTP(w, r)
			return
		}
		pd, err := auth.AuthenticatePrincipalDetails(r, time.Now())
		if err != nil {
			next.ServeHTTP(w, r)
			return
		}
		allowed, need := writeDecision(pd, roles, path)
		if allowed {
			next.ServeHTTP(w, r)
			return
		}
		logging.Warnf("write gate: denied %s %s for principal=%q role=%q (needs %s)", r.Method, path, pd.ID, pd.Role, need)
		emitAuditEventDetail(r, auditProvider, pd.ID, "api.write", "api", path, AuditOutcomeDenied,
			"method="+r.Method+" role="+truncateForLog(pd.Role)+" needs="+need)
		msg := "your role does not have the " + need + " permission this change needs"
		switch {
		case strings.TrimSpace(pd.Role) == RoleMCPAgent:
			msg = "the mcp-agent role may only propose actions (POST /api/v1/pending-actions)"
		case need == permAdmin:
			msg = "this change needs the pki-admin role"
		}
		writeForbidden(w, msg)
	})
}

// refuseCodeScanner confines a code-scanner key to POST /api/v1/code/scans
// (W42-12, D-346). Most reads under /api/v1 ask only that the caller is signed
// in, so without this a leaked CI upload key could list certificates and CAs.
// The gate is deny-by-default for the role: a new route is closed to it until
// someone opens it here on purpose.
// carriesAPIKey mirrors authenticatePrincipal's token sources: an API key is
// accepted from the bearer header and from the kk_token cookie, so the gate
// must look at both or a scanner key sent as a cookie would slip past it.
func carriesAPIKey(r *http.Request) bool {
	if tok, err := parseBearerToken(r.Header.Get("Authorization")); err == nil {
		return strings.HasPrefix(tok, "kk_")
	}
	c, err := r.Cookie("kk_token")
	return err == nil && strings.HasPrefix(c.Value, "kk_")
}

func refuseCodeScanner(w http.ResponseWriter, r *http.Request, auth *Authenticator, auditProvider AuditProvider) bool {
	path := r.URL.Path
	// Every path, not only /api/v1: a scanner key has no business anywhere
	// else, so the gate needs no list of what else might accept API keys.
	if !carriesAPIKey(r) {
		return false
	}
	pd, err := auth.AuthenticatePrincipalDetails(r, time.Now())
	if err != nil || strings.TrimSpace(pd.Role) != RoleCodeScanner {
		return false
	}
	if r.Method == http.MethodPost && path == "/api/v1/code/scans" {
		return false
	}
	logging.Warnf("code-scanner gate: denied %s %s for principal=%q", r.Method, truncateForLog(path), pd.ID)
	emitAuditEventDetail(r, auditProvider, pd.ID, "api.access", "api", truncateForLog(path), AuditOutcomeDenied,
		"method="+r.Method+" role="+RoleCodeScanner+" may only POST /api/v1/code/scans")
	writeForbidden(w, "a code-scanner key may only upload scans (POST /api/v1/code/scans)")
	return true
}
