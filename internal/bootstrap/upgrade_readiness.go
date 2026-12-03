// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"net/http"
	"time"

	"kryptkeeper/internal/upgradecheck"
)

// upgradeReadinessSources are the stores the checks read. Any may be nil (a
// store that is off or unavailable); the matching check then reports nothing
// or lands in "unchecked" rather than failing the report.
type upgradeReadinessSources struct {
	notifications NotificationProvider
	connectors    ConnectorStore
	credentials   OutboundCredentialStore
	agents        AgentStore
	plugins       *DeliveryPluginManager
	tenants       TenantStore
	// trust is the key set plugin signatures are checked against; read per
	// run so it follows what the plugin manager holds.
	trust func() *PluginTrust
}

// newUpgradeReadiness registers the 1.7 checks (D-375). The 2.0 design adds
// its own by calling Register on the result.
func newUpgradeReadiness(s upgradeReadinessSources, now func() time.Time) *upgradecheck.Registry {
	if now == nil {
		now = time.Now
	}
	reg := &upgradecheck.Registry{}
	reg.Register(
		upgradecheck.Opsgenie(s.ruleRefs),
		upgradecheck.KeyInventoryCallers(s.keyCallers, now),
		upgradecheck.PlainHTTPAgents(s.agentRefs),
		upgradecheck.RetiredSignerPlugins(s.pluginRefs, s.trustedKeyIDs),
		upgradecheck.ForeignCredentialConnectors(s.connectorRefs),
	)
	return reg
}

func (s upgradeReadinessSources) ruleRefs(ctx context.Context) ([]upgradecheck.RuleRef, error) {
	if s.notifications == nil {
		return nil, nil
	}
	rules, err := s.notifications.ListRules(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]upgradecheck.RuleRef, 0, len(rules))
	for _, r := range rules {
		out = append(out, upgradecheck.RuleRef{Name: r.Name, Channel: r.Channel, Target: r.Target, Tenant: r.Tenant})
	}
	return out, nil
}

// keyCallers asks the counter store once per tenant in scope; the store only
// answers for one tenant at a time, which is also what keeps tenants apart.
func (s upgradeReadinessSources) keyCallers(ctx context.Context, scope upgradecheck.Scope, since time.Time) ([]upgradecheck.KeyCaller, error) {
	store := KeyInventoryUsage()
	if store == nil {
		return nil, nil
	}
	tenants := []string{scope.Tenant}
	if scope.All {
		tenants = []string{DefaultTenant}
		if s.tenants != nil {
			all, err := s.tenants.ListTenants(ctx)
			if err != nil {
				return nil, err
			}
			for _, t := range all {
				if t.ID != DefaultTenant {
					tenants = append(tenants, t.ID)
				}
			}
		}
	}
	var out []upgradecheck.KeyCaller
	for _, t := range tenants {
		counts, err := store.CountsByKeySince(ctx, t, since)
		if err != nil {
			return nil, err
		}
		for _, c := range counts {
			out = append(out, upgradecheck.KeyCaller{KeyID: c.KeyID, Tenant: t})
		}
	}
	return out, nil
}

func (s upgradeReadinessSources) agentRefs(context.Context) ([]upgradecheck.AgentRef, error) {
	if s.agents == nil {
		return nil, nil
	}
	list := s.agents.list()
	out := make([]upgradecheck.AgentRef, 0, len(list))
	for _, a := range list {
		out = append(out, upgradecheck.AgentRef{Name: a.Name, Version: a.Version})
	}
	return out, nil
}

func (s upgradeReadinessSources) pluginRefs(ctx context.Context) ([]upgradecheck.PluginRef, error) {
	if s.plugins == nil {
		return nil, nil
	}
	plugins, err := s.plugins.List(ctx)
	if err != nil {
		return nil, err
	}
	var out []upgradecheck.PluginRef
	for _, p := range plugins {
		for _, v := range p.Versions {
			out = append(out, upgradecheck.PluginRef{ID: p.ID, Version: v.Version, SignerKeyID: v.SignerKeyID})
		}
	}
	return out, nil
}

func (s upgradeReadinessSources) trustedKeyIDs() map[string]bool {
	ids := map[string]bool{}
	if s.trust == nil {
		return ids
	}
	if t := s.trust(); t != nil {
		for _, k := range t.firstParty {
			ids[k.id] = true
		}
		for _, k := range t.verified {
			ids[k.id] = true
		}
	}
	return ids
}

func (s upgradeReadinessSources) connectorRefs(ctx context.Context) ([]upgradecheck.ConnectorRef, error) {
	if s.connectors == nil {
		return nil, nil
	}
	recs, err := s.connectors.List(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]upgradecheck.ConnectorRef, 0, len(recs))
	for _, rec := range recs {
		ref := upgradecheck.ConnectorRef{Name: rec.Name, Tenant: rec.Tenant, HasCredential: rec.CredentialRef != ""}
		if ref.HasCredential && s.credentials != nil {
			// Get returns metadata only, never the secret.
			if meta, err := s.credentials.Get(ctx, rec.CredentialRef); err == nil {
				ref.CredentialFound = true
				ref.CredentialTenant = meta.Tenant
				ref.CredentialTypeOK = credentialTypeFits(rec.Type, meta.CredentialType)
			}
		}
		out = append(out, ref)
	}
	return out, nil
}

// credentialTypeFits mirrors connectorCredentialUsable's type rule.
func credentialTypeFits(connectorType, credentialType string) bool {
	allowed, ok := connectorCredentialTypes[connectorType]
	if !ok {
		return true
	}
	for _, t := range allowed {
		if t == credentialType {
			return true
		}
	}
	return false
}

// UpgradeReadinessFromEnv builds the registry for `kryptkeeper doctor upgrade`
// from the same env-configured stores the hub opens. The returned func closes
// the database the plugin check opened.
func UpgradeReadinessFromEnv() (*upgradecheck.Registry, func()) {
	s := upgradeReadinessSources{
		notifications: NewNotificationProviderFromEnv(),
		connectors:    newConnectorStoreFromEnv(),
		credentials:   newOutboundCredentialStoreFromEnv(),
		agents:        NewAgentStoreFromEnv(),
		tenants:       NewTenantStoreFromEnv(),
	}
	closeFn := func() {}
	if db, postgres, err := OpenCoreDBNoMigrate(); err == nil {
		closeFn = func() { _ = db.Close() }
		if trust, terr := PluginTrustFromEnv(); terr == nil {
			s.plugins = NewDeliveryPluginManager(db, postgres, nil, trust)
			s.trust = func() *PluginTrust { return trust }
		}
	}
	return newUpgradeReadiness(s, time.Now), closeFn
}

// registerUpgradeReadinessHandler mounts GET /api/v1/system/upgrade-readiness
// (D-375). Admin only; every read writes an audit row. A principal limited to
// one tenant sees that tenant's rows, and never the instance-wide agent and
// plugin lines.
func registerUpgradeReadinessHandler(mux *http.ServeMux, auth *Authenticator, reg *upgradecheck.Registry, auditProvider AuditProvider) {
	const action = "system.upgrade_readiness.read"
	mux.HandleFunc("/api/v1/system/upgrade-readiness", func(w http.ResponseWriter, r *http.Request) {
		pd, err := auth.AuthenticatePrincipalDetails(r, time.Now())
		if err != nil {
			emitAuditEvent(r, auditProvider, "", action, "system", "upgrade-readiness", AuditOutcomeDenied)
			writeUnauthorized(w)
			return
		}
		if r.Method != http.MethodGet {
			writeMethodNotAllowed(w, http.MethodGet)
			return
		}
		if !isAdminRole(pd.Role) {
			emitAuditEvent(r, auditProvider, pd.ID, action, "system", "upgrade-readiness", AuditOutcomeDenied)
			writeForbidden(w, "pki-admin role required for the upgrade readiness report")
			return
		}
		scope := upgradecheck.Scope{Tenant: pd.Tenant, All: tenantBypass(pd)}
		rep := reg.Run(r.Context(), scope)
		emitAuditEvent(r, auditProvider, pd.ID, action, "system", "upgrade-readiness", AuditOutcomeSuccess)
		writeJSONData(w, rep)
	})
}

// pluginTrustOf reads the trust set off the manager, so the API reports
// against the keys the hub actually verifies with.
func pluginTrustOf(m *DeliveryPluginManager) func() *PluginTrust {
	return func() *PluginTrust {
		if m == nil {
			return nil
		}
		return m.trust
	}
}
