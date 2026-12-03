// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"kryptkeeper/internal/upgradecheck"
)

type readinessRules struct {
	NotificationProvider
	rules []NotificationRule
}

func (f readinessRules) ListRules(context.Context) ([]NotificationRule, error) { return f.rules, nil }

type readinessConnectors struct {
	ConnectorStore
	recs []ConnectorRecord
}

func (f readinessConnectors) List(context.Context) ([]ConnectorRecord, error) { return f.recs, nil }

type readinessCreds struct {
	OutboundCredentialStore
	metas map[string]OutboundCredentialMeta
}

func (f readinessCreds) Get(_ context.Context, id string) (OutboundCredentialMeta, error) {
	m, ok := f.metas[id]
	if !ok {
		return m, errors.New("not found")
	}
	return m, nil
}

type readinessAgents struct {
	AgentStore
	agents []AgentInfo
}

func (f readinessAgents) list() []AgentInfo { return f.agents }

func readinessFixture() upgradeReadinessSources {
	return upgradeReadinessSources{
		notifications: readinessRules{rules: []NotificationRule{
			{Name: "acme-oncall", Channel: "plugin", Target: "kryptkeeper.opsgenie/cred-a", Tenant: "acme"},
			{Name: "globex-oncall", Channel: "plugin", Target: "kryptkeeper.opsgenie/cred-g", Tenant: "globex"},
			{Name: "acme-chat", Channel: "plugin", Target: "kryptkeeper.teams/cred-a", Tenant: "acme"},
		}},
		connectors: readinessConnectors{recs: []ConnectorRecord{
			{ID: "c1", Name: "acme-foreign", Type: "vault_pki", CredentialRef: "g-cred", Tenant: "acme"},
			{ID: "c2", Name: "acme-ok", Type: "vault_pki", CredentialRef: "a-cred", Tenant: "acme"},
			{ID: "c3", Name: "acme-aws-wrong-type", Type: "aws_pca", CredentialRef: "a-cred", Tenant: "acme"},
			{ID: "c4", Name: "globex-foreign", Type: "vault_pki", CredentialRef: "a-cred", Tenant: "globex"},
		}},
		credentials: readinessCreds{metas: map[string]OutboundCredentialMeta{
			"a-cred": {ID: "a-cred", Tenant: "acme", CredentialType: CredentialTypeAPIToken},
			"g-cred": {ID: "g-cred", Tenant: "globex", CredentialType: CredentialTypeAPIToken},
		}},
		agents: readinessAgents{agents: []AgentInfo{{Name: "legacy-box", Version: "1.0.2"}, {Name: "current-box", Version: "1.7.0"}}},
	}
}

func TestUpgradeReadinessSourcesPerScope(t *testing.T) {
	reg := newUpgradeReadiness(readinessFixture(), time.Now)
	names := func(rep upgradecheck.Report, id string) string {
		for _, f := range rep.Findings {
			if f.ID == id {
				return strings.Join(f.Names, ",")
			}
		}
		return ""
	}
	acme := reg.Run(context.Background(), upgradecheck.Scope{Tenant: "acme"})
	if got := names(acme, upgradecheck.IDOpsgenie); got != "acme-oncall" {
		t.Errorf("acme opsgenie: %q", got)
	}
	if got := names(acme, upgradecheck.IDForeignCred); got != "acme-aws-wrong-type,acme-foreign" {
		t.Errorf("acme foreign: %q", got)
	}
	if got := names(acme, upgradecheck.IDPlainHTTPAgent); got != "" {
		t.Errorf("tenant scope must not list instance-wide agents: %q", got)
	}
	all := reg.Run(context.Background(), upgradecheck.Scope{All: true})
	if got := names(all, upgradecheck.IDOpsgenie); got != "acme-oncall,globex-oncall" {
		t.Errorf("all opsgenie: %q", got)
	}
	if got := names(all, upgradecheck.IDPlainHTTPAgent); got != "legacy-box" {
		t.Errorf("all agents: %q", got)
	}
	if got := names(all, upgradecheck.IDForeignCred); !strings.Contains(got, "globex-foreign") {
		t.Errorf("all foreign: %q", got)
	}
}

func TestUpgradeReadinessNilSourcesAreQuiet(t *testing.T) {
	withKeyUseStore(t, readinessKeyUse{}) // else the lazily opened env database leaks in
	rep := newUpgradeReadiness(upgradeReadinessSources{}, nil).Run(context.Background(), upgradecheck.Scope{All: true})
	if len(rep.Findings) != 0 || len(rep.Unchecked) != 0 {
		t.Fatalf("%+v", rep)
	}
}

type readinessKeyUse struct {
	KeyInventoryUseStore
	byTenant map[string][]KeyUseCount
}

func (f readinessKeyUse) CountsByKeySince(_ context.Context, tenant string, _ time.Time) ([]KeyUseCount, error) {
	return f.byTenant[tenant], nil
}

func TestUpgradeReadinessKeyCallersPerTenant(t *testing.T) {
	keyInventoryUsage.mu.Lock()
	prev, prevTried := keyInventoryUsage.store, keyInventoryUsage.tried
	keyInventoryUsage.store, keyInventoryUsage.tried = readinessKeyUse{byTenant: map[string][]KeyUseCount{
		"acme": {{KeyID: "kid-acme", Calls: 3}}, "globex": {{KeyID: "kid-globex", Calls: 1}},
	}}, true
	keyInventoryUsage.mu.Unlock()
	t.Cleanup(func() {
		keyInventoryUsage.mu.Lock()
		keyInventoryUsage.store, keyInventoryUsage.tried = prev, prevTried
		keyInventoryUsage.mu.Unlock()
	})
	s := upgradeReadinessSources{tenants: readinessTenants{ids: []string{"acme", "globex"}}}
	got, err := s.keyCallers(context.Background(), upgradecheck.Scope{Tenant: "acme"}, time.Now())
	if err != nil || len(got) != 1 || got[0].KeyID != "kid-acme" {
		t.Fatalf("acme: %v %v", got, err)
	}
	got, _ = s.keyCallers(context.Background(), upgradecheck.Scope{All: true}, time.Now())
	if len(got) != 2 {
		t.Fatalf("all: %v", got)
	}
}

type readinessTenants struct {
	TenantStore
	ids []string
}

func (f readinessTenants) ListTenants(context.Context) ([]Tenant, error) {
	var out []Tenant
	for _, id := range f.ids {
		out = append(out, Tenant{ID: id})
	}
	return out, nil
}

func TestUpgradeReadinessTrustedKeyIDs(t *testing.T) {
	trust := &PluginTrust{firstParty: []pluginKey{{id: "fp"}}, verified: []pluginKey{{id: "v"}}}
	s := upgradeReadinessSources{trust: func() *PluginTrust { return trust }}
	ids := s.trustedKeyIDs()
	if !ids["fp"] || !ids["v"] || ids["other"] {
		t.Fatalf("%v", ids)
	}
	if got := (upgradeReadinessSources{}).trustedKeyIDs(); len(got) != 0 {
		t.Fatalf("no trust => empty set, got %v", got)
	}
}

func readinessEnv(t *testing.T, multi string) (*http.ServeMux, *Authenticator, *recordingAuditProvider) {
	t.Helper()
	t.Setenv("AUTH_MODE", "bootstrap")
	t.Setenv("APP_BOOTSTRAP_TOKEN", "root-token")
	t.Setenv("APP_API_KEY_PEPPER", "test-pepper-32-chars-minimum!!!!")
	t.Setenv("APP_API_KEY_AUTH_ENABLED", "true")
	t.Setenv("MULTI_TENANCY", multi)
	t.Setenv("KRYPTKEEPER_DATA_DIR", t.TempDir())
	auth := NewAuthenticatorFromEnv()
	audit := &recordingAuditProvider{}
	mux := http.NewServeMux()
	registerUpgradeReadinessHandler(mux, auth, newUpgradeReadiness(readinessFixture(), time.Now), audit)
	return mux, auth, audit
}

func getReadiness(mux *http.ServeMux, token, method string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "/api/v1/system/upgrade-readiness", nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func TestUpgradeReadinessHandlerAuthAndAudit(t *testing.T) {
	mux, auth, audit := readinessEnv(t, "off")
	_, viewer, _ := auth.CreateAPIKey("v", "v", "viewer", nil, "", "", time.Now())
	if rec := getReadiness(mux, "", http.MethodGet); rec.Code != http.StatusUnauthorized {
		t.Errorf("anonymous: %d", rec.Code)
	}
	if rec := getReadiness(mux, viewer, http.MethodGet); rec.Code != http.StatusForbidden {
		t.Errorf("viewer: %d", rec.Code)
	}
	if rec := getReadiness(mux, "root-token", http.MethodPost); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("post: %d", rec.Code)
	}
	rec := getReadiness(mux, "root-token", http.MethodGet)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin: %d %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Data upgradecheck.Report `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || len(body.Data.Findings) == 0 {
		t.Fatalf("body %s: %v", rec.Body.String(), err)
	}
	if audit.count("system.upgrade_readiness.read") != 3 {
		t.Errorf("want audit rows for denied x1 (viewer) + success + anonymous denied, got %d", audit.count("system.upgrade_readiness.read"))
	}
}

func TestUpgradeReadinessHandlerTenantScoped(t *testing.T) {
	mux, auth, _ := readinessEnv(t, "on")
	_, acme, err := auth.CreateAPIKey("acme-admin", "acme-admin", "pki-admin", []string{"*"}, "", "acme", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	rec := getReadiness(mux, acme, http.MethodGet)
	if rec.Code != http.StatusOK {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	b := rec.Body.String()
	if strings.Contains(b, "globex") || strings.Contains(b, "legacy-box") {
		t.Errorf("tenant admin saw another tenant's or instance-wide rows: %s", b)
	}
	if !strings.Contains(b, "acme-oncall") {
		t.Errorf("tenant admin missing own rows: %s", b)
	}
	root := getReadiness(mux, "root-token", http.MethodGet).Body.String()
	if !strings.Contains(root, "globex-oncall") || !strings.Contains(root, "legacy-box") {
		t.Errorf("super-admin should see everything: %s", root)
	}
}
