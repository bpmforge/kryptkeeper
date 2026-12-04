// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// memActionConfig is an in-memory ConfigStore for the keys these tests touch.
type memActionConfig struct {
	ConfigStore
	mu sync.Mutex
	m  map[string]string
}

func (c *memActionConfig) Get(_ context.Context, key string) (ConfigEntry, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.m[key]
	return ConfigEntry{Key: key, Value: v}, ok, nil
}

func (c *memActionConfig) Set(_ context.Context, key, value, _ string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[string]string{}
	}
	c.m[key] = value
	return nil
}

const sAcmeKey = "arn:aws:kms:eu-west-1:111122223333:key/default-1"

type settingsEnv struct {
	*apEnv
	api     *ActionSettingsAPI
	smux    *http.ServeMux
	cfg     *memActionConfig
	second  string // a second acme pki-admin (the approver)
	audit2  *recordingAuditProvider
	bodies  []string // every response body, for the leak sweep
	targets *ActionTargetStore
}

func newSettingsEnv(t *testing.T) *settingsEnv {
	t.Helper()
	e := &settingsEnv{apEnv: newAPEnv(t), cfg: &memActionConfig{}, audit2: &recordingAuditProvider{}}
	_, tok, err := e.auth.CreateAPIKey("acme-admin-2-key", "acme-admin-2", "pki-admin", []string{"*"}, "", "acme", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	e.second = tok
	e.targets = &ActionTargetStore{Config: e.cfg, Settings: e.store}
	e.api = &ActionSettingsAPI{Auth: e.auth, Audit: e.audit2, Settings: e.store, Creds: e.wc, Targets: e.targets, Pending: e.pend, Config: e.cfg}
	e.smux = http.NewServeMux()
	cfg := &ServerConfig{Mux: e.smux}
	WithActionSettingsAPI(e.api)(cfg)
	registerPendingActionHandlers(e.smux, e.auth, &reportCertProvider{}, e.pend, e.audit2, cfg.actionExecutors)
	return e
}

func (e *settingsEnv) call(token, method, path string, body any) *httptest.ResponseRecorder {
	var b []byte
	if body != nil {
		if s, ok := body.(string); ok {
			b = []byte(s)
		} else {
			b, _ = json.Marshal(body)
		}
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Tenant", "acme")
	rec := httptest.NewRecorder()
	e.smux.ServeHTTP(rec, req)
	e.bodies = append(e.bodies, rec.Body.String())
	return rec
}

func (e *settingsEnv) tenantOn(t *testing.T) bool {
	t.Helper()
	on, err := e.store.TenantEnabled(context.Background(), "acme")
	if err != nil {
		t.Fatal(err)
	}
	return on
}

func (e *settingsEnv) auditHas(action string, outcome AuditOutcome) bool {
	e.audit2.mu.Lock()
	defer e.audit2.mu.Unlock()
	for _, en := range e.audit2.entries {
		if en.Action == action && en.Outcome == outcome {
			return true
		}
	}
	return false
}

func TestActionSettingsGetIsTenantScopedAndRoleGated(t *testing.T) {
	e := newSettingsEnv(t)
	rec := e.call(e.admin, http.MethodGet, "/api/v1/actions/settings", nil)
	if rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	var v actionSettingsView
	apData(t, rec, &v)
	if v.TenantEnabled || v.KillSwitch || len(v.Sources) != 1 || v.Sources[0].SourceID != "src-a" || v.Limits.MaxOpenPerSource != 5 || v.Limits.RollbackGrace != 24 {
		t.Fatalf("view %+v", v)
	}
	if rec := e.call(e.mcp, http.MethodGet, "/api/v1/actions/settings", nil); rec.Code != 403 {
		t.Errorf("mcp-agent read: %d", rec.Code)
	}
	if rec := e.call("bogus", http.MethodGet, "/api/v1/actions/settings", nil); rec.Code != 401 {
		t.Errorf("bad token: %d", rec.Code)
	}
	for _, m := range []string{http.MethodPut, http.MethodPatch} {
		if rec := e.call(e.viewer, m, "/api/v1/actions/settings", map[string]any{"tenant_enabled": false}); rec.Code != 403 {
			t.Errorf("viewer %s: %d", m, rec.Code)
		}
		if rec := e.call(e.mcp, m, "/api/v1/actions/settings", map[string]any{"tenant_enabled": false}); rec.Code != 403 {
			t.Errorf("mcp %s: %d", m, rec.Code)
		}
	}
	if !e.auditHas("action.settings.update", AuditOutcomeDenied) {
		t.Error("no denied audit row")
	}
}

// Enabling files an actions.enable proposal; only a second person's approval
// through the queue flips the switch, and the approval id is recorded.
func TestActionSettingsEnableNeedsSecondApprover(t *testing.T) {
	e := newSettingsEnv(t)
	ctx := context.Background()
	rec := e.call(e.admin, http.MethodPut, "/api/v1/actions/settings", map[string]any{"tenant_enabled": true})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	var res struct {
		Settings        actionSettingsView `json:"settings"`
		PendingActionID string             `json:"pending_action_id"`
	}
	apData(t, rec, &res)
	if res.PendingActionID == "" || res.Settings.TenantEnabled || e.tenantOn(t) {
		t.Fatalf("enabling must only file a proposal: %+v", res)
	}
	// Idempotent: a second request answers the same open proposal.
	rec2 := e.call(e.admin, http.MethodPatch, "/api/v1/actions/settings", map[string]any{"tenant_enabled": true})
	var res2 struct {
		PendingActionID string `json:"pending_action_id"`
	}
	apData(t, rec2, &res2)
	open, _ := e.pend.List(ctx, "pending")
	n := 0
	for _, p := range open {
		if p.ActionType == ActionEnable {
			n++
		}
	}
	if res2.PendingActionID != res.PendingActionID || n != 1 {
		t.Fatalf("second request: %s vs %s, %d open", res2.PendingActionID, res.PendingActionID, n)
	}
	var view actionSettingsView
	apData(t, e.call(e.admin, http.MethodGet, "/api/v1/actions/settings", nil), &view)
	if view.PendingEnableID != res.PendingActionID {
		t.Errorf("pending_enable_id %q", view.PendingEnableID)
	}
	path := "/api/v1/pending-actions/" + res.PendingActionID + "/approve"
	// The proposer cannot approve; the mcp-agent cannot; the tenant stays off.
	for name, tok := range map[string]string{"proposer": e.admin, "mcp": e.mcp, "viewer": e.viewer} {
		if rec := e.call(tok, http.MethodPost, path, nil); rec.Code != http.StatusForbidden {
			t.Errorf("%s approve: %d %s", name, rec.Code, rec.Body)
		}
	}
	if e.tenantOn(t) {
		t.Fatal("tenant switched on without a second approver")
	}
	// A second admin approves.
	if rec := e.call(e.second, http.MethodPost, path, nil); rec.Code != http.StatusOK {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body)
	}
	if !e.tenantOn(t) {
		t.Fatal("tenant not on after approval")
	}
	var by, appr string
	if err := e.db.QueryRow(`SELECT changed_by, approval_id FROM action_tenant_settings WHERE tenant = 'acme'`).Scan(&by, &appr); err != nil || by != "acme-admin-2" || appr != res.PendingActionID {
		t.Fatalf("changed_by %q approval_id %q (%v)", by, appr, err)
	}
	if !e.auditHas("action.settings.enable_propose", AuditOutcomeSuccess) || !e.auditHas("action.settings.tenant_enable", AuditOutcomeSuccess) {
		t.Error("enable audit rows missing")
	}
	// Globex is untouched.
	if on, _ := e.store.TenantEnabled(ctx, "globex"); on {
		t.Error("another tenant was switched on")
	}
	// Disabling is immediate.
	if rec := e.call(e.admin, http.MethodPut, "/api/v1/actions/settings", map[string]any{"tenant_enabled": false}); rec.Code != 200 || e.tenantOn(t) {
		t.Fatalf("disable: %d", rec.Code)
	}
	if !e.auditHas("action.settings.tenant_disable", AuditOutcomeSuccess) {
		t.Error("disable not audited")
	}
}

func TestActionEnableCannotBeFiledOrBreakGlassed(t *testing.T) {
	e := newSettingsEnv(t)
	rec := e.call(e.admin, http.MethodPost, "/api/v1/pending-actions", map[string]any{"action_type": ActionEnable, "params": map[string]string{"tenant": "acme"}})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("POST /pending-actions with actions.enable: %d %s", rec.Code, rec.Body)
	}
	if breakGlassActingRefusal(ActionEnable) == "" {
		t.Error("break-glass may approve actions.enable")
	}
	if isActingActionType(ActionEnable) {
		t.Error("actions.enable must not take the acting-proposal plan-hash path")
	}
}

func TestActionEnableExecutorRefusals(t *testing.T) {
	e := newSettingsEnv(t)
	exec := e.api.EnableExecutor()
	ctx := context.Background()
	fresh := func() PendingAction {
		return PendingAction{ID: "pa-1", ActionType: ActionEnable, Params: json.RawMessage(`{"tenant":"acme"}`), ProposedBy: "acme-admin",
			Tenant: "acme", CreatedAt: time.Now().UTC().Format(time.RFC3339)}
	}
	approver := AuthPrincipal{ID: "acme-admin-2", Role: "pki-admin"}
	cases := map[string]func(*PendingAction, *AuthPrincipal){
		"self":         func(_ *PendingAction, p *AuthPrincipal) { p.ID = "acme-admin" },
		"mcp":          func(_ *PendingAction, p *AuthPrincipal) { p.Role = RoleMCPAgent },
		"viewer":       func(_ *PendingAction, p *AuthPrincipal) { p.Role = "viewer" },
		"wrong tenant": func(a *PendingAction, _ *AuthPrincipal) { a.Params = json.RawMessage(`{"tenant":"globex"}`) },
		"wrong type":   func(a *PendingAction, _ *AuthPrincipal) { a.ActionType = "revoke" },
		"expired": func(a *PendingAction, _ *AuthPrincipal) {
			a.CreatedAt = time.Now().Add(-72 * time.Hour).UTC().Format(time.RFC3339)
		},
		"bad created_at": func(a *PendingAction, _ *AuthPrincipal) { a.CreatedAt = "" },
	}
	for name, mut := range cases {
		a, p := fresh(), approver
		mut(&a, &p)
		if _, err := exec(ctx, a, p); err == nil {
			t.Errorf("%s: executor ran", name)
		}
		if e.tenantOn(t) {
			t.Fatalf("%s: tenant switched on", name)
		}
	}
	t.Setenv(ActionsDisabledEnv, "true")
	if _, err := exec(ctx, fresh(), approver); err == nil || e.tenantOn(t) {
		t.Error("executor ran under the kill switch")
	}
}

func TestActionSettingsKillSwitchBlocksEnablingNotDisabling(t *testing.T) {
	e := newSettingsEnv(t)
	ctx := context.Background()
	e.turnOn(t) // tenant on, credential attached, source on
	t.Setenv(ActionsDisabledEnv, "true")
	var v actionSettingsView
	apData(t, e.call(e.admin, http.MethodGet, "/api/v1/actions/settings", nil), &v)
	if !v.KillSwitch {
		t.Error("kill_switch not reported")
	}
	// Nothing can be switched on or attached.
	if err := e.store.SetTenantEnabled(ctx, "acme", false, "x", ""); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]map[string]any{"tenant": {"tenant_enabled": true}} {
		if rec := e.call(e.admin, http.MethodPut, "/api/v1/actions/settings", body); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "not_enabled") {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
	if open, _ := e.pend.List(ctx, "pending"); len(open) != 0 {
		t.Errorf("a proposal was filed under the kill switch: %d", len(open))
	}
	if rec := e.call(e.admin, http.MethodPut, "/api/v1/actions/sources/src-a", map[string]any{"enabled": true}); rec.Code != http.StatusConflict {
		t.Errorf("source enable: %d", rec.Code)
	}
	if rec := e.call(e.admin, http.MethodPut, "/api/v1/actions/sources/src-a/write-credential", map[string]any{"write_credential_ref": "write-a"}); rec.Code != http.StatusConflict {
		t.Errorf("attach: %d", rec.Code)
	}
	// Switching off and detaching still work.
	if rec := e.call(e.admin, http.MethodPut, "/api/v1/actions/sources/src-a", map[string]any{"enabled": false}); rec.Code != 200 {
		t.Errorf("source disable: %d %s", rec.Code, rec.Body)
	}
	if rec := e.call(e.admin, http.MethodDelete, "/api/v1/actions/sources/src-a/write-credential", nil); rec.Code != 200 {
		t.Errorf("detach: %d %s", rec.Code, rec.Body)
	}
}

func TestActionSourceRoutes(t *testing.T) {
	e := newSettingsEnv(t)
	ctx := context.Background()
	put := func(path string, body any) *httptest.ResponseRecorder {
		return e.call(e.admin, http.MethodPut, "/api/v1/actions/sources/"+path, body)
	}
	if rec := put("src-a", map[string]any{"enabled": true}); rec.Code != 409 || !strings.Contains(rec.Body.String(), "no_write_credential") {
		t.Fatalf("enable without credential: %d %s", rec.Code, rec.Body)
	}
	for name, ref := range map[string]string{"read credential": "read-a", "other tenant": "write-g", "unknown": "nope"} {
		if rec := put("src-a/write-credential", map[string]any{"write_credential_ref": ref}); rec.Code != 409 {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
	rec := put("src-a/write-credential", map[string]any{"write_credential_ref": "write-a"})
	var v actionSourceSettingView
	apData(t, rec, &v)
	if rec.Code != 200 || v.WriteCredentialRef != "write-a" || v.Enabled {
		t.Fatalf("attach: %d %+v", rec.Code, v)
	}
	rec = put("src-a", map[string]any{"enabled": true})
	apData(t, rec, &v)
	if rec.Code != 200 || !v.Enabled {
		t.Fatalf("enable: %d %s", rec.Code, rec.Body)
	}
	if st, _ := e.store.Source(ctx, "acme", "src-a"); !st.Enabled {
		t.Fatal("not persisted")
	}
	if rec := e.call(e.viewer, http.MethodPut, "/api/v1/actions/sources/src-a", map[string]any{"enabled": false}); rec.Code != 403 {
		t.Errorf("viewer: %d", rec.Code)
	}
	if rec := e.call(e.mcp, http.MethodPut, "/api/v1/actions/sources/src-a", map[string]any{"enabled": false}); rec.Code != 403 {
		t.Errorf("mcp: %d", rec.Code)
	}
	// Another tenant's source is not found, for every verb.
	for _, c := range []struct{ m, p string }{
		{http.MethodGet, "src-g"}, {http.MethodPut, "src-g"}, {http.MethodPut, "src-g/write-credential"}, {http.MethodDelete, "src-g/write-credential"},
	} {
		body := map[string]any{"enabled": true}
		if strings.HasSuffix(c.p, "write-credential") {
			body = map[string]any{"write_credential_ref": "write-a"}
		}
		if rec := e.call(e.admin, c.m, "/api/v1/actions/sources/"+c.p, body); rec.Code != 404 {
			t.Errorf("%s %s: %d", c.m, c.p, rec.Code)
		}
	}
	// Detach turns the source off and a later rollback cannot resolve it.
	rec = e.call(e.admin, http.MethodDelete, "/api/v1/actions/sources/src-a/write-credential", nil)
	v = actionSourceSettingView{}
	apData(t, rec, &v)
	if rec.Code != 200 || v.WriteCredentialRef != "" || v.Enabled {
		t.Fatalf("detach: %d %+v", rec.Code, v)
	}
	// Bodies: unknown fields, empty and non-JSON are 400 and audited.
	for _, b := range []any{`{"enabled":true,"extra":1}`, `{}`, `nope`} {
		if rec := put("src-a", b); rec.Code != 400 {
			t.Errorf("body %v: %d", b, rec.Code)
		}
	}
	if rec := e.call(e.admin, http.MethodGet, "/api/v1/actions/sources/src-a/other", nil); rec.Code != 404 {
		t.Errorf("unknown sub-path: %d", rec.Code)
	}
	if rec := e.call(e.admin, http.MethodPost, "/api/v1/actions/sources/src-a", nil); rec.Code != 405 {
		t.Errorf("POST: %d", rec.Code)
	}
	for _, a := range []string{"action.source.write_credential.attach", "action.source.write_credential.detach", "action.source.update"} {
		if !e.auditHas(a, AuditOutcomeSuccess) {
			t.Errorf("no success audit row for %s", a)
		}
	}
	if !e.auditHas("action.source.write_credential.attach", AuditOutcomeDenied) {
		t.Error("a refused attach was not audited as denied")
	}
}

func TestActionSettingsPatchAppliesSources(t *testing.T) {
	e := newSettingsEnv(t)
	ref := "write-a"
	on := true
	rec := e.call(e.admin, http.MethodPatch, "/api/v1/actions/settings", map[string]any{
		"sources": []any{map[string]any{"source_id": "src-a", "write_credential_ref": ref, "enabled": on}},
	})
	if rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if st, _ := e.store.Source(context.Background(), "acme", "src-a"); !st.Enabled || st.WriteRef != ref {
		t.Fatalf("source %+v", st)
	}
	for name, body := range map[string]any{
		"limits":  map[string]any{"limits": map[string]any{"max_open_per_source": 40}},
		"empty":   `{}`,
		"unknown": `{"tenant_enabled":false,"bogus":1}`,
		"foreign": map[string]any{"sources": []any{map[string]any{"source_id": "src-g", "enabled": false}}},
	} {
		want := 400
		if name == "foreign" {
			want = 404
		}
		if rec := e.call(e.admin, http.MethodPut, "/api/v1/actions/settings", body); rec.Code != want {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
	if rec := e.call(e.admin, http.MethodDelete, "/api/v1/actions/settings", nil); rec.Code != 405 {
		t.Errorf("DELETE: %d", rec.Code)
	}
}

func TestActionTargetsRoundTripAndTenantScope(t *testing.T) {
	e := newSettingsEnv(t)
	ctx := context.Background()
	creds := &ActionCredentials{Targets: e.targets}
	if got, err := creds.LoadActionTargets(ctx, "acme", "src-a"); err != nil || got != (ActionTargets{}) {
		t.Fatalf("fresh: %+v %v", got, err)
	}
	if got, err := (*ActionCredentials)(nil).LoadActionTargets(ctx, "acme", "src-a"); err != nil || got != (ActionTargets{}) {
		t.Fatalf("nil receiver: %+v %v", got, err)
	}
	rec := e.call(e.admin, http.MethodPut, "/api/v1/actions/sources/src-a", map[string]any{"default_key_ref": sAcmeKey, "rotation_period_days": 180})
	var v actionSourceSettingView
	apData(t, rec, &v)
	if rec.Code != 200 || v.DefaultKeyRef != sAcmeKey || v.RotationPeriodDays != 180 {
		t.Fatalf("set: %d %+v", rec.Code, v)
	}
	got, err := creds.LoadActionTargets(ctx, "acme", "src-a")
	if err != nil || got.KeyRef != sAcmeKey || got.RotationPeriodDays != 180 {
		t.Fatalf("load: %+v %v", got, err)
	}
	// A source of another tenant reads as not found, whatever is stored for its id.
	if _, err := creds.LoadActionTargets(ctx, "acme", "src-g"); !sourceNotFound(err) {
		t.Errorf("cross-tenant load: %v", err)
	}
	if _, err := creds.LoadActionTargets(ctx, "globex", "src-a"); !sourceNotFound(err) {
		t.Errorf("cross-tenant load 2: %v", err)
	}
	// Partial update keeps the other field; empty clears.
	e.call(e.admin, http.MethodPut, "/api/v1/actions/sources/src-a", map[string]any{"rotation_period_days": 90})
	if got, _ := creds.LoadActionTargets(ctx, "acme", "src-a"); got.KeyRef != sAcmeKey || got.RotationPeriodDays != 90 {
		t.Errorf("partial: %+v", got)
	}
	for name, body := range map[string]map[string]any{
		"not an ARN":     {"default_key_ref": "alias/mine"},
		"wrong provider": {"default_key_ref": "projects/p/locations/l/keyRings/r/cryptoKeys/k"},
		"period low":     {"rotation_period_days": 30},
		"period high":    {"rotation_period_days": 9999},
		"negative":       {"rotation_period_days": -1},
	} {
		if rec := e.call(e.admin, http.MethodPut, "/api/v1/actions/sources/src-a", body); rec.Code != 400 {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
	e.call(e.admin, http.MethodPut, "/api/v1/actions/sources/src-a", map[string]any{"default_key_ref": "", "rotation_period_days": 0})
	if got, _ := creds.LoadActionTargets(ctx, "acme", "src-a"); got != (ActionTargets{}) {
		t.Errorf("cleared: %+v", got)
	}
	// A bad stored value reads as unset, never as a wider setting.
	_ = e.cfg.Set(ctx, configKeyActionTargets, `{"src-a":{"key_ref":"not-an-arn","rotation_period_days":1}}`, "t")
	if got, _ := creds.LoadActionTargets(ctx, "acme", "src-a"); got != (ActionTargets{}) {
		t.Errorf("invalid stored value: %+v", got)
	}
	_ = e.cfg.Set(ctx, configKeyActionTargets, `{bad json`, "t")
	if got, err := creds.LoadActionTargets(ctx, "acme", "src-a"); err != nil || got != (ActionTargets{}) {
		t.Errorf("garbage: %+v %v", got, err)
	}
	if err := (&ActionTargetStore{Settings: e.store}).Set(ctx, "acme", "src-a", ActionTargets{KeyRef: sAcmeKey}, "x"); err == nil {
		t.Error("stored without a config store")
	}
	if err := validateActionTargets("gcp", ActionTargets{KeyRef: "projects/p/locations/europe-west1/keyRings/r/cryptoKeys/k", RotationPeriodDays: 30}); err != nil {
		t.Errorf("gcp: %v", err)
	}
	if err := validateActionTargets("azure", ActionTargets{KeyRef: sAcmeKey}); err == nil {
		t.Error("azure has no default-encryption target")
	}
}

// A planted write-credential value never appears in any answer of the new
// routes or in any audit row, across the whole flow.
func TestActionSettingsRoutesNeverLeakCredential(t *testing.T) {
	e := newSettingsEnv(t)
	e.call(e.admin, http.MethodPut, "/api/v1/actions/sources/src-a/write-credential", map[string]any{"write_credential_ref": "write-a"})
	e.call(e.admin, http.MethodPut, "/api/v1/actions/sources/src-a", map[string]any{"enabled": true, "default_key_ref": sAcmeKey})
	e.call(e.admin, http.MethodPut, "/api/v1/actions/sources/src-a/write-credential", map[string]any{"write_credential_ref": actionLeakMarker}) // the value as a "reference"
	e.call(e.admin, http.MethodGet, "/api/v1/actions/sources/src-a", nil)
	e.call(e.admin, http.MethodGet, "/api/v1/actions/settings", nil)
	e.call(e.admin, http.MethodPut, "/api/v1/actions/settings", map[string]any{"tenant_enabled": true})
	e.call(e.admin, http.MethodPut, "/api/v1/actions/settings", `{"tenant_enabled":true,"`+actionLeakMarker+`":1}`)
	e.call(e.admin, http.MethodPut, "/api/v1/actions/sources/src-a", `{"`+actionLeakMarker+`":1}`)
	e.call(e.admin, http.MethodDelete, "/api/v1/actions/sources/src-a/write-credential", nil)
	e.call(e.mcp, http.MethodGet, "/api/v1/actions/settings", nil)
	sweep := strings.Join(e.bodies, "\n")
	e.audit2.mu.Lock()
	for _, en := range e.audit2.entries {
		b, _ := json.Marshal(en)
		sweep += "\n" + string(b)
	}
	e.audit2.mu.Unlock()
	if strings.Contains(sweep, actionLeakMarker) {
		// The marker was sent as an unknown reference and as a field name; the
		// server must not echo what a caller sent either.
		i := strings.Index(sweep, actionLeakMarker)
		t.Fatalf("marker found in responses or audit: ...%s...", sweep[max(0, i-60):min(len(sweep), i+80)])
	}
	if !strings.Contains(sweep, "write-a") {
		t.Error("the credential id should appear as the reference")
	}
	if strings.Contains(sweep, "read-secret") {
		t.Error("read credential value leaked")
	}
}
