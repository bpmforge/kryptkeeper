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
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"kryptkeeper/internal/cryptoinventory"
)

type accessEnv struct {
	t     *testing.T
	gate  http.Handler
	audit *matrixAudit
	plans *PrivilegePlanStore
	admin string
}

func newAccessEnv(t *testing.T, findings accessFindingsFunc) *accessEnv {
	t.Helper()
	t.Setenv("AUTH_MODE", "bootstrap")
	t.Setenv("APP_BOOTSTRAP_TOKEN", "root-token")
	t.Setenv("APP_API_KEY_PEPPER", "test-pepper-32-chars-minimum!!!!")
	t.Setenv("APP_API_KEY_AUTH_ENABLED", "true")
	t.Setenv("MULTI_TENANCY", "on")
	t.Setenv("KRYPTKEEPER_DATA_DIR", t.TempDir())
	tenants := NewTenantStoreFromEnv()
	if tenants == nil {
		t.Fatal("no tenant store")
	}
	prev := activeTenantStore
	activeTenantStore = tenants
	t.Cleanup(func() { activeTenantStore = prev })
	for _, id := range []string{"acme", "beta"} {
		if _, err := tenants.CreateTenant(context.Background(), id, id); err != nil {
			t.Fatal(err)
		}
	}
	e := &accessEnv{t: t, audit: &matrixAudit{}, admin: "root-token"}
	e.plans = NewPrivilegePlanStore(newMigratedDiscoveryStore(t).db, false)
	auth := NewAuthenticatorFromEnv()
	roles, _ := newCustomRoleStore(t)
	auth.roleStore = roles
	for _, r := range []CustomRole{
		{Name: "access-reader", Permissions: []string{"report.read", "credential.list"}},
		{Name: "report-only", Permissions: []string{"report.read"}},
		{Name: "access-writer", Permissions: []string{"report.read", "credential.list", "discovery.manage"}},
	} {
		if _, err := roles.CreateRole(r); err != nil {
			t.Fatal(err)
		}
	}
	mux := http.NewServeMux()
	registerAuthHandlers(mux, auth, e.audit)
	registerAccessHandlers(mux, auth, roles, twoTenantDeps(), e.plans, e.audit, findings)
	e.gate = withWriteAuthorization(mux, auth, roles, e.audit)
	return e
}

func (e *accessEnv) do(token, method, path string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, &bytes.Buffer{})
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	e.gate.ServeHTTP(rec, req)
	return rec
}

func (e *accessEnv) mint(tenant, role string) string {
	e.t.Helper()
	body, _ := json.Marshal(map[string]any{"name": role + "-" + tenant, "principal_id": "svc-" + role + "-" + tenant, "role": role, "scopes": []string{}, "tenant": tenant})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/api-keys", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+e.admin)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	e.gate.ServeHTTP(rec, req)
	var out struct{ Data struct{ Token string } }
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out.Data.Token == "" {
		e.t.Fatalf("mint %s/%s: %d %s", tenant, role, rec.Code, rec.Body.String())
	}
	return out.Data.Token
}

func (e *accessEnv) actions(action string) []AuditEntry {
	var out []AuditEntry
	for _, a := range e.audit.since(0) {
		if a.Action == action {
			out = append(out, a)
		}
	}
	return out
}

func decodeData[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var out struct {
		Data T `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode %q: %v", rec.Body.String(), err)
	}
	return out.Data
}

func TestAccessAPIPermissionMatrix(t *testing.T) {
	e := newAccessEnv(t, nil)
	paths := []string{"/api/v1/access/accounts", "/api/v1/access/accounts/ca", "/api/v1/access/items?type=target_file&id=fa", "/api/v1/access/privilege-plans"}
	cases := []struct {
		role string
		want int
	}{{"viewer", 403}, {"report-only", 403}, {"access-reader", 200}, {"pki-admin", 200}}
	for _, c := range cases {
		tok := e.mint("acme", c.role)
		for _, p := range paths {
			if rec := e.do(tok, http.MethodGet, p); rec.Code != c.want {
				t.Errorf("%s GET %s = %d, want %d: %s", c.role, p, rec.Code, c.want, rec.Body.String())
			}
		}
	}
	if rec := e.do("", http.MethodGet, paths[0]); rec.Code != 401 {
		t.Errorf("anonymous = %d", rec.Code)
	}
	denied := 0
	for _, a := range e.actions("access.account.list") {
		if a.Outcome == AuditOutcomeDenied {
			denied++
		}
	}
	if denied < 3 {
		t.Errorf("denied audit rows = %d, want the viewer, report-only and anonymous refusals", denied)
	}
	// POST needs the write permission as well as the two read ones.
	if rec := e.do(e.mint("acme", "access-reader"), http.MethodPost, "/api/v1/access/privilege-plans"); rec.Code != 403 {
		t.Errorf("reader POST = %d, want 403", rec.Code)
	}
	if rec := e.do(e.mint("acme", "access-writer"), http.MethodPost, "/api/v1/access/privilege-plans"); rec.Code != 201 {
		t.Errorf("writer POST = %d: %s", rec.Code, rec.Body.String())
	}
}

func TestAccessAPITenantIsolation(t *testing.T) {
	e := newAccessEnv(t, nil)
	acme, beta := e.mint("acme", "pki-admin"), e.mint("beta", "pki-admin")

	list := decodeData[struct{ Accounts []accessAccountSummary }](t, e.do(acme, http.MethodGet, "/api/v1/access/accounts"))
	if len(list.Accounts) != 1 || list.Accounts[0].CredentialID != "ca" {
		t.Fatalf("acme accounts = %+v", list.Accounts)
	}
	if rec := e.do(acme, http.MethodGet, "/api/v1/access/accounts/cb"); rec.Code != 404 {
		t.Errorf("other tenant's account = %d", rec.Code)
	}
	if rec := e.do(acme, http.MethodGet, "/api/v1/access/items?type=target_file&id=fb"); rec.Code != 404 {
		t.Errorf("other tenant's item = %d", rec.Code)
	}
	if rec := e.do(acme, http.MethodGet, "/api/v1/access/items?type=target_file&id=fa"); rec.Code != 200 {
		t.Errorf("own item = %d", rec.Code)
	}

	made := decodeData[PrivilegePlanRecord](t, e.do(beta, http.MethodPost, "/api/v1/access/privilege-plans"))
	if made.Tenant != "beta" {
		t.Fatalf("plan tenant = %q", made.Tenant)
	}
	if rec := e.do(acme, http.MethodGet, "/api/v1/access/privilege-plans/"+made.ID); rec.Code != 404 {
		t.Errorf("other tenant's plan = %d", rec.Code)
	}
	plans := decodeData[struct{ Plans []PrivilegePlanRecord }](t, e.do(acme, http.MethodGet, "/api/v1/access/privilege-plans"))
	if len(plans.Plans) != 0 {
		t.Errorf("acme sees %d beta plans", len(plans.Plans))
	}
	if rec := e.do(beta, http.MethodGet, "/api/v1/access/privilege-plans/"+made.ID); rec.Code != 200 {
		t.Errorf("own plan = %d", rec.Code)
	}
}

func TestPrivilegePlanSnapshotImmutableAndVerified(t *testing.T) {
	e := newAccessEnv(t, nil)
	tok := e.mint("acme", "pki-admin")
	rec := e.do(tok, http.MethodPost, "/api/v1/access/privilege-plans")
	if rec.Code != 201 {
		t.Fatalf("POST = %d: %s", rec.Code, rec.Body.String())
	}
	made := decodeData[PrivilegePlanRecord](t, rec)
	if made.Status != "draft" || made.PlanVersion != 1 || len(made.SHA256) != 64 || made.Plan == nil {
		t.Fatalf("record = %+v", made)
	}
	creates := e.actions("privilege_plan.create")
	if len(creates) != 1 || creates[0].Outcome != AuditOutcomeSuccess || !strings.Contains(creates[0].ChangeSummary, made.SHA256) ||
		!strings.Contains(creates[0].ChangeSummary, `"hosts":`) {
		t.Fatalf("create audit = %+v", creates)
	}

	got := decodeData[PrivilegePlanRecord](t, e.do(tok, http.MethodGet, "/api/v1/access/privilege-plans/"+made.ID))
	if got.SHA256 != made.SHA256 || !reflect.DeepEqual(got.Plan, made.Plan) {
		t.Fatalf("read differs from created")
	}
	if n := len(e.actions("privilege_plan.export")); n != 1 {
		t.Errorf("export audit rows = %d", n)
	}
	// A new run is a new snapshot; the first is untouched.
	again := decodeData[PrivilegePlanRecord](t, e.do(tok, http.MethodPost, "/api/v1/access/privilege-plans"))
	if again.ID == made.ID {
		t.Fatal("second run reused the id")
	}
	list := decodeData[struct{ Plans []PrivilegePlanRecord }](t, e.do(tok, http.MethodGet, "/api/v1/access/privilege-plans"))
	if len(list.Plans) != 2 || list.Plans[0].ID != again.ID || list.Plans[0].Plan != nil {
		t.Fatalf("list = %+v", list.Plans)
	}

	for _, m := range []string{"Update", "Delete", "Set", "Put", "Patch"} {
		if _, ok := reflect.TypeOf(e.plans).MethodByName(m); ok {
			t.Errorf("store has a %s method: snapshots are immutable", m)
		}
	}

	// A tampered row fails its hash on read.
	if _, err := e.plans.db.Exec(`UPDATE privilege_plans SET snapshot_json = replace(snapshot_json, 'acme', 'evil') WHERE id = ?`, made.ID); err != nil {
		t.Fatal(err)
	}
	rec = e.do(tok, http.MethodGet, "/api/v1/access/privilege-plans/"+made.ID)
	if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "plan integrity check failed") {
		t.Errorf("tampered read = %d %s", rec.Code, rec.Body.String())
	}
	if _, err := e.plans.Get(context.Background(), made.ID); err == nil || err.Error() != "plan integrity check failed" {
		t.Errorf("store Get = %v", err)
	}
}

func TestPrivilegePlanExportFormats(t *testing.T) {
	e := newAccessEnv(t, nil)
	tok := e.mint("acme", "pki-admin")
	made := decodeData[PrivilegePlanRecord](t, e.do(tok, http.MethodPost, "/api/v1/access/privilege-plans"))
	base := "/api/v1/access/privilege-plans/" + made.ID

	csvRec := e.do(tok, http.MethodGet, base+"?format=csv")
	if csvRec.Code != 200 || !strings.HasPrefix(csvRec.Header().Get("Content-Type"), "text/csv") {
		t.Fatalf("csv = %d %s", csvRec.Code, csvRec.Header().Get("Content-Type"))
	}
	lines := strings.Split(strings.TrimSpace(csvRec.Body.String()), "\n")
	if lines[0] != "host,platform,current_class,proposed_class,item_type,item,command_purposes" {
		t.Errorf("csv header = %q", lines[0])
	}
	if len(lines) < 2 || !strings.HasPrefix(lines[1], "web,linux,root,") {
		t.Errorf("csv rows = %q", lines)
	}
	mdRec := e.do(tok, http.MethodGet, base+"?format=md")
	if mdRec.Code != 200 || !strings.HasPrefix(mdRec.Header().Get("Content-Type"), "text/markdown") ||
		!strings.Contains(mdRec.Body.String(), "# Privilege plan "+made.ID) || !strings.Contains(mdRec.Body.String(), made.SHA256) {
		t.Errorf("md = %d %.200s", mdRec.Code, mdRec.Body.String())
	}
	if rec := e.do(tok, http.MethodGet, base+"?format=xml"); rec.Code != 400 {
		t.Errorf("bad format = %d", rec.Code)
	}
	if rec := e.do(tok, http.MethodGet, "/api/v1/access/privilege-plans/plan-nope"); rec.Code != 404 {
		t.Errorf("unknown = %d", rec.Code)
	}
	var formats []string
	for _, a := range e.actions("privilege_plan.export") {
		if a.Outcome == AuditOutcomeSuccess {
			formats = append(formats, a.ChangeSummary)
		}
	}
	if len(formats) != 2 || !strings.Contains(formats[0], `"format":"csv"`) || !strings.Contains(formats[1], `"format":"md"`) {
		t.Errorf("export audit = %v", formats)
	}
}

func TestAccessAPINeverReturnsSecrets(t *testing.T) {
	e := newAccessEnv(t, nil)
	tok := e.mint("acme", "pki-admin")
	made := decodeData[PrivilegePlanRecord](t, e.do(tok, http.MethodPost, "/api/v1/access/privilege-plans"))
	paths := []string{
		"/api/v1/access/accounts", "/api/v1/access/accounts/ca", "/api/v1/access/items?type=certificate&id=AAAAAAAAAAAAAAAA",
		"/api/v1/access/items?type=target_file&id=fa", "/api/v1/access/privilege-plans",
		"/api/v1/access/privilege-plans/" + made.ID, "/api/v1/access/privilege-plans/" + made.ID + "?format=csv",
		"/api/v1/access/privilege-plans/" + made.ID + "?format=md",
	}
	for _, p := range paths {
		rec := e.do(tok, http.MethodGet, p)
		if rec.Code != 200 {
			t.Errorf("%s = %d", p, rec.Code)
		}
		body := strings.ToLower(rec.Body.String())
		for _, bad := range []string{strings.ToLower(accessTestSecret), "envelope", `"static"`, `"reference"`, "passphrase"} {
			if strings.Contains(body, bad) {
				t.Errorf("%s leaks %q", p, bad)
			}
		}
	}
	var stored string
	if err := e.plans.db.QueryRow(`SELECT snapshot_json FROM privilege_plans WHERE id = ?`, made.ID).Scan(&stored); err != nil || strings.Contains(stored, accessTestSecret) {
		t.Errorf("stored snapshot: %v", err)
	}
}

func TestAccessAccountFindingsInjected(t *testing.T) {
	e := newAccessEnv(t, nil)
	tok := e.mint("acme", "pki-admin")
	rec := e.do(tok, http.MethodGet, "/api/v1/access/accounts")
	if !strings.Contains(rec.Body.String(), `"findings":[]`) {
		t.Errorf("nil findings func should give an empty list: %s", rec.Body.String())
	}

	e = newAccessEnv(t, func(_ context.Context, tenant string, accts []AccessAccount) map[string][]string {
		if tenant != "acme" || len(accts) == 0 {
			t.Errorf("findings func got tenant %q, %d accounts", tenant, len(accts))
		}
		return map[string][]string{"ca": {"account.unused", "account.standing_superuser"}}
	})
	tok = e.mint("acme", "pki-admin")
	list := decodeData[struct{ Accounts []accessAccountSummary }](t, e.do(tok, http.MethodGet, "/api/v1/access/accounts"))
	if !reflect.DeepEqual(list.Accounts[0].Findings, []string{"account.standing_superuser", "account.unused"}) {
		t.Errorf("findings = %v", list.Accounts[0].Findings)
	}
	detail := decodeData[accessAccountDetail](t, e.do(tok, http.MethodGet, "/api/v1/access/accounts/ca"))
	if len(detail.Findings) != 2 || len(detail.Hosts) != 1 {
		t.Errorf("detail = %+v", detail)
	}
}

func TestAccessItemsValidation(t *testing.T) {
	e := newAccessEnv(t, nil)
	tok := e.mint("acme", "pki-admin")
	for _, p := range []string{"/api/v1/access/items", "/api/v1/access/items?type=ssh_key&id=x", "/api/v1/access/items?type=certificate"} {
		if rec := e.do(tok, http.MethodGet, p); rec.Code != 400 {
			t.Errorf("%s = %d", p, rec.Code)
		}
	}
	ia := decodeData[ItemAccess](t, e.do(tok, http.MethodGet, "/api/v1/access/items?type=certificate&id=AAAAAAAAAAAAAAAA"))
	if len(ia.Accounts) != 1 || ia.Accounts[0].CredentialID != "ca" || len(ia.Roles) != 1 {
		t.Errorf("item access = %+v", ia)
	}
}

func TestCryptoSummaryBluetoothCounts(t *testing.T) {
	bond := func(attrs map[string]any) cryptoinventory.Asset {
		return cryptoinventory.Asset{Kind: cryptoinventory.KindRadioLink, Subtype: cryptoinventory.SubtypeBTBond, Attributes: attrs}
	}
	assets := []cryptoinventory.Asset{
		{Kind: cryptoinventory.KindRadioLink, Subtype: cryptoinventory.SubtypeBTAdapter},
		bond(map[string]any{"classic_key_type": 3}),
		bond(map[string]any{"le_key_type": 4}),
		bond(map[string]any{"classic_key_type": 0}),
		bond(map[string]any{"classic_key_type": 7}),
		bond(map[string]any{"classic_key_type": 5}),
		bond(map[string]any{"classic_key_type": float64(8)}),
		bond(map[string]any{"le_key_type": 3}),
		bond(map[string]any{}),
	}
	s := buildCryptoSummary(assets, nil, nil, time.Now())
	want := map[string]int{"debug": 2, "legacy": 1, "unauthenticated": 1, "authenticated_p192": 1, "authenticated_p256": 2, "unknown": 1}
	if s.Bluetooth.Adapters != 1 || s.Bluetooth.Bonds != 8 || !reflect.DeepEqual(s.Bluetooth.ByPairingClass, want) {
		t.Fatalf("bluetooth = %+v", s.Bluetooth)
	}
	raw, _ := json.Marshal(buildCryptoSummary(nil, nil, nil, time.Now()))
	if !strings.Contains(string(raw), `"bluetooth":{"adapters":0,"bonds":0,"by_pairing_class":{"authenticated_p192":0,"authenticated_p256":0,"debug":0,"legacy":0,"unauthenticated":0,"unknown":0}}`) {
		t.Errorf("empty summary = %s", raw)
	}
}

func TestAccountFindingsFuncUsesTheEvaluator(t *testing.T) {
	deps := twoTenantDeps()
	got := accountFindingsFunc(deps, nil)(context.Background(), "acme", nil)
	if !slices.Contains(got["ca"], AccountStandingSuperuser) {
		t.Fatalf("findings = %v", got)
	}
	if len(got["cb"]) != 0 {
		t.Errorf("beta account in acme findings: %v", got["cb"])
	}
	if accountFindingsFunc(nil, nil) != nil {
		t.Error("no deps should give no func")
	}
}
