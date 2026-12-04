// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"kryptkeeper/internal/cryptoact"
	actaws "kryptkeeper/internal/cryptoact/aws"
	"kryptkeeper/internal/cryptoinventory"
)

const apPlanErrMarker = "KK-PLANTED-PLAN-ERR-5c21d0"

// apFakeAction is a registered Action whose Plan is scripted and counted.
type apFakeAction struct {
	typ    string
	mu     sync.Mutex
	calls  int
	planFn func(cryptoact.PlanRequest) (cryptoact.Plan, error)
}

func (f *apFakeAction) Type() string           { return f.typ }
func (f *apFakeAction) Class() cryptoact.Class { return cryptoact.ClassA }
func (f *apFakeAction) Execute(context.Context, cryptoact.StepInput) error {
	panic("a dry run or a proposal must never execute")
}
func (f *apFakeAction) Undo(context.Context, cryptoact.StepInput) error {
	panic("a dry run or a proposal must never undo")
}
func (f *apFakeAction) Verify(context.Context, cryptoact.Plan) (cryptoact.VerifyResult, error) {
	panic("a dry run or a proposal must never verify")
}
func (f *apFakeAction) Plan(_ context.Context, req cryptoact.PlanRequest) (cryptoact.Plan, error) {
	f.mu.Lock()
	f.calls++
	f.mu.Unlock()
	if f.planFn != nil {
		return f.planFn(req)
	}
	return apPlan(f.typ, req.SourceID, req.ResourceID), nil
}

func apPlan(typ, source, resource string) cryptoact.Plan {
	kind := "kms_key"
	if typ == ActionDefaultEncryptionSet {
		kind = "s3_bucket"
	}
	step := func(call string) cryptoact.PlannedStep {
		return cryptoact.PlannedStep{N: 1, Call: call, Target: resource,
			Precondition: map[string]string{"state": "off"}, Expect: map[string]string{"state": "on"}}
	}
	return cryptoact.Plan{
		ActionType: typ, Class: cryptoact.ClassA,
		Resource: cryptoact.Resource{SourceID: source, Kind: kind, ID: resource},
		Before:   map[string]string{"state": "off"}, After: map[string]string{"state": "on"},
		Steps: []cryptoact.PlannedStep{step("Apply")}, Undo: []cryptoact.PlannedStep{step("Restore")},
		PlannedAt: time.Now().UTC().Format(cryptoact.TimeFormat),
	}
}

type apEnv struct {
	*actionEnv
	inv    *cryptoinventory.Store
	pend   *dbPendingActionStore
	reg    *cryptoact.Registry
	rot    *apFakeAction
	enc    *apFakeAction
	audit  *recordingAuditProvider
	mux    *http.ServeMux
	ids    map[string]string // asset name -> id
	admin  string            // acme pki-admin
	globex string            // globex pki-admin
	viewer string            // acme pki-viewer
	mcp    string            // acme mcp-agent
	probe  *apProbe
	auth   *Authenticator
}

type apProbe struct {
	policy AttachedPolicy
	err    error
	seen   int
}

func (p *apProbe) AttachedPolicy(_ context.Context, _ string, cred WriteCredential) (AttachedPolicy, error) {
	p.seen++
	if p.err != nil {
		return AttachedPolicy{}, fmt.Errorf("%w (credential %s)", p.err, string(cred.Bytes()))
	}
	return p.policy, nil
}

const (
	apKeyOffARN = "arn:aws:kms:eu-west-1:111122223333:key/off"
	apKeyOnARN  = "arn:aws:kms:eu-west-1:111122223333:key/on"
)

func newAPEnv(t *testing.T) *apEnv {
	t.Helper()
	t.Setenv("AUTH_MODE", "bootstrap")
	t.Setenv("APP_BOOTSTRAP_TOKEN", "root-token")
	t.Setenv("APP_API_KEY_PEPPER", "test-pepper-32-chars-minimum!!!!")
	t.Setenv("APP_API_KEY_AUTH_ENABLED", "true")
	t.Setenv("MULTI_TENANCY", "on")
	for _, d := range ActionSettingDefs() {
		t.Setenv(d.EnvVar, "")
	}
	base := newActionEnv(t)
	e := &apEnv{actionEnv: base, ids: map[string]string{}, probe: &apProbe{}}
	e.inv = cryptoinventory.NewStore(base.db, false)
	if err := e.inv.EnsureSchema(context.Background()); err != nil {
		t.Fatal(err)
	}
	e.pend = newTestPendingStore(t)
	e.reg = cryptoact.NewRegistry()
	e.rot, e.enc = &apFakeAction{typ: ActionKeyEnableRotation}, &apFakeAction{typ: ActionDefaultEncryptionSet}
	for _, a := range []cryptoact.Action{e.rot, e.enc} {
		if err := e.reg.Register(a); err != nil {
			t.Fatal(err)
		}
	}
	e.audit = &recordingAuditProvider{}
	auth := NewAuthenticatorFromEnv()
	e.auth = auth
	mint := func(id, role, tenant string, scopes ...string) string {
		_, tok, err := auth.CreateAPIKey(id+"-key", id, role, scopes, "", tenant, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	e.admin, e.globex = mint("acme-admin", "pki-admin", "acme", "*"), mint("globex-admin", "pki-admin", "globex", "*")
	e.viewer, e.mcp = mint("acme-viewer", "pki-viewer", "acme", "audit:read"), mint("acme-mcp", RoleMCPAgent, "acme", "*")

	off, on := false, true
	days := 365
	key := func(native, name string, rot *bool) cryptoinventory.Asset {
		return cryptoinventory.Asset{Kind: cryptoinventory.KindKey, Subtype: "aws-kms-key", NativeID: native, Name: name,
			Custody: cryptoinventory.CustodyCustomerManaged, Algorithm: "SYMMETRIC_DEFAULT", State: "Enabled", Usage: "ENCRYPT_DECRYPT",
			RotationEnabled: rot, RotationDays: &days, Attributes: cryptoinventory.Attributes{}}
	}
	bucket := func(name string) cryptoinventory.Asset {
		return cryptoinventory.Asset{Kind: cryptoinventory.KindResource, Subtype: "s3-bucket", NativeID: "arn:aws:s3:::" + name, Name: name,
			Encryption: cryptoinventory.EncryptionNone, Attributes: cryptoinventory.Attributes{}}
	}
	acme := []cryptoinventory.Asset{key(apKeyOffARN, "key-off", &off), key(apKeyOnARN, "key-on", &on), bucket("logs-bucket"),
		{Kind: cryptoinventory.KindSecret, Subtype: "secretsmanager-secret", NativeID: "arn:aws:secretsmanager:x", Name: "a-secret",
			Attributes: cryptoinventory.Attributes{}}}
	for i := 0; i < 8; i++ {
		acme = append(acme, bucket(fmt.Sprintf("bkt-%d", i)))
	}
	seed := func(tenant, source string, assets ...cryptoinventory.Asset) {
		if _, err := e.inv.Apply(context.Background(), cryptoinventory.Refresh{Tenant: tenant, SourceID: source, Result: cryptoinventory.Result{Assets: assets}, At: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	seed("acme", "src-a", acme...)
	seed("globex", "src-g", key("arn:aws:kms:eu-west-1:999988887777:key/g", "key-globex", &off))
	// An acme asset that points at globex's source: a corrupt row must not act on it.
	seed("acme", "src-g", key("arn:aws:kms:eu-west-1:555566667777:key/x", "key-crossed", &off))
	list, err := e.inv.List(context.Background(), cryptoinventory.Filter{Scope: cryptoinventory.Scope{All: true}})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range list {
		e.ids[a.Name] = a.ID
	}

	e.mux = http.NewServeMux()
	RegisterActionProposalRoutes(e.mux, &ActionProposalDeps{
		Auth: auth, Audit: e.audit, Registry: e.reg, Settings: e.store, Pending: e.pend, Inventory: e.inv,
		Creds: e.wc, Probe: e.probe,
	})
	return e
}

func (e *apEnv) do(token, tenant, method, path string, body any) *httptest.ResponseRecorder {
	var b []byte
	if body != nil {
		b, _ = json.Marshal(body)
	}
	if b == nil {
		b = []byte{}
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Tenant", tenant)
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, req)
	return rec
}

func (e *apEnv) propose(asset, typ string) *httptest.ResponseRecorder {
	return e.do(e.admin, "acme", http.MethodPost, "/api/v1/actions/proposals", map[string]string{"asset_id": e.ids[asset], "action_type": typ})
}

func (e *apEnv) pending(t *testing.T) []PendingAction {
	t.Helper()
	list, err := e.pend.List(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	return list
}

func apData(t *testing.T, rec *httptest.ResponseRecorder, v any) {
	t.Helper()
	var env struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("body %q: %v", rec.Body.String(), err)
	}
	if err := json.Unmarshal(env.Data, v); err != nil {
		t.Fatalf("data %q: %v", string(env.Data), err)
	}
}

// seedPending files a pending acting proposal for a resource of a source.
func (e *apEnv) seedPending(t *testing.T, tenant, source, resource string) {
	t.Helper()
	params, err := BuildActingProposalParams(apPlan(ActionKeyEnableRotation, source, resource))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.pend.Create(context.Background(), PendingAction{ActionType: ActionKeyEnableRotation, Params: params, ProposedBy: "someone", Tenant: tenant}); err != nil {
		t.Fatal(err)
	}
}

func (e *apEnv) seedRun(t *testing.T, tenant, source, resource, state string, at time.Time) {
	t.Helper()
	id := fmt.Sprintf("run_%s_%d", resource, time.Now().UnixNano())
	_, err := e.db.Exec(`INSERT INTO action_runs (id, tenant, source_id, resource_kind, resource_id, action_type, class, plan, plan_hash, approval_id, state, plan_created_at, created_at)
VALUES (?, ?, ?, 'kms_key', ?, ?, 'A', '{}', ?, 'appr-x', ?, ?, ?)`, id, tenant, source, resource, ActionKeyEnableRotation,
		strings.Repeat("a", 64), state, at.UTC().Format(cryptoact.TimeFormat), at.UTC().Format(cryptoact.TimeFormat))
	if err != nil {
		t.Fatal(err)
	}
}

func TestActionProposalTypeConstantsMatchInventory(t *testing.T) {
	if cryptoinventory.ActionEnableRotation != ActionKeyEnableRotation || cryptoinventory.ActionDefaultEncryption != ActionDefaultEncryptionSet {
		t.Fatal("the suggested-action type strings drifted from the queue's constants")
	}
}

func TestActionProposalSuggestions(t *testing.T) {
	e := newAPEnv(t)
	get := func(token, tenant, asset string) *httptest.ResponseRecorder {
		return e.do(token, tenant, http.MethodGet, "/api/v1/actions/suggestions?asset_id="+asset, nil)
	}
	rec := get(e.admin, "acme", e.ids["key-off"])
	var got []cryptoinventory.SuggestedAction
	apData(t, rec, &got)
	if rec.Code != 200 || len(got) != 1 || got[0].Type != ActionKeyEnableRotation || got[0].ResourceID != apKeyOffARN {
		t.Fatalf("key-off: %d %s", rec.Code, rec.Body.String())
	}
	rec = get(e.admin, "acme", e.ids["logs-bucket"])
	apData(t, rec, &got)
	if len(got) != 1 || got[0].Type != ActionDefaultEncryptionSet || got[0].ResourceID != "logs-bucket" {
		t.Fatalf("bucket: %s", rec.Body.String())
	}
	rec = get(e.admin, "acme", e.ids["key-on"])
	apData(t, rec, &got)
	if len(got) != 0 {
		t.Fatalf("healthy key suggests %+v", got)
	}
	if rec := get(e.admin, "acme", e.ids["key-globex"]); rec.Code != http.StatusNotFound {
		t.Fatalf("other tenant's asset: %d", rec.Code)
	}
	if rec := get(e.viewer, "acme", e.ids["key-off"]); rec.Code != http.StatusOK {
		t.Fatalf("a viewer may read suggestions: %d", rec.Code)
	}
	if rec := e.do(e.admin, "acme", http.MethodPost, "/api/v1/actions/suggestions?asset_id=x", nil); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST: %d", rec.Code)
	}
}

func TestActionProposalDryRunIsReadOnlyAndReturnsPlanHashWarning(t *testing.T) {
	e := newAPEnv(t)
	e.turnOn(t)
	e.enc.planFn = func(req cryptoact.PlanRequest) (cryptoact.Plan, error) {
		p := apPlan(ActionDefaultEncryptionSet, req.SourceID, req.ResourceID)
		p.After["warning"] = "cannot_confirm_writers_can_use_key"
		return p, nil
	}
	rec := e.do(e.admin, "acme", http.MethodPost, "/api/v1/actions/dry-run", map[string]string{"asset_id": e.ids["logs-bucket"], "action_type": ActionDefaultEncryptionSet})
	if rec.Code != 200 {
		t.Fatalf("dry run: %d %s", rec.Code, rec.Body.String())
	}
	var v ActionPlanView
	apData(t, rec, &v)
	want, _ := v.Plan.Hash()
	if v.PlanHash == "" || v.PlanHash != want || v.Plan.Resource.ID != "logs-bucket" || v.Plan.Resource.SourceID != "src-a" {
		t.Fatalf("view %+v", v)
	}
	if v.Warning != "cannot_confirm_writers_can_use_key" || !v.Suggested || v.FindingCode != cryptoinventory.FindingResourceUnencrypted {
		t.Fatalf("warning/suggestion lost: %+v", v)
	}
	if n := len(e.pending(t)); n != 0 {
		t.Fatalf("a dry run stored %d pending actions", n)
	}
	var runs int
	if err := e.db.QueryRow(`SELECT COUNT(*) FROM action_runs`).Scan(&runs); err != nil || runs != 0 {
		t.Fatalf("a dry run created %d runs (%v)", runs, err)
	}
	if e.enc.calls != 1 {
		t.Fatalf("Plan called %d times", e.enc.calls)
	}
}

func TestActionProposalProposeStoresPlanAndHash(t *testing.T) {
	e := newAPEnv(t)
	e.turnOn(t)
	rec := e.propose("key-off", ActionKeyEnableRotation)
	if rec.Code != http.StatusCreated {
		t.Fatalf("propose: %d %s", rec.Code, rec.Body.String())
	}
	var res ActionProposalResult
	apData(t, rec, &res)
	rows := e.pending(t)
	if len(rows) != 1 {
		t.Fatalf("%d pending rows", len(rows))
	}
	row := rows[0]
	if row.ID != res.ID || row.Status != "pending" || row.ActionType != ActionKeyEnableRotation || row.ProposedBy != "acme-admin" || row.Tenant != "acme" {
		t.Fatalf("row %+v", row)
	}
	if !strings.Contains(row.Rationale, cryptoinventory.FindingKeyRotationDisabled) {
		t.Fatalf("rationale %q lacks the finding", row.Rationale)
	}
	if err := ValidateActingProposal(e.reg, row.ActionType, row.Params); err != nil {
		t.Fatalf("stored params are not a valid acting proposal: %v", err)
	}
	p, err := parseActingParams(row.Params)
	if err != nil || p.PlanHash != res.PlanView.PlanHash || p.Plan.Resource.ID != apKeyOffARN {
		t.Fatalf("params %+v %v", p, err)
	}
	// The approve pre-check accepts exactly this hash.
	if _, err := checkActingPlan(row, p.PlanHash, time.Now(), cryptoact.DefaultFreshness); err != nil {
		t.Fatalf("approval binding: %v", err)
	}
	if apAuditCount(e.audit, "action.propose", AuditOutcomeSuccess) == 0 {
		t.Fatal("no audit row for the proposal")
	}
}

func apAuditCount(p *recordingAuditProvider, action string, outcome AuditOutcome) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, en := range p.entries {
		if en.Action == action && en.Outcome == outcome {
			n++
		}
	}
	return n
}

func TestActionProposalByHandWithoutAFinding(t *testing.T) {
	e := newAPEnv(t)
	e.turnOn(t)
	e.rot.planFn = nil
	rec := e.propose("key-on", ActionKeyEnableRotation)
	if rec.Code != http.StatusCreated {
		t.Fatalf("by hand: %d %s", rec.Code, rec.Body.String())
	}
	rows := e.pending(t)
	if len(rows) != 1 || rows[0].Rationale != "Proposed by hand." {
		t.Fatalf("rows %+v", rows)
	}
	var res ActionProposalResult
	apData(t, rec, &res)
	if res.PlanView.Suggested {
		t.Fatal("a by-hand proposal claims a finding suggested it")
	}
	// A note is kept and the finding is cited when there is one.
	rec = e.do(e.admin, "acme", http.MethodPost, "/api/v1/actions/proposals", map[string]string{
		"asset_id": e.ids["key-off"], "action_type": ActionKeyEnableRotation, "rationale": "per ticket 42"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("with note: %d", rec.Code)
	}
	for _, r := range e.pending(t) {
		if strings.Contains(r.Rationale, "per ticket 42") && !strings.Contains(r.Rationale, cryptoinventory.FindingKeyRotationDisabled) {
			t.Fatalf("rationale %q", r.Rationale)
		}
	}
}

func TestActionProposalRefusals(t *testing.T) {
	cases := []struct {
		name    string
		setup   func(t *testing.T, e *apEnv)
		token   func(e *apEnv) string
		tenant  string
		asset   string
		typ     string
		code    int
		errCode string
		missing string
	}{
		{"kill switch", func(t *testing.T, e *apEnv) { e.turnOn(t); t.Setenv(ActionsDisabledEnv, "1") }, nil, "", "key-off", ActionKeyEnableRotation, 409, "not_enabled", ActionsDisabledEnv},
		{"tenant off", func(t *testing.T, e *apEnv) {}, nil, "", "key-off", ActionKeyEnableRotation, 409, "not_enabled", "actions.enabled"},
		{"source off", func(t *testing.T, e *apEnv) {
			e.turnOn(t)
			if err := e.store.SetSourceEnabled(context.Background(), "acme", "src-a", false); err != nil {
				t.Fatal(err)
			}
		}, nil, "", "key-off", ActionKeyEnableRotation, 409, "not_enabled", "act_enabled"},
		{"no write credential", func(t *testing.T, e *apEnv) {
			e.turnOn(t)
			if err := e.wc.Detach(context.Background(), "acme", "src-a"); err != nil {
				t.Fatal(err)
			}
		}, nil, "", "key-off", ActionKeyEnableRotation, 409, "not_enabled", "act_"},
		{"other tenant's asset", func(t *testing.T, e *apEnv) { e.turnOn(t) }, nil, "", "key-globex", ActionKeyEnableRotation, 404, "not_found", ""},
		{"asset on another tenant's source", func(t *testing.T, e *apEnv) { e.turnOn(t) }, nil, "", "key-crossed", ActionKeyEnableRotation, 404, "not_found", ""},
		{"unknown asset", func(t *testing.T, e *apEnv) { e.turnOn(t) }, nil, "", "nope", ActionKeyEnableRotation, 404, "not_found", ""},
		{"rotate_now does not exist in 1.8", func(t *testing.T, e *apEnv) { e.turnOn(t) }, nil, "", "key-off", "crypto.key.rotate_now", 400, "bad_request", ""},
		{"wrong target for the type", func(t *testing.T, e *apEnv) { e.turnOn(t) }, nil, "", "logs-bucket", ActionKeyEnableRotation, 422, "unsupported_target", ""},
		{"a secret has no executor", func(t *testing.T, e *apEnv) { e.turnOn(t) }, nil, "", "a-secret", ActionDefaultEncryptionSet, 422, "unsupported_target", ""},
		{"viewer cannot propose", func(t *testing.T, e *apEnv) { e.turnOn(t) }, func(e *apEnv) string { return e.viewer }, "", "key-off", ActionKeyEnableRotation, 403, "forbidden", ""},
		{"foreign admin cannot see it", func(t *testing.T, e *apEnv) { e.turnOn(t) }, func(e *apEnv) string { return e.globex }, "globex", "key-off", ActionKeyEnableRotation, 404, "not_found", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newAPEnv(t)
			c.setup(t, e)
			token, tenant := e.admin, "acme"
			if c.token != nil {
				token = c.token(e)
			}
			if c.tenant != "" {
				tenant = c.tenant
			}
			asset := e.ids[c.asset]
			if asset == "" {
				asset = c.asset
			}
			for _, path := range []string{"/api/v1/actions/proposals", "/api/v1/actions/dry-run"} {
				rec := e.do(token, tenant, http.MethodPost, path, map[string]string{"asset_id": asset, "action_type": c.typ})
				if rec.Code != c.code {
					t.Fatalf("%s: %d %s; want %d", path, rec.Code, rec.Body.String(), c.code)
				}
				if c.errCode != "" && !strings.Contains(rec.Body.String(), c.errCode) {
					t.Errorf("%s: body %s lacks %s", path, rec.Body.String(), c.errCode)
				}
				if c.missing != "" && !strings.Contains(rec.Body.String(), c.missing) {
					t.Errorf("%s: body %s does not name the missing setting %s", path, rec.Body.String(), c.missing)
				}
			}
			if n := len(e.pending(t)); n != 0 {
				t.Errorf("%d pending rows after refusals", n)
			}
			if e.rot.calls+e.enc.calls != 0 && c.code != 422 && c.code != 403 {
				// A refusal before the plan must not reach the provider.
				if c.errCode == "not_enabled" || c.errCode == "not_found" || c.errCode == "bad_request" {
					t.Errorf("Plan was called %d times for a refused request", e.rot.calls+e.enc.calls)
				}
			}
		})
	}
}

func TestActionProposalUnauthenticatedAndMethod(t *testing.T) {
	e := newAPEnv(t)
	e.turnOn(t)
	for _, path := range []string{"/api/v1/actions/proposals", "/api/v1/actions/dry-run", "/api/v1/actions/test-write-access"} {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{}`))
		rec := httptest.NewRecorder()
		e.mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s anonymous: %d", path, rec.Code)
		}
		if rec := e.do(e.admin, "acme", http.MethodGet, path, nil); rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s GET: %d", path, rec.Code)
		}
	}
	if rec := e.do(e.admin, "acme", http.MethodPost, "/api/v1/actions/proposals", map[string]any{"asset_id": "x", "action_type": ActionKeyEnableRotation, "plan": "mine"}); rec.Code != http.StatusBadRequest {
		t.Errorf("a client-supplied plan must be refused as an unknown field: %d", rec.Code)
	}
}

func TestActionProposalMCPMayProposeButNotTestWriteAccess(t *testing.T) {
	e := newAPEnv(t)
	e.turnOn(t)
	rec := e.do(e.mcp, "acme", http.MethodPost, "/api/v1/actions/dry-run", map[string]string{"asset_id": e.ids["key-off"], "action_type": ActionKeyEnableRotation})
	if rec.Code != 200 {
		t.Fatalf("mcp dry run: %d %s", rec.Code, rec.Body.String())
	}
	rec = e.do(e.mcp, "acme", http.MethodPost, "/api/v1/actions/proposals", map[string]string{"asset_id": e.ids["key-off"], "action_type": ActionKeyEnableRotation})
	if rec.Code != http.StatusCreated {
		t.Fatalf("mcp propose: %d %s", rec.Code, rec.Body.String())
	}
	if rec := e.do(e.mcp, "acme", http.MethodPost, "/api/v1/actions/test-write-access", map[string]string{"source_id": "src-a"}); rec.Code != http.StatusForbidden {
		t.Fatalf("mcp test write access: %d", rec.Code)
	}
	if e.probe.seen != 0 {
		t.Fatal("the probe ran for a refused caller")
	}
}

func TestActionProposalCaps(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T, e *apEnv)
		cap   string
	}{
		{"open proposals per source", func(t *testing.T, e *apEnv) {
			t.Setenv(actionMaxOpenDef.EnvVar, "2")
			e.seedPending(t, "acme", "src-a", "other-1")
			e.seedPending(t, "acme", "src-a", "other-2")
		}, capOpenPerSource},
		{"default of five open", func(t *testing.T, e *apEnv) {
			for i := 0; i < 5; i++ {
				e.seedPending(t, "acme", "src-a", fmt.Sprintf("other-%d", i))
			}
		}, capOpenPerSource},
		{"runs in the last day", func(t *testing.T, e *apEnv) {
			for i := 0; i < 3; i++ {
				e.seedRun(t, "acme", "src-a", fmt.Sprintf("done-%d", i), "done", time.Now().Add(-time.Hour))
			}
		}, capRunsPerDay},
		{"an open proposal on the same resource", func(t *testing.T, e *apEnv) {
			e.seedPending(t, "acme", "src-a", apKeyOffARN)
		}, capOnePerRes},
		{"an active run on the same resource", func(t *testing.T, e *apEnv) {
			e.seedRun(t, "acme", "src-a", apKeyOffARN, "running", time.Now())
		}, capOnePerRes},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newAPEnv(t)
			e.turnOn(t)
			before := len(e.pending(t))
			c.setup(t, e)
			seeded := len(e.pending(t)) - before
			rec := e.propose("key-off", ActionKeyEnableRotation)
			if rec.Code != http.StatusTooManyRequests || !strings.Contains(rec.Body.String(), c.cap) {
				t.Fatalf("%d %s; want 429 naming %s", rec.Code, rec.Body.String(), c.cap)
			}
			if got := len(e.pending(t)) - before; got != seeded {
				t.Fatalf("a refused proposal stored a row (%d -> %d)", seeded, got)
			}
			if apAuditCount(e.audit, "action.propose", AuditOutcomeDenied) != 1 {
				t.Fatal("the refusal was not audited as denied")
			}
			// A dry run is not capped: it changes nothing.
			if rec := e.do(e.admin, "acme", http.MethodPost, "/api/v1/actions/dry-run", map[string]string{"asset_id": e.ids["key-off"], "action_type": ActionKeyEnableRotation}); rec.Code != 200 {
				t.Fatalf("dry run under cap: %d", rec.Code)
			}
		})
	}
}

func TestActionProposalCapsAreTenantAndSourceScoped(t *testing.T) {
	e := newAPEnv(t)
	e.turnOn(t)
	// Another tenant with the same source id, another source of this tenant,
	// old runs, terminal runs of other resources: none of it counts.
	for i := 0; i < 6; i++ {
		e.seedPending(t, "globex", "src-a", fmt.Sprintf("g-%d", i))
		e.seedPending(t, "acme", "src-other", fmt.Sprintf("o-%d", i))
	}
	for i := 0; i < 4; i++ {
		e.seedRun(t, "globex", "src-a", fmt.Sprintf("g-%d", i), "done", time.Now())
		e.seedRun(t, "acme", "src-other", fmt.Sprintf("o-%d", i), "done", time.Now())
		e.seedRun(t, "acme", "src-a", fmt.Sprintf("old-%d", i), "done", time.Now().Add(-25*time.Hour))
	}
	if rec := e.propose("key-off", ActionKeyEnableRotation); rec.Code != http.StatusCreated {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
}

func TestActionProposalCapHoldsUnderConcurrency(t *testing.T) {
	e := newAPEnv(t)
	e.turnOn(t)
	t.Setenv(actionMaxOpenDef.EnvVar, "3")
	var wg sync.WaitGroup
	codes := make([]int, 8)
	for i := range codes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes[i] = e.propose(fmt.Sprintf("bkt-%d", i), ActionDefaultEncryptionSet).Code
		}()
	}
	wg.Wait()
	created, capped := 0, 0
	for _, c := range codes {
		switch c {
		case http.StatusCreated:
			created++
		case http.StatusTooManyRequests:
			capped++
		}
	}
	if created != 3 || capped != 5 || len(e.pending(t)) != 3 {
		t.Fatalf("created %d capped %d rows %d (codes %v)", created, capped, len(e.pending(t)), codes)
	}
}

func TestActionProposalPlanErrors(t *testing.T) {
	cases := []struct {
		name string
		fn   func(cryptoact.PlanRequest) (cryptoact.Plan, error)
		code int
		body string
	}{
		{"nothing to do", func(cryptoact.PlanRequest) (cryptoact.Plan, error) {
			return cryptoact.Plan{}, fmt.Errorf("%w: %s", actaws.ErrNothingToDo, apPlanErrMarker)
		}, 409, "nothing_to_do"},
		{"ineligible", func(cryptoact.PlanRequest) (cryptoact.Plan, error) {
			return cryptoact.Plan{}, fmt.Errorf("%w: %s", actaws.ErrIneligible, apPlanErrMarker)
		}, 422, "ineligible"},
		{"access denied", func(cryptoact.PlanRequest) (cryptoact.Plan, error) {
			return cryptoact.Plan{}, fmt.Errorf("%w: %s", actaws.ErrAccessDenied, apPlanErrMarker)
		}, 502, "access_denied"},
		{"unknown failure", func(cryptoact.PlanRequest) (cryptoact.Plan, error) {
			return cryptoact.Plan{}, errors.New("dial tcp: " + apPlanErrMarker)
		}, 502, "plan_failed"},
		{"plan for another resource", func(req cryptoact.PlanRequest) (cryptoact.Plan, error) {
			return apPlan(ActionKeyEnableRotation, req.SourceID, "someone-elses-key"), nil
		}, 502, "plan_invalid"},
		{"plan from another source", func(req cryptoact.PlanRequest) (cryptoact.Plan, error) {
			return apPlan(ActionKeyEnableRotation, "src-g", req.ResourceID), nil
		}, 502, "plan_invalid"},
		{"plan of another type", func(req cryptoact.PlanRequest) (cryptoact.Plan, error) {
			return apPlan(ActionDefaultEncryptionSet, req.SourceID, req.ResourceID), nil
		}, 502, "plan_invalid"},
		{"plan with a secret-looking key", func(req cryptoact.PlanRequest) (cryptoact.Plan, error) {
			p := apPlan(ActionKeyEnableRotation, req.SourceID, req.ResourceID)
			p.After["api_key"] = apPlanErrMarker
			return p, nil
		}, 502, "plan_invalid"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newAPEnv(t)
			e.turnOn(t)
			e.rot.planFn = c.fn
			for _, path := range []string{"/api/v1/actions/proposals", "/api/v1/actions/dry-run"} {
				rec := e.do(e.admin, "acme", http.MethodPost, path, map[string]string{"asset_id": e.ids["key-off"], "action_type": ActionKeyEnableRotation})
				if rec.Code != c.code || !strings.Contains(rec.Body.String(), c.body) {
					t.Fatalf("%s: %d %s; want %d %s", path, rec.Code, rec.Body.String(), c.code, c.body)
				}
				if strings.Contains(rec.Body.String(), apPlanErrMarker) {
					t.Fatalf("%s: the provider's text reached the client: %s", path, rec.Body.String())
				}
			}
			if n := len(e.pending(t)); n != 0 {
				t.Fatalf("%d rows stored for a failed plan", n)
			}
		})
	}
}

func TestActionProposalTestWriteAccess(t *testing.T) {
	e := newAPEnv(t)
	post := func(token, tenant, source string) *httptest.ResponseRecorder {
		return e.do(token, tenant, http.MethodPost, "/api/v1/actions/test-write-access", map[string]string{"source_id": source})
	}
	// No write credential yet: cannot tell, and the probe is not called.
	var res WriteAccessResult
	rec := post(e.admin, "acme", "src-a")
	apData(t, rec, &res)
	if rec.Code != 200 || res.State != WriteAccessCannotTell || e.probe.seen != 0 {
		t.Fatalf("no credential: %d %+v", rec.Code, res)
	}
	e.turnOn(t)
	pub, _ := PublishedWritePolicyFor("aws")
	e.probe.policy = AttachedPolicy{Known: true, Permissions: append([]string{}, pub.Required...)}
	rec = post(e.admin, "acme", "src-a")
	apData(t, rec, &res)
	if rec.Code != 200 || res.State != WriteAccessMatches || e.probe.seen != 1 {
		t.Fatalf("matches: %d %+v", rec.Code, res)
	}
	e.probe.policy.Permissions = append(e.probe.policy.Permissions, "kms:*")
	apData(t, post(e.admin, "acme", "src-a"), &res)
	if res.State != WriteAccessWider || len(res.Extra) != 1 {
		t.Fatalf("wider: %+v", res)
	}
	e.probe.policy = AttachedPolicy{}
	apData(t, post(e.admin, "acme", "src-a"), &res)
	if res.State != WriteAccessCannotTell {
		t.Fatalf("unreadable policy: %+v", res)
	}
	// The kill switch still applies; the probe stays quiet.
	seen := e.probe.seen
	t.Setenv(ActionsDisabledEnv, "1")
	apData(t, post(e.admin, "acme", "src-a"), &res)
	if res.State != WriteAccessCannotTell || e.probe.seen != seen {
		t.Fatalf("kill switch: %+v seen %d->%d", res, seen, e.probe.seen)
	}
	t.Setenv(ActionsDisabledEnv, "")
	// Tenant and role.
	if rec := post(e.globex, "globex", "src-a"); rec.Code != http.StatusNotFound {
		t.Fatalf("another tenant's source: %d", rec.Code)
	}
	if rec := post(e.viewer, "acme", "src-a"); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer: %d", rec.Code)
	}
	if rec := post(e.admin, "acme", ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("no source: %d", rec.Code)
	}
	if apAuditCount(e.audit, "crypto_source.test_write_access", AuditOutcomeSuccess) < 3 || apAuditCount(e.audit, "crypto_source.test_write_access", AuditOutcomeDenied) < 1 {
		t.Fatal("test write access is not audited")
	}
}

// TestActionProposalNothingLeaks plants a marker in the write credential, in
// a provider error and in a probe error, runs every endpoint and searches
// every response, audit row, pending row and run row for it.
func TestActionProposalNothingLeaks(t *testing.T) {
	e := newAPEnv(t)
	e.turnOn(t) // the write credential holds actionLeakMarker
	e.probe.err = errors.New("probe " + apPlanErrMarker)
	var bodies []string
	add := func(rec *httptest.ResponseRecorder) { bodies = append(bodies, rec.Body.String()) }

	add(e.do(e.admin, "acme", http.MethodPost, "/api/v1/actions/test-write-access", map[string]string{"source_id": "src-a"}))
	add(e.do(e.admin, "acme", http.MethodGet, "/api/v1/actions/suggestions?asset_id="+e.ids["key-off"], nil))
	add(e.do(e.admin, "acme", http.MethodPost, "/api/v1/actions/dry-run", map[string]string{"asset_id": e.ids["key-off"], "action_type": ActionKeyEnableRotation}))
	add(e.propose("key-off", ActionKeyEnableRotation))
	e.enc.planFn = func(cryptoact.PlanRequest) (cryptoact.Plan, error) {
		return cryptoact.Plan{}, errors.New("provider said " + actionLeakMarker + " " + apPlanErrMarker)
	}
	add(e.propose("logs-bucket", ActionDefaultEncryptionSet))
	add(e.do(e.admin, "acme", http.MethodPost, "/api/v1/actions/dry-run", map[string]string{"asset_id": e.ids["logs-bucket"], "action_type": ActionDefaultEncryptionSet}))
	t.Setenv(ActionsDisabledEnv, "1")
	add(e.propose("key-off", ActionKeyEnableRotation))
	add(e.do(e.viewer, "acme", http.MethodPost, "/api/v1/actions/proposals", map[string]string{"asset_id": e.ids["key-off"], "action_type": ActionKeyEnableRotation}))

	for _, m := range []string{actionLeakMarker, apPlanErrMarker} {
		for i, b := range bodies {
			if strings.Contains(b, m) {
				t.Errorf("response %d leaks %s: %s", i, m, b)
			}
		}
		e.audit.mu.Lock()
		raw, _ := json.Marshal(e.audit.entries)
		e.audit.mu.Unlock()
		if len(raw) < 10 || strings.Contains(string(raw), m) {
			t.Errorf("audit rows leak %s or are empty: %s", m, raw)
		}
		for _, r := range e.pending(t) {
			b, _ := json.Marshal(r)
			if strings.Contains(string(b), m) {
				t.Errorf("pending row leaks %s", m)
			}
		}
		var n int
		if err := e.db.QueryRow(`SELECT COUNT(*) FROM action_runs WHERE plan LIKE ?`, "%"+m+"%").Scan(&n); err != nil || n != 0 {
			t.Errorf("runs leak %s (%d, %v)", m, n, err)
		}
	}
}
