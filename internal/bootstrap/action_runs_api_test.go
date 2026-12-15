// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"kryptkeeper/internal/cryptoact"
)

const runsAPIMarker = "SECRET-MARKER-7f3c91"

// runsAPIActing is a fake whose Execute fails with a message holding the
// marker when the target is "boom".
type runsAPIActing struct{ fakeActing }

func (r runsAPIActing) Execute(_ context.Context, in cryptoact.StepInput) error {
	if in.Step.Target == "boom" {
		return errors.New("provider said: " + runsAPIMarker)
	}
	return nil
}

type runsAPIEnv struct {
	t       *testing.T
	api     *ActionRunsAPI
	mux     *http.ServeMux
	runs    *cryptoact.Store
	pending PendingActionStore
	db      *sql.DB
	acme    string
	globex  string
	viewer  string
	agent   string
	oper    string
	now     time.Time
	gate    ActionAvailability
}

func newRunsAPIEnv(t *testing.T) *runsAPIEnv {
	t.Helper()
	t.Setenv("AUTH_MODE", "bootstrap")
	t.Setenv("APP_BOOTSTRAP_TOKEN", "root-token")
	t.Setenv("APP_API_KEY_PEPPER", "test-pepper-32-chars-minimum!!!!")
	t.Setenv("APP_API_KEY_AUTH_ENABLED", "true")
	t.Setenv("MULTI_TENANCY", "on")
	auth := NewAuthenticatorFromEnv()
	mk := func(name, role, tenant string) string {
		_, tok, err := auth.CreateAPIKey(name, name, role, []string{"*"}, "", tenant, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	q, db := newActingQueue(t)
	reg := cryptoact.NewRegistry()
	for _, ty := range actingTypes18 {
		if err := reg.Register(runsAPIActing{fakeActing{ty}}); err != nil {
			t.Fatal(err)
		}
	}
	e := &runsAPIEnv{t: t, runs: q.Runs, db: db, pending: newTestPendingStore(t), now: time.Now().UTC(),
		acme: mk("acme-admin", "pki-admin", "acme"), globex: mk("globex-admin", "pki-admin", "globex"),
		viewer: mk("acme-viewer", "viewer", "acme"), agent: mk("acme-agent", RoleMCPAgent, "acme"), oper: mk("acme-operator", "pki-operator", "acme"), gate: ActionAvailability{Allowed: true}}
	e.api = &ActionRunsAPI{Auth: auth, Runs: q.Runs, Registry: reg, Pending: e.pending, Audit: stubAuditProvider{},
		Gate: func(context.Context, string, string) (ActionAvailability, error) { return e.gate, nil },
		Now:  func() time.Time { return e.now }}
	e.mux = http.NewServeMux()
	e.api.Register(e.mux)
	return e
}

// run creates and drives a run of tenant to a final state.
func (e *runsAPIEnv) run(tenant, resource string) cryptoact.Run {
	e.t.Helper()
	plan := actingPlan(ActionKeyEnableRotation, resource, e.now)
	hash, _ := plan.Hash()
	r, err := e.runs.Create(context.Background(), cryptoact.CreateInput{Tenant: tenant, Plan: plan, ApprovalID: "ap-" + resource}, e.now)
	if err != nil {
		e.t.Fatal(err)
	}
	w := &cryptoact.Worker{Store: e.runs, Registry: e.api.Registry, Now: func() time.Time { return e.now }}
	final, err := w.Run(context.Background(), tenant, r.ID, hash)
	if err != nil {
		e.t.Fatalf("drive: %v", err)
	}
	return final
}

func (e *runsAPIEnv) call(method, path, token string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(`{}`))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, req)
	return rec
}

func TestRunsAPIListGetAndTenantIsolation(t *testing.T) {
	e := newRunsAPIEnv(t)
	done := e.run("acme", "key-a")
	if done.State != cryptoact.StateDone {
		t.Fatalf("state %s", done.State)
	}
	other := e.run("globex", "key-g")

	rec := e.call(http.MethodGet, "/api/v1/actions/runs", e.acme)
	if rec.Code != 200 {
		t.Fatalf("list: %d %s", rec.Code, rec.Body)
	}
	var list struct{ Data []actionRunView }
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || len(list.Data) != 1 || list.Data[0].ID != done.ID {
		t.Fatalf("list shows another tenant or nothing: %s", rec.Body)
	}
	if list.Data[0].Plan != nil || !list.Data[0].CanUndo || list.Data[0].Resource.ID != "key-a" {
		t.Errorf("list row: %+v", list.Data[0])
	}

	rec = e.call(http.MethodGet, "/api/v1/actions/runs/"+done.ID, e.acme)
	var one struct{ Data actionRunView }
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &one) != nil || one.Data.Plan == nil || len(one.Data.Steps) != 1 || one.Data.Verify == nil || !one.Data.Verify.OK {
		t.Fatalf("get: %d %s", rec.Code, rec.Body)
	}
	if rec := e.call(http.MethodGet, "/api/v1/actions/runs/"+other.ID, e.acme); rec.Code != http.StatusNotFound {
		t.Errorf("another tenant's run: %d, want 404", rec.Code)
	}
	if rec := e.call(http.MethodGet, "/api/v1/actions/runs/nope", e.acme); rec.Code != http.StatusNotFound {
		t.Errorf("unknown run: %d", rec.Code)
	}
	if rec := e.call(http.MethodGet, "/api/v1/actions/runs?state=bogus", e.acme); rec.Code != 400 {
		t.Errorf("bad state: %d", rec.Code)
	}
	if rec := e.call(http.MethodGet, "/api/v1/actions/runs?state=done&limit=1", e.acme); rec.Code != 200 {
		t.Errorf("filter: %d", rec.Code)
	}
	if rec := e.call(http.MethodGet, "/api/v1/actions/runs", ""); rec.Code != 401 {
		t.Errorf("anonymous: %d", rec.Code)
	}
	if rec := e.call(http.MethodGet, "/api/v1/actions/runs", e.agent); rec.Code != 403 {
		t.Errorf("mcp-agent holds no read permission: %d", rec.Code)
	}
	if rec := e.call(http.MethodPut, "/api/v1/actions/runs", e.acme); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("method: %d", rec.Code)
	}
	if rec := e.call(http.MethodGet, "/api/v1/actions/runs/"+done.ID+"/other", e.acme); rec.Code != 404 {
		t.Errorf("sub path: %d", rec.Code)
	}
}

// A provider error carrying a planted marker must not reach any answer.
func TestRunsAPINeverShowsProviderText(t *testing.T) {
	e := newRunsAPIEnv(t)
	failed := e.run("acme", "boom")
	if failed.State != cryptoact.StateRolledBack {
		t.Fatalf("state %s", failed.State)
	}
	for _, p := range []string{"/api/v1/actions/runs", "/api/v1/actions/runs/" + failed.ID} {
		rec := e.call(http.MethodGet, p, e.acme)
		if rec.Code != 200 || strings.Contains(rec.Body.String(), runsAPIMarker) {
			t.Fatalf("%s: %d leak=%v", p, rec.Code, strings.Contains(rec.Body.String(), runsAPIMarker))
		}
		if !strings.Contains(rec.Body.String(), "step_error") {
			t.Errorf("%s: error class missing: %s", p, rec.Body)
		}
	}
	if rec := e.call(http.MethodPost, "/api/v1/actions/runs/"+failed.ID+"/undo", e.acme); rec.Code != 409 {
		t.Errorf("undo of a rolled back run: %d, want 409", rec.Code)
	}
}

func TestRunsAPIUndoProposal(t *testing.T) {
	e := newRunsAPIEnv(t)
	done := e.run("acme", "key-a")
	path := "/api/v1/actions/runs/" + done.ID + "/undo"

	if rec := e.call(http.MethodGet, path, e.acme); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET undo: %d", rec.Code)
	}
	if rec := e.call(http.MethodPost, path, e.globex); rec.Code != 404 {
		t.Errorf("another tenant: %d, want 404", rec.Code)
	}
	if rec := e.call(http.MethodPost, path, e.agent); rec.Code != 403 {
		t.Errorf("mcp-agent: %d, want 403", rec.Code)
	}
	e.gate = ActionAvailability{Reason: ActionKillSwitch, Missing: "x"}
	if rec := e.call(http.MethodPost, path, e.acme); rec.Code != 409 {
		t.Errorf("gate closed: %d, want 409", rec.Code)
	}
	e.gate = ActionAvailability{Allowed: true}

	// The write gate lets any role that may write propose; so does the handler.
	if !mayProposeUndo(AuthPrincipal{Role: "pki-operator"}, map[string]bool{"certificate.issue": true}, false) {
		t.Error("pki-operator must be able to propose an undo")
	}
	if mayProposeUndo(AuthPrincipal{Role: RoleMCPAgent}, map[string]bool{"certificate.issue": true}, true) ||
		mayProposeUndo(AuthPrincipal{Role: "viewer"}, map[string]bool{"certificate.read": true}, false) {
		t.Error("mcp-agent and read-only roles must not")
	}
	rec := e.call(http.MethodPost, path, e.oper)
	if rec.Code != http.StatusCreated {
		t.Fatalf("undo: %d %s", rec.Code, rec.Body)
	}
	var out struct{ Data map[string]string }
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	pa, ok, err := e.pending.Get(context.Background(), out.Data["pending_action_id"])
	if err != nil || !ok {
		t.Fatalf("pending action: %v %v", ok, err)
	}
	if pa.Status != "pending" || pa.Tenant != "acme" || pa.ActionType != ActionKeyEnableRotation || !strings.Contains(pa.Rationale, done.ID) {
		t.Errorf("pending: %+v", pa)
	}
	// It is an ordinary acting proposal: it passes the create-time check and
	// its steps are the run's undo steps, so approving it runs the inverse.
	if err := ValidateActingProposal(e.api.Registry, pa.ActionType, pa.Params); err != nil {
		t.Fatalf("undo proposal invalid: %v", err)
	}
	p, _ := parseActingParams(pa.Params)
	if p.PlanHash != out.Data["plan_hash"] || p.Plan.Steps[0].Call != "DisableKeyRotation" || p.Plan.After["rotation"] != "off" || p.Plan.Undo[0].Call != "EnableKeyRotation" {
		t.Errorf("plan not inverted: %+v", p.Plan)
	}
	if rec := e.call(http.MethodPost, path, e.acme); rec.Code != 409 || !strings.Contains(rec.Body.String(), pa.ID) {
		t.Errorf("second request: %d %s", rec.Code, rec.Body)
	}

	// The grace period (24 hours by default) ends the right to undo.
	e.now = e.now.Add(25 * time.Hour)
	if _, err := e.pending.List(context.Background(), "pending"); err != nil {
		t.Fatal(err)
	}
	if err := e.pending.Decide(context.Background(), pa.ID, "rejected", "x", nil); err != nil {
		t.Fatal(err)
	}
	if rec := e.call(http.MethodPost, path, e.acme); rec.Code != 409 || !strings.Contains(rec.Body.String(), "grace") {
		t.Errorf("after grace: %d %s", rec.Code, rec.Body)
	}
	rec = e.call(http.MethodGet, "/api/v1/actions/runs/"+done.ID, e.acme)
	var v struct{ Data actionRunView }
	_ = json.Unmarshal(rec.Body.Bytes(), &v)
	if v.Data.CanUndo || v.Data.UndoableUntil == "" {
		t.Errorf("view after grace: %+v", v.Data)
	}
}

// Decision (lead, W46 integration): a started run's ROLLBACK may resolve the
// write credential while the kill switch, tenant switch or source switch is
// off, as long as the credential is still attached. Forward use stays blocked.
func TestRunsAPIRollbackCredentialUnderSwitches(t *testing.T) {
	ctx := context.Background()
	rb := cryptoact.WithRollback(ctx)
	cases := map[string]func(t *testing.T, e *actionEnv){
		"kill switch":   func(t *testing.T, e *actionEnv) { t.Setenv(ActionsDisabledEnv, "true") },
		"tenant switch": func(t *testing.T, e *actionEnv) { _ = e.store.SetTenantEnabled(ctx, "acme", false, "alice", "") },
		"source switch": func(t *testing.T, e *actionEnv) { _ = e.store.SetSourceEnabled(ctx, "acme", "src-a", false) },
	}
	for name, off := range cases {
		t.Run(name, func(t *testing.T) {
			e := newActionEnv(t)
			e.turnOn(t)
			off(t, e)
			if _, err := e.wc.ResolveWriteCredential(ctx, "acme", "src-a"); err == nil {
				t.Fatal("forward step resolved the credential while switched off")
			}
			c, err := e.wc.ResolveWriteCredential(rb, "acme", "src-a")
			if err != nil || !bytes.Equal(c.Bytes(), []byte(actionLeakMarker)) {
				t.Fatalf("rollback must resolve while attached: %v", err)
			}
		})
	}
}

func TestRunsAPIRollbackStillNeedsAttachedValidCredential(t *testing.T) {
	ctx := context.Background()
	rb := cryptoact.WithRollback(ctx)
	e := newActionEnv(t)
	e.turnOn(t)
	t.Setenv(ActionsDisabledEnv, "true")
	// Detached: rollback is cut off.
	if err := e.wc.Detach(ctx, "acme", "src-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.wc.ResolveWriteCredential(rb, "acme", "src-a"); err == nil {
		t.Fatal("rollback resolved a detached credential")
	}
	// Credential rules still apply: the read credential and another tenant's are refused.
	for ref, want := range map[string]error{"read-a": ErrWriteCredentialSameAsRead, "write-g": ErrWriteCredentialUnknown} {
		if _, err := e.db.Exec(`UPDATE crypto_sources SET act_credential_ref = ? WHERE id = 'src-a'`, ref); err != nil {
			t.Fatal(err)
		}
		if _, err := e.wc.ResolveWriteCredential(rb, "acme", "src-a"); !errors.Is(err, want) {
			t.Errorf("ref %s: %v, want %v", ref, err, want)
		}
	}
	// A source of another tenant is not found.
	if _, err := e.wc.ResolveWriteCredential(rb, "globex", "src-a"); err == nil {
		t.Fatal("cross-tenant rollback resolved")
	}
	// A plain context carries no rollback mark.
	if cryptoact.IsRollback(ctx) || !cryptoact.IsRollback(rb) {
		t.Fatal("rollback mark wrong")
	}
}

type runsAPIPreview struct{ runsAPIActing }

func (runsAPIPreview) Preview() bool { return true }

func TestRunsAPIShowsThePreviewLabel(t *testing.T) {
	e := newRunsAPIEnv(t)
	run := e.run("acme", "k1")
	for _, want := range []bool{false, true} {
		reg := cryptoact.NewRegistry()
		var a cryptoact.Action = runsAPIActing{fakeActing{ActionKeyEnableRotation}}
		if want {
			a = runsAPIPreview{runsAPIActing{fakeActing{ActionKeyEnableRotation}}}
		}
		if err := reg.Register(a); err != nil {
			t.Fatal(err)
		}
		e.api.Registry = reg
		for _, detail := range []bool{false, true} {
			if got := e.api.view(context.Background(), run, detail).Preview; got != want {
				t.Fatalf("detail=%v: preview = %v, want %v", detail, got, want)
			}
		}
	}
}

// Security review 2.0 (SR2-01): racing undo requests of one run file exactly one
// undo proposal; the duplicate check and the create are serialised.
func TestRunsAPIConcurrentUndoFilesOneProposal(t *testing.T) {
	e := newRunsAPIEnv(t)
	done := e.run("acme", "key-race")
	path := "/api/v1/actions/runs/" + done.ID + "/undo"
	const n = 12
	codes := make(chan int, n)
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		go func() {
			<-start
			codes <- e.call(http.MethodPost, path, e.acme).Code
		}()
	}
	close(start)
	created, conflict := 0, 0
	for i := 0; i < n; i++ {
		switch c := <-codes; c {
		case http.StatusCreated:
			created++
		case http.StatusConflict:
			conflict++
		default:
			t.Errorf("unexpected status %d", c)
		}
	}
	if created != 1 || conflict != n-1 {
		t.Fatalf("created %d, conflict %d; want 1 and %d", created, conflict, n-1)
	}
	open, err := e.pending.List(context.Background(), "pending")
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, p := range open {
		if p.Rationale == undoRationalePrefix+done.ID {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("%d open undo proposals, want 1", count)
	}
}
