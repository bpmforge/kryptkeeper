// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

// W46-14: tenant walls, hostile input and the closed list of action types.

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"kryptkeeper/internal/cryptoact"
)

// TestSecurityCrossTenant: tenant B cannot dry-run, propose, approve, reject,
// list, undo or read runs of tenant A, cannot test write access on A's source,
// cannot attach A's credential or use A's source, and an A asset that points
// at B's source cannot be acted on from A either. A forged X-Tenant header
// does not move a key to another tenant.
func TestSecurityCrossTenant(t *testing.T) {
	e := newSecEnv(t, nil)
	ctx := context.Background()
	id1, h1 := e.proposeAs(t, e.admin, "acme", "key-off", ActionKeyEnableRotation)
	if rec := e.approve(e.second, "acme", id1, h1); rec.Code != http.StatusAccepted {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body.String())
	}
	final := e.driveAll(t)
	if len(final) != 1 || final[0].State != cryptoact.StateDone {
		t.Fatalf("run: %+v", final)
	}
	runID := final[0].ID
	idP, hP := e.proposeAs(t, e.admin, "acme", "logs-bucket", ActionDefaultEncryptionSet)

	refused := func(what string, rec interface{ Result() *http.Response }, ok ...int) {
		t.Helper()
		code := rec.Result().StatusCode
		for _, c := range ok {
			if code == c {
				return
			}
		}
		t.Errorf("%s: %d, want one of %v", what, code, ok)
	}
	asset := map[string]string{"asset_id": e.ids["key-off"], "action_type": ActionKeyEnableRotation}
	for _, tok := range []string{e.globex, e.globex2} {
		refused("suggestions", e.call(tok, "globex", http.MethodGet, "/api/v1/actions/suggestions?asset_id="+e.ids["key-off"], nil), 404)
		refused("dry-run", e.call(tok, "globex", http.MethodPost, "/api/v1/actions/dry-run", asset), 404)
		refused("propose", e.call(tok, "globex", http.MethodPost, "/api/v1/actions/proposals", asset), 404)
		refused("test write access", e.call(tok, "globex", http.MethodPost, "/api/v1/actions/test-write-access", map[string]string{"source_id": "src-a"}), 404)
		refused("approve", e.approve(tok, "globex", idP, hP), 404)
		refused("reject", e.call(tok, "globex", http.MethodPost, "/api/v1/pending-actions/"+idP+"/reject", nil), 404)
		refused("run get", e.call(tok, "globex", http.MethodGet, "/api/v1/actions/runs/"+runID, nil), 404)
		refused("run undo", e.call(tok, "globex", http.MethodPost, "/api/v1/actions/runs/"+runID+"/undo", nil), 404)
		for _, p := range []string{"/api/v1/actions/runs", "/api/v1/pending-actions"} {
			rec := e.call(tok, "globex", http.MethodGet, p, nil)
			if rec.Code != 200 || strings.Contains(rec.Body.String(), runID) || strings.Contains(rec.Body.String(), idP) || strings.Contains(rec.Body.String(), "src-a") {
				t.Errorf("GET %s as globex shows acme data: %d %s", p, rec.Code, rec.Body.String())
			}
		}
	}
	// Globex's own asset is not actable either: its source has acting off.
	if rec := e.call(e.globex, "globex", http.MethodPost, "/api/v1/actions/proposals", map[string]string{"asset_id": e.ids["key-globex"], "action_type": ActionKeyEnableRotation}); rec.Code != http.StatusConflict {
		t.Errorf("globex's own source is off: %d %s", rec.Code, rec.Body.String())
	}
	// An acme row that points at globex's source must not reach it.
	if rec := e.call(e.admin, "acme", http.MethodPost, "/api/v1/actions/proposals", map[string]string{"asset_id": e.ids["key-crossed"], "action_type": ActionKeyEnableRotation}); rec.Code != http.StatusNotFound {
		t.Errorf("acme asset on globex's source: %d %s", rec.Code, rec.Body.String())
	}
	// Forged tenant header with the wrong key.
	for _, c := range []struct{ tok, tenant, asset string }{{e.admin, "globex", "key-globex"}, {e.globex, "acme", "key-off"}} {
		rec := e.call(c.tok, c.tenant, http.MethodPost, "/api/v1/actions/dry-run", map[string]string{"asset_id": e.ids[c.asset], "action_type": ActionKeyEnableRotation})
		if rec.Code < 400 {
			t.Errorf("forged X-Tenant %s: %d", c.tenant, rec.Code)
		}
	}
	// The write credential: B cannot attach A's, A cannot attach to B's source,
	// and B cannot resolve A's source's credential in any mode.
	if err := e.wc.Attach(ctx, "globex", "src-g", "write-a"); !errors.Is(err, ErrWriteCredentialUnknown) {
		t.Errorf("globex attaching acme's credential: %v", err)
	}
	if err := e.wc.Attach(ctx, "acme", "src-g", "write-a"); !errors.Is(err, ErrActionSourceNotFound) {
		t.Errorf("acme attaching to globex's source: %v", err)
	}
	if err := e.wc.Attach(ctx, "globex", "src-a", "write-g"); !errors.Is(err, ErrActionSourceNotFound) {
		t.Errorf("globex attaching to acme's source: %v", err)
	}
	for _, c := range []context.Context{ctx, cryptoact.WithRollback(ctx)} {
		if cred, err := e.wc.ResolveWriteCredential(c, "globex", "src-a"); err == nil {
			cred.Zero()
			t.Error("globex resolved acme's write credential")
		}
	}
	// The store walls.
	if _, err := e.runs.Get(ctx, "globex", runID); !errors.Is(err, cryptoact.ErrRunNotFound) {
		t.Errorf("store get across tenants: %v", err)
	}
	if rs, _ := e.runs.List(ctx, "globex", "", 50, 0); len(rs) != 0 {
		t.Errorf("store list across tenants: %d", len(rs))
	}
	// Positive controls: acme sees its own.
	if rec := e.call(e.admin, "acme", http.MethodGet, "/api/v1/actions/runs/"+runID, nil); rec.Code != 200 {
		t.Errorf("acme cannot read its own run: %d", rec.Code)
	}
	if n := secPendingCount(t, e); n != 1 {
		t.Errorf("%d pending actions, want only acme's one", n)
	}
}

// TestSecurityNoClientAuthoredPlans: the generic queue route refuses every
// acting type, so a plan the hub did not compute cannot be queued, whatever
// it names (another tenant's source, a resource its source does not list, a
// traversal or control characters in its id).
func TestSecurityNoClientAuthoredPlans(t *testing.T) {
	e := newSecEnv(t, nil)
	prev := activeTenantStore
	activeTenantStore = newTestTenantStore(t)
	t.Cleanup(func() { activeTenantStore = prev })

	post := func(tok, tenant string, typ string, plan cryptoact.Plan) (int, string) {
		params, err := BuildActingProposalParams(plan)
		if err != nil {
			// A plan the engine itself refuses cannot even be built by a
			// careful client; send it hand-made below.
			params = []byte(`{"plan":{},"plan_hash":"x"}`)
		}
		rec := e.call(tok, tenant, http.MethodPost, "/api/v1/pending-actions", map[string]any{"action_type": typ, "params": rawJSON(params), "rationale": "r"})
		return rec.Code, rec.Body.String()
	}
	good := apPlan(ActionKeyEnableRotation, "src-a", apKeyOffARN)
	foreign := apPlan(ActionKeyEnableRotation, "src-g", "arn:aws:kms:eu-west-1:999988887777:key/g")
	unlisted := apPlan(ActionKeyEnableRotation, "src-a", "arn:aws:kms:eu-west-1:111122223333:key/not-in-inventory")
	for name, plan := range map[string]cryptoact.Plan{"valid plan for a listed resource": good, "another tenant's source": foreign, "a resource the source does not list": unlisted} {
		for _, tok := range []string{e.admin, e.mcp} {
			code, body := post(tok, "acme", ActionKeyEnableRotation, plan)
			if code != http.StatusBadRequest {
				t.Errorf("%s: %d %s", name, code, body)
			}
		}
	}
	for _, typ := range []string{ActionDefaultEncryptionSet, "crypto.key.rotate_now", "access.credential.rotate", "crypto.anything"} {
		if code, body := post(e.admin, "acme", typ, good); code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", typ, code, body)
		}
	}
	if n := secPendingCount(t, e); n != 0 {
		t.Fatalf("%d actions queued through the generic route", n)
	}
	// A hand-made pending row with a plan the hub never computed (an old
	// row, a restored backup) still cannot run: its plan edits fail the hash
	// check or, if consistent, the gate and caps apply at approve.
	e.seedPendingPlan(t, "acme", foreign)
	rows := e.pending(t)
	if len(rows) != 1 || rows[0].Status != "pending" {
		t.Fatalf("seeded %d", len(rows))
	}
	ap, _ := parseActingParams(rows[0].Params)
	if rec := e.approve(e.second, "acme", rows[0].ID, ap.PlanHash); rec.Code < 400 || e.runCount(t) != 0 {
		t.Errorf("a plan naming another tenant's source ran: %d %s runs=%d", rec.Code, rec.Body.String(), e.runCount(t))
	}
}

type rawJSON []byte

func (r rawJSON) MarshalJSON() ([]byte, error) { return r, nil }

func (e *secEnv) seedPendingPlan(t *testing.T, tenant string, plan cryptoact.Plan) {
	t.Helper()
	params, err := BuildActingProposalParams(plan)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.pend.Create(context.Background(), PendingAction{ActionType: plan.ActionType, Params: params, ProposedBy: actingSystemProposer, Tenant: tenant}); err != nil {
		t.Fatal(err)
	}
}

// TestSecurityHostileInput: unknown fields, oversize bodies, traversal and
// control characters in identifiers, the closed type list and class C all end
// in a 4xx with nothing queued, never a 5xx and never a run.
func TestSecurityHostileInput(t *testing.T) {
	e := newSecEnv(t, nil)
	bigRationale := strings.Repeat("r", actionRationaleMax+1)
	ok := e.ids["key-off"]
	type c struct{ name, body string }
	cases := []c{
		{"unknown field", `{"asset_id":"` + ok + `","action_type":"` + ActionKeyEnableRotation + `","plan":{"steps":[]}}`},
		{"client names the proposer", `{"asset_id":"` + ok + `","action_type":"` + ActionKeyEnableRotation + `","proposed_by":"kryptkeeper-system"}`},
		{"client names the tenant", `{"asset_id":"` + ok + `","action_type":"` + ActionKeyEnableRotation + `","tenant":"globex"}`},
		{"not json", `asset_id=1`},
		{"empty", ``},
		{"array", `[]`},
		{"oversize body", `{"asset_id":"` + strings.Repeat("a", actionProposalBodyMax) + `"}`},
		{"oversize rationale", `{"asset_id":"` + ok + `","action_type":"` + ActionKeyEnableRotation + `","rationale":"` + bigRationale + `"}`},
		{"traversal asset", `{"asset_id":"../../etc/passwd","action_type":"` + ActionKeyEnableRotation + `"}`},
		{"encoded traversal asset", `{"asset_id":"%2e%2e%2fsecrets","action_type":"` + ActionKeyEnableRotation + `"}`},
		{"sql in asset", `{"asset_id":"' OR '1'='1","action_type":"` + ActionKeyEnableRotation + `"}`},
		{"long asset", `{"asset_id":"` + strings.Repeat("a", 201) + `","action_type":"` + ActionKeyEnableRotation + `"}`},
		{"control chars in asset", `{"asset_id":"a\nb\u0000c‮","action_type":"` + ActionKeyEnableRotation + `"}`},
		{"newline in type", `{"asset_id":"` + ok + `","action_type":"` + ActionKeyEnableRotation + `\n"}`},
		{"trailing space in type", `{"asset_id":"` + ok + `","action_type":"` + ActionKeyEnableRotation + ` "}`},
		{"upper case type", `{"asset_id":"` + ok + `","action_type":"CRYPTO.KEY.ENABLE_ROTATION"}`},
		{"rotate_now is not a type", `{"asset_id":"` + ok + `","action_type":"crypto.key.rotate_now"}`},
		{"class C style type", `{"asset_id":"` + ok + `","action_type":"crypto.key.destroy"}`},
		{"access type", `{"asset_id":"` + ok + `","action_type":"access.credential.retire"}`},
		{"type of the other kind of resource", `{"asset_id":"` + ok + `","action_type":"` + ActionDefaultEncryptionSet + `"}`},
		{"secret asset has no action", `{"asset_id":"` + e.ids["a-secret"] + `","action_type":"` + ActionKeyEnableRotation + `"}`},
	}
	for _, c := range cases {
		for _, path := range []string{"/api/v1/actions/proposals", "/api/v1/actions/dry-run"} {
			if c.name == "oversize rationale" && strings.HasSuffix(path, "dry-run") {
				continue // a dry run takes no rationale
			}
			rec := e.raw(e.admin, "acme", path, c.body)
			if rec.Code < 400 || rec.Code >= 500 {
				t.Errorf("%s %s: %d %s", path, c.name, rec.Code, rec.Body.String())
			}
		}
	}
	for _, id := range []string{"../x", "a/b", "%2e%2e", "' OR 1=1 --", "a\nb", strings.Repeat("a", 300), "x%00y"} {
		for _, m := range []string{http.MethodGet} {
			rec := e.call(e.admin, "acme", m, "/api/v1/actions/suggestions?asset_id="+url.QueryEscape(id), nil)
			if rec.Code < 400 || rec.Code >= 500 {
				t.Errorf("suggestions %q: %d", id, rec.Code)
			}
		}
	}
	for _, p := range []string{"/api/v1/actions/runs/../x", "/api/v1/actions/runs/a/b/c", "/api/v1/actions/runs/a/undo/x", "/api/v1/actions/runs/'%20OR%201=1", "/api/v1/actions/runs/%00", "/api/v1/actions/runs?state=drop%20table", "/api/v1/actions/runs?limit=-1", "/api/v1/actions/runs?limit=9999999999", "/api/v1/actions/runs?offset=abc"} {
		rec := e.call(e.admin, "acme", http.MethodGet, p, nil)
		if rec.Code < 300 && !strings.HasSuffix(p, "/x") || rec.Code >= 500 {
			t.Errorf("GET %s: %d", p, rec.Code)
		}
	}
	if rec := e.call(e.admin, "acme", http.MethodPost, "/api/v1/actions/runs/run_nope/undo", nil); rec.Code != http.StatusNotFound {
		t.Errorf("undo of an unknown run: %d", rec.Code)
	}
	if n := len(e.pending(t)); n != 0 || e.runCount(t) != 0 {
		t.Fatalf("hostile input queued %d actions and %d runs", n, e.runCount(t))
	}
}

func secPendingCount(t *testing.T, e *secEnv) int {
	t.Helper()
	n := 0
	for _, a := range e.pending(t) {
		if a.Status == "pending" {
			n++
		}
	}
	return n
}

// TestSecurityClosedTypeList: the queue's executor table, the acceptance test
// and the proposal validator all hold exactly the five types of this release
// (two cloud types of 1.8, three host and credential types of 1.9); rotate_now
// and any other access or crypto type are unknown to each of them.
func TestSecurityClosedTypeList(t *testing.T) {
	want := strings.Join([]string{ActionKeyEnableRotation, ActionDefaultEncryptionSet, ActionStepdownApply, ActionCredentialRotate, ActionCredentialRetire}, ",")
	if got := strings.Join(actingTypes18, ","); got != want {
		t.Fatalf("acting types: %s", got)
	}
	reg := cryptoact.NewRegistry()
	for _, ty := range actingTypes18 {
		if err := reg.Register(fakeActing{ty}); err != nil {
			t.Fatal(err)
		}
	}
	for _, ty := range []string{"crypto.key.rotate_now", "access.credential.delete", "access.stepdown.remove", "access.account.disable", "crypto.key.destroy", "crypto.x", ""} {
		if actingTypeAccepted(ty) {
			t.Errorf("%q accepted", ty)
		}
		if _, err := reg.Get(ty); !errors.Is(err, cryptoact.ErrUnknownType) {
			t.Errorf("registry knows %q: %v", ty, err)
		}
		if err := ValidateActingProposal(reg, ty, []byte(`{}`)); err == nil {
			t.Errorf("proposal of %q validates", ty)
		}
		if isActingActionType(ty) && breakGlassActingRefusal(ty) == "" {
			t.Errorf("break-glass does not refuse %q", ty)
		}
	}
	// Break-glass and the MCP agent never approve any of the five.
	for _, ty := range actingTypes18 {
		if breakGlassActingRefusal(ty) == "" || !isActingActionType(ty) {
			t.Errorf("break-glass does not refuse %q", ty)
		}
		if validActionType(ty) != true {
			t.Errorf("%q is not a pending-action type", ty)
		}
	}
	// A class C action cannot be registered, and a class C plan cannot become
	// a proposal or a run.
	if err := reg.Register(secClassC{}); !errors.Is(err, cryptoact.ErrIrreversible) {
		t.Errorf("class C registered: %v", err)
	}
	p := apPlan(ActionKeyEnableRotation, "src-a", apKeyOffARN)
	p.Class = cryptoact.ClassC
	if _, err := BuildActingProposalParams(p); !errors.Is(err, cryptoact.ErrIrreversible) {
		t.Errorf("class C proposal: %v", err)
	}
}

type secClassC struct{ fakeActing }

func (secClassC) Type() string           { return "crypto.key.destroy" }
func (secClassC) Class() cryptoact.Class { return cryptoact.ClassC }
