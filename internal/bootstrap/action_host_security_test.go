// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"kryptkeeper/internal/cryptoact"
	"kryptkeeper/internal/stepdown"
)

// W47-14: the three host and credential acting types, attacked through the
// real routes, the real approve path, the real run store and a worker. The
// executors are scripted (the executors' own suites attack the hosts); what
// is under test here is who may do what, in which tenant, against which plan,
// how often, and what the surfaces say afterwards.

// secHostAction is a class B action with a three-step plan. Execute and Undo
// count and may fail; a failure carries the planted marker the way a backend
// error that echoes a secret would.
type secHostAction struct {
	typ string
	mu  sync.Mutex
	// forward and undo calls in order, "tenant|resource|call".
	execs, undos []string
	failAt       int // the nth forward step fails with an error that carries the marker
	onExec       func(n int)
}

func (a *secHostAction) Type() string           { return a.typ }
func (a *secHostAction) Class() cryptoact.Class { return cryptoact.ClassB }

func (a *secHostAction) Plan(_ context.Context, req cryptoact.PlanRequest) (cryptoact.Plan, error) {
	p := hostPlan(a.typ, req.ResourceID, time.Now())
	mk := func(call string, n int) cryptoact.PlannedStep {
		return cryptoact.PlannedStep{N: n, Call: call, Target: req.ResourceID,
			Precondition: map[string]string{"state": "old"}, Expect: map[string]string{"state": "new"}}
	}
	p.Steps = []cryptoact.PlannedStep{mk("one", 1), mk("two", 2), mk("three", 3)}
	p.Undo = []cryptoact.PlannedStep{mk("undo_one", 1), mk("undo_two", 2), mk("undo_three", 3)}
	return p, nil
}

func (a *secHostAction) Execute(_ context.Context, in cryptoact.StepInput) error {
	a.mu.Lock()
	a.execs = append(a.execs, in.Tenant+"|"+in.Plan.Resource.ID+"|"+in.Step.Call)
	n := len(a.execs)
	fail := a.failAt != 0 && n == a.failAt
	hook := a.onExec
	a.mu.Unlock()
	if hook != nil {
		hook(n)
	}
	if fail {
		return fmt.Errorf("backend said no, with %s", secMarker)
	}
	return nil
}

func (a *secHostAction) Undo(_ context.Context, in cryptoact.StepInput) error {
	a.mu.Lock()
	a.undos = append(a.undos, in.Tenant+"|"+in.Plan.Resource.ID+"|"+in.Step.Call)
	a.mu.Unlock()
	return nil
}

func (a *secHostAction) Verify(context.Context, cryptoact.Plan) (cryptoact.VerifyResult, error) {
	return cryptoact.VerifyResult{OK: true}, nil
}

func (a *secHostAction) counts() (exec, undo int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.execs), len(a.undos)
}

type secHostEnv struct {
	*secEnv
	hosts *fakeHosts
	gate  *HostGate
	acts  map[string]*secHostAction
	api   *ActionRunsAPI
	now   atomic.Value // time.Time, the run API's clock
	req   string       // acme requester token
	key2  string       // a second key of the proposer
}

var secHostIDs = map[string]string{ActionStepdownApply: "host-1", ActionCredentialRotate: "cred-1", ActionCredentialRetire: "cred-2"}

func newSecHostEnv(t *testing.T) *secHostEnv {
	t.Helper()
	e := &secHostEnv{secEnv: newSecEnv(t, map[string]string{configKeyActionMaxOpen: "50", configKeyActionMaxRuns: "50"}),
		hosts: &fakeHosts{}, acts: map[string]*secHostAction{}}
	e.now.Store(time.Now())
	for _, ty := range hostTypes {
		a := &secHostAction{typ: ty}
		e.acts[ty] = a
		var act cryptoact.Action = a
		if ty != ActionCredentialRetire {
			act = cryptoact.ReversibleB{Action: a, VerifyReverted: func(context.Context, cryptoact.Plan) (cryptoact.VerifyResult, error) {
				return cryptoact.VerifyResult{OK: true}, nil
			}}
		}
		if err := e.reg.Register(act); err != nil {
			t.Fatal(err)
		}
	}
	for i := 1; i <= 12; i++ {
		e.hosts.put("acme", hostKindLinuxHost, fmt.Sprintf("host-%d", i), HostResource{})
	}
	e.hosts.put("acme", hostKindOutbound, "cred-1", HostResource{})
	e.hosts.put("acme", hostKindCredential, "cred-2", HostResource{})
	e.hosts.put("globex", hostKindLinuxHost, "host-g", HostResource{})
	e.hosts.put("globex", hostKindOutbound, "cred-g", HostResource{})
	e.hosts.put("globex", hostKindCredential, "cred-g2", HostResource{})
	e.gate = &HostGate{Settings: e.store, Resources: e.hosts, Config: e.queue.Config}
	e.queue.Hosts = e.gate
	if err := e.store.SetTenantEnabled(context.Background(), "globex", true, "gina", "appr-g"); err != nil {
		t.Fatal(err)
	}

	e.mux = http.NewServeMux()
	RegisterActionProposalRoutes(e.mux, &ActionProposalDeps{
		Auth: e.auth, Audit: e.audit, Registry: e.reg, Settings: e.store, Pending: e.pend, Inventory: e.inv,
		Creds: e.wc, Probe: e.probe, Config: e.queue.Config, Hosts: e.gate,
	})
	cfg := &ServerConfig{}
	for _, o := range e.queue.ServerOptions() {
		o(cfg)
	}
	registerPendingActionHandlersActing(e.mux, e.auth, &reportCertProvider{}, e.pend, e.audit, cfg.actionExecutors, e.reg)
	e.api = &ActionRunsAPI{Auth: e.auth, Runs: e.runs, Registry: e.reg, Pending: e.pend, Audit: e.audit, Gate: e.store.Gate, Hosts: e.gate,
		Now: func() time.Time { return e.now.Load().(time.Time) }}
	e.api.Register(e.mux)

	_, e.req, _ = e.auth.CreateAPIKey("req-key", "acme-requester", RoleRequester, []string{"*"}, "", "acme", time.Now())
	_, e.key2, _ = e.auth.CreateAPIKeyAs("acme-admin", "acme-admin-key-2", "acme-admin-b", "pki-admin", []string{"*"}, "", "acme", time.Now())
	return e
}

func (e *secHostEnv) proposeHost(t *testing.T, token, tenant, typ, id string) (pid, hash string) {
	t.Helper()
	rec := e.call(token, tenant, http.MethodPost, "/api/v1/actions/proposals", map[string]string{"resource_id": id, "action_type": typ})
	if rec.Code != http.StatusCreated {
		t.Fatalf("propose %s %s: %d %s", typ, id, rec.Code, rec.Body.String())
	}
	var res ActionProposalResult
	apData(t, rec, &res)
	return res.ID, res.PlanView.PlanHash
}

// runDone proposes, approves and drives one run of typ to done.
func (e *secHostEnv) runDone(t *testing.T, typ, id string) cryptoact.Run {
	t.Helper()
	pid, hash := e.proposeHost(t, e.admin, "acme", typ, id)
	if rec := e.approve(e.second, "acme", pid, hash); rec.Code != http.StatusAccepted {
		t.Fatalf("approve %s: %d %s", typ, rec.Code, rec.Body.String())
	}
	final := e.driveAll(t)
	if len(final) != 1 || final[0].State != cryptoact.StateDone {
		t.Fatalf("%s run: %+v", typ, final)
	}
	return final[0]
}

// openRows are the proposals still waiting for a decision.
func (e *secHostEnv) openRows(t *testing.T) []PendingAction {
	t.Helper()
	list, err := e.pend.List(context.Background(), "pending")
	if err != nil {
		t.Fatal(err)
	}
	return list
}

// clearRuns removes the finished runs so the next case is not held by the
// resource caps.
func (e *secHostEnv) clearRuns(t *testing.T) {
	t.Helper()
	if _, err := e.db.Exec(`DELETE FROM action_runs WHERE tenant IN ('acme', 'globex')`); err != nil {
		t.Fatal(err)
	}
}

func (e *secHostEnv) execTotals() (exec, undo int) {
	for _, a := range e.acts {
		x, u := a.counts()
		exec += x
		undo += u
	}
	return
}

// Who may approve, who may propose: every refusal leaves the proposal pending
// and starts no run, for all three types.
func TestSecurityHostIdentityRefusals(t *testing.T) {
	e := newSecHostEnv(t)
	ds := delegationStoreForActions(e.pend)
	registerApprovalDelegationHandlers(e.mux, e.auth, ds, e.audit)
	now := time.Now()
	if rec := e.rawM(http.MethodPut, e.admin, "acme", "/api/v1/approvals/delegation", delegBody("acme-admin-2", now.Add(-time.Minute), now.Add(time.Hour))); rec.Code != http.StatusOK {
		t.Fatalf("delegation: %d %s", rec.Code, rec.Body.String())
	}
	for _, ty := range hostTypes {
		id, hash := e.proposeHost(t, e.admin, "acme", ty, secHostIDs[ty])
		path := "/api/v1/pending-actions/" + id + "/approve"
		body := func(onBehalf string) any {
			m := map[string]string{"plan_hash": hash}
			if onBehalf != "" {
				m["on_behalf_of"] = onBehalf
			}
			return m
		}
		for _, c := range []struct {
			name, tok string
			body      any
		}{
			{"the proposer", e.admin, body("")},
			{"the proposer's other key", e.key2, body("")},
			{"a delegate acting for the proposer", e.second, body("acme-admin")},
			{"the mcp agent", e.mcp, body("")},
			{"a viewer", e.viewer, body("")},
			{"a requester", e.req, body("")},
			{"another tenant's admin", e.globex, body("")},
			{"another tenant's admin naming this tenant", e.globex2, body("")},
		} {
			rec := e.call(c.tok, "acme", http.MethodPost, path, c.body)
			if rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound && rec.Code != http.StatusUnauthorized {
				t.Errorf("%s/%s: %d %s", ty, c.name, rec.Code, rec.Body.String())
			}
		}
		if st := e.pendingStatus(t, id); st != "pending" || e.runCount(t) != 0 {
			t.Fatalf("%s: row %s, runs %d after refusals", ty, st, e.runCount(t))
		}
		for _, tok := range []string{e.mcp, e.viewer, e.req} {
			if rec := e.call(tok, "acme", http.MethodPost, "/api/v1/pending-actions/"+id+"/reject", nil); rec.Code != http.StatusForbidden {
				t.Errorf("%s: reject by a non-decider: %d", ty, rec.Code)
			}
		}
		// An executor reached without the hash the approve handler carries
		// (the shape of any generic or break-glass dispatch) refuses and runs nothing.
		a, ok, err := e.pend.Get(context.Background(), id)
		if err != nil || !ok {
			t.Fatal(err)
		}
		execs := map[string]ActionExecutor{ty: e.queue.Executor(ty)}
		for _, role := range []string{"pki-admin", RoleMCPAgent, "pki-viewer", "break-glass"} {
			if _, err := dispatchPendingAction(context.Background(), nil, nil, execs, a, AuthPrincipal{ID: "holder", Role: role, Tenant: "acme"}); err == nil {
				t.Errorf("%s: an executor reached without a plan hash ran for role %s", ty, role)
			}
		}
		if msg := breakGlassActingRefusal(ty); msg == "" {
			t.Errorf("%s: break-glass may approve", ty)
		}
	}
	// Propose and dry-run: a viewer and a requester cannot. The mcp agent may
	// propose them (ACTIONS.md) and still never approve what it proposed.
	for _, ty := range hostTypes {
		for who, tok := range map[string]string{"viewer": e.viewer, "requester": e.req} {
			for _, path := range []string{"/api/v1/actions/dry-run", "/api/v1/actions/proposals"} {
				if rec := e.call(tok, "acme", http.MethodPost, path, map[string]string{"resource_id": secHostIDs[ty], "action_type": ty}); rec.Code != http.StatusForbidden {
					t.Errorf("%s %s by %s: %d %s", ty, path, who, rec.Code, rec.Body.String())
				}
			}
		}
	}
	mid, mhash := e.proposeHost(t, e.mcp, "acme", ActionStepdownApply, "host-2")
	if rec := e.approve(e.mcp, "acme", mid, mhash); rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound {
		t.Errorf("the mcp agent approved its own proposal: %d %s", rec.Code, rec.Body.String())
	}
	// A person's approval of the agent's proposal works: one run of three steps.
	if rec := e.approve(e.second, "acme", mid, mhash); rec.Code != http.StatusAccepted {
		t.Fatalf("approving an agent's proposal: %d %s", rec.Code, rec.Body.String())
	}
	e.driveAll(t)
	if x, _ := e.acts[ActionStepdownApply].counts(); x != 3 {
		t.Errorf("an agent-proposed run executed %d steps, want 3", x)
	}
	e.clearRuns(t)
	if n := len(e.openRows(t)); n != 3 {
		t.Fatalf("%d proposals open, want the 3 filed by the admin", n)
	}
	if _, u := e.execTotals(); u != 0 {
		t.Fatalf("refusals took %d undo steps", u)
	}
}

// One approval is bound to one frozen plan, for each host type.
func TestSecurityHostStaleAndEditedPlansAtApprove(t *testing.T) {
	e := newSecHostEnv(t)
	ctx := context.Background()
	setParams := func(id string, mut func(*actingParams)) {
		a, _, _ := e.pend.Get(ctx, id)
		p, err := parseActingParams(a.Params)
		if err != nil {
			t.Fatal(err)
		}
		mut(&p)
		b, _ := json.Marshal(p)
		if _, err := e.pend.db.Exec(`UPDATE pending_actions SET params_json = ? WHERE id = ?`, string(b), id); err != nil {
			t.Fatal(err)
		}
	}
	_, foreign := e.proposeHost(t, e.admin, "acme", ActionStepdownApply, "host-9")
	for _, ty := range hostTypes {
		id, hash := e.proposeHost(t, e.admin, "acme", ty, secHostIDs[ty])
		check := func(what, h string, want int, code string) {
			t.Helper()
			rec := e.approve(e.second, "acme", id, h)
			if rec.Code != want || (code != "" && !strings.Contains(rec.Body.String(), code)) {
				t.Errorf("%s/%s: %d %s, want %d %s", ty, what, rec.Code, rec.Body.String(), want, code)
			}
			if st := e.pendingStatus(t, id); st != "pending" {
				t.Fatalf("%s/%s: proposal is %s after a refusal", ty, what, st)
			}
		}
		check("no hash", "", 400, "plan_hash_required")
		check("another proposal's hash", foreign, 409, "plan_changed")
		check("upper-cased hash", strings.ToUpper(hash), 409, "plan_changed")
		check("hash plus suffix", hash+"0", 409, "plan_changed")

		a, _, _ := e.pend.Get(ctx, id)
		orig, _ := parseActingParams(a.Params)
		// Edited to act on another resource, hash kept and then recomputed.
		setParams(id, func(p *actingParams) {
			p.Plan.Resource.ID, p.Plan.Resource.SourceID = "host-8", "host-8"
			for i := range p.Plan.Steps {
				p.Plan.Steps[i].Target = "host-8"
			}
		})
		check("resource edited, hash kept", hash, 409, "plan_changed")
		setParams(id, func(p *actingParams) { p.PlanHash, _ = p.Plan.Hash() })
		check("resource edited, hash recomputed", hash, 409, "plan_changed")
		setParams(id, func(p *actingParams) { *p = orig })
		// An added step, and a step call edited: both change the hash.
		setParams(id, func(p *actingParams) {
			p.Plan.Steps = append(p.Plan.Steps, cryptoact.PlannedStep{N: 4, Call: "four", Target: p.Plan.Resource.ID})
			p.PlanHash, _ = p.Plan.Hash()
		})
		check("a step added, hash recomputed", hash, 409, "plan_changed")
		setParams(id, func(p *actingParams) { *p = orig })
		// Stale and expired.
		setParams(id, func(p *actingParams) {
			p.Plan.PlannedAt = time.Now().Add(-2 * time.Hour).UTC().Format(cryptoact.TimeFormat)
			p.PlanHash, _ = p.Plan.Hash()
		})
		a, _, _ = e.pend.Get(ctx, id)
		stale, _ := parseActingParams(a.Params)
		check("stale plan", stale.PlanHash, 409, "plan_stale")
		setParams(id, func(p *actingParams) { *p = orig })
		if _, err := e.pend.db.Exec(`UPDATE pending_actions SET created_at = ? WHERE id = ?`, time.Now().Add(-26*time.Hour).UTC().Format(time.RFC3339), id); err != nil {
			t.Fatal(err)
		}
		check("expired proposal", hash, 409, "proposal_expired")
		if _, err := e.pend.db.Exec(`UPDATE pending_actions SET created_at = ? WHERE id = ?`, time.Now().UTC().Format(time.RFC3339), id); err != nil {
			t.Fatal(err)
		}
		if n := e.runCount(t); n != 0 {
			t.Fatalf("%s: %d runs from refused approvals", ty, n)
		}
		// A plan of another kind than the type, self-consistent and the hash the
		// approver saw: the gate refuses it at execution and the row fails.
		e.hosts.put("acme", hostActionKinds[ty], "res-7", HostResource{})
		kid, _ := e.proposeHost(t, e.admin, "acme", ty, "res-7")
		setParams(kid, func(p *actingParams) {
			p.Plan.Resource.Kind = "kms_key"
			p.PlanHash, _ = p.Plan.Hash()
		})
		ka, _, _ := e.pend.Get(ctx, kid)
		bad, _ := parseActingParams(ka.Params)
		if rec := e.approve(e.second, "acme", kid, bad.PlanHash); rec.Code < 400 || e.runCount(t) != 0 {
			t.Errorf("%s: a plan of the wrong kind was approved: %d", ty, rec.Code)
		}
		if rec := e.approve(e.second, "acme", id, hash); rec.Code != http.StatusAccepted {
			t.Fatalf("%s: the right hash: %d %s", ty, rec.Code, rec.Body.String())
		}
		if rec := e.approve(e.second, "acme", id, hash); rec.Code != http.StatusConflict {
			t.Errorf("%s: replay: %d", ty, rec.Code)
		}
		e.driveAll(t)
		// Clear the finished run so the next type is not held by its caps.
		e.clearRuns(t)
	}
}

// Twenty concurrent approvals of one proposal give one run, once, for each type.
func TestSecurityHostRacingApprovalsOneRun(t *testing.T) {
	e := newSecHostEnv(t)
	for _, ty := range hostTypes {
		id, hash := e.proposeHost(t, e.admin, "acme", ty, secHostIDs[ty])
		before := e.runCount(t)
		var wg sync.WaitGroup
		var ok, conflict atomic.Int32
		for i := 0; i < 20; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				tok := e.second
				if i%2 == 1 {
					tok = e.third
				}
				switch rec := e.approve(tok, "acme", id, hash); rec.Code {
				case http.StatusAccepted:
					ok.Add(1)
				case http.StatusConflict, http.StatusTooManyRequests:
					conflict.Add(1)
				default:
					t.Errorf("%s approve: %d %s", ty, rec.Code, rec.Body.String())
				}
			}()
		}
		wg.Wait()
		if ok.Load() != 1 || conflict.Load() != 19 || e.runCount(t)-before != 1 {
			t.Fatalf("%s: %d accepted, %d refused, %d runs", ty, ok.Load(), conflict.Load(), e.runCount(t)-before)
		}
		final := e.driveAll(t)
		if len(final) != 1 || final[0].State != cryptoact.StateDone {
			t.Fatalf("%s: run %+v", ty, final)
		}
		if rec := e.approve(e.second, "acme", id, hash); rec.Code != http.StatusConflict {
			t.Errorf("%s: replay after done: %d", ty, rec.Code)
		}
		e.clearRuns(t)
	}
	for ty, a := range e.acts {
		if x, _ := a.counts(); x != 3 {
			t.Errorf("%s executed %d steps, want 3 (one run of three)", ty, x)
		}
	}
}

// The tenant boundary at every surface: resource lookup, proposals, approval,
// runs, run detail and undo.
func TestSecurityHostCrossTenantMatrix(t *testing.T) {
	e := newSecHostEnv(t)
	run := e.runDone(t, ActionStepdownApply, "host-1")
	pid, hash := e.proposeHost(t, e.admin, "acme", ActionCredentialRotate, "cred-1")

	// Globex names acme's resources: indistinguishable from unknown ones.
	unknown := e.call(e.globex, "globex", http.MethodPost, "/api/v1/actions/proposals", map[string]string{"resource_id": "no-such-host", "action_type": ActionStepdownApply})
	for _, ty := range hostTypes {
		rec := e.call(e.globex, "globex", http.MethodPost, "/api/v1/actions/proposals", map[string]string{"resource_id": secHostIDs[ty], "action_type": ty})
		if rec.Code != http.StatusNotFound || rec.Body.String() != unknown.Body.String() {
			t.Errorf("%s: another tenant's resource answers differently from an unknown one: %d %s", ty, rec.Code, rec.Body.String())
		}
		if rec := e.call(e.globex, "globex", http.MethodPost, "/api/v1/actions/dry-run", map[string]string{"resource_id": secHostIDs[ty], "action_type": ty}); rec.Code != http.StatusNotFound {
			t.Errorf("%s dry-run: %d", ty, rec.Code)
		}
	}
	// Acme names globex's.
	for _, c := range []struct{ ty, id string }{{ActionStepdownApply, "host-g"}, {ActionCredentialRotate, "cred-g"}, {ActionCredentialRetire, "cred-g2"}} {
		if rec := e.call(e.admin, "acme", http.MethodPost, "/api/v1/actions/proposals", map[string]string{"resource_id": c.id, "action_type": c.ty}); rec.Code != http.StatusNotFound {
			t.Errorf("acme proposing globex's %s: %d", c.id, rec.Code)
		}
	}
	// The kind is part of the lookup: a credential id is not a host.
	if rec := e.call(e.admin, "acme", http.MethodPost, "/api/v1/actions/proposals", map[string]string{"resource_id": "cred-1", "action_type": ActionStepdownApply}); rec.Code != http.StatusNotFound {
		t.Errorf("a credential id as a host: %d", rec.Code)
	}
	// Approval, with the tenant header of either side.
	for _, tn := range []string{"globex", "acme"} {
		if rec := e.approve(e.globex2, tn, pid, hash); rec.Code != http.StatusNotFound && rec.Code != http.StatusForbidden && rec.Code != http.StatusUnauthorized {
			t.Errorf("globex admin approving acme's proposal (header %s): %d", tn, rec.Code)
		}
	}
	if e.pendingStatus(t, pid) != "pending" {
		t.Fatal("another tenant's approval changed the proposal")
	}
	// Runs: list, detail, undo.
	list := e.call(e.globex, "globex", http.MethodGet, "/api/v1/actions/runs", nil)
	if list.Code != http.StatusOK || strings.Contains(list.Body.String(), run.ID) || strings.Contains(list.Body.String(), "host-1") {
		t.Errorf("globex lists acme's run: %d %s", list.Code, list.Body.String())
	}
	if rec := e.call(e.globex, "globex", http.MethodGet, "/api/v1/actions/runs/"+run.ID, nil); rec.Code != http.StatusNotFound {
		t.Errorf("globex reads acme's run: %d", rec.Code)
	}
	for _, tn := range []string{"globex", "acme"} {
		if rec := e.call(e.globex, tn, http.MethodPost, "/api/v1/actions/runs/"+run.ID+"/undo", nil); rec.Code != http.StatusNotFound && rec.Code != http.StatusForbidden && rec.Code != http.StatusUnauthorized {
			t.Errorf("globex undoing acme's run (header %s): %d %s", tn, rec.Code, rec.Body.String())
		}
	}
	if n := len(e.openRows(t)); n != 1 {
		t.Fatalf("%d open proposals, want the one acme filed", n)
	}
	// A run is acme's: the owner still reads it.
	if rec := e.call(e.admin, "acme", http.MethodGet, "/api/v1/actions/runs/"+run.ID, nil); rec.Code != http.StatusOK {
		t.Errorf("the owner cannot read its run: %d", rec.Code)
	}
}

// Hostile resource ids stop at the lookup: no proposal, no plan, no echo.
func TestSecurityHostHostileResourceIDs(t *testing.T) {
	e := newSecHostEnv(t)
	hostile := []string{
		"host-1; rm -rf /", "host-1\nsudo -n true", "host-1\r\nX-Injected: " + secMarker, "$(id)", "`id`", "host-1 && id",
		"../../etc/shadow", "/etc/sudoers", "host-1'--", "host-1' OR '1'='1", "%", "host-%", "host-1\x00", "ALL=(ALL) NOPASSWD: ALL",
		strings.Repeat("h", 201), "  ", "chown root:root /etc/passwd", "<script>" + secMarker + "</script>",
	}
	for _, ty := range hostTypes {
		for _, id := range hostile {
			for _, path := range []string{"/api/v1/actions/proposals", "/api/v1/actions/dry-run"} {
				rec := e.call(e.admin, "acme", http.MethodPost, path, map[string]string{"resource_id": id, "action_type": ty})
				if rec.Code != http.StatusNotFound && rec.Code != http.StatusBadRequest {
					t.Errorf("%s %s %.30q: %d %s", ty, path, id, rec.Code, rec.Body.String())
				}
				if strings.Contains(rec.Body.String(), secMarker) || strings.Contains(rec.Body.String(), "rm -rf") {
					t.Errorf("%s answer echoes the hostile id: %s", path, rec.Body.String())
				}
			}
		}
	}
	if n := len(e.openRows(t)); n != 0 {
		t.Fatalf("%d proposals filed for hostile ids", n)
	}
	// Whitespace around a real id is trimmed, not widened: it names exactly that resource.
	if rec := e.call(e.admin, "acme", http.MethodPost, "/api/v1/actions/dry-run", map[string]string{"resource_id": " host-1 ", "action_type": ActionStepdownApply}); rec.Code != http.StatusOK {
		t.Errorf("a padded id: %d", rec.Code)
	}
}

// The open cap is ten per tenant for these types and there is no way to
// approve in bulk.
func TestSecurityHostFloodCapAndNoApproveAll(t *testing.T) {
	e := newSecHostEnv(t)
	for i := 1; i <= hostOpenPerTenant; i++ {
		e.proposeHost(t, e.admin, "acme", ActionStepdownApply, fmt.Sprintf("host-%d", i))
	}
	for _, c := range []struct{ ty, id string }{{ActionStepdownApply, "host-11"}, {ActionStepdownApply, "host-12"}, {ActionCredentialRotate, "cred-1"}, {ActionCredentialRetire, "cred-2"}} {
		rec := e.call(e.admin, "acme", http.MethodPost, "/api/v1/actions/proposals", map[string]string{"resource_id": c.id, "action_type": c.ty})
		if rec.Code != http.StatusTooManyRequests {
			t.Errorf("proposal %d of %s: %d %s", hostOpenPerTenant+1, c.ty, rec.Code, rec.Body.String())
		}
	}
	if n := len(e.openRows(t)); n != hostOpenPerTenant {
		t.Fatalf("%d open, want %d", n, hostOpenPerTenant)
	}
	// Another tenant's cap is its own.
	if rec := e.call(e.globex, "globex", http.MethodPost, "/api/v1/actions/proposals", map[string]string{"resource_id": "host-g", "action_type": ActionStepdownApply}); rec.Code != http.StatusCreated {
		t.Errorf("globex shares acme's cap: %d", rec.Code)
	}
	// A rejected proposal frees one slot; an approved one frees it too.
	open := e.openRows(t)
	var acmeOpen []PendingAction
	for _, p := range open {
		if p.Tenant == "acme" {
			acmeOpen = append(acmeOpen, p)
		}
	}
	if rec := e.call(e.second, "acme", http.MethodPost, "/api/v1/pending-actions/"+acmeOpen[0].ID+"/reject", nil); rec.Code != http.StatusOK {
		t.Fatalf("reject: %d %s", rec.Code, rec.Body.String())
	}
	if rec := e.call(e.admin, "acme", http.MethodPost, "/api/v1/actions/proposals", map[string]string{"resource_id": "host-11", "action_type": ActionStepdownApply}); rec.Code != http.StatusCreated {
		t.Errorf("a freed slot was not reusable: %d %s", rec.Code, rec.Body.String())
	}
	// No bulk approval route exists.
	for _, p := range []string{"/api/v1/pending-actions/approve-all", "/api/v1/pending-actions/approve", "/api/v1/pending-actions/bulk-approve", "/api/v1/actions/approve-all", "/api/v1/actions/approve", "/api/v1/pending-actions/*/approve", "/api/v1/pending-actions/all/approve", "/api/v1/pending-actions/%2A/approve"} {
		rec := e.call(e.second, "acme", http.MethodPost, p, map[string]string{"plan_hash": strings.Repeat("a", 64)})
		if rec.Code < 400 {
			t.Errorf("POST %s: %d", p, rec.Code)
		}
	}
	if e.runCount(t) != 0 {
		t.Fatal("a bulk route approved something")
	}
	// The scheduler's proposer id is the fixed system id: a person cannot
	// file as it (the proposal records the caller's principal).
	for _, p := range e.openRows(t) {
		if p.ProposedBy == actingSystemProposer {
			t.Errorf("proposal %s was filed as the system proposer by a person", p.ID)
		}
	}
}

// The kill switch is read before every forward step; the rollback still runs.
func TestSecurityHostKillSwitchMidRunStopsForwardAllowsRollback(t *testing.T) {
	e := newSecHostEnv(t)
	a := e.acts[ActionStepdownApply]
	a.onExec = func(n int) {
		if n == 1 {
			_ = os.Setenv(ActionsDisabledEnv, "1")
		}
	}
	defer os.Unsetenv(ActionsDisabledEnv)
	pid, hash := e.proposeHost(t, e.admin, "acme", ActionStepdownApply, "host-1")
	if rec := e.approve(e.second, "acme", pid, hash); rec.Code != http.StatusAccepted {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body.String())
	}
	final := e.driveAll(t)
	if len(final) != 1 || final[0].State != cryptoact.StateRolledBack || final[0].ErrorClass != cryptoact.ClassKillSwitch {
		t.Fatalf("run: %+v", final)
	}
	if x, u := a.counts(); x != 1 || u == 0 {
		t.Fatalf("forward steps %d, undo steps %d: want 1 forward and the rollback", x, u)
	}
	_ = os.Unsetenv(ActionsDisabledEnv)
	// With the switch set, nothing new is proposed, approved or undone.
	t.Setenv(ActionsDisabledEnv, "1")
	if rec := e.call(e.admin, "acme", http.MethodPost, "/api/v1/actions/proposals", map[string]string{"resource_id": "host-2", "action_type": ActionStepdownApply}); rec.Code != http.StatusConflict {
		t.Errorf("proposal under the kill switch: %d", rec.Code)
	}
}

// A run that fails at any forward step rolls back every step that applied, and
// the error text of the backend (which carried a secret) is not kept anywhere.
func TestSecurityHostFailedStepRollsBackWithoutLeaking(t *testing.T) {
	for failAt := 1; failAt <= 3; failAt++ {
		e := newSecHostEnv(t)
		a := e.acts[ActionCredentialRotate]
		a.failAt = failAt
		pid, hash := e.proposeHost(t, e.admin, "acme", ActionCredentialRotate, "cred-1")
		if rec := e.approve(e.second, "acme", pid, hash); rec.Code != http.StatusAccepted {
			t.Fatalf("approve: %d %s", rec.Code, rec.Body.String())
		}
		final := e.driveAll(t)
		if len(final) != 1 || final[0].State != cryptoact.StateRolledBack || final[0].ErrorClass != cryptoact.ClassStepError {
			t.Fatalf("fail at %d: %+v", failAt, final)
		}
		if x, u := a.counts(); x != failAt || u < failAt-1 {
			t.Errorf("fail at %d: %d forward, %d undo", failAt, x, u)
		}
		for _, p := range []string{"/api/v1/actions/runs", "/api/v1/actions/runs/" + final[0].ID} {
			if rec := e.call(e.admin, "acme", http.MethodGet, p, nil); rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), secMarker) {
				t.Errorf("GET %s: %d", p, rec.Code)
			}
		}
		// The sweep at the end of each env looks for the marker in the databases,
		// the audit log, the log output and every body above.
	}
}

// Undo-window abuse: undo of an undo, a second undo, undo after the grace
// period, undo of a retire, of a failed run, by a role that cannot propose,
// and while the tenant has switched actions off.
func TestSecurityHostUndoWindowAbuse(t *testing.T) {
	e := newSecHostEnv(t)
	run := e.runDone(t, ActionStepdownApply, "host-1")
	undoPath := "/api/v1/actions/runs/" + run.ID + "/undo"

	for name, tok := range map[string]string{"mcp": e.mcp, "requester": e.req, "viewer": e.viewer} {
		if rec := e.call(tok, "acme", http.MethodPost, undoPath, nil); rec.Code != http.StatusForbidden {
			t.Errorf("undo by %s: %d", name, rec.Code)
		}
	}
	if rec := e.call(e.admin, "acme", http.MethodGet, undoPath, nil); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET undo: %d", rec.Code)
	}
	// The tenant switched off: no undo proposal, as no proposal of anything.
	if err := e.store.SetTenantEnabled(context.Background(), "acme", false, "alice", ""); err != nil {
		t.Fatal(err)
	}
	if rec := e.call(e.admin, "acme", http.MethodPost, undoPath, nil); rec.Code != http.StatusConflict {
		t.Errorf("undo with actions off: %d %s", rec.Code, rec.Body.String())
	}
	if err := e.store.SetTenantEnabled(context.Background(), "acme", true, "alice", "appr-again"); err != nil {
		t.Fatal(err)
	}
	// A real undo proposal, then a duplicate of it.
	rec := e.call(e.admin, "acme", http.MethodPost, undoPath, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("undo: %d %s", rec.Code, rec.Body.String())
	}
	var created map[string]string
	apData(t, rec, &created)
	if rec := e.call(e.admin, "acme", http.MethodPost, undoPath, nil); rec.Code != http.StatusConflict {
		t.Errorf("a second undo proposal for the same run: %d", rec.Code)
	}
	// The proposer of the undo cannot approve it; a second person can.
	if rec := e.approve(e.admin, "acme", created["pending_action_id"], created["plan_hash"]); rec.Code < 400 {
		t.Errorf("self-approval of an undo: %d", rec.Code)
	}
	if rec := e.approve(e.second, "acme", created["pending_action_id"], created["plan_hash"]); rec.Code != http.StatusAccepted {
		t.Fatalf("approve undo: %d %s", rec.Code, rec.Body.String())
	}
	final := e.driveAll(t)
	if len(final) != 1 || final[0].State != cryptoact.StateDone {
		t.Fatalf("undo run: %+v", final)
	}
	if _, u := e.acts[ActionStepdownApply].counts(); u != 3 {
		t.Errorf("the undo run took %d undo steps, want the plan's 3", u)
	}
	// Undo of the undo run.
	if rec := e.call(e.admin, "acme", http.MethodPost, "/api/v1/actions/runs/"+final[0].ID+"/undo", nil); rec.Code != http.StatusConflict {
		t.Errorf("undo of an undo: %d %s", rec.Code, rec.Body.String())
	}
	if v := e.api.view(context.Background(), final[0], false); v.CanUndo {
		t.Error("an undo run is offered an undo")
	}
	// Past the grace period.
	e.now.Store(time.Now().Add(72 * time.Hour))
	if rec := e.call(e.admin, "acme", http.MethodPost, undoPath, nil); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "grace") {
		t.Errorf("undo after the grace period: %d %s", rec.Code, rec.Body.String())
	}
	e.now.Store(time.Now())

	// A retire and a rotation: the retire has no undo at all.
	retire := e.runDone(t, ActionCredentialRetire, "cred-2")
	if rec := e.call(e.admin, "acme", http.MethodPost, "/api/v1/actions/runs/"+retire.ID+"/undo", nil); rec.Code != http.StatusConflict {
		t.Errorf("undo of a retire: %d %s", rec.Code, rec.Body.String())
	}
	// A run that failed is already rolled back; there is nothing to undo.
	e.acts[ActionCredentialRotate].failAt = 2
	pid, hash := e.proposeHost(t, e.admin, "acme", ActionCredentialRotate, "cred-1")
	if rec := e.approve(e.second, "acme", pid, hash); rec.Code != http.StatusAccepted {
		t.Fatalf("approve: %d", rec.Code)
	}
	failed := e.driveAll(t)
	if len(failed) != 1 || failed[0].State != cryptoact.StateRolledBack {
		t.Fatalf("failed run: %+v", failed)
	}
	if rec := e.call(e.admin, "acme", http.MethodPost, "/api/v1/actions/runs/"+failed[0].ID+"/undo", nil); rec.Code != http.StatusConflict {
		t.Errorf("undo of a rolled back run: %d", rec.Code)
	}
	// An unknown and a hostile run id.
	for _, id := range []string{"nope", "run_x%2F..", strings.Repeat("r", 300)} {
		if rec := e.call(e.admin, "acme", http.MethodPost, "/api/v1/actions/runs/"+id+"/undo", nil); rec.Code != http.StatusNotFound && rec.Code != http.StatusBadRequest {
			t.Errorf("undo of run %.10q: %d", id, rec.Code)
		}
	}
}

// The gate refuses at approve time whatever changed since the proposal: the
// tenant switch, the Blocked state, a vanished or moved resource and an
// unreadable store. The proposal fails (refused at execution) and no run is made.
func TestSecurityHostApproveRechecksTheGate(t *testing.T) {
	e := newSecHostEnv(t)
	ctx := context.Background()
	drop := func(tenant, kind, id string) {
		e.hosts.mu.Lock()
		delete(e.hosts.m, hostKey(tenant, kind, id))
		e.hosts.mu.Unlock()
	}
	for _, ty := range hostTypes {
		id, kind := secHostIDs[ty], hostActionKinds[ty]
		cases := []struct {
			name         string
			off, restore func()
		}{
			{"tenant off", func() { _ = e.store.SetTenantEnabled(ctx, "acme", false, "alice", "") },
				func() { _ = e.store.SetTenantEnabled(ctx, "acme", true, "alice", "appr-"+ty) }},
			{"blocked", func() { e.hosts.put("acme", kind, id, HostResource{Blocked: true}) }, func() { e.hosts.put("acme", kind, id, HostResource{}) }},
			{"resource gone", func() { drop("acme", kind, id) }, func() { e.hosts.put("acme", kind, id, HostResource{}) }},
			{"resource moved to another tenant", func() { drop("acme", kind, id); e.hosts.put("globex", kind, id, HostResource{}) },
				func() { drop("globex", kind, id); e.hosts.put("acme", kind, id, HostResource{}) }},
			{"store unreadable", func() { e.hosts.err = errors.New("store down " + secMarker) }, func() { e.hosts.err = nil }},
		}
		for _, c := range cases {
			pid, hash := e.proposeHost(t, e.admin, "acme", ty, id)
			c.off()
			if rec := e.approve(e.second, "acme", pid, hash); rec.Code < 400 {
				t.Errorf("%s/%s: approved (%d)", ty, c.name, rec.Code)
			}
			if n := e.runCount(t); n != 0 {
				t.Errorf("%s/%s: %d runs made", ty, c.name, n)
			}
			if st := e.pendingStatus(t, pid); st != "failed" {
				t.Errorf("%s/%s: proposal is %s, want failed", ty, c.name, st)
			}
			c.restore()
		}
	}
	if x, u := e.execTotals(); x != 0 || u != 0 {
		t.Errorf("refused approvals executed %d/%d steps", x, u)
	}
}

// The step-down report names the caller's tenant to the state source and
// shows nothing of another tenant's hosts.
func TestSecurityStepdownReportIsTenantScoped(t *testing.T) {
	e := newAccessEnv(t, nil)
	var mu sync.Mutex
	var asked []string
	SetStepdownStates(func(_ context.Context, tenant string) ([]stepdown.HostState, error) {
		mu.Lock()
		asked = append(asked, tenant)
		mu.Unlock()
		return []stepdown.HostState{{TargetID: "t-" + tenant, Account: "kk-" + tenant, State: stepdown.StateVerified}}, nil
	})
	t.Cleanup(func() { SetStepdownStates(nil) })
	for _, tn := range []string{"acme", "beta"} {
		rec := e.do(e.mint(tn, "access-reader"), http.MethodGet, "/api/v1/access/stepdown")
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", tn, rec.Code, rec.Body.String())
		}
		body := rec.Body.String()
		for _, other := range []string{"acme", "beta"} {
			if other != tn && (strings.Contains(body, "t-"+other) || strings.Contains(body, "kk-"+other)) {
				t.Errorf("the %s report shows the %s tenant's step-down state: %s", tn, other, body)
			}
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(asked) != 2 || asked[0] == asked[1] {
		t.Errorf("the state source was asked for %v, want one call per tenant", asked)
	}
	// A state source that fails costs the observation data, not the report, and
	// its error text is not in the answer.
	SetStepdownStates(func(context.Context, string) ([]stepdown.HostState, error) {
		return nil, errors.New("boom " + secMarker)
	})
	rec := e.do(e.mint("acme", "access-reader"), http.MethodGet, "/api/v1/access/stepdown")
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), secMarker) {
		t.Errorf("a failing state source: %d %s", rec.Code, rec.Body.String())
	}
	// A token of another tenant naming this one by header does not read this one.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/access/stepdown", nil)
	req.Header.Set("Authorization", "Bearer "+e.mint("beta", "access-reader"))
	req.Header.Set("X-Tenant", "acme")
	rr := httptest.NewRecorder()
	e.gate.ServeHTTP(rr, req)
	if rr.Code == http.StatusOK && strings.Contains(rr.Body.String(), "t-acme") {
		t.Errorf("a beta token read acme's report: %s", rr.Body.String())
	}
}

// The adapters behind the executor never act across tenants: every read and
// write of another tenant's target or credential is refused, and a reference
// can only be moved onto a credential of the same tenant.
func TestSecurityStepdownStoresCrossTenant(t *testing.T) {
	ctx := context.Background()
	s, targets, creds, _ := stepdownStoresForTest(t)
	if _, err := creds.Create(ctx, "p1", "admin", CredentialTypeSSHKey, "acme", privilegedPayload(t)); err != nil {
		t.Fatal(err)
	}
	if _, err := creds.Create(ctx, "pg", "admin-g", CredentialTypeSSHKey, "globex", privilegedPayload(t)); err != nil {
		t.Fatal(err)
	}
	if _, err := targets.Create(ctx, ManagedTarget{ID: "t1", Name: "web1", Host: "h1", DiscoveryMode: "network", InstallMode: "ssh", RenewalMethod: "manual", CredentialRef: "p1", Tenant: "acme"}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateNarrow(ctx, "acme", "kk-sd-acme", "narrow", "p1", "kk-web1"); err != nil {
		t.Fatal(err)
	}

	// Another tenant reads and writes nothing of acme's.
	if _, err := s.Get(ctx, "globex", "t1"); err == nil {
		t.Error("globex read acme's target")
	}
	if _, err := s.Meta(ctx, "globex", "p1"); err == nil {
		t.Error("globex read acme's credential")
	}
	if users, _ := s.CredentialUsers(ctx, "globex", "p1"); len(users) != 0 {
		t.Errorf("globex sees the users of acme's credential: %v", users)
	}
	if err := s.SetCredentialRef(ctx, "globex", "t1", "pg"); err == nil {
		t.Error("globex moved acme's target")
	}
	if _, err := s.NarrowPublicKey(ctx, "globex", "kk-sd-acme"); err == nil {
		t.Error("globex read acme's narrow public key")
	}
	if err := s.Delete(ctx, "globex", "kk-sd-acme"); err == nil {
		t.Error("globex deleted acme's narrow credential")
	}
	if _, err := s.Retire(ctx, "globex", "p1", time.Now()); err == nil {
		t.Error("globex retired acme's credential")
	}
	if err := s.CreateNarrow(ctx, "globex", "kk-sd-globex", "narrow", "p1", "kk-web1"); err == nil {
		t.Error("globex made a narrow credential from acme's privileged one")
	}
	// An id that already exists in another tenant is not "already created".
	if err := s.CreateNarrow(ctx, "globex", "kk-sd-acme", "narrow", "pg", "kk-web1"); err == nil {
		t.Error("globex's CreateNarrow reported success for acme's credential id")
	}
	if _, err := s.Privileged(ctx, "globex", "t1"); err == nil {
		t.Error("globex opened a session on acme's target")
	}
	// A reference moves only onto the same tenant's credential.
	if err := s.SetCredentialRef(ctx, "acme", "t1", "pg"); err == nil {
		t.Error("acme's target was moved onto globex's credential")
	}
	tg, err := s.Get(ctx, "acme", "t1")
	if err != nil || tg.CredentialRef != "p1" {
		t.Fatalf("the target's reference changed: %+v %v", tg, err)
	}
	if err := s.SetCredentialRef(ctx, "acme", "t1", "kk-sd-acme"); err != nil {
		t.Errorf("a move onto the tenant's own credential was refused: %v", err)
	}
	// Nothing of acme's was damaged by the refusals.
	if _, err := s.Meta(ctx, "acme", "p1"); err != nil {
		t.Errorf("acme's credential is gone: %v", err)
	}
	if _, err := s.NarrowPublicKey(ctx, "acme", "kk-sd-acme"); err != nil {
		t.Errorf("acme's narrow credential is gone: %v", err)
	}
}

// Source pins: the gate stays the one place the three types are checked, the
// host files never reach a shell, a network client or the approver, and the
// type strings stay in the break-glass and queue lists.
func TestSecurityHostSourceScans(t *testing.T) {
	read := func(p string) string {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	for _, f := range []string{"action_host_gate.go", "action_proposals_host.go", "stepdown_report_backends.go", "stepdown_report.go"} {
		src := read(f)
		for _, bad := range []string{"os/exec", "exec.Command", "InsecureSkipVerify", ".Approve(", "ApproveAll", "net/http/httputil", "ssh.Dial"} {
			if strings.Contains(src, bad) {
				t.Errorf("%s contains %s", f, bad)
			}
		}
	}
	gate := read("action_host_gate.go")
	for _, want := range []string{"ActionsKilled()", "TenantEnabled(", "errHostBlocked", "errHostKind"} {
		if !strings.Contains(gate, want) {
			t.Errorf("the host gate no longer checks %s", want)
		}
	}
	if len(hostActionKinds) != 3 {
		t.Errorf("%d host types, want 3", len(hostActionKinds))
	}
	for ty := range hostActionKinds {
		if !isActingActionType(ty) || breakGlassActingRefusal(ty) == "" {
			t.Errorf("%s is not an acting type or break-glass may approve it", ty)
		}
	}
	prop := read("action_proposals_host.go")
	for _, line := range strings.Split(prop, "\n") {
		if strings.Contains(line, "logging.") && strings.Contains(line, "%v") {
			t.Errorf("the host proposal code logs a raw error: %s", strings.TrimSpace(line))
		}
	}
}

// A refused request names an id the hub never stored. The audit row records it
// only in a safe form: no newline, no control character, no markup, bounded.
func TestSecurityHostAuditNeverCarriesAttackerRefs(t *testing.T) {
	e := newSecHostEnv(t)
	for _, id := range []string{"x\r\nforged-line action=approve", "x\nactor=root", "<b>x</b>", "x\x00y", strings.Repeat("A", 4000), "a b", "x;y"} {
		for _, path := range []string{"/api/v1/actions/dry-run", "/api/v1/actions/proposals"} {
			e.call(e.admin, "acme", http.MethodPost, path, map[string]string{"resource_id": id, "action_type": ActionStepdownApply})
		}
	}
	e.audit.mu.Lock()
	defer e.audit.mu.Unlock()
	seen := 0
	for _, en := range e.audit.entries {
		if en.Action != "crypto_action.dry_run" && en.Action != "action.propose" {
			continue
		}
		seen++
		b, _ := json.Marshal(en)
		text := en.ResourceID + en.ChangeSummary
		if strings.ContainsAny(text, "\r\n\x00<>") || strings.Contains(text, "forged-line") || len(b) > 2000 {
			t.Errorf("an audit row carries attacker text: %.200q", text)
		}
	}
	if seen < 14 {
		t.Errorf("%d audit rows for 14 refused requests", seen)
	}
	if got := auditSafeRef("host-1"); got != "host-1" {
		t.Errorf("a real id was altered: %q", got)
	}
}
