// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"kryptkeeper/internal/credrotate"
	"kryptkeeper/internal/cryptoact"
	"kryptkeeper/internal/stepdown"
)

// W47: the three host and credential acting types through the queue, the gate,
// the proposals API and the run API.

var hostTypes = []string{ActionStepdownApply, ActionCredentialRotate, ActionCredentialRetire}

func TestHostActionTypeConstantsMatchTheExecutors(t *testing.T) {
	if ActionStepdownApply != stepdown.TypeApply || ActionCredentialRetire != stepdown.TypeRetire || ActionCredentialRotate != credrotate.ActionType {
		t.Fatal("a host action type string drifted from its executor")
	}
	if hostActionKinds[ActionCredentialRotate] != credrotate.ResourceKind {
		t.Fatalf("rotation resource kind %q != %q", hostActionKinds[ActionCredentialRotate], credrotate.ResourceKind)
	}
	for _, ty := range hostTypes {
		if !hostActingType(ty) || !actingTypeAccepted(ty) || !validActionType(ty) || !isActingActionType(ty) {
			t.Errorf("%s is not wired as an acting host type", ty)
		}
		if breakGlassActingRefusal(ty) == "" {
			t.Errorf("break-glass may approve %s", ty)
		}
	}
	for _, ty := range []string{ActionKeyEnableRotation, ActionDefaultEncryptionSet, "revoke", ""} {
		if hostActingType(ty) {
			t.Errorf("%q is a host type", ty)
		}
	}
}

// hostFake is a class B action with a scripted Plan.
type hostFake struct{ typ string }

func (h hostFake) Type() string           { return h.typ }
func (h hostFake) Class() cryptoact.Class { return cryptoact.ClassB }
func (h hostFake) Execute(context.Context, cryptoact.StepInput) error {
	panic("a dry run or a proposal must never execute")
}
func (h hostFake) Undo(context.Context, cryptoact.StepInput) error {
	panic("a dry run or a proposal must never undo")
}
func (h hostFake) Verify(context.Context, cryptoact.Plan) (cryptoact.VerifyResult, error) {
	panic("a dry run or a proposal must never verify")
}
func (h hostFake) Plan(_ context.Context, req cryptoact.PlanRequest) (cryptoact.Plan, error) {
	return hostPlan(h.typ, req.ResourceID, time.Now()), nil
}

func hostPlan(typ, id string, planned time.Time) cryptoact.Plan {
	step := func(call string) cryptoact.PlannedStep {
		return cryptoact.PlannedStep{N: 1, Call: call, Target: id,
			Precondition: map[string]string{"state": "old"}, Expect: map[string]string{"state": "new"}}
	}
	return cryptoact.Plan{
		ActionType: typ, Class: cryptoact.ClassB,
		Resource: cryptoact.Resource{SourceID: id, Kind: hostActionKinds[typ], ID: id},
		Before:   map[string]string{"state": "old"}, After: map[string]string{"state": "new"},
		Steps: []cryptoact.PlannedStep{step("do")}, Undo: []cryptoact.PlannedStep{step("undo")},
		RetainUntil: planned.Add(24 * time.Hour).UTC().Format(cryptoact.TimeFormat),
		PlannedAt:   planned.UTC().Format(cryptoact.TimeFormat),
	}
}

// fakeHosts is HostResources over a map keyed tenant|kind|id.
type fakeHosts struct {
	mu  sync.Mutex
	m   map[string]HostResource
	err error
}

func hostKey(tenant, kind, id string) string { return tenant + "|" + kind + "|" + id }

func (f *fakeHosts) put(tenant, kind, id string, r HostResource) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.m == nil {
		f.m = map[string]HostResource{}
	}
	f.m[hostKey(tenant, kind, id)] = r
}

func (f *fakeHosts) Lookup(_ context.Context, tenant, kind, id string) (HostResource, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return HostResource{}, f.err
	}
	r, ok := f.m[hostKey(tenant, kind, id)]
	if !ok {
		return HostResource{}, errHostNotFound
	}
	return r, nil
}

var hostRunSeq int

func seedHostRun(t *testing.T, db *sql.DB, tenant, kind, id, state string, at time.Time) {
	t.Helper()
	hostRunSeq++
	_, err := db.Exec(`INSERT INTO action_runs (id, tenant, source_id, resource_kind, resource_id, action_type, class, plan, plan_hash, approval_id, state, plan_created_at, created_at)
VALUES (?, ?, ?, ?, ?, ?, 'B', '{}', ?, 'appr-x', ?, ?, ?)`, fmt.Sprintf("run_%s_%d", id, hostRunSeq), tenant, id, kind, id, ActionStepdownApply,
		strings.Repeat("b", 64), state, at.UTC().Format(cryptoact.TimeFormat), at.UTC().Format(cryptoact.TimeFormat))
	if err != nil {
		t.Fatal(err)
	}
}

func clearHostRuns(t *testing.T, db *sql.DB) {
	t.Helper()
	if _, err := db.Exec(`DELETE FROM action_runs WHERE tenant = ?`, "acme"); err != nil {
		t.Fatal(err)
	}
}

type hostEnv struct {
	*apEnv
	hosts *fakeHosts
}

func newHostEnv(t *testing.T) *hostEnv {
	t.Helper()
	e := newAPEnv(t)
	for _, ty := range hostTypes {
		if err := e.reg.Register(hostFake{ty}); err != nil {
			t.Fatal(err)
		}
	}
	h := &hostEnv{apEnv: e, hosts: &fakeHosts{}}
	h.hosts.put("acme", hostKindLinuxHost, "host-1", HostResource{Related: []string{"cred-1"}})
	h.hosts.put("acme", hostKindOutbound, "cred-1", HostResource{Related: []string{"host-1"}})
	h.hosts.put("acme", hostKindCredential, "cred-1", HostResource{Related: []string{"host-1"}})
	h.hosts.put("globex", hostKindLinuxHost, "host-g", HostResource{})
	e.mux = http.NewServeMux()
	RegisterActionProposalRoutes(e.mux, &ActionProposalDeps{
		Auth: e.auth, Audit: e.audit, Registry: e.reg, Settings: e.store, Pending: e.pend, Inventory: e.inv,
		Creds: e.wc, Probe: e.probe, Hosts: &HostGate{Settings: e.store, Resources: h.hosts},
	})
	return h
}

func (h *hostEnv) tenantOn(t *testing.T) {
	t.Helper()
	if err := h.store.SetTenantEnabled(context.Background(), "acme", true, "alice", "appr-1"); err != nil {
		t.Fatal(err)
	}
}

func (h *hostEnv) proposeHost(typ, id string) *httptest.ResponseRecorder {
	return h.do(h.admin, "acme", http.MethodPost, "/api/v1/actions/proposals", map[string]string{"resource_id": id, "action_type": typ})
}

func TestHostProposalStoresPlanAndNeedsOnlyTheTenantSwitch(t *testing.T) {
	h := newHostEnv(t)
	// Off by default: the tenant switch is the whole gate, and it names itself.
	rec := h.proposeHost(ActionStepdownApply, "host-1")
	if rec.Code != 409 || !strings.Contains(rec.Body.String(), "not_enabled") || !strings.Contains(rec.Body.String(), "tenant_disabled") {
		t.Fatalf("tenant off: %d %s", rec.Code, rec.Body.String())
	}
	h.tenantOn(t) // no source, no write credential: none is needed
	rec = h.proposeHost(ActionStepdownApply, "host-1")
	if rec.Code != http.StatusCreated {
		t.Fatalf("propose: %d %s", rec.Code, rec.Body.String())
	}
	rows := h.pending(t)
	if len(rows) != 1 || rows[0].ActionType != ActionStepdownApply || rows[0].Tenant != "acme" {
		t.Fatalf("rows %+v", rows)
	}
	p, err := parseActingParams(rows[0].Params)
	if err != nil || p.Plan.Class != cryptoact.ClassB || p.Plan.Resource.ID != "host-1" {
		t.Fatalf("stored plan %+v %v", p, err)
	}
	if err := ValidateActingProposal(h.reg, ActionStepdownApply, rows[0].Params); err != nil {
		t.Fatalf("stored proposal does not validate: %v", err)
	}
	// The dry run shows the plan and stores nothing.
	rec = h.do(h.admin, "acme", http.MethodPost, "/api/v1/actions/dry-run", map[string]string{"resource_id": "host-1", "action_type": ActionCredentialRotate})
	if rec.Code != 404 {
		t.Fatalf("dry run of a rotation on a host id: %d %s", rec.Code, rec.Body.String())
	}
	rec = h.do(h.admin, "acme", http.MethodPost, "/api/v1/actions/dry-run", map[string]string{"resource_id": "cred-1", "action_type": ActionCredentialRotate})
	if rec.Code != 200 || len(h.pending(t)) != 1 {
		t.Fatalf("dry run: %d %s", rec.Code, rec.Body.String())
	}
}

func TestHostProposalRefusals(t *testing.T) {
	h := newHostEnv(t)
	h.tenantOn(t)
	post := func(token string, body map[string]string) *httptest.ResponseRecorder {
		return h.do(token, "acme", http.MethodPost, "/api/v1/actions/proposals", body)
	}
	cases := []struct {
		name string
		rec  *httptest.ResponseRecorder
		code int
	}{
		{"another tenant's host", h.proposeHost(ActionStepdownApply, "host-g"), 404},
		{"unknown host", h.proposeHost(ActionStepdownApply, "nope"), 404},
		{"a credential id is not a host", h.proposeHost(ActionStepdownApply, "cred-1"), 404},
		{"no resource id", h.proposeHost(ActionStepdownApply, ""), 400},
		{"asset_id for a host type", post(h.admin, map[string]string{"asset_id": "host-1", "action_type": ActionStepdownApply}), 400},
		{"resource_id for a cloud type", post(h.admin, map[string]string{"resource_id": "host-1", "action_type": ActionKeyEnableRotation}), 400},
	}
	for _, c := range cases {
		if c.rec.Code != c.code {
			t.Errorf("%s: %d %s", c.name, c.rec.Code, c.rec.Body.String())
		}
	}
	if n := len(h.pending(t)); n != 0 {
		t.Fatalf("%d proposals stored by refused requests", n)
	}
	// Blocked, kill switch, unreadable store: all refuse, none files a proposal.
	h.hosts.put("acme", hostKindLinuxHost, "host-b", HostResource{Blocked: true})
	if rec := h.proposeHost(ActionStepdownApply, "host-b"); rec.Code != 409 || !strings.Contains(rec.Body.String(), "blocked") {
		t.Errorf("blocked: %d %s", rec.Code, rec.Body.String())
	}
	t.Setenv(ActionsDisabledEnv, "1")
	if rec := h.proposeHost(ActionStepdownApply, "host-1"); rec.Code != 409 || !strings.Contains(rec.Body.String(), "kill_switch") {
		t.Errorf("kill switch: %d %s", rec.Code, rec.Body.String())
	}
	t.Setenv(ActionsDisabledEnv, "")
	h.hosts.err = errors.New("db down")
	if rec := h.proposeHost(ActionStepdownApply, "host-1"); rec.Code < 400 {
		t.Errorf("unreadable lookup was allowed: %d %s", rec.Code, rec.Body.String())
	}
	h.hosts.err = nil
	if n := len(h.pending(t)); n != 0 {
		t.Fatalf("%d proposals stored by refused requests", n)
	}
}

func TestHostProposalCaps(t *testing.T) {
	h := newHostEnv(t)
	h.tenantOn(t)
	if rec := h.proposeHost(ActionStepdownApply, "host-1"); rec.Code != http.StatusCreated {
		t.Fatalf("first: %d %s", rec.Code, rec.Body.String())
	}
	// One open proposal or active run per resource.
	if rec := h.proposeHost(ActionStepdownApply, "host-1"); rec.Code != 429 || !strings.Contains(rec.Body.String(), capOnePerRes) {
		t.Errorf("same resource twice: %d %s", rec.Code, rec.Body.String())
	}
	// A run on the credential a host uses holds the host.
	seedHostRun(t, h.db, "acme", hostKindOutbound, "cred-1", "running", time.Now())
	h.hosts.put("acme", hostKindLinuxHost, "host-2", HostResource{Related: []string{"cred-1"}})
	if rec := h.proposeHost(ActionStepdownApply, "host-2"); rec.Code != 429 {
		t.Errorf("host whose credential is being rotated: %d %s", rec.Code, rec.Body.String())
	}
	// retire and rotate share one credential id.
	if rec := h.proposeHost(ActionCredentialRetire, "cred-1"); rec.Code != 429 {
		t.Errorf("retire while rotate runs: %d %s", rec.Code, rec.Body.String())
	}
	clearHostRuns(t, h.db)
	// The daily run cap counts the resource's own runs.
	h.hosts.put("acme", hostKindLinuxHost, "host-3", HostResource{})
	for i := 0; i < 3; i++ {
		seedHostRun(t, h.db, "acme", hostKindLinuxHost, "host-3", "done", time.Now().Add(-time.Hour))
	}
	if rec := h.proposeHost(ActionStepdownApply, "host-3"); rec.Code != 429 || !strings.Contains(rec.Body.String(), capRunsPerDay) {
		t.Errorf("daily cap: %d %s", rec.Code, rec.Body.String())
	}
	// At most hostOpenPerTenant open proposals of these types in a tenant.
	for i := 0; len(h.pending(t)) < hostOpenPerTenant; i++ {
		id := fmt.Sprintf("bulk-%d", i)
		h.hosts.put("acme", hostKindLinuxHost, id, HostResource{})
		if rec := h.proposeHost(ActionStepdownApply, id); rec.Code != http.StatusCreated {
			t.Fatalf("%s: %d %s", id, rec.Code, rec.Body.String())
		}
	}
	h.hosts.put("acme", hostKindLinuxHost, "one-too-many", HostResource{})
	if rec := h.proposeHost(ActionStepdownApply, "one-too-many"); rec.Code != 429 || !strings.Contains(rec.Body.String(), capOpenPerSource) {
		t.Errorf("open cap: %d %s", rec.Code, rec.Body.String())
	}
}

// ---- the queue ----

func hostQueue(t *testing.T) (*ActingQueue, *sql.DB, *fakeHosts) {
	t.Helper()
	q, db := newActingQueue(t)
	reg := cryptoact.NewRegistry()
	for _, ty := range hostTypes {
		if err := reg.Register(hostFake{ty}); err != nil {
			t.Fatal(err)
		}
	}
	q.Registry = reg
	q.Settings = NewActionSettingsStore(db, false)
	hosts := &fakeHosts{}
	q.Hosts = &HostGate{Settings: q.Settings, Resources: hosts}
	return q, db, hosts
}

func hostAction(t *testing.T, typ, id string) PendingAction {
	t.Helper()
	params, err := BuildActingProposalParams(hostPlan(typ, id, time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	return PendingAction{ID: "pa-" + id, ActionType: typ, Params: params, ProposedBy: "kryptkeeper-system", Tenant: "acme",
		Status: "pending", CreatedAt: time.Now().UTC().Format(time.RFC3339)}
}

func TestHostApproveGateFailsClosed(t *testing.T) {
	approver := AuthPrincipal{Role: "pki-admin"}
	run := func(q *ActingQueue, typ, id string) error {
		a := hostAction(t, typ, id)
		_, err := q.Executor(typ)(withApprovedPlanHash(context.Background(), planHashOf(t, a)), a, approver)
		return err
	}
	count := func(db *sql.DB) int {
		var n int
		_ = db.QueryRow(`SELECT COUNT(*) FROM action_runs`).Scan(&n)
		return n
	}
	for _, ty := range hostTypes {
		kind := hostActionKinds[ty]
		q, db, hosts := hostQueue(t)
		hosts.put("acme", kind, "r-1", HostResource{})
		ctx := context.Background()

		if err := run(q, ty, "r-1"); !errors.Is(err, errActingNotEnabled) {
			t.Fatalf("%s tenant off: %v", ty, err)
		}
		if err := q.Settings.SetTenantEnabled(ctx, "acme", true, "alice", "appr-1"); err != nil {
			t.Fatal(err)
		}
		t.Setenv(ActionsDisabledEnv, "1")
		if err := run(q, ty, "r-1"); !errors.Is(err, errActingNotEnabled) {
			t.Fatalf("%s kill switch: %v", ty, err)
		}
		t.Setenv(ActionsDisabledEnv, "")
		hosts.put("acme", kind, "r-1", HostResource{Blocked: true})
		if err := run(q, ty, "r-1"); !errors.Is(err, errHostBlocked) {
			t.Fatalf("%s blocked: %v", ty, err)
		}
		if err := run(q, ty, "unknown"); !errors.Is(err, errHostNotFound) {
			t.Fatalf("%s unknown: %v", ty, err)
		}
		hosts.put("acme", kind, "r-1", HostResource{})
		hosts.err = errors.New("store down")
		if err := run(q, ty, "r-1"); !errors.Is(err, errActingNotEnabled) {
			t.Fatalf("%s unreadable: %v", ty, err)
		}
		hosts.err = nil
		// No lookup wired: refuse, never skip the check.
		saved := q.Hosts
		q.Hosts = nil
		if err := run(q, ty, "r-1"); !errors.Is(err, errHostNotAvailable) {
			t.Fatalf("%s no gate: %v", ty, err)
		}
		q.Hosts = &HostGate{Settings: q.Settings}
		if err := run(q, ty, "r-1"); !errors.Is(err, errHostNotAvailable) {
			t.Fatalf("%s no resources: %v", ty, err)
		}
		q.Hosts = saved
		// A plan of another kind than the type acts on.
		a := hostAction(t, ty, "r-1")
		p, _ := parseActingParams(a.Params)
		p.Plan.Resource.Kind = "kms_key"
		p.PlanHash, _ = p.Plan.Hash()
		a.Params, _ = json.Marshal(p)
		if _, err := q.Executor(ty)(withApprovedPlanHash(ctx, p.PlanHash), a, approver); !errors.Is(err, errHostKind) {
			t.Fatalf("%s wrong kind: %v", ty, err)
		}
		if n := count(db); n != 0 {
			t.Fatalf("%s: %d runs created by refused approvals", ty, n)
		}
		// An overlapping active run holds the resource.
		seedHostRun(t, db, "acme", kind, "r-1", "running", time.Now())
		if err := run(q, ty, "r-1"); !errors.Is(err, errHostBusy) {
			t.Fatalf("%s busy: %v", ty, err)
		}
		clearHostRuns(t, db)
		for i := 0; i < 3; i++ {
			seedHostRun(t, db, "acme", kind, "r-1", "done", time.Now().Add(-time.Hour))
		}
		if err := run(q, ty, "r-1"); !errors.Is(err, errActingCapReached) {
			t.Fatalf("%s cap: %v", ty, err)
		}
		clearHostRuns(t, db)
		if err := run(q, ty, "r-1"); err != nil {
			t.Fatalf("%s allowed: %v", ty, err)
		}
		if n := count(db); n != 1 {
			t.Fatalf("%s: %d runs, want 1", ty, n)
		}
	}
}

// ---- the run API: undo of a done class B run ----

type invertibleFake struct{ hostFake }

func (invertibleFake) InvertsClassB() bool { return true }

func TestRunAPIOffersUndoOnlyWhereTheActionDefinesIt(t *testing.T) {
	reg := cryptoact.NewRegistry()
	for _, a := range []cryptoact.Action{invertibleFake{hostFake{ActionStepdownApply}}, hostFake{ActionCredentialRotate}, hostFake{ActionCredentialRetire}} {
		if err := reg.Register(a); err != nil {
			t.Fatal(err)
		}
	}
	api := &ActionRunsAPI{Registry: reg}
	finished := time.Now().Add(-time.Hour)
	mk := func(p cryptoact.Plan) cryptoact.Run {
		raw, _ := json.Marshal(p)
		return cryptoact.Run{ID: "run-1", Tenant: "acme", State: cryptoact.StateDone, PlanJSON: raw, FinishedAt: &finished, CreatedAt: finished}
	}
	ctx := context.Background()
	if v := api.view(ctx, mk(hostPlan(ActionStepdownApply, "r-1", finished)), false); !v.CanUndo || v.UndoableUntil == "" {
		t.Fatalf("a done step-down is not undoable: %+v", v)
	}
	// The window ends at the plan's retention when that is sooner than the grace.
	short := hostPlan(ActionStepdownApply, "r-1", finished)
	short.RetainUntil = finished.Add(time.Minute).UTC().Format(cryptoact.TimeFormat)
	if v := api.view(ctx, mk(short), false); v.CanUndo {
		t.Errorf("undo offered after the retention: %+v", v)
	}
	for _, ty := range []string{ActionCredentialRetire, ActionCredentialRotate} {
		if v := api.view(ctx, mk(hostPlan(ty, "r-1", finished)), false); v.CanUndo {
			t.Errorf("%s offers undo, but defines none", ty)
		}
	}
	// An undo run is not offered an undo.
	inv, err := cryptoact.InvertedPlanFor(hostPlan(ActionStepdownApply, "r-1", finished), time.Now(), func(string) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	if v := api.view(ctx, mk(inv), false); v.CanUndo {
		t.Errorf("undo of an undo run offered: %+v", v)
	}
}
