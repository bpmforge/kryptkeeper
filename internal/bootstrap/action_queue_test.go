// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"kryptkeeper/internal/cryptoact"
	kkdb "kryptkeeper/internal/db"
)

type fakeActing struct{ typ string }

func (f fakeActing) Type() string                                       { return f.typ }
func (f fakeActing) Class() cryptoact.Class                             { return cryptoact.ClassA }
func (f fakeActing) Execute(context.Context, cryptoact.StepInput) error { return nil }
func (f fakeActing) Undo(context.Context, cryptoact.StepInput) error    { return nil }
func (f fakeActing) Verify(context.Context, cryptoact.Plan) (cryptoact.VerifyResult, error) {
	return cryptoact.VerifyResult{OK: true}, nil
}
func (f fakeActing) Plan(context.Context, cryptoact.PlanRequest) (cryptoact.Plan, error) {
	return cryptoact.Plan{}, errors.New("not used")
}

func actingPlan(typ, resource string, planned time.Time) cryptoact.Plan {
	step := func(n int, call string) cryptoact.PlannedStep {
		return cryptoact.PlannedStep{N: n, Call: call, Target: resource,
			Precondition: map[string]string{"rotation": "off"}, Expect: map[string]string{"rotation": "on"}}
	}
	return cryptoact.Plan{
		ActionType: typ, Class: cryptoact.ClassA,
		Resource:  cryptoact.Resource{SourceID: "src-1", Kind: "kms_key", ID: resource},
		Before:    map[string]string{"rotation": "off"},
		After:     map[string]string{"rotation": "on"},
		Steps:     []cryptoact.PlannedStep{step(1, "EnableKeyRotation")},
		Undo:      []cryptoact.PlannedStep{step(1, "DisableKeyRotation")},
		PlannedAt: planned.UTC().Format(cryptoact.TimeFormat),
	}
}

func actingRegistry(t *testing.T) *cryptoact.Registry {
	t.Helper()
	reg := cryptoact.NewRegistry()
	for _, ty := range append(append([]string{}, actingTypes18...), "crypto.key.rotate_now") {
		if err := reg.Register(fakeActing{ty}); err != nil {
			t.Fatal(err)
		}
	}
	return reg
}

func newActingQueue(t *testing.T) (*ActingQueue, *sql.DB) {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "runs.db"))
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	if err := kkdb.RunMigrations(db, "sqlite"); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return &ActingQueue{Registry: actingRegistry(t), Runs: cryptoact.NewStore(db, false)}, db
}

// actingAction is a pending action as the store returns it.
func actingAction(t *testing.T, typ, resource, proposer string, planned time.Time) PendingAction {
	t.Helper()
	params, err := BuildActingProposalParams(actingPlan(typ, resource, planned))
	if err != nil {
		t.Fatal(err)
	}
	return PendingAction{ID: "pa-" + resource, ActionType: typ, Params: params, ProposedBy: proposer,
		Status: "pending", CreatedAt: time.Now().UTC().Format(time.RFC3339)}
}

func planHashOf(t *testing.T, a PendingAction) string {
	t.Helper()
	p, err := parseActingParams(a.Params)
	if err != nil {
		t.Fatal(err)
	}
	return p.PlanHash
}

// bothTypes are the two cloud types of 1.8, which gate on a crypto source. The
// host and credential types of 1.9 have their own tests (action_host_test.go).
var bothTypes = []string{ActionKeyEnableRotation, ActionDefaultEncryptionSet}

func TestActingTypeSets(t *testing.T) {
	for _, ty := range bothTypes {
		if !actingTypeAccepted(ty) || !isActingActionType(ty) {
			t.Errorf("%s not accepted", ty)
		}
	}
	for _, ty := range []string{"crypto.key.rotate_now", "crypto.key.destroy", "access.credential.delete", "access.stepdown.remove", "revoke", "rotate", ""} {
		if actingTypeAccepted(ty) {
			t.Errorf("%q accepted in 1.8", ty)
		}
	}
	for ty, want := range map[string]bool{"crypto.key.rotate_now": true, "access.credential.retire": true, "revoke": false, "bulk_revoke": false, "policy.loosen": false} {
		if isActingActionType(ty) != want {
			t.Errorf("isActingActionType(%q) != %v", ty, want)
		}
	}
}

func TestCheckActingPlanRefusals(t *testing.T) {
	now := time.Now()
	for _, ty := range bothTypes {
		base := actingAction(t, ty, "key-1", "kryptkeeper-system", now)
		good := planHashOf(t, base)

		tampered := base
		p, _ := parseActingParams(base.Params)
		p.Plan.After = map[string]string{"rotation": "off"} // plan edited, hash left alone
		tampered.Params, _ = json.Marshal(p)

		rehashed := base
		p2 := p
		p2.PlanHash, _ = p2.Plan.Hash() // plan edited AND hash recomputed: caught by the hash the approver saw
		rehashed.Params, _ = json.Marshal(p2)

		wrongType := base
		wrongType.ActionType = otherType(ty)

		expired := base
		expired.CreatedAt = now.Add(-25 * time.Hour).UTC().Format(time.RFC3339)

		staleBase := actingAction(t, ty, "key-1", "kryptkeeper-system", now.Add(-2*time.Hour))

		cases := []struct {
			name      string
			a         PendingAction
			presented string
			want      error
		}{
			{"matching hash", base, good, nil},
			{"no hash", base, "", errActingHashRequired},
			{"blank hash", base, "  ", errActingHashRequired},
			{"different hash", base, strings.Repeat("0", 64), errActingPlanChanged},
			{"stored plan edited, hash stale", tampered, good, errActingPlanChanged},
			{"stored plan edited and rehashed", rehashed, good, errActingPlanChanged},
			{"type differs from plan", wrongType, good, errActingPlanChanged},
			{"expired proposal", expired, good, errActingExpired},
			{"plan past freshness window", staleBase, planHashOf(t, staleBase), errActingPlanStale},
			{"params not a plan", PendingAction{ActionType: ty, Params: json.RawMessage(`{"x":1}`), CreatedAt: base.CreatedAt}, good, errActingParams},
		}
		for _, c := range cases {
			_, err := checkActingPlan(c.a, c.presented, now, cryptoact.DefaultFreshness)
			if !errors.Is(err, c.want) {
				t.Errorf("%s/%s: got %v, want %v", ty, c.name, err, c.want)
			}
		}
	}
}

func otherType(t string) string {
	if t == ActionKeyEnableRotation {
		return ActionDefaultEncryptionSet
	}
	return ActionKeyEnableRotation
}

func TestValidateActingProposal(t *testing.T) {
	reg := actingRegistry(t)
	now := time.Now()
	good, _ := BuildActingProposalParams(actingPlan(ActionKeyEnableRotation, "k", now))
	p, _ := parseActingParams(good)
	p.PlanHash = strings.Repeat("a", 64)
	badHash, _ := json.Marshal(p)
	multi := actingPlan(ActionKeyEnableRotation, "k", now)
	multi.Steps[0].Target = "k2"
	noUndo := actingPlan(ActionKeyEnableRotation, "k", now)
	noUndo.Undo = nil
	classC := actingPlan(ActionKeyEnableRotation, "k", now)
	classC.Class = cryptoact.ClassC
	if _, err := BuildActingProposalParams(multi); !errors.Is(err, cryptoact.ErrInvalidPlan) {
		t.Errorf("multi-resource plan: %v", err)
	}
	if _, err := BuildActingProposalParams(noUndo); !errors.Is(err, cryptoact.ErrInvalidPlan) {
		t.Errorf("plan without undo: %v", err)
	}
	if _, err := BuildActingProposalParams(classC); !errors.Is(err, cryptoact.ErrIrreversible) {
		t.Errorf("class C: %v", err)
	}
	cases := []struct {
		name   string
		typ    string
		params json.RawMessage
		reg    *cryptoact.Registry
		ok     bool
	}{
		{"valid", ActionKeyEnableRotation, good, reg, true},
		{"plan names another type", ActionDefaultEncryptionSet, good, reg, false},
		{"rotate_now not in 1.8", "crypto.key.rotate_now", good, reg, false},
		{"hash differs from plan", ActionKeyEnableRotation, badHash, reg, false},
		{"unknown field", ActionKeyEnableRotation, json.RawMessage(`{"plan":{},"plan_hash":"x","extra":1}`), reg, false},
		{"type not registered", ActionKeyEnableRotation, good, cryptoact.NewRegistry(), false},
		{"no registry", ActionKeyEnableRotation, good, nil, false},
	}
	for _, c := range cases {
		if err := ValidateActingProposal(c.reg, c.typ, c.params); (err == nil) != c.ok {
			t.Errorf("%s: err=%v", c.name, err)
		}
	}
}

func TestActingProposalTTL(t *testing.T) {
	cases := []struct {
		env  string
		want time.Duration
	}{
		{"", 24 * time.Hour}, {"2", 2 * time.Hour}, {"0.5", 30 * time.Minute},
		{"abc", 24 * time.Hour}, {"-1", 24 * time.Hour}, {"0", 24 * time.Hour},
	}
	for _, c := range cases {
		t.Setenv(actingProposalTTLEnv, c.env)
		if got := actingProposalTTL(); got != c.want {
			t.Errorf("env %q: %s, want %s", c.env, got, c.want)
		}
	}
	t.Setenv(actingProposalTTLEnv, "")
	if got := actingTTLFor(ActionKeyEnableRotation, 72*time.Hour); got != 24*time.Hour {
		t.Errorf("acting type under the 72h global: %s", got)
	}
	if got := actingTTLFor("revoke", 72*time.Hour); got != 72*time.Hour {
		t.Errorf("other types keep the global TTL: %s", got)
	}
	if got := actingTTLFor(ActionKeyEnableRotation, 6*time.Hour); got != 6*time.Hour {
		t.Errorf("a shorter global TTL still wins: %s", got)
	}
}

func TestBreakGlassRefusesActingTypes(t *testing.T) {
	for _, ty := range []string{ActionKeyEnableRotation, ActionDefaultEncryptionSet, "crypto.key.rotate_now", "access.credential.retire", "crypto.future.thing"} {
		if breakGlassActingRefusal(ty) == "" {
			t.Errorf("break-glass does not refuse %s", ty)
		}
	}
	for _, ty := range []string{"revoke", "bulk_revoke", "policy.loosen", "exception.create"} {
		if breakGlassActingRefusal(ty) != "" {
			t.Errorf("break-glass refuses %s", ty)
		}
	}
}

// TestEveryDispatchCallerIsGuarded lists every caller of dispatchPendingAction.
// A new caller fails this test until it is added here with its acting guard.
func TestEveryDispatchCallerIsGuarded(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	var callers []string
	src := map[string]string{}
	for _, e := range entries {
		n := e.Name()
		if !strings.HasSuffix(n, ".go") || strings.HasSuffix(n, "_test.go") {
			continue
		}
		b, _ := os.ReadFile(n)
		s := string(b)
		for _, line := range strings.Split(s, "\n") {
			l := strings.TrimSpace(line)
			if strings.Contains(l, "dispatchPendingAction(") && !strings.HasPrefix(l, "//") && !strings.HasPrefix(l, "func dispatchPendingAction(") {
				callers = append(callers, n)
				src[n] = s
				break
			}
		}
	}
	sort.Strings(callers)
	want := []string{"breakglass_login.go", "handlers_pending_actions.go"}
	if strings.Join(callers, ",") != strings.Join(want, ",") {
		t.Fatalf("callers of dispatchPendingAction changed: %v, want %v; give the new caller an acting guard and list it here", callers, want)
	}
	guards := map[string]string{
		"breakglass_login.go":         "breakGlassActingRefusal(",
		"handlers_pending_actions.go": "checkActingApproval(",
	}
	var missing []string
	for f, g := range guards {
		if !strings.Contains(src[f], g) {
			missing = append(missing, f+" needs "+g)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Fatalf("acting guard missing: %s", strings.Join(missing, "; "))
	}
}

func TestActingQuorumDefaultsAndPolicy(t *testing.T) {
	t.Setenv(approvalQuorumPolicyEnv, "")
	for _, ty := range bothTypes {
		if n, m := quorumFor(ty); n != 1 || m != 1 {
			t.Errorf("%s default %d/%d, want one approver", ty, n, m)
		}
	}
	t.Setenv(approvalQuorumPolicyEnv, "crypto.key.enable_rotation=2/3,revoke=2/3")
	if n, m := quorumFor(ActionKeyEnableRotation); n != 2 || m != 3 {
		t.Errorf("override: %d/%d", n, m)
	}
	if n, m := quorumFor(ActionDefaultEncryptionSet); n != 1 || m != 1 {
		t.Errorf("unlisted acting type: %d/%d", n, m)
	}
	cases := []struct {
		policy string
		ok     bool
	}{
		{"", true},
		{"revoke=2/3", true},
		{"crypto.key.enable_rotation=2/3,crypto.default_encryption.set=2/2", true},
		{"crypto.key.enable_rotation=0/3", false},
		{"crypto.key.enable_rotation=4/3", false},
		{"crypto.key.enable_rotation", false},
		{"crypto.key.enable_rotaton=2/3", false}, // typo would leave the real type at 1-of-1
		{"crypto.key.rotate_now=2/3", false},     // not in 1.8
		{"access.credential.retire=2/3", true},   // the 1.9 types may carry a per-class quorum
		{"access.credential.rotate=2/3,access.stepdown.apply=2/3", true},
		{"access.credential.delete=2/3", false},
	}
	for _, c := range cases {
		t.Setenv(approvalQuorumPolicyEnv, c.policy)
		if err := ValidateActingQuorumPolicyFromEnv(); (err == nil) != c.ok {
			t.Errorf("policy %q: err=%v", c.policy, err)
		}
	}
	t.Setenv(approvalQuorumPolicyEnv, "crypto.key.rotate_now=2/3")
	if err := ValidateActingQuorumPolicyFromEnv(); err == nil || !strings.Contains(err.Error(), "crypto.key.rotate_now") {
		t.Errorf("error should name the class: %v", err)
	}
}

func TestExecutorRefusals(t *testing.T) {
	approver := AuthPrincipal{ID: "appr-a", Role: "pki-admin"}
	for _, ty := range bothTypes {
		q, rdb := newActingQueue(t)
		exec := q.Executor(ty)
		a := actingAction(t, ty, "key-1", actingSystemProposer, time.Now())
		good := withApprovedPlanHash(context.Background(), planHashOf(t, a))
		cases := []struct {
			name string
			ctx  context.Context
			a    PendingAction
			who  AuthPrincipal
			want error
		}{
			{"no hash in context (break-glass or replay)", context.Background(), a, approver, errActingHashRequired},
			{"wrong hash", withApprovedPlanHash(context.Background(), strings.Repeat("0", 64)), a, approver, errActingPlanChanged},
			{"mcp-agent", good, a, AuthPrincipal{ID: "mcp", Role: RoleMCPAgent}, errActingApproverRole},
			{"viewer", good, a, AuthPrincipal{ID: "v", Role: "pki-viewer"}, errActingApproverRole},
			{"other type", good, func() PendingAction { x := a; x.ActionType = otherType(ty); return x }(), approver, errActingParams},
		}
		for _, c := range cases {
			if _, err := exec(c.ctx, c.a, c.who); !errors.Is(err, c.want) {
				t.Errorf("%s/%s: got %v, want %v", ty, c.name, err, c.want)
			}
		}
		var n int
		_ = rdb.QueryRow(`SELECT COUNT(*) FROM action_runs`).Scan(&n)
		if n != 0 {
			t.Errorf("%s: a refused approval created %d runs", ty, n)
		}
	}
}

func TestExecutorCreatesOneRunAndRefusesSecondOnResource(t *testing.T) {
	for _, ty := range bothTypes {
		q, _ := newActingQueue(t)
		exec := q.Executor(ty)
		approver := AuthPrincipal{ID: "appr-a", Role: "pki-operator"}
		a := actingAction(t, ty, "key-1", actingSystemProposer, time.Now())
		a.Tenant = "acme"
		ctx := withApprovedPlanHash(context.Background(), planHashOf(t, a))
		out, err := exec(ctx, a, approver)
		if err != nil {
			t.Fatalf("%s: %v", ty, err)
		}
		var res map[string]string
		_ = json.Unmarshal(out, &res)
		run, err := q.Runs.Get(context.Background(), "acme", res["run_id"])
		if err != nil || run.State != cryptoact.StateRunning || run.PlanHash != planHashOf(t, a) || run.ApprovalID != a.ID {
			t.Fatalf("%s: run %+v err %v", ty, run, err)
		}
		b := actingAction(t, ty, "key-1", actingSystemProposer, time.Now())
		b.ID, b.Tenant = "pa-other", "acme"
		if _, err := exec(withApprovedPlanHash(context.Background(), planHashOf(t, b)), b, approver); !errors.Is(err, cryptoact.ErrResourceBusy) {
			t.Errorf("%s: second run on one resource: %v", ty, err)
		}
		if strings.Contains(string(out), "rotation") {
			t.Errorf("%s: result leaks plan values: %s", ty, out)
		}
	}
}

func TestServerOptionsRegisterOnlyThe18Types(t *testing.T) {
	q, _ := newActingQueue(t) // registry holds rotate_now too
	cfg := &ServerConfig{}
	for _, o := range q.ServerOptions() {
		o(cfg)
	}
	var got []string
	for ty := range cfg.actionExecutors {
		got = append(got, ty)
	}
	sort.Strings(got)
	want := append([]string{}, actingTypes18...)
	sort.Strings(want)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("registered %v, want %v", got, want)
	}
}

func TestStalePlanStartsNoRun(t *testing.T) {
	q, _ := newActingQueue(t)
	a := actingAction(t, ActionKeyEnableRotation, "key-1", actingSystemProposer, time.Now().Add(-90*time.Minute))
	_, err := q.Executor(ActionKeyEnableRotation)(withApprovedPlanHash(context.Background(), planHashOf(t, a)), a, AuthPrincipal{Role: "pki-admin"})
	if !errors.Is(err, errActingPlanStale) {
		t.Fatalf("got %v", err)
	}
}

// actingEnv is a real queue store, real authenticator and a run store.
type actingEnv struct {
	auth *Authenticator
	st   *dbPendingActionStore
	q    *ActingQueue
	rdb  *sql.DB
	mux  *http.ServeMux
	ds   *approvalDelegationStore
}

func newActingEnv(t *testing.T) actingEnv {
	t.Helper()
	t.Setenv(approvalQuorumPolicyEnv, "")
	t.Setenv("APP_API_KEY_PEPPER", "test-pepper-32chars-minimum!!!!!")
	t.Setenv("APP_API_KEY_AUTH_ENABLED", "true")
	auth := newReportsTestAuth(t)
	st := newTestPendingStore(t)
	q, rdb := newActingQueue(t)
	cfg := &ServerConfig{}
	for _, o := range q.ServerOptions() {
		o(cfg)
	}
	mux := http.NewServeMux()
	registerPendingActionHandlers(mux, auth, &reportCertProvider{}, st, stubAuditProvider{}, cfg.actionExecutors)
	ds := delegationStoreForActions(st)
	registerApprovalDelegationHandlers(mux, auth, ds, stubAuditProvider{})
	return actingEnv{auth, st, q, rdb, mux, ds}
}

func (e actingEnv) propose(t *testing.T, ty, resource, proposer string) PendingAction {
	t.Helper()
	a := actingAction(t, ty, resource, proposer, time.Now())
	created, err := e.st.Create(context.Background(), PendingAction{ActionType: ty, Params: a.Params, ProposedBy: proposer})
	if err != nil {
		t.Fatal(err)
	}
	if created.QuorumN != 1 || created.QuorumM != 1 {
		t.Fatalf("%s default quorum %d/%d", ty, created.QuorumN, created.QuorumM)
	}
	return created
}

func (e actingEnv) post(token, path, body string) *httptest.ResponseRecorder {
	var b []byte
	if body != "" {
		b = []byte(body)
	}
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, bearerReq(token, http.MethodPost, path, b))
	return rec
}

func (e actingEnv) runs(t *testing.T) int {
	t.Helper()
	var n int
	if err := e.rdb.QueryRow(`SELECT COUNT(*) FROM action_runs`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestIdentityRefusalsPerType covers self-approval, a second key of the
// proposer, delegation by the proposer and the MCP role for each acting type
// through the real approve route. Every one answers 403 and starts no run.
func TestIdentityRefusalsPerType(t *testing.T) {
	for _, ty := range bothTypes {
		e := newActingEnv(t)
		tokA := mintAdminToken(t, e.auth, "appr-a", "")
		tokA2 := mintAdminToken(t, e.auth, "appr-a-2", "appr-a") // second key minted by the proposer
		tokB := mintAdminToken(t, e.auth, "appr-b", "")
		_, mcp, err := e.auth.CreateAPIKey("mcp-int", "mcp-server", RoleMCPAgent, []string{"*"}, "", "", time.Now())
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		rec := httptest.NewRecorder()
		e.mux.ServeHTTP(rec, bearerReq(tokA, http.MethodPut, "/api/v1/approvals/delegation", []byte(delegBody("appr-b", now.Add(-time.Minute), now.Add(time.Hour)))))
		if rec.Code != http.StatusOK {
			t.Fatalf("delegation: %d %s", rec.Code, rec.Body.String())
		}
		a := e.propose(t, ty, "key-1", "appr-a")
		path := "/api/v1/pending-actions/" + a.ID + "/approve"
		cases := []struct{ name, tok, body string }{
			{"self approval", tokA, ""},
			{"second key of the proposer", tokA2, ""},
			{"delegate acting for the proposer", tokB, `{"on_behalf_of":"appr-a"}`},
			{"mcp-agent", mcp, ""},
		}
		for _, c := range cases {
			if rec := e.post(c.tok, path, c.body); rec.Code != http.StatusForbidden {
				t.Errorf("%s/%s: %d %s", ty, c.name, rec.Code, rec.Body.String())
			}
		}
		if g, _, _ := e.st.Get(context.Background(), a.ID); g.Status != "pending" || e.runs(t) != 0 {
			t.Errorf("%s: row %s, runs %d", ty, g.Status, e.runs(t))
		}
	}
}

// TestApproveWithoutHashFailsClosed: until the handler passes the hash a
// different approver's request reaches the executor and is refused there; the
// row ends failed and no run exists.
func TestApproveWithoutHashFailsClosed(t *testing.T) {
	for _, ty := range bothTypes {
		e := newActingEnv(t)
		a := e.propose(t, ty, "key-1", "appr-a")
		tokB := mintAdminToken(t, e.auth, "appr-b", "")
		if rec := e.post(tokB, "/api/v1/pending-actions/"+a.ID+"/approve", ""); rec.Code == http.StatusOK {
			t.Fatalf("%s: approved with no plan hash: %s", ty, rec.Body.String())
		}
		if e.runs(t) != 0 {
			t.Fatalf("%s: run created without a plan hash", ty)
		}
	}
}

type fakeUsers struct{ users []UserRecord }

func (f *fakeUsers) ListUsers(context.Context) ([]UserRecord, error) { return f.users, nil }
func (f *fakeUsers) InviteUser(context.Context, string, string) (UserRecord, error) {
	return UserRecord{}, nil
}
func (f *fakeUsers) UpdateUser(context.Context, string, string, string) (UserRecord, error) {
	return UserRecord{}, nil
}
func (f *fakeUsers) DeactivateUser(context.Context, string) error { return nil }

func actingPrincipalFor(t *testing.T, auth *Authenticator, token string) AuthPrincipal {
	t.Helper()
	pd, err := auth.AuthenticatePrincipalDetails(bearerReq(token, http.MethodPost, "/", nil), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return pd
}

func TestCheckActingApprovalOutcomes(t *testing.T) {
	for _, ty := range bothTypes {
		e := newActingEnv(t)
		pdA := actingPrincipalFor(t, e.auth, mintAdminToken(t, e.auth, "appr-a", ""))
		pdB := actingPrincipalFor(t, e.auth, mintAdminToken(t, e.auth, "appr-b", ""))
		_, mcpTok, _ := e.auth.CreateAPIKey("mcp-int", "mcp-server", RoleMCPAgent, []string{"*"}, "", "", time.Now())
		pdMCP := actingPrincipalFor(t, e.auth, mcpTok)
		soleHuman := &fakeUsers{users: []UserRecord{{ID: "appr-a", Role: "pki-admin", Status: "active"}}}
		twoHumans := &fakeUsers{users: []UserRecord{{ID: "appr-a", Role: "pki-admin", Status: "active"}, {ID: "appr-b", Role: "pki-admin", Status: "active"}}}
		onlyViewer := &fakeUsers{users: []UserRecord{{ID: "appr-a", Role: "pki-admin", Status: "active"}, {ID: "v", Role: "pki-viewer", Status: "active"}, {ID: "gone", Role: "pki-admin", Status: "disabled"}}}
		now := time.Now()
		own := actingAction(t, ty, "key-1", "appr-a", now)
		own.Tenant = DefaultTenant
		sys := actingAction(t, ty, "key-2", actingSystemProposer, now)
		stale := actingAction(t, ty, "key-3", actingSystemProposer, now.Add(-2*time.Hour))
		cases := []struct {
			name   string
			users  UserProvider
			a      PendingAction
			pd     AuthPrincipal
			hash   string
			status int
			code   string
			msg    string
		}{
			{"sole human approving their own proposal", soleHuman, own, pdA, planHashOf(t, own), 403, "no_second_approver", "no other approver"},
			{"proposer with only a viewer and a disabled admin besides", onlyViewer, own, pdA, planHashOf(t, own), 403, "no_second_approver", "no other approver"},
			{"proposer when a second approver exists", twoHumans, own, pdA, planHashOf(t, own), 403, "self_approval", "own action"},
			{"mcp-agent", twoHumans, own, pdMCP, planHashOf(t, own), 403, "approver_role", "cannot approve"},
			{"missing hash", twoHumans, own, pdB, "", 400, "plan_hash_required", "plan hash"},
			{"different hash", twoHumans, own, pdB, strings.Repeat("0", 64), 409, "plan_changed", "plan changed"},
			{"stale plan", twoHumans, stale, pdB, planHashOf(t, stale), 409, "plan_stale", "older than"},
			{"sole human approves the system's proposal", soleHuman, sys, pdA, planHashOf(t, sys), 0, "", ""},
			{"second approver with the hash", twoHumans, own, pdB, planHashOf(t, own), 0, "", ""},
			{"unreadable directory still refuses self approval", nil, own, pdA, planHashOf(t, own), 403, "self_approval", "own action"},
		}
		for _, c := range cases {
			r := checkActingApproval(context.Background(), e.auth, c.users, nil, c.a, c.pd, c.hash, now)
			switch {
			case c.status == 0 && r != nil:
				t.Errorf("%s/%s: refused: %+v", ty, c.name, *r)
			case c.status != 0 && (r == nil || r.Status != c.status || r.Code != c.code || !strings.Contains(r.Message, c.msg)):
				t.Errorf("%s/%s: got %+v, want %d %s %q", ty, c.name, r, c.status, c.code, c.msg)
			}
		}
		// expired
		old := own
		old.CreatedAt = now.Add(-25 * time.Hour).UTC().Format(time.RFC3339)
		if r := checkActingApproval(context.Background(), e.auth, twoHumans, nil, old, pdB, planHashOf(t, old), now); r == nil || r.Code != "proposal_expired" || r.Status != 409 {
			t.Errorf("%s: expired: %+v", ty, r)
		}
		// other types untouched, unlisted acting types refused
		if r := checkActingApproval(context.Background(), e.auth, twoHumans, nil, PendingAction{ActionType: "revoke", ProposedBy: "appr-a"}, pdA, "", now); r != nil {
			t.Errorf("revoke touched: %+v", r)
		}
		rn := own
		rn.ActionType = "crypto.key.rotate_now"
		if r := checkActingApproval(context.Background(), e.auth, twoHumans, nil, rn, pdB, "x", now); r == nil || r.Code != "unsupported_action" {
			t.Errorf("rotate_now: %+v", r)
		}
	}
}

// TestTwentyConcurrentApprovalsOneRun follows the approve handler's order for
// 20 approvers of one proposal: pre-check, queue claim, executor.
func TestTwentyConcurrentApprovalsOneRun(t *testing.T) {
	for _, ty := range bothTypes {
		e := newActingEnv(t)
		e.st.db.SetMaxOpenConns(1)
		a := e.propose(t, ty, "key-1", actingSystemProposer)
		hash := planHashOf(t, a)
		exec := e.q.Executor(ty)
		var wg sync.WaitGroup
		var won, lost, refused atomic.Int32
		for i := 0; i < 20; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				pd := AuthPrincipal{ID: "appr", Role: "pki-admin"}
				if r := checkActingApproval(context.Background(), e.auth, nil, nil, a, pd, hash, time.Now()); r != nil {
					refused.Add(1)
					return
				}
				if err := e.st.Decide(context.Background(), a.ID, statusExecuting, pd.ID, nil); err != nil {
					lost.Add(1)
					return
				}
				if _, err := exec(withApprovedPlanHash(context.Background(), hash), a, pd); err != nil {
					t.Errorf("winner failed: %v", err)
					return
				}
				won.Add(1)
			}()
		}
		wg.Wait()
		if won.Load() != 1 || lost.Load() != 19 || refused.Load() != 0 || e.runs(t) != 1 {
			t.Fatalf("%s: won=%d lost=%d refused=%d runs=%d", ty, won.Load(), lost.Load(), refused.Load(), e.runs(t))
		}
	}
}
