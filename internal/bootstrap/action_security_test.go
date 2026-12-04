// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

// W46-14 (D-381): the adversarial suite for acting. Every test is named
// TestSecurity* so `go test -run TestSecurity` selects it, and every helper is
// prefixed sec. The suite goes through the real routes (proposals, the
// pending-actions queue, the run API) with the real stores; the provider
// executors are scripted fakes because the point here is what the hub lets
// through, not what a provider answers.

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"kryptkeeper/internal/cryptoact"
)

// secMarker is planted in the write credential. It must appear nowhere but
// the credential store and the one in-memory call that uses it.
const secMarker = actionLeakMarker

// secWriteAction is an Action that behaves like a provider executor: Plan and
// Verify use only the read side, Execute and Undo resolve the write
// credential per call (as the cmd factories do) and count what they did.
type secWriteAction struct {
	typ  string
	wc   *ActionWriteCredentials
	mu   sync.Mutex
	exec int // forward writes that went through
	undo int
	// failAt makes the nth forward write return an error carrying the
	// credential (a provider body that echoes it). Zero means never.
	failAt int
	// planErr, when set, is what Plan returns.
	planErr error
	// applied counts forward writes in effect; Undo refuses when none is, as
	// a real executor's precondition read does.
	applied int
	// onExec runs before each forward write (after the credential resolved).
	onExec func(n int)
	// readsWithWrite counts write-credential resolutions made from Plan or Verify.
	readsWithWrite atomic.Int32
	resolveErr     atomic.Value // last error from ResolveWriteCredential
}

func (a *secWriteAction) Type() string           { return a.typ }
func (a *secWriteAction) Class() cryptoact.Class { return cryptoact.ClassA }

// Plan is a three-step plan with one undo step, so a run can be stopped
// between two steps.
func (a *secWriteAction) Plan(_ context.Context, req cryptoact.PlanRequest) (cryptoact.Plan, error) {
	if a.planErr != nil {
		return cryptoact.Plan{}, a.planErr
	}
	p := apPlan(a.typ, req.SourceID, req.ResourceID)
	step := func(n int, call string) cryptoact.PlannedStep {
		return cryptoact.PlannedStep{N: n, Call: call, Target: req.ResourceID,
			Precondition: map[string]string{"state": "off"}, Expect: map[string]string{"state": "on"}}
	}
	p.Steps = []cryptoact.PlannedStep{step(1, "ApplyA"), step(2, "ApplyB"), step(3, "ApplyC")}
	p.Undo = []cryptoact.PlannedStep{step(1, "Restore")}
	return p, nil
}

func (a *secWriteAction) Verify(context.Context, cryptoact.Plan) (cryptoact.VerifyResult, error) {
	return cryptoact.VerifyResult{OK: true}, nil
}

func (a *secWriteAction) resolve(ctx context.Context, in cryptoact.StepInput) (WriteCredential, error) {
	cred, err := a.wc.ResolveWriteCredential(ctx, in.Tenant, in.Plan.Resource.SourceID)
	if err != nil {
		a.resolveErr.Store(err.Error())
	}
	return cred, err
}

func (a *secWriteAction) Execute(ctx context.Context, in cryptoact.StepInput) error {
	cred, err := a.resolve(ctx, in)
	if err != nil {
		return err
	}
	defer cred.Zero()
	a.mu.Lock()
	a.exec++
	n := a.exec
	fail := a.failAt == n
	if !fail {
		a.applied++
	}
	a.mu.Unlock()
	if a.onExec != nil {
		a.onExec(n)
	}
	if fail {
		return errors.New("provider rejected the call; request signed with " + string(cred.Bytes()))
	}
	return nil
}

func (a *secWriteAction) Undo(ctx context.Context, in cryptoact.StepInput) error {
	cred, err := a.resolve(ctx, in)
	if err != nil {
		return err
	}
	defer cred.Zero()
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.applied == 0 {
		return fmt.Errorf("%w: nothing to undo", cryptoact.ErrPrecondition)
	}
	a.applied = 0
	a.undo++
	return nil
}

func (a *secWriteAction) counts() (exec, undo int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.exec, a.undo
}

// secEnv is the proposal harness plus the real approve route, the real run
// store and a worker, all over one hub database per tenant model.
type secEnv struct {
	*apEnv
	runs    *cryptoact.Store
	queue   *ActingQueue
	rot     *secWriteAction
	enc     *secWriteAction
	second  string // acme pki-admin, a second approver
	third   string // acme pki-admin, a third
	globex2 string // globex pki-admin, a second one
	log     *bytes.Buffer
	mu      sync.Mutex
	bodies  []string
}

// newSecEnv builds the harness; limits overrides the D-384 settings by key.
func newSecEnv(t *testing.T, limits map[string]string) *secEnv {
	t.Helper()
	e := &secEnv{apEnv: newAPEnv(t), log: &bytes.Buffer{}}
	cfg0 := &memActionConfig{m: limits}
	e.db.SetMaxOpenConns(1)
	e.pend.db.SetMaxOpenConns(1)
	e.turnOn(t)

	// Replace the registry's scripted planners with executors that touch the
	// write credential, so a run exercises the resolver and its gate.
	e.reg = cryptoact.NewRegistry()
	e.rot = &secWriteAction{typ: ActionKeyEnableRotation, wc: e.wc}
	e.enc = &secWriteAction{typ: ActionDefaultEncryptionSet, wc: e.wc}
	for _, a := range []cryptoact.Action{e.rot, e.enc} {
		if err := e.reg.Register(a); err != nil {
			t.Fatal(err)
		}
	}
	e.runs = cryptoact.NewStore(e.db, false)
	e.queue = &ActingQueue{Registry: e.reg, Runs: e.runs, Settings: e.store, Config: cfg0}

	e.mux = http.NewServeMux()
	RegisterActionProposalRoutes(e.mux, &ActionProposalDeps{
		Auth: e.auth, Audit: e.audit, Registry: e.reg, Settings: e.store, Pending: e.pend, Inventory: e.inv,
		Creds: e.wc, Probe: e.probe, Config: cfg0,
	})
	cfg := &ServerConfig{}
	for _, o := range e.queue.ServerOptions() {
		o(cfg)
	}
	registerPendingActionHandlersActing(e.mux, e.auth, &reportCertProvider{}, e.pend, e.audit, cfg.actionExecutors, e.reg)
	(&ActionRunsAPI{Auth: e.auth, Runs: e.runs, Registry: e.reg, Pending: e.pend, Audit: e.audit, Gate: e.store.Gate}).Register(e.mux)

	mint := func(id, role, tenant string) string {
		_, tok, err := e.auth.CreateAPIKey(id+"-key", id, role, []string{"*"}, "", tenant, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	e.second = mint("acme-admin-2", "pki-admin", "acme")
	e.third = mint("acme-admin-3", "pki-admin", "acme")
	e.globex2 = mint("globex-admin-2", "pki-admin", "globex")

	// Capture every log line, unredacted, for the leak sweep.
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&secSyncWriter{w: e.log, mu: &e.mu}, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	t.Setenv(ActionsDisabledEnv, "")
	t.Cleanup(e.sweepAtEnd(t))
	return e
}

type secSyncWriter struct {
	w  *bytes.Buffer
	mu *sync.Mutex
}

func (s *secSyncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}

// call is do() that also keeps every response body for the leak sweep.
func (e *secEnv) call(token, tenant, method, path string, body any) *httptest.ResponseRecorder {
	rec := e.do(token, tenant, method, path, body)
	e.mu.Lock()
	e.bodies = append(e.bodies, rec.Body.String())
	e.mu.Unlock()
	return rec
}

// raw posts an exact body string.
func (e *secEnv) raw(token, tenant, path, body string) *httptest.ResponseRecorder {
	return e.rawM(http.MethodPost, token, tenant, path, body)
}

func (e *secEnv) rawM(method, token, tenant, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Tenant", tenant)
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, req)
	e.mu.Lock()
	e.bodies = append(e.bodies, rec.Body.String())
	e.mu.Unlock()
	return rec
}

// proposeAs files a proposal through the real route and returns its id and
// plan hash. It fails the test unless the answer is 201.
func (e *secEnv) proposeAs(t *testing.T, token, tenant, asset, typ string) (id, hash string) {
	t.Helper()
	rec := e.call(token, tenant, http.MethodPost, "/api/v1/actions/proposals", map[string]string{"asset_id": e.ids[asset], "action_type": typ})
	if rec.Code != http.StatusCreated {
		t.Fatalf("propose %s/%s: %d %s", asset, typ, rec.Code, rec.Body.String())
	}
	var res ActionProposalResult
	apData(t, rec, &res)
	return res.ID, res.PlanView.PlanHash
}

func (e *secEnv) approve(token, tenant, id, hash string) *httptest.ResponseRecorder {
	return e.call(token, tenant, http.MethodPost, "/api/v1/pending-actions/"+id+"/approve", map[string]string{"plan_hash": hash})
}

func (e *secEnv) runCount(t *testing.T) int {
	t.Helper()
	var n int
	if err := e.db.QueryRow(`SELECT COUNT(*) FROM action_runs`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (e *secEnv) pendingStatus(t *testing.T, id string) string {
	t.Helper()
	a, ok, err := e.pend.Get(context.Background(), id)
	if err != nil || !ok {
		t.Fatalf("pending %s: %v ok=%v", id, err, ok)
	}
	return a.Status
}

// worker drives one run to a terminal state with the hub's real kill switch.
func (e *secEnv) worker() *cryptoact.Worker {
	return &cryptoact.Worker{Store: e.runs, Registry: e.reg, Killed: ActionsKilled}
}

// driveAll drives every active run to a terminal state.
func (e *secEnv) driveAll(t *testing.T) []cryptoact.Run {
	t.Helper()
	refs, err := e.runs.ListActive(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	var out []cryptoact.Run
	for _, ref := range refs {
		r, err := e.worker().Run(context.Background(), ref.Tenant, ref.ID, ref.PlanHash)
		if err != nil {
			t.Fatalf("drive %s: %v", ref.ID, err)
		}
		out = append(out, r)
	}
	return out
}

// secDump renders every table of db as text, for a marker sweep.
func secDump(t *testing.T, db *sql.DB) string {
	t.Helper()
	var sb strings.Builder
	rows, err := db.Query(`SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'`)
	if err != nil {
		return "" // a database a test closed on purpose holds nothing to sweep
	}
	var tables []string
	for rows.Next() {
		var n string
		_ = rows.Scan(&n)
		tables = append(tables, n)
	}
	_ = rows.Close()
	for _, tb := range tables {
		r, err := db.Query(`SELECT * FROM "` + tb + `"`)
		if err != nil {
			continue
		}
		cols, _ := r.Columns()
		for r.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := r.Scan(ptrs...); err != nil {
				continue
			}
			sb.WriteString(tb + ":")
			for i, v := range vals {
				switch x := v.(type) {
				case []byte:
					fmt.Fprintf(&sb, " %s=%s", cols[i], x)
				default:
					fmt.Fprintf(&sb, " %s=%v", cols[i], x)
				}
			}
			sb.WriteString("\n")
		}
		_ = r.Close()
	}
	return sb.String()
}

// sweep fails when marker appears in any table of either database, any audit
// entry, the captured log or any recorded response body. The credential table
// itself is the one place the marker may live, and the fake store keeps it in
// memory, so no database table is exempt.
func (e *secEnv) sweep(t *testing.T, markers ...string) {
	t.Helper()
	for _, l := range e.leaks(t, markers...) {
		t.Error(l)
	}
}

// leaks is sweep's finder, so a control test can prove the sweep sees a plant.
func (e *secEnv) leaks(t *testing.T, markers ...string) []string {
	t.Helper()
	var found []string
	if len(markers) == 0 {
		markers = []string{secMarker}
	}
	var hay []string
	hay = append(hay, "hub database:\n"+secDump(t, e.db), "pending database:\n"+secDump(t, e.pend.db))
	e.audit.mu.Lock()
	for _, en := range e.audit.entries {
		b, _ := json.Marshal(en)
		hay = append(hay, "audit: "+string(b))
	}
	e.audit.mu.Unlock()
	e.mu.Lock()
	hay = append(hay, "log:\n"+e.log.String())
	hay = append(hay, e.bodies...)
	e.mu.Unlock()
	for _, m := range markers {
		for _, h := range hay {
			if i := strings.Index(h, m); i >= 0 {
				lo := max(0, i-80)
				found = append(found, fmt.Sprintf("planted marker %q leaked: ...%s...", m, h[lo:min(len(h), i+len(m)+40)]))
			}
		}
	}
	return found
}

// TestSecuritySweepSeesAPlant is the control for every leak sweep: a marker
// planted in each place the sweep claims to cover is found.
func TestSecuritySweepSeesAPlant(t *testing.T) {
	e := newSecEnv(t, nil)
	if got := e.leaks(t); len(got) != 0 {
		t.Fatalf("clean env reports leaks: %v", got)
	}
	plants := []func(){
		func() { _, _ = e.db.Exec(`UPDATE crypto_sources SET name = ? WHERE id = 'src-a'`, "n-"+secMarker) },
		func() { e.audit.entries = append(e.audit.entries, AuditEntry{ChangeSummary: secMarker}) },
		func() { slog.Warn("x " + secMarker) },
		func() { e.bodies = append(e.bodies, secMarker) },
	}
	for i, plant := range plants {
		plant()
		if got := e.leaks(t); len(got) == 0 {
			t.Errorf("plant %d not found", i)
		}
		e.audit.entries, e.bodies = nil, nil
		e.log.Reset()
		_, _ = e.db.Exec(`UPDATE crypto_sources SET name = 'src-a' WHERE id = 'src-a'`)
	}
}

// sweepAtEnd is the cleanup that sweeps for the planted write credential after
// every test that uses the harness, whatever the test did.
func (e *secEnv) sweepAtEnd(t *testing.T) func() {
	return func() {
		if t.Failed() {
			return
		}
		e.sweep(t)
	}
}

// ---- rule 6 and 7 at approve time ----

// TestSecurityApproveRefusedWhenActingIsOff: a proposal filed while acting was
// on is approved after the tenant switch, the source switch, the write
// credential or the kill switch went away. Every one is refused at approve
// (design rule 6: checked at approve time), no run is created and no write
// call is made.
func TestSecurityApproveRefusedWhenActingIsOff(t *testing.T) {
	e := newSecEnv(t, nil)
	ctx := context.Background()
	restore := func() {
		must := func(err error) {
			if err != nil {
				t.Fatal(err)
			}
		}
		_ = os.Unsetenv(ActionsDisabledEnv)
		must(e.store.SetTenantEnabled(ctx, "acme", true, "alice", "appr-1"))
		must(e.wc.Attach(ctx, "acme", "src-a", "write-a"))
		must(e.store.SetSourceEnabled(ctx, "acme", "src-a", true))
	}
	cases := []struct {
		name  string
		asset string
		off   func()
	}{
		{"tenant switch off", "key-off", func() { _ = e.store.SetTenantEnabled(ctx, "acme", false, "alice", "") }},
		{"source switch off", "logs-bucket", func() { _ = e.store.SetSourceEnabled(ctx, "acme", "src-a", false) }},
		{"write credential detached", "bkt-0", func() { _ = e.wc.Detach(ctx, "acme", "src-a") }},
		{"kill switch", "bkt-1", func() { _ = os.Setenv(ActionsDisabledEnv, "1") }},
	}
	for _, c := range cases {
		typ := ActionKeyEnableRotation
		if c.asset != "key-off" {
			typ = ActionDefaultEncryptionSet
		}
		id, hash := e.proposeAs(t, e.admin, "acme", c.asset, typ)
		c.off()
		rec := e.approve(e.second, "acme", id, hash)
		if rec.Code < 400 {
			t.Errorf("%s: approve answered %d %s", c.name, rec.Code, rec.Body.String())
		}
		if n := e.runCount(t); n != 0 {
			t.Errorf("%s: %d runs created", c.name, n)
		}
		if st := e.pendingStatus(t, id); st != "failed" {
			t.Errorf("%s: proposal is %s, want failed (refused at execution)", c.name, st)
		}
		restore()
	}
	if ex, un := e.rot.counts(); ex+un != 0 {
		t.Errorf("rotation executor wrote %d/%d times", ex, un)
	}
	if ex, un := e.enc.counts(); ex+un != 0 {
		t.Errorf("encryption executor wrote %d/%d times", ex, un)
	}

	// Approved while on, switched off before the worker's first step: the
	// forward step is refused at the credential resolver. Nothing is written
	// forward and nothing is left changed.
	id, hash := e.proposeAs(t, e.admin, "acme", "bkt-2", ActionDefaultEncryptionSet)
	if rec := e.approve(e.second, "acme", id, hash); rec.Code != http.StatusAccepted {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body.String())
	}
	_ = e.store.SetSourceEnabled(ctx, "acme", "src-a", false)
	final := e.driveAll(t)
	if len(final) != 1 {
		t.Fatalf("driven %d runs", len(final))
	}
	if ex, _ := e.enc.counts(); ex != 0 || e.enc.applied != 0 {
		t.Errorf("a forward write happened with the source switched off: exec %d applied %d", ex, e.enc.applied)
	}
	t.Logf("source switched off before the first step: run ends %s (%s)", final[0].State, final[0].ErrorClass)
	if final[0].State == cryptoact.StateDone {
		t.Errorf("a run completed with its source switched off")
	}
	restore()

	// Kill switch set between approve and the worker: stops before step 1,
	// writes nothing forward, runs no undo (nothing was changed).
	id, hash = e.proposeAs(t, e.admin, "acme", "bkt-3", ActionDefaultEncryptionSet)
	if rec := e.approve(e.second, "acme", id, hash); rec.Code != http.StatusAccepted {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body.String())
	}
	_ = os.Setenv(ActionsDisabledEnv, "1")
	final = e.driveAll(t)
	if len(final) != 1 || final[0].State != cryptoact.StateRolledBack || final[0].ErrorClass != cryptoact.ClassKillSwitch {
		t.Fatalf("kill switch before the first step: %+v", final)
	}
	if ex, un := e.enc.counts(); ex != 0 || un != 0 {
		t.Errorf("kill switch before the first step still wrote %d/%d", ex, un)
	}
}

// TestSecurityDailyRunCapUnderConcurrency: the D-384 cap of 3 runs a day per
// source holds when five open proposals are approved by 20 racing requests.
// Propose checks the cap against runs that exist; only approve creates a run,
// so approve must hold the line too.
func TestSecurityDailyRunCapUnderConcurrency(t *testing.T) {
	e := newSecEnv(t, map[string]string{configKeyActionMaxOpen: "10"})

	// One resource, 20 concurrent proposals: one proposal, 19 caps.
	var wg sync.WaitGroup
	var created, capped atomic.Int32
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			switch rec := e.propose("key-off", ActionKeyEnableRotation); rec.Code {
			case http.StatusCreated:
				created.Add(1)
			case http.StatusTooManyRequests:
				capped.Add(1)
			default:
				t.Errorf("propose: %d %s", rec.Code, rec.Body.String())
			}
		}()
	}
	wg.Wait()
	if created.Load() != 1 || capped.Load() != 19 {
		t.Fatalf("20 proposals of one resource: %d created, %d capped", created.Load(), capped.Load())
	}

	type pr struct{ id, hash string }
	var props []pr
	list := e.pending(t)
	var rotID string
	for _, p := range list {
		rotID = p.ID
	}
	ap, _ := parseActingParams(e.pending(t)[0].Params)
	props = append(props, pr{rotID, ap.PlanHash})
	for _, a := range []string{"logs-bucket", "bkt-0", "bkt-1", "bkt-2"} {
		id, h := e.proposeAs(t, e.admin, "acme", a, ActionDefaultEncryptionSet)
		props = append(props, pr{id, h})
	}
	var won atomic.Int32
	for _, p := range props {
		for k := 0; k < 4; k++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				tok := e.second
				if k%2 == 1 {
					tok = e.third
				}
				if rec := e.approve(tok, "acme", p.id, p.hash); rec.Code == http.StatusAccepted {
					won.Add(1)
				}
			}()
		}
	}
	wg.Wait()
	if n := e.runCount(t); n != ActionDefaultMaxRunsPerDay || int(won.Load()) != ActionDefaultMaxRunsPerDay {
		t.Fatalf("5 proposals approved by 20 requests: %d runs, %d accepted; the cap is %d", n, won.Load(), ActionDefaultMaxRunsPerDay)
	}
	failed := 0
	for _, p := range props {
		if e.pendingStatus(t, p.id) == "failed" {
			failed++
		}
	}
	if failed != len(props)-ActionDefaultMaxRunsPerDay {
		t.Errorf("%d proposals ended failed, want %d (the ones the cap refused)", failed, len(props)-ActionDefaultMaxRunsPerDay)
	}

	// Runs older than 24 hours do not count: a new window opens.
	old := time.Now().Add(-25 * time.Hour).UTC().Format(cryptoact.TimeFormat)
	if _, err := e.db.Exec(`UPDATE action_runs SET created_at = ?`, old); err != nil {
		t.Fatal(err)
	}
	e.proposeAs(t, e.admin, "acme", "bkt-3", ActionDefaultEncryptionSet)
}

// ---- kill switch mid-run ----

// TestSecurityKillSwitchMidRunStopsForwardAllowsRollback: the switch flips
// after step 1 of 3. Step 2 never starts, the undo runs (rollback may use the
// still-attached credential), the run ends rolled_back. A forward resolve with
// the switch set is refused, a rollback resolve is not, and detaching the
// credential cuts the rollback off too (needs_attention).
func TestSecurityKillSwitchMidRunStopsForwardAllowsRollback(t *testing.T) {
	e := newSecEnv(t, map[string]string{configKeyActionMaxRuns: "10"})
	ctx := context.Background()

	e.rot.onExec = func(n int) {
		if n == 1 {
			_ = os.Setenv(ActionsDisabledEnv, "1")
		}
	}
	id, hash := e.proposeAs(t, e.admin, "acme", "key-off", ActionKeyEnableRotation)
	if rec := e.approve(e.second, "acme", id, hash); rec.Code != http.StatusAccepted {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body.String())
	}
	final := e.driveAll(t)
	if len(final) != 1 || final[0].State != cryptoact.StateRolledBack || final[0].ErrorClass != cryptoact.ClassKillSwitch {
		t.Fatalf("run: %+v", final)
	}
	if ex, un := e.rot.counts(); ex != 1 || un != 1 || e.rot.applied != 0 {
		t.Fatalf("exec %d undo %d applied %d: want 1 forward write, 1 undo, nothing left applied", ex, un, e.rot.applied)
	}
	if v := e.rot.resolveErr.Load(); v != nil {
		t.Errorf("the rollback could not resolve its credential with the switch set: %v", v)
	}
	if _, err := e.wc.ResolveWriteCredential(ctx, "acme", "src-a"); err == nil {
		t.Error("a forward resolve succeeded with the kill switch set")
	}
	if cred, err := e.wc.ResolveWriteCredential(cryptoact.WithRollback(ctx), "acme", "src-a"); err != nil {
		t.Errorf("a rollback resolve was refused with the switch set: %v", err)
	} else {
		cred.Zero()
	}
	_ = os.Unsetenv(ActionsDisabledEnv)

	// The operator cuts the rollback off by detaching the credential: the
	// next forward step cannot resolve it and neither can the undo, so the
	// run ends needs_attention with its change still in place.
	e.rot.mu.Lock()
	e.rot.exec, e.rot.undo, e.rot.applied = 0, 0, 0
	e.rot.mu.Unlock()
	e.rot.onExec = func(n int) {
		if n == 1 {
			_ = e.wc.Detach(ctx, "acme", "src-a")
		}
	}
	id, hash = e.proposeAs(t, e.admin, "acme", "key-off", ActionKeyEnableRotation)
	if rec := e.approve(e.second, "acme", id, hash); rec.Code != http.StatusAccepted {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body.String())
	}
	final = e.driveAll(t)
	if len(final) != 1 || final[0].State != cryptoact.StateNeedsAttention {
		t.Fatalf("detached credential: %+v", final)
	}
	if ex, un := e.rot.counts(); ex != 1 || un != 0 {
		t.Errorf("exec %d undo %d: the detached credential must stop step 2 and the undo", ex, un)
	}
}
