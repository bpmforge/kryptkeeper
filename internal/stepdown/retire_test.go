// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package stepdown

import (
	"context"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"kryptkeeper/internal/cryptoact"
)

// doneRun builds the finished run of a plan as the run store would hold it.
func doneRun(t *testing.T, p cryptoact.Plan, finished time.Time) cryptoact.Run {
	t.Helper()
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return cryptoact.Run{ID: "run-1", Tenant: tTenant, State: cryptoact.StateDone, PlanJSON: b, PlanHash: cryptoact.HashBytes(b),
		CreatedAt: finished.Add(-time.Minute), FinishedAt: &finished}
}

// steppedDown applies a step-down and returns the fixture, its plan and an observer.
func steppedDown(t *testing.T) (*fix, cryptoact.Plan, *Observer, *time.Time) {
	t.Helper()
	f := newFix(t)
	p := f.plan(t)
	if n, err := f.exec(p); err != nil {
		t.Fatalf("step %d: %v", n, err)
	}
	now := tNow
	obs := &Observer{Runs: &fakeRuns{runs: []cryptoact.Run{doneRun(t, p, tNow)}}, Targets: f.targets, Creds: f.creds,
		Version: f.vers, Marks: &fakeMarks{}, Apply: f.act, Audit: f.audit.fn(), Now: func() time.Time { return now }}
	return f, p, obs, &now
}

func stateOf(t *testing.T, o *Observer) HostState {
	t.Helper()
	st, err := o.States(context.Background(), tTenant)
	if err != nil || len(st) != 1 {
		t.Fatalf("states: %v %v", st, err)
	}
	return st[0]
}

func TestObservationFirstUseFailureSwitchesBack(t *testing.T) {
	f, _, obs, now := steppedDown(t)
	if s := stateOf(t, obs); s.State != StateObserving || s.WindowEnds.Sub(s.SwitchedAt) != DefaultObserveWindow {
		t.Fatalf("%+v", s)
	}
	*now = tNow.Add(24 * time.Hour)
	if err := obs.RecordOutcome(context.Background(), tTenant, tTarget, false, *now); err != nil {
		t.Fatal(err)
	}
	if got := f.targets.t[tTarget].CredentialRef; got != tPriv {
		t.Fatalf("reference after a failed first use = %q, want the privileged one", got)
	}
	if s := stateOf(t, obs); s.State != StateSwitchedBack {
		t.Fatalf("%+v", s)
	}
	if !strings.Contains(f.audit.text(), "access.stepdown.switched_back") {
		t.Fatal("switch back not audited")
	}
	// The privileged credential was never touched, so the target works again.
	if m := f.creds.meta[tPriv]; m.BootstrapState != "active" {
		t.Fatalf("%+v", m)
	}
}

func TestObservationFirstUseSuccessVerifiesAndLaterFailureIsIgnored(t *testing.T) {
	f, _, obs, now := steppedDown(t)
	*now = tNow.Add(time.Hour)
	if err := obs.RecordOutcome(context.Background(), tTenant, tTarget, true, *now); err != nil {
		t.Fatal(err)
	}
	if s := stateOf(t, obs); s.State != StateVerified {
		t.Fatalf("%+v", s)
	}
	if err := obs.RecordOutcome(context.Background(), tTenant, tTarget, false, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if f.targets.t[tTarget].CredentialRef == tPriv {
		t.Fatal("only the first use may switch back")
	}
}

// A window with no renewal or deployment does not end observation: the host is
// reported as awaiting its first use, however late that comes.
func TestObservationLateFirstFailureStillSwitchesBack(t *testing.T) {
	f, _, obs, now := steppedDown(t)
	if s := stateOf(t, obs); s.AwaitingFirstUse {
		t.Fatalf("awaiting inside the window: %+v", s)
	}
	*now = tNow.Add(DefaultObserveWindow + 90*24*time.Hour)
	if s := stateOf(t, obs); s.State != StateObserving || !s.AwaitingFirstUse {
		t.Fatalf("%+v", s)
	}
	if err := obs.RecordOutcome(context.Background(), tTenant, tTarget, false, *now); err != nil {
		t.Fatal(err)
	}
	if got := f.targets.t[tTarget].CredentialRef; got != tPriv {
		t.Fatalf("reference after a late failed first use = %q, want the privileged one", got)
	}
	if s := stateOf(t, obs); s.State != StateSwitchedBack || s.AwaitingFirstUse {
		t.Fatalf("%+v", s)
	}
}

func TestObservationLateFirstSuccessVerifiesAndOpensRetire(t *testing.T) {
	f, _, obs, now := steppedDown(t)
	*now = tNow.Add(DefaultObserveWindow + 90*24*time.Hour)
	r := newRetire(f, obs, now)
	if _, err := retirePlan(t, r); !errors.Is(err, ErrNotVerified) {
		t.Fatalf("unverified: %v", err)
	}
	// Unverified, the stored privileged copy is neither retired nor deleted.
	if m := f.creds.meta[tPriv]; m == nil || m.BootstrapState != "active" || len(f.creds.retired) != 0 {
		t.Fatalf("privileged copy touched while unverified: %+v %v", m, f.creds.retired)
	}
	if err := obs.RecordOutcome(context.Background(), tTenant, tTarget, true, *now); err != nil {
		t.Fatal(err)
	}
	if s := stateOf(t, obs); s.State != StateVerified || s.AwaitingFirstUse {
		t.Fatalf("%+v", s)
	}
	if _, err := retirePlan(t, r); err != nil {
		t.Fatalf("retire after a late first success: %v", err)
	}
}

func TestPlanReadsTheWindowSetting(t *testing.T) {
	f := newFix(t)
	window := 21 * 24 * time.Hour
	f.act.WindowSetting = func(context.Context) time.Duration { return window }
	for _, want := range []string{"504", "48"} {
		p := f.plan(t)
		if got := p.Steps[len(p.Steps)-1].Params["observe_hours"]; got != want {
			t.Fatalf("observe_hours = %q, want %q", got, want)
		}
		window = 48 * time.Hour // changed without a restart
	}
	if !f.act.Preview() || !(&Retire{}).Preview() {
		t.Fatal("step-down apply and retire are Preview")
	}
}

func TestObservationIgnoresOutcomeBeforeTheSwitch(t *testing.T) {
	_, _, obs, _ := steppedDown(t)
	_ = obs.RecordOutcome(context.Background(), tTenant, tTarget, false, tNow.Add(-time.Hour))
	if s := stateOf(t, obs); s.State != StateObserving {
		t.Fatalf("%+v", s)
	}
}

func newRetire(f *fix, obs *Observer, now *time.Time) *Retire {
	return &Retire{Targets: f.targets, Creds: f.creds, Observer: obs, Audit: f.audit.fn(), Now: func() time.Time { return *now }}
}

func retirePlan(t *testing.T, r *Retire) (cryptoact.Plan, error) {
	t.Helper()
	return r.Plan(context.Background(), cryptoact.PlanRequest{Tenant: tTenant, SourceID: tPriv, ResourceID: tPriv})
}

func TestRetireRefusals(t *testing.T) {
	f, _, obs, now := steppedDown(t)
	r := newRetire(f, obs, now)
	if _, err := retirePlan(t, r); !errors.Is(err, ErrNotVerified) {
		t.Fatalf("inside the observation window: %v", err)
	}
	*now = tNow.Add(DefaultObserveWindow + time.Hour)
	// Another target still uses the privileged credential.
	f.targets.t["t2"] = &Target{ID: "t2", Tenant: tTenant, CredentialRef: tPriv}
	if _, err := retirePlan(t, r); !errors.Is(err, ErrStillInUse) {
		t.Fatalf("still in use: %v", err)
	}
	delete(f.targets.t, "t2")
	// A failed first use switched the host back: no verified step-down remains.
	f.targets.t[tTarget].CredentialRef = tPriv
	if _, err := retirePlan(t, r); !errors.Is(err, ErrStillInUse) {
		t.Fatalf("switched back: %v", err)
	}
	// A credential with no step-down at all is not retired by this action.
	f2 := newFix(t)
	f2.targets.t[tTarget].CredentialRef = "other"
	obs2 := &Observer{Runs: &fakeRuns{}, Targets: f2.targets, Creds: f2.creds, Version: f2.vers}
	if _, err := retirePlan(t, newRetire(f2, obs2, now)); !errors.Is(err, ErrNotVerified) {
		t.Fatalf("no step-down: %v", err)
	}
}

func TestRetireRunDeletesStoredCopyAndLeavesFindingOpen(t *testing.T) {
	f, _, obs, now := steppedDown(t)
	*now = tNow.Add(2 * time.Hour)
	if err := obs.RecordOutcome(context.Background(), tTenant, tTarget, true, *now); err != nil {
		t.Fatal(err)
	}
	r := newRetire(f, obs, now)
	p, err := retirePlan(t, r)
	if err != nil {
		t.Fatal(err)
	}
	if p.Class != cryptoact.ClassB || p.After["source_account"] != "not_touched" || p.Steps[0].Params["stepped_down_hosts"] != "1" || p.Steps[0].Params["recommended_quorum"] != "2-of-3" {
		t.Fatalf("%+v", p)
	}
	// Undo while nothing happened is harmless; after the retire it cannot restore.
	if err := r.Undo(context.Background(), stepIn(p, p.Undo[0])); err != nil {
		t.Fatalf("undo before retire: %v", err)
	}
	if err := r.Execute(context.Background(), stepIn(p, p.Steps[0])); err != nil {
		t.Fatal(err)
	}
	if err := r.Execute(context.Background(), stepIn(p, p.Steps[0])); err != nil { // resumed run
		t.Fatalf("resume: %v", err)
	}
	if res, err := r.Verify(context.Background(), p); err != nil || !res.OK {
		t.Fatalf("%v %+v", err, res)
	}
	if m := f.creds.meta[tPriv]; m.BootstrapState != "retired" || len(f.creds.retired) != 1 {
		t.Fatalf("%+v %v", m, f.creds.retired)
	}
	if err := r.Undo(context.Background(), stepIn(p, p.Undo[0])); !errors.Is(err, ErrNotRestorable) {
		t.Fatalf("undo after retire: %v", err)
	}
	if s := stateOf(t, obs); s.State != StateRetired {
		t.Fatalf("%+v", s)
	}
	// The only credential-store call retire makes is Retire (the D-357 mechanism):
	// confirming the account is disabled at its source stays the administrator's.
	for _, c := range f.creds.calls {
		if c == "confirm" || c == "disable" {
			t.Fatalf("retire called %s", c)
		}
	}
	// Nothing in the retire path reaches a host: the host fake saw no new operation.
	before := f.host.ops
	_ = r.Execute(context.Background(), stepIn(p, p.Steps[0]))
	if f.host.ops != before {
		t.Fatal("retire touched a host")
	}
}

func TestRetireFailureLeavesCopyAndUndoIsClean(t *testing.T) {
	f, _, obs, now := steppedDown(t)
	*now = tNow.Add(time.Hour)
	if err := obs.RecordOutcome(context.Background(), tTenant, tTarget, true, *now); err != nil {
		t.Fatal(err)
	}
	r := newRetire(f, obs, now)
	p, err := retirePlan(t, r)
	if err != nil {
		t.Fatal(err)
	}
	f.creds.failOn = "retire"
	if err := r.Execute(context.Background(), stepIn(p, p.Steps[0])); err == nil {
		t.Fatal("expected failure")
	}
	if err := r.Undo(context.Background(), stepIn(p, p.Undo[0])); err != nil {
		t.Fatalf("undo: %v", err)
	}
	if f.creds.meta[tPriv].BootstrapState != "active" {
		t.Fatal("copy changed by a failed retire")
	}
	// A plan for another credential or tenant never runs.
	bad := p
	bad.Steps = []cryptoact.PlannedStep{p.Steps[0]}
	bad.Steps[0].Params = map[string]string{"tenant": "other", "credential_ref": tPriv}
	if err := r.Execute(context.Background(), stepIn(bad, bad.Steps[0])); err == nil {
		t.Fatal("tenant mismatch accepted")
	}
}

// ---- no code path contacts the source host to disable an account ----

// forbidden names are programs or arguments that disable, lock, expire or
// otherwise change a pre-existing account's login. None may appear in the
// package's non-test code.
var forbiddenLiterals = []string{"usermod", "passwd", "chage", "deluser", "vipw", "pkill", "loginctl", "-L", "--lock", "nologin", "chsh", "chown", "chgrp"}

func parseNonTestFiles(t *testing.T) map[string]*ast.File {
	t.Helper()
	fset := token.NewFileSet()
	files, _ := filepath.Glob("*.go")
	out := map[string]*ast.File{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, parser.ParseComments)
		if err != nil {
			t.Fatal(err)
		}
		out[name] = f
	}
	return out
}

func TestSourceScanNoDisableOfSourceAccount(t *testing.T) {
	files := parseNonTestFiles(t)
	for name, f := range files {
		ast.Inspect(f, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			v, _ := strconv.Unquote(lit.Value)
			for _, bad := range forbiddenLiterals {
				// lines.go names chown only to refuse it; "passwd" is the getent
				// database name in lookupAccount, a read.
				if (name == "lines.go" && (bad == "chown" || bad == "chgrp")) || (name == "hostops.go" && bad == "passwd") {
					continue
				}
				if v == bad {
					t.Errorf("%s uses the string %q", name, bad)
				}
			}
			// userdel exists only to undo an account this run created.
			if v == "userdel" && name != "apply.go" {
				t.Errorf("%s uses userdel", name)
			}
			return true
		})
	}
	// userdel and useradd are called only from the two guarded functions.
	guarded := map[string]string{"userdel": "removeAccount", "useradd": "createAccount"}
	for name, f := range files {
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok {
				continue
			}
			ast.Inspect(fn, func(n ast.Node) bool {
				lit, ok := n.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					return true
				}
				v, _ := strconv.Unquote(lit.Value)
				if want, g := guarded[v]; g && fn.Name.Name != want {
					t.Errorf("%s: %s runs %q outside %s", name, fn.Name.Name, v, want)
				}
				return true
			})
		}
	}
	// The retire code and the package's report path import nothing that can reach a host.
	for _, name := range []string{"retire.go", "observe.go", "types.go"} {
		for _, imp := range files[name].Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			for _, bad := range []string{"ssh", "agentinstall", "net", "exec", "privexec"} {
				if (p == bad || strings.HasSuffix(p, "/"+bad)) && !(name == "types.go" && bad == "privexec") {
					t.Errorf("%s imports %s", name, p)
				}
			}
		}
	}
	// Retire has no way to open a session: it has no Hosts field.
	for _, d := range files["retire.go"].Decls {
		ast.Inspect(d, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && id.Name == "Hosts" {
				t.Errorf("retire.go mentions Hosts")
			}
			return true
		})
	}
	if _, err := os.Stat("retire.go"); err != nil {
		t.Fatal(err)
	}
}
