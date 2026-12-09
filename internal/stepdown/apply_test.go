// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package stepdown

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"kryptkeeper/internal/credversions"
	"kryptkeeper/internal/cryptoact"
	"kryptkeeper/internal/privexec"
)

const (
	tTenant = "default"
	tTarget = "t1"
	tAcct   = "kk-web1"
	tPriv   = "cred-admin"
	tSHA    = "aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111"
	tCert   = "/etc/ssl/certs/web.pem"
	tKey    = "/etc/ssl/private/web.key"
)

var tNow = time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

// renderedCommands are the lines ComputePrivilegePlan renders for a managed
// Linux host that needs the helper (the bootstrap package pins the match).
func renderedCommands(user string, uids map[string]int, configTest string) []Command {
	sudoers, _ := privexec.Sudoers(user, privexec.ModeHelper, "", nil)
	file := "/etc/sudoers.d/kryptkeeper-" + user
	cmds := []Command{
		{"Create the account (key login only)", "sudo useradd -m " + user},
		{"Install the pinned helper", fmt.Sprintf("sudo install -m 0755 -o root -g root kryptkeeper-helper %s", privexec.DefaultHelperPath)},
		{"Check the helper hash", fmt.Sprintf("sha256sum %s   # must print %s", privexec.DefaultHelperPath, privexec.HelperSHA256())},
		{"Sudoers drop-in, saved as " + file, sudoers},
		{"Lock down and validate the drop-in", fmt.Sprintf("sudo chmod 0440 %s && sudo visudo -cf %s", file, file)},
	}
	if configTest != "" {
		cmds = append(cmds, Command{"Config test through the helper", "sudo " + privexec.DefaultHelperPath + " config-test " + configTest},
			Command{"Reload through the helper", "sudo " + privexec.DefaultHelperPath + " reload " + configTest})
	}
	for p, uid := range uids {
		cmds = append(cmds, Command{"Keep nginx (uid 33) able to read x", fmt.Sprintf("sudo setfacl -m u:%d:r %s", uid, p)})
	}
	return cmds
}

type fix struct {
	host    *fakeHost
	narrow  *fakeNarrow
	targets *fakeTargets
	creds   *fakeCreds
	plans   *fakePlans
	vers    *fakeVersions
	audit   *auditLog
	act     *Apply
}

func newFix(t *testing.T) *fix {
	t.Helper()
	h := newFakeHost()
	h.addFile(tCert, []byte("cert"), nil)
	h.addFile(tKey, []byte("key"), map[int]string{})
	f := &fix{host: h, narrow: &fakeNarrow{unreadable: map[string]bool{}},
		targets: &fakeTargets{t: map[string]*Target{tTarget: {ID: tTarget, Name: "web1", Tenant: tTenant, CredentialRef: tPriv,
			InstallMode: "ssh", LastScanAt: tNow.Add(-time.Hour)}}},
		creds: &fakeCreds{meta: map[string]*CredMeta{tPriv: {ID: tPriv, Tenant: tTenant, Local: true, Privileged: true, Bootstrap: true, BootstrapState: "active"}},
			narrow: map[string]string{}, secretIn: map[string]string{}},
		plans: &fakePlans{snap: Snapshot{SHA256: tSHA, Newest: true, Host: HostPlan{
			TargetID: tTarget, TargetName: "web1", Platform: "linux", CurrentCredentialID: tPriv, CurrentClass: "root",
			ProposedAccount: tAcct, ProposedClass: "helper",
			Commands:  renderedCommands(tAcct, map[string]int{tKey: 33}, "nginx"),
			ItemPaths: []string{tCert, tKey}}}},
		vers: &fakeVersions{results: map[string]credversions.Policy{}}, audit: &auditLog{}}
	f.act = &Apply{Plans: f.plans, Targets: f.targets, Creds: f.creds, Hosts: &fakeHosts{priv: h, narrow: f.narrow},
		Version: f.vers, Audit: f.audit.fn(), Now: func() time.Time { return tNow }}
	return f
}

func (f *fix) plan(t *testing.T) cryptoact.Plan {
	t.Helper()
	p, err := f.act.Plan(context.Background(), cryptoact.PlanRequest{Tenant: tTenant, SourceID: tTarget, ResourceID: tTarget})
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	return p
}

func stepIn(p cryptoact.Plan, s cryptoact.PlannedStep) cryptoact.StepInput {
	return cryptoact.StepInput{Tenant: tTenant, RunID: "run-1", Plan: p, Step: s}
}

// exec runs the steps like the worker: in order, stopping at the first error.
func (f *fix) exec(p cryptoact.Plan) (int, error) {
	for _, s := range p.Steps {
		if err := f.act.Execute(context.Background(), stepIn(p, s)); err != nil {
			return s.N, err
		}
	}
	return 0, nil
}

// rollback runs every undo step, front to back, as the worker does.
func (f *fix) rollback(t *testing.T, p cryptoact.Plan) {
	t.Helper()
	f.host.failAt, f.host.failOn = 0, ""
	f.targets.failOn, f.creds.failOn = "", ""
	for _, s := range p.Undo {
		if err := f.act.Undo(context.Background(), stepIn(p, s)); err != nil {
			t.Fatalf("undo step %d (%s): %v", s.N, s.Call, err)
		}
	}
}

func (f *fix) state() string {
	return f.host.snapshot() + "\nref=" + f.targets.t[tTarget].CredentialRef + fmt.Sprintf("\nnarrow=%d", len(f.creds.narrow))
}

func TestHappyPath(t *testing.T) {
	f := newFix(t)
	p := f.plan(t)
	if p.Class != cryptoact.ClassB || p.ActionType != TypeApply || p.RetainUntil == "" {
		t.Fatalf("plan header: %+v", p)
	}
	if p.Steps[0].Params["plan_sha256"] != tSHA {
		t.Fatalf("plan is not bound to the stored plan hash")
	}
	if n, err := f.exec(p); err != nil {
		t.Fatalf("step %d: %v", n, err)
	}
	res, err := f.act.Verify(context.Background(), p)
	if err != nil || !res.OK {
		t.Fatalf("verify: %v %+v", err, res)
	}
	h := f.host
	if u := h.users[tAcct]; u == nil || u.comment != AccountMarker {
		t.Fatalf("account not created with marker: %+v", u)
	}
	if string(h.files["/etc/sudoers.d/kryptkeeper-"+tAcct]) == "" || len(h.files[privexec.DefaultHelperPath]) == 0 {
		t.Fatal("sudoers drop-in or helper missing")
	}
	if m := h.meta["/home/"+tAcct+"/.ssh/authorized_keys"]; !strings.HasPrefix(m, tAcct+" g-"+tAcct+" ") {
		t.Fatalf("authorized_keys must belong to the new account and its own primary group, got %q", m)
	}
	if !strings.Contains(string(h.files["/home/"+tAcct+"/.ssh/authorized_keys"]), "no-port-forwarding") {
		t.Fatal("key not installed with restrictions")
	}
	if h.acls[tKey][33] != "r--" {
		t.Fatalf("ACL not granted: %v", h.acls[tKey])
	}
	if got := f.targets.t[tTarget].CredentialRef; got != NarrowID(tTenant, tTarget, tAcct) {
		t.Fatalf("reference = %q", got)
	}
	// The privileged credential is untouched and still resolvable.
	if m := f.creds.meta[tPriv]; m.BootstrapState != "active" || len(f.creds.retired) != 0 {
		t.Fatalf("privileged credential changed: %+v", m)
	}
	// The narrow account alone verified; nothing reloaded; nothing disabled or chowned.
	nl := strings.Join(f.narrow.log, "\n")
	if strings.Contains(nl, "reload") || !strings.Contains(nl, "config-test nginx") {
		t.Fatalf("narrow log: %s", nl)
	}
	for _, bad := range []string{"usermod", "passwd -", "chage", "chown", "chgrp", "deluser", "lock"} {
		if strings.Contains(h.commands(), bad) {
			t.Fatalf("host saw %q", bad)
		}
	}
	// Every ACL and every forward host change has an undo.
	calls := map[string]bool{}
	for _, u := range p.Undo {
		calls[u.Call] = true
	}
	for _, want := range []string{undoSwitch, undoACL, undoSudoers, undoKey, undoHelper, undoAccount, undoStage} {
		if !calls[want] {
			t.Fatalf("no undo %s", want)
		}
	}
}

func TestExecuteOrderSwitchesOnlyAfterVerify(t *testing.T) {
	p := newFix(t).plan(t)
	last := len(p.Steps)
	if p.Steps[last-2].Call != callVerify || p.Steps[last-1].Call != callSwitch {
		t.Fatalf("verify must come right before switch: %s %s", p.Steps[last-2].Call, p.Steps[last-1].Call)
	}
	for _, s := range p.Steps[:last-2] {
		if s.Call == callSwitch {
			t.Fatal("switch before verify")
		}
	}
}

// Fault injection at every host operation, in both directions: the failure is
// rolled back to exactly the state before the run, and the same failure
// followed by a plain re-run (a crash resume) reaches the finished state.
func TestFaultInjectionEveryHostOperation(t *testing.T) {
	base := newFix(t)
	p0 := base.plan(t)
	start := base.host.ops
	if n, err := base.exec(p0); err != nil {
		t.Fatalf("baseline step %d: %v", n, err)
	}
	total := base.host.ops - start
	finished := base.state()
	if total < 15 {
		t.Fatalf("suspiciously few host operations: %d", total)
	}
	for m := 1; m <= total; m++ {
		t.Run(fmt.Sprintf("op%03d", m), func(t *testing.T) {
			f := newFix(t)
			initial := f.state()
			p := f.plan(t)
			f.host.failAt = f.host.ops + m
			_, err := f.exec(p)
			f.host.failAt = 0
			if err == nil {
				// The injected operation was a best-effort read; the run finished.
				if f.state() != finished {
					t.Fatal("finished run differs from the baseline")
				}
				return
			}
			g := newFix(t)
			g2 := g.plan(t)
			g.host.failAt = g.host.ops + m
			_, _ = g.exec(g2)
			g.host.failAt = 0
			// Resume: run all steps again; finished steps succeed without acting twice.
			if n, err := g.exec(g2); err != nil {
				t.Fatalf("resume step %d: %v", n, err)
			}
			if g.state() != finished {
				t.Fatal("resumed run does not reach the finished state")
			}
			f.rollback(t, p)
			if got := f.state(); got != initial {
				t.Fatalf("rollback left changes:\nwant:\n%s\ngot:\n%s", initial, got)
			}
		})
	}
}

func TestFaultInjectionStoreSteps(t *testing.T) {
	for _, tc := range []struct{ name, creds, targets string }{{"create narrow", "create", ""}, {"switch", "", "set"}} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFix(t)
			initial := f.state()
			p := f.plan(t)
			f.creds.failOn, f.targets.failOn = tc.creds, tc.targets
			if _, err := f.exec(p); err == nil {
				t.Fatal("expected failure")
			}
			f.rollback(t, p)
			if got := f.state(); got != initial {
				t.Fatalf("rollback left changes:\n%s\nvs\n%s", initial, got)
			}
			if f.targets.t[tTarget].CredentialRef != tPriv {
				t.Fatal("reference moved")
			}
		})
	}
}

func TestVerifyFailuresNeverSwitch(t *testing.T) {
	cases := map[string]func(*fix){
		"login fails":        func(f *fix) { f.act.Hosts.(*fakeHosts).narrowErr = errors.New("auth") },
		"helper missing":     func(f *fix) { f.narrow.noHelper = true },
		"helper tampered":    func(f *fix) { f.narrow.helperSHA = strings.Repeat("0", 64) },
		"sudo refused":       func(f *fix) { f.narrow.sudoFails = true },
		"file unreachable":   func(f *fix) { f.narrow.unreadable[tKey] = true },
		"config test failed": func(f *fix) { f.narrow.configFail = true },
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFix(t)
			initial := f.state()
			p := f.plan(t)
			setup(f)
			n, err := f.exec(p)
			if err == nil || p.Steps[n-1].Call != callVerify || !errors.Is(err, ErrVerifyFailed) {
				t.Fatalf("step %d err %v", n, err)
			}
			if f.targets.t[tTarget].CredentialRef != tPriv {
				t.Fatal("switched without a verified narrow account")
			}
			if f.vers.results[NarrowID(tTenant, tTarget, tAcct)].LastResult != "verify_failed" {
				t.Fatal("verify failure not recorded")
			}
			f.rollback(t, p)
			if got := f.state(); got != initial {
				t.Fatalf("rollback left changes:\n%s", got)
			}
		})
	}
}

func TestPlanRefusals(t *testing.T) {
	cases := []struct {
		name  string
		setup func(*fix)
		want  error
	}{
		{"stale scan", func(f *fix) { f.targets.t[tTarget].LastScanAt = tNow.Add(-30 * 24 * time.Hour) }, ErrNotReady},
		{"never scanned", func(f *fix) { f.targets.t[tTarget].LastScanAt = time.Time{} }, ErrNotReady},
		{"blocked", func(f *fix) { f.targets.t[tTarget].Blocked = true }, ErrNotReady},
		{"no credential", func(f *fix) { f.targets.t[tTarget].CredentialRef = "" }, ErrNotReady},
		{"credential moved since plan", func(f *fix) { f.plans.snap.Host.CurrentCredentialID = "other" }, ErrPlanChanged},
		{"superseded plan", func(f *fix) { f.plans.snap.Newest = false }, ErrPlanSuperseded},
		{"no plan", func(f *fix) { f.plans.missing = true }, ErrPlanNotFound},
		{"already narrow", func(f *fix) { f.targets.t[tTarget].CredentialRef = NarrowID(tTenant, tTarget, tAcct) }, ErrNothingToDo},
		{"external credential", func(f *fix) { f.creds.meta[tPriv].Local = false }, ErrNotSupported},
		{"not a broad account", func(f *fix) {
			m := f.creds.meta[tPriv]
			m.Bootstrap, m.Privileged = false, false
			f.plans.snap.Host.CurrentClass = "helper"
		}, ErrNotReady},
		{"session not root", func(f *fix) { f.host.notRoot = true }, ErrNotReady},
		{"cannot connect", func(f *fix) { f.act.Hosts.(*fakeHosts).privErr = errors.New("dial") }, nil},
		{"windows", func(f *fix) { f.plans.snap.Host.Platform = "windows" }, ErrNotSupported},
		{"foreign sudoers drop-in", func(f *fix) {
			f.host.addFile("/etc/sudoers.d/kryptkeeper-"+tAcct, []byte("someone else"), nil)
		}, cryptoact.ErrPrecondition},
		{"foreign file at helper path", func(f *fix) { f.host.addFile(privexec.DefaultHelperPath, []byte("evil"), nil) }, cryptoact.ErrPrecondition},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFix(t)
			tc.setup(f)
			_, err := f.act.Plan(context.Background(), cryptoact.PlanRequest{Tenant: tTenant, SourceID: tTarget, ResourceID: tTarget})
			if err == nil || (tc.want != nil && !errors.Is(err, tc.want)) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

// The approved action plan carries the plan's hash; if the stored plan's lines
// differ at execution, nothing runs.
func TestExecuteRefusesChangedPlan(t *testing.T) {
	for name, change := range map[string]func(*HostPlan){
		"extra acl line": func(h *HostPlan) {
			h.Commands = append(h.Commands, Command{"x", "sudo setfacl -m u:33:r /etc/ssl/private/other.key"})
		},
		"other account": func(h *HostPlan) { h.ProposedAccount = "kk-other" },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFix(t)
			p := f.plan(t)
			f.plans.changeOnRead = change
			before := f.host.ops
			err := f.act.Execute(context.Background(), stepIn(p, p.Steps[1]))
			if err == nil || f.host.ops != before {
				t.Fatalf("err=%v, host touched=%v", err, f.host.ops != before)
			}
		})
	}
	f := newFix(t)
	p := f.plan(t)
	f.plans.snap.SHA256 = strings.Repeat("b", 64) // snapshot no longer exists under the approved hash
	if err := f.act.Execute(context.Background(), stepIn(p, p.Steps[1])); !errors.Is(err, ErrPlanNotFound) {
		t.Fatalf("got %v", err)
	}
}

func TestPlanLinesRefused(t *testing.T) {
	f := newFix(t)
	f.plans.snap.Host.Commands = append(f.plans.snap.Host.Commands, Command{"Own the key", "sudo chown www-data /etc/ssl/private/web.key"})
	if _, err := f.act.Plan(context.Background(), cryptoact.PlanRequest{Tenant: tTenant, ResourceID: tTarget}); !errors.Is(err, ErrChown) {
		t.Fatalf("chown: %v", err)
	}
	f = newFix(t)
	f.plans.snap.Host.Commands = append(f.plans.snap.Host.Commands, Command{"Do a thing", "sudo rm -rf /"})
	if _, err := f.act.Plan(context.Background(), cryptoact.PlanRequest{Tenant: tTenant, ResourceID: tTarget}); !errors.Is(err, ErrUnsupportedLine) {
		t.Fatalf("free-form line: %v", err)
	}
}

// An account that already exists and was not created by Kryptkeeper is never
// created over or removed: only the plan's grants are added, and undone.
func TestForeignAccountIsNeverCreatedOrRemoved(t *testing.T) {
	f := newFix(t)
	f.host.users[tAcct] = &fuser{comment: "Web Service Owner", home: "/home/" + tAcct, group: "web"}
	f.host.dirs["/home/"+tAcct] = true
	f.host.dirs["/home/"+tAcct+"/.ssh"] = true
	f.host.addFile("/home/"+tAcct+"/.ssh/authorized_keys", []byte("ssh-rsa EXISTINGKEY owner\n"), nil)
	f.host.meta["/home/"+tAcct+"/.ssh/authorized_keys"] = tAcct + " web 600"
	initial := f.state()
	p := f.plan(t)
	if n, err := f.exec(p); err != nil {
		t.Fatalf("step %d: %v", n, err)
	}
	auth := string(f.host.files["/home/"+tAcct+"/.ssh/authorized_keys"])
	if !strings.Contains(auth, "EXISTINGKEY") || !strings.Contains(auth, "NarrowKeyBlob") {
		t.Fatalf("authorized_keys: %q", auth)
	}
	if m := f.host.meta["/home/"+tAcct+"/.ssh/authorized_keys"]; m != tAcct+" web 600" {
		t.Fatalf("owner, group or mode of the foreign authorized_keys changed: %q", m)
	}
	f.rollback(t, p)
	if f.host.users[tAcct] == nil || f.host.users[tAcct].comment != "Web Service Owner" {
		t.Fatal("foreign account changed or removed")
	}
	if got := f.state(); got != initial {
		t.Fatalf("undo left changes:\n%s\nvs\n%s", initial, got)
	}
	for _, c := range []string{"useradd", "userdel"} {
		if strings.Contains(f.host.commands(), c) {
			t.Fatalf("ran %s on a foreign account", c)
		}
	}
}

// An account that appears (or disappears) between the dry run and the run is a
// precondition failure, never a silent adoption.
func TestAccountAppearingAfterPlan(t *testing.T) {
	f := newFix(t)
	p := f.plan(t)
	f.host.users[tAcct] = &fuser{comment: "someone", home: "/home/" + tAcct, group: "someone"}
	n, err := f.exec(p)
	if !errors.Is(err, cryptoact.ErrPrecondition) || p.Steps[n-1].Call != callAccount {
		t.Fatalf("step %d err %v", n, err)
	}
	f.rollback(t, p)
	if f.host.users[tAcct] == nil {
		t.Fatal("undo removed an account Kryptkeeper did not create")
	}
}

func TestACLPriorPermissionIsKeptAndRestored(t *testing.T) {
	f := newFix(t)
	f.host.acls[tKey] = map[int]string{33: "-w-"}
	initial := f.state()
	p := f.plan(t)
	if n, err := f.exec(p); err != nil {
		t.Fatalf("step %d: %v", n, err)
	}
	if got := f.host.acls[tKey][33]; got != "rw-" {
		t.Fatalf("grant must add read to what is there, got %q", got)
	}
	f.rollback(t, p)
	if got := f.state(); got != initial {
		t.Fatalf("undo left changes:\n%s\nvs\n%s", initial, got)
	}
	// Already readable: nothing is changed and nothing is undone.
	f = newFix(t)
	f.host.acls[tKey] = map[int]string{33: "rw-"}
	p = f.plan(t)
	_, _ = f.exec(p)
	f.rollback(t, p)
	if f.host.acls[tKey][33] != "rw-" {
		t.Fatalf("prior grant disturbed: %v", f.host.acls[tKey])
	}
}

func TestHelperKeptWhenAnotherAccountUsesIt(t *testing.T) {
	f := newFix(t)
	p := f.plan(t)
	f.host.addFile("/etc/sudoers.d/kryptkeeper-kk-other", []byte("x"), nil)
	_, _ = f.exec(p)
	f.rollback(t, p)
	if len(f.host.files[privexec.DefaultHelperPath]) == 0 {
		t.Fatal("undo removed a helper another account's drop-in relies on")
	}
	if f.host.users[tAcct] != nil || f.host.files["/etc/sudoers.d/kryptkeeper-"+tAcct] != nil {
		t.Fatal("own changes were not undone")
	}
}

func TestNoSecretLeaks(t *testing.T) {
	f := newFix(t)
	p := f.plan(t)
	_, _ = f.exec(p)
	f.narrow.noHelper = true
	_, verr := f.act.Verify(context.Background(), p)
	f.targets.failOn = "set"
	f2err := f.act.Execute(context.Background(), stepIn(p, p.Steps[len(p.Steps)-1]))
	b, _ := json.Marshal(p)
	hay := string(b) + f.audit.text() + f.host.commands() + strings.Join(f.narrow.log, "\n") + fmt.Sprint(verr, f2err)
	for _, s := range f.creds.secretIn {
		if s == "" || strings.Contains(hay, s) {
			t.Fatalf("secret %q leaked", s)
		}
	}
	if strings.Contains(hay, plantedSecret) {
		t.Fatal("planted marker leaked")
	}
}

func TestVerifyDetectsReferenceMoved(t *testing.T) {
	f := newFix(t)
	p := f.plan(t)
	if _, err := f.exec(p); err != nil {
		t.Fatal(err)
	}
	f.targets.t[tTarget].CredentialRef = tPriv
	res, err := f.act.Verify(context.Background(), p)
	if err != nil || res.OK || len(res.Mismatches) != 1 || res.Mismatches[0] != "credential_ref" {
		t.Fatalf("%v %+v", err, res)
	}
}

func TestRegisterRefusesNothingClassB(t *testing.T) {
	reg := cryptoact.NewRegistry()
	f := newFix(t)
	if err := reg.Register(f.act); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(&Retire{}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(reg.Types(), ","); got != "access.credential.retire,access.stepdown.apply" {
		t.Fatalf("types: %s", got)
	}
}

// Every injected failure carries the planted marker; none of the errors a step
// returns, and nothing the audit trail saw, may repeat it.
func TestInjectedFaultTextNeverSurfaces(t *testing.T) {
	base := newFix(t)
	pb := base.plan(t)
	start := base.host.ops
	if _, err := base.exec(pb); err != nil {
		t.Fatal(err)
	}
	total := base.host.ops - start
	for m := 1; m <= total; m++ {
		f := newFix(t)
		p := f.plan(t)
		f.host.failAt = f.host.ops + m
		_, err := f.exec(p)
		if err != nil && strings.Contains(err.Error(), plantedSecret) {
			t.Fatalf("op %d: error repeats the host's failure text: %v", m, err)
		}
		if strings.Contains(f.audit.text(), plantedSecret) {
			t.Fatalf("op %d: audit repeats the host's failure text", m)
		}
	}
}
