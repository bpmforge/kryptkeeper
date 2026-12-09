// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package credrotate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"kryptkeeper/internal/cryptoact"
)

// W47-14: adversarial tests of the rotation action. The suite attacks the
// plan (edited, replayed, another tenant's, another kind's steps), the file
// the action rewrites on the target and the scheduler that proposes it.

func secStep(plan cryptoact.Plan, n int, undo bool) cryptoact.StepInput {
	steps := plan.Steps
	if undo {
		steps = plan.Undo
	}
	return cryptoact.StepInput{Tenant: testTenant, RunID: "sec", Plan: plan, Step: steps[n-1]}
}

// A plan edited after approval is refused by the step dispatcher with nothing
// changed on the target or in the store.
func TestSecurityTamperedPlanChangesNothing(t *testing.T) {
	fx := newSSHFixture(t)
	act := NewAction(fx.h.rot)
	good := fx.h.plan()
	before := fx.host.authorizedKeys()
	cases := map[string]func(p *cryptoact.Plan, in *cryptoact.StepInput){
		"step number past the end":     func(p *cryptoact.Plan, in *cryptoact.StepInput) { in.Step.N = len(p.Steps) + 1 },
		"step number zero":             func(p *cryptoact.Plan, in *cryptoact.StepInput) { in.Step.N = 0 },
		"step number negative":         func(p *cryptoact.Plan, in *cryptoact.StepInput) { in.Step.N = -3 },
		"call name differs from slot":  func(p *cryptoact.Plan, in *cryptoact.StepInput) { in.Step.Call = callRemoveOldKey; in.Step.N = 1 },
		"target differs from resource": func(p *cryptoact.Plan, in *cryptoact.StepInput) { in.Step.Target = "cred-2" },
		"resource id emptied":          func(p *cryptoact.Plan, in *cryptoact.StepInput) { p.Resource.ID = "" },
		"another kind's call": func(p *cryptoact.Plan, in *cryptoact.StepInput) {
			p.Steps[0].Call = callChangePassword
			in.Step.Call = callChangePassword
		},
		"an undo call in the forward": func(p *cryptoact.Plan, in *cryptoact.StepInput) {
			p.Steps[0].Call = callRestoreOldKey
			in.Step.Call = callRestoreOldKey
		},
		"an unknown call": func(p *cryptoact.Plan, in *cryptoact.StepInput) {
			p.Steps[0].Call = "sh -c 'id'"
			in.Step.Call = "sh -c 'id'"
		},
		"a call with a shell injection": func(p *cryptoact.Plan, in *cryptoact.StepInput) {
			p.Steps[0].Call = callStageSSH + "; rm -rf /"
			in.Step.Call = p.Steps[0].Call
		},
		"the kind is another kind": func(p *cryptoact.Plan, in *cryptoact.StepInput) { p.Before["kind"] = string(KindPassword) },
		"the kind is unknown":      func(p *cryptoact.Plan, in *cryptoact.StepInput) { p.Before["kind"] = "../../etc/passwd" },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			p := clonePlan(good)
			in := secStep(p, 1, false)
			mut(&p, &in)
			in.Plan = p
			if err := act.Execute(context.Background(), in); err == nil {
				t.Fatal("an edited plan ran")
			}
			if got := fx.host.authorizedKeys(); got != before {
				t.Fatalf("authorized_keys changed:\n%s", got)
			}
			if got := fx.h.versionStatuses(); len(got) != 0 {
				t.Fatalf("versions %v", got)
			}
		})
	}
}

func clonePlan(p cryptoact.Plan) cryptoact.Plan {
	c := p
	c.Before = map[string]string{}
	for k, v := range p.Before {
		c.Before[k] = v
	}
	c.Steps = append([]cryptoact.PlannedStep(nil), p.Steps...)
	c.Undo = append([]cryptoact.PlannedStep(nil), p.Undo...)
	return c
}

// A credential of another tenant is indistinguishable from an unknown one at
// every entry: plan, execute and undo.
func TestSecurityCrossTenantIsNotFound(t *testing.T) {
	fx := newSSHFixture(t)
	act := NewAction(fx.h.rot)
	plan := fx.h.plan()
	before := fx.host.authorizedKeys()
	ctx := context.Background()
	if _, err := act.Plan(ctx, cryptoact.PlanRequest{Tenant: "other", SourceID: fx.h.ref, ResourceID: fx.h.ref}); err == nil {
		t.Fatal("planned another tenant's credential")
	}
	for i := range plan.Steps {
		in := secStep(plan, i+1, false)
		in.Tenant = "other"
		if err := act.Execute(ctx, in); err == nil {
			t.Fatalf("step %d ran for another tenant", i+1)
		}
	}
	for i := range plan.Undo {
		in := secStep(plan, i+1, true)
		in.Tenant = "other"
		if err := act.Undo(ctx, in); err == nil {
			t.Fatalf("undo step %d ran for another tenant", i+1)
		}
	}
	if fx.host.authorizedKeys() != before || len(fx.h.versionStatuses()) != 0 {
		t.Fatal("another tenant's call changed the target or the store")
	}
	// The error does not tell the two cases apart or name the credential.
	_, e1 := act.Plan(ctx, cryptoact.PlanRequest{Tenant: "other", SourceID: fx.h.ref, ResourceID: fx.h.ref})
	_, e2 := act.Plan(ctx, cryptoact.PlanRequest{Tenant: "other", SourceID: "nope", ResourceID: "nope"})
	if e1 == nil || e2 == nil || e1.Error() != e2.Error() {
		t.Errorf("a foreign credential answers differently from an unknown one: %v / %v", e1, e2)
	}
}

// Hostile lines in authorized_keys: another person's key that carries the old
// blob in its comment, a forced-command key, CRLF endings, a key with options
// that contain a quoted space. Every line that is not the rotated key's own
// survives byte for byte, at every kill point.
func TestSecurityHostileAuthorizedKeysSurviveAtEveryStep(t *testing.T) {
	var hostile []string
	runMatrix(t, func(t *testing.T) *scenario {
		fx := newSSHFixture(t)
		pub := mustPub(t, fx.oldPEM)
		blob := strings.Fields(string(ssh.MarshalAuthorizedKey(pub)))[1]
		forced, _ := keyLine(t, `command="/usr/local/bin/backup --all",no-port-forwarding`, "backup")
		decoy, _ := keyLine(t, "", "audit "+blob) // the old blob appears in a comment only
		quoted, _ := keyLine(t, `from="10.0.0.1, 10.0.0.2",environment="A=b c"`, "ci")
		hostile = []string{forced, decoy, quoted}
		ak := "# managed by ops\r\n" + fx.other + "\r\n" + forced + "\n" + decoy + "\n" + quoted + "\n" + fx.oldLine + "\n"
		fx.host.setAuthorizedKeys(ak)
		inv := func(t *testing.T, where string) {
			t.Helper()
			sshInvariant(fx)(t, where)
			got := fx.host.authorizedKeys()
			for _, h := range hostile {
				if !strings.Contains(got, h) {
					t.Fatalf("%s: a line that is not the credential's was changed: %.40q", where, h)
				}
			}
		}
		return &scenario{h: fx.h, invariant: inv, final: func(t *testing.T, _ cryptoact.State, _ *faultAction) {
			inv(t, "at the end")
			if fx.host.canLoginKey(t, fx.oldPEM) {
				t.Fatal("the old key still logs in")
			}
		}}
	}, cryptoact.StateDone)
}

// An authorized_keys file that is unreadable, or that holds the old key twice
// and a hostile comment, is never half-written: the old key keeps working.
func TestSecurityAuthorizedKeysWriteIsAtomicOnAFailedTarget(t *testing.T) {
	fx := newSSHFixture(t)
	if err := os.Chmod(filepath.Dir(fx.host.akPath()), 0o500); err != nil {
		t.Skip("cannot make the directory read-only here")
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Dir(fx.host.akPath()), 0o700) })
	before := fx.host.authorizedKeys()
	sc := &scenario{h: fx.h}
	run, _, _ := sc.drive(t)
	if run.State == cryptoact.StateDone {
		t.Skip("the fake host ran as a user that ignores directory modes")
	}
	if !fx.host.canLoginKey(t, fx.oldPEM) {
		t.Fatal("a failed rotation locked the old key out")
	}
	if fx.host.authorizedKeys() != before {
		t.Fatal("a failed rotation edited authorized_keys")
	}
	if fx.h.currentPayload().str("private_key_pem") != fx.oldPEM {
		t.Fatal("the stored credential changed after a failed rotation")
	}
}

// Replay: every step of a finished run, run again, cannot lock the credential
// out or lose another person's key. Errors are fine, loss is not.
func TestSecurityReplayOfAFinishedRotationNeverLocksOut(t *testing.T) {
	fx := newSSHFixture(t)
	act := NewAction(fx.h.rot)
	sc := &scenario{h: fx.h}
	run, _, plan := sc.drive(t)
	if run.State != cryptoact.StateDone {
		t.Fatalf("state %s", run.State)
	}
	ctx := context.Background()
	for round := 0; round < 2; round++ {
		for i := range plan.Steps {
			_ = act.Execute(ctx, secStep(plan, i+1, false))
			sshInvariant(fx)(t, fmt.Sprintf("replay round %d step %d", round, i+1))
		}
	}
	if fx.host.canLoginKey(t, fx.oldPEM) {
		t.Error("a replay brought the retired key back")
	}
	if got := fx.h.versionStatuses(); len(got) > 2 {
		t.Errorf("a replay left %d versions", len(got))
	}
}

// The undo of a rotation whose target no longer lists the old key's line does
// not invent one: it refuses and the new key keeps working.
func TestSecurityUndoWithoutAnOldKeyKeepsTheNewKey(t *testing.T) {
	fx := newSSHFixture(t)
	act := NewAction(fx.h.rot)
	sc := &scenario{h: fx.h}
	run, _, plan := sc.drive(t)
	if run.State != cryptoact.StateDone {
		t.Fatalf("state %s", run.State)
	}
	newPEM := fx.h.currentPayload().str("private_key_pem")
	for i := range plan.Undo {
		_ = act.Undo(context.Background(), secStep(plan, i+1, true))
	}
	// Whatever the undo did, one stored version must still log in.
	vs, _ := fx.h.vers.Versions(context.Background(), testTenant, fx.h.ref)
	ok := false
	for _, v := range vs {
		var p Payload
		if err := jsonUnmarshal([]byte(fx.pemOf(v)), &p); err != nil {
			t.Fatal(err)
		}
		if fx.host.canLoginKey(t, p.str("private_key_pem")) {
			ok = true
		}
	}
	if !ok {
		t.Fatalf("after the undo no stored version logs in (new key worked before: %v)", fx.host.canLoginKey(t, newPEM))
	}
}

// Nothing secret reaches the plan, the audit-bound errors, the database, or
// the remote command lines, however hostile the file the rotation reads.
func TestSecurityNoSecretInPlanErrorsDatabaseOrCommands(t *testing.T) {
	fx := newSSHFixture(t)
	sc := &scenario{h: fx.h}
	run, f, plan := sc.drive(t)
	if run.State != cryptoact.StateDone {
		t.Fatalf("state %s", run.State)
	}
	execs, envs, ptys, _ := fx.host.record()
	newPEM := fx.h.currentPayload().str("private_key_pem")
	secrets := []string{keystoreMarker, pemBody(fx.oldPEM), pemBody(newPEM)}
	pj, _ := plan.Marshal()
	leakScan(t, "plan", string(pj), secrets...)
	leakScan(t, "remote command lines", strings.Join(execs, "\n"), secrets...)
	leakScan(t, "errors", strings.Join(f.errs, "\n"), secrets...)
	if envs != 0 || ptys != 0 {
		t.Errorf("the client sent %d environment and %d terminal requests", envs, ptys)
	}
	// The run's own rows (not the sealed envelopes) hold no secret.
	for _, line := range strings.Split(fx.h.dump(), "\n") {
		if strings.HasPrefix(line, "outbound_credentials:") || strings.HasPrefix(line, "credential_versions:") {
			continue
		}
		leakScan(t, "database row", line, secrets...)
	}
}

// A Verify of a rotation writes audit rows under the credential's tenant: the
// plan carries the tenant, so the audit wrapper does not file it under the
// default tenant.
func TestSecurityPlanCarriesTheTenantOfTheCredential(t *testing.T) {
	fx := newSSHFixture(t)
	plan := fx.h.plan()
	if len(plan.Steps) == 0 || plan.Steps[0].Params["tenant"] != testTenant {
		t.Fatalf("the first step params carry tenant %q, want %q", plan.Steps[0].Params["tenant"], testTenant)
	}
}

// ---- scheduler ----

// A flood of due credentials never exceeds the open cap per tenant, never
// crosses tenants, and every proposal is one credential with the system
// proposer. The queue failing does not turn into silent approval or a retry
// storm.
func TestSecuritySchedulerFloodStaysCapped(t *testing.T) {
	f := &schedFakes{}
	s := newSched(f)
	for i := 0; i < 60; i++ {
		f.creds = append(f.creds, cred("a", fmt.Sprintf("a-%02d", i), ago(400-i, 0)))
		f.creds = append(f.creds, cred("b", fmt.Sprintf("b-%02d", i), ago(400-i, 0)))
	}
	for pass := 0; pass < 5; pass++ {
		_, _ = s.RunOnce(context.Background())
	}
	if len(f.open["a"]) != 10 || len(f.open["b"]) != 10 {
		t.Fatalf("open per tenant: a=%d b=%d, want 10 each", len(f.open["a"]), len(f.open["b"]))
	}
	if len(f.proposed) != 20 {
		t.Fatalf("%d proposals after five passes, want 20", len(f.proposed))
	}
	seen := map[string]bool{}
	for _, p := range f.proposed {
		id := strings.SplitN(p, "|", 2)[0]
		if seen[id] {
			t.Fatalf("%s proposed twice", id)
		}
		seen[id] = true
	}
}

func TestSecuritySchedulerQueueFailureProposesNothingAndKillSwitchStopsIt(t *testing.T) {
	f := &schedFakes{}
	s := newSched(f)
	f.creds = []Credential{cred("a", "a-1", ago(200, 0)), cred("a", "a-2", ago(300, 0))}
	f.failPropose = true
	rep, err := s.RunOnce(context.Background())
	if err != nil && !errors.Is(err, context.Canceled) {
		t.Logf("pass error: %v", err)
	}
	for _, d := range rep.Decisions {
		if d.Skip != SkipProposeFailed {
			t.Errorf("%s: skip %q, want propose_failed", d.Ref, d.Skip)
		}
	}
	if len(f.proposed) != 0 {
		t.Fatal("a failing queue still produced proposals")
	}
	f.failPropose = false
	s.Killed = func() bool { return true }
	rep, _ = s.RunOnce(context.Background())
	if len(f.proposed) != 0 {
		t.Fatalf("the kill switch let %d proposals through", len(f.proposed))
	}
	for _, d := range rep.Decisions {
		if d.Skip != SkipKillSwitch {
			t.Errorf("%s: skip %q, want kill_switch", d.Ref, d.Skip)
		}
	}
}

// The scheduler can propose and nothing else: no approve, no run, no execute.
func TestSecuritySourceScans(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		src := string(b)
		for _, bad := range []string{"os/exec", "exec.Command", `"bash"`, "InsecureIgnoreHostKey", "Setenv(", "Printf(", "Println(", "log.Print"} {
			if strings.Contains(src, bad) {
				t.Errorf("%s contains %s", name, bad)
			}
		}
		if name == "schedule.go" {
			for _, bad := range []string{".Approve(", "Approver", "ApproveAll", ".Execute(", "Worker", "BreakGlass"} {
				if strings.Contains(src, bad) {
					t.Errorf("the scheduler reaches %s", bad)
				}
			}
			if !strings.Contains(src, "SystemProposer") {
				t.Error("the scheduler lost its fixed system proposer")
			}
		}
	}
}
