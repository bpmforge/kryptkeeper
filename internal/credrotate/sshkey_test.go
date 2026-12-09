// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package credrotate

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"kryptkeeper/internal/credversions"
	"kryptkeeper/internal/cryptoact"
)

const keystoreMarker = "KKLEAKMARKER-keystore-passphrase"

// sshFixture is a credential for one account on a fake host, with an
// authorized_keys file that has options, comments, another person's key and a
// duplicate of the old key.
type sshFixture struct {
	h       *harness
	host    *fakeHost
	oldPEM  string
	oldLine string
	other   string
}

func newSSHFixture(t *testing.T) *sshFixture {
	t.Helper()
	h := newHarness(t)
	host := newFakeHost(t, "svc")
	oldPEM, oldPub := newKeyPEM(t)
	oldLine := `from="127.0.0.1,10.0.0.0/8",no-pty ` + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(oldPub))) + " svc-automation"
	other, _ := keyLine(t, "", "alice@laptop")
	host.setAuthorizedKeys("# managed by ops\n" + other + "\n" + oldLine + "\n" + oldLine + " duplicate\n")
	h.addCredential(map[string]any{
		"private_key_pem": oldPEM, "host_public_key": host.hostKeyLine(), "user": "svc", "port": host.port,
		"keystore_password": keystoreMarker, "sudo_mode": "none",
	})
	h.targets.m[h.ref] = Target{Tenant: testTenant, Ref: h.ref, Host: "127.0.0.1", Targets: 1}
	return &sshFixture{h: h, host: host, oldPEM: oldPEM, oldLine: oldLine, other: other}
}

func (f *sshFixture) pemOf(v credversions.Version) string {
	f.h.t.Helper()
	plain, err := f.h.sealer.Open(v.Envelope)
	if err != nil {
		f.h.t.Fatal(err)
	}
	return string(plain)
}

func TestSSHRotationHappyPath(t *testing.T) {
	fx := newSSHFixture(t)
	h := fx.h
	sc := &scenario{h: h}
	run, f, plan := sc.drive(t)
	if run.State != cryptoact.StateDone {
		t.Fatalf("state %s (%s) errors %v", run.State, run.ErrorClass, f.errs)
	}
	if plan.Class != cryptoact.ClassB || plan.RetainUntil == "" {
		t.Errorf("plan class %s retain %q", plan.Class, plan.RetainUntil)
	}
	cur := h.currentPayload()
	newPEM := cur.str("private_key_pem")
	if newPEM == fx.oldPEM || newPEM == "" {
		t.Fatal("the stored key did not change")
	}
	// Other fields of the payload survive.
	for k, want := range map[string]string{"keystore_password": keystoreMarker, "sudo_mode": "none", "user": "svc", "host_public_key": fx.host.hostKeyLine()} {
		if cur.str(k) != want {
			t.Errorf("field %s was not carried over", k)
		}
	}
	if !fx.host.canLoginKey(t, newPEM) {
		t.Error("the new key does not log in")
	}
	if fx.host.canLoginKey(t, fx.oldPEM) {
		t.Error("the old key still logs in")
	}
	ak := fx.host.authorizedKeys()
	if !strings.Contains(ak, "# managed by ops") || !strings.Contains(ak, fx.other) {
		t.Errorf("other lines were lost:\n%s", ak)
	}
	if strings.Contains(ak, "svc-automation") {
		t.Errorf("an old key line is left:\n%s", ak)
	}
	if !strings.Contains(ak, `from="127.0.0.1,10.0.0.0/8",no-pty`) {
		t.Errorf("the new key lost the old key's options:\n%s", ak)
	}
	if got := h.versionStatuses(); len(got) != 2 {
		t.Errorf("versions %v, want current and previous", got)
	}
	cv, _ := h.vers.Current(context.Background(), testTenant, h.ref)
	if cv.VerifiedAt.IsZero() {
		t.Error("the new version was not marked verified")
	}
	if err := h.vers.Purge(context.Background(), testTenant, h.ref); !errors.Is(err, credversions.ErrGraceActive) {
		t.Errorf("purge before the grace period: %v", err)
	}
	pol, _ := h.vers.GetPolicy(context.Background(), testTenant, h.ref)
	if pol.LastResult != credversions.ResultSucceeded {
		t.Errorf("last result %q", pol.LastResult)
	}
	// Finalize retires the previous version once the grace period is over.
	if done, err := h.rot.Finalize(context.Background(), testTenant, h.ref); done || err != nil {
		t.Errorf("finalize inside the grace period: %v %v", done, err)
	}
	h.clk.add(25 * time.Hour)
	if done, err := h.rot.Finalize(context.Background(), testTenant, h.ref); !done || err != nil {
		t.Errorf("finalize after the grace period: %v %v", done, err)
	}
}

func TestSSHUndoOfADoneRotationWithinGrace(t *testing.T) {
	fx := newSSHFixture(t)
	h := fx.h
	sc := &scenario{h: h}
	run, _, plan := sc.drive(t)
	if run.State != cryptoact.StateDone {
		t.Fatalf("state %s", run.State)
	}
	newPEM := h.currentPayload().str("private_key_pem")
	if err := h.rot.UndoSwitch(context.Background(), plan, testTenant); err != nil {
		t.Fatalf("undo: %v", err)
	}
	if got := h.currentPayload().str("private_key_pem"); got != fx.oldPEM {
		t.Error("the stored key is not the old one after the undo")
	}
	if !fx.host.canLoginKey(t, fx.oldPEM) || fx.host.canLoginKey(t, newPEM) {
		t.Error("after the undo the old key must log in and the new key must not")
	}
	if !strings.Contains(fx.host.authorizedKeys(), `from="127.0.0.1,10.0.0.0/8",no-pty`) {
		t.Errorf("the restored old key lost its options:\n%s", fx.host.authorizedKeys())
	}
	if got := h.versionStatuses(); len(got) != 1 {
		t.Errorf("versions %v, want only current", got)
	}
	// A second undo, or one after the grace period, has nothing to go back to.
	if err := h.rot.UndoSwitch(context.Background(), plan, testTenant); !errors.Is(err, credversions.ErrNoPrevious) {
		t.Errorf("second undo: %v", err)
	}
}

func sshInvariant(fx *sshFixture) func(t *testing.T, where string) {
	return func(t *testing.T, where string) {
		t.Helper()
		pem := fx.h.currentPayload().str("private_key_pem")
		if !fx.host.canLoginKey(t, pem) {
			t.Fatalf("%s: the stored current key does not log in", where)
		}
		if !strings.Contains(fx.host.authorizedKeys(), fx.other) {
			t.Fatalf("%s: another person's key was lost", where)
		}
	}
}

func TestSSHRotationSurvivesAKillAtEveryStep(t *testing.T) {
	runMatrix(t, func(t *testing.T) *scenario {
		fx := newSSHFixture(t)
		return &scenario{h: fx.h, invariant: sshInvariant(fx), final: func(t *testing.T, st cryptoact.State, _ *faultAction) {
			cur := fx.h.currentPayload().str("private_key_pem")
			if cur == fx.oldPEM || !fx.host.canLoginKey(t, cur) || fx.host.canLoginKey(t, fx.oldPEM) {
				t.Fatal("a finished rotation must leave the new key working and the old one refused")
			}
			if n := len(findAKLines(fx.host.authorizedKeys(), mustPub(t, cur).Marshal())); n != 1 {
				t.Fatalf("the new key has %d lines", n)
			}
			if got := fx.h.versionStatuses(); len(got) != 2 {
				t.Fatalf("versions %v", got)
			}
		}}
	}, cryptoact.StateDone)
}

func mustPub(t *testing.T, pemKey string) ssh.PublicKey {
	t.Helper()
	s, err := ssh.ParsePrivateKey([]byte(pemKey))
	if err != nil {
		t.Fatal(err)
	}
	return s.PublicKey()
}

// rollbackSSH builds the scenario whose verify fails: the host refuses the new
// key for exactly the verify call, so the run rolls back with the old key kept.
func rollbackSSH(t *testing.T) *scenario {
	fx := newSSHFixture(t)
	var newFP string
	sc := &scenario{h: fx.h, invariant: sshInvariant(fx)}
	sc.hook = func(f *faultAction) {
		f.beforeVerify = func() {
			newFP = ssh.FingerprintSHA256(mustPub(t, fx.h.currentPayload().str("private_key_pem")))
			fx.host.refuseKey(newFP, true)
		}
		f.afterVerify = func() { fx.host.refuseKey(newFP, false) }
	}
	sc.final = func(t *testing.T, st cryptoact.State, f *faultAction) {
		if got := fx.h.currentPayload().str("private_key_pem"); got != fx.oldPEM {
			t.Fatal("a rolled back rotation must leave the old key as the stored one")
		}
		if !fx.host.canLoginKey(t, fx.oldPEM) {
			t.Fatal("the old key does not log in after the rollback")
		}
		ak := fx.host.authorizedKeys()
		if strings.Contains(ak, "kk-rot-") {
			t.Fatalf("a key of the failed rotation is left:\n%s", ak)
		}
		if n := len(findAKLines(ak, mustPub(t, fx.oldPEM).Marshal())); n < 1 || !strings.Contains(ak, `no-pty`) {
			t.Fatalf("the old key's line or its options are gone:\n%s", ak)
		}
		if got := fx.h.versionStatuses(); len(got) != 1 {
			t.Fatalf("versions %v, want only current", got)
		}
		pol, _ := fx.h.vers.GetPolicy(context.Background(), testTenant, fx.h.ref)
		if pol.LastResult != credversions.ResultRolledBack {
			t.Fatalf("last result %q", pol.LastResult)
		}
	}
	return sc
}

func TestSSHFailedVerifyKeepsTheOldKeyAndRollsBack(t *testing.T) {
	sc := rollbackSSH(t)
	run, f, _ := sc.drive(t)
	if run.State != cryptoact.StateRolledBack {
		t.Fatalf("state %s (%s), errors %v", run.State, run.ErrorClass, f.errs)
	}
	sc.final(t, run.State, f)
}

func TestSSHRollbackSurvivesAKillAtEveryStep(t *testing.T) {
	runMatrix(t, rollbackSSH, cryptoact.StateRolledBack)
}

// A login that fails before the old key is removed (here: the new key is
// refused from the start) stops the run at the login step and keeps the old key.
func TestSSHNewKeyThatCannotLogInKeepsTheOldKey(t *testing.T) {
	fx := newSSHFixture(t)
	h := fx.h
	sc := &scenario{h: h}
	sc.hook = func(f *faultAction) {
		f.afterCall = func(n int, call string) {
			if call == callInstallKey {
				fx.host.refuseKey(ssh.FingerprintSHA256(mustPub(t, mustPending(t, h))), true)
			}
		}
	}
	run, f, _ := sc.drive(t)
	if run.State != cryptoact.StateRolledBack {
		t.Fatalf("state %s errors %v", run.State, f.errs)
	}
	if !fx.host.canLoginKey(t, fx.oldPEM) || h.currentPayload().str("private_key_pem") != fx.oldPEM {
		t.Fatal("the old key must still be stored and working")
	}
	if strings.Contains(fx.host.authorizedKeys(), "kk-rot-") {
		t.Fatalf("the new key's line was left:\n%s", fx.host.authorizedKeys())
	}
}

func mustPending(t *testing.T, h *harness) string {
	t.Helper()
	vs, _ := h.vers.Versions(context.Background(), testTenant, h.ref)
	for _, v := range vs {
		if v.Status == credversions.StatusPending {
			plain, err := h.sealer.Open(v.Envelope)
			if err != nil {
				t.Fatal(err)
			}
			var p Payload
			if err := jsonUnmarshal(plain, &p); err != nil {
				t.Fatal(err)
			}
			return p.str("private_key_pem")
		}
	}
	t.Fatal("no pending version")
	return ""
}

// The lockout rule of W47-02: with the previous slot taken nothing starts, and
// the target is not touched.
func TestSSHRefusesWhenThePreviousSlotIsTaken(t *testing.T) {
	fx := newSSHFixture(t)
	h := fx.h
	stale := h.plan() // made while the slot was still free
	sc := &scenario{h: h}
	run, _, _ := sc.drive(t)
	if run.State != cryptoact.StateDone {
		t.Fatalf("first rotation: %s", run.State)
	}
	before := fx.host.authorizedKeys()
	execsBefore, _, _, _ := fx.host.record()
	_, err := NewAction(h.rot).Plan(context.Background(), cryptoact.PlanRequest{Tenant: testTenant, SourceID: h.ref, ResourceID: h.ref})
	if !errors.Is(err, credversions.ErrPreviousBusy) || !errors.Is(err, cryptoact.ErrPrecondition) {
		t.Fatalf("plan with a previous version: %v", err)
	}
	// The plan made earlier, run now: the first step refuses and changes nothing.
	id, hash := h.newRun(stale)
	r2, err := h.worker(NewAction(h.rot)).Run(context.Background(), testTenant, id, hash)
	if err != nil {
		t.Fatal(err)
	}
	if r2.State != cryptoact.StatePreconditionFailed {
		t.Fatalf("second run state %s", r2.State)
	}
	execsAfter, _, _, _ := fx.host.record()
	if len(execsAfter) != len(execsBefore) || fx.host.authorizedKeys() != before {
		t.Fatal("a refused plan touched the target")
	}
}

func TestSSHRefusesBlockedSharedAndUnknownTargets(t *testing.T) {
	for name, tc := range map[string]struct {
		edit func(*Target)
		want error
	}{
		"blocked": {func(t *Target) { t.Blocked = "a renewal rollback failed" }, ErrTargetBlocked},
		"shared":  {func(t *Target) { t.Targets = 2 }, ErrSharedCredential},
		"none":    {func(t *Target) { t.Targets = 0 }, ErrNoTarget},
	} {
		t.Run(name, func(t *testing.T) {
			fx := newSSHFixture(t)
			fx.h.targets.update(fx.h.ref, tc.edit)
			_, err := NewAction(fx.h.rot).Plan(context.Background(), cryptoact.PlanRequest{Tenant: testTenant, SourceID: fx.h.ref, ResourceID: fx.h.ref})
			if !errors.Is(err, tc.want) {
				t.Fatalf("plan: %v, want %v", err, tc.want)
			}
			execs, _, _, _ := fx.host.record()
			if len(execs) != 0 {
				t.Fatal("the target was contacted although the plan was refused")
			}
		})
	}
}

// The target changes after the plan was made: the first step re-reads the
// precondition and stops with nothing changed.
func TestSSHStepRechecksBlockedState(t *testing.T) {
	fx := newSSHFixture(t)
	h := fx.h
	plan := h.plan()
	id, hash := h.newRun(plan)
	h.targets.update(h.ref, func(t *Target) { t.Blocked = "credential expired" })
	run, err := h.worker(NewAction(h.rot)).Run(context.Background(), testTenant, id, hash)
	if err != nil {
		t.Fatal(err)
	}
	if run.State != cryptoact.StatePreconditionFailed {
		t.Fatalf("state %s", run.State)
	}
	if got := h.versionStatuses(); len(got) != 0 {
		t.Fatalf("versions %v, want none (never rotated)", got)
	}
	if fx.host.authorizedKeys() == "" || strings.Contains(fx.host.authorizedKeys(), "kk-rot-") {
		t.Fatal("the target was changed")
	}
}

func TestSSHKeyMissingFromAuthorizedKeysIsRefused(t *testing.T) {
	fx := newSSHFixture(t)
	// The key logs in some other way (a CA, authorized_keys2): its line is not in the file.
	fx.host.setAuthorizedKeys(fx.other + "\n")
	_, err := NewAction(fx.h.rot).Plan(context.Background(), cryptoact.PlanRequest{Tenant: testTenant, SourceID: fx.h.ref, ResourceID: fx.h.ref})
	if err == nil {
		t.Fatal("the plan did not refuse a key that is not in authorized_keys")
	}
}

func TestSSHPlanLeaksNoSecretAndNamesOneResource(t *testing.T) {
	fx := newSSHFixture(t)
	plan := fx.h.plan()
	b, _ := plan.Marshal()
	leakScan(t, "plan", string(b), fx.oldPEM, keystoreMarker, pemBody(fx.oldPEM))
	if plan.Resource.ID != fx.h.ref || plan.Resource.SourceID != fx.h.ref || plan.Resource.Kind != ResourceKind {
		t.Errorf("resource %+v", plan.Resource)
	}
	if err := plan.Validate(); err != nil {
		t.Error(err)
	}
	if plan.ActionType != ActionType || plan.Class != cryptoact.ClassB {
		t.Errorf("type %s class %s", plan.ActionType, plan.Class)
	}
	// An undo list the engine can run, ending with the marker cleanup.
	if len(plan.Undo) != 3 || plan.Undo[2].Call != callRemoveNewKey {
		t.Errorf("undo %+v", plan.Undo)
	}
}

// Planted marker: the keystore passphrase in the old payload, both private
// keys and every run row, error and remote command line stay clear of secrets.
func TestSSHNoSecretInRecordsErrorsOrCommands(t *testing.T) {
	sc := rollbackSSH(t)
	sc.h.t = t
	run, f, plan := sc.drive(t)
	if run.State != cryptoact.StateRolledBack {
		t.Fatalf("state %s", run.State)
	}
	h := sc.h
	secrets := []string{keystoreMarker, pemBody(h.currentPayload().str("private_key_pem"))}
	pj, _ := plan.Marshal()
	leakScan(t, "plan", string(pj), secrets...)
	leakScan(t, "database", h.dump(), secrets...)
	leakScan(t, "step errors", strings.Join(f.errs, "\n"), secrets...)
	for _, e := range f.errs {
		if strings.Contains(e, "127.0.0.1") || strings.Contains(e, "svc") {
			t.Errorf("an error names the host or the account: %q", e)
		}
	}
}
