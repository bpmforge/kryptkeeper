// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package credrotate

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"kryptkeeper/internal/credversions"
	"kryptkeeper/internal/cryptoact"
)

const (
	oldPasswordMarker = "KKLEAKMARKER-old-password-1"
	// plantedPassword is what the rotation generates: the test's entropy
	// source maps to exactly these 32 characters.
	plantedPassword = "KKLEAKMARKER-new-password-PTMKM2"
)

// plantedRand returns bytes that randomString maps to plantedPassword.
func plantedRand(t testing.TB) io.Reader {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789-_.:+="
	var b []byte
	for _, r := range plantedPassword {
		i := strings.IndexRune(alphabet, r)
		if i < 0 {
			t.Fatalf("planted password has %q outside the alphabet", r)
		}
		b = append(b, byte(i))
	}
	return bytes.NewReader(b)
}

type passwordFixture struct {
	h    *harness
	host *fakeHost
}

func newPasswordFixture(t *testing.T) *passwordFixture {
	t.Helper()
	h := newHarness(t)
	host := newFakeHost(t, "svc")
	host.setPassword(oldPasswordMarker)
	h.addCredential(map[string]any{
		"user": "svc", "password": oldPasswordMarker, "host_public_key": host.hostKeyLine(), "port": host.port, "keystore_password": keystoreMarker,
	})
	h.targets.m[h.ref] = Target{Tenant: testTenant, Ref: h.ref, Host: "127.0.0.1", Targets: 1}
	h.rot.Rand = plantedRand(t)
	return &passwordFixture{h: h, host: host}
}

// anyStoredPasswordWorks is the invariant for a password: one value on the
// target at a time, so one of the stored versions must log in.
func (fx *passwordFixture) anyStoredPasswordWorks(t *testing.T, where string) {
	t.Helper()
	vs, err := fx.h.vers.Versions(context.Background(), testTenant, fx.h.ref)
	if err != nil {
		t.Fatal(err)
	}
	if len(vs) == 0 {
		if !fx.host.canLoginPassword(t, fx.h.currentPayload().str("password")) {
			t.Fatalf("%s: the stored password does not log in", where)
		}
		return
	}
	for _, v := range vs {
		plain, err := fx.h.sealer.Open(v.Envelope)
		if err != nil {
			t.Fatal(err)
		}
		var p Payload
		if err := jsonUnmarshal(plain, &p); err != nil {
			t.Fatal(err)
		}
		if fx.host.canLoginPassword(t, p.str("password")) {
			return
		}
	}
	t.Fatalf("%s: none of the stored passwords logs in", where)
}

func TestPasswordRotationHappyPath(t *testing.T) {
	fx := newPasswordFixture(t)
	sc := &scenario{h: fx.h}
	run, f, plan := sc.drive(t)
	if run.State != cryptoact.StateDone {
		t.Fatalf("state %s (%s) errors %v", run.State, run.ErrorClass, f.errs)
	}
	cur := fx.h.currentPayload()
	if cur.str("password") != plantedPassword {
		t.Fatal("the stored password is not the generated one")
	}
	if cur.str("keystore_password") != keystoreMarker {
		t.Error("another payload field was lost")
	}
	if !fx.host.canLoginPassword(t, plantedPassword) || fx.host.canLoginPassword(t, oldPasswordMarker) {
		t.Error("the new password must log in and the old one must not")
	}
	if got := fx.h.versionStatuses(); len(got) != 2 {
		t.Errorf("versions %v", got)
	}
	if plan.Steps[1].Params["input"] != "standard input" {
		t.Errorf("the plan does not say the password goes on standard input: %+v", plan.Steps[1])
	}
}

// The new and the old password are on standard input of passwd and nowhere
// else: not in a command line, not in an environment request, not in a plan.
func TestPasswordNeverInArgumentsEnvironmentOrProcessList(t *testing.T) {
	fx := newPasswordFixture(t)
	sc := &scenario{h: fx.h}
	run, f, plan := sc.drive(t)
	if run.State != cryptoact.StateDone {
		t.Fatalf("state %s errors %v", run.State, f.errs)
	}
	execs, envs, ptys, passwdIn := fx.host.record()
	if len(passwdIn) != 1 {
		t.Fatalf("passwd ran %d times, want once", len(passwdIn))
	}
	if string(passwdIn[0]) != oldPasswordMarker+"\n"+plantedPassword+"\n"+plantedPassword+"\n" {
		t.Error("standard input of passwd is not current, new, new")
	}
	if envs != 0 || ptys != 0 {
		t.Errorf("the client sent %d environment and %d terminal requests", envs, ptys)
	}
	all := strings.Join(execs, "\n") // every command line the remote's process list could have shown
	leakScan(t, "remote command lines", all, oldPasswordMarker, plantedPassword, "KKLEAKMARKER")
	if !strings.Contains(all, "'passwd'") || strings.Contains(all, "passwd '") {
		t.Errorf("passwd must be called with no arguments: %q", all)
	}
	pj, _ := plan.Marshal()
	leakScan(t, "plan", string(pj), oldPasswordMarker, plantedPassword, keystoreMarker)
	leakScan(t, "database", fx.h.dump(), oldPasswordMarker, plantedPassword, keystoreMarker)
	leakScan(t, "errors", strings.Join(f.errs, "\n"), oldPasswordMarker, plantedPassword)
}

func TestPasswordRotationSurvivesAKillAtEveryStep(t *testing.T) {
	runMatrix(t, func(t *testing.T) *scenario {
		fx := newPasswordFixture(t)
		return &scenario{h: fx.h, invariant: func(t *testing.T, where string) { fx.anyStoredPasswordWorks(t, where) },
			final: func(t *testing.T, st cryptoact.State, _ *faultAction) {
				if !fx.host.canLoginPassword(t, fx.h.currentPayload().str("password")) || fx.host.canLoginPassword(t, oldPasswordMarker) {
					t.Fatal("a finished rotation must leave the new password working and the old one refused")
				}
			}}
	}, cryptoact.StateDone)
}

// passwd refuses (a password policy): nothing changed, the old password stays.
func TestPasswordChangeRefusedByTheTargetRollsBack(t *testing.T) {
	fx := newPasswordFixture(t)
	fx.host.passwdFail = true
	sc := &scenario{h: fx.h}
	run, f, _ := sc.drive(t)
	if run.State != cryptoact.StateRolledBack {
		t.Fatalf("state %s errors %v", run.State, f.errs)
	}
	if !fx.host.canLoginPassword(t, oldPasswordMarker) || fx.h.currentPayload().str("password") != oldPasswordMarker {
		t.Fatal("the old password must still be stored and working")
	}
	if got := fx.h.versionStatuses(); len(got) != 1 {
		t.Fatalf("versions %v", got)
	}
}

func rollbackPassword(t *testing.T) *scenario {
	fx := newPasswordFixture(t)
	sc := &scenario{h: fx.h, invariant: func(t *testing.T, where string) { fx.anyStoredPasswordWorks(t, where) }}
	sc.hook = func(f *faultAction) {
		f.beforeVerify = func() { fx.host.refusePassword(plantedPassword, true) }
		f.afterVerify = func() { fx.host.refusePassword(plantedPassword, false) }
	}
	sc.final = func(t *testing.T, st cryptoact.State, _ *faultAction) {
		if !fx.host.canLoginPassword(t, oldPasswordMarker) || fx.host.canLoginPassword(t, plantedPassword) {
			t.Fatal("after the rollback the old password must log in and the new one must not")
		}
		if fx.h.currentPayload().str("password") != oldPasswordMarker {
			t.Fatal("the stored password is not the old one")
		}
		if got := fx.h.versionStatuses(); len(got) != 1 {
			t.Fatalf("versions %v", got)
		}
	}
	return sc
}

func TestPasswordFailedVerifyKeepsTheOldPassword(t *testing.T) {
	runMatrix(t, rollbackPassword, cryptoact.StateRolledBack)
}

func TestPasswordUndoOfADoneRotation(t *testing.T) {
	fx := newPasswordFixture(t)
	sc := &scenario{h: fx.h}
	run, _, plan := sc.drive(t)
	if run.State != cryptoact.StateDone {
		t.Fatal(run.State)
	}
	if err := fx.h.rot.UndoSwitch(context.Background(), plan, testTenant); err != nil {
		t.Fatal(err)
	}
	if !fx.host.canLoginPassword(t, oldPasswordMarker) || fx.h.currentPayload().str("password") != oldPasswordMarker {
		t.Fatal("undo did not restore the old password")
	}
}

func TestPasswordPlanRefusals(t *testing.T) {
	for name, tc := range map[string]struct {
		edit func(*fakeHost, *harness)
		want error
	}{
		"blocked": {func(_ *fakeHost, h *harness) { h.targets.update(h.ref, func(t *Target) { t.Blocked = "x" }) }, ErrTargetBlocked},
		"shared":  {func(_ *fakeHost, h *harness) { h.targets.update(h.ref, func(t *Target) { t.Targets = 3 }) }, ErrSharedCredential},
	} {
		t.Run(name, func(t *testing.T) {
			fx := newPasswordFixture(t)
			tc.edit(fx.host, fx.h)
			if _, err := NewAction(fx.h.rot).Plan(context.Background(), cryptoact.PlanRequest{Tenant: testTenant, SourceID: fx.h.ref, ResourceID: fx.h.ref}); !errors.Is(err, tc.want) {
				t.Fatalf("plan: %v", err)
			}
		})
	}
	t.Run("a password with a newline cannot travel on stdin", func(t *testing.T) {
		fx := newPasswordFixture(t)
		fx.h.rot.Sealer = fx.h.sealer
		fx.host.setPassword("two\nlines")
		fx.h.db.Exec(`DELETE FROM outbound_credentials`)
		fx.h.addCredential(map[string]any{"user": "svc", "password": "two\nlines", "host_public_key": fx.host.hostKeyLine(), "port": fx.host.port})
		if _, err := NewAction(fx.h.rot).Plan(context.Background(), cryptoact.PlanRequest{Tenant: testTenant, SourceID: fx.h.ref, ResourceID: fx.h.ref}); err == nil {
			t.Fatal("planned a password that cannot be passed on standard input")
		}
	})
}

func TestPasswordLockoutRule(t *testing.T) {
	fx := newPasswordFixture(t)
	stale := fx.h.plan()
	sc := &scenario{h: fx.h}
	if run, _, _ := sc.drive(t); run.State != cryptoact.StateDone {
		t.Fatal(run.State)
	}
	_, _, _, before := fx.host.record()
	id, hash := fx.h.newRun(stale)
	r2, err := fx.h.worker(NewAction(fx.h.rot)).Run(context.Background(), testTenant, id, hash)
	if err != nil {
		t.Fatal(err)
	}
	if r2.State != cryptoact.StatePreconditionFailed {
		t.Fatalf("state %s", r2.State)
	}
	_, _, _, after := fx.host.record()
	if len(after) != len(before) {
		t.Fatal("passwd ran although the previous slot was taken")
	}
	if _, err := fx.h.vers.BeginRotation(context.Background(), testTenant, fx.h.ref, "x"); !errors.Is(err, credversions.ErrInvalidEnvelope) && err == nil {
		t.Fatal("begin rotation accepted junk")
	}
}
