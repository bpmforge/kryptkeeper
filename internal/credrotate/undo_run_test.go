// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package credrotate

import (
	"context"
	"testing"
	"time"

	"kryptkeeper/internal/cryptoact"
)

// undoAsRun is what the run API and the approval queue do for a done rotation:
// invert its plan into a new proposal, run it through the real worker with the
// wrapper the hub registers, and return the finished run.
func undoAsRun(t *testing.T, h *harness, plan cryptoact.Plan) (cryptoact.Run, cryptoact.Plan) {
	t.Helper()
	act := NewAction(h.rot)
	rev := cryptoact.ReversibleB{Action: act, VerifyReverted: act.Verify, CanUndo: h.rot.UndoAllowed}
	if !cryptoact.IsInvertibleB(rev) {
		t.Fatal("the wrapped rotation is not invertible")
	}
	inv, err := cryptoact.InvertedPlanFor(plan, h.clk.now(), func(typ string) bool { return typ == ActionType })
	if err != nil {
		t.Fatalf("invert: %v", err)
	}
	if !cryptoact.IsInverted(inv) || inv.Steps[0].Call != plan.Undo[0].Call {
		t.Fatalf("inverted plan: %+v", inv)
	}
	id, hash := h.newRun(inv)
	run, err := h.worker(rev).Run(context.Background(), testTenant, id, hash)
	if err != nil {
		t.Fatalf("undo run: %v", err)
	}
	return run, inv
}

func TestSSHUndoOfADoneRotationAsANewRun(t *testing.T) {
	fx := newSSHFixture(t)
	h := fx.h
	run, _, plan := (&scenario{h: h}).drive(t)
	if run.State != cryptoact.StateDone {
		t.Fatalf("state %s", run.State)
	}
	newPEM := h.currentPayload().str("private_key_pem")
	undo, inv := undoAsRun(t, h, plan)
	if undo.State != cryptoact.StateDone {
		t.Fatalf("undo run ended %s (%s)", undo.State, undo.ErrorClass)
	}
	if got := h.currentPayload().str("private_key_pem"); got != fx.oldPEM {
		t.Error("the stored key is not the old one after the undo run")
	}
	if !fx.host.canLoginKey(t, fx.oldPEM) || fx.host.canLoginKey(t, newPEM) {
		t.Error("after the undo run the old key must log in and the new key must not")
	}
	if undo.Verify == nil || !undo.Verify.OK {
		t.Errorf("the undo run did not verify: %+v", undo.Verify)
	}
	pj, _ := inv.Marshal()
	leakScan(t, "inverted plan", string(pj), fx.oldPEM, newPEM)
	leakScan(t, "database", h.dump(), fx.oldPEM, newPEM)
}

func TestAppRoleUndoOfADoneRotationAsANewRun(t *testing.T) {
	fx := newAppRoleFixture(t)
	run, _, plan := (&scenario{h: fx.h}).drive(t)
	if run.State != cryptoact.StateDone {
		t.Fatalf("state %s", run.State)
	}
	newSID := fx.h.currentPayload().str("secret_id")
	undo, _ := undoAsRun(t, fx.h, plan)
	if undo.State != cryptoact.StateDone {
		t.Fatalf("undo run ended %s (%s)", undo.State, undo.ErrorClass)
	}
	if fx.h.currentPayload().str("secret_id") != oldSecretIDVal || !fx.vault.canLogin(oldSecretIDVal) {
		t.Fatal("the old secret id must be current and working after the undo run")
	}
	if fx.vault.canLogin(newSID) || fx.vault.count() != 1 {
		t.Fatal("the new secret id must be destroyed by the undo run")
	}
}

func TestPasswordUndoOfADoneRotationAsANewRun(t *testing.T) {
	fx := newPasswordFixture(t)
	run, _, plan := (&scenario{h: fx.h}).drive(t)
	if run.State != cryptoact.StateDone {
		t.Fatal(run.State)
	}
	undo, _ := undoAsRun(t, fx.h, plan)
	if undo.State != cryptoact.StateDone {
		t.Fatalf("undo run ended %s (%s)", undo.State, undo.ErrorClass)
	}
	if !fx.host.canLoginPassword(t, oldPasswordMarker) || fx.h.currentPayload().str("password") != oldPasswordMarker {
		t.Fatal("the undo run did not restore the old password")
	}
}

// An undo run proposed after the previous version was dropped is refused before
// it changes anything.
func TestUndoRunAfterTheGraceEndsRefusedWithNothingChanged(t *testing.T) {
	fx := newSSHFixture(t)
	run, _, plan := (&scenario{h: fx.h}).drive(t)
	if run.State != cryptoact.StateDone {
		t.Fatal(run.State)
	}
	fx.h.clk.add(25 * time.Hour) // the grace period is over
	if done, err := fx.h.rot.Finalize(context.Background(), testTenant, fx.h.ref); !done || err != nil {
		t.Fatalf("finalize: %v %v", done, err)
	}
	undo, _ := undoAsRun(t, fx.h, plan)
	if undo.State != cryptoact.StatePreconditionFailed {
		t.Fatalf("an undo after the previous version was dropped ended %s, want precondition_failed (nothing changed)", undo.State)
	}
	if !fx.host.canLoginKey(t, fx.h.currentPayload().str("private_key_pem")) {
		t.Fatal("the refused undo run changed the stored credential")
	}
}
