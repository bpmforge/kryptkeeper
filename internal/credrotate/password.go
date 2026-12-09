// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package credrotate

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"kryptkeeper/internal/credversions"
	"kryptkeeper/internal/cryptoact"
)

const (
	passwordLen = 32
	// passwdCommand is the whole command line of a password change. The old
	// and the new password reach it on standard input only, so neither is in
	// an argument, an environment variable or the remote process list.
	passwdCommand = "passwd"
)

// passwordUsable refuses a password that cannot travel on standard input as
// one line each.
func passwordUsable(pw string) bool {
	return pw != "" && !strings.ContainsAny(pw, "\r\n\x00")
}

// loginPassword logs in as the account with a password and runs a no-op.
func (j *job) loginPassword(ctx context.Context, p Payload, pw string) (Shell, error) {
	if !passwordUsable(pw) {
		return nil, ErrNotRotatable
	}
	b := []byte(pw)
	defer clear(b)
	sh, err := j.dial(ctx, p, nil, b)
	if err != nil {
		return nil, err
	}
	if _, err := sh.RunStdin(ctx, nil, "sh", "-c", checkLoginScript); err != nil {
		_ = sh.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, ErrLoginFailed
	}
	return sh, nil
}

// changePasswordOver runs passwd over an open login: current, new, new.
func changePasswordOver(ctx context.Context, sh Shell, current, next string) error {
	in := []byte(current + "\n" + next + "\n" + next + "\n")
	defer clear(in)
	if _, err := sh.RunStdin(ctx, in, passwdCommand); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return ErrRemote // the remote's own words can echo what was typed
	}
	return nil
}

func (j *job) describePassword(ctx context.Context) (before, after map[string]string, steps, undo []cryptoact.PlannedStep, err error) {
	st, err := j.r.state(ctx, j.tenant, j.ref)
	if err != nil {
		return
	}
	p, err := j.r.open(st.cur)
	if err != nil {
		return
	}
	sh, err := j.loginPassword(ctx, p, p.str("password"))
	if err != nil {
		return
	}
	_ = sh.Close()
	common := map[string]string{"tenant": j.tenant, "kind": string(KindPassword), "account": p.str("user"), "host": j.target.Host}
	with := func(extra map[string]string) map[string]string {
		m := map[string]string{}
		for k, v := range common {
			m[k] = v
		}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	before = with(map[string]string{"version": strconv.Itoa(st.cur.Number), "login": "works"})
	after = with(map[string]string{"new_value": "a new random value, passed on standard input only", "old_value": "kept as the previous version until the grace period ends"})
	steps = []cryptoact.PlannedStep{
		{Call: callStagePassword, Params: with(nil), Precondition: map[string]string{"previous_slot": "free", "target": "not blocked"}, Expect: map[string]string{"pending_version": "staged"}},
		{Call: callChangePassword, Params: with(map[string]string{"command": passwdCommand, "input": "standard input"}), Expect: map[string]string{"login_with_new_value": "ok"}},
		{Call: callSwitch, Params: with(nil), Expect: map[string]string{"current_version": "the new value"}},
	}
	undo = []cryptoact.PlannedStep{
		{Call: callRevertPassword, Params: with(map[string]string{"command": passwdCommand, "input": "standard input"}), Expect: map[string]string{"login_with_old_value": "ok"}},
		{Call: callSwitchBack, Params: with(nil), Expect: map[string]string{"current_version": "the old value"}},
	}
	return before, after, steps, undo, nil
}

// stagePassword makes the new password and stages it as the pending version
// before the account is touched. A pending version already there means the
// step ran before and was not recorded.
func (j *job) stagePassword(ctx context.Context) error {
	st, err := j.r.state(ctx, j.tenant, j.ref)
	if err != nil {
		return err
	}
	if st.inFlight() {
		return nil
	}
	if !st.idle() {
		return fmt.Errorf("%w: %w", cryptoact.ErrPrecondition, credversions.ErrPreviousBusy)
	}
	if err := j.targetOK(); err != nil {
		return err
	}
	p, err := j.r.open(st.cur)
	if err != nil {
		return err
	}
	if !passwordUsable(p.str("password")) {
		return ErrNotRotatable
	}
	pw, err := j.r.randomString(passwordLen)
	if err != nil {
		return err
	}
	np := p.clone()
	np.set("password", pw)
	env, err := j.r.seal(np)
	if err != nil {
		return err
	}
	if _, err := j.r.Versions.BeginRotation(ctx, j.tenant, j.ref, env); err != nil {
		return mapBusy(err)
	}
	return nil
}

func mapBusy(err error) error {
	if errors.Is(err, credversions.ErrPreviousBusy) {
		return fmt.Errorf("%w: %w", cryptoact.ErrPrecondition, err)
	}
	return err
}

// changePassword changes the account's own password over its own session. A
// login that works with the new password means an earlier attempt already
// changed it, which makes the step safe to run again.
func (j *job) changePassword(ctx context.Context) error {
	st, err := j.r.state(ctx, j.tenant, j.ref)
	if err != nil {
		return err
	}
	if st.switched() {
		return nil
	}
	if !st.hasPend {
		return fmt.Errorf("%w: %w", cryptoact.ErrPrecondition, credversions.ErrNoPending)
	}
	p, err := j.r.open(st.cur)
	if err != nil {
		return err
	}
	np, err := j.r.open(*st.pending)
	if err != nil {
		return err
	}
	oldPW, newPW := p.str("password"), np.str("password")
	if !passwordUsable(newPW) {
		return ErrNotRotatable
	}
	sh, err := j.loginPassword(ctx, p, oldPW)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if sh2, err2 := j.loginPassword(ctx, np, newPW); err2 == nil {
			return sh2.Close() // changed by an earlier attempt
		}
		return err
	}
	defer sh.Close()
	return changePasswordOver(ctx, sh, oldPW, newPW)
}

// verifyPassword is the login with the stored current password.
func (j *job) verifyPassword(ctx context.Context) (cryptoact.VerifyResult, error) {
	st, err := j.r.state(ctx, j.tenant, j.ref)
	if err != nil {
		return cryptoact.VerifyResult{}, err
	}
	p, err := j.r.open(st.cur)
	if err != nil {
		return cryptoact.VerifyResult{}, err
	}
	sh, err := j.loginPassword(ctx, p, p.str("password"))
	if err != nil {
		if ctx.Err() != nil {
			return cryptoact.VerifyResult{}, ctx.Err()
		}
		return cryptoact.VerifyResult{Mismatches: []string{"login"}}, nil
	}
	_ = sh.Close()
	return cryptoact.VerifyResult{OK: true}, nil
}

// revertPassword puts the old password back on the account, whichever of the
// two the account has now. With nothing in progress it does nothing.
func (j *job) revertPassword(ctx context.Context) error {
	st, err := j.r.state(ctx, j.tenant, j.ref)
	if err != nil {
		return err
	}
	var oldP, newP Payload
	switch {
	case st.hasPend:
		if oldP, err = j.r.open(st.cur); err != nil {
			return err
		}
		if newP, err = j.r.open(*st.pending); err != nil {
			return err
		}
	case st.switched():
		if newP, err = j.r.open(st.cur); err != nil {
			return err
		}
		if oldP, err = j.r.open(*st.prev); err != nil {
			return err
		}
	default:
		return nil
	}
	oldPW, newPW := oldP.str("password"), newP.str("password")
	if sh, err := j.loginPassword(ctx, newP, newPW); err == nil {
		defer sh.Close()
		return changePasswordOver(ctx, sh, newPW, oldPW)
	} else if ctx.Err() != nil {
		return ctx.Err()
	}
	sh, err := j.loginPassword(ctx, oldP, oldPW)
	if err != nil {
		return err // neither works: needs an operator
	}
	return sh.Close()
}
