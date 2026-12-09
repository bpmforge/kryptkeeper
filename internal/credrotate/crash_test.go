// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package credrotate

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"kryptkeeper/internal/cryptoact"
)

// scenario is one rotation set up on a fresh harness. hook installs the fault
// injection that is part of the scenario (not the crash); invariant is checked
// at every crash point; final after the run ends.
type scenario struct {
	h         *harness
	hook      func(f *faultAction)
	invariant func(t *testing.T, where string)
	final     func(t *testing.T, state cryptoact.State, f *faultAction)
	secrets   []func() string // values that must appear nowhere
}

func (sc *scenario) wrap(crashAt int, cancel func()) *faultAction {
	f := &faultAction{Action: NewAction(sc.h.rot), crashAt: crashAt, cancel: cancel}
	if sc.hook != nil {
		sc.hook(f)
	}
	return f
}

// drive runs a new run to the end with no crash.
func (sc *scenario) drive(t *testing.T) (cryptoact.Run, *faultAction, cryptoact.Plan) {
	t.Helper()
	plan := sc.h.plan()
	id, hash := sc.h.newRun(plan)
	f := sc.wrap(0, func() {})
	run, err := sc.h.worker(f).Run(context.Background(), testTenant, id, hash)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	return run, f, plan
}

// runMatrix runs the scenario once to see how many step calls it makes and what
// it ends in, then once more for each call with the hub killed right after the
// call applied and before the worker recorded it, checks the invariant at that
// point, resumes with a fresh worker and checks the run ends the same way.
func runMatrix(t *testing.T, build func(t *testing.T) *scenario, want cryptoact.State) {
	t.Helper()
	base := build(t)
	run, f, plan := base.drive(t)
	if run.State != want {
		t.Fatalf("baseline ended %s (%s), want %s; errors %v", run.State, run.ErrorClass, want, f.errs)
	}
	base.final(t, run.State, f)
	total := f.calls
	if total < 3 {
		t.Fatalf("only %d step calls; the scenario does not exercise the steps", total)
	}
	_ = plan
	for k := 1; k <= total; k++ {
		t.Run(fmt.Sprintf("kill_after_call_%d", k), func(t *testing.T) {
			sc := build(t)
			plan := sc.h.plan()
			id, hash := sc.h.newRun(plan)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			f := sc.wrap(k, cancel)
			_, err := sc.h.worker(f).Run(ctx, testTenant, id, hash)
			if err == nil {
				t.Fatalf("the run was not interrupted at call %d", k)
			}
			sc.invariant(t, fmt.Sprintf("after the kill at call %d", k))
			// A fresh hub: a new worker, no memory of the crash.
			f2 := sc.wrap(0, func() {})
			got, err := sc.h.worker(f2).Run(context.Background(), testTenant, id, hash)
			if err != nil {
				t.Fatalf("resume: %v", err)
			}
			if got.State != want {
				t.Fatalf("resumed run ended %s (%s), want %s", got.State, got.ErrorClass, want)
			}
			sc.invariant(t, "after the resume")
			sc.final(t, got.State, f2)
		})
	}
}

// leakScan fails when any value of vals is in text.
func leakScan(t *testing.T, what, text string, vals ...string) {
	t.Helper()
	for _, v := range vals {
		if v != "" && strings.Contains(text, v) {
			t.Errorf("%s holds a secret (%d bytes)", what, len(v))
		}
	}
}

var _ = time.Second
