// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"fmt"
	"time"

	"kryptkeeper/internal/bootstrap"
	"kryptkeeper/internal/cryptoact"
)

// gatedAction re-checks bootstrap.HostGate before every forward step of a host
// or credential run (W47-14). The approval checked the kill switch, the tenant
// switch, the resource and its Blocked state once; the worker re-reads only the
// kill switch between steps. A tenant that switches actions off, or a target
// that becomes Blocked, while a run is in the middle stops at the next step
// boundary instead of finishing. The check is the gate's own (caps off: the run
// already holds the resource), and it fails closed: a gate that is not wired or
// cannot be read refuses.
//
// Only Execute is gated. Undo steps are the worker's rollback of a run that is
// already going wrong, and a refused rollback is how a target is left half way.
// An undo run proposed after a done run executes through Execute and is gated
// like any forward run, as it is approved like one.
type gatedAction struct {
	cryptoact.Action
	gate *bootstrap.HostGate
	now  func() time.Time
}

func gateAction(a cryptoact.Action, gate *bootstrap.HostGate) cryptoact.Action {
	return gatedAction{Action: a, gate: gate, now: time.Now}
}

// InvertsClassB passes the wrapped action's answer through.
func (g gatedAction) InvertsClassB() bool {
	i, ok := g.Action.(cryptoact.Invertible)
	return ok && i.InvertsClassB()
}

// PreviewPlan passes the wrapped action's answer through.
func (g gatedAction) PreviewPlan(ctx context.Context, tenant string, p cryptoact.Plan) bool {
	return cryptoact.IsPreview(ctx, g.Action, tenant, p)
}

func (g gatedAction) Execute(ctx context.Context, in cryptoact.StepInput) error {
	if err := g.gate.Check(ctx, in.Tenant, in.Plan, g.now(), false); err != nil {
		// The gate's messages are fixed sentences; none holds a plan value.
		return fmt.Errorf("%w: %v", cryptoact.ErrPrecondition, err)
	}
	return g.Action.Execute(ctx, in)
}
