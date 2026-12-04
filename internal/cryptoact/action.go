// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package cryptoact is the action engine of 2.0 (W46-02, D-381, D-383): the
// Action interface, the frozen plan and its hash, the registry of action
// types and the run store. Nothing here holds key material or a secret; a
// plan names resources by identifier and records state as short strings.
// Write credentials are resolved by an executor per run and never reach this
// package.
package cryptoact

import (
	"context"
	"errors"
)

// Class is the reversibility class of an action type (D-383).
type Class string

const (
	// ClassA is reversible: the prior state is recorded and restoring it is a
	// step the plan lists.
	ClassA Class = "A"
	// ClassB is compensated: a new object is created, the old one kept for a
	// stated period, and undo makes the old one current again.
	ClassB Class = "B"
	// ClassC is irreversible. No class C action ships in 2.0; the registry
	// refuses it.
	ClassC Class = "C"
)

// Valid reports whether c is a class an action may declare at all.
func (c Class) Valid() bool { return c == ClassA || c == ClassB || c == ClassC }

// Errors the engine returns. Messages never echo plan values.
var (
	ErrInvalidPlan      = errors.New("invalid action plan")
	ErrIrreversible     = errors.New("class C actions are refused")
	ErrInvalidAction    = errors.New("invalid action type")
	ErrDuplicateType    = errors.New("action type already registered")
	ErrUnknownType      = errors.New("unknown action type")
	ErrNoApproval       = errors.New("a run needs an approval id")
	ErrPlanHashMismatch = errors.New("plan hash differs from the approved hash")
	ErrPlanStale        = errors.New("plan is older than its freshness window")
	ErrBadTransition    = errors.New("illegal run state transition")
	ErrRunNotFound      = errors.New("action run not found")
	ErrResourceBusy     = errors.New("another run is active on this resource")
	// ErrPrecondition is returned by Execute or Undo when the world no longer
	// matches the plan's recorded precondition. The run stops and the engine
	// changes nothing further.
	ErrPrecondition = errors.New("precondition failed")
)

// PlanRequest names the one resource a dry run is asked about.
type PlanRequest struct {
	Tenant     string
	SourceID   string
	ResourceID string
}

// StepInput is what an executor receives for one step. RunID and Step.N form
// the idempotency key: a step run twice with the same pair must not act twice.
type StepInput struct {
	Tenant string
	RunID  string
	Plan   Plan
	Step   PlannedStep
}

// VerifyResult is the outcome of reading the resource back through the read
// credential and comparing it with the plan's expected state. Mismatches
// name fields only, never values.
type VerifyResult struct {
	OK         bool     `json:"ok"`
	Mismatches []string `json:"mismatches,omitempty"`
}

// Action is one action type. Implementations are the only code allowed to
// reach a WriteClient (see the tree-walk test).
type Action interface {
	// Type is the registry key, such as "crypto.key.enable_rotation".
	Type() string
	// Class declares the reversibility class; the registry refuses C.
	Class() Class
	// Plan is a read-only dry run for exactly one resource.
	Plan(ctx context.Context, req PlanRequest) (Plan, error)
	// Execute carries out one planned step, after re-reading its precondition.
	Execute(ctx context.Context, in StepInput) error
	// Verify reads the resource back and compares it with the plan.
	Verify(ctx context.Context, plan Plan) (VerifyResult, error)
	// Undo carries out one planned undo step.
	Undo(ctx context.Context, in StepInput) error
}

// WriteClient marks a client that can change state at a provider or host.
// Every type that implements it is tracked by the tree-walk test, which
// fails if any of its methods is called outside an Action implementation.
type WriteClient interface {
	IsWriteClient()
}
