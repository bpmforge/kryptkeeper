// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package cryptoact

import "context"

type rollbackKey struct{}

// WithRollback marks a context as belonging to the undo steps of a run that
// already started. The worker sets it around Action.Undo; nothing reachable
// from an API can. The write-credential resolver reads it: an in-flight run's
// rollback may use a still-attached credential while the kill switch, the
// tenant switch or the source switch is off, so a stopped run is not left
// half-done. New runs and forward steps never carry the mark.
func WithRollback(ctx context.Context) context.Context {
	return context.WithValue(ctx, rollbackKey{}, true)
}

// IsRollback reports whether ctx was marked by WithRollback.
func IsRollback(ctx context.Context) bool {
	v, _ := ctx.Value(rollbackKey{}).(bool)
	return v
}
