// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package cryptoact

import "context"

// A Preview executor has not been run against a real system of the kind it
// targets (D-380, docs/release/PREVIEW_REGISTER.md). An executor says so with
// Preview() when the whole type is Preview, or with PreviewPlan when it depends
// on the plan (a credential kind, a source's provider). Wrappers implement
// PreviewPlan so that embedding does not hide the answer.

type previewByPlan interface {
	PreviewPlan(ctx context.Context, tenant string, p Plan) bool
}

type previewByType interface{ Preview() bool }

// IsPreview reports whether a, running p for the tenant, is Preview.
func IsPreview(ctx context.Context, a Action, tenant string, p Plan) bool {
	switch v := a.(type) {
	case previewByPlan:
		return v.PreviewPlan(ctx, tenant, p)
	case previewByType:
		return v.Preview()
	}
	return false
}

// PreviewPlan passes the wrapped action's answer through.
func (w ReversibleB) PreviewPlan(ctx context.Context, tenant string, p Plan) bool {
	return IsPreview(ctx, w.Action, tenant, p)
}
