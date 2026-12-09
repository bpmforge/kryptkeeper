// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package cryptoact

import (
	"context"
	"testing"
)

type previewTyped struct{ Action }

func (previewTyped) Preview() bool { return true }

func TestIsPreviewSeesThroughReversibleB(t *testing.T) {
	ctx := context.Background()
	if !IsPreview(ctx, previewTyped{}, "t", Plan{}) || !IsPreview(ctx, ReversibleB{Action: previewTyped{}}, "t", Plan{}) {
		t.Fatal("a Preview executor lost its label")
	}
	if IsPreview(ctx, ReversibleB{}, "t", Plan{}) {
		t.Fatal("an executor that says nothing is not Preview")
	}
}
