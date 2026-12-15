// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package delivery

import (
	"strings"
	"testing"
)

func TestOpsgenieIsRemovedNotUnknown(t *testing.T) {
	d, ok := Deprecated("kryptkeeper.opsgenie")
	if !ok || d.Removal != "2.0" || !d.Removed || d.Reason == "" {
		t.Fatalf("opsgenie entry = %+v, %v", d, ok)
	}
	msg, ok := RemovedMessage("kryptkeeper.opsgenie")
	if !ok || !strings.Contains(msg, "removed in 2.0") || !strings.Contains(msg, "PagerDuty") {
		t.Fatalf("removed message = %q, %v", msg, ok)
	}
	if _, ok := Deprecated("kryptkeeper.pagerduty"); ok {
		t.Fatal("pagerduty must not be deprecated")
	}
	if _, ok := RemovedMessage("kryptkeeper.pagerduty"); ok {
		t.Fatal("pagerduty must not be removed")
	}
}
