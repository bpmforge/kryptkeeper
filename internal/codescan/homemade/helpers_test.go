// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package homemade

import (
	"testing"

	"kryptkeeper/internal/codescan/rules"
)

func mustRules(t testing.TB) *rules.Set {
	t.Helper()
	rs, err := rules.Load()
	if err != nil {
		t.Fatal(err)
	}
	return rs
}
