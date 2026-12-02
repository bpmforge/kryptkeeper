// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package cryptoinventory

import "testing"

func TestBondPairingClass(t *testing.T) {
	cases := []struct {
		name  string
		attrs map[string]any
		want  string
	}{
		{"classic debug", map[string]any{"classic_key_type": 3}, BondClassDebug},
		{"le debug", map[string]any{"le_key_type": float64(4)}, BondClassDebug},
		{"peripheral debug", map[string]any{"peripheral_key_type": 4}, BondClassDebug},
		{"debug beats legacy", map[string]any{"classic_key_type": 3, "pin_length": 4}, BondClassDebug},
		{"classic combination", map[string]any{"classic_key_type": 0}, BondClassLegacy},
		{"classic 6", map[string]any{"classic_key_type": 6}, BondClassLegacy},
		{"pin", map[string]any{"classic_key_type": 8, "pin_length": 4}, BondClassLegacy},
		{"le unauth is not legacy", map[string]any{"le_key_type": 2}, BondClassUnauthenticated},
		{"le legacy", map[string]any{"le_key_type": 1}, BondClassLegacy},
		{"classic unauth p192", map[string]any{"classic_key_type": 4}, BondClassUnauthenticated},
		{"classic unauth p256", map[string]any{"classic_key_type": 7}, BondClassUnauthenticated},
		{"classic auth p192", map[string]any{"classic_key_type": 5}, BondClassAuthenticatedP192},
		{"classic auth p256", map[string]any{"classic_key_type": 8}, BondClassAuthenticatedP256},
		{"le auth sc", map[string]any{"le_key_type": 3}, BondClassAuthenticatedP256},
		{"empty", map[string]any{}, BondClassUnknown},
		{"nil", nil, BondClassUnknown},
	}
	for _, c := range cases {
		if got := BondPairingClass(c.attrs); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}
