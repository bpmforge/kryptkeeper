// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package cryptopolicy

import (
	"testing"
	"time"
)

func ip(v int) *int { return &v }

func TestBluetoothKeyAgreement(t *testing.T) {
	cases := []struct {
		name     string
		classic  *int
		le       *int
		alg      string
		strength int
	}{
		{"classic p256 authenticated", ip(8), nil, "ECDH-P256", 128},
		{"classic p256 unauthenticated", ip(7), nil, "ECDH-P256", 128},
		{"classic p192", ip(5), nil, "ECDH-P192", 80},
		{"classic p192 unauthenticated", ip(4), nil, "ECDH-P192", 80},
		{"classic legacy", ip(0), nil, "legacy", 0},
		{"classic debug", ip(3), nil, "legacy", 0},
		{"le p256", nil, ip(3), "ECDH-P256", 128},
		{"le just works p256", nil, ip(2), "ECDH-P256", 128},
		{"le legacy", nil, ip(1), "legacy", 0},
		{"le debug", nil, ip(4), "legacy", 0},
		{"dual mode takes the stronger", ip(5), ip(3), "ECDH-P256", 128},
		{"unknown", nil, nil, "legacy", 0},
	}
	for _, c := range cases {
		alg, bits := BluetoothKeyAgreement(c.classic, c.le)
		if alg != c.alg || bits != c.strength {
			t.Errorf("%s: %s %d, want %s %d", c.name, alg, bits, c.alg, c.strength)
		}
	}
}

func TestBluetoothAlgorithmsAreJudged(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for _, p := range []Profile{Default(), {ProfileCNSA20}} {
		p192 := p.Evaluate("ECDH-P192", Parameters{}, now)
		if !p192.PublicKey || !p192.BelowFloor || p192.StrengthBits != 80 {
			t.Errorf("%s: P-192 %+v", p.Name(), p192)
		}
		p256 := p.Evaluate("ECDH-P256", Parameters{}, now)
		if !p256.PublicKey || p256.Quantum != Vulnerable || p256.StrengthBits != 128 {
			t.Errorf("%s: P-256 %+v", p.Name(), p256)
		}
	}
	if r := Default().Evaluate("ECDH-P256", Parameters{}, now); r.BelowFloor {
		t.Errorf("nist-2030 P-256 is below the floor: %+v", r)
	}
}

func TestBluetoothSettingDefaults(t *testing.T) {
	d := DefaultSettings()
	if d.BTMinLEKeyBytes != 16 || d.BTRequireSCOnly || d.BTStaleBondDays != 365 {
		t.Errorf("defaults %+v", d)
	}
}
