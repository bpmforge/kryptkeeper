// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package cryptoinventory

import (
	"slices"
	"sort"
	"testing"
	"time"

	"kryptkeeper/internal/cryptopolicy"
)

func bond(attrs Attributes) Asset {
	return Asset{ID: "b1", Kind: KindRadioLink, Subtype: SubtypeBTBond, CurrentlyActive: true, Attributes: attrs}
}

func adapter(attrs Attributes) Asset {
	return Asset{ID: "a1", Kind: KindRadioLink, Subtype: SubtypeBTAdapter, CurrentlyActive: true, Attributes: attrs}
}

func sortedCodes(fs []Finding) []string {
	out := codes(fs)
	sort.Strings(out)
	return out
}

func TestBluetoothFindingTable(t *testing.T) {
	q := BTQuantumVulnerable
	recent := now.Add(-24 * time.Hour).Format(time.RFC3339)
	old := now.AddDate(-2, 0, 0).Format(time.RFC3339)
	cases := []struct {
		name  string
		asset Asset
		mut   func(*EvalContext)
		want  []string
	}{
		{"classic 0 combination", bond(Attributes{"classic_key_type": 0}), nil, []string{BTLegacyPairing, q}},
		{"classic 1 local unit", bond(Attributes{"classic_key_type": 1}), nil, []string{BTLegacyPairing, q}},
		{"classic 2 remote unit", bond(Attributes{"classic_key_type": 2}), nil, []string{BTLegacyPairing, q}},
		{"classic 3 debug", bond(Attributes{"classic_key_type": 3}), nil, []string{BTDebugKey, q}},
		{"classic 4 p192 unauthenticated", bond(Attributes{"classic_key_type": 4}), nil, []string{BTUnauthenticatedPairing, BTP192Pairing, q}},
		{"classic 5 p192 authenticated", bond(Attributes{"classic_key_type": 5}), nil, []string{BTP192Pairing, q}},
		{"classic 6 changed", bond(Attributes{"classic_key_type": 6}), nil, []string{BTLegacyPairing, q}},
		{"classic 7 p256 unauthenticated", bond(Attributes{"classic_key_type": 7}), nil, []string{BTUnauthenticatedPairing, q}},
		{"classic 8 p256 authenticated", bond(Attributes{"classic_key_type": 8}), nil, []string{q}},
		{"pin pairing", bond(Attributes{"classic_key_type": 8, "pin_length": 4}), nil, []string{BTLegacyPairing, q}},
		{"le 0", bond(Attributes{"le_key_type": 0}), nil, []string{BTLegacyPairing, q}},
		{"le 1", bond(Attributes{"le_key_type": 1}), nil, []string{BTLegacyPairing, q}},
		{"le 2 just works", bond(Attributes{"le_key_type": 2}), nil, []string{BTUnauthenticatedPairing, q}},
		{"le 3", bond(Attributes{"le_key_type": 3}), nil, []string{q}},
		{"le 4 debug", bond(Attributes{"le_key_type": 4}), nil, []string{BTDebugKey, q}},
		{"peripheral 4 debug", bond(Attributes{"peripheral_key_type": 4}), nil, []string{BTDebugKey, q}},
		{"peripheral 0", bond(Attributes{"peripheral_key_type": 0}), nil, []string{BTLegacyPairing, q}},
		{"le enc size 7", bond(Attributes{"le_key_type": 3, "le_enc_size": 7}), nil, []string{BTShortLEKey, q}},
		{"le enc size 16", bond(Attributes{"le_key_type": 3, "le_enc_size": 16}), nil, []string{q}},
		{"float numbers after a round trip", bond(Attributes{"le_key_type": float64(3), "le_enc_size": float64(7)}), nil, []string{BTShortLEKey, q}},
		{"enc size 7 with a lowered policy minimum", bond(Attributes{"le_key_type": 3, "le_enc_size": 7}),
			func(c *EvalContext) { c.Settings.BTMinLEKeyBytes = 7 }, []string{q}},
		{"unknown facts raise nothing but the migration count", bond(Attributes{}), nil, []string{q}},
		{"stale bond", bond(Attributes{"classic_key_type": 8, "last_changed_at": old}), nil, []string{BTStaleBond, q}},
		{"fresh bond", bond(Attributes{"classic_key_type": 8, "last_changed_at": recent}), nil, []string{q}},
		{"stale under a longer policy age", bond(Attributes{"classic_key_type": 8, "last_changed_at": old}),
			func(c *EvalContext) { c.Settings.BTStaleBondDays = 1000 }, []string{q}},
		{"adapter debug keys on", adapter(Attributes{"debug_keys": true}), nil, []string{BTDebugKeysEnabled}},
		{"adapter use_debug_keys on", adapter(Attributes{"use_debug_keys": true}), nil, []string{BTDebugKeysEnabled}},
		{"adapter debug keys off", adapter(Attributes{"debug_keys": false, "use_debug_keys": false}), nil, nil},
		{"adapter SC unsupported", adapter(Attributes{"sc_supported": false}), nil, []string{BTAdapterNoSecureConns}},
		{"adapter SC supported", adapter(Attributes{"sc_supported": true}), nil, nil},
		{"adapter min key size 7", adapter(Attributes{"min_encrypt_key_size": 7}), nil, []string{BTAdapterMinKeySizeLow}},
		{"adapter min key size 16", adapter(Attributes{"min_encrypt_key_size": 16}), nil, nil},
		{"adapter nothing known", adapter(Attributes{}), nil, nil},
		{"sc-only off but not required", adapter(Attributes{"sc_only": false}), nil, nil},
		{"sc-only off and required", adapter(Attributes{"sc_only": false}),
			func(c *EvalContext) { c.Settings.BTRequireSCOnly = true }, []string{BTSCOnlyOff}},
		{"sc-only unknown and required", adapter(Attributes{}),
			func(c *EvalContext) { c.Settings.BTRequireSCOnly = true }, []string{BTSCOnlyOff}},
		{"sc-only on and required", adapter(Attributes{"sc_only": true}),
			func(c *EvalContext) { c.Settings.BTRequireSCOnly = true }, nil},
	}
	for _, c := range cases {
		got := sortedCodes(Evaluate(c.asset, ctxWith(c.mut)))
		want := slices.Clone(c.want)
		sort.Strings(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", c.name, got, want)
		}
	}
}

func TestBluetoothFindingSeveritiesAndToday(t *testing.T) {
	want := map[string]string{
		BTDebugKey: SeverityCritical, BTDebugKeysEnabled: SeverityHigh, BTLegacyPairing: SeverityHigh,
		BTUnauthenticatedPairing: SeverityMedium, BTP192Pairing: SeverityMedium, BTShortLEKey: SeverityHigh,
		BTAdapterMinKeySizeLow: SeverityMedium, BTAdapterNoSecureConns: SeverityMedium, BTSCOnlyOff: SeverityLow,
		BTStaleBond: SeverityLow, BTQuantumVulnerable: SeverityInfo,
	}
	if len(BluetoothFindingCodes) != len(want) {
		t.Fatalf("%d codes, want %d", len(BluetoothFindingCodes), len(want))
	}
	for _, code := range BluetoothFindingCodes {
		if SeverityOf(code) != want[code] || want[code] == "" {
			t.Errorf("%s: %q, want %q", code, SeverityOf(code), want[code])
		}
	}
	for _, f := range Evaluate(bond(Attributes{"classic_key_type": 3}), ctxWith(nil)) {
		if f.Today != (f.Severity == SeverityCritical || f.Severity == SeverityHigh) {
			t.Errorf("%s: today=%v at severity %s", f.Code, f.Today, f.Severity)
		}
	}
	if got := Evaluate(bond(Attributes{"classic_key_type": 8}), ctxWith(nil)); len(got) != 1 || got[0].Today {
		t.Errorf("quantum finding must not reach Today: %+v", got)
	}
}

func TestRetiredBluetoothAssetRaisesNothing(t *testing.T) {
	a := bond(Attributes{"classic_key_type": 3})
	a.CurrentlyActive = false
	if got := Evaluate(a, ctxWith(nil)); len(got) != 0 {
		t.Errorf("%v", got)
	}
}

func TestBluetoothPolicyRoundTrip(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *Store) {
		got, err := s.Policy(t.Context(), "acme")
		if err != nil || got.BTMinLEKeyBytes != 16 || got.BTStaleBondDays != 365 || got.BTRequireSCOnly {
			t.Fatalf("defaults: %+v %v", got, err)
		}
		next := cryptopolicy.DefaultSettings()
		next.BTMinLEKeyBytes, next.BTRequireSCOnly, next.BTStaleBondDays = 10, true, 90
		if err := s.SetPolicy(t.Context(), "acme", next, "admin", now); err != nil {
			t.Fatal(err)
		}
		if got, err = s.Policy(t.Context(), "acme"); err != nil || got != next {
			t.Fatalf("stored: %+v %v", got, err)
		}
		// A client that predates the fields leaves them zero: defaults, not a refusal.
		old := cryptopolicy.DefaultSettings()
		old.BTMinLEKeyBytes, old.BTStaleBondDays = 0, 0
		if err := s.SetPolicy(t.Context(), "acme", old, "admin", now); err != nil {
			t.Fatal(err)
		}
		if got, _ = s.Policy(t.Context(), "acme"); got.BTMinLEKeyBytes != 16 || got.BTStaleBondDays != 365 {
			t.Fatalf("zero values: %+v", got)
		}
		bad := cryptopolicy.DefaultSettings()
		bad.BTMinLEKeyBytes = 17
		if err := s.SetPolicy(t.Context(), "acme", bad, "admin", now); err == nil {
			t.Fatal("a minimum above 16 bytes was accepted")
		}
	})
}

func TestAccountPolicyRoundTrip(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *Store) {
		got, err := s.Policy(t.Context(), "acme")
		if err != nil || got.AccountSecretMaxAgeDays != 365 || got.AccountUnusedDays != 90 {
			t.Fatalf("defaults: %+v %v", got, err)
		}
		next := cryptopolicy.DefaultSettings()
		next.AccountSecretMaxAgeDays, next.AccountUnusedDays = 180, 30
		if err := s.SetPolicy(t.Context(), "acme", next, "admin", now); err != nil {
			t.Fatal(err)
		}
		if got, err = s.Policy(t.Context(), "acme"); err != nil || got != next {
			t.Fatalf("stored: %+v %v", got, err)
		}
		old := cryptopolicy.DefaultSettings()
		old.AccountSecretMaxAgeDays, old.AccountUnusedDays = 0, 0
		if err := s.SetPolicy(t.Context(), "acme", old, "admin", now); err != nil {
			t.Fatal(err)
		}
		if got, _ = s.Policy(t.Context(), "acme"); got.AccountSecretMaxAgeDays != 365 || got.AccountUnusedDays != 90 {
			t.Fatalf("zero values: %+v", got)
		}
		for _, bad := range []func(*cryptopolicy.Settings){
			func(p *cryptopolicy.Settings) { p.AccountSecretMaxAgeDays = 29 },
			func(p *cryptopolicy.Settings) { p.AccountSecretMaxAgeDays = 3651 },
			func(p *cryptopolicy.Settings) { p.AccountUnusedDays = 6 },
			func(p *cryptopolicy.Settings) { p.AccountUnusedDays = 3651 },
		} {
			p := cryptopolicy.DefaultSettings()
			bad(&p)
			if err := s.SetPolicy(t.Context(), "acme", p, "admin", now); err == nil {
				t.Fatalf("out of range accepted: %+v", p)
			}
		}
	})
}
