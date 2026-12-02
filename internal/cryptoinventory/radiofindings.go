// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package cryptoinventory

import (
	"time"
)

// Subtypes of a radio_link asset.
const (
	SubtypeBTAdapter = "bt-adapter"
	SubtypeBTBond    = "bt-bond"
)

// attrInt reads a number stored as an attribute. It is a float64 after the
// store's JSON round trip and an int when a collector builds it directly.
func attrInt(a Asset, name string) (int, bool) {
	switch v := a.Attributes[name].(type) {
	case int:
		return v, true
	case int64:
		return int(v), true
	case float64:
		return int(v), true
	}
	return 0, false
}

// attrBoolPtr is nil when the fact was never reported: an unknown value never
// raises a finding.
func attrBoolPtr(a Asset, name string) *bool {
	if v, ok := a.Attributes[name].(bool); ok {
		return &v
	}
	return nil
}

func intIn(v int, set ...int) bool {
	for _, s := range set {
		if v == s {
			return true
		}
	}
	return false
}

// evaluateRadioLink applies the Bluetooth findings (D-354). Key types are the
// HCI link key type for classic links and the mgmt LTK type for LE (design
// rules 2 and 3); the "peripheral" LTK is the other half of the same LE bond.
func evaluateRadioLink(a Asset, ctx EvalContext, raise func(code, message string)) {
	switch a.Subtype {
	case SubtypeBTAdapter:
		evaluateBTAdapter(a, ctx, raise)
	case SubtypeBTBond:
		evaluateBTBond(a, ctx, raise)
	}
}

func evaluateBTAdapter(a Asset, ctx EvalContext, raise func(code, message string)) {
	if d := attrBoolPtr(a, "debug_keys"); d != nil && *d {
		raise(BTDebugKeysEnabled, "The adapter accepts Bluetooth debug keys, whose private key is public.")
	} else if u := attrBoolPtr(a, "use_debug_keys"); u != nil && *u {
		raise(BTDebugKeysEnabled, "The adapter is set to use Bluetooth debug keys, whose private key is public.")
	}
	if n, ok := attrInt(a, "min_encrypt_key_size"); ok && ctx.Settings.BTMinLEKeyBytes > 0 && n < ctx.Settings.BTMinLEKeyBytes {
		raise(BTAdapterMinKeySizeLow, "The adapter accepts encryption keys shorter than the policy minimum.")
	}
	if sc := attrBoolPtr(a, "sc_supported"); sc != nil && !*sc {
		raise(BTAdapterNoSecureConns, "The controller does not support Secure Connections.")
	}
	if ctx.Settings.BTRequireSCOnly {
		if only := attrBoolPtr(a, "sc_only"); only == nil || !*only {
			raise(BTSCOnlyOff, "Policy asks for Secure-Connections-only mode and it is not on.")
		}
	}
}

func evaluateBTBond(a Asset, ctx EvalContext, raise func(code, message string)) {
	classic, hasClassic := attrInt(a, "classic_key_type")
	pin, _ := attrInt(a, "pin_length")
	var le []int
	for _, name := range []string{"le_key_type", "peripheral_key_type"} {
		if v, ok := attrInt(a, name); ok {
			le = append(le, v)
		}
	}
	anyLE := func(types ...int) bool {
		for _, v := range le {
			if intIn(v, types...) {
				return true
			}
		}
		return false
	}
	if (hasClassic && classic == 3) || anyLE(4) {
		raise(BTDebugKey, "The bond is protected by a Bluetooth debug key; its private key is public, so anyone who captured the link can decrypt it.")
	}
	if (hasClassic && intIn(classic, 0, 1, 2, 6)) || pin > 0 || anyLE(0, 1) {
		raise(BTLegacyPairing, "The bond was made with legacy pairing, which can be broken from a recorded pairing.")
	}
	if (hasClassic && intIn(classic, 4, 7)) || anyLE(2) {
		raise(BTUnauthenticatedPairing, "The bond was made without authentication (Just Works), so it gives no protection against an active attacker.")
	}
	if hasClassic && intIn(classic, 4, 5) {
		raise(BTP192Pairing, "The bond uses P-192 elliptic-curve key agreement, below every policy floor.")
	}
	if ctx.Settings.BTMinLEKeyBytes > 0 {
		for _, name := range []string{"le_enc_size", "peripheral_enc_size"} {
			if n, ok := attrInt(a, name); ok && n < ctx.Settings.BTMinLEKeyBytes {
				raise(BTShortLEKey, "The LE link key is shorter than the policy minimum.")
				break
			}
		}
	}
	if days := ctx.Settings.BTStaleBondDays; days > 0 {
		if at, ok := attrTime(a, "last_changed_at"); ok && ctx.Now.Sub(at) > time.Duration(days)*24*time.Hour {
			raise(BTStaleBond, "The bond's files have not changed within the policy age (approximate: file times, not a recorded pairing date).")
		}
	}
	raise(BTQuantumVulnerable, "Pairing rests on elliptic-curve key agreement, which a quantum computer could break.")
}
