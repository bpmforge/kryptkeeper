// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package cryptoinventory

// Pairing classes a Bluetooth bond falls into (W43-13). Classes are checked in
// this order, so a bond with a debug key is "debug" even if it is also legacy.
const (
	BondClassDebug             = "debug"
	BondClassLegacy            = "legacy"
	BondClassUnauthenticated   = "unauthenticated"
	BondClassAuthenticatedP256 = "authenticated_p256"
	BondClassAuthenticatedP192 = "authenticated_p192"
	BondClassUnknown           = "unknown"
)

// BondPairingClasses lists every class, so a summary always carries all keys.
var BondPairingClasses = []string{BondClassDebug, BondClassLegacy, BondClassUnauthenticated,
	BondClassAuthenticatedP256, BondClassAuthenticatedP192, BondClassUnknown}

// BondPairingClass classifies a bt-bond asset's attributes. Key types are the
// HCI link key type (classic) and the mgmt LTK type (LE, peripheral).
func BondPairingClass(attrs map[string]any) string {
	a := Asset{Attributes: attrs}
	classic, hasClassic := attrInt(a, "classic_key_type")
	pin, _ := attrInt(a, "pin_length")
	var le []int
	for _, n := range []string{"le_key_type", "peripheral_key_type"} {
		if v, ok := attrInt(a, n); ok {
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
	switch {
	case (hasClassic && classic == 3) || anyLE(4):
		return BondClassDebug
	case (hasClassic && intIn(classic, 0, 1, 2, 6)) || pin > 0 || anyLE(0, 1):
		return BondClassLegacy
	case (hasClassic && intIn(classic, 4, 7)) || anyLE(2):
		return BondClassUnauthenticated
	case hasClassic && classic == 5:
		return BondClassAuthenticatedP192
	case (hasClassic && classic == 8) || anyLE(3):
		return BondClassAuthenticatedP256
	}
	return BondClassUnknown
}
