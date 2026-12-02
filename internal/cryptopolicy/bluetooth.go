// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package cryptopolicy

// BluetoothKeyAgreement names the key agreement a Bluetooth bond rests on
// (W43-04, D-354), so the CBOM and the post-quantum counts include radio links.
// classicType is the HCI link key type 0..8 and leType the mgmt LTK type 0..4;
// nil means that technology is absent or unknown. The strongest pairing the
// bond has wins, because that is the one the link uses.
//
// P-256 ECDH is 128 bits and quantum-vulnerable; P-192 ECDH is 80 bits, under
// every profile's floor; legacy pairing and debug keys derive no usable
// secret from the key agreement at all, so they are "legacy" with 0 bits
// (unknown and breakable).
func BluetoothKeyAgreement(classicType, leType *int) (algorithm string, strengthBits int) {
	best, found := 0, false
	rank := func(alg string, bits int) {
		if !found || bits > best {
			algorithm, strengthBits, best, found = alg, bits, bits, true
		}
	}
	if classicType != nil {
		switch *classicType {
		case 7, 8:
			rank("ECDH-P256", 128)
		case 4, 5:
			rank("ECDH-P192", 80)
		default: // 0, 1, 2, 6 legacy; 3 debug
			rank("legacy", 0)
		}
	}
	if leType != nil {
		switch *leType {
		case 2, 3:
			rank("ECDH-P256", 128)
		default: // 0, 1 legacy; 4 debug
			rank("legacy", 0)
		}
	}
	if !found {
		return "legacy", 0
	}
	return algorithm, strengthBits
}
