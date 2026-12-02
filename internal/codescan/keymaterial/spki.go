// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package keymaterial

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
)

// spkiHash is the SPKI SHA-256 shared with the hub (internal/spki): SHA-256
// over the DER SubjectPublicKeyInfo, lowercase hex. It returns "" when the
// public key type cannot be marshalled. Only public material is hashed.
func spkiHash(pub any) string {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// certSPKIHash is the same hash taken straight from a certificate.
func certSPKIHash(c *x509.Certificate) string {
	sum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}
