// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package keystore

import (
	"bytes"
	"crypto/mldsa"
	"testing"
)

// The same FIPS 204 seed must give the same key in crypto/mldsa and CIRCL;
// the FIPS v1.0.0 fallback depends on it (D-391).
func TestMLDSASeedSameKeyInBothLibraries(t *testing.T) {
	for _, algo := range []Algorithm{MLDSA44, MLDSA65, MLDSA87} {
		seed, std, err := generateMLDSAKey(algo)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := std.(*mldsa.PrivateKey); !ok && StdlibMLDSAAvailable() {
			t.Fatalf("%s: new key is %T, want *mldsa.PrivateKey", algo, std)
		}
		legacy := circlFromSeed(algo, seed)
		a, _ := MLDSAPublicKeyBytes(std.Public())
		b, _ := MLDSAPublicKeyBytes(legacy.Public())
		if !bytes.Equal(a, b) {
			t.Fatalf("%s: public keys differ between libraries", algo)
		}
		msg := []byte("cross-library")
		sig, err := legacy.Sign(nil, msg, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !VerifyMLDSA(algo, std.Public(), msg, sig) {
			t.Fatalf("%s: CIRCL signature does not verify under crypto/mldsa", algo)
		}
		sig, err = std.Sign(nil, msg, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !VerifyMLDSA(algo, legacy.Public(), msg, sig) {
			t.Fatalf("%s: crypto/mldsa signature does not verify", algo)
		}
		if VerifyMLDSA(algo, std.Public(), []byte("other"), sig) {
			t.Fatalf("%s: signature verified for the wrong message", algo)
		}
	}
}

// A key file written before 2.1 (CIRCL expanded form) still loads and signs.
func TestMLDSALegacyStoredKeyStillSigns(t *testing.T) {
	s := newTestStore(t)
	seed, std, _ := generateMLDSAKey(MLDSA65)
	if err := s.encryptAndPersistRaw("legacy", MLDSA65, circlExpandedFromSeed(MLDSA65, seed)); err != nil {
		t.Fatal(err)
	}
	signer, err := s.Signer("legacy")
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("legacy key")
	sig, err := signer.Sign(nil, msg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyMLDSA(MLDSA65, std.Public(), msg, sig) {
		t.Fatal("legacy stored key does not sign as the original key")
	}
}
