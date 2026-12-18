// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package keystore

// ML-DSA key storage for NIST FIPS 204 post-quantum digital signatures.
//
// New keys are stored as their 32-byte FIPS 204 seed and run on the standard
// library's crypto/mldsa, which is inside the Go FIPS 140-3 module from
// v1.26.0. A binary built against module v1.0.0 (the certified one the FIPS
// image uses) has no crypto/mldsa, so there the same seed runs on Cloudflare
// CIRCL, which derives the identical key, outside the module. Keys created
// before 2.1 were stored as CIRCL's expanded private key (2560, 4032 or 4896
// bytes); the seed cannot be recovered from that form, so they always load
// through CIRCL (D-391). The stored length tells the forms apart, so no file
// format changes.
//
// The PEM block types ("ENCRYPTED ML-DSA-65 PRIVATE KEY") and the custom
// certificate encoder in internal/ca are unchanged.

import (
	"crypto"
	"crypto/fips140"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/asn1"
	"errors"
	"fmt"
	"sync"

	circl44 "github.com/cloudflare/circl/sign/mldsa/mldsa44"
	circl65 "github.com/cloudflare/circl/sign/mldsa/mldsa65"
	circl87 "github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

// ML-DSA OIDs per NIST FIPS 204 / draft-ietf-lamps-dilithium-certificates.
var (
	OIDMLDsa44 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}
	OIDMLDsa65 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}
	OIDMLDsa87 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}
)

// PEM block types used to identify ML-DSA key files on disk.
const (
	pemTypeMLDSA44 = "ENCRYPTED ML-DSA-44 PRIVATE KEY"
	pemTypeMLDSA65 = "ENCRYPTED ML-DSA-65 PRIVATE KEY"
	pemTypeMLDSA87 = "ENCRYPTED ML-DSA-87 PRIVATE KEY"
)

// mldsaAlgoFromPEMType returns the Algorithm for a given ML-DSA PEM block type.
func mldsaAlgoFromPEMType(t string) (Algorithm, bool) {
	switch t {
	case pemTypeMLDSA44:
		return MLDSA44, true
	case pemTypeMLDSA65:
		return MLDSA65, true
	case pemTypeMLDSA87:
		return MLDSA87, true
	}
	return "", false
}

// mldsaPEMTypeForAlgo returns the PEM block type for a given ML-DSA Algorithm.
func mldsaPEMTypeForAlgo(algo Algorithm) (string, bool) {
	switch algo {
	case MLDSA44:
		return pemTypeMLDSA44, true
	case MLDSA65:
		return pemTypeMLDSA65, true
	case MLDSA87:
		return pemTypeMLDSA87, true
	}
	return "", false
}

// MLDSAOIDForAlgo returns the ASN.1 OID for the given ML-DSA algorithm.
// Exported so internal/ca/mldsa_cert.go can reference it without duplication.
func MLDSAOIDForAlgo(algo Algorithm) (asn1.ObjectIdentifier, bool) {
	switch algo {
	case MLDSA44:
		return OIDMLDsa44, true
	case MLDSA65:
		return OIDMLDsa65, true
	case MLDSA87:
		return OIDMLDsa87, true
	}
	return nil, false
}

// IsMLDSA reports whether the algorithm is an ML-DSA variant.
// Exported so internal/ca can dispatch to the custom cert-creation path.
func IsMLDSA(algo Algorithm) bool {
	_, ok := MLDSAOIDForAlgo(algo)
	return ok
}

// isMLDSA is the package-private alias used within keystore itself.
func isMLDSA(algo Algorithm) bool { return IsMLDSA(algo) }

// ErrLegacyMLDSAKeyInFIPS refuses a pre-2.1 CIRCL key while the FIPS
// module is enforced: its implementation is outside the module.
var ErrLegacyMLDSAKeyInFIPS = errors.New("this ML-DSA key was created before 2.1 with a library outside the Go FIPS module; rotate it to use it in FIPS enforced mode")

func mldsaParams(algo Algorithm) (mldsa.Parameters, bool) {
	switch algo {
	case MLDSA44:
		return mldsa.MLDSA44(), true
	case MLDSA65:
		return mldsa.MLDSA65(), true
	case MLDSA87:
		return mldsa.MLDSA87(), true
	}
	return mldsa.Parameters{}, false
}

func mldsaAlgoFromParams(p mldsa.Parameters) Algorithm {
	switch p {
	case mldsa.MLDSA44():
		return MLDSA44
	case mldsa.MLDSA65():
		return MLDSA65
	default:
		return MLDSA87
	}
}

var (
	stdlibMLDSAOnce sync.Once
	stdlibMLDSAOK   bool
)

// StdlibMLDSAAvailable reports whether crypto/mldsa works in this binary. It
// does not under Go FIPS module v1.0.0, where every constructor errors.
func StdlibMLDSAAvailable() bool {
	stdlibMLDSAOnce.Do(func() {
		_, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), make([]byte, mldsa.PrivateKeySize))
		stdlibMLDSAOK = err == nil
	})
	return stdlibMLDSAOK
}

// generateMLDSAKey creates a new ML-DSA key and returns its 32-byte seed for
// encrypted storage and its signer.
func generateMLDSAKey(algo Algorithm) (seed []byte, signer crypto.Signer, err error) {
	if _, ok := mldsaParams(algo); !ok {
		return nil, nil, fmt.Errorf("not an ML-DSA algorithm: %s", algo)
	}
	seed = make([]byte, mldsa.PrivateKeySize)
	if _, err := rand.Read(seed); err != nil {
		return nil, nil, err
	}
	signer, err = mldsaSignerFromSeed(algo, seed)
	if err != nil {
		return nil, nil, err
	}
	return seed, signer, nil
}

// mldsaSignerFromSeed derives the key from its FIPS 204 seed with
// crypto/mldsa where it is available, else with CIRCL (same key, outside the
// FIPS module, refused when the module is enforced).
func mldsaSignerFromSeed(algo Algorithm, seed []byte) (crypto.Signer, error) {
	params, ok := mldsaParams(algo)
	if !ok {
		return nil, fmt.Errorf("not an ML-DSA algorithm: %s", algo)
	}
	if StdlibMLDSAAvailable() {
		sk, err := mldsa.NewPrivateKey(params, seed)
		if err != nil {
			return nil, fmt.Errorf("load %s key: %w", algo, err)
		}
		return sk, nil
	}
	if fips140.Enforced() {
		return nil, ErrLegacyMLDSAKeyInFIPS
	}
	return circlFromSeed(algo, seed), nil
}

func circlFromSeed(algo Algorithm, seed []byte) crypto.Signer {
	switch algo {
	case MLDSA44:
		var s [circl44.SeedSize]byte
		copy(s[:], seed)
		_, sk := circl44.NewKeyFromSeed(&s)
		return sk
	case MLDSA65:
		var s [circl65.SeedSize]byte
		copy(s[:], seed)
		_, sk := circl65.NewKeyFromSeed(&s)
		return sk
	default:
		var s [circl87.SeedSize]byte
		copy(s[:], seed)
		_, sk := circl87.NewKeyFromSeed(&s)
		return sk
	}
}

// reconstructMLDSASigner rebuilds a signer from stored key bytes: a 32-byte
// seed or a legacy CIRCL expanded key.
func reconstructMLDSASigner(algo Algorithm, privBytes []byte) (crypto.Signer, error) {
	if len(privBytes) == mldsa.PrivateKeySize {
		return mldsaSignerFromSeed(algo, privBytes)
	}
	if fips140.Enforced() {
		return nil, ErrLegacyMLDSAKeyInFIPS
	}
	return legacyMLDSASigner(algo, privBytes)
}

func legacyMLDSASigner(algo Algorithm, expanded []byte) (crypto.Signer, error) {
	switch algo {
	case MLDSA44:
		var sk circl44.PrivateKey
		if err := sk.UnmarshalBinary(expanded); err != nil {
			return nil, fmt.Errorf("unmarshal ML-DSA-44 key: %w", err)
		}
		return &sk, nil
	case MLDSA65:
		var sk circl65.PrivateKey
		if err := sk.UnmarshalBinary(expanded); err != nil {
			return nil, fmt.Errorf("unmarshal ML-DSA-65 key: %w", err)
		}
		return &sk, nil
	case MLDSA87:
		var sk circl87.PrivateKey
		if err := sk.UnmarshalBinary(expanded); err != nil {
			return nil, fmt.Errorf("unmarshal ML-DSA-87 key: %w", err)
		}
		return &sk, nil
	}
	return nil, fmt.Errorf("not an ML-DSA algorithm: %s", algo)
}

// marshalMLDSAPrivateKey returns the algorithm and the stored form of an
// ML-DSA private key: the seed for a crypto/mldsa key, the expanded key for a
// legacy CIRCL one. ok is false for any other key. Used by the encrypted
// export (W9-03) since that path predates x509's ML-DSA support.
func marshalMLDSAPrivateKey(privKey crypto.PrivateKey) (algo Algorithm, raw []byte, ok bool) {
	var err error
	var seed []byte
	switch sk := privKey.(type) {
	case *mldsa.PrivateKey:
		return mldsaAlgoFromParams(sk.PublicKey().Parameters()), sk.Bytes(), true
	case *circl44.PrivateKey:
		seed, algo = sk.Seed(), MLDSA44
		raw, err = sk.MarshalBinary()
	case *circl65.PrivateKey:
		seed, algo = sk.Seed(), MLDSA65
		raw, err = sk.MarshalBinary()
	case *circl87.PrivateKey:
		seed, algo = sk.Seed(), MLDSA87
		raw, err = sk.MarshalBinary()
	default:
		return "", nil, false
	}
	// A CIRCL key derived from a seed keeps it; prefer the seed so the key
	// moves to crypto/mldsa when it is next loaded.
	if len(seed) == mldsa.PrivateKeySize {
		zeroizeBytes(raw)
		return algo, seed, true
	}
	if err != nil {
		return "", nil, false
	}
	return algo, raw, true
}

// MLDSAPublicKeyBytes returns the FIPS 204 encoding (rho||t1) of an ML-DSA
// public key from crypto/mldsa or legacy CIRCL; ok is false for any other key.
func MLDSAPublicKeyBytes(pub crypto.PublicKey) ([]byte, bool) {
	switch k := pub.(type) {
	case *mldsa.PublicKey:
		return k.Bytes(), true
	case *circl44.PublicKey:
		b, err := k.MarshalBinary()
		return b, err == nil
	case *circl65.PublicKey:
		b, err := k.MarshalBinary()
		return b, err == nil
	case *circl87.PublicKey:
		b, err := k.MarshalBinary()
		return b, err == nil
	}
	return nil, false
}

// IsMLDSAPublicKey reports whether pub is an ML-DSA public key.
func IsMLDSAPublicKey(pub crypto.PublicKey) bool {
	_, ok := MLDSAPublicKeyBytes(pub)
	return ok
}

// ParseMLDSAPublicKey decodes a FIPS 204 public-key encoding into a
// crypto/mldsa key, or a CIRCL key where crypto/mldsa is unavailable.
func ParseMLDSAPublicKey(algo Algorithm, raw []byte) (crypto.PublicKey, error) {
	params, ok := mldsaParams(algo)
	if !ok {
		return nil, fmt.Errorf("not an ML-DSA algorithm: %s", algo)
	}
	if StdlibMLDSAAvailable() {
		return mldsa.NewPublicKey(params, raw)
	}
	var err error
	switch algo {
	case MLDSA44:
		pk := new(circl44.PublicKey)
		err = pk.UnmarshalBinary(raw)
		return pk, err
	case MLDSA65:
		pk := new(circl65.PublicKey)
		err = pk.UnmarshalBinary(raw)
		return pk, err
	default:
		pk := new(circl87.PublicKey)
		err = pk.UnmarshalBinary(raw)
		return pk, err
	}
}

// VerifyMLDSA checks a pure ML-DSA signature with an empty context, whatever
// library produced pub. The key is re-decoded so there is one verifier per
// binary: crypto/mldsa, or CIRCL where crypto/mldsa is unavailable.
func VerifyMLDSA(algo Algorithm, pub crypto.PublicKey, msg, sig []byte) bool {
	raw, ok := MLDSAPublicKeyBytes(pub)
	if !ok {
		return false
	}
	pk, err := ParseMLDSAPublicKey(algo, raw)
	if err != nil {
		return false
	}
	switch k := pk.(type) {
	case *mldsa.PublicKey:
		return mldsa.Verify(k, msg, sig, nil) == nil
	case *circl44.PublicKey:
		return circl44.Verify(k, msg, nil, sig)
	case *circl65.PublicKey:
		return circl65.Verify(k, msg, nil, sig)
	case *circl87.PublicKey:
		return circl87.Verify(k, msg, nil, sig)
	}
	return false
}
