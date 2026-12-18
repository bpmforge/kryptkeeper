// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package keystore

import (
	"bytes"
	"crypto"
	"crypto/mldsa"
	"errors"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/kms/types"
)

// D-391: AWS KMS signs ML-DSA from an external mu we compute. These tests pin
// that mu against crypto/mldsa itself: a signature over our mu must verify
// over the original message, or KMS would hand back signatures nobody accepts.

func requireStdlibMLDSA(t *testing.T) {
	t.Helper()
	if !StdlibMLDSAAvailable() {
		t.Skip("crypto/mldsa unavailable in this FIPS module")
	}
}

func TestAWSMLDSAMuMatchesFIPS204(t *testing.T) {
	requireStdlibMLDSA(t)
	big := bytes.Repeat([]byte{0xA5}, 9000) // past the 4096-byte RAW cap
	for _, p := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		sk, err := mldsa.GenerateKey(p)
		if err != nil {
			t.Fatal(err)
		}
		pk := sk.PublicKey()
		for _, msg := range [][]byte{nil, []byte("tbsCertificate"), big} {
			mu, err := awsMLDSAMu(pk, msg, crypto.Hash(0))
			if err != nil {
				t.Fatal(err)
			}
			if len(mu) != 64 {
				t.Fatalf("mu is %d bytes, KMS requires 64", len(mu))
			}
			sig, err := sk.Sign(nil, mu, crypto.MLDSAMu)
			if err != nil {
				t.Fatal(err)
			}
			if err := mldsa.Verify(pk, msg, sig, nil); err != nil {
				t.Fatalf("%v: signature over our mu does not verify over the message (len %d): %v", p, len(msg), err)
			}
			if err := mldsa.Verify(pk, append(append([]byte{}, msg...), 0), sig, nil); err == nil {
				t.Fatalf("%v: signature verified over a different message", p)
			}
		}
	}
}

func TestAWSMLDSAMuOptions(t *testing.T) {
	requireStdlibMLDSA(t)
	sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	pk := sk.PublicKey()

	mu := bytes.Repeat([]byte{7}, 64)
	got, err := awsMLDSAMu(pk, mu, crypto.MLDSAMu)
	if err != nil || !bytes.Equal(got, mu) {
		t.Fatalf("a caller's own mu must pass through unchanged: %v", err)
	}
	if _, err := awsMLDSAMu(pk, mu[:32], crypto.MLDSAMu); err == nil {
		t.Fatal("a short mu must be refused")
	}
	if _, err := awsMLDSAMu(pk, make([]byte, 32), crypto.SHA256); err == nil {
		t.Fatal("a SHA-256 digest must be refused: ML-DSA signs whole messages")
	}
	if _, err := awsMLDSAMu(pk, []byte("m"), &mldsa.Options{Context: "x"}); err == nil {
		t.Fatal("context strings must be refused rather than silently dropped")
	}
	if got, err := awsMLDSAMu(pk, []byte("m"), nil); err != nil || len(got) != 64 {
		t.Fatalf("nil opts means sign the message: %v", err)
	}
}

func TestAWSSigningAlgorithmMLDSA(t *testing.T) {
	requireStdlibMLDSA(t)
	sk, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	for _, opts := range []crypto.SignerOpts{crypto.Hash(0), crypto.MLDSAMu} {
		got, err := awsSigningAlgorithm(sk.PublicKey(), opts)
		if err != nil || got != types.SigningAlgorithmSpecMlDsaShake256 {
			t.Fatalf("opts %v: got %q, %v", opts, got, err)
		}
	}
	if _, err := awsSigningAlgorithm(sk.PublicKey(), crypto.SHA256); err == nil {
		t.Fatal("ML-DSA with a SHA-256 digest must not map to a KMS algorithm")
	}
}

func TestAWSKeySpecMLDSA(t *testing.T) {
	want := map[Algorithm]types.KeySpec{
		MLDSA44: types.KeySpecMlDsa44,
		MLDSA65: types.KeySpecMlDsa65,
		MLDSA87: types.KeySpecMlDsa87,
	}
	for algo, spec := range want {
		got, err := awsKeySpec(algo)
		if err != nil || got != spec {
			t.Errorf("%s: got %q, %v", algo, got, err)
		}
	}
	for _, algo := range []Algorithm{HybridECDSAP256MLDSA65, HybridECDSAP384MLDSA87} {
		if _, err := awsKeySpec(algo); !errors.Is(err, ErrUnsupportedAlgo) {
			t.Errorf("%s: hybrids have no KMS key spec, got %v", algo, err)
		}
	}
}

func TestCheckStorePQCSupport(t *testing.T) {
	aws := &CloudKMSStore{provider: "aws"}
	gcp := &CloudKMSStore{provider: "gcp"}
	azure := &CloudKMSStore{provider: "azure"}

	for _, algo := range []Algorithm{MLDSA44, MLDSA65, MLDSA87} {
		err := CheckStorePQCSupport("cloudkms", aws, algo)
		if StdlibMLDSAAvailable() && err != nil {
			t.Errorf("aws/%s: ML-DSA must be allowed on AWS KMS: %v", algo, err)
		}
		if !StdlibMLDSAAvailable() && !errors.Is(err, ErrPQCHSMUnsupported) {
			t.Errorf("aws/%s: without crypto/mldsa the KMS public key cannot be parsed, so refuse: %v", algo, err)
		}
		for name, st := range map[string]Store{"gcp": gcp, "azure": azure, "nil": nil} {
			if err := CheckStorePQCSupport("cloudkms", st, algo); !errors.Is(err, ErrPQCHSMUnsupported) {
				t.Errorf("%s/%s: must stay refused, got %v", name, algo, err)
			}
		}
	}
	for _, algo := range []Algorithm{HybridECDSAP256MLDSA65, HybridECDSAP384MLDSA87} {
		if err := CheckStorePQCSupport("cloudkms", aws, algo); !errors.Is(err, ErrPQCHSMUnsupported) {
			t.Errorf("aws/%s: hybrids must stay refused, got %v", algo, err)
		}
	}
	// A store claiming ML-DSA under a non-cloudkms label still goes through the
	// normal rules: the software label passes, the others refuse.
	if err := CheckStorePQCSupport("software", nil, MLDSA65); err != nil {
		t.Errorf("software must accept ML-DSA: %v", err)
	}
	if err := CheckStorePQCSupport("pkcs11", nil, MLDSA65); !errors.Is(err, ErrPQCHSMUnsupported) {
		t.Errorf("pkcs11 must refuse ML-DSA: %v", err)
	}
	if err := CheckStorePQCSupport("cloudkms", aws, ECDSAP256); err != nil {
		t.Errorf("classical algorithms pass: %v", err)
	}
	if err := CheckStorePQCSupport("cloudkms", gcp, MLDSA65); err == nil || !strings.Contains(err.Error(), "ADR_PQC_KEYS_SOFTWARE_ONLY") {
		t.Errorf("refusal must cite the ADR: %v", err)
	}
}

func TestRouterHoldsMLDSAFollowsCreateBackend(t *testing.T) {
	requireStdlibMLDSA(t)
	sw, err := NewSoftwareStore(t.TempDir(), []byte("test-passphrase-not-a-secret"))
	if err != nil {
		t.Fatal(err)
	}
	r, err := NewRouter("software", map[string]Store{
		"software": sw,
		"cloudkms": &CloudKMSStore{provider: "aws"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckStorePQCSupport("software", r, MLDSA65); err != nil {
		t.Fatalf("software default: %v", err)
	}
	if err := r.WithCreateBackend("cloud_kms", func() error {
		return CheckStorePQCSupport(r.CurrentBackendLabel(), r, MLDSA65)
	}); err != nil {
		t.Fatalf("a create pinned to AWS KMS must accept ML-DSA: %v", err)
	}
	if err := r.WithCreateBackend("cloud_kms", func() error {
		return CheckStorePQCSupport(r.CurrentBackendLabel(), r, HybridECDSAP256MLDSA65)
	}); !errors.Is(err, ErrPQCHSMUnsupported) {
		t.Fatalf("hybrid on AWS KMS must be refused: %v", err)
	}
}
