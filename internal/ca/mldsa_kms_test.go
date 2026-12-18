// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"testing"
	"time"

	"kryptkeeper/internal/keystore"
)

// mldsaHolderStore stands in for the AWS KMS store (D-391): a hardware-labelled
// backend that holds ML-DSA keys itself and hands back an opaque signer, so the
// CA path cannot lean on the software store's concrete key types.
type mldsaHolderStore struct {
	keystore.Store
	holds bool
}

func (s mldsaHolderStore) HoldsMLDSA() bool { return s.holds }

func (s mldsaHolderStore) Signer(id string) (crypto.Signer, error) {
	inner, err := s.Store.Signer(id)
	if err != nil {
		return nil, err
	}
	return opaqueSigner{inner}, nil
}

type opaqueSigner struct{ inner crypto.Signer }

func (o opaqueSigner) Public() crypto.PublicKey { return o.inner.Public() }
func (o opaqueSigner) Sign(r io.Reader, m []byte, opts crypto.SignerOpts) ([]byte, error) {
	return o.inner.Sign(r, m, opts)
}

func newKMSLikeEngine(t *testing.T, holds bool) *Engine {
	t.Helper()
	keys, err := keystore.NewSoftwareStore(t.TempDir(), []byte("mldsa-kms-test-passphrase-32ch!!"))
	if err != nil {
		t.Fatal(err)
	}
	e := NewEngine(mldsaHolderStore{Store: keys, holds: holds}, NewMemStore())
	e.SetKeyBackend("cloudkms")
	return e
}

func TestMLDSARootOnKMSBackendThatHoldsMLDSA(t *testing.T) {
	if !keystore.StdlibMLDSAAvailable() {
		t.Skip("AWS KMS ML-DSA needs crypto/mldsa")
	}
	e := newKMSLikeEngine(t, true)
	root, err := e.CreateRootCA("KMS ML-DSA Root", pkix.Name{CommonName: "KMS ML-DSA Root"}, keystore.MLDSA87, 10*365*24*time.Hour)
	if err != nil {
		t.Fatalf("ML-DSA root on a KMS that holds ML-DSA: %v", err)
	}
	if root.KeyStorageType != "cloudkms" {
		t.Errorf("KeyStorageType = %q, want cloudkms", root.KeyStorageType)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "kms-leaf.example.com"}}, leafKey)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := e.IssueCertificate(root.ID, IssuanceRequest{
		CSR:         csr,
		Validity:    30 * 24 * time.Hour,
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    []string{"kms-leaf.example.com"},
	})
	if err != nil {
		t.Fatalf("issue from KMS ML-DSA root: %v", err)
	}
	if err := issued.Certificate.CheckSignatureFrom(root.Certificate); err != nil {
		t.Fatalf("leaf signature does not verify against the KMS-held ML-DSA root: %v", err)
	}

	// Hybrids still need the software store, KMS or not.
	if _, err := e.CreateRootCA("KMS Hybrid Root", pkix.Name{CommonName: "KMS Hybrid Root"}, keystore.HybridECDSAP384MLDSA87, 10*365*24*time.Hour); !errors.Is(err, keystore.ErrPQCHSMUnsupported) {
		t.Fatalf("hybrid root on KMS must be refused, got %v", err)
	}
}

func TestMLDSARootRefusedOnKMSBackendWithoutMLDSA(t *testing.T) {
	e := newKMSLikeEngine(t, false)
	_, err := e.CreateRootCA("GCP ML-DSA Root", pkix.Name{CommonName: "GCP ML-DSA Root"}, keystore.MLDSA65, 10*365*24*time.Hour)
	if !errors.Is(err, keystore.ErrPQCHSMUnsupported) {
		t.Fatalf("ML-DSA on a KMS that cannot hold it must be refused, got %v", err)
	}
}
