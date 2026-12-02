// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"kryptkeeper/internal/spki"
)

// W42-11: a certificate row the ACME revoke path creates carries the hash of
// its key, so a committed private key can be matched to it; a row whose body
// does not parse keeps NULL rather than a wrong hash.
func TestRevokeCreatedRowFillsSPKI(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(77), Subject: pkix.Name{CommonName: "acme-spki.example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	db := newTestDB(t)
	rs := NewDBRevocationStore(db, false)
	now := time.Now().UTC().Truncate(time.Second)
	meta := func(fp string, certPEM []byte) CertMeta {
		return CertMeta{
			FingerprintSHA256: fp, CommonName: "acme-spki.example.com", SubjectDN: "CN=acme-spki.example.com",
			IssuerDN: "CN=Root", NotBefore: now, NotAfter: now.Add(time.Hour), PublicKeyAlgorithm: "ECDSA",
			SignatureAlgorithm: "ECDSA-SHA256", Source: "acme", CertPEM: certPEM,
		}
	}
	good := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := rs.Revoke(big.NewInt(1), "ca-1", 1, now, meta("fp-good", good)); err != nil {
		t.Fatal(err)
	}
	if err := rs.Revoke(big.NewInt(2), "ca-1", 1, now, meta("fp-bad", []byte("-----BEGIN CERTIFICATE-----\nbm9wZQ==\n-----END CERTIFICATE-----\n"))); err != nil {
		t.Fatal(err)
	}
	var got, bad *string
	if err := db.QueryRow(`SELECT spki_sha256 FROM certificates WHERE fingerprint_sha256 = 'fp-good'`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got == nil || *got != spki.FromCertificate(cert) {
		t.Fatalf("spki_sha256 = %v, want %s", got, spki.FromCertificate(cert))
	}
	if err := db.QueryRow(`SELECT spki_sha256 FROM certificates WHERE fingerprint_sha256 = 'fp-bad'`).Scan(&bad); err != nil {
		t.Fatal(err)
	}
	if bad != nil {
		t.Fatalf("an unparseable body must leave NULL, got %q", *bad)
	}
}
