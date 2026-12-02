// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package spki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"regexp"
	"testing"
	"time"
)

func selfSigned(t *testing.T, key crypto.Signer) *x509.Certificate {
	t.Helper()
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "spki test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestCertificateHashEqualsKeyHash(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hex64 := regexp.MustCompile(`^[0-9a-f]{64}$`)
	seen := map[string]string{}
	for name, key := range map[string]crypto.Signer{"rsa": rsaKey, "ecdsa-p256": ecKey, "ed25519": edKey} {
		cert := selfSigned(t, key)
		fromCert := FromCertificate(cert)
		fromKey, err := FromPublicKey(key.Public())
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if fromCert != fromKey {
			t.Errorf("%s: certificate hash %s != key hash %s", name, fromCert, fromKey)
		}
		if !hex64.MatchString(fromCert) {
			t.Errorf("%s: %q is not lower-case hex sha256", name, fromCert)
		}
		if other, dup := seen[fromCert]; dup {
			t.Errorf("%s and %s share a hash", name, other)
		}
		seen[fromCert] = name

		if got := FromDER(cert.Raw); got != fromCert {
			t.Errorf("%s: FromDER %s != %s", name, got, fromCert)
		}
		chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}),
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: selfSigned(t, ecKey).Raw})...)
		if got := FromCertificatePEM(chain); got != fromCert {
			t.Errorf("%s: FromCertificatePEM must hash the first block: %s != %s", name, got, fromCert)
		}
	}
}

func TestUnparseableInputGivesEmpty(t *testing.T) {
	if FromDER([]byte("not der")) != "" {
		t.Error("FromDER of garbage must be empty")
	}
	if FromCertificatePEM([]byte("no pem here")) != "" {
		t.Error("FromCertificatePEM without a block must be empty")
	}
	notCert := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte{1, 2, 3}})
	if FromCertificatePEM(notCert) != "" {
		t.Error("a non-certificate block must be skipped")
	}
	if _, err := FromPublicKey("not a key"); err == nil {
		t.Error("an unsupported key type must error")
	}
}
