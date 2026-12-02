// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package spki hashes a SubjectPublicKeyInfo so a key found in a repository
// can be matched to the certificates that carry its public half (W42-11,
// D-346). It imports only the standard library so the scanner and the hub
// share one definition of the hash.
//
// The hash is the lower-case hex SHA-256 of the DER SubjectPublicKeyInfo. An
// id-RSASSA-PSS SPKI does not equal the rsaEncryption marshalling of the same
// key, so a PSS-only certificate never matches a plain RSA private key. That
// is by design: a missed match is reported as "not matched", never as a
// false match.
package spki

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
)

func hash(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// FromCertificate hashes the certificate's SubjectPublicKeyInfo exactly as
// encoded (RawSubjectPublicKeyInfo).
func FromCertificate(c *x509.Certificate) string {
	return hash(c.RawSubjectPublicKeyInfo)
}

// FromPublicKey hashes x509.MarshalPKIXPublicKey(pub).
func FromPublicKey(pub any) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	return hash(der), nil
}

// FromDER hashes the key of a DER certificate. It returns "" when der does not
// parse, so a caller that stores the result leaves the column NULL rather than
// writing a hash of nothing.
func FromDER(der []byte) string {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return ""
	}
	return FromCertificate(c)
}

// FromCertificatePEM hashes the key of the first CERTIFICATE block in data,
// the leaf when a chain follows. It returns "" when there is none or it does
// not parse.
func FromCertificatePEM(data []byte) string {
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return ""
		}
		if block.Type == "CERTIFICATE" {
			return FromDER(block.Bytes)
		}
	}
}
