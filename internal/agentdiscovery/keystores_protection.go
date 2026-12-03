// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package agentdiscovery

import (
	"crypto/sha1" // #nosec G505 -- JKS integrity is SHA-1 by format; used only to test the public default passwords
	"crypto/subtle"
	"encoding/asn1"
	"encoding/binary"
	"unicode/utf16"

	"kryptkeeper/internal/agentclient"
)

// W44-06 (D-360): keystore protection facts. Everything here reads the
// AlgorithmIdentifiers of the outer structure, which are not secret. Nothing
// is decrypted: the PKCS#12 walk stops at the encrypted bytes, and the JKS
// default-password test only compares a public digest.

const (
	maxBagAlgorithms = 8
)

var (
	oidData          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidEncryptedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 6}
	// RFC 7292 section 4.2.2: pkcs-12 BagTypes shrouded keyBag.
	oidShroudedKeyBag = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 2}
	oidPBES2          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	oidPBKDF2         = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}
)

// p12AlgNames maps algorithm OIDs to names. PBE OIDs are RFC 7292 appendix
// C (pkcs-12PbeIds, 1.2.840.113549.1.12.1.N); the AES-CBC schemes are the
// NIST arc 2.16.840.1.101.3.4.1.{2,22,42} cited by RFC 8018 appendix B.2.5;
// the HMAC PRFs are RFC 8018 appendix B.1 (and RFC 4231 for SHA-2); the
// digests are the NIST hash arc 2.16.840.1.101.3.4.2.N (RFC 5754).
var p12AlgNames = map[string]string{
	"1.2.840.113549.1.12.1.1": "pbeWithSHAAnd128BitRC4",
	"1.2.840.113549.1.12.1.2": "pbeWithSHAAnd40BitRC4",
	"1.2.840.113549.1.12.1.3": "pbeWithSHAAnd3-KeyTripleDES-CBC",
	"1.2.840.113549.1.12.1.4": "pbeWithSHAAnd2-KeyTripleDES-CBC",
	"1.2.840.113549.1.12.1.5": "pbeWithSHAAnd128BitRC2-CBC",
	"1.2.840.113549.1.12.1.6": "pbeWithSHAAnd40BitRC2-CBC",
	"2.16.840.1.101.3.4.1.2":  "aes-128-cbc",
	"2.16.840.1.101.3.4.1.22": "aes-192-cbc",
	"2.16.840.1.101.3.4.1.42": "aes-256-cbc",
	"1.2.840.113549.3.7":      "des-ede3-cbc",
	"1.2.840.113549.2.7":      "hmacWithSHA1",
	"1.2.840.113549.2.8":      "hmacWithSHA224",
	"1.2.840.113549.2.9":      "hmacWithSHA256",
	"1.2.840.113549.2.10":     "hmacWithSHA384",
	"1.2.840.113549.2.11":     "hmacWithSHA512",
	"1.3.14.3.2.26":           "sha1",
	"2.16.840.1.101.3.4.2.4":  "sha224",
	"2.16.840.1.101.3.4.2.1":  "sha256",
	"2.16.840.1.101.3.4.2.2":  "sha384",
	"2.16.840.1.101.3.4.2.3":  "sha512",
	"1.2.840.113549.2.5":      "md5",
}

func algName(o asn1.ObjectIdentifier) string {
	if n, ok := p12AlgNames[o.String()]; ok {
		return n
	}
	return o.String()
}

type algID struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

// bagAlgName renders PBES2 as "pbes2-<cipher>" and anything else by name.
func bagAlgName(a algID) string {
	if !a.Algorithm.Equal(oidPBES2) {
		return algName(a.Algorithm)
	}
	var p struct {
		KDF    algID
		Scheme algID
	}
	if _, err := asn1.Unmarshal(a.Parameters.FullBytes, &p); err != nil || !p.KDF.Algorithm.Equal(oidPBKDF2) {
		return "pbes2"
	}
	return "pbes2-" + algName(p.Scheme.Algorithm)
}

type p12ContentInfo struct {
	Type    asn1.ObjectIdentifier
	Content asn1.RawValue `asn1:"tag:0,explicit,optional"`
}

type p12MacData struct {
	Mac struct {
		Algo   algID
		Digest []byte
	}
	Salt []byte
	Iter int `asn1:"optional,default:1"`
}

// parsePKCS12Protection returns the bag encryption algorithms and the MAC
// algorithm and iteration count of a DER PFX. Ok is false when the outer
// structure is not DER PFX (BER files from some tools); the caller then keeps
// only the format.
func parsePKCS12Protection(data []byte) (bags []string, mac string, iter int, ok bool) {
	var pfx struct {
		Version  int
		AuthSafe p12ContentInfo
		MacData  asn1.RawValue `asn1:"optional"`
	}
	if _, err := asn1.Unmarshal(data, &pfx); err != nil || !pfx.AuthSafe.Type.Equal(oidData) {
		return nil, "", 0, false
	}
	var safes []byte
	if _, err := asn1.Unmarshal(pfx.AuthSafe.Content.Bytes, &safes); err != nil {
		return nil, "", 0, false
	}
	var infos []p12ContentInfo
	if _, err := asn1.Unmarshal(safes, &infos); err != nil {
		return nil, "", 0, false
	}
	seen := map[string]bool{}
	add := func(n string) {
		if !seen[n] && len(bags) < maxBagAlgorithms {
			seen[n] = true
			bags = append(bags, n)
		}
	}
	for _, ci := range infos {
		switch {
		case ci.Type.Equal(oidEncryptedData):
			var ed struct {
				Version int
				Info    struct {
					Type    asn1.ObjectIdentifier
					Algo    algID
					Content asn1.RawValue `asn1:"optional"` // encrypted bytes: never read
				}
			}
			if _, err := asn1.Unmarshal(ci.Content.Bytes, &ed); err == nil {
				add(bagAlgName(ed.Info.Algo))
			}
		case ci.Type.Equal(oidData):
			var inner []byte
			if _, err := asn1.Unmarshal(ci.Content.Bytes, &inner); err != nil {
				continue
			}
			for _, n := range shroudedKeyAlgs(inner) {
				add(n)
			}
		}
	}
	if len(pfx.MacData.FullBytes) > 0 {
		var md p12MacData
		if _, err := asn1.Unmarshal(pfx.MacData.FullBytes, &md); err == nil {
			mac, iter = algName(md.Mac.Algo.Algorithm), md.Iter
		}
	}
	return bags, mac, iter, true
}

// shroudedKeyAlgs lists the encryption algorithms of the shrouded key bags in
// an unencrypted SafeContents. Bag values are read only as far as the
// EncryptedPrivateKeyInfo AlgorithmIdentifier.
func shroudedKeyAlgs(safeContents []byte) []string {
	var bags []struct {
		ID    asn1.ObjectIdentifier
		Value asn1.RawValue `asn1:"tag:0,explicit"`
		Attrs asn1.RawValue `asn1:"optional"`
	}
	if _, err := asn1.Unmarshal(safeContents, &bags); err != nil {
		return nil
	}
	var out []string
	for _, b := range bags {
		if !b.ID.Equal(oidShroudedKeyBag) {
			continue
		}
		var epki struct {
			Algo algID
			Data asn1.RawValue
		}
		if _, err := asn1.Unmarshal(b.Value.Bytes, &epki); err == nil {
			out = append(out, bagAlgName(epki.Algo))
		}
	}
	return out
}

// javaStoreFacts reports a JKS or JCEKS store and whether a default password
// (changeit, or empty) matches its integrity digest. The digest is
// SHA-1(UTF-16BE(password) || "Mighty Aphrodite" || body), the public JKS
// format; a match proves nothing about the key passwords, but it is the
// password a Java tool would try first.
func javaStoreFacts(data []byte, format string) *agentclient.KeystoreProtection {
	kp := &agentclient.KeystoreProtection{Format: format}
	if len(data) <= sha1.Size {
		return kp
	}
	body, want := data[:len(data)-sha1.Size], data[len(data)-sha1.Size:]
	for _, pw := range defaultP12Passwords {
		h := sha1.New() // #nosec G401 -- format-mandated digest
		var b [2]byte
		for _, u := range utf16.Encode([]rune(pw)) {
			binary.BigEndian.PutUint16(b[:], u)
			h.Write(b[:])
		}
		h.Write([]byte("Mighty Aphrodite"))
		h.Write(body)
		if subtle.ConstantTimeCompare(h.Sum(nil), want) == 1 {
			kp.DefaultPassword = true
			break
		}
	}
	return kp
}

// pkcs12Facts builds the protection facts for a PFX; defaultPW is whether a
// default password opened it.
func pkcs12Facts(data []byte, defaultPW bool) *agentclient.KeystoreProtection {
	kp := &agentclient.KeystoreProtection{Format: "pkcs12", DefaultPassword: defaultPW}
	if bags, mac, iter, ok := parsePKCS12Protection(data); ok {
		kp.BagAlgorithms, kp.MACAlgorithm, kp.MACIterations = bags, mac, iter
	}
	return kp
}

// isDefaultP12Password reports whether pw is one of the default passwords.
func isDefaultP12Password(pw string) bool {
	for _, d := range defaultP12Passwords {
		if d == pw {
			return true
		}
	}
	return false
}
