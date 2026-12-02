// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package keymaterial

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

// Every key and certificate here is generated per test run; nothing is
// committed. secrets collects strings that must never reach any output.
type fixture struct {
	path    string
	data    []byte
	alg     string
	bits    int
	curve   string
	spki    string // expected SPKI SHA-256; "" when none is computable
	encrypt bool
	format  string
}

type kit struct {
	t       testing.TB
	secrets []string
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func spkiOf(pub crypto.PublicKey) string {
	der := must(x509.MarshalPKIXPublicKey(pub))
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

func (k *kit) protect(der []byte, pemText []byte, private ...*big.Int) {
	k.secrets = append(k.secrets, base64.StdEncoding.EncodeToString(der), hex.EncodeToString(der))
	if pemText != nil {
		body := strings.ReplaceAll(string(pemText), "\n", "")
		if len(body) > 160 {
			k.secrets = append(k.secrets, body[80:140]) // a slice from mid-body
		}
	}
	for _, n := range private {
		if n != nil {
			k.secrets = append(k.secrets, hex.EncodeToString(n.Bytes()))
		}
	}
}

func pemOf(typ string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
}

func (k *kit) rsaKey(bits int) *rsa.PrivateKey {
	return must(rsa.GenerateKey(rand.Reader, bits))
}

func (k *kit) rsaFixtures(bits int) []fixture {
	key := k.rsaKey(bits)
	spki := spkiOf(key.Public())
	p1 := x509.MarshalPKCS1PrivateKey(key)
	p8 := must(x509.MarshalPKCS8PrivateKey(key))
	a, b := pemOf("RSA PRIVATE KEY", p1), pemOf("PRIVATE KEY", p8)
	k.protect(p1, a, key.D, key.Primes[0], key.Primes[1])
	k.protect(p8, b)
	id := "rsa" + itoa(bits)
	return []fixture{
		{path: "src/" + id + "-pkcs1.pem", data: a, alg: "RSA", bits: bits, spki: spki, format: "PKCS1"},
		{path: "src/" + id + "-pkcs8.pem", data: b, alg: "RSA", bits: bits, spki: spki, format: "PKCS8"},
	}
}

func itoa(n int) string { return strings.TrimSpace(big.NewInt(int64(n)).String()) }

func (k *kit) ecFixtures(c elliptic.Curve, name string) []fixture {
	key := must(ecdsa.GenerateKey(c, rand.Reader))
	spki := spkiOf(key.Public())
	sec1 := must(x509.MarshalECPrivateKey(key))
	p8 := must(x509.MarshalPKCS8PrivateKey(key))
	a, b := pemOf("EC PRIVATE KEY", sec1), pemOf("PRIVATE KEY", p8)
	k.protect(sec1, a, key.D)
	k.protect(p8, b)
	bits := c.Params().BitSize
	return []fixture{
		{path: "src/" + name + "-sec1.pem", data: a, alg: "ECDSA", bits: bits, curve: name, spki: spki, format: "SEC1"},
		{path: "src/" + name + "-pkcs8.pem", data: b, alg: "ECDSA", bits: bits, curve: name, spki: spki, format: "PKCS8"},
	}
}

func (k *kit) ed25519Fixture() fixture {
	pub, priv := must2(ed25519.GenerateKey(rand.Reader))
	p8 := must(x509.MarshalPKCS8PrivateKey(priv))
	b := pemOf("PRIVATE KEY", p8)
	k.protect(p8, b)
	k.secrets = append(k.secrets, hex.EncodeToString(priv.Seed()), hex.EncodeToString(priv))
	return fixture{path: "src/ed25519.pem", data: b, alg: "Ed25519", bits: 256, spki: spkiOf(pub), format: "PKCS8"}
}

func must2[A, B any](a A, b B, err error) (A, B) {
	if err != nil {
		panic(err)
	}
	return a, b
}

func sshStr(b []byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...)
}

func mpint(n *big.Int) []byte {
	b := n.Bytes()
	if len(b) > 0 && b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	return sshStr(b)
}

func sshEd25519Blob(pub ed25519.PublicKey) []byte {
	return append(sshStr([]byte("ssh-ed25519")), sshStr(pub)...)
}

func sshRSABlob(pub *rsa.PublicKey) []byte {
	b := sshStr([]byte("ssh-rsa"))
	b = append(b, mpint(big.NewInt(int64(pub.E)))...)
	return append(b, mpint(pub.N)...)
}

func sshECBlob(name, curve string, q []byte) []byte {
	b := sshStr([]byte(name))
	b = append(b, sshStr([]byte(curve))...)
	return append(b, sshStr(q)...)
}

// opensshFile writes the openssh-key-v1 layout; the private section is
// random filler, not a key.
func opensshFile(cipher string, pubBlob []byte) []byte {
	kdf, opts := "none", []byte{}
	if cipher != "none" {
		kdf, opts = "bcrypt", sshStr(append(make([]byte, 16), 0, 0, 0, 16))
	}
	b := []byte(opensshMagic)
	b = append(b, sshStr([]byte(cipher))...)
	b = append(b, sshStr([]byte(kdf))...)
	b = append(b, sshStr(opts)...)
	b = binary.BigEndian.AppendUint32(b, 1)
	b = append(b, sshStr(pubBlob)...)
	filler := make([]byte, 96)
	_, _ = rand.Read(filler)
	return append(b, sshStr(filler)...)
}

func (k *kit) opensshFixtures() []fixture {
	pub, _ := must2(ed25519.GenerateKey(rand.Reader))
	rk := k.rsaKey(2048)
	ek := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	ecdhPub := must(ek.ECDH()).PublicKey()
	mk := func(cipher string, blob []byte) []byte {
		raw := opensshFile(cipher, blob)
		out := pemOf("OPENSSH PRIVATE KEY", raw)
		k.protect(raw[len(raw)-96:], out) // the filler stands in for the private section
		return out
	}
	return []fixture{
		{path: "ssh/id_ed25519", data: mk("none", sshEd25519Blob(pub)), alg: "Ed25519", bits: 256, spki: spkiOf(pub), format: "OpenSSH"},
		{path: "ssh/id_rsa", data: mk("none", sshRSABlob(&rk.PublicKey)), alg: "RSA", bits: 2048, spki: spkiOf(rk.Public()), format: "OpenSSH"},
		{path: "ssh/id_ecdsa", data: mk("none", sshECBlob("ecdsa-sha2-nistp256", "nistp256", ecdhPub.Bytes())), alg: "ECDSA", bits: 256, curve: "P-256", spki: spkiOf(ek.Public()), format: "OpenSSH"},
		{path: "ssh/id_ed25519_enc", data: mk("aes256-ctr", sshEd25519Blob(pub)), alg: "Ed25519", bits: 256, spki: spkiOf(pub), encrypt: true, format: "OpenSSH"},
	}
}

func (k *kit) ppkFixtures() []fixture {
	pub, _ := must2(ed25519.GenerateKey(rand.Reader))
	mk := func(enc string) []byte {
		b64 := base64.StdEncoding.EncodeToString(sshEd25519Blob(pub))
		priv := make([]byte, 48)
		_, _ = rand.Read(priv)
		pb := base64.StdEncoding.EncodeToString(priv)
		k.secrets = append(k.secrets, pb, hex.EncodeToString(priv))
		return []byte("PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: " + enc + "\nComment: ci\nPublic-Lines: 1\n" + b64 +
			"\nPrivate-Lines: 1\n" + pb + "\nPrivate-MAC: " + hex.EncodeToString(priv[:32]) + "\n")
	}
	spki := spkiOf(pub)
	return []fixture{
		{path: "keys/deploy.ppk", data: mk("none"), alg: "Ed25519", bits: 256, spki: spki, format: "PuTTY"},
		{path: "keys/deploy-enc.ppk", data: mk("aes256-cbc"), alg: "Ed25519", bits: 256, spki: spki, encrypt: true, format: "PuTTY"},
	}
}

func (k *kit) encryptedFixtures() []fixture {
	body := make([]byte, 1200)
	_, _ = rand.Read(body)
	k.secrets = append(k.secrets, base64.StdEncoding.EncodeToString(body), hex.EncodeToString(body))
	legacy := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: body, Headers: map[string]string{
		"Proc-Type": "4,ENCRYPTED", "DEK-Info": "AES-128-CBC,00112233445566778899AABBCCDDEEFF"}})
	legacyEC := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: body[:300], Headers: map[string]string{
		"Proc-Type": "4,ENCRYPTED", "DEK-Info": "AES-256-CBC,00112233445566778899AABBCCDDEEFF"}})
	return []fixture{
		{path: "src/legacy-enc.pem", data: legacy, alg: "RSA", encrypt: true, format: "RSA"},
		{path: "src/legacy-ec-enc.pem", data: legacyEC, alg: "ECDSA", encrypt: true, format: "EC"},
		{path: "src/pkcs8-enc.pem", data: pemOf("ENCRYPTED PRIVATE KEY", body), alg: "unknown", encrypt: true, format: "PKCS8"},
	}
}

func (k *kit) dsaFixture() fixture {
	p := new(big.Int).SetBytes(append([]byte{0x80}, make([]byte, 127)...))
	p.SetBit(p, 0, 1) // 1024-bit odd number; not a real DSA group
	x := must(rand.Int(rand.Reader, p))
	k0 := struct {
		Version       int
		P, Q, G, Y, X *big.Int
	}{0, p, big.NewInt(65537), big.NewInt(2), big.NewInt(3), x}
	der := must(asn1.Marshal(k0))
	b := pemOf("DSA PRIVATE KEY", der)
	k.protect(der, b, x)
	return fixture{path: "src/dsa.pem", data: b, alg: "DSA", bits: 1024, format: "DSA"}
}

func (k *kit) containerFixtures() []fixture {
	rnd := func(n int, prefix ...byte) []byte {
		b := make([]byte, n)
		_, _ = rand.Read(b)
		copy(b, prefix)
		return b
	}
	return []fixture{
		{path: "store/app.jks", data: rnd(300, 0xFE, 0xED, 0xFE, 0xED), format: "JKS", encrypt: true},
		{path: "store/app.keystore", data: rnd(300, 0xCE, 0xCE, 0xCE, 0xCE), format: "JCEKS", encrypt: true},
		{path: "store/client.p12", data: rnd(300, 0x30, 0x82, 0x01, 0x2c, 0x02, 0x01, 0x03, 0x30), format: "PKCS12", encrypt: true},
		{path: "store/blob.bin", data: rnd(300, 0x30, 0x82, 0x01, 0x2c, 0x02, 0x01, 0x03, 0x30), format: "PKCS12", encrypt: true},
	}
}

type certs struct {
	sha256Cert, sha1Cert []byte // DER
	key                  *rsa.PrivateKey
	notAfter             time.Time
}

func (k *kit) certs() certs {
	key := k.rsaKey(2048)
	na := time.Now().Add(90 * 24 * time.Hour).UTC().Truncate(time.Second)
	mk := func(alg x509.SignatureAlgorithm) []byte {
		tpl := &x509.Certificate{
			SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "keymaterial test"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: na, SignatureAlgorithm: alg,
		}
		return must(x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key))
	}
	return certs{sha256Cert: mk(x509.SHA256WithRSA), sha1Cert: mk(x509.SHA1WithRSA), key: key, notAfter: na}
}
