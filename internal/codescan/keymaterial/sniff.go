// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package keymaterial

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"path"
	"strings"
	"time"
)

const (
	kindPrivateKey  = "private_key"
	kindCertificate = "certificate"
	kindContainer   = "container"
)

// item is one piece of key material found in a file. It carries descriptions
// only: type, size, flags and public hashes. No field can hold key bytes.
type item struct {
	kind      string
	format    string
	algorithm string
	curve     string
	bits      int
	encrypted bool
	spki      string
	line      int
	// certificates only
	certSHA256 string
	notAfter   string
	brokenSig  string // "MD5", "SHA-1" or ""
}

const (
	minB64Literal = 200
	maxPEMAttempt = 256
	pemBegin      = "-----BEGIN "
	ppkPrefix     = "PuTTY-User-Key-File-"
)

var (
	magicJKS   = []byte{0xFE, 0xED, 0xFE, 0xED}
	magicJCEKS = []byte{0xCE, 0xCE, 0xCE, 0xCE}
)

// mayHoldKeys is the cheap pre-check shared by Detect and the fuzz target.
func mayHoldKeys(content []byte, lang, p string) bool {
	switch {
	case bytes.Contains(content, []byte(pemBegin)),
		bytes.Contains(content, []byte(ppkPrefix)),
		bytes.HasPrefix(content, magicJKS), bytes.HasPrefix(content, magicJCEKS),
		isPKCS12(content, p),
		derExt(p) && len(content) > 0 && content[0] == 0x30:
		return true
	}
	return lang != "" && len(content) >= minB64Literal
}

// sniff finds key material in one file. It never decrypts anything.
func sniff(content []byte, lang, p string) []item {
	if !mayHoldKeys(content, lang, p) {
		return nil
	}
	var out []item
	switch {
	case bytes.HasPrefix(content, magicJKS):
		return []item{{kind: kindContainer, format: "JKS", encrypted: true, line: 1}}
	case bytes.HasPrefix(content, magicJCEKS):
		return []item{{kind: kindContainer, format: "JCEKS", encrypted: true, line: 1}}
	case isPKCS12(content, p):
		return []item{{kind: kindContainer, format: "PKCS12", encrypted: true, line: 1}}
	}
	out = append(out, sniffPEM(content)...)
	out = append(out, sniffPuTTY(content)...)
	if len(out) == 0 && derExt(p) {
		if it, ok := parseDER(content); ok {
			it.line = 1
			out = append(out, it)
		}
	}
	if lang != "" {
		out = append(out, sniffLiterals(content)...)
	}
	return out
}

func derExt(p string) bool {
	switch strings.ToLower(path.Ext(p)) {
	case ".der", ".crt", ".cer", ".key":
		return true
	}
	return false
}

// isPKCS12 recognises a PFX by extension or by the DER prefix
// SEQUENCE { INTEGER 3, SEQUENCE ... }.
func isPKCS12(b []byte, p string) bool {
	switch strings.ToLower(path.Ext(p)) {
	case ".p12", ".pfx":
		return true
	}
	if len(b) < 8 || b[0] != 0x30 {
		return false
	}
	i := 1
	switch l := b[1]; {
	case l == 0x80: // BER indefinite length
		i = 2
	case l&0x80 != 0:
		i = 2 + int(l&0x7f)
	default:
		i = 2
	}
	return i+4 <= len(b) && b[i] == 0x02 && b[i+1] == 0x01 && b[i+2] == 0x03 && b[i+3] == 0x30
}

func lineAt(content []byte, off int) int {
	if off > len(content) {
		off = len(content)
	}
	return 1 + bytes.Count(content[:off], []byte{'\n'})
}

func sniffPEM(content []byte) []item {
	var out []item
	data := content
	for attempts := 0; attempts < maxPEMAttempt; attempts++ {
		i := bytes.Index(data, []byte(pemBegin))
		if i < 0 {
			break
		}
		start := len(content) - len(data) + i
		blk, n := decodeBlock(data[i:])
		if blk == nil {
			data = data[i+len(pemBegin):]
			continue
		}
		if it, ok := fromPEM(blk); ok {
			it.line = lineAt(content, start)
			out = append(out, it)
		}
		data = data[i+n:]
	}
	return out
}

// pemLabel reads the label of a BEGIN line (RFC 7468: upper-case words). A
// code literal such as "-----BEGIN %s KEY-----" has no valid label.
func pemLabel(b []byte) (string, bool) {
	b = b[len(pemBegin):]
	for k := 0; k < len(b) && k < 64; k++ {
		c := b[k]
		switch {
		case c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == ' ':
		case c == '-':
			if k == 0 || !bytes.HasPrefix(b[k:], []byte("-----")) {
				return "", false
			}
			rest := b[k+5:]
			if len(rest) == 0 || rest[0] == '\n' || (rest[0] == '\r' && len(rest) > 1 && rest[1] == '\n') {
				return string(b[:k]), true
			}
			return "", false
		default:
			return "", false
		}
	}
	return "", false
}

// decodeBlock decodes exactly the block that starts at b[0]: well-formed
// label, matching END line, base64 body. pem.Decode alone would skip a
// malformed opener and return a later block, which then gets the wrong line.
// It returns the number of bytes the block spans.
func decodeBlock(b []byte) (*pem.Block, int) {
	label, ok := pemLabel(b)
	if !ok {
		return nil, 0
	}
	trailer := []byte("-----END " + label + "-----")
	end := bytes.Index(b, trailer)
	if end < 0 {
		return nil, 0
	}
	n := end + len(trailer)
	blk, _ := pem.Decode(b[:n])
	if blk == nil || blk.Type != label || len(blk.Bytes) == 0 {
		return nil, 0
	}
	return blk, n
}

func fromPEM(b *pem.Block) (item, bool) {
	enc := strings.Contains(b.Headers["Proc-Type"], "ENCRYPTED")
	switch b.Type {
	case "CERTIFICATE":
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return item{}, false
		}
		return certItem(c), true
	case "PRIVATE KEY":
		it, _ := parseDER(b.Bytes)
		if it.kind != kindPrivateKey {
			it = item{kind: kindPrivateKey, algorithm: "unknown", format: "PKCS8"}
		}
		return it, true
	case "ENCRYPTED PRIVATE KEY":
		return item{kind: kindPrivateKey, format: "PKCS8", algorithm: "unknown", encrypted: true}, true
	case "RSA PRIVATE KEY":
		return legacy(b, enc, "RSA", func(d []byte) (item, bool) {
			k, err := x509.ParsePKCS1PrivateKey(d)
			if err != nil {
				return item{}, false
			}
			return keyItem("PKCS1", k), true
		}), true
	case "EC PRIVATE KEY":
		return legacy(b, enc, "ECDSA", func(d []byte) (item, bool) {
			k, err := x509.ParseECPrivateKey(d)
			if err != nil {
				return item{}, false
			}
			return keyItem("SEC1", k), true
		}), true
	case "DSA PRIVATE KEY":
		return legacy(b, enc, "DSA", parseDSA), true
	case "OPENSSH PRIVATE KEY":
		if it, ok := parseOpenSSH(b.Bytes); ok {
			return it, true
		}
		return item{kind: kindPrivateKey, format: "OpenSSH", algorithm: "unknown"}, true
	}
	if strings.HasSuffix(b.Type, "PRIVATE KEY") {
		return item{kind: kindPrivateKey, format: "PEM", algorithm: "unknown", encrypted: enc}, true
	}
	return item{}, false
}

// legacy handles the traditional PEM formats. An encrypted block reports only
// what the label says; it is never decrypted.
func legacy(b *pem.Block, enc bool, alg string, parse func([]byte) (item, bool)) item {
	if !enc {
		if it, ok := parse(b.Bytes); ok {
			return it
		}
	}
	return item{kind: kindPrivateKey, format: strings.TrimSuffix(b.Type, " PRIVATE KEY"), algorithm: alg, encrypted: enc}
}

// parseDSA reads p, q and g from a traditional DSA key. The private value is
// never decoded.
func parseDSA(d []byte) (item, bool) {
	var k struct {
		Version int
		P, Q, G *big.Int
	}
	if _, err := asn1.Unmarshal(d, &k); err != nil || k.P == nil {
		return item{}, false
	}
	return item{kind: kindPrivateKey, format: "DSA", algorithm: "DSA", bits: k.P.BitLen()}, true
}

// keyItem describes a parsed private key; the key itself goes no further.
func keyItem(format string, k any) item {
	it := item{kind: kindPrivateKey, format: format, algorithm: "unknown"}
	var pub any
	switch v := k.(type) {
	case *rsa.PrivateKey:
		it.algorithm, it.bits, pub = "RSA", v.N.BitLen(), &v.PublicKey
	case *ecdsa.PrivateKey:
		pr := v.Curve.Params()
		it.algorithm, it.curve, it.bits, pub = "ECDSA", pr.Name, pr.BitSize, &v.PublicKey
	case ed25519.PrivateKey:
		it.algorithm, it.bits, pub = "Ed25519", 256, v.Public()
	case *ecdh.PrivateKey:
		it.algorithm, it.bits, pub = "X25519", 256, v.PublicKey()
	case interface{ Public() any }:
		pub = v.Public()
	}
	if pub != nil {
		it.spki = spkiHash(pub)
	}
	return it
}

var pkcs8Names = map[string]string{
	"1.2.840.113549.1.1.1":    "RSA",
	"1.2.840.10045.2.1":       "ECDSA",
	"1.2.840.10040.4.1":       "DSA",
	"1.3.101.110":             "X25519",
	"1.3.101.111":             "X448",
	"1.3.101.112":             "Ed25519",
	"1.3.101.113":             "Ed448",
	"2.16.840.1.101.3.4.3.17": "ML-DSA-44",
	"2.16.840.1.101.3.4.3.18": "ML-DSA-65",
	"2.16.840.1.101.3.4.3.19": "ML-DSA-87",
	"2.16.840.1.101.3.4.4.1":  "ML-KEM-512",
	"2.16.840.1.101.3.4.4.2":  "ML-KEM-768",
	"2.16.840.1.101.3.4.4.3":  "ML-KEM-1024",
}

// pkcs8Algorithm names a PKCS#8 key by its algorithm OID alone, without
// decoding the key octets.
func pkcs8Algorithm(d []byte) string {
	var k struct {
		Version int
		Algo    struct {
			OID    asn1.ObjectIdentifier
			Params asn1.RawValue `asn1:"optional"`
		}
	}
	if _, err := asn1.Unmarshal(d, &k); err != nil {
		return ""
	}
	return pkcs8Names[k.Algo.OID.String()]
}

// parseDER tries the DER key and certificate parsers on d. Only a successful
// parse is a result.
func parseDER(d []byte) (item, bool) {
	if c, err := x509.ParseCertificate(d); err == nil {
		return certItem(c), true
	}
	if k, err := x509.ParsePKCS8PrivateKey(d); err == nil {
		it := keyItem("PKCS8", k)
		if it.algorithm == "unknown" {
			if n := pkcs8Algorithm(d); n != "" {
				it.algorithm = n
			}
		}
		return it, true
	}
	if k, err := x509.ParsePKCS1PrivateKey(d); err == nil {
		return keyItem("PKCS1", k), true
	}
	if k, err := x509.ParseECPrivateKey(d); err == nil {
		return keyItem("SEC1", k), true
	}
	if n := pkcs8Algorithm(d); n != "" && len(d) > 0 && d[0] == 0x30 {
		return item{kind: kindPrivateKey, format: "PKCS8", algorithm: n}, true
	}
	return item{}, false
}

func certItem(c *x509.Certificate) item {
	sum := sha256.Sum256(c.Raw)
	it := item{
		kind: kindCertificate, format: "X.509", algorithm: "unknown",
		spki:       certSPKIHash(c),
		certSHA256: hex.EncodeToString(sum[:]),
		notAfter:   c.NotAfter.UTC().Format(time.RFC3339),
	}
	switch pk := c.PublicKey.(type) {
	case *rsa.PublicKey:
		it.algorithm, it.bits = "RSA", pk.N.BitLen()
	case *ecdsa.PublicKey:
		pr := pk.Curve.Params()
		it.algorithm, it.curve, it.bits = "ECDSA", pr.Name, pr.BitSize
	case ed25519.PublicKey:
		it.algorithm, it.bits = "Ed25519", 256
	}
	switch c.SignatureAlgorithm {
	case x509.MD5WithRSA:
		it.brokenSig = "MD5"
	case x509.MD2WithRSA:
		it.brokenSig = "MD2"
	case x509.SHA1WithRSA, x509.ECDSAWithSHA1, x509.DSAWithSHA1:
		it.brokenSig = "SHA-1"
	}
	return it
}

// sniffPuTTY finds .ppk key headers at the start of a line.
func sniffPuTTY(content []byte) []item {
	var out []item
	from := 0
	for n := 0; n < 16; n++ {
		i := bytes.Index(content[from:], []byte(ppkPrefix))
		if i < 0 {
			break
		}
		i += from
		from = i + len(ppkPrefix)
		if i > 0 && content[i-1] != '\n' {
			continue
		}
		end := min(len(content), i+64<<10)
		if it, ok := parsePuTTY(string(content[i:end])); ok {
			it.line = lineAt(content, i)
			out = append(out, it)
		}
	}
	return out
}

func isB64(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '='
}

// sniffLiterals finds quoted strings of at least 200 base64 characters (a
// \n escape or, in a raw string, whitespace may split them) that decode to a
// DER key or certificate.
func sniffLiterals(c []byte) []item {
	var out []item
	for i := 0; i < len(c); i++ {
		q := c[i]
		if q != '"' && q != '\'' && q != '`' {
			continue
		}
		j := i + 1
		for j < len(c) && c[j] != q {
			if c[j] == '\n' && q != '`' {
				break
			}
			if c[j] == '\\' && q != '`' {
				j++
			}
			j++
		}
		if j >= len(c) || c[j] != q {
			i = min(j, len(c)) // unterminated: resume at the line end
			continue
		}
		if j-i-1 >= minB64Literal {
			if der, ok := decodeLiteral(c[i+1:j], q == '`'); ok {
				if it, ok := parseDER(der); ok {
					it.line = lineAt(c, i)
					out = append(out, it)
				}
			}
		}
		i = j
	}
	return out
}

func decodeLiteral(lit []byte, raw bool) ([]byte, bool) {
	clean := make([]byte, 0, len(lit))
	for k := 0; k < len(lit); k++ {
		ch := lit[k]
		switch {
		case isB64(ch):
			clean = append(clean, ch)
		case ch == '\\' && !raw && k+1 < len(lit) && (lit[k+1] == 'n' || lit[k+1] == 'r'):
			k++
		case raw && (ch == '\n' || ch == '\r' || ch == ' ' || ch == '\t'):
		default:
			return nil, false
		}
	}
	if len(clean) < minB64Literal {
		return nil, false
	}
	if der, err := base64.StdEncoding.DecodeString(string(clean)); err == nil {
		return der, true
	}
	if der, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(string(clean), "=")); err == nil {
		return der, true
	}
	return nil, false
}
