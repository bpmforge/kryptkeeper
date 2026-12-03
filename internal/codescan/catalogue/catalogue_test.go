// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package catalogue

import (
	"strings"
	"testing"
)

func TestEmbeddedCatalogueValid(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Libraries) < 39 {
		t.Errorf("only %d entries", len(c.Libraries))
	}
	for _, e := range c.Libraries {
		if !strings.HasPrefix(e.Source, "https://") {
			t.Errorf("%s: source %q", e.Name, e.Source)
		}
	}
}

func TestRequiredEntries(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range [][2]string{
		{"go", "golang.org/x/crypto"}, {"go", "github.com/cloudflare/circl"},
		{"npm", "crypto-js"}, {"npm", "node-forge"}, {"npm", "jsrsasign"}, {"npm", "tweetnacl"},
		{"npm", "@noble/curves"}, {"npm", "@noble/post-quantum"}, {"npm", "bcrypt"}, {"npm", "bcryptjs"},
		{"npm", "elliptic"}, {"npm", "sjcl"}, {"npm", "node-rsa"},
		{"pypi", "pycrypto"}, {"pypi", "pycryptodome"}, {"pypi", "cryptography"}, {"pypi", "pyopenssl"},
		{"pypi", "M2Crypto"}, {"pypi", "bcrypt"}, {"pypi", "passlib"}, {"pypi", "liboqs-python"},
		{"pypi", "ecdsa"}, {"pypi", "rsa"},
		{"maven", "org.bouncycastle:bcprov-jdk18on"}, {"maven", "org.bouncycastle:bcprov-jdk15on"},
		{"maven", "org.bouncycastle:bcprov-jdk15to18"}, {"maven", "com.google.crypto.tink:tink"},
		{"maven", "org.mindrot:jbcrypt"},
		{"nuget", "BouncyCastle"}, {"nuget", "BouncyCastle.Cryptography"}, {"nuget", "Portable.BouncyCastle"},
		{"nuget", "NSec.Cryptography"},
		{"cargo", "ring"}, {"cargo", "rustls"}, {"cargo", "openssl"}, {"cargo", "rsa"}, {"cargo", "aes-gcm"},
		{"cargo", "pqcrypto"}, {"cargo", "ml-kem"},
	} {
		if _, ok := c.Lookup(r[0], r[1]); !ok {
			t.Errorf("missing %s %s", r[0], r[1])
		}
	}
}

func TestLookupNormalises(t *testing.T) {
	c, _ := Load()
	for _, n := range []string{"PyCrypto", "pycrypto"} {
		if e, ok := c.Lookup("pypi", n); !ok || e.Status != StatusUnmaintained {
			t.Errorf("%s: %v %v", n, e, ok)
		}
	}
	if _, ok := c.Lookup("pypi", "py_crypto"); ok {
		t.Error("py_crypto is a different package")
	}
	if _, ok := c.Lookup("pypi", "liboqs_python"); !ok {
		t.Error("underscore form of liboqs-python")
	}
	if _, ok := c.Lookup("go", "GOLANG.ORG/X/CRYPTO"); ok {
		t.Error("go paths are case-sensitive")
	}
	if _, ok := c.Lookup("npm", "nothing"); ok {
		t.Error("unknown found")
	}
}

func TestParseRejects(t *testing.T) {
	hdr := "catalogue_version: \"1\"\nlibraries:\n"
	ok := "  - {ecosystem: go, name: a, purpose: [hash], status: maintained, pqc: none, note: n, source: \"https://x.example/a\"}\n"
	cases := map[string]string{
		"no version":     "libraries: []\n",
		"unknown key":    hdr + strings.Replace(ok, "}\n", ", bogus: 1}\n", 1),
		"bad ecosystem":  hdr + strings.Replace(ok, "go", "ruby", 1),
		"bad purpose":    hdr + strings.Replace(ok, "hash", "magic", 1),
		"bad status":     hdr + strings.Replace(ok, "maintained", "fine", 1),
		"bad pqc":        hdr + strings.Replace(ok, "none", "maybe", 1),
		"http source":    hdr + strings.Replace(ok, "https", "http", 1),
		"no note":        hdr + strings.Replace(ok, "note: n", "note: \"\"", 1),
		"duplicate":      hdr + ok + ok,
		"no replacement": hdr + strings.Replace(ok, "maintained", "deprecated", 1),
		"no purpose":     hdr + strings.Replace(ok, "[hash]", "[]", 1),
	}
	for n, in := range cases {
		if _, err := Parse([]byte(in)); err == nil {
			t.Errorf("%s: accepted", n)
		}
	}
	if _, err := Parse([]byte(hdr + ok)); err != nil {
		t.Errorf("valid rejected: %v", err)
	}
}

func TestWithReplacementAndImportNames(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	e, _ := c.Lookup("npm", "crypto-js")
	if got := e.WithReplacement("Old."); got != "Old. Replacement: node:crypto or Web Crypto." {
		t.Errorf("message %q", got)
	}
	m, _ := c.Lookup("npm", "node-forge")
	if got := m.WithReplacement("Fine."); got != "Fine." {
		t.Errorf("a maintained library has no replacement: %q", got)
	}
	if p, _ := c.Lookup("pypi", "pycryptodome"); strings.Join(p.ImportNames(), ",") != "Crypto,Cryptodome" {
		t.Errorf("imports %v", p.ImportNames())
	}
	if p, _ := c.Lookup("pypi", "Liboqs_Python"); strings.Join(p.ImportNames(), ",") != "oqs" {
		t.Errorf("imports %v", p.ImportNames())
	}
	if b, _ := c.Lookup("cargo", "ring"); len(b.ImportNames()) != 0 {
		t.Errorf("cargo has no import names: %v", b.ImportNames())
	}
}
