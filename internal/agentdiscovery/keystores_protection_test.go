// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package agentdiscovery

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- builds a JKS integrity trailer in a test
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	sslmatepkcs12 "software.sslmate.com/src/go-pkcs12"

	"kryptkeeper/internal/agentclient"
)

func p12Cert(t *testing.T) (*ecdsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "ks.example.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return key, c
}

func TestPKCS12ProtectionFacts(t *testing.T) {
	key, cert := p12Cert(t)
	cases := []struct {
		name string
		enc  *sslmatepkcs12.Encoder
		pw   string
		want func(bags []string, mac string, iter int) bool
	}{
		{"modern", sslmatepkcs12.Modern2023, "changeit", func(b []string, m string, i int) bool {
			return len(b) > 0 && strings.HasPrefix(b[0], "pbes2-aes-256-cbc") && m == "sha256" && i > 1
		}},
		{"legacy des", sslmatepkcs12.LegacyDES, "changeit", func(b []string, m string, i int) bool {
			return contains(b, "pbeWithSHAAnd3-KeyTripleDES-CBC") && m == "sha1" && i == 1
		}},
		{"legacy rc2", sslmatepkcs12.LegacyRC2, "hunter2", func(b []string, m string, i int) bool {
			return contains(b, "pbeWithSHAAnd40BitRC2-CBC") && m == "sha1"
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pfx, err := tc.enc.Encode(key, cert, nil, tc.pw)
			if err != nil {
				t.Fatal(err)
			}
			var res KeystoreScanResult
			if !ScanKeystoreFile("/x/a.p12", pfx, []string{"hunter2"}, &res) || res.Protection == nil {
				t.Fatal("no protection facts")
			}
			p := res.Protection
			t.Logf("%s: %+v", tc.name, p)
			if p.Format != "pkcs12" || !tc.want(p.BagAlgorithms, p.MACAlgorithm, p.MACIterations) {
				t.Fatalf("unexpected facts %+v", p)
			}
			if p.DefaultPassword != (tc.pw == "changeit") {
				t.Fatalf("DefaultPassword=%v for %q", p.DefaultPassword, tc.pw)
			}
			if len(res.Certs) != 1 {
				t.Fatalf("certs %d", len(res.Certs))
			}
		})
	}
}

func TestPKCS12ProtectionEmptyAndUnknownPassword(t *testing.T) {
	key, cert := p12Cert(t)
	pfx, err := sslmatepkcs12.Modern2023.Encode(key, cert, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	var res KeystoreScanResult
	ScanKeystoreFile("a.pfx", pfx, nil, &res)
	if res.Protection == nil || !res.Protection.DefaultPassword {
		t.Fatalf("empty password not flagged default: %+v", res.Protection)
	}

	pfx, _ = sslmatepkcs12.Modern2023.Encode(key, cert, nil, "not-a-default")
	res = KeystoreScanResult{}
	ScanKeystoreFile("a.p12", pfx, nil, &res)
	if res.Protection == nil || res.Protection.DefaultPassword || res.Protection.MACAlgorithm != "sha256" {
		t.Fatalf("locked store should still report algorithms: %+v", res.Protection)
	}
	if len(res.UnreadableStores) != 1 {
		t.Fatalf("unreadable %v", res.UnreadableStores)
	}
}

func TestPKCS12ProtectionGarbage(t *testing.T) {
	var res KeystoreScanResult
	ScanKeystoreFile("a.p12", []byte("not asn1"), nil, &res)
	if res.Protection == nil || res.Protection.Format != "pkcs12" || len(res.Protection.BagAlgorithms) != 0 {
		t.Fatalf("%+v", res.Protection)
	}
}

func TestPKCS12PasswordlessReportsNothing(t *testing.T) {
	// The passwordless profile has neither encryption nor a MAC, so nothing
	// should be reported.
	key, cert := p12Cert(t)
	pfx, err := sslmatepkcs12.Passwordless.Encode(key, cert, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	bags, mac, _, ok := parsePKCS12Protection(pfx)
	if !ok {
		t.Fatal("not parsed")
	}
	if len(bags) != 0 || mac != "" {
		t.Fatalf("passwordless store reports protection: bags=%v mac=%q", bags, mac)
	}
}

func jksWithDigest(t *testing.T, pw string) []byte {
	t.Helper()
	body := buildJKS(t, testDER(t, "a.example.test"), testDER(t, "b.example.test"))
	h := sha1.New()
	for _, u := range utf16.Encode([]rune(pw)) {
		var b [2]byte
		binary.BigEndian.PutUint16(b[:], u)
		h.Write(b[:])
	}
	h.Write([]byte("Mighty Aphrodite"))
	h.Write(body)
	return h.Sum(body)
}

func TestJKSProtectionFacts(t *testing.T) {
	for _, tc := range []struct {
		pw      string
		wantDef bool
	}{{"changeit", true}, {"", true}, {"s3cret", false}} {
		var res KeystoreScanResult
		ScanKeystoreFile("/x/a.jks", jksWithDigest(t, tc.pw), nil, &res)
		p := res.Protection
		if p == nil || p.Format != "jks" || p.DefaultPassword != tc.wantDef {
			t.Fatalf("pw %q: %+v", tc.pw, p)
		}
		if len(res.Certs) != 2 {
			t.Fatalf("certs %d", len(res.Certs))
		}
	}
}

func TestJCEKSProtectionFormat(t *testing.T) {
	blob := jksWithDigest(t, "changeit")
	binary.BigEndian.PutUint32(blob, jceksMagic)
	var res KeystoreScanResult
	ScanKeystoreFile("/x/store.jks", blob, nil, &res) // JCEKS named .jks: sniffed by magic
	if res.Protection == nil || res.Protection.Format != "jceks" {
		t.Fatalf("%+v", res.Protection)
	}
}

func TestProtectionNilForCorruptAndNonStores(t *testing.T) {
	var res KeystoreScanResult
	ScanKeystoreFile("/x/a.jks", []byte("garbage!!"), nil, &res)
	if res.Protection != nil {
		t.Fatalf("corrupt JKS got facts: %+v", res.Protection)
	}
	ScanKeystoreFile("/x/kubeconfig", []byte("apiVersion: v1"), nil, &res)
	if res.Protection != nil {
		t.Fatal("kubeconfig got keystore facts")
	}
	if got := javaStoreFacts([]byte("tiny"), "jks"); got.DefaultPassword {
		t.Fatal("short blob flagged default")
	}
}

func TestAlgNameUnknownOIDAndPBES2Fallback(t *testing.T) {
	if got := algName([]int{1, 2, 3, 4}); got != "1.2.3.4" {
		t.Fatalf("got %q", got)
	}
	if got := bagAlgName(algID{Algorithm: oidPBES2}); got != "pbes2" {
		t.Fatalf("got %q", got)
	}
}

func TestHostInventoryCarriesProtectionFacts(t *testing.T) {
	ks := &agentclient.KeystoreProtection{Format: "jks"}
	res := AgentlessScanResult{Host: "h", Files: []FileFact{
		{Path: "/k.pem", Kind: FileKindKey, KeyProtection: KeyProtPEMLegacy, KeyProtectionDetail: "AES-256-CBC"},
		{Path: "/a.jks", Kind: FileKindJKS, Keystore: ks},
	}}
	h := HostInventoryFrom(res, "u", "none")
	if h.Files[0].KeyProtection != KeyProtPEMLegacy || h.Files[0].KeyProtectionDetail != "AES-256-CBC" || h.Files[1].Keystore != ks {
		t.Fatalf("%+v", h.Files)
	}
}
