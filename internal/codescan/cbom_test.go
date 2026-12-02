// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package codescan_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kryptkeeper/internal/cbom"
	"kryptkeeper/internal/codescan"
	"kryptkeeper/internal/codescan/keymaterial"
)

func TestCBOMNeverContainsKeyMaterial(t *testing.T) {
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ek, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rder := x509.MarshalPKCS1PrivateKey(rk)
	eder, err := x509.MarshalECPrivateKey(ek)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name string, b []byte) {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("rsa.pem", pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: rder}))
	write("ec.pem", pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: eder}))

	res, err := codescan.Run(context.Background(), codescan.Options{
		Root: dir, Detectors: []codescan.Detector{keymaterial.New()}, ScannerVersion: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	keys := 0
	for _, u := range res.Usages {
		if u.Kind == "private_key" {
			keys++
		}
	}
	if keys != 2 {
		t.Fatalf("want 2 private_key usages, got %d", keys)
	}

	var buf bytes.Buffer
	if err := codescan.WriteCBOM(&buf, res, codescan.CBOMMeta{Name: "repo", Commit: "deadbeef"}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	var doc cbom.Document
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, c := range doc.Components {
		if cp := c.CryptoProperties; cp != nil && cp.AssetType == "related-crypto-material" && cp.RelatedCryptoMaterial.Type == "private-key" {
			found++
		}
	}
	if found != 2 {
		t.Fatalf("want 2 private-key components, got %d: %s", found, out)
	}
	for name, der := range map[string][]byte{"rsa": rder, "ec": eder} {
		for enc, s := range map[string]string{
			"std": base64.StdEncoding.EncodeToString(der), "url": base64.URLEncoding.EncodeToString(der),
			"raw": base64.RawStdEncoding.EncodeToString(der), "hex": hex.EncodeToString(der),
			"hexU": strings.ToUpper(hex.EncodeToString(der)),
		} {
			if strings.Contains(out, s) {
				t.Fatalf("%s key leaked into the CBOM (%s)", name, enc)
			}
			// A slice from the middle catches partial leaks.
			if len(s) > 100 && strings.Contains(out, s[40:100]) {
				t.Fatalf("%s key fragment leaked into the CBOM (%s)", name, enc)
			}
		}
	}
	for _, n := range []string{rk.D.Text(16), ek.D.Text(16)} {
		if strings.Contains(strings.ToLower(out), strings.ToLower(n)) {
			t.Fatal("private exponent leaked")
		}
	}
	if strings.Contains(out, "BEGIN") || strings.Contains(out, "PRIVATE KEY-----") {
		t.Fatal("PEM armour in CBOM")
	}
}

func TestBuildCBOMNilResult(t *testing.T) {
	doc := codescan.BuildCBOM(nil, codescan.CBOMMeta{Name: "x"})
	if doc.Metadata.Component == nil || len(doc.Components) != 0 {
		t.Fatalf("doc = %+v", doc)
	}
}
