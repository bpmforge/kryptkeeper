// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package keymaterial

import (
	"context"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"kryptkeeper/internal/codescan"
	"kryptkeeper/internal/codescan/rules"
)

func scan(t *testing.T, files map[string][]byte) *codescan.Result {
	t.Helper()
	dir := t.TempDir()
	for p, b := range files {
		full := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	res, err := codescan.Run(context.Background(), codescan.Options{
		Root: dir, Detectors: []codescan.Detector{New()}, ScannerVersion: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func find(res *codescan.Result, path, rule string) *codescan.Finding {
	for i := range res.Findings {
		if res.Findings[i].Path == path && res.Findings[i].RuleID == rule {
			return &res.Findings[i]
		}
	}
	return nil
}

func keyFixtures(k *kit) []fixture {
	var all []fixture
	all = append(all, k.rsaFixtures(1024)...)
	all = append(all, k.rsaFixtures(2048)...)
	all = append(all, k.ecFixtures(elliptic.P256(), "P-256")...)
	all = append(all, k.ecFixtures(elliptic.P384(), "P-384")...)
	all = append(all, k.ed25519Fixture(), k.dsaFixture())
	all = append(all, k.opensshFixtures()...)
	all = append(all, k.ppkFixtures()...)
	all = append(all, k.encryptedFixtures()...)
	return all
}

func TestPrivateKeyFormats(t *testing.T) {
	k := &kit{t: t}
	fx := keyFixtures(k)
	files := map[string][]byte{}
	for _, f := range fx {
		files[f.path] = f.data
	}
	res := scan(t, files)
	for _, f := range fx {
		it := sniff(f.data, "", f.path)
		if len(it) != 1 {
			t.Fatalf("%s: %d items", f.path, len(it))
		}
		g := it[0]
		if g.kind != kindPrivateKey || g.format != f.format || g.algorithm != f.alg || g.bits != f.bits ||
			g.curve != f.curve || g.encrypted != f.encrypt || g.spki != f.spki {
			t.Errorf("%s: item = %+v", f.path, g)
		}
		fd := find(res, f.path, "KK0301")
		if fd == nil {
			t.Fatalf("%s: no KK0301", f.path)
		}
		if fd.Severity != "high" || fd.Algorithm != f.alg || fd.KeyBits != f.bits || fd.Curve != f.curve || fd.SPKISHA256 != f.spki {
			t.Errorf("%s: finding = %+v", f.path, *fd)
		}
		wantFloor := strings.HasPrefix(f.path, "src/rsa1024") || f.alg == "DSA"
		if (find(res, f.path, "KK0303") != nil) != wantFloor {
			t.Errorf("%s: KK0303 = %v, want %v", f.path, !wantFloor, wantFloor)
		}
		wantQ := f.alg != "unknown"
		if (find(res, f.path, "KK0305") != nil) != wantQ {
			t.Errorf("%s: KK0305 mismatch (want %v)", f.path, wantQ)
		}
	}
	for _, u := range res.Usages {
		if u.Kind != "private_key" {
			t.Errorf("usage kind %q", u.Kind)
		}
	}
	if len(res.Usages) != len(fx) {
		t.Errorf("%d usages for %d keys", len(res.Usages), len(fx))
	}
}

func TestContainers(t *testing.T) {
	k := &kit{t: t}
	fx := k.containerFixtures()
	files := map[string][]byte{}
	for _, f := range fx {
		files[f.path] = f.data
	}
	res := scan(t, files)
	for _, f := range fx {
		it := sniff(f.data, "", f.path)
		if len(it) != 1 || it[0].kind != kindContainer || it[0].format != f.format || !it[0].encrypted {
			t.Errorf("%s: %+v", f.path, it)
		}
		fd := find(res, f.path, "KK0302")
		if fd == nil || fd.Severity != "medium" || fd.Algorithm != "" || fd.SPKISHA256 != "" {
			t.Errorf("%s: finding = %+v", f.path, fd)
		}
	}
}

func TestCertificates(t *testing.T) {
	k := &kit{t: t}
	c := k.certs()
	pubSPKI := spkiOf(c.key.Public())
	files := map[string][]byte{
		"certs/ok.pem":   pemOf("CERTIFICATE", c.sha256Cert),
		"certs/sha1.pem": pemOf("CERTIFICATE", c.sha1Cert),
		"certs/ok.der":   c.sha256Cert,
	}
	res := scan(t, files)
	sum := sha256.Sum256(c.sha256Cert)
	wantFP := hex.EncodeToString(sum[:])
	parsed := must(x509.ParseCertificate(c.sha256Cert))
	if certSPKIHash(parsed) != pubSPKI {
		t.Fatal("certificate SPKI differs from the key SPKI")
	}
	for _, p := range []string{"certs/ok.pem", "certs/ok.der"} {
		if find(res, p, "KK0304") != nil || find(res, p, "KK0301") != nil {
			t.Errorf("%s: unexpected KK0301/KK0304", p)
		}
		q := find(res, p, "KK0305")
		if q == nil || q.Algorithm != "RSA" || q.KeyBits != 2048 || q.SPKISHA256 != pubSPKI {
			t.Errorf("%s: KK0305 = %+v", p, q)
		}
	}
	if f := find(res, "certs/sha1.pem", "KK0304"); f == nil || f.Algorithm != "SHA-1" || f.Severity != "high" {
		t.Errorf("sha1: KK0304 = %+v", f)
	}
	var seen bool
	for _, u := range res.Usages {
		if u.Path == "certs/ok.pem" && u.Kind == "certificate" && u.Algorithm == "RSA" {
			seen = true
			if u.CertSHA256 != wantFP || u.NotAfter != c.notAfter.Format(time.RFC3339) || u.KeyBits != 2048 {
				t.Errorf("usage = %+v", u)
			}
		}
	}
	if !seen {
		t.Error("no certificate usage")
	}
}

func TestBase64LiteralsInSource(t *testing.T) {
	k := &kit{t: t}
	key := k.rsaKey(2048)
	p8 := must(x509.MarshalPKCS8PrivateKey(key))
	k.protect(p8, nil)
	c := k.certs()
	junk := base64.StdEncoding.EncodeToString(make([]byte, 400))
	files := map[string][]byte{
		"app/main.go":  []byte(fmt.Sprintf("package main\n\nvar key = %q\n", base64.StdEncoding.EncodeToString(p8))),
		"app/cert.py":  []byte("CERT = '" + base64.StdEncoding.EncodeToString(c.sha256Cert) + "'\n"),
		"app/junk.js":  []byte("const x = \"" + junk + "\"\n"),
		"app/short.go": []byte("package main\nvar s = \"MIIB\"\n"),
		"notes.txt":    []byte("var key = \"" + base64.StdEncoding.EncodeToString(p8) + "\"\n"), // not source: ignored
	}
	res := scan(t, files)
	if f := find(res, "app/main.go", "KK0301"); f == nil || f.Line != 3 || f.KeyBits != 2048 || f.SPKISHA256 != spkiOf(key.Public()) {
		t.Errorf("main.go: %+v", f)
	}
	if find(res, "app/cert.py", "KK0305") == nil {
		t.Error("cert literal not found")
	}
	for _, p := range []string{"app/junk.js", "app/short.go", "notes.txt"} {
		for _, f := range res.Findings {
			if f.Path == p {
				t.Errorf("%s: unexpected %s", p, f.RuleID)
			}
		}
	}
	assertNoSecrets(t, mustJSON(t, res), k.secrets)
}

func TestTestPathSeverity(t *testing.T) {
	k := &kit{t: t}
	f := k.rsaFixtures(2048)[0]
	res := scan(t, map[string][]byte{"test/key.pem": f.data, "src/key.pem": f.data, "test/app.jks": k.containerFixtures()[0].data})
	if g := find(res, "test/key.pem", "KK0301"); g == nil || g.Severity != "low" || !g.Test {
		t.Errorf("test path: %+v", g)
	}
	if g := find(res, "src/key.pem", "KK0301"); g == nil || g.Severity != "high" {
		t.Errorf("src path: %+v", g)
	}
	if g := find(res, "test/app.jks", "KK0302"); g == nil || g.Severity != "low" {
		t.Errorf("test container: %+v", g)
	}
}

func TestMultipleBlocksAndLines(t *testing.T) {
	k := &kit{t: t}
	a, b := k.rsaFixtures(2048)[0], k.ecFixtures(elliptic.P256(), "P-256")[0]
	data := append(append([]byte("# header\n\n"), a.data...), b.data...)
	items := sniff(data, "", "bundle.pem")
	if len(items) != 2 || items[0].line != 3 || items[0].algorithm != "RSA" || items[1].algorithm != "ECDSA" || items[1].line <= items[0].line {
		t.Errorf("items = %+v", items)
	}
}

func TestSPKIDefinition(t *testing.T) {
	k := &kit{t: t}
	key := k.rsaKey(2048)
	der := must(x509.MarshalPKIXPublicKey(&key.PublicKey))
	sum := sha256.Sum256(der)
	if spkiHash(&key.PublicKey) != hex.EncodeToString(sum[:]) {
		t.Fatal("spkiHash is not sha256 of the DER SubjectPublicKeyInfo")
	}
}

// TestNoKeyBytesAnywhere scans every fixture format and asserts that neither
// the JSON result, a hit dump, nor any error contains key material.
func TestNoKeyBytesAnywhere(t *testing.T) {
	k := &kit{t: t}
	fx := keyFixtures(k)
	fx = append(fx, k.containerFixtures()...)
	files := map[string][]byte{}
	for _, f := range fx {
		files[f.path] = f.data
	}
	c := k.certs()
	k.protect(x509.MarshalPKCS1PrivateKey(c.key), nil, c.key.D)
	files["certs/a.pem"] = pemOf("CERTIFICATE", c.sha1Cert)
	files["code/embedded.go"] = []byte("package x\nvar k = \"" + base64.StdEncoding.EncodeToString(must(x509.MarshalPKCS8PrivateKey(c.key))) + "\"\n")
	k.secrets = append(k.secrets, base64.StdEncoding.EncodeToString(must(x509.MarshalPKCS8PrivateKey(c.key))))
	if len(k.secrets) < 20 {
		t.Fatalf("only %d secrets tracked", len(k.secrets))
	}
	res := scan(t, files)
	if len(res.Findings) < len(fx) {
		t.Fatalf("%d findings", len(res.Findings))
	}
	assertNoSecrets(t, mustJSON(t, res), k.secrets)

	rs := must(rules.Load())
	var dump strings.Builder
	for p, b := range files {
		hits, err := New().Detect(context.Background(), &codescan.File{Path: p, Language: map[bool]string{true: "go"}[strings.HasSuffix(p, ".go")], Content: b}, rs)
		if err != nil {
			dump.WriteString(err.Error())
		}
		fmt.Fprintf(&dump, "%+v", hits)
		for _, h := range hits {
			if h.Usage != nil {
				fmt.Fprintf(&dump, "%+v", *h.Usage)
			}
		}
	}
	assertNoSecrets(t, dump.String(), k.secrets)

	// A cancelled context and a nil file body produce errors with no content.
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := New().Detect(cctx, &codescan.File{Path: "a.pem", Content: files["certs/a.pem"]}, rs)
	if err == nil {
		t.Error("cancelled context returned no error")
	} else {
		assertNoSecrets(t, err.Error(), k.secrets)
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func assertNoSecrets(t *testing.T, out string, secrets []string) {
	t.Helper()
	low := strings.ToLower(out)
	for _, s := range secrets {
		if s == "" || len(s) < 16 {
			continue
		}
		if strings.Contains(out, s) || strings.Contains(low, strings.ToLower(s)) {
			t.Errorf("output contains key material (%d chars, starts %.6q)", len(s), s[:6])
		}
	}
	if strings.Contains(out, "PRIVATE KEY-----") || strings.Contains(out, "BEGIN ") {
		t.Error("output contains PEM armor")
	}
}

// TestNoDecryptionPath proves by source inspection that the package has no
// way to decrypt PEM: it never names the x509 decrypt helpers or a cipher.
func TestNoDecryptionPath(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatal("no sources", err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src := string(must(os.ReadFile(f)))
		for _, bad := range []string{"DecryptPEMBlock", "EncryptPEMBlock", "IsEncryptedPEMBlock", "crypto/aes", "crypto/cipher", "crypto/des", "pkcs12", "pbkdf", "scrypt", "bcrypt\""} {
			if strings.Contains(src, bad) {
				t.Errorf("%s mentions %q", f, bad)
			}
		}
	}
}

func TestEncryptedNeverParsed(t *testing.T) {
	k := &kit{t: t}
	for _, f := range k.encryptedFixtures() {
		it := sniff(f.data, "", f.path)
		if len(it) != 1 || !it[0].encrypted || it[0].spki != "" {
			t.Errorf("%s: %+v", f.path, it)
		}
	}
}

func TestAcceptsAndQuickReject(t *testing.T) {
	if !New().Accepts(&codescan.File{Path: "a.txt"}) || New().Name() != "keymaterial" {
		t.Error("accepts/name")
	}
	res := scan(t, map[string][]byte{"readme.md": []byte("nothing here\n"), "a.go": []byte("package a\n")})
	if len(res.Findings) != 0 {
		t.Errorf("findings = %v", res.Findings)
	}
	if !slices.Equal(sniff(nil, "go", "a.go"), nil) {
		t.Error("empty input")
	}
}

func FuzzSniff(f *testing.F) {
	k := &kit{t: &testing.T{}}
	for _, fx := range keyFixtures(k) {
		f.Add(fx.data, fx.path)
		f.Add(fx.data[:len(fx.data)/2], fx.path)
	}
	for _, fx := range k.containerFixtures() {
		f.Add(fx.data, fx.path)
	}
	f.Add([]byte("-----BEGIN -----BEGIN -----BEGIN "), "a.pem")
	f.Add([]byte("PuTTY-User-Key-File-3: x\nPublic-Lines: 99999999999\n"), "a.ppk")
	f.Add([]byte("openssh-key-v1\x00\x00\x00\x00\x04none"), "id")
	f.Fuzz(func(t *testing.T, data []byte, p string) {
		_ = sniff(data, "go", p)
		_ = sniff(data, "", p)
	})
}

// A code literal that builds a PEM header must not borrow the next real
// block (pem.Decode skips a malformed opener), and a public key block is
// never a certificate.
func TestPEMLiteralAndPublicKeyBlocks(t *testing.T) {
	k := &kit{t: t}
	c := k.certs()
	cert := string(pemOf("CERTIFICATE", c.sha1Cert))
	pub := string(pemOf("PUBLIC KEY", must(x509.MarshalPKIXPublicKey(c.key.Public()))))
	src := "def der2pem(der, text):\n" +
		"    pem = (\"-----BEGIN %s KEY-----\\n\" % text).encode()\n" +
		"    pem += (\"-----END %s KEY-----\" % text).encode()\n" +
		"    return pem\n" +
		"PUB = \"\"\"" + pub + "\"\"\"\n" +
		"CERT = \"\"\"\n" + cert + "\"\"\"\n"
	res := scan(t, map[string][]byte{"t/test_pem.py": []byte(src)})
	for _, f := range res.Findings {
		if f.Line < 5 {
			t.Errorf("finding %s at line %d belongs to the format-string literal", f.RuleID, f.Line)
		}
	}
	f := find(res, "t/test_pem.py", "KK0304")
	want := 1 + strings.Count(src[:strings.Index(src, "-----BEGIN CERTIFICATE")], "\n")
	if f == nil || f.Line != want {
		t.Fatalf("real SHA-1 certificate: KK0304 = %+v, want line %d", f, want)
	}

	only := scan(t, map[string][]byte{"t/pub.pem": []byte(pub), "t/lit.py": []byte(
		"x = \"-----BEGIN {} KEY-----\"\ny = \"-----END {} KEY-----\"\n")})
	if len(only.Findings) != 0 {
		t.Errorf("public key block and format literals produced %d findings", len(only.Findings))
	}
	if n := len(sniffPEM([]byte("-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n"))); n != 0 {
		t.Errorf("empty block yielded %d items", n)
	}
}
