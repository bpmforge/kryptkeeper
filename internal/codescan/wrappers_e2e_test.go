// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package codescan_test

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"kryptkeeper/internal/codescan"
	"kryptkeeper/internal/codescan/config"
	"kryptkeeper/internal/codescan/golang"
	"kryptkeeper/internal/codescan/homemade"
	"kryptkeeper/internal/codescan/syntax"
)

// e2e scans a tree with the real Go, syntax and home-made detectors.
func e2e(t *testing.T, files map[string]string, wrappers ...map[string]string) *codescan.Result {
	t.Helper()
	eng, err := syntax.NewEngine(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = eng.Close(context.Background()) })
	dir := t.TempDir()
	for p, c := range files {
		full := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := config.Default()
	cfg.Wrappers = wrappers
	res, err := codescan.Run(context.Background(), codescan.Options{
		Root: dir, Config: cfg, ScannerVersion: "test",
		Detectors: []codescan.Detector{golang.New(), homemade.New(), syntax.NewDetector(eng, "java", "python", "javascript", "typescript", "csharp")},
	})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// where lists "path:rule" for each finding, plus "+w" when it is wrapper code.
func where(res *codescan.Result) string {
	var out []string
	for _, f := range res.Findings {
		s := f.Path + ":" + f.RuleID
		if f.WrapperCode {
			s += "+w"
		}
		out = append(out, s)
	}
	sort.Strings(out)
	return strings.Join(out, " ")
}

func viaWrapper(res *codescan.Result) string {
	var out []string
	for _, u := range res.Usages {
		if u.ViaWrapper {
			out = append(out, u.Path+"="+u.Library)
		}
	}
	sort.Strings(out)
	return strings.Join(out, " ")
}

func wantWhere(t *testing.T, res *codescan.Result, want string) {
	t.Helper()
	if got := where(res); got != want {
		t.Errorf("findings:\n got  %s\n want %s", got, want)
	}
}

func TestGoWrapperEndToEnd(t *testing.T) {
	files := map[string]string{
		"go.mod":             "module example.com/platform\n\ngo 1.22\n",
		"cryptokit/kit.go":   "package cryptokit\n\nimport \"crypto/md5\"\n\nfunc Seal(b []byte) []byte {\n\th := md5.New()\n\th.Write(b)\n\treturn h.Sum(nil)\n}\n",
		"cmd/direct/main.go": "package main\n\nimport \"crypto/md5\"\n\nfunc main() {\n\t_ = md5.New()\n}\n",
		"cmd/ok/main.go":     "package main\n\nimport \"example.com/platform/cryptokit\"\n\nfunc main() {\n\t_ = cryptokit.Seal(nil)\n}\n",
		"cmd/alias/main.go":  "package main\n\nimport ck \"example.com/platform/cryptokit\"\n\nfunc main() {\n\t_ = ck.Seal(nil)\n}\n",
	}
	w := map[string]string{"go": "example.com/platform/cryptokit"}
	res := e2e(t, files, w)
	wantWhere(t, res, "cmd/direct/main.go:KK0101 cmd/direct/main.go:KK0503 cryptokit/kit.go:KK0101+w")
	if got := viaWrapper(res); got != "cmd/alias/main.go=example.com/platform/cryptokit cmd/ok/main.go=example.com/platform/cryptokit" {
		t.Errorf("via wrapper: %s", got)
	}
	// No wrapper: the same tree has the two MD5 findings and nothing else.
	wantWhere(t, e2e(t, files), "cmd/direct/main.go:KK0101 cryptokit/kit.go:KK0101")
	// A Go wrapper alone never makes Java primitives bypasses.
	jfiles := map[string]string{
		"A.java": "import java.security.MessageDigest;\nclass A { void f() throws Exception { MessageDigest.getInstance(\"MD5\"); } }\n",
	}
	wantWhere(t, e2e(t, jfiles, w), "A.java:KK0201")
	wantWhere(t, e2e(t, jfiles, map[string]string{"java": "com.example.crypto"}), "A.java:KK0201 A.java:KK0503")
}

func TestJavaWrapperEndToEnd(t *testing.T) {
	files := map[string]string{
		"src/com/example/crypto/Kit.java": "package com.example.crypto;\nimport java.security.MessageDigest;\npublic class Kit {\n  public static byte[] seal() throws Exception {\n    return MessageDigest.getInstance(\"MD5\").digest(new byte[0]);\n  }\n}\n",
		"src/app/Direct.java":             "package app;\nimport java.security.MessageDigest;\nclass Direct { void f() throws Exception { MessageDigest.getInstance(\"MD5\"); } }\n",
		"src/app/Ok.java":                 "package app;\nimport com.example.crypto.Kit;\nclass Ok { void f() throws Exception { Kit.seal(); } }\n",
		"src/app/Star.java":               "package app;\nimport com.example.crypto.*;\nclass Star { void f() throws Exception { Kit.seal(); } }\n",
		"src/app/Fq.java":                 "package app;\nclass Fq { void f() throws Exception { com.example.crypto.Kit.seal(); } }\n",
		"src/app/Other.java":              "package app;\nimport com.example.cryptography.Kit;\nclass Other { void f() throws Exception { Kit.seal(); } }\n",
	}
	res := e2e(t, files, map[string]string{"java": "com.example.crypto"})
	wantWhere(t, res, "src/app/Direct.java:KK0201 src/app/Direct.java:KK0503 src/com/example/crypto/Kit.java:KK0201+w")
	want := "src/app/Fq.java=com.example.crypto src/app/Ok.java=com.example.crypto src/app/Star.java=com.example.crypto"
	if got := viaWrapper(res); got != want {
		t.Errorf("via wrapper:\n got  %s\n want %s", got, want)
	}
}

func TestOtherLanguagesWrapperEndToEnd(t *testing.T) {
	t.Run("python", func(t *testing.T) {
		files := map[string]string{
			"src/acme/crypto/kit.py": "import hashlib\n\ndef seal(b):\n    return hashlib.md5(b).digest()\n",
			"app/direct.py":          "import hashlib\nh = hashlib.md5(b'x')\n",
			"app/ok.py":              "from acme.crypto import kit\nkit.seal(b'x')\n",
			"app/ok2.py":             "import acme.crypto.kit\nacme.crypto.kit.seal(b'x')\n",
		}
		res := e2e(t, files, map[string]string{"python": "acme.crypto"})
		wantWhere(t, res, "app/direct.py:KK0251 app/direct.py:KK0503 src/acme/crypto/kit.py:KK0251+w")
		if got := viaWrapper(res); got != "app/ok.py=acme.crypto app/ok2.py=acme.crypto" {
			t.Errorf("via wrapper: %s", got)
		}
	})
	t.Run("javascript", func(t *testing.T) {
		files := map[string]string{
			"src/crypto/kit.js": "const crypto = require('crypto');\nexports.seal = (b) => crypto.createHash('md5').update(b).digest();\n",
			"src/direct.js":     "const crypto = require('crypto');\ncrypto.createHash('md5');\n",
			"src/ok.js":         "import * as kit from './crypto/kit';\nkit.seal(1);\n",
			"src/ok2.ts":        "import { seal } from './crypto/kit';\nseal(1);\n",
		}
		res := e2e(t, files, map[string]string{"javascript": "src/crypto"})
		wantWhere(t, res, "src/crypto/kit.js:KK0601+w src/direct.js:KK0503 src/direct.js:KK0601")
		if got := viaWrapper(res); got != "src/ok.js=src/crypto src/ok2.ts=src/crypto" {
			t.Errorf("via wrapper: %s", got)
		}
	})
	t.Run("csharp", func(t *testing.T) {
		files := map[string]string{
			"Crypto/Kit.cs": "namespace Acme.Crypto\n{\n  using System.Security.Cryptography;\n  public static class Kit { public static object Seal() { return MD5.Create(); } }\n}\n",
			"App/Direct.cs": "using System.Security.Cryptography;\nnamespace Acme.App { class D { object F() { return MD5.Create(); } } }\n",
			"App/Ok.cs":     "using Acme.Crypto;\nnamespace Acme.App { class O { object F() { return Kit.Seal(); } } }\n",
			"App/Fs.cs":     "namespace Acme.App;\nclass Fs { object F() { return Acme.Crypto.Kit.Seal(); } }\n",
		}
		res := e2e(t, files, map[string]string{"csharp": "Acme.Crypto"})
		wantWhere(t, res, "App/Direct.cs:KK0503 App/Direct.cs:KK0651 Crypto/Kit.cs:KK0651+w")
		if got := viaWrapper(res); got != "App/Fs.cs=Acme.Crypto App/Ok.cs=Acme.Crypto" {
			t.Errorf("via wrapper: %s", got)
		}
	})
}

func TestHomemadeEndToEnd(t *testing.T) {
	table := "package x\n\nvar t = []uint32{0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501}\n"
	files := map[string]string{
		"go.mod":              "module example.com/platform\n",
		"cryptokit/md5.go":    table,
		"app/md5.go":          table,
		"vendor/lib/md5.go":   table,
		"app/md5_test.go":     table,
		"app/rsa.py":          "c = pow(m, e, n)\n",
		"app/rsa.go":          "package x\nimport \"math/big\"\nvar c = new(big.Int).Exp(m, e, n)\n",
		"cryptography/rsa.py": "c = pow(m, e, n)\n",
	}
	wantWhere(t, e2e(t, files), "app/md5.go:KK0501 app/rsa.go:KK0502 app/rsa.py:KK0502 cryptokit/md5.go:KK0501")
	// Inside the wrapper the home-made hit is dropped: the wrapper is where
	// crypto belongs.
	wantWhere(t, e2e(t, files, map[string]string{"go": "example.com/platform/cryptokit"}), "app/md5.go:KK0501 app/rsa.go:KK0502 app/rsa.py:KK0502")
	// Home-made hits are not crypto API calls, so they never raise a bypass.
	res := e2e(t, files, map[string]string{"go": "example.com/platform/cryptokit"}, map[string]string{"python": "acme.crypto"})
	if strings.Contains(where(res), "KK0503") {
		t.Errorf("home-made hit raised a bypass: %s", where(res))
	}
}
