// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package syntax

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"kryptkeeper/internal/codescan"
)

const md5Java = "import java.security.MessageDigest;\nclass A { void f() throws Exception {\n  MessageDigest.getInstance(\"MD5\");\n} }\n"

func TestDetectorAccepts(t *testing.T) {
	d := NewDetector(testEngine, "java", "python")
	for lang, want := range map[string]bool{"java": true, "python": true, "go": false, "": false} {
		if d.Accepts(&codescan.File{Language: lang}) != want {
			t.Errorf("Accepts(%q) != %v", lang, want)
		}
	}
	if d.Name() == "" {
		t.Error("no name")
	}
}

func TestDegradedOnTrapAndDeadline(t *testing.T) {
	for name, perr := range map[string]error{"trap": ErrTrap, "deadline": ErrDeadline} {
		e := degradedEngine(t)
		e.hook = func(context.Context, string) error { return perr }
		res := scanWith(t, NewDetector(e, "java"), "java", md5Java)
		if len(res.Findings) != 1 || res.Findings[0].RuleID != "KK0201" || res.Findings[0].Confidence != "medium" {
			t.Fatalf("%s: findings %+v", name, res.Findings)
		}
		if len(res.Summary.Degraded) != 1 || res.Summary.Degraded[0] != "x.java" || res.Summary.Partial || len(res.Summary.Skipped) != 0 {
			t.Errorf("%s: a degraded file is listed, not skipped, and the scan is whole: %+v", name, res.Summary)
		}
		b, _ := json.Marshal(res.Summary)
		if !strings.Contains(string(b), `"degraded":["x.java"]`) {
			t.Errorf("summary json: %s", b)
		}
	}
}

func TestParserGetsPartOfTheDeadline(t *testing.T) {
	e := degradedEngine(t)
	var got time.Time
	e.hook = func(ctx context.Context, _ string) error {
		got, _ = ctx.Deadline()
		return ErrDeadline
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	outer, _ := ctx.Deadline()
	d := NewDetector(e, "java")
	rs := mustRules(t)
	_, err := d.Detect(ctx, &codescan.File{Path: "x.java", Language: "java", Content: []byte(md5Java)}, rs)
	if !errors.Is(err, codescan.ErrDegraded) {
		t.Fatalf("err = %v", err)
	}
	if left := time.Until(outer) - time.Until(got); left < 3*time.Second {
		t.Errorf("the parser must leave a share of the deadline for the fallback, left %v", left)
	}
}

func TestOtherParseErrorsAreNotDegraded(t *testing.T) {
	e := degradedEngine(t)
	e.hook = func(context.Context, string) error { return errors.New("grammar refused") }
	res := scanWith(t, NewDetector(e, "java"), "java", md5Java)
	if len(res.Findings) != 0 || !res.Summary.Partial || len(res.Summary.Degraded) != 0 {
		t.Errorf("a refused grammar is a parse error, never a quiet downgrade: %+v", res.Summary)
	}
}

func TestPartialTreeStillUsesParser(t *testing.T) {
	// One error does not discard the tree: the finding keeps full confidence.
	src := "import java.security.MessageDigest;\nclass A { void f() {\n MessageDigest.getInstance(\"MD5\");\n int = ;\n} }\n"
	res := scanSource(t, "java", src)
	if len(res.Findings) != 1 || res.Findings[0].Confidence != "high" || len(res.Summary.Degraded) != 0 {
		t.Errorf("findings %+v summary %+v", res.Findings, res.Summary)
	}
}

func TestUsageLibraryAndFunction(t *testing.T) {
	res := scanSource(t, "java", md5Java)
	if len(res.Usages) != 1 || res.Usages[0].Library != "java.security.MessageDigest" || res.Usages[0].Algorithm != "MD5" || res.Usages[0].Kind != "api_call" {
		t.Errorf("usages: %+v", res.Usages)
	}
	if res.Findings[0].Function != "A.f" || res.Findings[0].Line != 3 || res.Findings[0].Fingerprint == "" {
		t.Errorf("finding: %+v", res.Findings[0])
	}
}

func TestFingerprintStableAcrossPaths(t *testing.T) {
	a := scanSource(t, "java", md5Java)
	moved := "// pad\n// pad\n" + md5Java
	b := scanSource(t, "java", moved)
	if a.Findings[0].Fingerprint != b.Findings[0].Fingerprint || a.Findings[0].Line == b.Findings[0].Line {
		t.Error("moving code down the file must keep the fingerprint and change the line")
	}
}

func TestInSourceSuppression(t *testing.T) {
	src := strings.Replace(md5Java, `  MessageDigest.getInstance("MD5");`, `  MessageDigest.getInstance("MD5"); // kryptkeeper:ignore code.broken_hash reason="cache key, not security"`, 1)
	res := scanSource(t, "java", src)
	if len(res.Findings) != 1 || res.Findings[0].Suppression == nil {
		t.Errorf("findings: %+v", res.Findings)
	}
}

func FuzzDetectorJava(f *testing.F) {
	fuzzDetector(f, "java", md5Java, "class A { void f(){ new X(a.b.c, \"s\", 1, -2, (q)->true, new byte[]{1}); } }", "import a.*;\nimport static b.C.d;", "class A { static final byte[] K = {1, 2; static final int N = { }")
}

func FuzzDetectorPython(f *testing.F) {
	fuzzDetector(f, "python", "import hashlib\nhashlib.md5(b'x', usedforsecurity=False)\n", "from a import *\nx.y = f(1, k=lambda: 2)\n", "def f(:\n  \"\"\"")
}

func fuzzDetector(f *testing.F, lang string, seeds ...string) {
	rs := mustRules(f)
	for _, s := range seeds {
		f.Add(s)
	}
	d := NewDetector(testEngine, lang)
	lex := NewDetector(func() *Engine {
		e, err := NewEngine(context.Background())
		if err != nil {
			f.Fatal(err)
		}
		e.hook = func(context.Context, string) error { return ErrTrap }
		return e
	}(), lang)
	f.Fuzz(func(t *testing.T, src string) {
		file := &codescan.File{Path: "x", Language: lang, Content: []byte(src)}
		for _, det := range []codescan.Detector{d, lex} {
			if _, err := det.Detect(context.Background(), file, rs); err != nil && !errors.Is(err, codescan.ErrDegraded) {
				t.Fatalf("Detect: %v", err)
			}
		}
	})
}

func FuzzDetectorJavaScript(f *testing.F) {
	fuzzDetector(f, "javascript", "const c = require('crypto');\nc.createHash('md5').update(x);\n", "import {a as b} from 'm';\nb({k: 1, 'j': [2,}, ...x, async () => {", "const { a: { b }, ...r } = require(`x${1}`);\nprocess.env['NODE_TLS_REJECT_UNAUTHORIZED'] = 0")
}

func FuzzDetectorTypeScript(f *testing.F) {
	fuzzDetector(f, "typescript", "import jwt from 'jsonwebtoken';\nexport const t = (p: object): string => jwt.sign(p, 'k' as string)!;\n", "class A<T> { private x: Map<string, T> = new Map(); f(a?: number): void {} }")
}

func FuzzDetectorCSharp(f *testing.F) {
	fuzzDetector(f, "csharp", "using System.Security.Cryptography;\nclass A { void F() { var h = MD5.Create(); var a = new AesManaged { Key = k }; } }\n", "using A = B.C;\nclass X { void F() { Y.Z += (s, c, ch, e) => true; var d = delegate { return true; }; } }", "namespace N { struct S { const int C = 1; } } class { ( [ {")
}
