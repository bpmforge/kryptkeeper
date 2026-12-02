// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package syntax

import (
	"fmt"
	"sort"
	"strings"
	"testing"

	"kryptkeeper/internal/codescan"
)

// findings returns "line severity confidence" for one rule, sorted by line.
func findings(res *codescan.Result, rule string) []string {
	var got []codescan.Finding
	for _, f := range res.Findings {
		if f.RuleID == rule {
			got = append(got, f)
		}
	}
	sort.Slice(got, func(i, j int) bool { return got[i].Line < got[j].Line })
	var out []string
	for _, f := range got {
		out = append(out, fmt.Sprintf("%d %s %s", f.Line, f.Severity, f.Confidence))
	}
	return out
}

func lineOf(src, marker string) int {
	i := strings.Index(src, marker)
	if i < 0 {
		panic("marker not in source: " + marker)
	}
	return 1 + strings.Count(src[:i], "\n")
}

// A buffer filled from a random source before the call is not a constant IV,
// and a constant of the same name in another method does not leak into it.
// Both the tree and the lexer path must agree.
func TestJavaIVFilledOrOutOfScopeIsNotConstant(t *testing.T) {
	src := lines(
		"import javax.crypto.spec.IvParameterSpec;",
		"import org.bouncycastle.crypto.params.ParametersWithIV;",
		"import java.security.SecureRandom;",
		"public class A {",
		"    void filled(SecureRandom random, Object key) {",
		"        final byte[] iv = new byte[16];",
		"        random.nextBytes(iv);",
		"        Object p = new IvParameterSpec(iv);",       // no finding
		"        Object q = new ParametersWithIV(key, iv);", // no finding
		"    }",
		"    void other() {",
		"        byte[] iv = fresh();",
		"        Object p = new IvParameterSpec(iv);", // no finding: the final iv is another method's
		"    }",
		"    void constant() {",
		"        final byte[] iv = new byte[16];",
		"        Object p = new IvParameterSpec(iv);", // KK0205
		"    }",
		"}")
	want := []string{fmt.Sprintf("%d high", lineOf(src, "new IvParameterSpec(iv);\n    }\n}"))}
	lex := degradedEngine(t)
	for name, det := range map[string]codescan.Detector{"tree": NewDetector(testEngine, "java"), "lexer": NewDetector(lex, "java")} {
		var got []string
		for _, f := range findings(scanWith(t, det, "java", src), "KK0205") {
			got = append(got, strings.Join(strings.Fields(f)[:2], " "))
		}
		if strings.Join(got, ";") != strings.Join(want, ";") {
			t.Errorf("%s: KK0205 = %v, want %v", name, got, want)
		}
	}
}

func TestExpectedExceptionLowersConfidenceAndSeverity(t *testing.T) {
	py := lines(
		"import pytest",
		"from Crypto.Cipher import AES",
		"from cryptography.hazmat.primitives.asymmetric import rsa",
		"def test_bad(self):",
		"    with pytest.raises(ValueError):",
		"        AES.new(key, AES.MODE_CBC, iv=b'0123456789abcdef')", // line 6
		"    with self.assertRaises(ValueError):",
		"        rsa.generate_private_key(public_exponent=65537, key_size=512)", // line 8
		"def real():",
		"    AES.new(key, AES.MODE_CBC, iv=b'0123456789abcdef')", // line 10
	)
	res := scanSource(t, "python", py)
	if got := findings(res, "KK0255"); strings.Join(got, ";") != "6 medium low;10 high high" {
		t.Errorf("KK0255 = %v", got)
	}
	if got := findings(res, "KK0257"); strings.Join(got, ";") != "8 medium low" {
		t.Errorf("KK0257 = %v", got)
	}

	// An algorithm-selection rule is not a parameter: DES is still named.
	des := lines(
		"import pytest",
		"from Crypto.Cipher import DES",
		"def test_des():",
		"    with pytest.raises(ValueError):",
		"        DES.new(b'12345678', DES.MODE_ECB)",
	)
	if got := findings(scanSource(t, "python", des), "KK0252"); strings.Join(got, ";") != "5 high high" {
		t.Errorf("KK0252 = %v", got)
	}

	java := lines(
		"import javax.crypto.spec.IvParameterSpec;",
		"public class A {",
		"    void t() {",
		"        assertThrows(Exception.class, () -> new IvParameterSpec(\"0123456789abcdef\".getBytes()));", // line 4
		"        Object p = new IvParameterSpec(\"0123456789abcdef\".getBytes());",                           // line 5
		"    }",
		"}")
	if got := findings(scanSource(t, "java", java), "KK0205"); strings.Join(got, ";") != "4 medium low;5 high high" {
		t.Errorf("Java KK0205 = %v", got)
	}

	cs := lines(
		"using System.Security.Cryptography;",
		"class A {",
		"    void T(byte[] key) {",
		"        var aes = Aes.Create();",
		"        Assert.Throws<ArgumentException>(() => aes.CreateEncryptor(key, new byte[] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 }));", // line 5
		"        aes.CreateEncryptor(key, new byte[] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 });",                                         // line 6
		"    }",
		"}")
	if got := findings(scanSource(t, "csharp", cs), "KK0655"); strings.Join(got, ";") != "5 medium low;6 high high" {
		t.Errorf("C# KK0655 = %v", got)
	}
}

func TestDictionaryTableIsNotAUse(t *testing.T) {
	py := lines(
		"import hashlib",
		"from cryptography.hazmat.primitives import hashes",
		"_TABLE = {",
		"    OID.RSA_WITH_MD5: hashes.MD5(),", // table value
		"    hashes.SHA1: 'x',",               // table key
		"    'sha1': hashlib.sha1,",           // table value, const form
		"}",
		"h = hashes.MD5()",                     // line 8: a use
		"d = {'x': hashes.Hash(hashes.MD5())}", // line 9: still a use
	)
	res := scanSource(t, "python", py)
	if got := findings(res, "KK0251"); strings.Join(got, ";") != "8 medium high;9 medium high" {
		t.Errorf("KK0251 = %v", got)
	}
}

func TestPublicNumbersValueObjectIsNotKeyGeneration(t *testing.T) {
	py := lines(
		"from cryptography.hazmat.primitives.asymmetric import ec",
		"pub = ec.EllipticCurvePublicNumbers(1, 2, ec.SECP192R1())",                                // dummy value object
		"k = ec.generate_private_key(ec.SECP192R1())",                                              // line 3
		"real = ec.EllipticCurvePublicNumbers(curve=ec.SECP192R1(), x=int('5415'), y=int('1867'))", // line 4
	)
	if got := findings(scanSource(t, "python", py), "KK0257"); strings.Join(got, ";") != "3 high high;4 high high" {
		t.Errorf("KK0257 = %v", got)
	}
}
