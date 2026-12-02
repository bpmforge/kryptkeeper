// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package syntax

import (
	"testing"
	"testing/fstest"

	"kryptkeeper/internal/codescan"
	"kryptkeeper/internal/codescan/rules"
)

// customRules loads rules built from one-line patterns, all high confidence.
func customRules(t *testing.T, langs string, patterns ...string) *rules.Set {
	t.Helper()
	y := "ruleset_version: \"1\"\nrules:\n"
	for i, p := range patterns {
		y += "  - {id: KK" + string(rune('0'+i/10)) + string(rune('0'+i%10)) + "00, code: code.x, languages: [" + langs + "], severity: high, confidence: high, title: t, message: m, patterns: [" + p + "]}\n"
	}
	rs, err := rules.LoadFS(fstest.MapFS{"r.yaml": {Data: []byte(y)}})
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

func call(path string, args ...Arg) Fact {
	return Fact{Kind: FactCall, Path: path, Args: args, Line: 1, Col: 1}
}
func str(s string) Arg       { return Arg{Kind: KindString, Text: s} }
func num(s string) Arg       { return Arg{Kind: KindInt, Text: s} }
func id(s string) Arg        { return Arg{Kind: KindIdent, Text: s} }
func kw(n string, a Arg) Arg { a.Name = n; return a }

func TestApplyOpenSSLTransformAndRequireAlias(t *testing.T) {
	rs := customRules(t, "javascript",
		`{call: "node:crypto.createCipheriv", transform: openssl, algorithm_arg: 0, algorithm: AES, mode: ECB}`,
		`{call: "node:crypto.createHash", transform: openssl, algorithm_arg: 0, algorithm: MD5}`)
	facts := []Fact{
		{Kind: FactImport, Path: "node:crypto", Alias: "crypto"},
		call("crypto.createCipheriv", str("aes-128-ecb"), id("k"), id("iv")),
		call("crypto.createCipheriv", str("aes-256-gcm"), id("k"), id("iv")),
		call("crypto.createHash", str("md5")),
		call("crypto.createHash", id("name")),
	}
	hits := Apply("javascript", rs, facts, nil, false)
	if len(hits) != 2 || hits[0].Algorithm != "AES" || hits[0].Mode != "ECB" || hits[0].KeyBits != 128 || hits[1].Algorithm != "MD5" {
		t.Fatalf("hits: %+v", hits)
	}
	if hits[0].Usage == nil || hits[0].Usage.Library != "node:crypto" || hits[0].Usage.Kind != "api_call" {
		t.Errorf("usage: %+v", hits[0].Usage)
	}
}

func TestApplyObjectKeyAndFieldIn(t *testing.T) {
	rs := customRules(t, "javascript",
		`{object_key: rejectUnauthorized, equals: "false"}`,
		`{field: tls.TLSSocket.minVersion, in: [TLSv1, TLSv1.1, "0x0301"]}`)
	val := func(k, text string) *Arg { return &Arg{Kind: k, Text: text} }
	facts := []Fact{
		{Kind: FactImport, Path: "tls", Alias: "tls"},
		{Kind: FactField, Path: "{}.rejectUnauthorized", Value: val(KindBool, "false"), Line: 3},
		{Kind: FactField, Path: "{}.rejectUnauthorized", Value: val(KindBool, "true"), Line: 4},
		{Kind: FactField, Path: "{}.other", Value: val(KindBool, "false"), Line: 5},
		{Kind: FactField, Path: "sock.minVersion", Value: val(KindString, "TLSv1"), Line: 6},
		{Kind: FactField, Path: "sock.minVersion", Value: val(KindString, "TLSv1.2"), Line: 7},
		{Kind: FactField, Path: "sock.minVersion", Value: val(KindInt, "769"), Line: 8},
		{Kind: FactField, Path: "sock.minVersion", Value: val(KindOther, ""), Line: 9},
	}
	var got []int
	for _, h := range Apply("javascript", rs, facts, nil, false) {
		got = append(got, h.Line)
	}
	if len(got) != 3 || got[0] != 3 || got[1] != 6 || got[2] != 8 {
		t.Errorf("lines %v, want [3 6 8]", got)
	}
	// Without the import the field pattern stays quiet.
	if h := Apply("javascript", rs, facts[1:], nil, false); len(h) != 1 {
		t.Errorf("field pattern fired without its import: %d", len(h))
	}
}

func TestApplyDotNetNewAndWildcardUsing(t *testing.T) {
	rs := customRules(t, "csharp",
		`{new: System.Security.Cryptography.MD5CryptoServiceProvider, algorithm: MD5}`,
		`{call: System.Security.Cryptography.HashAlgorithm.Create, transform: dotnet, algorithm_arg: 0, algorithm: SHA-1}`,
		`{new: System.Security.Cryptography.RSACryptoServiceProvider, algorithm: RSA, bits_arg: 0}`)
	facts := []Fact{
		{Kind: FactImport, Path: "System.Security.Cryptography.*"},
		{Kind: FactNew, Path: "MD5CryptoServiceProvider", Line: 2},
		call("HashAlgorithm.Create", str("SHA1")),
		{Kind: FactNew, Path: "RSACryptoServiceProvider", Args: []Arg{num("1024")}, Line: 4},
		{Kind: FactNew, Path: "Other.MD5CryptoServiceProvider", Line: 5},
	}
	hits := Apply("csharp", rs, facts, nil, false)
	if len(hits) != 3 || hits[2].KeyBits != 1024 || hits[1].Algorithm != "SHA-1" {
		t.Fatalf("hits: %+v", hits)
	}
}

func TestApplyMethodTracksTypeAndAlgorithm(t *testing.T) {
	rs := customRules(t, "java", `{method: "java.security.KeyPairGenerator#initialize", bits_arg: 0}`)
	imports := []Fact{{Kind: FactImport, Path: "java.security.KeyPairGenerator", Alias: "KeyPairGenerator"}}
	mk := func(fn string) []Fact {
		a := call("KeyPairGenerator.getInstance", str("RSA"))
		a.AssignTo, a.Function = "kpg", fn
		b := call("kpg.initialize", num("1024"))
		b.Receiver, b.Function, b.Line = "kpg", "g", 9
		return append(append([]Fact{}, imports...), a, b)
	}
	if h := Apply("java", rs, mk("g"), nil, false); len(h) != 1 || h[0].Algorithm != "RSA" || h[0].KeyBits != 1024 {
		t.Errorf("same function: %+v", h)
	}
	if h := Apply("java", rs, mk(""), nil, false); len(h) != 1 {
		t.Errorf("a variable assigned at class level reaches methods: %+v", h)
	}
	if h := Apply("java", rs, mk("Demo"), nil, false); len(h) != 1 {
		t.Errorf("a field initialiser reaches methods: %+v", h)
	}
	if h := Apply("java", rs, mk("Demo.f"), nil, false); len(h) != 0 {
		t.Errorf("another function's variable must not match: %+v", h)
	}
}

func TestApplyKwargExceptAndArgName(t *testing.T) {
	rs := customRules(t, "python",
		`{kwarg: "requests.*(verify)", equals: "False"}`,
		`{kwarg: "requests.Session#*(verify)", equals: "False"}`,
		`{call: hashlib.md5, algorithm: MD5, except: "usedforsecurity=False"}`,
		`{call: bcrypt.gensalt, int_arg: 0, arg_name: rounds, below: 10}`)
	sess := call("requests.Session")
	sess.AssignTo = "s"
	s1 := call("s.get", str("u"), kw("verify", Arg{Kind: KindBool, Text: "False"}))
	s1.Receiver, s1.Line = "s", 3
	facts := []Fact{
		{Kind: FactImport, Path: "requests"},
		call("requests.get", str("u"), kw("verify", Arg{Kind: KindBool, Text: "False"})),
		call("requests.get", str("u"), kw("verify", Arg{Kind: KindBool, Text: "True"})),
		call("requests.post", str("u")),
		sess, s1,
		call("hashlib.md5", str("x")),
		call("hashlib.md5", str("x"), kw("usedforsecurity", Arg{Kind: KindBool, Text: "False"})),
		call("bcrypt.gensalt", kw("rounds", num("4"))),
		call("bcrypt.gensalt", num("12")),
		call("bcrypt.gensalt", kw("rounds", num("12"))),
		call("bcrypt.gensalt"),
	}
	hits := Apply("python", rs, facts, nil, false)
	byRule := map[string]int{}
	for _, h := range hits {
		byRule[h.RuleID]++
	}
	if byRule["KK0000"] != 1 || byRule["KK0100"] != 1 || byRule["KK0200"] != 1 || byRule["KK0300"] != 1 {
		t.Errorf("hits by rule: %v", byRule)
	}
}

func TestApplyAssignToAndNextBytes(t *testing.T) {
	rs := customRules(t, "java",
		`{call: java.lang.Math.random, assign_to: "(?i)(key|iv)"}`,
		`{method: "java.util.Random#nextBytes", assign_to: "(?i)(key|iv)"}`)
	a := call("Math.random")
	a.AssignTo = "sessionKey"
	b := call("Math.random")
	b.AssignTo = "dice"
	rnd := call("rnd.nextBytes", id("iv"))
	rnd.Receiver = "rnd"
	mk := call("new")
	mk.Kind, mk.Path, mk.AssignTo = FactNew, "java.util.Random", "rnd"
	hits := Apply("java", rs, []Fact{mk, a, b, rnd}, nil, false)
	if len(hits) != 2 {
		t.Fatalf("hits: %+v", hits)
	}
}

func TestApplyConfidenceAndUsageOnce(t *testing.T) {
	rs := customRules(t, "java",
		`{call: a.B.c, algorithm: X}`,
		`{call: "a.B.*", algorithm: Y}`)
	facts := []Fact{{Kind: FactImport, Path: "a.B", Alias: "B"}, call("B.c")}
	hits := Apply("java", rs, facts, nil, true)
	if len(hits) != 2 || hits[0].Confidence != "medium" || hits[1].Confidence != "medium" {
		t.Fatalf("lexer hits must be medium: %+v", hits)
	}
	if hits[0].Usage == nil || hits[1].Usage != nil {
		t.Error("one usage per fact")
	}
	if h := Apply("java", rs, facts, nil, false); h[0].Confidence != "" {
		t.Error("tree hits keep the rule's confidence")
	}
}

func TestApplyImportConstAndStatement(t *testing.T) {
	rs := customRules(t, "python", `{import: Crypto.Cipher.DES}`, `{const: ssl.CERT_NONE}`)
	src := []byte("from Crypto.Cipher import DES\nx = ssl.CERT_NONE\n")
	facts := []Fact{
		{Kind: FactImport, Path: "Crypto.Cipher.DES", Alias: "DES", Line: 1, Stmt: [2]uint32{0, 29}},
		{Kind: FactConst, Path: "ssl.CERT_NONE", Line: 2, Stmt: [2]uint32{30, 47}},
	}
	hits := Apply("python", rs, facts, src, false)
	if len(hits) != 2 || hits[1].Statement != "x = ssl.CERT_NONE" || hits[0].Statement != "from Crypto.Cipher import DES" {
		t.Fatalf("hits: %+v", hits)
	}
}

func TestApplySkipsLiteralTablesAndOtherLanguages(t *testing.T) {
	rs := customRules(t, "python", `{literal: aes_sbox}`)
	if h := Apply("python", rs, []Fact{call("x")}, nil, false); len(h) != 0 {
		t.Error("a literal pattern is not this matcher's")
	}
	rs = customRules(t, "csharp", `{call: x.y}`)
	if h := Apply("java", rs, []Fact{call("x.y")}, nil, false); len(h) != 0 {
		t.Error("a rule for another language fired")
	}
}

var _ codescan.Hit // keep the import honest if hits change shape
