// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package syntax

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// shape is the part of a fact the two adapters must agree on.
func shape(f Fact) string {
	var args []string
	for _, a := range f.Args {
		args = append(args, fmt.Sprintf("%s:%s:%s", a.Name, a.Kind, a.Text))
	}
	v := ""
	if f.Value != nil {
		v = fmt.Sprintf("%s:%s", f.Value.Kind, f.Value.Text)
	}
	return fmt.Sprintf("%d %s %s alias=%s [%s] v=%s recv=%s to=%s", f.Line, f.Kind, f.Path, f.Alias, strings.Join(args, ","), v, f.Receiver, f.AssignTo)
}

func shapes(fs []Fact) []string {
	var out []string
	for _, f := range fs {
		out = append(out, shape(f))
	}
	return out
}

func agree(t *testing.T, name, lang, src string) {
	t.Helper()
	tree, tok := shapes(factsOf(t, lang, src)), shapes(tokenFacts(lang, src))
	if strings.Join(tree, "\n") != strings.Join(tok, "\n") {
		t.Errorf("%s: tree and token facts differ\ntree:\n  %s\ntokens:\n  %s", name, strings.Join(tree, "\n  "), strings.Join(tok, "\n  "))
	}
}

func TestTreeAndTokenFactsAgreeOnRuleSamples(t *testing.T) {
	files, _ := filepath.Glob("testdata/*/KK*/*.txt")
	if len(files) == 0 {
		t.Fatal("no samples")
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		lang := filepath.Base(filepath.Dir(filepath.Dir(f)))
		agree(t, f, lang, string(raw))
	}
}

func TestTreeAndTokenFactsAgreeOnMoreSamples(t *testing.T) {
	java := lines(
		"package a.b;",
		"import static java.lang.Math.max;",
		"import java.util.*;",
		"import javax.crypto.Cipher;",
		"public class Demo {",
		"    private static final int ITER = 0x2710;",
		"    private static final String ALG = \"AES/\" + \"ECB/NoPadding\";",
		"    private final Random rnd = new Random();",
		"    void run(byte[] in) throws Exception {",
		"        Cipher c = Cipher.getInstance(ALG);",
		"        Object k = new javax.crypto.spec.PBEKeySpec(pw, salt, ITER, -1);",
		"        this.state = Foo.Bar.baz(1, \"two\", true, null, x.y, (z) -> z, new byte[16]);",
		"        key = (byte[]) cast.call(\"s\".getBytes());",
		"        int v = Config.MAX;",
		"        ctx.flag = SomeClass.CONSTANT;",
		"    }",
		"}")
	agree(t, "java misc", "java", java)
	py := lines(
		"import os, hashlib as h",
		"import a.b.c",
		"from m.n import (x, y as z)",
		"from p import *",
		"SALT = b\"abc\"",
		"class K:",
		"    def f(self, k):",
		"        d = h.sha1(SALT, k, -3, 0x10, None, True, name=\"v\", n=5)",
		"        self.ctx.verify = False",
		"        key = os.urandom(16).hex()",
		"        r = x.y.z",
		"        return z(lambda q: q, k)",
		"def g():",
		"    ssl.wrap(a.b(c))",
	)
	agree(t, "python misc", "python", py)
}

func TestJavaSpecifics(t *testing.T) {
	src := lines(
		"import javax.crypto.Cipher;",
		"public class Outer {",
		"    static final byte[] IV = {1, 2, 3};",
		"    static final String NAME = \"AES\";",
		"    void f() {",
		"        Cipher.getInstance(NAME);",
		"        new IvParameterSpec(IV);",
		"        String t = \"\"\"",
		"            hello \"world\"",
		"            \"\"\";",
		"        Cipher.getInstance(t);",
		"        Runnable r = new Runnable() { public void run() { Cipher.getInstance(\"DES\"); } };",
		"    }",
		"}")
	facts := factsOf(t, "java", src)
	var got []string
	for _, f := range facts {
		got = append(got, fmt.Sprintf("%s|%s|%v", f.Path, f.Function, f.Args))
	}
	want := []string{
		"javax.crypto.Cipher|", // the import fact comes first
	}
	_ = want
	if facts[1].Args[0].Kind != KindString || facts[1].Args[0].Text != "AES" {
		t.Errorf("a final String constant resolves: %v", got)
	}
	if facts[2].Args[0].Kind != KindBytes {
		t.Errorf("a final byte[] constant is bytes: %v", got)
	}
	if a := facts[3].Args[0]; a.Kind != KindIdent || a.Text != "t" {
		t.Errorf("a non-final local stays an identifier: %v", a)
	}
	if last := facts[len(facts)-1]; last.Function != "Outer.f.run" {
		t.Errorf("a method of an anonymous class nests under the enclosing method: %q", last.Function)
	}
	if facts[1].Function != "Outer.f" || facts[1].Stmt[1] <= facts[1].Stmt[0] {
		t.Errorf("function/stmt: %q %v", facts[1].Function, facts[1].Stmt)
	}
	if got := src[facts[1].Stmt[0]:facts[1].Stmt[1]]; got != "Cipher.getInstance(NAME);" {
		t.Errorf("statement span %q", got)
	}
}

func TestPythonSpecifics(t *testing.T) {
	src := lines(
		"import a.b.c",
		"from m import n as o, p",
		"KEY = b'k'",
		"def f(x):",
		"    o.go(KEY, x, key=f'v{x}', iv=\"a\" \"b\")",
		"    if cond(o.mode == 1):",
		"        pass",
	)
	facts := factsOf(t, "python", src)
	if facts[0].Path != "a.b.c" || facts[0].Alias != "" {
		t.Errorf("plain import: %+v", facts[0])
	}
	if facts[1].Path != "m.n" || facts[1].Alias != "o" || facts[2].Path != "m.p" || facts[2].Alias != "p" {
		t.Errorf("from import: %+v %+v", facts[1], facts[2])
	}
	c := facts[3]
	if c.Path != "o.go" || c.Function != "f" || len(c.Args) != 4 {
		t.Fatalf("call: %+v", c)
	}
	if c.Args[0].Kind != KindString || c.Args[0].Text != "k" || c.Args[2].Name != "key" || c.Args[2].Kind != KindOther || c.Args[3].Text != "ab" {
		t.Errorf("args: %+v", c.Args)
	}
	if got := src[c.Stmt[0]:c.Stmt[1]]; !strings.HasPrefix(got, "o.go(KEY") {
		t.Errorf("statement span %q", got)
	}
	last := facts[len(facts)-1]
	if got := src[last.Stmt[0]:last.Stmt[1]]; !strings.HasPrefix(got, "if cond(") || strings.Contains(got, "pass") {
		t.Errorf("a compound statement contributes its header only: %q", got)
	}
}

func TestStatementLengthIsCapped(t *testing.T) {
	src := "class A { void f() { g(" + strings.Repeat("1, ", 3000) + "2); } }"
	for _, f := range factsOf(t, "java", src) {
		if f.Path == "g" && f.Stmt[1]-f.Stmt[0] > maxStmtBytes {
			t.Errorf("statement span %d", f.Stmt[1]-f.Stmt[0])
		}
	}
}

func TestTokenConstsTruncatedInitialisers(t *testing.T) {
	for _, src := range []string{
		"class A { static final byte[] K = {",
		"class A { static final int N = { }",
		"class A { static final byte[] K = {1, 2; }",
		"class A { static final byte[] K = {1, {2, 3}, 4}; }",
	} {
		tokenFacts("java", src) // must not panic
	}
}

func TestTreeAndTokenFactsAgreeOnWebSamples(t *testing.T) {
	js := lines(
		"import crypto, { createHash as ch } from 'node:crypto';",
		"import * as forge from 'node-forge';",
		"const { createCipheriv } = require('crypto');",
		"const KEY = 'abcdefghijklmnop';",
		"function run(data) {",
		"  const h = ch('md5').update(data).digest('hex');",
		"  const c = createCipheriv('aes-128-cbc', KEY, Buffer.from('0123456789abcdef'));",
		"  const o = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });",
		"  const t = { rejectUnauthorized: false, minVersion: 'TLSv1' };",
		"  const r = Math.random() * 10;",
		"  const f = async () => { await foo.bar(1, 'x'); };",
		"  process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';",
		"}")
	agree(t, "js misc", "javascript", js)
	ts := lines(
		"import jwt from 'jsonwebtoken';",
		"export const sign = (p: object): string => jwt.sign(p, 'changeme');",
		"export function k(n: number): void {",
		"  const x: string = crypto.randomUUID();",
		"}")
	agree(t, "ts misc", "typescript", ts)
	cs := lines(
		"using System.Security.Cryptography;",
		"using Alias = System.Net.ServicePointManager;",
		"public class Demo {",
		"    const int Size = 1024;",
		"    public void Run(byte[] data) {",
		"        var rsa = new RSACryptoServiceProvider(Size);",
		"        using var aes = Aes.Create();",
		"        aes.Mode = CipherMode.ECB;",
		"        aes.IV = new byte[16];",
		"        var m = MD5.Create();",
		"        var rnd = new Random();",
		"        rnd.NextBytes(data);",
		"        Alias.ServerCertificateValidationCallback += (s, c, ch, e) => true;",
		"    }",
		"}")
	agree(t, "cs misc", "csharp", cs)
}

func TestJavaScriptSpecifics(t *testing.T) {
	src := lines(
		"import c from 'crypto';",
		"const x = c.createHash(('md5' as string)!);",
		"const y = require('crypto').createHash?.('sha1');",
		"c['createHash']('md5');")
	facts := factsOf(t, "typescript", src)
	n := 0
	for _, f := range facts {
		if f.Kind == FactCall && strings.HasSuffix(f.Path, "createHash") {
			n++
		}
	}
	if n < 3 {
		t.Errorf("wrappers, optional calls and string subscripts are looked through: %d createHash calls", n)
	}
	found := false
	for _, f := range factsOf(t, "javascript", "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';\n") {
		found = found || f.Path == SynthNodeTLSOff
	}
	if !found {
		t.Error("no synthetic for NODE_TLS_REJECT_UNAUTHORIZED")
	}
}

func TestCSharpSpecifics(t *testing.T) {
	src := lines(
		"using System.Security.Cryptography;",
		"class A {",
		"    void F() {",
		"        var a = new AesManaged { Key = k, IV = iv };",
		"        a.Mode = CipherMode.ECB;",
		"        x.Foo<Bar>.Baz(1);",
		"    }",
		"}")
	var setters, fields int
	for _, f := range factsOf(t, "csharp", src) {
		switch {
		case f.Kind == FactCall && strings.HasSuffix(f.Path, ".set_Key"), f.Kind == FactCall && strings.HasSuffix(f.Path, ".set_IV"), f.Kind == FactCall && strings.HasSuffix(f.Path, ".set_Mode"):
			setters++
		case f.Kind == FactField:
			fields++
		}
	}
	if setters < 3 || fields < 1 {
		t.Errorf("initialisers and assignments become setter calls: setters=%d fields=%d", setters, fields)
	}
}
