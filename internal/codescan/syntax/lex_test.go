// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package syntax

import (
	"fmt"
	"strings"
	"testing"
)

func render(toks []Token) string {
	var parts []string
	for _, t := range toks {
		switch {
		case t.Kind == TokString && t.Opaque:
			parts = append(parts, fmt.Sprintf("S~%q", t.Value))
		case t.Kind == TokString:
			parts = append(parts, fmt.Sprintf("S%q", t.Value))
		case t.Kind == TokNumber:
			parts = append(parts, "N"+t.Text)
		default:
			parts = append(parts, t.Text)
		}
	}
	return strings.Join(parts, " ")
}

func TestLex(t *testing.T) {
	cases := []struct{ name, lang, src, want string }{
		{"java call", "java", `Cipher.getInstance("AES/ECB"); // tail`, `Cipher . getInstance ( S"AES/ECB" ) ;`},
		{"java block comment", "java", "a /* x \"y\" */ b", `a b`},
		{"java escapes", "java", `"a\tb\"c\\d\n"`, `S"a\tb\"c\\d\n"`},
		{"java char", "java", `'x'`, `S"x"`},
		{"java text block", "java", "\"\"\"\n  hi \"there\"\n  \"\"\" x", `S"\n  hi \"there\"\n  " x`},
		{"java lambda", "java", `(h, s) -> true`, `( h , s ) -> true`},
		{"java numbers", "java", `0x1F 1_000L 3.14 1e-3`, `N0x1F N1_000L N3.14 N1e-3`},
		{"java unterminated string", "java", "a(\"abc\nb", `a ( S"abc" b`},
		{"python call", "python", `hashlib.md5(b"x", usedforsecurity=False)  # c`, `hashlib . md5 ( S"x" , usedforsecurity = False )`},
		{"python triple", "python", "x = '''a\nb'''\ny", `x = S"a\nb" y`},
		{"python prefixes", "python", `r"\d" b'x' u"y" rb"\n"`, `S"\\d" S"x" S"y" S"\\n"`},
		{"python f-string", "python", `f"key{n}x" f"plain"`, `S~"key" S"plain"`},
		{"python fstring escaped brace", "python", `f"a{{b"`, `S"a{b"`},
		{"python comment only", "python", "# nothing\n", ``},
		{"python hash in string", "python", `"a # b"`, `S"a # b"`},
		{"csharp verbatim", "csharp", `@"C:\dir ""q"""`, `S"C:\\dir \"q\""`},
		{"csharp interpolated", "csharp", `$"id{x}y"`, `S~"id"`},
		{"csharp operator", "csharp", `a => b`, `a => b`},
		{"js template plain", "javascript", "`abc`", `S"abc"`},
		{"js template substitution", "javascript", "`key${x}`", `S~"key"`},
		{"js single quote", "javascript", `require('crypto')`, `require ( S"crypto" )`},
		{"js regex slash is punct", "javascript", `a / b`, `a / b`},
		{"unicode ident", "java", `é = 1`, `é = N1`},
		{"stray bytes", "java", "a \x00 \xff b", `a b`},
		{"csharp verbatim interpolated", "csharp", `$@"p{x}"`, `S~"p"`},
	}
	for _, c := range cases {
		if got := render(Lex(c.lang, []byte(c.src))); got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.name, got, c.want)
		}
	}
}

func TestLexPositions(t *testing.T) {
	toks := Lex("python", []byte("a = 1\n\n  b(\"x\\\ny\", 2)\n"))
	var got []string
	for _, tk := range toks {
		got = append(got, fmt.Sprintf("%s@%d:%d", tk.Text, tk.Line, tk.Col))
	}
	if g := strings.Join(got, " "); !strings.HasPrefix(g, "a@1:1 =@1:3 1@1:5 b@3:3 (@3:4") {
		t.Errorf("positions: %s", g)
	}
	if !toks[0].BOL || toks[1].BOL || !toks[3].BOL {
		t.Errorf("BOL flags: %v %v %v", toks[0].BOL, toks[1].BOL, toks[3].BOL)
	}
	// A token after a multi-line string keeps counting lines.
	toks = Lex("java", []byte("x = \"\"\"a\nb\"\"\";\nfoo();"))
	last := toks[len(toks)-1]
	if last.Line != 3 {
		t.Errorf("line after a text block: %d", last.Line)
	}
}

func FuzzLex(f *testing.F) {
	for _, s := range []string{"", `a("b", 'c')`, "f\"{\n", "`${", "'''", "\"\"\"", "@\"", "$@\"{", "/* x", "\\", "\xff\xfe", "1e+", "0x", "a.b.c(d => e)", "r'", "b'\\"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		for _, lang := range []string{"java", "python", "javascript", "csharp"} {
			toks := Lex(lang, []byte(s))
			prev := uint32(0)
			for _, tk := range toks {
				if tk.Start < prev || tk.End < tk.Start || int(tk.End) > len(s) || tk.Line < 1 || tk.Col < 1 {
					t.Fatalf("%s: bad token %+v", lang, tk)
				}
				prev = tk.End
			}
		}
	})
}
