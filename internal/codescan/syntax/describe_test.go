// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package syntax

import (
	"strings"
	"testing"

	"kryptkeeper/internal/codescan"
)

func packageOf(facts []Fact) []string {
	var out []string
	for _, f := range facts {
		if f.Kind == FactPackage {
			out = append(out, f.Path)
		}
	}
	return out
}

func TestPackageFactsFromTreeAndTokens(t *testing.T) {
	cases := []struct {
		lang, src string
		want      string
	}{
		{"java", "package com.example.crypto;\nimport java.util.List;\nclass A {}\n", "com.example.crypto"},
		{"java", "package app;\nclass A {}\n", "app"},
		{"java", "class A {}\n", ""},
		{"csharp", "namespace Acme.Crypto\n{\n  class A {}\n}\n", "Acme.Crypto"},
		{"csharp", "namespace Acme.Crypto;\nclass A {}\n", "Acme.Crypto"},
		{"csharp", "using System;\nnamespace Acme { namespace Inner { class A {} } }\n", "Acme,Inner"},
		{"csharp", "class A {}\n", ""},
	}
	for _, c := range cases {
		for name, facts := range map[string][]Fact{"tree": factsOf(t, c.lang, c.src), "tokens": tokenFacts(c.lang, c.src)} {
			if got := strings.Join(packageOf(facts), ","); got != c.want {
				t.Errorf("%s %s %q: package facts %q, want %q", c.lang, name, c.src, got, c.want)
			}
		}
	}
	// Other languages declare no package.
	for _, lang := range []string{"python", "javascript"} {
		if p := packageOf(tokenFacts(lang, "import os\npackage = 1\n")); len(p) != 0 {
			t.Errorf("%s: %v", lang, p)
		}
	}
}

func TestPackageFactDoesNotChangeMatching(t *testing.T) {
	res := scanSource(t, "java", lines("package a.b;", "import java.security.MessageDigest;", "class A { void f() throws Exception { MessageDigest.getInstance(\"MD5\"); } }"))
	if got := brief(res); len(got) != 1 {
		t.Errorf("findings: %v", got)
	}
}

func describe(lang, file, src string, wrappers ...string) codescan.FileInfo {
	d := NewDetector(nil, lang).(*detector)
	return d.Describe(&codescan.File{Path: file, Language: lang, Content: []byte(src)}, wrappers)
}

func calls(info codescan.FileInfo) string {
	var out []string
	for _, c := range info.WrapperCalls {
		out = append(out, c.Path)
	}
	return strings.Join(out, ",")
}

func TestDescribePackageByLanguage(t *testing.T) {
	cases := []struct{ lang, file, src, want string }{
		{"java", "src/A.java", "package com.example.crypto;\nclass A {}\n", "com.example.crypto"},
		{"csharp", "A.cs", "namespace Acme.Crypto { class A {} }\n", "Acme.Crypto"},
		{"python", "src/acme/crypto/kit.py", "x = 1\n", "acme.crypto.kit"},
		{"python", "acme/crypto/__init__.py", "x = 1\n", "acme.crypto"},
		{"python", "tool.py", "x = 1\n", "tool"},
		{"javascript", "src/crypto/kit.js", "x = 1\n", "src/crypto/kit.js"},
		{"typescript", "lib/a.ts", "x = 1\n", "lib/a.ts"},
	}
	for _, c := range cases {
		if got := describe(c.lang, c.file, c.src).Package; got != c.want {
			t.Errorf("%s %s: package %q, want %q", c.lang, c.file, got, c.want)
		}
	}
}

func TestDescribeImports(t *testing.T) {
	info := describe("java", "A.java", "import java.util.List;\nimport com.example.crypto.*;\nimport java.util.List;\nclass A {}\n")
	if got := strings.Join(info.Imports, ","); got != "java.util.List,com.example.crypto" {
		t.Errorf("imports: %s", got)
	}
	info = describe("javascript", "a.js", "import kit from './kit';\nconst k2 = require('./kit2');\n")
	if got := strings.Join(info.Imports, ","); got != "./kit,./kit2" {
		t.Errorf("js imports: %s", got)
	}
}

func TestDescribeWrapperCalls(t *testing.T) {
	cases := []struct {
		lang, file, src, wrapper, want string
	}{
		{"java", "A.java", "import com.example.crypto.Kit;\nclass A { void f() { Kit.seal(); other.seal(); } }\n", "com.example.crypto", "com.example.crypto.Kit.seal"},
		// A sibling package with a longer name is not the wrapper.
		{"java", "A.java", "import com.example.cryptography.Kit;\nclass A { void f() { Kit.seal(); } }\n", "com.example.crypto", ""},
		{"python", "a.py", "from acme.crypto import kit\nkit.seal()\nkit2.seal()\n", "acme.crypto", "acme.crypto.kit.seal"},
		{"python", "a.py", "from acme import cryptography\ncryptography.seal()\n", "acme.crypto", ""},
		{"javascript", "src/a.js", "import * as kit from './crypto/kit';\nkit.seal();\n", "src/crypto", "src/crypto/kit.seal"},
		{"javascript", "src/app/a.js", "import * as kit from '../crypto/kit';\nkit.seal();\n", "src/crypto", "src/crypto/kit.seal"},
		{"javascript", "src/a.js", "import * as kit from './crypto2/kit';\nkit.seal();\n", "src/crypto", ""},
		{"typescript", "a.ts", "import { seal } from '@acme/cryptokit';\nseal();\n", "@acme/cryptokit", "@acme/cryptokit.seal"},
		{"csharp", "A.cs", "using Acme.Crypto;\nclass A { object F() { return Kit.Seal(); } }\n", "Acme.Crypto", "Acme.Crypto.Kit.Seal"},
	}
	for _, c := range cases {
		info := describe(c.lang, c.file, c.src, c.wrapper)
		if got := calls(info); got != c.want {
			t.Errorf("%s %q: wrapper calls %q, want %q", c.lang, c.src, got, c.want)
		}
	}
	info := describe("java", "A.java", "import com.example.crypto.Kit;\nclass A {\n  void f() {\n    Kit.seal();\n  }\n}\n", "com.example.crypto")
	if len(info.WrapperCalls) != 1 || info.WrapperCalls[0].Line != 4 {
		t.Errorf("line: %+v", info.WrapperCalls)
	}
}
