// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"slices"
	"strings"
	"testing"
)

func ruleWith(pattern string) map[string]string {
	return map[string]string{"a.yaml": "ruleset_version: \"1\"\nrules:\n" +
		"  - {id: KK0001, code: code.x, languages: [go], severity: high, confidence: high, title: t, message: m, patterns: [" + pattern + "]}\n"}
}

func TestPatternValidation(t *testing.T) {
	bad := map[string]string{
		"no matcher":        `{algorithm: MD5}`,
		"two matchers":      `{call: crypto/md5.New, import: crypto/md5}`,
		"negative arg":      `{call: crypto/rsa.GenerateKey, bits_arg: -1}`,
		"int_arg no below":  `{call: crypto/rsa.GenerateKey, int_arg: 1}`,
		"below no int_arg":  `{call: crypto/rsa.GenerateKey, below: 5}`,
		"bad assign_to":     `{call: math/rand.Read, assign_to: "("}`,
		"equals on call":    `{call: crypto/md5.New, equals: "true"}`,
		"short field":       `{field: crypto/tls.InsecureSkipVerify}`,
		"unknown key":       `{call: crypto/md5.New, bogus: 1}`,
		"in on call":        `{call: crypto/md5.New, in: [a]}`,
		"bits_arg a string": `{call: crypto/rsa.GenerateKey, bits_arg: x}`,
		"new and call":      `{new: a.B, call: a.b}`,
		"method no hash":    `{method: a.B.init}`,
		"method no name":    `{method: "a.B#"}`,
		"kwarg no parens":   `{kwarg: requests.get}`,
		"kwarg no name":     `{kwarg: "requests.get()"}`,
		"kwarg star name":   `{kwarg: "requests.get(v*)"}`,
		"unknown transform": `{call: a.b, algorithm_arg: 0, transform: rot13}`,
		"transform no arg":  `{call: a.b, transform: jca}`,
		"arg_name no arg":   `{call: a.b, arg_name: key}`,
		"arg_name two args": `{call: a.b, arg_name: key, bits_arg: 1, literal_arg: 0}`,
		"except no equals":  `{call: a.b, except: usedforsecurity}`,
		"except on const":   `{const: a.B, except: "x=y"}`,
		"in on kwarg":       `{kwarg: "a.b(c)", in: [x]}`,
		"equals on new":     `{new: a.B, equals: x}`,
	}
	for name, p := range bad {
		if _, err := LoadFS(fsOf(ruleWith(p))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestPatternAccepted(t *testing.T) {
	good := map[string]string{
		"import":       `{import: crypto/des}`,
		"call":         `{call: crypto/rsa.GenerateKey, algorithm: RSA, bits_arg: 1}`,
		"field":        `{field: crypto/tls.Config.InsecureSkipVerify, equals: "true"}`,
		"in":           `{field: crypto/tls.Config.MinVersion, in: [crypto/tls.VersionTLS10, "0x0301"]}`,
		"const":        `{const: crypto/x509.SHA1WithRSA, algorithm: SHA-1}`,
		"literal":      `{literal: aes_sbox}`,
		"below":        `{call: crypto/pbkdf2.Key, int_arg: 3, below: 600000}`,
		"assign":       `{call: math/rand.Read, assign_to: "(?i)(key|iv)"}`,
		"zero":         `{call: crypto/rsa.GenerateKey, bits_arg: 0, literal_arg: 0, algorithm_arg: 0}`,
		"new":          `{new: javax.crypto.spec.IvParameterSpec, literal_arg: 0}`,
		"method":       `{method: "java.security.KeyPairGenerator#initialize", bits_arg: 0}`,
		"kwarg":        `{kwarg: "requests.*(verify)", equals: "False"}`,
		"kwarg method": `{kwarg: "requests.Session#*(verify)", equals: "False"}`,
		"object":       `{object_key: rejectUnauthorized, equals: "false"}`,
		"transform":    `{call: a.b, transform: openssl, algorithm_arg: 0, algorithm: MD5, mode: ECB}`,
		"arg_name":     `{call: a.b, int_arg: 3, arg_name: iterations, below: 10}`,
		"except":       `{call: hashlib.md5, except: "usedforsecurity=False"}`,
	}
	for name, p := range good {
		if _, err := LoadFS(fsOf(ruleWith(p))); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestPatternFields(t *testing.T) {
	s, err := LoadFS(fsOf(ruleWith(`{call: math/rand.Read, assign_to: "(?i)key", bits_arg: 1, mode: CBC, curve: P-224}`)))
	if err != nil {
		t.Fatal(err)
	}
	p := &s.Rules[0].Patterns[0]
	if p.Kind() != "call" || p.BitsArg == nil || *p.BitsArg != 1 || p.Mode != "CBC" || p.Curve != "P-224" {
		t.Errorf("pattern: %+v", p)
	}
	if !p.AssignMatches("sessionKey") || p.AssignMatches("name") {
		t.Error("assign_to not applied")
	}
	var empty Pattern
	if !empty.AssignMatches("anything") || empty.Kind() != "" {
		t.Error("an empty pattern has no kind and no assign filter")
	}
	for _, k := range []struct{ p, kind string }{
		{`{import: a}`, "import"}, {`{field: a.B.c}`, "field"}, {`{const: a.B}`, "const"}, {`{literal: x}`, "literal"},
	} {
		s, err := LoadFS(fsOf(ruleWith(k.p)))
		if err != nil || s.Rules[0].Patterns[0].Kind() != k.kind {
			t.Errorf("%s: %v", k.p, err)
		}
	}
}

func TestPatternErrorNamesRule(t *testing.T) {
	_, err := LoadFS(fsOf(ruleWith(`{algorithm: MD5}`)))
	if err == nil || !strings.Contains(err.Error(), "KK0001") {
		t.Errorf("error should name the rule: %v", err)
	}
}

func TestNewPatternKinds(t *testing.T) {
	for _, k := range []struct{ p, kind string }{
		{`{new: a.B}`, "new"}, {`{method: "a.B#c"}`, "method"}, {`{kwarg: "a.b(c)"}`, "kwarg"}, {`{object_key: k}`, "object_key"},
	} {
		s, err := LoadFS(fsOf(ruleWith(k.p)))
		if err != nil || s.Rules[0].Patterns[0].Kind() != k.kind {
			t.Errorf("%s: %v", k.p, err)
		}
	}
	s, err := LoadFS(fsOf(ruleWith(`{method: "a.B#init*", bits_arg: 0}`)))
	if err != nil {
		t.Fatal(err)
	}
	p := &s.Rules[0].Patterns[0]
	if typ, m := p.MethodParts(); typ != "a.B" || m != "init*" {
		t.Errorf("method parts: %q %q", typ, m)
	}
	s, err = LoadFS(fsOf(ruleWith(`{kwarg: "requests.Session#*(verify)", equals: "False"}`)))
	if err != nil {
		t.Fatal(err)
	}
	if call, name := s.Rules[0].Patterns[0].KwargParts(); call != "requests.Session#*" || name != "verify" {
		t.Errorf("kwarg parts: %q %q", call, name)
	}
	s, err = LoadFS(fsOf(ruleWith(`{call: hashlib.md5, except: "usedforsecurity=False"}`)))
	if err != nil {
		t.Fatal(err)
	}
	if n, v := s.Rules[0].Patterns[0].ExceptParts(); n != "usedforsecurity" || v != "False" {
		t.Errorf("except parts: %q %q", n, v)
	}
}

func TestEmbeddedLanguageRulesLoad(t *testing.T) {
	s, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	count := map[string]int{}
	for i := range s.Rules {
		r := &s.Rules[i]
		for _, l := range []string{"java", "python"} {
			if slices.Contains(r.Languages, l) {
				count[l]++
				if r.GuidanceFor(l) == "" || len(r.References) == 0 || len(r.Patterns) == 0 {
					t.Errorf("%s: needs %s guidance, references and patterns", r.ID, l)
				}
				lo, hi := "KK0200", "KK0249"
				if l == "python" {
					lo, hi = "KK0250", "KK0299"
				}
				if r.ID < lo || r.ID > hi {
					t.Errorf("%s is outside the %s range %s-%s", r.ID, l, lo, hi)
				}
			}
		}
	}
	if count["java"] < 12 || count["python"] < 12 {
		t.Errorf("rule counts: %v", count)
	}
}

// assign_to names secret material by whole identifier words: a substring of an
// unrelated word, or a name that holds an index or a length, is not one.
func TestAssignToMatchesWholeWords(t *testing.T) {
	s, err := LoadFS(fsOf(ruleWith(`{call: math/rand.Read, assign_to: "(?i)(keys?|ivs?|nonces?|salts?|tokens?|secrets?)"}`)))
	if err != nil {
		t.Fatal(err)
	}
	p := &s.Rules[0].Patterns[0]
	for _, ok := range []string{"key", "sessionKey", "iv_bytes", "IV", "IVSpec", "nonce", "salts", "api_token", "SECRET", "privkey", "aeskey", "sessiontoken", "clientsecret"} {
		if !p.AssignMatches(ok) {
			t.Errorf("%q should be secret material", ok)
		}
	}
	for _, no := range []string{"seed", "alterNonceIdx", "keystore", "native", "positive", "monkey", "keyLen", "nonceSize", "tokenCount", "name", "hotkey", "archive"} {
		if p.AssignMatches(no) {
			t.Errorf("%q should not be secret material", no)
		}
	}
}
