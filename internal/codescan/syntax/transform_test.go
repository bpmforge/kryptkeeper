// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package syntax

import "testing"

func TestParseTransform(t *testing.T) {
	s := func(v string) Arg { return Arg{Kind: KindString, Text: v} }
	id := func(v string) Arg { return Arg{Kind: KindIdent, Text: v} }
	cases := []struct {
		name, kind string
		arg        Arg
		want       algInfo
		ok         bool
	}{
		{"jca full", "jca", s("AES/ECB/PKCS5Padding"), algInfo{Algorithm: "AES", Mode: "ECB"}, true},
		{"jca bare block", "jca", s("AES"), algInfo{Algorithm: "AES", DefaultMode: "ECB"}, true},
		{"jca bare rsa", "jca", s("RSA"), algInfo{Algorithm: "RSA"}, true},
		{"jca rsa ecb", "jca", s("RSA/ECB/OAEPPadding"), algInfo{Algorithm: "RSA", Mode: "ECB"}, true},
		{"jca desede", "jca", s("DESede/CBC/PKCS5Padding"), algInfo{Algorithm: "3DES", Mode: "CBC"}, true},
		{"jca sha1", "jca", s("SHA1"), algInfo{Algorithm: "SHA-1"}, true},
		{"jca SHA", "jca", s("SHA"), algInfo{Algorithm: "SHA-1"}, true},
		{"jca sha-256", "jca", s("SHA-256"), algInfo{Algorithm: "SHA-256"}, true},
		{"jca signature", "jca", s("SHA1withRSA"), algInfo{Algorithm: "SHA1withRSA"}, true},
		{"jca arcfour", "jca", s("ARCFOUR"), algInfo{Algorithm: "RC4"}, true},
		{"jca aes bits", "jca", s("AES_128/GCM/NoPadding"), algInfo{Algorithm: "AES", Mode: "GCM", Bits: 128}, true},
		{"jca variable", "jca", id("alg"), algInfo{}, false},
		{"jca empty", "jca", s(""), algInfo{}, false},
		{"openssl aes ecb", "openssl", s("aes-128-ecb"), algInfo{Algorithm: "AES", Mode: "ECB", Bits: 128}, true},
		{"openssl aes gcm", "openssl", s("AES-256-GCM"), algInfo{Algorithm: "AES", Mode: "GCM", Bits: 256}, true},
		{"openssl aes128", "openssl", s("aes128"), algInfo{Algorithm: "AES", Bits: 128}, true},
		{"openssl 3des", "openssl", s("des-ede3-cbc"), algInfo{Algorithm: "3DES", Mode: "CBC"}, true},
		{"openssl 3des ecb", "openssl", s("des-ede3"), algInfo{Algorithm: "3DES", Mode: "ECB"}, true},
		{"openssl des3", "openssl", s("des3"), algInfo{Algorithm: "3DES", Mode: "CBC"}, true},
		{"openssl des", "openssl", s("des"), algInfo{Algorithm: "DES", Mode: "CBC"}, true},
		{"openssl des ecb", "openssl", s("des-ecb"), algInfo{Algorithm: "DES", Mode: "ECB"}, true},
		{"openssl bf", "openssl", s("bf-cbc"), algInfo{Algorithm: "Blowfish", Mode: "CBC"}, true},
		{"openssl rc4", "openssl", s("rc4"), algInfo{Algorithm: "RC4"}, true},
		{"openssl md5", "openssl", s("MD5"), algInfo{Algorithm: "MD5"}, true},
		{"openssl sha1", "openssl", s("sha1"), algInfo{Algorithm: "SHA-1"}, true},
		{"openssl sha256", "openssl", s("sha256"), algInfo{Algorithm: "SHA-256"}, true},
		{"openssl sha-512", "openssl", s("sha-512"), algInfo{Algorithm: "SHA-512"}, true},
		{"openssl sha3", "openssl", s("sha3-256"), algInfo{Algorithm: "SHA3-256"}, true},
		{"openssl other", "openssl", s("camellia-128-cbc"), algInfo{Algorithm: "CAMELLIA", Mode: "CBC", Bits: 128}, true},
		{"openssl chacha", "openssl", s("chacha20-poly1305"), algInfo{Algorithm: "CHACHA20"}, true},
		{"dotnet enum", "dotnet", id("HashAlgorithmName.MD5"), algInfo{Algorithm: "MD5"}, true},
		{"dotnet sha1", "dotnet", id("HashAlgorithmName.SHA1"), algInfo{Algorithm: "SHA-1"}, true},
		{"dotnet string", "dotnet", s("SHA256"), algInfo{Algorithm: "SHA-256"}, true},
		{"dotnet qualified string", "dotnet", s("System.Security.Cryptography.TripleDES"), algInfo{Algorithm: "3DES"}, true},
		{"dotnet unknown", "dotnet", s("Whirlpool"), algInfo{Algorithm: "Whirlpool"}, true},
		{"dotnet int", "dotnet", Arg{Kind: KindInt, Text: "1"}, algInfo{}, false},
		{"python mode", "python_mode", id("AES.MODE_ECB"), algInfo{Mode: "ECB"}, true},
		{"python mode not a mode", "python_mode", id("AES.block_size"), algInfo{}, false},
		{"unknown transform", "klingon", s("x"), algInfo{}, false},
	}
	for _, c := range cases {
		got, ok := parseTransform(c.kind, c.arg)
		if ok != c.ok || got != c.want {
			t.Errorf("%s: got %+v ok=%v, want %+v ok=%v", c.name, got, ok, c.want, c.ok)
		}
	}
}

func TestUnescapeAndIntArg(t *testing.T) {
	if unescape(`a\tb\\c\"d\n\0`) != "a\tb\\c\"d\n\x00" || unescape("plain") != "plain" || unescape(`x\`) != `x\` {
		t.Error("unescape")
	}
	for in, want := range map[string]string{"1024": "1024", "0x10": "16", "1_000L": "1000", "0b101": "5", "010": "8", "0o17": "15"} {
		if got := intArg(in); got.Kind != KindInt || got.Text != want {
			t.Errorf("intArg(%q) = %+v, want %s", in, got, want)
		}
	}
	if intArg("3.14").Kind != KindOther || intArg("99999999999999999999").Kind != KindOther {
		t.Error("a non-integer or overflowing number is not an int")
	}
}
