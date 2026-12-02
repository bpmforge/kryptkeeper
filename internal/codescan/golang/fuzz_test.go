// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package golang

import (
	"context"
	"testing"

	"kryptkeeper/internal/codescan"
	"kryptkeeper/internal/codescan/rules"
)

func FuzzGoDetector(f *testing.F) {
	rs, err := rules.Load()
	if err != nil {
		f.Fatal(err)
	}
	f.Add("package p\nimport \"crypto/md5\"\nfunc f() { md5.New() }\n")
	f.Add("package p\nimport (\n\t\"crypto/tls\"\n\t. \"crypto/rsa\"\n)\nconst a = 1<<62 * 4\nvar c = &tls.Config{MinVersion: a, InsecureSkipVerify: true}\nfunc g() { GenerateKey(nil, a) }\n")
	f.Add("package p\nimport \"crypto/aes\"\nfunc f(in []byte) { b, _ := aes.NewCipher([]byte{1,2}); for { b.Encrypt(in, in) } }\n")
	f.Fuzz(func(t *testing.T, src string) {
		_, _ = New().Detect(context.Background(), &codescan.File{Path: "x.go", Language: "go", Content: []byte(src)}, rs)
	})
}
