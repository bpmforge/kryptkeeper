// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"kryptkeeper/internal/codescan/cli"
)

func TestScanCodeMatchesSharedCommand(t *testing.T) {
	tree := t.TempDir()
	src := "package main\n\nimport \"crypto/md5\"\n\nvar _ = md5.Sum(nil)\n"
	if err := os.WriteFile(filepath.Join(tree, "a.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	args := []string{"code", tree, "--format", "json,sarif", "--fail-on", "medium"}

	viaHub := t.TempDir()
	var out, errw bytes.Buffer
	if code := runScan(append(append([]string{}, args...), "--output-dir", viaHub), &out, &errw); code != 1 {
		t.Fatalf("runScan exit %d: %s", code, errw.String())
	}
	direct := t.TempDir()
	if code := cli.Main(context.Background(), append(append([]string{}, args...), "--output-dir", direct), &out, &errw, version); code != 1 {
		t.Fatalf("cli.Main exit %d: %s", code, errw.String())
	}
	for _, name := range []string{"kryptkeeper-scan.json", "kryptkeeper-scan.sarif"} {
		a, _ := os.ReadFile(filepath.Join(viaHub, name))
		b, _ := os.ReadFile(filepath.Join(direct, name))
		if len(a) == 0 || !bytes.Equal(a, b) {
			t.Fatalf("%s differs between kryptkeeper scan code and the shared command", name)
		}
	}
}

func TestScanRequiresCodeSubcommand(t *testing.T) {
	var out, errw bytes.Buffer
	if code := runScan([]string{"bogus"}, &out, &errw); code != 2 {
		t.Fatalf("exit %d", code)
	}
}
