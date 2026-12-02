// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kryptkeeper/internal/codescan/cli"
)

func TestRunMatchesSharedCommand(t *testing.T) {
	tree := t.TempDir()
	src := "package main\n\nimport \"crypto/md5\"\n\nvar _ = md5.Sum(nil)\n"
	if err := os.WriteFile(filepath.Join(tree, "a.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	args := []string{"code", tree, "--format", "json,sarif", "--fail-on", "medium"}
	one, two := t.TempDir(), t.TempDir()
	var out, errw bytes.Buffer
	if code := run(context.Background(), append(append([]string{}, args...), "--output-dir", one), &out, &errw); code != 1 {
		t.Fatalf("run exit %d: %s", code, errw.String())
	}
	if code := cli.Main(context.Background(), append(append([]string{}, args...), "--output-dir", two), &out, &errw, version); code != 1 {
		t.Fatalf("cli.Main exit %d", code)
	}
	for _, name := range []string{"kryptkeeper-scan.json", "kryptkeeper-scan.sarif"} {
		a, _ := os.ReadFile(filepath.Join(one, name))
		b, _ := os.ReadFile(filepath.Join(two, name))
		if len(a) == 0 || !bytes.Equal(a, b) {
			t.Fatalf("%s differs", name)
		}
	}
}

func TestVersionFlag(t *testing.T) {
	var out, errw bytes.Buffer
	if code := run(context.Background(), []string{"--version"}, &out, &errw); code != 0 || !strings.HasPrefix(out.String(), "kryptkeeper-scan ") {
		t.Fatalf("code=%d out=%q", code, out.String())
	}
}
