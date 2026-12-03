// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package syntax

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"kryptkeeper/internal/codescan"
	"kryptkeeper/internal/codescan/config"
)

const tsxMD5 = "import { createHash } from 'node:crypto';\n" +
	"export function Badge({ id }: { id: string }) {\n" +
	"  const h = createHash('md5').update(id).digest('hex');\n" +
	"  return <div className=\"badge\">{h}</div>;\n}\n"

func scanTSX(t *testing.T, name, src string) *codescan.Result {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := codescan.Run(context.Background(), codescan.Options{
		Root: dir, Config: config.Default(), Detectors: []codescan.Detector{NewDetector(testEngine, "typescript")}, ScannerVersion: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestTSXParsesWithItsOwnGrammar(t *testing.T) {
	if tr := treeOf(t, "tsx", tsxMD5); tr.HasError {
		t.Error("the tsx grammar must parse JSX without errors")
	}
	if tr := treeOf(t, "typescript", tsxMD5); !tr.HasError {
		t.Error("the typescript grammar is expected to choke on JSX; the test would prove nothing otherwise")
	}
}

func TestTSXFileIsNotDegraded(t *testing.T) {
	res := scanTSX(t, "Badge.tsx", tsxMD5)
	if len(res.Summary.Degraded) != 0 || res.Summary.Partial {
		t.Fatalf("a .tsx file must parse, not fall back: %+v", res.Summary)
	}
	if len(res.Findings) != 1 || res.Findings[0].Confidence == "medium" {
		t.Fatalf("findings: %+v", res.Findings)
	}
}

func TestTSXAngleCastStaysTypeScriptOnly(t *testing.T) {
	const cast = "import { createHash } from 'node:crypto';\nconst h = (<any>createHash)('md5');\n"
	if res := scanTSX(t, "a.ts", cast); len(res.Summary.Degraded) != 0 {
		t.Errorf(".ts keeps the typescript grammar: %+v", res.Summary)
	}
}
