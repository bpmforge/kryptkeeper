// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReferenceMatchesCommittedFile(t *testing.T) {
	rs, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	want := Reference(rs)
	got, err := os.ReadFile(filepath.Join("..", "..", "..", filepath.FromSlash(ReferencePath)))
	if err != nil {
		t.Fatalf("%v: run go run scripts/codescan/gen-rule-reference.go", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s is out of date with the embedded rules: run go run scripts/codescan/gen-rule-reference.go", ReferencePath)
	}
}

func TestReferenceListsEveryRuleOnce(t *testing.T) {
	rs, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	out := string(Reference(rs))
	for _, r := range rs.Rules {
		if n := strings.Count(out, "### "+r.ID+" "); n != 1 {
			t.Errorf("%s has %d guidance sections, want 1", r.ID, n)
		}
	}
	if !strings.Contains(out, "Rule set version `"+rs.RulesetVersion+"`") {
		t.Error("rule set version missing")
	}
}

func TestReferenceEscapesTableCells(t *testing.T) {
	if got := cell("a | b\n c"); got != `a \| b c` {
		t.Errorf("cell = %q", got)
	}
}
