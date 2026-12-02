// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

//go:build ignore

// Command gen-rule-reference writes docs/ops/CODE_SCANNING_RULES.md from the
// embedded scanner rules. Run it from the repository root after changing a
// rule: go run scripts/codescan/gen-rule-reference.go
package main

import (
	"fmt"
	"os"

	"kryptkeeper/internal/codescan/rules"
)

func main() {
	rs, err := rules.Load()
	if err != nil {
		fmt.Fprintln(os.Stderr, "gen-rule-reference:", err)
		os.Exit(1)
	}
	if err := os.WriteFile(rules.ReferencePath, rules.Reference(rs), 0o644); err != nil { //nolint:gosec // a committed docs file
		fmt.Fprintln(os.Stderr, "gen-rule-reference:", err)
		os.Exit(1)
	}
}
