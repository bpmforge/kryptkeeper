// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestIsHelpArg(t *testing.T) {
	for _, a := range []string{"--help", "-h", "help"} {
		if !isHelpArg([]string{"kryptkeeper", a}) {
			t.Errorf("%q should ask for help", a)
		}
	}
	for _, args := range [][]string{{"kryptkeeper"}, {"kryptkeeper", "migrate"}, {"kryptkeeper", "doctor", "--help"}} {
		if isHelpArg(args) {
			t.Errorf("%v should not be the top-level help", args)
		}
	}
}

func TestPrintHelp_Banner(t *testing.T) {
	var b bytes.Buffer
	printHelp(&b)
	out := b.String()
	if !strings.HasPrefix(out, "Kryptkeeper: crypto posture") || !strings.Contains(out, "CA and lifecycle manager at its core") {
		t.Fatalf("banner missing: %q", out)
	}
	if !strings.Contains(out, "doctor upgrade") {
		t.Fatalf("usage missing: %q", out)
	}
}
