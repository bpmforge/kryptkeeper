// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const discoveryScript = "../../docs/ops/windows/Enable-KryptkeeperDiscovery.ps1"

// The script cannot run here, so these checks keep it parseable and keep the
// properties the design promises: one account, no dynamic evaluation, no
// wider group grant by default.
func TestDiscoveryScriptStatic(t *testing.T) {
	raw, err := os.ReadFile(discoveryScript)
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	for _, r := range src {
		if r > 127 {
			t.Fatalf("non-ASCII character %q: Windows PowerShell 5.1 reads a BOM-less file as ANSI", r)
		}
	}
	lower := strings.ToLower(src)
	for _, bad := range []string{"invoke-expression", "iex ", "iex(", "-encodedcommand", "add-localgroupmember -group 'administrators'", "s-1-5-32-544", "s-1-1-0", "allowunencrypted"} {
		if strings.Contains(lower, bad) {
			t.Fatalf("script contains %q", bad)
		}
	}
	for _, want := range []string{"[switch]$Undo", "[switch]$SkipBitLocker", "[switch]$RootSddlForGroup", "SupportsShouldProcess", "RawSecurityDescriptor", "Test-Elevated", "DomainRole", "0x23", "S-1-5-32-580"} {
		if !strings.Contains(src, want) {
			t.Fatalf("script lacks %q", want)
		}
	}
}

func TestDiscoveryScriptParses(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not installed")
	}
	// -Command appends trailing arguments to the command text, so $args is empty;
	// the script path goes in through the environment instead.
	abs, err := filepath.Abs(discoveryScript)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(pwsh, "-NoProfile", "-Command",
		`$e=$null;$t=$null;[void][System.Management.Automation.Language.Parser]::ParseFile($env:KK_SCRIPT,[ref]$t,[ref]$e);if($e.Count){$e|%{$_.Message};exit 1}`)
	cmd.Env = append(os.Environ(), "KK_SCRIPT="+abs)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("parse errors: %s", out)
	}
}
