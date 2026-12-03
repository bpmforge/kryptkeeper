// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package agentdiscovery

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"kryptkeeper/internal/hostcrypto"
)

// bitlockerRunner answers the one BitLocker command and records it.
type bitlockerRunner struct {
	out  string
	err  error
	ran  [][]string
	name string
}

func (b *bitlockerRunner) Run(_ context.Context, command string, args ...string) (string, error) {
	b.ran = append(b.ran, append([]string{command}, args...))
	return b.out, b.err
}

func fixtureBL(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "hostcrypto", "testdata", "bitlocker", name+".txt"))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestReadAgentlessWinStorage(t *testing.T) {
	r := &bitlockerRunner{out: fixtureBL(t, "decrypted")}
	rep := ReadAgentlessWinStorage(context.Background(), r)
	if err := rep.Validate(); err != nil {
		t.Fatal(err)
	}
	if rep.Status != hostcrypto.StatusOK || len(rep.Volumes) != 2 || rep.CollectedAt == "" {
		t.Fatalf("%+v", rep)
	}
	if len(r.ran) != 1 || r.ran[0][0] != "powershell" || r.ran[0][2] != "-EncodedCommand" ||
		r.ran[0][3] != powerShellEncode(hostcrypto.BitLockerScript) {
		t.Fatalf("ran %v", r.ran)
	}
}

func TestReadAgentlessWinStorageDeniedAndFailures(t *testing.T) {
	rep := ReadAgentlessWinStorage(context.Background(), &bitlockerRunner{out: fixtureBL(t, "access-denied")})
	if rep.Status != hostcrypto.StatusPartial || !strings.Contains(rep.Detail, "needs an administrator or the BitLocker namespace grant") || !strings.Contains(rep.Detail, "WINRM_ENABLEMENT.md") || len(rep.Volumes) != 0 {
		t.Fatalf("denied: %+v", rep)
	}
	rep = ReadAgentlessWinStorage(context.Background(), &bitlockerRunner{out: fixtureBL(t, "no-namespace")})
	if rep.Status != hostcrypto.StatusUnsupported {
		t.Fatalf("no namespace: %+v", rep)
	}
	rep = ReadAgentlessWinStorage(context.Background(), &bitlockerRunner{err: errors.New("dial tcp 10.0.0.5: refused")})
	if rep.Status != hostcrypto.StatusFailed || strings.Contains(rep.Detail, "10.0.0.5") || rep.Validate() != nil {
		t.Fatalf("transport: %+v", rep)
	}
	rep = ReadAgentlessWinStorage(context.Background(), &bitlockerRunner{out: "not the framing"})
	if rep.Status != hostcrypto.StatusFailed || rep.Validate() != nil {
		t.Fatalf("garbage: %+v", rep)
	}
}

// The fixture server answers every command with the transcript; the cert
// pass ignores it and the storage pass parses it, through the real WS-Man path.
func TestWinRMScanAttachesStorage(t *testing.T) {
	f := newWSManFixture(t, fixtureBL(t, "encrypting-42"))
	res := f.scanner().Scan(context.Background())
	if res.Storage == nil || res.Storage.Status != hostcrypto.StatusOK || len(res.Storage.Volumes) != 1 {
		t.Fatalf("storage: %+v", res.Storage)
	}
	if err := res.Storage.Validate(); err != nil {
		t.Fatal(err)
	}
	if p := res.Storage.Volumes[0].Layers[0].ConversionPercent; p == nil || *p != 42 {
		t.Fatalf("percent %v", p)
	}
}

func TestWinStorageSourceUsesOnlyAllowedMethods(t *testing.T) {
	files, _ := filepath.Glob("winrm_storage*.go")
	re := regexp.MustCompile(`\b(?:GetKeyProtectorNumericalPassword|GetKeyProtectorExternalKey|GetKeyPackage|GetExternalKeyFromFile|GetExternalKeyFileName|Get-BitLockerVolume|ProtectKeyWith\w*|UnlockWith\w*|SaveExternalKeyToFile|BackupRecoveryInformationToActiveDirectory)\b`)
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, _ := os.ReadFile(f)
		if m := re.Find(b); m != nil {
			t.Errorf("%s uses %s", f, m)
		}
	}
	if len(files) < 2 {
		t.Fatalf("found %v", files)
	}
}
