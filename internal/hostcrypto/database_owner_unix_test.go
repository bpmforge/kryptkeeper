// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package hostcrypto

import (
	"os"
	"path/filepath"
	"testing"
)

func TestKeyFileOwnerAndModeFromDisk(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "keyfile")
	if err := os.WriteFile(key, []byte("LEAKMARK-key-body"), 0o600); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(key)
	owner, group := ownerGroup(fi)
	if owner == "" || group == "" {
		t.Fatalf("owner %q group %q", owner, group)
	}
	in := DatabaseInput{FS: os.DirFS("/")}
	d := Database{KeyFilePath: key}
	in.statKey(&d)
	if d.KeyFileMode != "0600" || d.KeyFileOwner != owner {
		t.Fatalf("%+v", d)
	}
	if ownerG, _ := ownerGroup(stubInfo{}); ownerG != "" {
		t.Fatal("owner from a non-stat FileInfo")
	}
}

type stubInfo struct{ os.FileInfo }

func (stubInfo) Sys() any { return nil }
