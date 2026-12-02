// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package btposture

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// Golden vector cross-checked outside Go:
//
//	printf '\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb' | openssl dgst -sha256 \
//	  -mac HMAC -macopt hexkey:000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
//
// gave e0beeeb0f0300009a3f55458d76d25accb07c79618cb5d8201b79f01bf7c78f9; the
// reference is its first 16 bytes.
const goldenRef = "e0beeeb0f0300009a3f55458d76d25ac"

func TestDeviceRefGolden(t *testing.T) {
	got, err := DeviceRef(testSalt, "00:11:22:33:44:55", "66:77:88:99:AA:BB")
	if err != nil {
		t.Fatal(err)
	}
	if got != goldenRef {
		t.Errorf("got %s want %s", got, goldenRef)
	}
	if lower, _ := DeviceRef(testSalt, "00:11:22:33:44:55", "66:77:88:99:aa:bb"); lower != goldenRef {
		t.Error("address case must not matter")
	}
	if again, _ := DeviceRef(testSalt, "00:11:22:33:44:55", "66:77:88:99:AA:BB"); again != got {
		t.Error("not stable across calls")
	}
}

func TestDeviceRefDependsOnSaltAndOrder(t *testing.T) {
	other := bytes.Repeat([]byte{9}, 32)
	a, _ := DeviceRef(testSalt, "00:11:22:33:44:55", "66:77:88:99:AA:BB")
	b, _ := DeviceRef(other, "00:11:22:33:44:55", "66:77:88:99:AA:BB")
	c, _ := DeviceRef(testSalt, "66:77:88:99:AA:BB", "00:11:22:33:44:55")
	if a == b || a == c {
		t.Error("salt and adapter/device order must change the reference")
	}
}

func TestDeviceRefRejectsBadInput(t *testing.T) {
	for _, c := range [][3]string{{"", "00:11:22:33:44:55", "66:77:88:99:AA:BB"}, {"x", "00:11:22:33:44", "66:77:88:99:AA:BB"}, {"x", "00:11:22:33:44:55", "zz:77:88:99:AA:BB"}} {
		salt := []byte(c[0])
		if _, err := DeviceRef(salt, c[1], c[2]); err == nil {
			t.Errorf("%v: want error", c)
		}
	}
}

func TestLoadOrCreateSalt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "bt.salt")
	s1, err := LoadOrCreateSalt(path)
	if err != nil || len(s1) != 32 {
		t.Fatalf("create: %v len %d", err, len(s1))
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
			t.Errorf("mode %v, want 0600", fi.Mode().Perm())
		}
	}
	s2, err := LoadOrCreateSalt(path)
	if err != nil || !bytes.Equal(s1, s2) {
		t.Errorf("second load differs: %v", err)
	}
	entries, _ := os.ReadDir(filepath.Dir(path))
	if len(entries) != 1 {
		t.Errorf("temp file left behind: %d entries", len(entries))
	}
}

func TestLoadOrCreateSaltRefusals(t *testing.T) {
	dir := t.TempDir()
	short := filepath.Join(dir, "short")
	os.WriteFile(short, []byte("tiny"), 0o600)
	if _, err := LoadOrCreateSalt(short); err == nil {
		t.Error("wrong size must be refused")
	}
	if runtime.GOOS == "windows" {
		return
	}
	loose := filepath.Join(dir, "loose")
	os.WriteFile(loose, bytes.Repeat([]byte{1}, 32), 0o600)
	for _, m := range []os.FileMode{0o640, 0o604, 0o644} {
		os.Chmod(loose, m)
		if _, err := LoadOrCreateSalt(loose); err == nil {
			t.Errorf("mode %v must be refused", m)
		}
	}
	link := filepath.Join(dir, "link")
	os.Symlink(loose, link)
	os.Chmod(loose, 0o600)
	if _, err := LoadOrCreateSalt(link); err == nil {
		t.Error("symlink must be refused")
	}
	if fi, _ := os.Stat(loose); fi.Mode().Perm() != 0o600 {
		t.Error("existing file must not be modified")
	}
}
