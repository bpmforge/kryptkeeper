// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package cryptopolicy

import (
	"testing"
	"time"
)

func TestDiskCipherWeakness(t *testing.T) {
	on := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		name     string
		profile  Profile
		cipher   string
		bits     int
		wantWeak bool
	}{
		{"luks xts 512 nist", Default(), "aes-xts-plain64", 256, false},
		{"luks xts 256 nist is AES-128", Default(), "aes-xts-plain64", 128, false},
		{"luks xts 256 cnsa is AES-128", Profile{ProfileCNSA20}, "aes-xts-plain64", 128, true},
		{"luks xts 512 cnsa", Profile{ProfileCNSA20}, "aes-xts-plain64", 256, false},
		{"luks1 cbc essiv", Default(), "aes-cbc-essiv:sha256", 256, true},
		{"bitlocker cbc 128", Default(), "aes-cbc-128", 128, true},
		{"bitlocker cbc diffuser", Default(), "aes-cbc-256-diffuser", 256, true},
		{"bitlocker xts 128", Default(), "xts-aes-128", 128, false},
		{"bitlocker xts 256 cnsa", Profile{ProfileCNSA20}, "xts-aes-256", 256, false},
		{"unknown", Profile{ProfileCNSA20}, "unknown", 0, false},
		{"hardware", Default(), "hardware", 0, false},
		{"empty", Default(), "", 128, false},
		{"no strength", Profile{ProfileCNSA20}, "aes-xts-plain64", 0, false},
	}
	for _, c := range cases {
		if got := c.profile.DiskCipherWeakness(c.cipher, c.bits, on) != ""; got != c.wantWeak {
			t.Errorf("%s: weak=%v want %v", c.name, got, c.wantWeak)
		}
	}
}

func TestArgon2BelowFloor(t *testing.T) {
	for _, c := range []struct {
		kib, floor int
		want       bool
	}{{65536, 64, false}, {65535, 64, true}, {1048576, 64, false}, {4096, 0, false}, {-1, 64, false}} {
		if got := Argon2BelowFloor(c.kib, c.floor); got != c.want {
			t.Errorf("%d KiB vs %d MiB: %v", c.kib, c.floor, got)
		}
	}
}

func TestTPMOnlyUnlock(t *testing.T) {
	for _, c := range []struct {
		unlock []string
		want   bool
	}{
		{[]string{"tpm"}, true},
		{[]string{"tpm", "recovery_key"}, true},
		{[]string{"recovery_key", "tpm"}, true},
		{[]string{"tpm", "passphrase"}, false},
		{[]string{"tpm", "tpm_pin"}, false},
		{[]string{"tpm_pin", "recovery_key"}, false},
		{[]string{"tpm", "tpm_startup_key"}, false},
		{[]string{"tpm", "fido2"}, false},
		{[]string{"recovery_key"}, false},
		{nil, false},
	} {
		if got := TPMOnlyUnlock(c.unlock); got != c.want {
			t.Errorf("%v: %v", c.unlock, got)
		}
	}
}

func TestModeGrantsGroupOrOtherRead(t *testing.T) {
	for _, c := range []struct {
		mode string
		want bool
	}{
		{"0600", false}, {"600", false}, {"0640", true}, {"0604", true}, {"0644", true}, {"0400", false}, {"0660", true},
		{"0620", false}, {"-rw-------", false}, {"-rw-r-----", true}, {"-rw----r--", true}, {"-rw--w--w-", false},
		{"", false}, {"abcd", false}, {"0689", false}, {"9999", false},
	} {
		if got := ModeGrantsGroupOrOtherRead(c.mode); got != c.want {
			t.Errorf("%q: %v", c.mode, got)
		}
	}
}

func TestHostEncryptionDefaults(t *testing.T) {
	d := DefaultSettings()
	if d.DiskMinArgon2MiB != 64 || d.KeystoreMinMACIterations != 2048 || d.VaultKeyringMaxAgeDays != 365 || d.SecretRequireExpiry {
		t.Errorf("%+v", d)
	}
}
