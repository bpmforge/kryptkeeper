// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package cryptoinventory

import (
	"testing"

	"kryptkeeper/internal/cryptopolicy"
)

func TestHostEncryptionPolicyRoundTrip(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *Store) {
		got, err := s.Policy(t.Context(), "acme")
		if err != nil || got.DiskMinArgon2MiB != 64 || got.KeystoreMinMACIterations != 2048 || got.VaultKeyringMaxAgeDays != 365 || got.SecretRequireExpiry {
			t.Fatalf("defaults: %+v %v", got, err)
		}
		next := cryptopolicy.DefaultSettings()
		next.DiskMinArgon2MiB, next.KeystoreMinMACIterations, next.VaultKeyringMaxAgeDays, next.SecretRequireExpiry = 128, 10000, 90, true
		if err := s.SetPolicy(t.Context(), "acme", next, "admin", now); err != nil {
			t.Fatal(err)
		}
		if got, err = s.Policy(t.Context(), "acme"); err != nil || got != next {
			t.Fatalf("stored: %+v %v", got, err)
		}
		if other, _ := s.Policy(t.Context(), "globex"); other != cryptopolicy.DefaultSettings() {
			t.Fatalf("another tenant changed: %+v", other)
		}
		// A client that predates the fields leaves the numbers zero: defaults, not a refusal.
		old := next
		old.DiskMinArgon2MiB, old.KeystoreMinMACIterations, old.VaultKeyringMaxAgeDays = 0, 0, 0
		if err := s.SetPolicy(t.Context(), "acme", old, "admin", now); err != nil {
			t.Fatal(err)
		}
		if got, _ = s.Policy(t.Context(), "acme"); got.DiskMinArgon2MiB != 64 || got.KeystoreMinMACIterations != 2048 || got.VaultKeyringMaxAgeDays != 365 {
			t.Fatalf("zero values: %+v", got)
		}
	})
}

func TestValidateHostEncryptionBounds(t *testing.T) {
	for name, mut := range map[string]func(*cryptopolicy.Settings){
		"argon2 too small":     func(p *cryptopolicy.Settings) { p.DiskMinArgon2MiB = 7 },
		"argon2 too large":     func(p *cryptopolicy.Settings) { p.DiskMinArgon2MiB = 8193 },
		"argon2 negative":      func(p *cryptopolicy.Settings) { p.DiskMinArgon2MiB = -1 },
		"mac iterations small": func(p *cryptopolicy.Settings) { p.KeystoreMinMACIterations = 99 },
		"mac iterations large": func(p *cryptopolicy.Settings) { p.KeystoreMinMACIterations = 10000001 },
		"keyring age small":    func(p *cryptopolicy.Settings) { p.VaultKeyringMaxAgeDays = 29 },
		"keyring age large":    func(p *cryptopolicy.Settings) { p.VaultKeyringMaxAgeDays = 3651 },
	} {
		p := cryptopolicy.DefaultSettings()
		mut(&p)
		if err := ValidateSettings(p); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	for name, mut := range map[string]func(*cryptopolicy.Settings){
		"argon2 low edge":  func(p *cryptopolicy.Settings) { p.DiskMinArgon2MiB = 8 },
		"argon2 high edge": func(p *cryptopolicy.Settings) { p.DiskMinArgon2MiB = 8192 },
		"mac low edge":     func(p *cryptopolicy.Settings) { p.KeystoreMinMACIterations = 100 },
		"mac high edge":    func(p *cryptopolicy.Settings) { p.KeystoreMinMACIterations = 10000000 },
		"keyring edges":    func(p *cryptopolicy.Settings) { p.VaultKeyringMaxAgeDays = 3650 },
		"require expiry":   func(p *cryptopolicy.Settings) { p.SecretRequireExpiry = true },
	} {
		p := cryptopolicy.DefaultSettings()
		mut(&p)
		if err := ValidateSettings(p); err != nil {
			t.Errorf("%s refused: %v", name, err)
		}
	}
}
