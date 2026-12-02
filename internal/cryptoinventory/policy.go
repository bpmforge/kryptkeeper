// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package cryptoinventory

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"kryptkeeper/internal/cryptopolicy"
)

const policySchema = `
CREATE TABLE IF NOT EXISTS crypto_policies (
    tenant                       TEXT PRIMARY KEY,
    profile                      TEXT NOT NULL DEFAULT 'nist-2030' CHECK (profile IN ('nist-2030', 'cnsa-2.0')),
    require_customer_managed_keys BOOLEAN NOT NULL DEFAULT FALSE,
    max_rotation_days            INTEGER NOT NULL DEFAULT 365,
    secret_max_age_days          INTEGER NOT NULL DEFAULT 365,
    import_expiry_window_days    INTEGER NOT NULL DEFAULT 30,
    min_kdf_iterations           INTEGER NOT NULL DEFAULT 600000,
    min_tls_version              TEXT NOT NULL DEFAULT '1.2',
    bt_min_le_key_bytes          INTEGER NOT NULL DEFAULT 16,
    bt_require_sc_only           BOOLEAN NOT NULL DEFAULT FALSE,
    bt_stale_bond_days           INTEGER NOT NULL DEFAULT 365,
    account_secret_max_age_days  INTEGER NOT NULL DEFAULT 365,
    account_unused_days          INTEGER NOT NULL DEFAULT 90,
    updated_by                   TEXT NOT NULL DEFAULT '',
    updated_at                   TEXT NOT NULL
);`

// withBluetoothDefaults fills the Bluetooth settings a client that predates
// them leaves at zero, so a policy update from an older client keeps the defaults.
func withBluetoothDefaults(p cryptopolicy.Settings) cryptopolicy.Settings {
	d := cryptopolicy.DefaultSettings()
	if p.BTMinLEKeyBytes == 0 {
		p.BTMinLEKeyBytes = d.BTMinLEKeyBytes
	}
	if p.BTStaleBondDays == 0 {
		p.BTStaleBondDays = d.BTStaleBondDays
	}
	if p.AccountSecretMaxAgeDays == 0 {
		p.AccountSecretMaxAgeDays = d.AccountSecretMaxAgeDays
	}
	if p.AccountUnusedDays == 0 {
		p.AccountUnusedDays = d.AccountUnusedDays
	}
	return p
}

// ValidateSettings refuses a policy the findings cannot honour.
func ValidateSettings(p cryptopolicy.Settings) error {
	if _, ok := cryptopolicy.ProfileByName(p.Profile); !ok || p.Profile == "" {
		return fmt.Errorf("profile must be %s or %s", cryptopolicy.ProfileNIST2030, cryptopolicy.ProfileCNSA20)
	}
	for _, f := range []struct {
		name     string
		v        int
		min, max int
	}{
		{"max_rotation_days", p.MaxRotationDays, 30, 3650},
		{"secret_max_age_days", p.SecretMaxAgeDays, 7, 3650},
		{"import_expiry_window_days", p.ImportExpiryWindowDays, 1, 365},
		{"bt_min_le_key_bytes", p.BTMinLEKeyBytes, 7, 16},
		{"bt_stale_bond_days", p.BTStaleBondDays, 30, 3650},
		{"account_secret_max_age_days", p.AccountSecretMaxAgeDays, 30, 3650},
		{"account_unused_days", p.AccountUnusedDays, 7, 3650},
	} {
		if f.v < f.min || f.v > f.max {
			return fmt.Errorf("%s must be between %d and %d", f.name, f.min, f.max)
		}
	}
	return nil
}

// Policy returns a tenant's settings, or the defaults when it set none.
func (s *Store) Policy(ctx context.Context, tenant string) (cryptopolicy.Settings, error) {
	p := cryptopolicy.DefaultSettings()
	err := s.db.QueryRowContext(ctx, s.q(`SELECT profile, require_customer_managed_keys, max_rotation_days, secret_max_age_days,
		import_expiry_window_days, bt_min_le_key_bytes, bt_require_sc_only, bt_stale_bond_days,
		account_secret_max_age_days, account_unused_days
		FROM crypto_policies WHERE tenant = ?`), tenant).
		Scan(&p.Profile, &p.RequireCustomerManagedKeys, &p.MaxRotationDays, &p.SecretMaxAgeDays, &p.ImportExpiryWindowDays,
			&p.BTMinLEKeyBytes, &p.BTRequireSCOnly, &p.BTStaleBondDays, &p.AccountSecretMaxAgeDays, &p.AccountUnusedDays)
	if errors.Is(err, sql.ErrNoRows) {
		return cryptopolicy.DefaultSettings(), nil
	}
	return p, err
}

// SetPolicy replaces a tenant's settings.
func (s *Store) SetPolicy(ctx context.Context, tenant string, p cryptopolicy.Settings, by string, now time.Time) error {
	p = withBluetoothDefaults(p)
	if err := ValidateSettings(p); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, s.q(`INSERT INTO crypto_policies (tenant, profile, require_customer_managed_keys,
		max_rotation_days, secret_max_age_days, import_expiry_window_days, bt_min_le_key_bytes, bt_require_sc_only, bt_stale_bond_days,
		account_secret_max_age_days, account_unused_days, updated_by, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT (tenant) DO UPDATE SET profile = excluded.profile,
		require_customer_managed_keys = excluded.require_customer_managed_keys, max_rotation_days = excluded.max_rotation_days,
		secret_max_age_days = excluded.secret_max_age_days, import_expiry_window_days = excluded.import_expiry_window_days,
		bt_min_le_key_bytes = excluded.bt_min_le_key_bytes, bt_require_sc_only = excluded.bt_require_sc_only,
		bt_stale_bond_days = excluded.bt_stale_bond_days,
		account_secret_max_age_days = excluded.account_secret_max_age_days, account_unused_days = excluded.account_unused_days, updated_by = excluded.updated_by, updated_at = excluded.updated_at`),
		tenant, p.Profile, p.RequireCustomerManagedKeys, p.MaxRotationDays, p.SecretMaxAgeDays, p.ImportExpiryWindowDays,
		p.BTMinLEKeyBytes, p.BTRequireSCOnly, p.BTStaleBondDays, p.AccountSecretMaxAgeDays, p.AccountUnusedDays, by, now.UTC().Format(time.RFC3339))
	return err
}
