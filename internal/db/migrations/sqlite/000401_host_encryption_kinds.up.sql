-- Purpose: W44-09 (D-362, D-364, D-365) (SQLite). See the PostgreSQL file for the meaning of each
-- column. crypto_assets.encryption has no CHECK, so host_fde and native need no schema change.
-- Depends on: 000392
-- Rollback pair: 000401_host_encryption_kinds.down.sql

ALTER TABLE crypto_policies ADD COLUMN disk_min_argon2_mib INTEGER NOT NULL DEFAULT 64;
ALTER TABLE crypto_policies ADD COLUMN keystore_min_mac_iterations INTEGER NOT NULL DEFAULT 2048;
ALTER TABLE crypto_policies ADD COLUMN vault_keyring_max_age_days INTEGER NOT NULL DEFAULT 365;
ALTER TABLE crypto_policies ADD COLUMN secret_require_expiry INTEGER NOT NULL DEFAULT 0;
