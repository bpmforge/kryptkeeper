-- Rollback pair of 000401 (SQLite).

ALTER TABLE crypto_policies DROP COLUMN secret_require_expiry;
ALTER TABLE crypto_policies DROP COLUMN vault_keyring_max_age_days;
ALTER TABLE crypto_policies DROP COLUMN keystore_min_mac_iterations;
ALTER TABLE crypto_policies DROP COLUMN disk_min_argon2_mib;
