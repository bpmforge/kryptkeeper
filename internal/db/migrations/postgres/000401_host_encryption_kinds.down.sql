-- Rollback pair of 000401 (PostgreSQL).

BEGIN;

ALTER TABLE crypto_policies DROP COLUMN IF EXISTS secret_require_expiry;
ALTER TABLE crypto_policies DROP COLUMN IF EXISTS vault_keyring_max_age_days;
ALTER TABLE crypto_policies DROP COLUMN IF EXISTS keystore_min_mac_iterations;
ALTER TABLE crypto_policies DROP COLUMN IF EXISTS disk_min_argon2_mib;

COMMIT;
