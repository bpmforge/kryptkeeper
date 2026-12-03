-- Purpose: W44-09 (D-362, D-364, D-365) (PostgreSQL): the tenant crypto policy gains the four
-- host encryption minimums the W44 findings judge against. crypto_assets.encryption has no CHECK,
-- so the new values host_fde and native need no schema change; this file is all-additive.
--   disk_min_argon2_mib          Argon2 memory floor of a LUKS2 key slot, MiB
--   keystore_min_mac_iterations  PKCS#12 MAC iteration floor
--   vault_keyring_max_age_days   age past which an unrotated Vault keyring is stale
--   secret_require_expiry        raise secret.no_expiry for secrets with no expiry
-- Depends on: 000392
-- Rollback pair: 000401_host_encryption_kinds.down.sql

BEGIN;

ALTER TABLE crypto_policies ADD COLUMN IF NOT EXISTS disk_min_argon2_mib INTEGER NOT NULL DEFAULT 64;
ALTER TABLE crypto_policies ADD COLUMN IF NOT EXISTS keystore_min_mac_iterations INTEGER NOT NULL DEFAULT 2048;
ALTER TABLE crypto_policies ADD COLUMN IF NOT EXISTS vault_keyring_max_age_days INTEGER NOT NULL DEFAULT 365;
ALTER TABLE crypto_policies ADD COLUMN IF NOT EXISTS secret_require_expiry BOOLEAN NOT NULL DEFAULT FALSE;

COMMIT;
