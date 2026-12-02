-- W42-11 (D-323) (PostgreSQL): the tenant's crypto policy gains the two minimums a code scan judges
-- against: PBKDF2 iterations (OWASP Password Storage Cheat Sheet) and the lowest TLS version.
-- Depends on: 000392
-- Rollback pair: 000395_crypto_policy_code.down.sql

BEGIN;

ALTER TABLE crypto_policies ADD COLUMN IF NOT EXISTS min_kdf_iterations INTEGER NOT NULL DEFAULT 600000;
ALTER TABLE crypto_policies ADD COLUMN IF NOT EXISTS min_tls_version TEXT NOT NULL DEFAULT '1.2';

COMMIT;
