-- Rollback pair of 000395 (PostgreSQL).

ALTER TABLE crypto_policies DROP COLUMN IF EXISTS min_tls_version;
ALTER TABLE crypto_policies DROP COLUMN IF EXISTS min_kdf_iterations;
