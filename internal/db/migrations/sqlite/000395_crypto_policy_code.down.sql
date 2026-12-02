-- Rollback pair of 000395 (SQLite).

ALTER TABLE crypto_policies DROP COLUMN min_tls_version;
ALTER TABLE crypto_policies DROP COLUMN min_kdf_iterations;
