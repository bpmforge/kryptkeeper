-- Rollback pair of 000396 (PostgreSQL).

DROP INDEX IF EXISTS idx_certificates_spki_sha256;
ALTER TABLE certificates DROP COLUMN IF EXISTS spki_sha256;
