-- Rollback pair of 000396 (SQLite). The index goes first: SQLite cannot drop an indexed column.

DROP INDEX IF EXISTS idx_certificates_spki_sha256;
ALTER TABLE certificates DROP COLUMN spki_sha256;
