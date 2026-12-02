-- W42-11 (D-346) (PostgreSQL): the SHA-256 of a certificate's SubjectPublicKeyInfo, lower-case hex,
-- so a private key found in a repository can be matched to the certificates that carry its public
-- half. Nullable with no SQL backfill: a row fills when next written or seen with its DER at hand, and
-- a row that is still NULL is never compared.
-- Rollback pair: 000396_certificate_spki.down.sql

BEGIN;

ALTER TABLE certificates ADD COLUMN IF NOT EXISTS spki_sha256 TEXT;

CREATE INDEX IF NOT EXISTS idx_certificates_spki_sha256 ON certificates (spki_sha256);

COMMIT;
