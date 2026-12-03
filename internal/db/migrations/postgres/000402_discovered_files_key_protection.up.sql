-- Purpose: W44-09 (D-360) (PostgreSQL): how a private key file or keystore is protected, read from
-- its PEM header lines or its keystore algorithm identifiers only (never key bytes).
--   key_protection         none | pem_legacy | pkcs8 | openssh | der_or_other | unreadable | ''
--   key_protection_detail  DEK-Info cipher name of a pem_legacy key, never its IV
--   keystore_protection    JSON: format, bag algorithms, MAC algorithm and iterations, default password
-- Depends on: 000342
-- Rollback pair: 000402_discovered_files_key_protection.down.sql

BEGIN;

ALTER TABLE discovered_files ADD COLUMN IF NOT EXISTS key_protection TEXT NOT NULL DEFAULT '';
ALTER TABLE discovered_files ADD COLUMN IF NOT EXISTS key_protection_detail TEXT NOT NULL DEFAULT '';
ALTER TABLE discovered_files ADD COLUMN IF NOT EXISTS keystore_protection TEXT NOT NULL DEFAULT '{}';

COMMIT;
