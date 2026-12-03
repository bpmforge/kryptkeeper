-- Rollback pair of 000402 (PostgreSQL).

BEGIN;

ALTER TABLE discovered_files DROP COLUMN IF EXISTS keystore_protection;
ALTER TABLE discovered_files DROP COLUMN IF EXISTS key_protection_detail;
ALTER TABLE discovered_files DROP COLUMN IF EXISTS key_protection;

COMMIT;
