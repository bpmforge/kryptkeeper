-- Rollback pair of 000402 (SQLite).

ALTER TABLE discovered_files DROP COLUMN keystore_protection;
ALTER TABLE discovered_files DROP COLUMN key_protection_detail;
ALTER TABLE discovered_files DROP COLUMN key_protection;
