-- Purpose: W44-09 (D-360) (SQLite). See the PostgreSQL file for the meaning of each column.
-- Depends on: 000342
-- Rollback pair: 000402_discovered_files_key_protection.down.sql

ALTER TABLE discovered_files ADD COLUMN key_protection TEXT NOT NULL DEFAULT '';
ALTER TABLE discovered_files ADD COLUMN key_protection_detail TEXT NOT NULL DEFAULT '';
ALTER TABLE discovered_files ADD COLUMN keystore_protection TEXT NOT NULL DEFAULT '{}';
