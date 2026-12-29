-- Rollback pair of 000415 (SQLite).

ALTER TABLE certificates DROP COLUMN removed_at_source;
