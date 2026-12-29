-- Rollback pair of 000415 (PostgreSQL).

ALTER TABLE certificates DROP COLUMN IF EXISTS removed_at_source;
