-- W38-05 follow-up (PostgreSQL): when every cloud resource a discovered,
-- unmanaged certificate was found in has been deleted at the source, and no
-- endpoint serves it, the row is retired: kept as a record, but no longer
-- counted as an active certificate. Nullable; a row found again clears it.
-- Rollback pair: 000415_certificate_removed_at_source.down.sql

BEGIN;

ALTER TABLE certificates ADD COLUMN IF NOT EXISTS removed_at_source TEXT;

COMMIT;
