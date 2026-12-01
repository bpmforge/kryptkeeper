-- Rollback pair of 000392 (PostgreSQL). Exceptions on crypto assets go first: the narrower CHECK
-- cannot hold them. Their tenant stamps and lifecycle events are removed too.

BEGIN;

DELETE FROM finding_exception_tenants WHERE exception_id IN (SELECT id FROM finding_exceptions WHERE target_type = 'crypto_asset');
DELETE FROM finding_exception_events WHERE exception_id IN (SELECT id FROM finding_exceptions WHERE target_type = 'crypto_asset');
DELETE FROM finding_exceptions WHERE target_type = 'crypto_asset';
ALTER TABLE finding_exceptions DROP CONSTRAINT IF EXISTS finding_exceptions_target_type_check;
ALTER TABLE finding_exceptions ADD CONSTRAINT finding_exceptions_target_type_check
    CHECK (target_type IN ('certificate', 'ca', 'target_file'));

DROP TABLE IF EXISTS crypto_policies;

COMMIT;
