-- Purpose: W43-11 (D-355) (PostgreSQL): accepted-risk exceptions can be filed against one
-- automation account, so finding_exceptions.target_type admits 'credential'
-- (target_id is outbound_credentials.id).
-- Depends on: 000392
-- Rollback pair: 000400_finding_target_credential.down.sql

BEGIN;

ALTER TABLE finding_exceptions DROP CONSTRAINT IF EXISTS finding_exceptions_target_type_check;
ALTER TABLE finding_exceptions ADD CONSTRAINT finding_exceptions_target_type_check
    CHECK (target_type IN ('certificate', 'ca', 'target_file', 'crypto_asset', 'credential'));

COMMIT;
