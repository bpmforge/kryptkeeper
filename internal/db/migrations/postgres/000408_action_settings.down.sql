-- Rollback pair of 000408 (PostgreSQL). Acting returns to off everywhere; the audit log keeps the record of
-- who enabled what.

BEGIN;

DROP TABLE IF EXISTS action_tenant_settings;
ALTER TABLE crypto_sources DROP COLUMN IF EXISTS act_credential_ref;
ALTER TABLE crypto_sources DROP COLUMN IF EXISTS act_enabled;

COMMIT;
