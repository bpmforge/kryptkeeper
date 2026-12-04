-- Rollback pair of 000408 (SQLite). Acting returns to off everywhere; the audit log keeps the record of who
-- enabled what. DROP COLUMN needs SQLite 3.35 or later.

BEGIN;

DROP TABLE IF EXISTS action_tenant_settings;
ALTER TABLE crypto_sources DROP COLUMN act_credential_ref;
ALTER TABLE crypto_sources DROP COLUMN act_enabled;

COMMIT;
