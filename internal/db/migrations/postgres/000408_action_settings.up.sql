-- W46-03 (D-379, D-380) (PostgreSQL): acting is off by default. A source gains act_enabled (default false)
-- and act_credential_ref, a reference into the outbound credential store that must differ from
-- credential_ref (the read credential); the application refuses equal or cross-tenant references. A tenant's
-- switch is one row in action_tenant_settings; no row means off. Enabling needs an approval id (the queue
-- proposal approved by a second person). No column holds a secret.
-- Depends on: 000407
-- Rollback pair: 000408_action_settings.down.sql

BEGIN;

ALTER TABLE crypto_sources ADD COLUMN IF NOT EXISTS act_enabled BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE crypto_sources ADD COLUMN IF NOT EXISTS act_credential_ref TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS action_tenant_settings (
    tenant      TEXT PRIMARY KEY,
    enabled     BOOLEAN NOT NULL DEFAULT FALSE,
    changed_by  TEXT NOT NULL DEFAULT '',
    approval_id TEXT NOT NULL DEFAULT '',
    updated_at  TEXT NOT NULL,
    CHECK (enabled = FALSE OR approval_id <> '')
);

COMMIT;
