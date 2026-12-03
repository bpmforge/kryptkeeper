-- W44-11 (D-366) (SQLite): the crypto inventory takes in HashiCorp Vault and OpenBao posture. A
-- Vault or OpenBao server is a source with provider 'vault' (endpoint_url, credential_ref and scope
-- are the existing columns). SQLite cannot alter a CHECK, so crypto_sources is rebuilt with its
-- 000391 columns and no new one: a column added here could collide with a store that self-healed it.
-- Depends on: 000397
-- Rollback pair: 000403_vault_sources.down.sql

PRAGMA foreign_keys=OFF;

BEGIN;

CREATE TABLE crypto_sources_new (
    id               TEXT PRIMARY KEY,
    tenant           TEXT NOT NULL DEFAULT '',
    provider         TEXT NOT NULL CHECK (provider IN ('aws', 'azure', 'gcp', 'repository', 'host', 'vault')),
    name             TEXT NOT NULL,
    scope            TEXT NOT NULL,
    credential_ref   TEXT NOT NULL DEFAULT '',
    cloud_identity   TEXT NOT NULL DEFAULT '',
    endpoint_url     TEXT NOT NULL DEFAULT '',
    schedule_minutes INTEGER NOT NULL DEFAULT 360,
    enabled          BOOLEAN NOT NULL DEFAULT TRUE,
    last_run_at      TEXT,
    last_status      TEXT NOT NULL DEFAULT '',
    last_error_class TEXT NOT NULL DEFAULT '',
    facts            TEXT NOT NULL DEFAULT '{}',
    created_at       TEXT NOT NULL,
    updated_at       TEXT NOT NULL,
    UNIQUE (tenant, name)
);

INSERT INTO crypto_sources_new
    (id, tenant, provider, name, scope, credential_ref, cloud_identity, endpoint_url, schedule_minutes, enabled,
     last_run_at, last_status, last_error_class, facts, created_at, updated_at)
SELECT
     id, tenant, provider, name, scope, credential_ref, cloud_identity, endpoint_url, schedule_minutes, enabled,
     last_run_at, last_status, last_error_class, facts, created_at, updated_at
FROM crypto_sources;

DROP TABLE crypto_sources;

ALTER TABLE crypto_sources_new RENAME TO crypto_sources;

COMMIT;

PRAGMA foreign_keys=ON;
