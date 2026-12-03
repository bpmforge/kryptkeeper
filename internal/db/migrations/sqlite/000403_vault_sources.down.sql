-- Rollback pair of 000403 (SQLite). Vault sources and what they collected go first: the narrower
-- CHECK cannot hold them. Relations of a removed asset go with it.

DELETE FROM crypto_asset_relations WHERE source_id IN (SELECT id FROM crypto_sources WHERE provider = 'vault');
DELETE FROM crypto_assets WHERE source_id IN (SELECT id FROM crypto_sources WHERE provider = 'vault');
DELETE FROM crypto_sources WHERE provider = 'vault';

PRAGMA foreign_keys=OFF;

BEGIN;

CREATE TABLE crypto_sources_old (
    id               TEXT PRIMARY KEY,
    tenant           TEXT NOT NULL DEFAULT '',
    provider         TEXT NOT NULL CHECK (provider IN ('aws', 'azure', 'gcp', 'repository', 'host')),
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

INSERT INTO crypto_sources_old
    (id, tenant, provider, name, scope, credential_ref, cloud_identity, endpoint_url, schedule_minutes, enabled,
     last_run_at, last_status, last_error_class, facts, created_at, updated_at)
SELECT
     id, tenant, provider, name, scope, credential_ref, cloud_identity, endpoint_url, schedule_minutes, enabled,
     last_run_at, last_status, last_error_class, facts, created_at, updated_at
FROM crypto_sources;

DROP TABLE crypto_sources;

ALTER TABLE crypto_sources_old RENAME TO crypto_sources;

COMMIT;

PRAGMA foreign_keys=ON;
