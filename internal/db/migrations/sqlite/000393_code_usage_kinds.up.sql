-- W42-11 (D-346) (SQLite): the crypto inventory takes in code scans. A repository is a source
-- (provider 'repository', no credential, no schedule), each usage or finding in code is an asset of
-- kind 'code_usage', and a committed key that matches a certificate is linked with 'same_key_as'.
-- SQLite cannot alter a CHECK, so the three tables are rebuilt with their 000389..000391 columns and
-- indexes (as 000392 does for finding_exceptions).
-- Depends on: 000389, 000390, 000391
-- Rollback pair: 000393_code_usage_kinds.down.sql

PRAGMA foreign_keys=OFF;

BEGIN;

CREATE TABLE crypto_assets_new (
    id               TEXT PRIMARY KEY,
    tenant           TEXT NOT NULL DEFAULT '',
    kind             TEXT NOT NULL CHECK (kind IN ('key', 'secret', 'protected_resource', 'code_usage')),
    source_id        TEXT NOT NULL,
    native_id        TEXT NOT NULL,
    name             TEXT NOT NULL DEFAULT '',
    subtype          TEXT NOT NULL DEFAULT '',
    account          TEXT NOT NULL DEFAULT '',
    region           TEXT NOT NULL DEFAULT '',
    algorithm        TEXT NOT NULL DEFAULT '',
    strength_bits    INTEGER NOT NULL DEFAULT 0,
    usage            TEXT NOT NULL DEFAULT '',
    state            TEXT NOT NULL DEFAULT '',
    custody          TEXT NOT NULL DEFAULT '',
    encryption       TEXT NOT NULL DEFAULT '',
    rotation_enabled BOOLEAN,
    rotation_days    INTEGER,
    pqc_readiness    TEXT NOT NULL DEFAULT 'unknown',
    attributes       TEXT NOT NULL DEFAULT '{}',
    first_seen_at    TEXT NOT NULL,
    last_seen_at     TEXT NOT NULL,
    currently_active BOOLEAN NOT NULL DEFAULT TRUE,
    removed_at       TEXT,
    UNIQUE (tenant, source_id, kind, native_id)
);

INSERT INTO crypto_assets_new
    (id, tenant, kind, source_id, native_id, name, subtype, account, region, algorithm, strength_bits, usage, state,
     custody, encryption, rotation_enabled, rotation_days, pqc_readiness, attributes, first_seen_at, last_seen_at,
     currently_active, removed_at)
SELECT
     id, tenant, kind, source_id, native_id, name, subtype, account, region, algorithm, strength_bits, usage, state,
     custody, encryption, rotation_enabled, rotation_days, pqc_readiness, attributes, first_seen_at, last_seen_at,
     currently_active, removed_at
FROM crypto_assets;

DROP TABLE crypto_assets;

ALTER TABLE crypto_assets_new RENAME TO crypto_assets;

CREATE INDEX IF NOT EXISTS idx_crypto_assets_source ON crypto_assets (tenant, source_id, currently_active);
CREATE INDEX IF NOT EXISTS idx_crypto_assets_kind ON crypto_assets (tenant, kind, currently_active);

CREATE TABLE crypto_asset_relations_new (
    tenant        TEXT NOT NULL DEFAULT '',
    from_type     TEXT NOT NULL,
    from_id       TEXT NOT NULL,
    relation      TEXT NOT NULL CHECK (relation IN ('protects', 'wraps', 'stored_in', 'used_by', 'same_key_as')),
    to_type       TEXT NOT NULL,
    to_id         TEXT NOT NULL,
    source_id     TEXT NOT NULL,
    first_seen_at TEXT NOT NULL,
    last_seen_at  TEXT NOT NULL,
    PRIMARY KEY (tenant, from_type, from_id, relation, to_type, to_id)
);

INSERT INTO crypto_asset_relations_new
    (tenant, from_type, from_id, relation, to_type, to_id, source_id, first_seen_at, last_seen_at)
SELECT
     tenant, from_type, from_id, relation, to_type, to_id, source_id, first_seen_at, last_seen_at
FROM crypto_asset_relations;

DROP TABLE crypto_asset_relations;

ALTER TABLE crypto_asset_relations_new RENAME TO crypto_asset_relations;

CREATE INDEX IF NOT EXISTS idx_crypto_asset_relations_to ON crypto_asset_relations (tenant, to_type, to_id);
CREATE INDEX IF NOT EXISTS idx_crypto_asset_relations_source ON crypto_asset_relations (tenant, source_id);

CREATE TABLE crypto_sources_new (
    id               TEXT PRIMARY KEY,
    tenant           TEXT NOT NULL DEFAULT '',
    provider         TEXT NOT NULL CHECK (provider IN ('aws', 'azure', 'gcp', 'repository')),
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
