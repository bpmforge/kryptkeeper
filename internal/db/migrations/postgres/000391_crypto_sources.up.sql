-- W41-03 (D-339) (PostgreSQL): tenant-bound, read-only cloud sources for the crypto inventory.
-- credential_ref points into the outbound credential store; no secret is ever a column. Times are
-- fixed-width UTC text.
-- Rollback pair: 000391_crypto_sources.down.sql

BEGIN;

CREATE TABLE IF NOT EXISTS crypto_sources (
    id               TEXT PRIMARY KEY,
    tenant           TEXT NOT NULL DEFAULT '',
    provider         TEXT NOT NULL CHECK (provider IN ('aws', 'azure', 'gcp')),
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

COMMIT;
