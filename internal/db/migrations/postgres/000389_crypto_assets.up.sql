-- W41-01 (D-337) (PostgreSQL): stored keys, secrets and protected resources. Metadata only: no column
-- holds key bytes, secret values or a key policy document. Times are fixed-width UTC text.
-- Rollback pair: 000389_crypto_assets.down.sql

BEGIN;

CREATE TABLE IF NOT EXISTS crypto_assets (
    id               TEXT PRIMARY KEY,
    tenant           TEXT NOT NULL DEFAULT '',
    kind             TEXT NOT NULL CHECK (kind IN ('key', 'secret', 'protected_resource')),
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

CREATE INDEX IF NOT EXISTS idx_crypto_assets_source ON crypto_assets (tenant, source_id, currently_active);
CREATE INDEX IF NOT EXISTS idx_crypto_assets_kind ON crypto_assets (tenant, kind, currently_active);

COMMIT;
