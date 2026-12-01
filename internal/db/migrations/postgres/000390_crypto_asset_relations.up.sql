-- W41-01 (D-337) (PostgreSQL): which key protects or wraps what. Certificates join by id from their
-- own tables.
-- Rollback pair: 000390_crypto_asset_relations.down.sql

BEGIN;

CREATE TABLE IF NOT EXISTS crypto_asset_relations (
    tenant        TEXT NOT NULL DEFAULT '',
    from_type     TEXT NOT NULL,
    from_id       TEXT NOT NULL,
    relation      TEXT NOT NULL CHECK (relation IN ('protects', 'wraps', 'stored_in', 'used_by')),
    to_type       TEXT NOT NULL,
    to_id         TEXT NOT NULL,
    source_id     TEXT NOT NULL,
    first_seen_at TEXT NOT NULL,
    last_seen_at  TEXT NOT NULL,
    PRIMARY KEY (tenant, from_type, from_id, relation, to_type, to_id)
);

CREATE INDEX IF NOT EXISTS idx_crypto_asset_relations_to ON crypto_asset_relations (tenant, to_type, to_id);
CREATE INDEX IF NOT EXISTS idx_crypto_asset_relations_source ON crypto_asset_relations (tenant, source_id);

COMMIT;
