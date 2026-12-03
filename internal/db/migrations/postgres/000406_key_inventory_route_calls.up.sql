-- W45-12 (D-375) (PostgreSQL): one counter row per API key and UTC day for calls to the deprecated
-- GET /api/v1/inventory/keys route. A count, not a request log: no path, address, agent or time of day.
-- Rows older than 90 days are pruned by the store. Day is fixed-width UTC text (YYYY-MM-DD).
-- Rollback pair: 000406_key_inventory_route_calls.down.sql

BEGIN;

CREATE TABLE IF NOT EXISTS key_inventory_route_calls (
    tenant     TEXT NOT NULL DEFAULT '',
    api_key_id TEXT NOT NULL,
    day        TEXT NOT NULL,
    calls      BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant, api_key_id, day)
);

CREATE INDEX IF NOT EXISTS idx_key_inventory_route_calls_day ON key_inventory_route_calls (day);

COMMIT;
