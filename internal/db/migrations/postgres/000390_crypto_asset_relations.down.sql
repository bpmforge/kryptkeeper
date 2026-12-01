-- Rollback pair of 000390 (PostgreSQL).

BEGIN;

DROP TABLE IF EXISTS crypto_asset_relations;

COMMIT;
