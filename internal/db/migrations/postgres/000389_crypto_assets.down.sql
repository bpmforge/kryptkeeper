-- Rollback pair of 000389 (PostgreSQL).

BEGIN;

DROP TABLE IF EXISTS crypto_assets;

COMMIT;
