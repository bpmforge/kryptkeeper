-- Rollback pair of 000391 (PostgreSQL).

BEGIN;

DROP TABLE IF EXISTS crypto_sources;

COMMIT;
