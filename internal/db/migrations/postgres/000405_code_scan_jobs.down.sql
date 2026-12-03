-- Rollback pair of 000405 (PostgreSQL). Job history is bookkeeping; findings live in the crypto
-- inventory.

BEGIN;

DROP TABLE IF EXISTS code_scan_jobs;

COMMIT;
