-- Rollback pair of 000407 (PostgreSQL). Run history is bookkeeping; the approval queue and the audit
-- log keep the record of what was approved.

BEGIN;

DROP TABLE IF EXISTS action_runs;

COMMIT;
