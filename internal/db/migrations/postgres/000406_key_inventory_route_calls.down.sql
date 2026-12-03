-- Rollback pair of 000406 (PostgreSQL). The counters are bookkeeping for the 2.0 upgrade readiness report.

BEGIN;

DROP TABLE IF EXISTS key_inventory_route_calls;

COMMIT;
