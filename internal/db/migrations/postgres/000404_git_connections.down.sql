-- Rollback pair of 000404 (PostgreSQL). Connections and their repository links hold only configuration
-- and bookkeeping; the repositories' crypto_sources rows and findings are untouched.

BEGIN;

DROP TABLE IF EXISTS git_connection_repos;
DROP TABLE IF EXISTS git_connections;

COMMIT;
