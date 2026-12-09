-- Rollback pair of 000409 (PostgreSQL). Versions beyond the one in outbound_credentials.envelope are dropped;
-- the store keeps that envelope in step with the current version on every switch, so the target still resolves.

BEGIN;

DROP TABLE IF EXISTS stepdown_verifications;
DROP TABLE IF EXISTS rotation_policies;
DROP TABLE IF EXISTS credential_versions;

COMMIT;
