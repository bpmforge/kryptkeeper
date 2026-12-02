-- Rollback pair of 000399 (PostgreSQL).

DROP INDEX IF EXISTS idx_privilege_plans_tenant_created;
DROP TABLE IF EXISTS privilege_plans;
