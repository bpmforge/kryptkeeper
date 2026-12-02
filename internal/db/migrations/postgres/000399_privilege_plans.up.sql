-- W43-13 (D-356): immutable privilege plan snapshots. The snapshot is the
-- canonical JSON of the plan and sha256 is its hex digest, re-checked on every
-- read. Status is always 'draft' in 1.5. No secret or envelope is stored here.
-- Rollback pair: 000399_privilege_plans.down.sql

CREATE TABLE IF NOT EXISTS privilege_plans (
    id            TEXT PRIMARY KEY,
    tenant        TEXT NOT NULL DEFAULT 'default',
    created_by    TEXT NOT NULL,
    created_at    TEXT NOT NULL,
    plan_version  INTEGER NOT NULL,
    snapshot_json TEXT NOT NULL,
    sha256        TEXT NOT NULL,
    status        TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft'))
);
CREATE INDEX IF NOT EXISTS idx_privilege_plans_tenant_created ON privilege_plans(tenant, created_at);
