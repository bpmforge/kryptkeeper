// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"
)

// W43-13 (D-356): privilege plan snapshots. A snapshot is the canonical JSON of
// a PrivilegePlan plus its SHA-256, re-checked on every read. The store has no
// update or delete method: a new run is a new snapshot, and 2.0 executes an
// approved one. Status is always "draft" in 1.5.

// ErrPlanIntegrity is returned when a stored snapshot no longer matches its hash.
var ErrPlanIntegrity = errors.New("plan integrity check failed")

// ErrPlanNotFound is returned for an unknown snapshot id.
var ErrPlanNotFound = errors.New("privilege plan not found")

// PrivilegePlanRecord is a stored snapshot. Plan is set by Get only.
type PrivilegePlanRecord struct {
	ID          string         `json:"id"`
	Tenant      string         `json:"tenant"`
	CreatedBy   string         `json:"created_by"`
	CreatedAt   string         `json:"created_at"`
	PlanVersion int            `json:"plan_version"`
	SHA256      string         `json:"sha256"`
	Status      string         `json:"status"`
	Summary     *PlanSummary   `json:"summary,omitempty"`
	Plan        *PrivilegePlan `json:"plan,omitempty"`
}

// PrivilegePlanStore persists snapshots.
type PrivilegePlanStore struct {
	db       *sql.DB
	postgres bool
	now      func() time.Time
}

// NewPrivilegePlanStore wraps db. The table is normally made by migration
// 000399; EnsureSchema makes the same table for a database that predates it.
func NewPrivilegePlanStore(db *sql.DB, postgres bool) *PrivilegePlanStore {
	return &PrivilegePlanStore{db: db, postgres: postgres, now: time.Now}
}

// EnsureSchema creates the table and index if they are missing.
func (s *PrivilegePlanStore) EnsureSchema(ctx context.Context) error {
	for _, q := range []string{
		`CREATE TABLE IF NOT EXISTS privilege_plans (
    id TEXT PRIMARY KEY, tenant TEXT NOT NULL DEFAULT 'default', created_by TEXT NOT NULL, created_at TEXT NOT NULL,
    plan_version INTEGER NOT NULL, snapshot_json TEXT NOT NULL, sha256 TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft')))`,
		`CREATE INDEX IF NOT EXISTS idx_privilege_plans_tenant_created ON privilege_plans(tenant, created_at)`,
	} {
		if _, err := s.db.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	return nil
}

func planDigest(snapshot []byte) string {
	sum := sha256.Sum256(snapshot)
	return hex.EncodeToString(sum[:])
}

// Create stores plan as a new draft snapshot. Marshalling a struct whose lists
// are sorted is deterministic, so the stored bytes are the canonical form.
func (s *PrivilegePlanStore) Create(ctx context.Context, tenant, createdBy string, plan PrivilegePlan) (PrivilegePlanRecord, error) {
	tenant = normalizeTenant(tenant)
	snapshot, err := json.Marshal(plan)
	if err != nil {
		return PrivilegePlanRecord{}, err
	}
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return PrivilegePlanRecord{}, err
	}
	rec := PrivilegePlanRecord{
		ID: "plan-" + hex.EncodeToString(buf), Tenant: tenant, CreatedBy: createdBy,
		CreatedAt: s.now().UTC().Format(time.RFC3339Nano), PlanVersion: plan.PlanVersion,
		SHA256: planDigest(snapshot), Status: "draft", Summary: &plan.Summary,
	}
	_, err = s.db.ExecContext(ctx, dialectQuery(s.postgres, `INSERT INTO privilege_plans
 (id, tenant, created_by, created_at, plan_version, snapshot_json, sha256, status) VALUES (?, ?, ?, ?, ?, ?, ?, 'draft')`),
		rec.ID, rec.Tenant, rec.CreatedBy, rec.CreatedAt, rec.PlanVersion, string(snapshot), rec.SHA256)
	if err != nil {
		return PrivilegePlanRecord{}, err
	}
	return rec, nil
}

// Get returns one snapshot after re-hashing it. A mismatch is ErrPlanIntegrity.
func (s *PrivilegePlanStore) Get(ctx context.Context, id string) (PrivilegePlanRecord, error) {
	var rec PrivilegePlanRecord
	var snapshot string
	err := s.db.QueryRowContext(ctx, dialectQuery(s.postgres, `SELECT id, tenant, created_by, created_at, plan_version, snapshot_json, sha256, status
 FROM privilege_plans WHERE id = ?`), id).Scan(&rec.ID, &rec.Tenant, &rec.CreatedBy, &rec.CreatedAt, &rec.PlanVersion, &snapshot, &rec.SHA256, &rec.Status)
	if errors.Is(err, sql.ErrNoRows) {
		return PrivilegePlanRecord{}, ErrPlanNotFound
	}
	if err != nil {
		return PrivilegePlanRecord{}, err
	}
	if subtle.ConstantTimeCompare([]byte(planDigest([]byte(snapshot))), []byte(rec.SHA256)) != 1 {
		return PrivilegePlanRecord{}, ErrPlanIntegrity
	}
	var plan PrivilegePlan
	if err := json.Unmarshal([]byte(snapshot), &plan); err != nil {
		return PrivilegePlanRecord{}, ErrPlanIntegrity
	}
	rec.Plan, rec.Summary = &plan, &plan.Summary
	return rec, nil
}

// List returns a tenant's snapshots, newest first, without the plan body. The
// summary is read from the snapshot text, which the hash covers on Get.
func (s *PrivilegePlanStore) List(ctx context.Context, tenant string) ([]PrivilegePlanRecord, error) {
	tenant = normalizeTenant(tenant)
	rows, err := s.db.QueryContext(ctx, dialectQuery(s.postgres, `SELECT id, tenant, created_by, created_at, plan_version, sha256, status, snapshot_json
 FROM privilege_plans WHERE tenant = ? ORDER BY created_at DESC, id DESC`), tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PrivilegePlanRecord{}
	for rows.Next() {
		var rec PrivilegePlanRecord
		var snapshot string
		if err := rows.Scan(&rec.ID, &rec.Tenant, &rec.CreatedBy, &rec.CreatedAt, &rec.PlanVersion, &rec.SHA256, &rec.Status, &snapshot); err != nil {
			return nil, err
		}
		var p struct {
			Summary PlanSummary `json:"summary"`
		}
		if json.Unmarshal([]byte(snapshot), &p) == nil {
			rec.Summary = &p.Summary
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}
