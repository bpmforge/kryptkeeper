// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package stepdown

import (
	"context"
	"database/sql"
	"time"
)

// Marks records which step-down runs a real renewal or deployment has proven.
// It is the only source of "verified": a rotation's or any other result stored
// on the narrow credential says nothing about it. Observer.RecordOutcome is the
// only writer.
type Marks interface {
	MarkVerified(ctx context.Context, tenant string, hs HostState, at time.Time) error
	Verified(ctx context.Context, tenant string, hs HostState) (bool, error)
}

// MarkStore keeps the marks in stepdown_verifications (migration 000409).
type MarkStore struct {
	db       *sql.DB
	postgres bool
}

// NewMarkStore returns the store over db.
func NewMarkStore(db *sql.DB, postgres bool) *MarkStore {
	return &MarkStore{db: db, postgres: postgres}
}

// MarkVerified records hs's run as proven. A second call changes nothing.
func (s *MarkStore) MarkVerified(ctx context.Context, tenant string, hs HostState, at time.Time) error {
	q := `INSERT INTO stepdown_verifications (tenant, run_id, target_id, narrow_ref, verified_at) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (tenant, run_id) DO NOTHING`
	if s.postgres {
		q = `INSERT INTO stepdown_verifications (tenant, run_id, target_id, narrow_ref, verified_at) VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (tenant, run_id) DO NOTHING`
	}
	_, err := s.db.ExecContext(ctx, q, tenant, hs.RunID, hs.TargetID, hs.NarrowRef, at.UTC().Format(time.RFC3339))
	return err
}

// Verified reports whether hs's run has a mark.
func (s *MarkStore) Verified(ctx context.Context, tenant string, hs HostState) (bool, error) {
	q := `SELECT COUNT(*) FROM stepdown_verifications WHERE tenant = ? AND run_id = ? AND target_id = ? AND narrow_ref = ?`
	if s.postgres {
		q = `SELECT COUNT(*) FROM stepdown_verifications WHERE tenant = $1 AND run_id = $2 AND target_id = $3 AND narrow_ref = $4`
	}
	var n int
	err := s.db.QueryRowContext(ctx, q, tenant, hs.RunID, hs.TargetID, hs.NarrowRef).Scan(&n)
	return n > 0, err
}
