// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package cryptoact

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// RunRef names one run without loading it; the runner polls with these.
type RunRef struct {
	Tenant, ID string
	State      State
	PlanHash   string
	CreatedAt  time.Time
}

// activeStates are the states that hold a resource and still need a worker.
var activeStates = []State{StateApproved, StateRunning, StateVerifying, StateRollingBack}

// ListActive returns up to limit runs of every tenant that a worker must
// continue: approved, running, verifying and rolling_back, oldest first. It
// is how a restarted hub finds the runs a crash left behind.
func (s *Store) ListActive(ctx context.Context, limit int) ([]RunRef, error) {
	if limit <= 0 || limit > 1000 {
		limit = 1000
	}
	marks := make([]string, len(activeStates))
	args := make([]any, len(activeStates))
	for i, st := range activeStates {
		marks[i], args[i] = "?", string(st)
	}
	rows, err := s.db.QueryContext(ctx, s.q(fmt.Sprintf(
		`SELECT tenant, id, state, plan_hash, created_at FROM action_runs WHERE state IN (%s) ORDER BY created_at, id LIMIT %d`,
		strings.Join(marks, ","), limit)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RunRef
	for rows.Next() {
		var r RunRef
		var st, ca string
		if err := rows.Scan(&r.Tenant, &r.ID, &st, &r.PlanHash, &ca); err != nil {
			return nil, err
		}
		r.State = State(st)
		r.CreatedAt, _ = time.Parse(TimeFormat, ca)
		out = append(out, r)
	}
	return out, rows.Err()
}

// List returns a tenant's runs, newest first. state filters when non-empty.
func (s *Store) List(ctx context.Context, tenant string, state State, limit, offset int) ([]Run, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	q := `SELECT ` + runCols + ` FROM action_runs WHERE tenant = ?`
	args := []any{tenant}
	if state != "" {
		q += ` AND state = ?`
		args = append(args, string(state))
	}
	q += fmt.Sprintf(` ORDER BY created_at DESC, id DESC LIMIT %d OFFSET %d`, limit, offset)
	rows, err := s.db.QueryContext(ctx, s.q(q), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Run
	for rows.Next() {
		r, err := scanRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
