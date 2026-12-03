// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package codeinventory

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"time"
)

// jobSchema mirrors migration 000405 (G-33).
const jobSchema = `
CREATE TABLE IF NOT EXISTS code_scan_jobs (
    id              TEXT PRIMARY KEY,
    tenant          TEXT NOT NULL DEFAULT '',
    connection_id   TEXT NOT NULL,
    repo_full_name  TEXT NOT NULL,
    source_id       TEXT,
    commit_sha      TEXT NOT NULL DEFAULT '',
    status          TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'ok', 'partial', 'unchanged', 'failed')),
    error_class     TEXT NOT NULL DEFAULT '',
    files           BIGINT NOT NULL DEFAULT 0,
    bytes           BIGINT NOT NULL DEFAULT 0,
    skipped_links   INTEGER NOT NULL DEFAULT 0,
    skipped_special INTEGER NOT NULL DEFAULT 0,
    skipped_large   INTEGER NOT NULL DEFAULT 0,
    submodules      INTEGER NOT NULL DEFAULT 0,
    lfs_pointers    INTEGER NOT NULL DEFAULT 0,
    findings        INTEGER NOT NULL DEFAULT 0,
    scanner_version TEXT NOT NULL DEFAULT '',
    ruleset_version TEXT NOT NULL DEFAULT '',
    queued_at       TEXT NOT NULL,
    started_at      TEXT,
    finished_at     TEXT
);
CREATE INDEX IF NOT EXISTS idx_code_scan_jobs_queue ON code_scan_jobs (status, queued_at);
CREATE INDEX IF NOT EXISTS idx_code_scan_jobs_conn ON code_scan_jobs (tenant, connection_id, queued_at);
CREATE INDEX IF NOT EXISTS idx_code_scan_jobs_queued_at ON code_scan_jobs (queued_at);`

// Job statuses.
const (
	JobQueued    = "queued"
	JobRunning   = "running"
	JobOK        = "ok"
	JobPartial   = "partial"
	JobUnchanged = "unchanged"
	JobFailed    = "failed"
)

// JobRetention is how long finished jobs are kept (D-373).
const JobRetention = 90 * 24 * time.Hour

const maxClaimAttempts = 5

// ErrInvalidJob wraps every refusal of a job's content; the message never
// echoes a value.
var ErrInvalidJob = errors.New("invalid code scan job")

// ErrJobState is a transition the job's current status does not allow.
var ErrJobState = errors.New("job is not in a state that allows this")

var errorClassRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

func invalidJob(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidJob, fmt.Sprintf(format, args...))
}

// JobCounts are the numbers a scheduled scan reports. They are counters only:
// there is nowhere to put a path, a snippet or a token.
type JobCounts struct {
	Files, Bytes                               int64
	SkippedLinks, SkippedSpecial, SkippedLarge int
	Submodules, LFSPointers, Findings          int
}

// Job is one scheduled scan of one repository.
type Job struct {
	ID, Tenant, ConnectionID, Repo string
	SourceID, Commit               string
	Status, ErrorClass             string
	JobCounts
	ScannerVersion, RulesetVersion  string
	QueuedAt, StartedAt, FinishedAt string
}

// JobInput queues one repository of a connection.
type JobInput struct {
	ConnectionID, Repo string
	SourceID           string
	Commit             string // the head commit when already known
}

// FinishInput closes a job.
type FinishInput struct {
	Status, ErrorClass string
	Commit             string
	SourceID           string
	Counts             JobCounts
	ScannerVersion     string
	RulesetVersion     string
}

// JobFilter narrows List; empty fields match everything.
type JobFilter struct {
	ConnectionID, Repo, Status, ErrorClass string
	Since                                  time.Time
	Limit                                  int // 0 means 100, at most 500
}

// ClassCount is how many failed jobs ended in one error class.
type ClassCount struct {
	ErrorClass string
	Count      int
}

// JobStore keeps scheduled scan jobs. Every per-tenant method takes the
// caller's tenant and no query runs without it.
type JobStore struct {
	db *sql.DB
	q  func(string) string
}

func NewJobStore(db *sql.DB, postgres bool) *JobStore {
	return &JobStore{db: db, q: (&Store{postgres: postgres}).q}
}

// EnsureSchema creates code_scan_jobs where migrations did not.
func (s *JobStore) EnsureSchema(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, jobSchema); err != nil {
		return fmt.Errorf("code scan job schema: %w", err)
	}
	return nil
}

const jobCols = `id, tenant, connection_id, repo_full_name, source_id, commit_sha, status, error_class, files, bytes,
 skipped_links, skipped_special, skipped_large, submodules, lfs_pointers, findings, scanner_version, ruleset_version,
 queued_at, started_at, finished_at`

func scanJob(r rowScanner) (Job, error) {
	var j Job
	var src, started, finished sql.NullString
	if err := r.Scan(&j.ID, &j.Tenant, &j.ConnectionID, &j.Repo, &src, &j.Commit, &j.Status, &j.ErrorClass, &j.Files, &j.Bytes,
		&j.SkippedLinks, &j.SkippedSpecial, &j.SkippedLarge, &j.Submodules, &j.LFSPointers, &j.Findings,
		&j.ScannerVersion, &j.RulesetVersion, &j.QueuedAt, &started, &finished); err != nil {
		return Job{}, err
	}
	j.SourceID, j.StartedAt, j.FinishedAt = src.String, started.String, finished.String
	return j, nil
}

func nullable(v string) any {
	if v == "" {
		return nil
	}
	return v
}

// Enqueue queues a job for a repository of one of the tenant's connections.
func (s *JobStore) Enqueue(ctx context.Context, tenant string, in JobInput, at time.Time) (Job, error) {
	for _, f := range []struct {
		name, v  string
		max      int
		required bool
	}{{"connection_id", in.ConnectionID, 128, true}, {"repository", in.Repo, maxConnectionFieldLn, true},
		{"source_id", in.SourceID, 128, false}, {"commit", in.Commit, 128, false}} {
		if err := checkText(f.name, f.v, f.max, f.required); err != nil {
			return Job{}, invalidJob("%s is not acceptable", f.name)
		}
	}
	tenant = stampTenant(tenant)
	var n int
	if err := s.db.QueryRowContext(ctx, s.q(`SELECT COUNT(*) FROM git_connections WHERE tenant = ? AND id = ?`),
		tenant, in.ConnectionID).Scan(&n); err != nil {
		return Job{}, fmt.Errorf("check job connection: %w", err)
	}
	if n == 0 {
		return Job{}, ErrNotFound
	}
	if at.IsZero() {
		at = time.Now()
	}
	id, err := newScanID(at.UTC())
	if err != nil {
		return Job{}, err
	}
	if _, err := s.db.ExecContext(ctx, s.q(`INSERT INTO code_scan_jobs (id, tenant, connection_id, repo_full_name, source_id, commit_sha, status, queued_at)
 VALUES (?, ?, ?, ?, ?, ?, 'queued', ?)`), id, tenant, in.ConnectionID, in.Repo, nullable(in.SourceID), in.Commit, nowText(at)); err != nil {
		return Job{}, fmt.Errorf("enqueue code scan job: %w", err)
	}
	return s.Get(ctx, tenant, id)
}

// RecordFailure stores a finished failed job for a whole connection, with no
// repository: a listing that failed before any repository was queued has no
// job row otherwise, so the failures view and the jobs API never saw it. The
// class is the only detail kept; provider text never reaches a job.
func (s *JobStore) RecordFailure(ctx context.Context, tenant, connectionID, class string, at time.Time) (Job, error) {
	if !errorClassRe.MatchString(class) {
		return Job{}, invalidJob("error_class is not a lower-case class name")
	}
	if err := checkText("connection_id", connectionID, 128, true); err != nil {
		return Job{}, invalidJob("connection_id is not acceptable")
	}
	tenant = stampTenant(tenant)
	var n int
	if err := s.db.QueryRowContext(ctx, s.q(`SELECT COUNT(*) FROM git_connections WHERE tenant = ? AND id = ?`),
		tenant, connectionID).Scan(&n); err != nil {
		return Job{}, fmt.Errorf("check job connection: %w", err)
	}
	if n == 0 {
		return Job{}, ErrNotFound
	}
	if at.IsZero() {
		at = time.Now()
	}
	id, err := newScanID(at.UTC())
	if err != nil {
		return Job{}, err
	}
	when := nowText(at)
	if _, err := s.db.ExecContext(ctx, s.q(`INSERT INTO code_scan_jobs (id, tenant, connection_id, repo_full_name, status, error_class, queued_at, started_at, finished_at)
 VALUES (?, ?, ?, '', 'failed', ?, ?, ?, ?)`), id, tenant, connectionID, class, when, when, when); err != nil {
		return Job{}, fmt.Errorf("record code scan failure: %w", err)
	}
	return s.Get(ctx, tenant, id)
}

// Get returns one job of the tenant.
func (s *JobStore) Get(ctx context.Context, tenant, id string) (Job, error) {
	j, err := scanJob(s.db.QueryRowContext(ctx,
		s.q(`SELECT `+jobCols+` FROM code_scan_jobs WHERE tenant = ? AND id = ?`), stampTenant(tenant), id))
	if errors.Is(err, sql.ErrNoRows) {
		return Job{}, ErrNotFound
	}
	if err != nil {
		return Job{}, fmt.Errorf("get code scan job: %w", err)
	}
	return j, nil
}

// Claim takes the oldest queued job of any tenant and marks it running. The
// worker is hub-wide, so the job carries its own tenant. The status guard in
// the UPDATE makes two claimers never take the same job. It returns
// ErrNotFound when nothing is queued.
func (s *JobStore) Claim(ctx context.Context, at time.Time) (Job, error) {
	for range maxClaimAttempts {
		var id, tenant string
		err := s.db.QueryRowContext(ctx,
			`SELECT id, tenant FROM code_scan_jobs WHERE status = 'queued' ORDER BY queued_at, id LIMIT 1`).Scan(&id, &tenant)
		if errors.Is(err, sql.ErrNoRows) {
			return Job{}, ErrNotFound
		}
		if err != nil {
			return Job{}, fmt.Errorf("find queued code scan job: %w", err)
		}
		switch err := s.MarkRunning(ctx, tenant, id, at); {
		case err == nil:
			return s.Get(ctx, tenant, id)
		case errors.Is(err, ErrJobState):
			continue // another worker won it
		default:
			return Job{}, err
		}
	}
	return Job{}, ErrNotFound
}

// MarkRunning moves a queued job to running.
func (s *JobStore) MarkRunning(ctx context.Context, tenant, id string, at time.Time) error {
	res, err := s.db.ExecContext(ctx, s.q(`UPDATE code_scan_jobs SET status = 'running', started_at = ?
 WHERE tenant = ? AND id = ? AND status = 'queued'`), nowText(at), stampTenant(tenant), id)
	if err != nil {
		return fmt.Errorf("mark code scan job running: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return s.missOrState(ctx, tenant, id)
	}
	return nil
}

// missOrState tells a row that is not the caller's from one in the wrong state.
func (s *JobStore) missOrState(ctx context.Context, tenant, id string) error {
	if _, err := s.Get(ctx, tenant, id); err != nil {
		return err
	}
	return ErrJobState
}

// Finish closes a running job (an unchanged skip may close a queued one).
func (s *JobStore) Finish(ctx context.Context, tenant, id string, in FinishInput, at time.Time) error {
	switch in.Status {
	case JobOK, JobPartial, JobUnchanged, JobFailed:
	default:
		return invalidJob("status must be ok, partial, unchanged or failed")
	}
	if in.ErrorClass != "" && !errorClassRe.MatchString(in.ErrorClass) {
		return invalidJob("error_class is not a lower-case class name")
	}
	if (in.Status == JobFailed) != (in.ErrorClass != "") {
		return invalidJob("a failed job needs an error class and no other job may have one")
	}
	for _, f := range []struct {
		name, v string
		max     int
	}{{"commit", in.Commit, 128}, {"source_id", in.SourceID, 128}, {"scanner_version", in.ScannerVersion, 64}, {"ruleset_version", in.RulesetVersion, 64}} {
		if err := checkText(f.name, f.v, f.max, false); err != nil {
			return invalidJob("%s is not acceptable", f.name)
		}
	}
	c := in.Counts
	for _, v := range []int64{c.Files, c.Bytes, int64(c.SkippedLinks), int64(c.SkippedSpecial), int64(c.SkippedLarge),
		int64(c.Submodules), int64(c.LFSPointers), int64(c.Findings)} {
		if v < 0 {
			return invalidJob("counts cannot be negative")
		}
	}
	allowed := `status = 'running'`
	if in.Status == JobUnchanged {
		allowed = `status IN ('queued', 'running')`
	}
	res, err := s.db.ExecContext(ctx, s.q(`UPDATE code_scan_jobs SET status = ?, error_class = ?,
 commit_sha = CASE WHEN ? <> '' THEN ? ELSE commit_sha END, source_id = COALESCE(CAST(? AS TEXT), source_id),
 files = ?, bytes = ?, skipped_links = ?, skipped_special = ?, skipped_large = ?, submodules = ?, lfs_pointers = ?,
 findings = ?, scanner_version = ?, ruleset_version = ?, finished_at = ?
 WHERE tenant = ? AND id = ? AND `+allowed),
		in.Status, in.ErrorClass, in.Commit, in.Commit, nullable(in.SourceID),
		c.Files, c.Bytes, c.SkippedLinks, c.SkippedSpecial, c.SkippedLarge, c.Submodules, c.LFSPointers, c.Findings,
		in.ScannerVersion, in.RulesetVersion, nowText(at), stampTenant(tenant), id)
	if err != nil {
		return fmt.Errorf("finish code scan job: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return s.missOrState(ctx, tenant, id)
	}
	return nil
}

// List returns the tenant's jobs, newest first.
func (s *JobStore) List(ctx context.Context, tenant string, f JobFilter) ([]Job, error) {
	query := `SELECT ` + jobCols + ` FROM code_scan_jobs WHERE tenant = ?`
	args := []any{stampTenant(tenant)}
	for _, c := range []struct{ col, v string }{
		{"connection_id", f.ConnectionID}, {"repo_full_name", f.Repo}, {"status", f.Status}, {"error_class", f.ErrorClass},
	} {
		if c.v != "" {
			query += ` AND ` + c.col + ` = ?`
			args = append(args, c.v)
		}
	}
	if !f.Since.IsZero() {
		query += ` AND queued_at >= ?`
		args = append(args, nowText(f.Since))
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	limit = min(limit, 500)
	query += ` ORDER BY queued_at DESC, id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, s.q(query), args...)
	if err != nil {
		return nil, fmt.Errorf("list code scan jobs: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []Job
	for rows.Next() {
		j, err := scanJob(rows)
		if err != nil {
			return nil, fmt.Errorf("scan code scan job: %w", err)
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// CountByErrorClass counts the tenant's failed jobs since a time, by class,
// for the console's failures view.
func (s *JobStore) CountByErrorClass(ctx context.Context, tenant string, since time.Time) ([]ClassCount, error) {
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT error_class, COUNT(*) FROM code_scan_jobs
 WHERE tenant = ? AND status = 'failed' AND queued_at >= ? GROUP BY error_class ORDER BY COUNT(*) DESC, error_class`),
		stampTenant(tenant), nowText(since))
	if err != nil {
		return nil, fmt.Errorf("count code scan job failures: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []ClassCount
	for rows.Next() {
		var c ClassCount
		if err := rows.Scan(&c.ErrorClass, &c.Count); err != nil {
			return nil, fmt.Errorf("scan failure count: %w", err)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// PruneOlderThan deletes finished jobs queued before the cutoff, in every
// tenant (retention is a hub-wide rule), and returns how many. Queued and
// running jobs stay: a stuck one is a fault to see, not to hide.
func (s *JobStore) PruneOlderThan(ctx context.Context, cutoff time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, s.q(`DELETE FROM code_scan_jobs WHERE queued_at < ? AND status NOT IN ('queued', 'running')`),
		nowText(cutoff))
	if err != nil {
		return 0, fmt.Errorf("prune code scan jobs: %w", err)
	}
	return res.RowsAffected()
}

// FailStaleRunning fails every job still marked running, in every tenant,
// with class "interrupted". Call it once before any worker starts: a job
// found running then belongs to a hub that died mid-scan, and nothing else
// would ever finish it. It returns how many it failed.
func (s *JobStore) FailStaleRunning(ctx context.Context, at time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, s.q(`UPDATE code_scan_jobs SET status = 'failed', error_class = ?, finished_at = ?
 WHERE status = 'running'`), ClassInterrupted, nowText(at))
	if err != nil {
		return 0, fmt.Errorf("fail stale code scan jobs: %w", err)
	}
	return res.RowsAffected()
}
