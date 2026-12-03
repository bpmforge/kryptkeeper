// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package codeinventory

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
)

// connectionSchema mirrors migration 000404 (G-33: every DB-backed store
// self-heals its own schema).
const connectionSchema = `
CREATE TABLE IF NOT EXISTS git_connections (
    id                       TEXT PRIMARY KEY,
    tenant                   TEXT NOT NULL DEFAULT '',
    name                     TEXT NOT NULL,
    provider                 TEXT NOT NULL CHECK (provider IN ('github', 'gitlab', 'gitea')),
    base_url                 TEXT NOT NULL DEFAULT '',
    credential_ref           TEXT NOT NULL DEFAULT '',
    owners                   TEXT NOT NULL DEFAULT '[]',
    include_patterns         TEXT NOT NULL DEFAULT '[]',
    exclude_patterns         TEXT NOT NULL DEFAULT '[]',
    include_archived         BOOLEAN NOT NULL DEFAULT FALSE,
    include_forks            BOOLEAN NOT NULL DEFAULT FALSE,
    max_repos                INTEGER NOT NULL DEFAULT 500 CHECK (max_repos > 0),
    schedule                 TEXT NOT NULL DEFAULT 'daily' CHECK (schedule IN ('off', 'daily', 'weekly')),
    schedule_hour            INTEGER NOT NULL DEFAULT 2 CHECK (schedule_hour BETWEEN 0 AND 23),
    max_archive_mb           INTEGER NOT NULL DEFAULT 500 CHECK (max_archive_mb > 0),
    enabled                  BOOLEAN NOT NULL DEFAULT TRUE,
    last_listing_status      TEXT NOT NULL DEFAULT '',
    last_listing_at          TEXT,
    last_listing_error_class TEXT NOT NULL DEFAULT '',
    created_at               TEXT NOT NULL,
    updated_at               TEXT NOT NULL,
    UNIQUE (tenant, name)
);
CREATE TABLE IF NOT EXISTS git_connection_repos (
    tenant                TEXT NOT NULL DEFAULT '',
    connection_id         TEXT NOT NULL,
    repo_full_name        TEXT NOT NULL,
    source_id             TEXT,
    default_branch        TEXT NOT NULL DEFAULT '',
    consecutive_misses    INTEGER NOT NULL DEFAULT 0,
    not_visible           BOOLEAN NOT NULL DEFAULT FALSE,
    last_scheduled_commit TEXT NOT NULL DEFAULT '',
    last_scanner_version  TEXT NOT NULL DEFAULT '',
    last_ruleset_version  TEXT NOT NULL DEFAULT '',
    last_scheduled_at     TEXT,
    PRIMARY KEY (tenant, connection_id, repo_full_name)
);
CREATE INDEX IF NOT EXISTS idx_git_connection_repos_source ON git_connection_repos (tenant, source_id);`

// Providers a connection can talk to.
const (
	ProviderGitHub = "github"
	ProviderGitLab = "gitlab"
	ProviderGitea  = "gitea"
)

// Schedules a connection can run on.
const (
	ScheduleOff    = "off"
	ScheduleDaily  = "daily"
	ScheduleWeekly = "weekly"
)

const (
	defaultMaxRepos      = 500
	defaultMaxArchiveMB  = 500
	defaultScheduleHour  = 2
	maxListEntries       = 200
	maxListEntryLen      = 200
	notVisibleAfterMiss  = 3
	maxConnectionFieldLn = 300
)

var (
	// ErrInvalidConnection wraps every refusal of a connection's content; the
	// message names the field and never echoes its value.
	ErrInvalidConnection = errors.New("invalid git connection")
	// ErrNotFound is returned for a row that does not exist in the caller's
	// tenant; another tenant's row is indistinguishable from a missing one.
	ErrNotFound = errors.New("not found")
	// ErrDuplicateConnection is a second connection with a name the tenant
	// already uses.
	ErrDuplicateConnection = errors.New("a connection with that name already exists")
)

func invalidConn(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidConnection, fmt.Sprintf(format, args...))
}

// ConnectionInput is the editable part of a connection. CredentialRef is a
// reference into the outbound credential store or a credential source, never
// a token.
type ConnectionInput struct {
	Name            string
	Provider        string
	BaseURL         string
	CredentialRef   string
	Owners          []string
	Include         []string
	Exclude         []string
	IncludeArchived bool
	IncludeForks    bool
	MaxRepos        int    // 0 means the default, 500
	Schedule        string // "" means daily
	ScheduleHour    *int   // nil means the default hour
	MaxArchiveMB    int    // 0 means the default, 500
	Enabled         bool
}

// Connection is a stored connection.
type Connection struct {
	ID, Tenant string
	ConnectionInput
	LastListingStatus     string
	LastListingAt         string
	LastListingErrorClass string
	CreatedAt, UpdatedAt  string
}

// RepoLink is a connection's view of one repository.
type RepoLink struct {
	Tenant, ConnectionID, RepoFullName string
	SourceID                           string
	DefaultBranch                      string
	ConsecutiveMisses                  int
	NotVisible                         bool
	LastScheduledCommit                string
	LastScannerVersion                 string
	LastRulesetVersion                 string
	LastScheduledAt                    string
}

// ListedRepo is one repository a provider listing returned.
type ListedRepo struct {
	FullName      string
	DefaultBranch string
}

// ConnectionStore keeps Git connections. Every method takes the caller's
// tenant and no query runs without it.
type ConnectionStore struct {
	db *sql.DB
	q  func(string) string
}

func NewConnectionStore(db *sql.DB, postgres bool) *ConnectionStore {
	// Store.q only reads its postgres flag, so the placeholder rewrite is shared.
	return &ConnectionStore{db: db, q: (&Store{postgres: postgres}).q}
}

// EnsureSchema creates the connection tables where migrations did not.
func (s *ConnectionStore) EnsureSchema(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, connectionSchema); err != nil {
		return fmt.Errorf("git connection schema: %w", err)
	}
	return nil
}

func checkText(name, v string, max int, required bool) error {
	if required && strings.TrimSpace(v) == "" {
		return invalidConn("%s is required", name)
	}
	if len(v) > max {
		return invalidConn("%s is longer than %d bytes", name, max)
	}
	if strings.ContainsFunc(v, func(r rune) bool { return unicode.IsControl(r) }) {
		return invalidConn("%s holds control characters", name)
	}
	return nil
}

func checkList(name string, vs []string, required bool) error {
	if required && len(vs) == 0 {
		return invalidConn("%s needs at least one entry", name)
	}
	if len(vs) > maxListEntries {
		return invalidConn("%s has more than %d entries", name, maxListEntries)
	}
	for _, v := range vs {
		if err := checkText(name, v, maxListEntryLen, true); err != nil {
			return err
		}
	}
	return nil
}

// normalise fills defaults and validates. Owners are mandatory: a connection
// never scans everything a token can see (D-373).
func (in ConnectionInput) normalise() (ConnectionInput, int, error) {
	if in.MaxRepos == 0 {
		in.MaxRepos = defaultMaxRepos
	}
	if in.MaxArchiveMB == 0 {
		in.MaxArchiveMB = defaultMaxArchiveMB
	}
	if in.Schedule == "" {
		in.Schedule = ScheduleDaily
	}
	hour := defaultScheduleHour
	if in.ScheduleHour != nil {
		hour = *in.ScheduleHour
	}
	switch in.Provider {
	case ProviderGitHub, ProviderGitLab, ProviderGitea:
	default:
		return in, 0, invalidConn("provider must be github, gitlab or gitea")
	}
	switch in.Schedule {
	case ScheduleOff, ScheduleDaily, ScheduleWeekly:
	default:
		return in, 0, invalidConn("schedule must be off, daily or weekly")
	}
	if hour < 0 || hour > 23 {
		return in, 0, invalidConn("schedule_hour must be 0 to 23")
	}
	if in.MaxRepos < 0 || in.MaxArchiveMB < 0 {
		return in, 0, invalidConn("max_repos and max_archive_mb must be positive")
	}
	for _, f := range []struct {
		name, v  string
		max      int
		required bool
	}{
		{"name", in.Name, 128, true}, {"base_url", in.BaseURL, maxConnectionFieldLn, false},
		{"credential_ref", in.CredentialRef, maxConnectionFieldLn, false},
	} {
		if err := checkText(f.name, f.v, f.max, f.required); err != nil {
			return in, 0, err
		}
	}
	if err := checkList("owners", in.Owners, true); err != nil {
		return in, 0, err
	}
	if err := checkList("include", in.Include, false); err != nil {
		return in, 0, err
	}
	if err := checkList("exclude", in.Exclude, false); err != nil {
		return in, 0, err
	}
	return in, hour, nil
}

func encodeList(v []string) string {
	if v == nil {
		v = []string{}
	}
	b, _ := json.Marshal(v) // a []string always marshals
	return string(b)
}

func decodeList(s string) []string {
	var v []string
	if err := json.Unmarshal([]byte(s), &v); err != nil || v == nil {
		return []string{}
	}
	return v
}

func nowText(at time.Time) string {
	if at.IsZero() {
		at = time.Now()
	}
	return at.UTC().Format(scanTimeFormat)
}

const connectionCols = `id, tenant, name, provider, base_url, credential_ref, owners, include_patterns, exclude_patterns,
 include_archived, include_forks, max_repos, schedule, schedule_hour, max_archive_mb, enabled,
 last_listing_status, last_listing_at, last_listing_error_class, created_at, updated_at`

type rowScanner interface{ Scan(dest ...any) error }

func scanConnection(r rowScanner) (Connection, error) {
	var c Connection
	var owners, inc, exc string
	var hour int
	var listedAt sql.NullString
	if err := r.Scan(&c.ID, &c.Tenant, &c.Name, &c.Provider, &c.BaseURL, &c.CredentialRef, &owners, &inc, &exc,
		&c.IncludeArchived, &c.IncludeForks, &c.MaxRepos, &c.Schedule, &hour, &c.MaxArchiveMB, &c.Enabled,
		&c.LastListingStatus, &listedAt, &c.LastListingErrorClass, &c.CreatedAt, &c.UpdatedAt); err != nil {
		return Connection{}, err
	}
	c.Owners, c.Include, c.Exclude = decodeList(owners), decodeList(inc), decodeList(exc)
	c.ScheduleHour = &hour
	c.LastListingAt = listedAt.String
	return c, nil
}

func (s *ConnectionStore) nameTaken(ctx context.Context, tenant, name, exceptID string) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, s.q(`SELECT COUNT(*) FROM git_connections WHERE tenant = ? AND name = ? AND id <> ?`),
		tenant, name, exceptID).Scan(&n)
	return n > 0, err
}

// Create stores a connection for a tenant.
func (s *ConnectionStore) Create(ctx context.Context, tenant string, in ConnectionInput, at time.Time) (Connection, error) {
	in, hour, err := in.normalise()
	if err != nil {
		return Connection{}, err
	}
	tenant = stampTenant(tenant)
	if taken, err := s.nameTaken(ctx, tenant, in.Name, ""); err != nil {
		return Connection{}, fmt.Errorf("check connection name: %w", err)
	} else if taken {
		return Connection{}, ErrDuplicateConnection
	}
	if at.IsZero() {
		at = time.Now()
	}
	id, err := newScanID(at.UTC())
	if err != nil {
		return Connection{}, err
	}
	ts := nowText(at)
	_, err = s.db.ExecContext(ctx, s.q(`INSERT INTO git_connections
 (id, tenant, name, provider, base_url, credential_ref, owners, include_patterns, exclude_patterns,
  include_archived, include_forks, max_repos, schedule, schedule_hour, max_archive_mb, enabled, created_at, updated_at)
 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`),
		id, tenant, in.Name, in.Provider, in.BaseURL, in.CredentialRef, encodeList(in.Owners), encodeList(in.Include),
		encodeList(in.Exclude), in.IncludeArchived, in.IncludeForks, in.MaxRepos, in.Schedule, hour, in.MaxArchiveMB,
		in.Enabled, ts, ts)
	if err != nil {
		return Connection{}, fmt.Errorf("insert git connection: %w", err)
	}
	return s.Get(ctx, tenant, id)
}

// Get returns one connection of the tenant.
func (s *ConnectionStore) Get(ctx context.Context, tenant, id string) (Connection, error) {
	c, err := scanConnection(s.db.QueryRowContext(ctx,
		s.q(`SELECT `+connectionCols+` FROM git_connections WHERE tenant = ? AND id = ?`), stampTenant(tenant), id))
	if errors.Is(err, sql.ErrNoRows) {
		return Connection{}, ErrNotFound
	}
	if err != nil {
		return Connection{}, fmt.Errorf("get git connection: %w", err)
	}
	return c, nil
}

// List returns the tenant's connections by name.
func (s *ConnectionStore) List(ctx context.Context, tenant string) ([]Connection, error) {
	rows, err := s.db.QueryContext(ctx,
		s.q(`SELECT `+connectionCols+` FROM git_connections WHERE tenant = ? ORDER BY name, id`), stampTenant(tenant))
	if err != nil {
		return nil, fmt.Errorf("list git connections: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []Connection
	for rows.Next() {
		c, err := scanConnection(rows)
		if err != nil {
			return nil, fmt.Errorf("scan git connection: %w", err)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ListDue returns every enabled, scheduled connection of every tenant, for
// the scheduler tick; each row carries its own tenant.
func (s *ConnectionStore) ListDue(ctx context.Context) ([]Connection, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+connectionCols+` FROM git_connections WHERE enabled = `+s.boolLit(true)+` AND schedule <> 'off' ORDER BY tenant, name`)
	if err != nil {
		return nil, fmt.Errorf("list scheduled git connections: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []Connection
	for rows.Next() {
		c, err := scanConnection(rows)
		if err != nil {
			return nil, fmt.Errorf("scan git connection: %w", err)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *ConnectionStore) boolLit(v bool) string {
	if v {
		return "TRUE"
	}
	return "FALSE"
}

// Update replaces a connection's editable fields.
func (s *ConnectionStore) Update(ctx context.Context, tenant, id string, in ConnectionInput, at time.Time) (Connection, error) {
	in, hour, err := in.normalise()
	if err != nil {
		return Connection{}, err
	}
	tenant = stampTenant(tenant)
	if _, err := s.Get(ctx, tenant, id); err != nil {
		return Connection{}, err
	}
	if taken, err := s.nameTaken(ctx, tenant, in.Name, id); err != nil {
		return Connection{}, fmt.Errorf("check connection name: %w", err)
	} else if taken {
		return Connection{}, ErrDuplicateConnection
	}
	res, err := s.db.ExecContext(ctx, s.q(`UPDATE git_connections SET name = ?, provider = ?, base_url = ?, credential_ref = ?,
 owners = ?, include_patterns = ?, exclude_patterns = ?, include_archived = ?, include_forks = ?, max_repos = ?,
 schedule = ?, schedule_hour = ?, max_archive_mb = ?, enabled = ?, updated_at = ? WHERE tenant = ? AND id = ?`),
		in.Name, in.Provider, in.BaseURL, in.CredentialRef, encodeList(in.Owners), encodeList(in.Include),
		encodeList(in.Exclude), in.IncludeArchived, in.IncludeForks, in.MaxRepos, in.Schedule, hour, in.MaxArchiveMB,
		in.Enabled, nowText(at), tenant, id)
	if err != nil {
		return Connection{}, fmt.Errorf("update git connection: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return Connection{}, ErrNotFound
	}
	return s.Get(ctx, tenant, id)
}

// RecordListing stores the outcome of a provider listing for the connection.
func (s *ConnectionStore) RecordListing(ctx context.Context, tenant, id, status, errorClass string, at time.Time) error {
	for _, f := range []struct{ name, v string }{{"status", status}, {"error_class", errorClass}} {
		if err := checkText(f.name, f.v, 64, false); err != nil {
			return err
		}
	}
	res, err := s.db.ExecContext(ctx, s.q(`UPDATE git_connections SET last_listing_status = ?, last_listing_at = ?,
 last_listing_error_class = ?, updated_at = ? WHERE tenant = ? AND id = ?`),
		status, nowText(at), errorClass, nowText(at), stampTenant(tenant), id)
	if err != nil {
		return fmt.Errorf("record git listing: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// Delete removes a connection with its repository links and job history. The
// repositories' crypto_sources rows and findings stay: a connection is only
// the way they were fetched.
func (s *ConnectionStore) Delete(ctx context.Context, tenant, id string) error {
	tenant = stampTenant(tenant)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin delete git connection: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, s.q(`DELETE FROM git_connections WHERE tenant = ? AND id = ?`), tenant, id)
	if err != nil {
		return fmt.Errorf("delete git connection: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	for _, table := range []string{"git_connection_repos", "code_scan_jobs"} {
		if _, err := tx.ExecContext(ctx, s.q(`DELETE FROM `+table+` WHERE tenant = ? AND connection_id = ?`), tenant, id); err != nil {
			return fmt.Errorf("delete %s: %w", table, err)
		}
	}
	return tx.Commit()
}

// ApplyListing folds one complete provider listing into the connection's
// repository links: listed repositories reset their miss counter and become
// visible, absent ones gain a miss and turn not_visible at the third in a
// row (D-373). Only call it with a complete listing; a failed or truncated
// one must not count as a miss.
func (s *ConnectionStore) ApplyListing(ctx context.Context, tenant, connectionID string, listed []ListedRepo) error {
	tenant = stampTenant(tenant)
	if _, err := s.Get(ctx, tenant, connectionID); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin apply listing: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	seen := map[string]bool{}
	for _, r := range listed {
		if err := checkText("repository", r.FullName, maxConnectionFieldLn, true); err != nil {
			return err
		}
		if err := checkText("default_branch", r.DefaultBranch, 255, false); err != nil {
			return err
		}
		if seen[r.FullName] {
			continue
		}
		seen[r.FullName] = true
		if _, err := tx.ExecContext(ctx, s.q(`INSERT INTO git_connection_repos (tenant, connection_id, repo_full_name, default_branch)
 VALUES (?, ?, ?, ?) ON CONFLICT (tenant, connection_id, repo_full_name)
 DO UPDATE SET default_branch = excluded.default_branch, consecutive_misses = 0, not_visible = `+s.boolLit(false)),
			tenant, connectionID, r.FullName, r.DefaultBranch); err != nil {
			return fmt.Errorf("upsert git repo link: %w", err)
		}
	}
	rows, err := tx.QueryContext(ctx, s.q(`SELECT repo_full_name FROM git_connection_repos WHERE tenant = ? AND connection_id = ?`),
		tenant, connectionID)
	if err != nil {
		return fmt.Errorf("read git repo links: %w", err)
	}
	var missing []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			_ = rows.Close()
			return fmt.Errorf("scan git repo link: %w", err)
		}
		if !seen[n] {
			missing = append(missing, n)
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()
	for _, n := range missing {
		if _, err := tx.ExecContext(ctx, s.q(`UPDATE git_connection_repos SET consecutive_misses = consecutive_misses + 1,
 not_visible = (consecutive_misses + 1 >= ?) WHERE tenant = ? AND connection_id = ? AND repo_full_name = ?`),
			notVisibleAfterMiss, tenant, connectionID, n); err != nil {
			return fmt.Errorf("count git repo miss: %w", err)
		}
	}
	return tx.Commit()
}

// RecordScheduledScan stores what a finished scheduled scan scanned, so the
// next run can skip an unchanged repository.
func (s *ConnectionStore) RecordScheduledScan(ctx context.Context, tenant, connectionID, repo, sourceID, commit, scannerVersion, rulesetVersion string, at time.Time) error {
	for _, f := range []struct {
		name, v string
		max     int
	}{{"commit", commit, 128}, {"scanner_version", scannerVersion, 64}, {"ruleset_version", rulesetVersion, 64}, {"source_id", sourceID, 128}} {
		if err := checkText(f.name, f.v, f.max, false); err != nil {
			return err
		}
	}
	var src any
	if sourceID != "" {
		src = sourceID
	}
	res, err := s.db.ExecContext(ctx, s.q(`UPDATE git_connection_repos SET source_id = COALESCE(CAST(? AS TEXT), source_id),
 last_scheduled_commit = ?, last_scanner_version = ?, last_ruleset_version = ?, last_scheduled_at = ?
 WHERE tenant = ? AND connection_id = ? AND repo_full_name = ?`),
		src, commit, scannerVersion, rulesetVersion, nowText(at), stampTenant(tenant), connectionID, repo)
	if err != nil {
		return fmt.Errorf("record scheduled git scan: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ListRepos returns a connection's repository links by name.
func (s *ConnectionStore) ListRepos(ctx context.Context, tenant, connectionID string) ([]RepoLink, error) {
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT tenant, connection_id, repo_full_name, source_id, default_branch,
 consecutive_misses, not_visible, last_scheduled_commit, last_scanner_version, last_ruleset_version, last_scheduled_at
 FROM git_connection_repos WHERE tenant = ? AND connection_id = ? ORDER BY repo_full_name`), stampTenant(tenant), connectionID)
	if err != nil {
		return nil, fmt.Errorf("list git repo links: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []RepoLink
	for rows.Next() {
		var l RepoLink
		var src, at sql.NullString
		if err := rows.Scan(&l.Tenant, &l.ConnectionID, &l.RepoFullName, &src, &l.DefaultBranch, &l.ConsecutiveMisses,
			&l.NotVisible, &l.LastScheduledCommit, &l.LastScannerVersion, &l.LastRulesetVersion, &at); err != nil {
			return nil, fmt.Errorf("scan git repo link: %w", err)
		}
		l.SourceID, l.LastScheduledAt = src.String, at.String
		out = append(out, l)
	}
	return out, rows.Err()
}
