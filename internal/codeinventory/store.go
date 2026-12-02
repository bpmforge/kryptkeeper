// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package codeinventory stores what a code scan found (W42-11, D-346): each
// repository is a crypto_sources row, each usage or finding a crypto_assets
// row of kind code_usage, and each upload a code_scans row. Only the default
// branch moves the inventory; every other ref is kept as a scan record.
// Nothing here holds source text or key material.
package codeinventory

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"kryptkeeper/internal/cryptoinventory"
	"kryptkeeper/internal/cryptopolicy"
)

// schema mirrors migration 000394 (G-33: every DB-backed store self-heals its
// own schema).
const schema = `
CREATE TABLE IF NOT EXISTS code_scans (
    id               TEXT PRIMARY KEY,
    tenant           TEXT NOT NULL DEFAULT '',
    source_id        TEXT NOT NULL,
    repository       TEXT NOT NULL,
    commit_sha       TEXT NOT NULL,
    ref              TEXT NOT NULL,
    default_branch   BOOLEAN NOT NULL,
    scanner_version  TEXT NOT NULL,
    ruleset_version  TEXT NOT NULL,
    profile          TEXT NOT NULL,
    partial          BOOLEAN NOT NULL,
    findings_total   INTEGER NOT NULL,
    findings_new     INTEGER NOT NULL,
    counts           TEXT NOT NULL DEFAULT '{}',
    new_fingerprints TEXT NOT NULL DEFAULT '[]',
    outcome          TEXT NOT NULL CHECK (outcome IN ('applied', 'recorded', 'partial')),
    api_key_id       TEXT NOT NULL DEFAULT '',
    created_at       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_code_scans_source ON code_scans (tenant, source_id, created_at);`

// Scan outcomes.
const (
	OutcomeApplied  = "applied"  // default branch, inventory updated and retired
	OutcomeRecorded = "recorded" // another ref: a scan record only
	OutcomePartial  = "partial"  // default branch, upserted, nothing retired
)

// Subtypes of a code_usage asset.
const (
	SubtypeAPICall     = "api_call"
	SubtypeDependency  = "dependency"
	SubtypePrivateKey  = "private_key"
	SubtypeCertificate = "certificate"
)

const (
	maxFindings        = 200000
	maxNewFingerprints = 1000
	maxMatchedCerts    = 50
	maxFieldLen        = 512
	scanTimeFormat     = "2006-01-02T15:04:05.000Z"
)

// ErrInvalidScan wraps every refusal of an upload's content; the message names
// the field and never echoes its value.
var ErrInvalidScan = errors.New("invalid code scan")

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidScan, fmt.Sprintf(format, args...))
}

var spkiRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// FindingInput is one finding of a scan, as the scanner reports it. It has no
// field for source text.
type FindingInput struct {
	Fingerprint, Code, RuleID, Severity, Confidence string
	Path                                            string
	Line                                            int
	Language                                        string
	Algorithm, Mode, Curve                          string
	KeyBits                                         int
	Subtype                                         string // api_call | dependency | private_key | certificate
	SPKISHA256                                      string
	Suppressed                                      bool
	SuppressionReason                               string
	New                                             bool
}

// ScanInput is one upload.
type ScanInput struct {
	Tenant, APIKeyID string
	Repository       string // already normalised host/owner/name by W42-12
	Commit, Ref      string
	DefaultBranch    bool
	Partial          bool
	ScannerVersion   string
	RulesetVersion   string
	Profile          string
	Findings         []FindingInput
	At               time.Time
}

// ScanRecord is a stored scan. Ingest also fills Stats and KeyMatches.
type ScanRecord struct {
	ID, SourceID, Outcome string
	Stats                 cryptoinventory.Stats
	KeyMatches            int

	Tenant          string
	Repository      string
	Commit          string
	Ref             string
	DefaultBranch   bool
	Partial         bool
	ScannerVersion  string
	RulesetVersion  string
	Profile         string
	FindingsTotal   int
	FindingsNew     int
	Counts          map[string]int
	NewFingerprints []string
	APIKeyID        string
	CreatedAt       string
}

// Repository is a repository source with its latest scan, if any.
type Repository struct {
	SourceID string
	Tenant   string
	Name     string
	LastScan *ScanRecord
}

// Store keeps code scans in the crypto inventory.
type Store struct {
	db       *sql.DB
	postgres bool
	inv      *cryptoinventory.Store
}

func NewStore(db *sql.DB, postgres bool, inv *cryptoinventory.Store) *Store {
	return &Store{db: db, postgres: postgres, inv: inv}
}

// EnsureSchema creates code_scans where migrations did not.
func (s *Store) EnsureSchema(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, schema); err != nil {
		return fmt.Errorf("code inventory schema: %w", err)
	}
	return nil
}

// q rewrites "?" placeholders for Postgres.
func (s *Store) q(query string) string {
	if !s.postgres {
		return query
	}
	var b strings.Builder
	n := 0
	for _, r := range query {
		if r == '?' {
			n++
			fmt.Fprintf(&b, "$%d", n)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// stampTenant maps the default tenant's two spellings to the crypto
// inventory's stamp for it, "".
func stampTenant(t string) string {
	if t == "default" {
		return ""
	}
	return t
}

func checkField(name, v string, max int, required bool) error {
	if required && strings.TrimSpace(v) == "" {
		return invalid("%s is required", name)
	}
	if len(v) > max {
		return invalid("%s is longer than %d bytes", name, max)
	}
	if strings.ContainsFunc(v, func(r rune) bool { return unicode.IsControl(r) && r != '\t' }) {
		return invalid("%s holds control characters", name)
	}
	return nil
}

func (in ScanInput) validate() error {
	for _, f := range []struct {
		name, v  string
		max      int
		required bool
	}{
		{"repository", in.Repository, 300, true}, {"commit", in.Commit, 128, true}, {"ref", in.Ref, 300, true},
		{"scanner_version", in.ScannerVersion, 64, true}, {"ruleset_version", in.RulesetVersion, 64, true},
		{"profile", in.Profile, 64, true}, {"api_key_id", in.APIKeyID, 128, false},
	} {
		if err := checkField(f.name, f.v, f.max, f.required); err != nil {
			return err
		}
	}
	if len(in.Findings) > maxFindings {
		return invalid("more than %d findings", maxFindings)
	}
	for i, f := range in.Findings {
		for _, c := range []struct {
			name, v  string
			max      int
			required bool
		}{
			{"fingerprint", f.Fingerprint, 128, true}, {"code", f.Code, 64, true}, {"rule_id", f.RuleID, 64, false},
			{"severity", f.Severity, 16, false}, {"confidence", f.Confidence, 16, false},
			{"path", f.Path, maxFieldLen - 16, false}, {"language", f.Language, 32, false},
			{"algorithm", f.Algorithm, 128, false}, {"mode", f.Mode, 32, false}, {"curve", f.Curve, 64, false},
			{"subtype", f.Subtype, 32, false}, {"suppression_reason", f.SuppressionReason, maxFieldLen, false},
		} {
			if err := checkField(fmt.Sprintf("findings[%d].%s", i, c.name), c.v, c.max, c.required); err != nil {
				return err
			}
		}
		// Only codes the hub knows: Evaluate raises the stored code verbatim, so
		// an upload key must not be able to invent finding codes.
		if !strings.HasPrefix(f.Code, "code.") || cryptoinventory.SeverityOf(f.Code) == "" {
			return invalid("findings[%d].code %q is not a known code finding", i, f.Code)
		}
		if f.SPKISHA256 != "" && !spkiRe.MatchString(f.SPKISHA256) {
			return invalid("findings[%d].spki_sha256 is not lower-case hex sha256", i)
		}
		if f.Line < 0 || f.KeyBits < 0 {
			return invalid("findings[%d] has a negative line or key size", i)
		}
	}
	return nil
}

var severityWords = []string{
	cryptoinventory.SeverityCritical, cryptoinventory.SeverityHigh, cryptoinventory.SeverityMedium,
	cryptoinventory.SeverityLow, cryptoinventory.SeverityInfo,
}

// severityOf is the severity the scan stored for a finding, or the hub's
// default for its code when the scan sent none the hub knows.
func severityOf(f FindingInput) string {
	if slices.Contains(severityWords, f.Severity) {
		return f.Severity
	}
	if d := cryptoinventory.SeverityOf(f.Code); d != "" {
		return d
	}
	return cryptoinventory.SeverityInfo
}

// dedupe keeps the last of each fingerprint, in first-seen order.
func dedupe(in []FindingInput) []FindingInput {
	at := map[string]int{}
	out := make([]FindingInput, 0, len(in))
	for _, f := range in {
		if i, ok := at[f.Fingerprint]; ok {
			out[i] = f
			continue
		}
		at[f.Fingerprint] = len(out)
		out = append(out, f)
	}
	return out
}

func newScanID(at time.Time) (string, error) {
	var b [16]byte
	ms := uint64(at.UnixMilli())
	for i := 5; i >= 0; i-- {
		b[i] = byte(ms)
		ms >>= 8
	}
	if _, err := rand.Read(b[6:]); err != nil {
		return "", fmt.Errorf("scan id: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// Ingest stores one upload. A default-branch scan upserts its findings by
// fingerprint and, unless partial, retires what the repository no longer
// reports; a scan of any other ref is kept as a record and changes no asset.
func (s *Store) Ingest(ctx context.Context, in ScanInput) (ScanRecord, error) {
	if s.inv == nil {
		return ScanRecord{}, errors.New("code inventory has no crypto inventory store")
	}
	if err := in.validate(); err != nil {
		return ScanRecord{}, err
	}
	at := in.At
	if at.IsZero() {
		at = time.Now()
	}
	at = at.UTC()
	tenant := stampTenant(in.Tenant)
	findings := dedupe(in.Findings)

	sourceID, err := s.sourceFor(ctx, tenant, in.Repository, at)
	if err != nil {
		return ScanRecord{}, err
	}
	rec := ScanRecord{SourceID: sourceID, Outcome: OutcomeRecorded}
	if in.DefaultBranch {
		matches, err := s.applyDefaultBranch(ctx, &rec, in, tenant, sourceID, findings, at)
		if err != nil {
			return ScanRecord{}, err
		}
		rec.KeyMatches = matches
	}
	if err := s.recordScan(ctx, &rec, in, tenant, findings, at); err != nil {
		return ScanRecord{}, err
	}
	return rec, nil
}

// sourceFor finds or creates the repository's source row.
func (s *Store) sourceFor(ctx context.Context, tenant, repository string, at time.Time) (string, error) {
	find := func() (string, error) {
		var id string
		err := s.db.QueryRowContext(ctx, s.q(`SELECT id FROM crypto_sources WHERE tenant = ? AND provider = ? AND name = ?`),
			tenant, cryptoinventory.ProviderRepository, repository).Scan(&id)
		return id, err
	}
	id, err := find()
	if err == nil {
		return id, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	src, err := s.inv.CreateSource(ctx, cryptoinventory.Source{
		Tenant: tenant, Provider: cryptoinventory.ProviderRepository, Name: repository,
		Scope: cryptoinventory.SourceScope{Repository: repository},
	}, at)
	if err != nil {
		// Two first uploads can race; the loser finds the winner's row.
		if id, ferr := find(); ferr == nil {
			return id, nil
		}
		return "", err
	}
	return src.ID, nil
}

func (s *Store) applyDefaultBranch(ctx context.Context, rec *ScanRecord, in ScanInput, tenant, sourceID string, findings []FindingInput, at time.Time) (int, error) {
	settings, err := s.inv.Policy(ctx, tenant)
	if err != nil {
		return 0, err
	}
	profile, ok := cryptopolicy.ProfileByName(settings.Profile)
	if !ok {
		profile = cryptopolicy.Default()
	}
	matches, err := s.matchKeys(ctx, tenant, findings, at)
	if err != nil {
		return 0, err
	}
	var result cryptoinventory.Result
	matched := 0
	for _, f := range findings {
		asset, links := buildAsset(f, in.Commit, profile, matches[f.Fingerprint], at)
		result.Assets = append(result.Assets, asset)
		result.Links = append(result.Links, links...)
		if len(links) > 0 {
			matched++
		}
	}
	rec.Outcome = OutcomeApplied
	if in.Partial {
		// A partial scan proves nothing about what it did not report, so the
		// store must retire nothing.
		rec.Outcome = OutcomePartial
		result.ServiceErrors = []cryptoinventory.ServiceError{{Service: "code-scan", Class: "partial_scan"}}
	}
	rec.Stats, err = s.inv.Apply(ctx, cryptoinventory.Refresh{Tenant: tenant, SourceID: sourceID, Result: result, At: at})
	if err != nil {
		return 0, err
	}
	return matched, nil
}

func buildAsset(f FindingInput, commit string, profile cryptopolicy.Profile, certs []string, at time.Time) (cryptoinventory.Asset, []cryptoinventory.Link) {
	readiness := cryptopolicy.Unknown
	if f.Algorithm != "" {
		if j := profile.Evaluate(f.Algorithm, cryptopolicy.Parameters{Bits: f.KeyBits, Curve: f.Curve}, at); j.Quantum != "" {
			readiness = j.Quantum
		}
	}
	sev := severityOf(f)
	attrs := cryptoinventory.Attributes{
		"finding_code": f.Code, "rule_id": f.RuleID, "severity": sev, "confidence": f.Confidence,
		"path": f.Path, "line": f.Line, "language": f.Language, "mode": f.Mode, "curve": f.Curve,
		"spki_sha256": f.SPKISHA256, "suppressed": f.Suppressed, "suppression_reason": f.SuppressionReason,
		"commit": commit,
	}
	var links []cryptoinventory.Link
	if f.SPKISHA256 != "" && f.Subtype == SubtypePrivateKey {
		attrs["key_match"] = cryptoinventory.KeyNotMatched
		if len(certs) > 0 {
			attrs["key_match"] = cryptoinventory.KeyMatched
			attrs["severity"] = cryptoinventory.SeverityCritical
			attrs["matched_certificate_ids"] = certs
			for _, c := range certs {
				links = append(links, cryptoinventory.Link{
					From:     cryptoinventory.Endpoint{Kind: cryptoinventory.KindCodeUsage, NativeID: f.Fingerprint},
					Relation: cryptoinventory.RelationSameKeyAs,
					To:       cryptoinventory.Endpoint{CertificateID: c},
				})
			}
		}
	}
	return cryptoinventory.Asset{
		Kind: cryptoinventory.KindCodeUsage, NativeID: f.Fingerprint, Name: fmt.Sprintf("%s:%d", f.Path, f.Line),
		Subtype: f.Subtype, Algorithm: f.Algorithm, StrengthBits: f.KeyBits, PQCReadiness: readiness, Attributes: attrs,
	}, links
}

func (s *Store) recordScan(ctx context.Context, rec *ScanRecord, in ScanInput, tenant string, findings []FindingInput, at time.Time) error {
	id, err := newScanID(at)
	if err != nil {
		return err
	}
	counts := map[string]int{}
	newFPs := []string{}
	newCount := 0
	for _, f := range findings {
		if !f.Suppressed {
			counts[severityOf(f)]++
		}
		if f.New {
			newCount++
			if len(newFPs) < maxNewFingerprints {
				newFPs = append(newFPs, f.Fingerprint)
			}
		}
	}
	countsJSON, err := json.Marshal(counts)
	if err != nil {
		return err
	}
	newJSON, err := json.Marshal(newFPs)
	if err != nil {
		return err
	}
	created := at.Format(scanTimeFormat)
	if _, err := s.db.ExecContext(ctx, s.q(`INSERT INTO code_scans (id, tenant, source_id, repository, commit_sha, ref,
		default_branch, scanner_version, ruleset_version, profile, partial, findings_total, findings_new, counts,
		new_fingerprints, outcome, api_key_id, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`),
		id, tenant, rec.SourceID, in.Repository, in.Commit, in.Ref, in.DefaultBranch, in.ScannerVersion, in.RulesetVersion,
		in.Profile, in.Partial, len(findings), newCount, string(countsJSON), string(newJSON), rec.Outcome, in.APIKeyID, created); err != nil {
		return fmt.Errorf("record code scan: %w", err)
	}
	rec.ID, rec.Tenant, rec.Repository, rec.Commit, rec.Ref = id, tenant, in.Repository, in.Commit, in.Ref
	rec.DefaultBranch, rec.Partial = in.DefaultBranch, in.Partial
	rec.ScannerVersion, rec.RulesetVersion, rec.Profile = in.ScannerVersion, in.RulesetVersion, in.Profile
	rec.FindingsTotal, rec.FindingsNew, rec.Counts, rec.NewFingerprints = len(findings), newCount, counts, newFPs
	rec.APIKeyID, rec.CreatedAt = in.APIKeyID, created
	return nil
}

const scanColumns = `id, tenant, source_id, repository, commit_sha, ref, default_branch, scanner_version, ruleset_version,
	profile, partial, findings_total, findings_new, counts, new_fingerprints, outcome, api_key_id, created_at`

func scanRow(row interface{ Scan(...any) error }) (ScanRecord, error) {
	var r ScanRecord
	var counts, fps string
	if err := row.Scan(&r.ID, &r.Tenant, &r.SourceID, &r.Repository, &r.Commit, &r.Ref, &r.DefaultBranch, &r.ScannerVersion,
		&r.RulesetVersion, &r.Profile, &r.Partial, &r.FindingsTotal, &r.FindingsNew, &counts, &fps, &r.Outcome, &r.APIKeyID,
		&r.CreatedAt); err != nil {
		return ScanRecord{}, err
	}
	r.Counts = map[string]int{}
	if err := json.Unmarshal([]byte(counts), &r.Counts); err != nil {
		return ScanRecord{}, fmt.Errorf("scan %s counts: %w", r.ID, err)
	}
	if err := json.Unmarshal([]byte(fps), &r.NewFingerprints); err != nil {
		return ScanRecord{}, fmt.Errorf("scan %s new fingerprints: %w", r.ID, err)
	}
	return r, nil
}

// Scans returns a repository's scans, newest first. Limit 0 means 50.
func (s *Store) Scans(ctx context.Context, scope cryptoinventory.Scope, sourceID string, limit int) ([]ScanRecord, error) {
	if limit <= 0 {
		limit = 50
	}
	query := `SELECT ` + scanColumns + ` FROM code_scans WHERE source_id = ?`
	args := []any{sourceID}
	if !scope.All {
		query += ` AND tenant = ?`
		args = append(args, scope.Tenant)
	}
	query += ` ORDER BY created_at DESC, id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, s.q(query), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ScanRecord{}
	for rows.Next() {
		r, err := scanRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Repositories lists the repository sources in scope with their latest scan,
// ordered by name.
func (s *Store) Repositories(ctx context.Context, scope cryptoinventory.Scope) ([]Repository, error) {
	query := `SELECT id, tenant, name FROM crypto_sources WHERE provider = ?`
	args := []any{cryptoinventory.ProviderRepository}
	if !scope.All {
		query += ` AND tenant = ?`
		args = append(args, scope.Tenant)
	}
	query += ` ORDER BY name, id`
	rows, err := s.db.QueryContext(ctx, s.q(query), args...)
	if err != nil {
		return nil, err
	}
	var out []Repository
	for rows.Next() {
		var r Repository
		if err := rows.Scan(&r.SourceID, &r.Tenant, &r.Name); err != nil {
			_ = rows.Close()
			return nil, err
		}
		out = append(out, r)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	for i := range out {
		last, err := s.latestScan(ctx, out[i].Tenant, out[i].SourceID)
		if err != nil {
			return nil, err
		}
		out[i].LastScan = last
	}
	return out, nil
}

func (s *Store) latestScan(ctx context.Context, tenant, sourceID string) (*ScanRecord, error) {
	r, err := scanRow(s.db.QueryRowContext(ctx, s.q(`SELECT `+scanColumns+` FROM code_scans WHERE tenant = ? AND source_id = ?
		ORDER BY created_at DESC, id DESC LIMIT 1`), tenant, sourceID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}
