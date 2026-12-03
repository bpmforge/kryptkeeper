// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package cryptoinventory

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// schema mirrors migrations 000389, 000390, 000393 and 000397 (000391 is sourceSchema, 000392 and 000395 policySchema) (G-33: every DB-backed store
// self-heals its own schema).
const schema = `
CREATE TABLE IF NOT EXISTS crypto_assets (
    id               TEXT PRIMARY KEY,
    tenant           TEXT NOT NULL DEFAULT '',
    kind             TEXT NOT NULL CHECK (kind IN ('key', 'secret', 'protected_resource', 'code_usage', 'radio_link')),
    source_id        TEXT NOT NULL,
    native_id        TEXT NOT NULL,
    name             TEXT NOT NULL DEFAULT '',
    subtype          TEXT NOT NULL DEFAULT '',
    account          TEXT NOT NULL DEFAULT '',
    region           TEXT NOT NULL DEFAULT '',
    algorithm        TEXT NOT NULL DEFAULT '',
    strength_bits    INTEGER NOT NULL DEFAULT 0,
    usage            TEXT NOT NULL DEFAULT '',
    state            TEXT NOT NULL DEFAULT '',
    custody          TEXT NOT NULL DEFAULT '',
    encryption       TEXT NOT NULL DEFAULT '',
    rotation_enabled BOOLEAN,
    rotation_days    INTEGER,
    pqc_readiness    TEXT NOT NULL DEFAULT 'unknown',
    attributes       TEXT NOT NULL DEFAULT '{}',
    first_seen_at    TEXT NOT NULL,
    last_seen_at     TEXT NOT NULL,
    currently_active BOOLEAN NOT NULL DEFAULT TRUE,
    removed_at       TEXT,
    UNIQUE (tenant, source_id, kind, native_id)
);
CREATE INDEX IF NOT EXISTS idx_crypto_assets_source ON crypto_assets (tenant, source_id, currently_active);
CREATE INDEX IF NOT EXISTS idx_crypto_assets_kind ON crypto_assets (tenant, kind, currently_active);
CREATE TABLE IF NOT EXISTS crypto_asset_relations (
    tenant        TEXT NOT NULL DEFAULT '',
    from_type     TEXT NOT NULL,
    from_id       TEXT NOT NULL,
    relation      TEXT NOT NULL CHECK (relation IN ('protects', 'wraps', 'stored_in', 'used_by', 'same_key_as', 'paired_with')),
    to_type       TEXT NOT NULL,
    to_id         TEXT NOT NULL,
    source_id     TEXT NOT NULL,
    first_seen_at TEXT NOT NULL,
    last_seen_at  TEXT NOT NULL,
    PRIMARY KEY (tenant, from_type, from_id, relation, to_type, to_id)
);
CREATE INDEX IF NOT EXISTS idx_crypto_asset_relations_to ON crypto_asset_relations (tenant, to_type, to_id);
CREATE INDEX IF NOT EXISTS idx_crypto_asset_relations_source ON crypto_asset_relations (tenant, source_id);`

var ErrNotFound = errors.New("crypto asset not found")

// Scope bounds a read to one tenant, or to every tenant for a platform-wide
// caller. The zero value is the default tenant, never all of them.
type Scope struct {
	Tenant string
	All    bool
}

// Store persists crypto assets and their relations.
type Store struct {
	db       *sql.DB
	postgres bool
}

func NewStore(db *sql.DB, postgres bool) *Store { return &Store{db: db, postgres: postgres} }

func (s *Store) EnsureSchema(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, schema+sourceSchema+policySchema); err != nil {
		return fmt.Errorf("crypto inventory schema: %w", err)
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

// Refresh is one collector run for one source of one tenant.
type Refresh struct {
	Tenant   string
	SourceID string
	Result   Result
	At       time.Time
	// Subtypes limits retirement to existing assets of these subtypes, and to
	// relations that touch one. Several blocks (Bluetooth, host storage) share
	// the agent's one source; without a scope each would retire the other's
	// assets. nil means the whole source.
	Subtypes []string
}

// Stats summarizes what a refresh changed.
type Stats struct {
	Seen             int  `json:"seen"`
	Added            int  `json:"added"`
	Placeholders     int  `json:"placeholders"`
	Relations        int  `json:"relations"`
	Retired          int  `json:"retired"`
	RelationsRetired int  `json:"relations_retired"`
	Partial          bool `json:"partial"`
}

type assetKey struct{ kind, native string }

type existingAsset struct {
	id      string
	subtype string
	active  bool
}

type relationKey struct{ fromType, fromID, relation, toType, toID string }

// Apply upserts what a run saw and, only when every service was read, retires
// what it no longer saw. Retirement compares the ids seen in this run, never
// timestamps, and never leaves the (tenant, source) it was given.
func (s *Store) Apply(ctx context.Context, r Refresh) (Stats, error) {
	stats := Stats{Partial: r.Result.Partial()}
	if r.SourceID == "" {
		return stats, errors.New("refresh has no source id")
	}
	assets := map[assetKey]Asset{}
	order := make([]assetKey, 0, len(r.Result.Assets))
	for _, a := range r.Result.Assets {
		if err := a.validate(); err != nil {
			return stats, fmt.Errorf("refused asset: %w", err)
		}
		k := assetKey{a.Kind, a.NativeID}
		if _, dup := assets[k]; !dup {
			order = append(order, k)
		}
		assets[k] = a
	}
	ts := r.At.UTC().Format(time.RFC3339)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return stats, err
	}
	defer func() { _ = tx.Rollback() }()

	existing, err := s.existingAssets(ctx, tx, r.Tenant, r.SourceID)
	if err != nil {
		return stats, err
	}
	seen := map[assetKey]string{}
	for _, k := range order {
		a := assets[k]
		prev, ok := existing[k]
		if ok {
			if err := s.updateAsset(ctx, tx, prev.id, r.Tenant, a, ts); err != nil {
				return stats, err
			}
			seen[k] = prev.id
		} else {
			id, err := newID(r.At)
			if err != nil {
				return stats, err
			}
			if err := s.insertAsset(ctx, tx, id, r.Tenant, r.SourceID, a, ts); err != nil {
				return stats, err
			}
			seen[k] = id
			stats.Added++
		}
		stats.Seen++
	}

	resolve := func(e Endpoint) (string, string, error) {
		if e.CertificateID != "" {
			if err := checkText("certificate id", e.CertificateID, maxColumnLen); err != nil {
				return "", "", err
			}
			return TypeCertificate, e.CertificateID, nil
		}
		k := assetKey{e.Kind, e.NativeID}
		if id, ok := seen[k]; ok {
			return TypeAsset, id, nil
		}
		if e.Kind != KindKey {
			return "", "", fmt.Errorf("relation names a %s that was not listed", e.Kind)
		}
		placeholder := Asset{Kind: KindKey, NativeID: e.NativeID, State: StateNotVisible, PQCReadiness: "unknown"}
		if err := placeholder.validate(); err != nil {
			return "", "", err
		}
		if prev, ok := existing[k]; ok {
			// A partial run proves nothing about the key, so its facts stay.
			query := `UPDATE crypto_assets SET last_seen_at = ?, currently_active = ?, removed_at = NULL`
			args := []any{ts, true}
			if !stats.Partial {
				query += `, state = ?`
				args = append(args, StateNotVisible)
			}
			args = append(args, r.Tenant, prev.id)
			if _, err := tx.ExecContext(ctx, s.q(query+` WHERE tenant = ? AND id = ?`), args...); err != nil {
				return "", "", err
			}
			seen[k] = prev.id
		} else {
			id, err := newID(r.At)
			if err != nil {
				return "", "", err
			}
			if err := s.insertAsset(ctx, tx, id, r.Tenant, r.SourceID, placeholder, ts); err != nil {
				return "", "", err
			}
			seen[k] = id
		}
		stats.Placeholders++
		return TypeAsset, seen[k], nil
	}

	seenRelations := map[relationKey]bool{}
	upsert := s.q(`INSERT INTO crypto_asset_relations
		(tenant, from_type, from_id, relation, to_type, to_id, source_id, first_seen_at, last_seen_at)
		VALUES (?,?,?,?,?,?,?,?,?)
		ON CONFLICT (tenant, from_type, from_id, relation, to_type, to_id)
		DO UPDATE SET source_id = excluded.source_id, last_seen_at = excluded.last_seen_at`)
	for _, l := range r.Result.Links {
		if !validRelation(l.Relation) {
			return stats, fmt.Errorf("unknown relation %q", l.Relation)
		}
		fromType, fromID, err := resolve(l.From)
		if err != nil {
			return stats, err
		}
		toType, toID, err := resolve(l.To)
		if err != nil {
			return stats, err
		}
		k := relationKey{fromType, fromID, l.Relation, toType, toID}
		if seenRelations[k] {
			continue
		}
		seenRelations[k] = true
		if _, err := tx.ExecContext(ctx, upsert, r.Tenant, fromType, fromID, l.Relation, toType, toID, r.SourceID, ts, ts); err != nil {
			return stats, err
		}
		stats.Relations++
	}

	if !stats.Partial {
		kept := map[string]bool{}
		for _, id := range seen {
			kept[id] = true
		}
		var scoped map[string]bool
		if r.Subtypes != nil {
			scoped = map[string]bool{}
			for _, st := range r.Subtypes {
				scoped[st] = true
			}
		}
		inScope := map[string]bool{}
		for _, prev := range existing {
			if scoped == nil || scoped[prev.subtype] {
				inScope[prev.id] = true
			}
		}
		for _, prev := range existing {
			if !prev.active || kept[prev.id] || !inScope[prev.id] {
				continue
			}
			if _, err := tx.ExecContext(ctx, s.q(`UPDATE crypto_assets SET currently_active = ?, removed_at = ?
				WHERE tenant = ? AND source_id = ? AND id = ?`), false, ts, r.Tenant, r.SourceID, prev.id); err != nil {
				return stats, err
			}
			stats.Retired++
		}
		n, err := s.retireRelations(ctx, tx, r.Tenant, r.SourceID, seenRelations, scoped == nil, inScope)
		if err != nil {
			return stats, err
		}
		stats.RelationsRetired = n
	}
	if err := tx.Commit(); err != nil {
		return stats, err
	}
	return stats, nil
}

func (s *Store) existingAssets(ctx context.Context, tx *sql.Tx, tenant, sourceID string) (map[assetKey]existingAsset, error) {
	rows, err := tx.QueryContext(ctx, s.q(`SELECT id, kind, native_id, subtype, currently_active FROM crypto_assets
		WHERE tenant = ? AND source_id = ?`), tenant, sourceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[assetKey]existingAsset{}
	for rows.Next() {
		var k assetKey
		var e existingAsset
		if err := rows.Scan(&e.id, &k.kind, &k.native, &e.subtype, &e.active); err != nil {
			return nil, err
		}
		out[k] = e
	}
	return out, rows.Err()
}

func (s *Store) retireRelations(ctx context.Context, tx *sql.Tx, tenant, sourceID string, keep map[relationKey]bool, whole bool, inScope map[string]bool) (int, error) {
	rows, err := tx.QueryContext(ctx, s.q(`SELECT from_type, from_id, relation, to_type, to_id FROM crypto_asset_relations
		WHERE tenant = ? AND source_id = ?`), tenant, sourceID)
	if err != nil {
		return 0, err
	}
	var gone []relationKey
	for rows.Next() {
		var k relationKey
		if err := rows.Scan(&k.fromType, &k.fromID, &k.relation, &k.toType, &k.toID); err != nil {
			_ = rows.Close()
			return 0, err
		}
		// A scoped run owns a relation only through an end it may retire; a
		// certificate end is never in scope.
		owned := whole || (k.fromType == TypeAsset && inScope[k.fromID]) || (k.toType == TypeAsset && inScope[k.toID])
		if owned && !keep[k] {
			gone = append(gone, k)
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return 0, err
	}
	for _, k := range gone {
		if _, err := tx.ExecContext(ctx, s.q(`DELETE FROM crypto_asset_relations WHERE tenant = ? AND source_id = ?
			AND from_type = ? AND from_id = ? AND relation = ? AND to_type = ? AND to_id = ?`),
			tenant, sourceID, k.fromType, k.fromID, k.relation, k.toType, k.toID); err != nil {
			return 0, err
		}
	}
	return len(gone), nil
}

func (s *Store) insertAsset(ctx context.Context, tx *sql.Tx, id, tenant, sourceID string, a Asset, ts string) error {
	attrs, err := a.Attributes.encode()
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, s.q(`INSERT INTO crypto_assets
		(id, tenant, kind, source_id, native_id, name, subtype, account, region, algorithm, strength_bits, usage, state,
		 custody, encryption, rotation_enabled, rotation_days, pqc_readiness, attributes, first_seen_at, last_seen_at, currently_active)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`),
		id, tenant, a.Kind, sourceID, a.NativeID, a.Name, a.Subtype, a.Account, a.Region, a.Algorithm, a.StrengthBits,
		a.Usage, a.State, a.Custody, a.Encryption, a.RotationEnabled, a.RotationDays, readinessOrUnknown(a.PQCReadiness),
		attrs, ts, ts, true)
	return err
}

func (s *Store) updateAsset(ctx context.Context, tx *sql.Tx, id, tenant string, a Asset, ts string) error {
	attrs, err := a.Attributes.encode()
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, s.q(`UPDATE crypto_assets SET name = ?, subtype = ?, account = ?, region = ?, algorithm = ?,
		strength_bits = ?, usage = ?, state = ?, custody = ?, encryption = ?, rotation_enabled = ?, rotation_days = ?,
		pqc_readiness = ?, attributes = ?, last_seen_at = ?, currently_active = ?, removed_at = NULL
		WHERE tenant = ? AND id = ?`),
		a.Name, a.Subtype, a.Account, a.Region, a.Algorithm, a.StrengthBits, a.Usage, a.State, a.Custody, a.Encryption,
		a.RotationEnabled, a.RotationDays, readinessOrUnknown(a.PQCReadiness), attrs, ts, true, tenant, id)
	return err
}

func readinessOrUnknown(v string) string {
	if v == "" {
		return "unknown"
	}
	return v
}

const assetColumns = `id, tenant, kind, source_id, native_id, name, subtype, account, region, algorithm, strength_bits,
	usage, state, custody, encryption, rotation_enabled, rotation_days, pqc_readiness, attributes, first_seen_at,
	last_seen_at, currently_active, removed_at`

func scanAsset(row interface{ Scan(...any) error }) (Asset, error) {
	var a Asset
	var rotation sql.NullBool
	var days sql.NullInt64
	var attrs string
	var removed sql.NullString
	if err := row.Scan(&a.ID, &a.Tenant, &a.Kind, &a.SourceID, &a.NativeID, &a.Name, &a.Subtype, &a.Account, &a.Region,
		&a.Algorithm, &a.StrengthBits, &a.Usage, &a.State, &a.Custody, &a.Encryption, &rotation, &days, &a.PQCReadiness,
		&attrs, &a.FirstSeenAt, &a.LastSeenAt, &a.CurrentlyActive, &removed); err != nil {
		return Asset{}, err
	}
	if rotation.Valid {
		a.RotationEnabled = &rotation.Bool
	}
	if days.Valid {
		n := int(days.Int64)
		a.RotationDays = &n
	}
	a.RemovedAt = removed.String
	a.Attributes = Attributes{}
	if err := json.Unmarshal([]byte(attrs), &a.Attributes); err != nil {
		return Asset{}, fmt.Errorf("asset %s attributes: %w", a.ID, err)
	}
	return a, nil
}

// Get returns one asset visible in scope. An asset of another tenant is
// ErrNotFound, so its existence is not disclosed.
func (s *Store) Get(ctx context.Context, scope Scope, id string) (Asset, error) {
	query := `SELECT ` + assetColumns + ` FROM crypto_assets WHERE id = ?`
	args := []any{id}
	if !scope.All {
		query += ` AND tenant = ?`
		args = append(args, scope.Tenant)
	}
	a, err := scanAsset(s.db.QueryRowContext(ctx, s.q(query), args...))
	if errors.Is(err, sql.ErrNoRows) {
		return Asset{}, ErrNotFound
	}
	return a, err
}

// Filter selects assets. Empty fields do not filter; Limit 0 means no limit.
type Filter struct {
	Scope          Scope
	Kind           string
	Subtype        string
	SourceID       string
	Custody        string
	Encryption     string
	Query          string // substring of name or native id, case-insensitive
	IncludeRetired bool
	AfterID        string // cursor: ids greater than this
	Limit          int
}

// List returns assets ordered by id.
func (s *Store) List(ctx context.Context, f Filter) ([]Asset, error) {
	query := `SELECT ` + assetColumns + ` FROM crypto_assets WHERE 1 = 1`
	var args []any
	add := func(cond string, v ...any) {
		query += ` AND ` + cond
		args = append(args, v...)
	}
	if !f.Scope.All {
		add(`tenant = ?`, f.Scope.Tenant)
	}
	if !f.IncludeRetired {
		add(`currently_active = ?`, true)
	}
	for _, c := range [...]struct{ col, v string }{
		{"kind", f.Kind}, {"subtype", f.Subtype}, {"source_id", f.SourceID}, {"custody", f.Custody}, {"encryption", f.Encryption},
	} {
		if c.v != "" {
			add(c.col+` = ?`, c.v)
		}
	}
	if f.Query != "" {
		like := "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(strings.ToLower(f.Query)) + "%"
		add(`(LOWER(name) LIKE ? ESCAPE '\' OR LOWER(native_id) LIKE ? ESCAPE '\')`, like, like)
	}
	if f.AfterID != "" {
		add(`id > ?`, f.AfterID)
	}
	query += ` ORDER BY id`
	if f.Limit > 0 {
		query += ` LIMIT ?`
		args = append(args, f.Limit)
	}
	rows, err := s.db.QueryContext(ctx, s.q(query), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Asset{}
	for rows.Next() {
		a, err := scanAsset(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// Relations returns every relation in scope, or those touching assetID in
// either direction when it is set.
func (s *Store) Relations(ctx context.Context, scope Scope, assetID string) ([]Relation, error) {
	query := `SELECT tenant, from_type, from_id, relation, to_type, to_id, source_id, first_seen_at, last_seen_at
		FROM crypto_asset_relations WHERE 1 = 1`
	var args []any
	if !scope.All {
		query += ` AND tenant = ?`
		args = append(args, scope.Tenant)
	}
	if assetID != "" {
		query += ` AND ((from_type = ? AND from_id = ?) OR (to_type = ? AND to_id = ?))`
		args = append(args, TypeAsset, assetID, TypeAsset, assetID)
	}
	query += ` ORDER BY from_id, relation, to_id`
	rows, err := s.db.QueryContext(ctx, s.q(query), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Relation{}
	for rows.Next() {
		var r Relation
		if err := rows.Scan(&r.Tenant, &r.FromType, &r.FromID, &r.Relation, &r.ToType, &r.ToID, &r.SourceID,
			&r.FirstSeenAt, &r.LastSeenAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// DeleteInventory removes everything one source of one tenant collected.
func (s *Store) DeleteInventory(ctx context.Context, tenant, sourceID string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, table := range []string{"crypto_asset_relations", "crypto_assets"} {
		if _, err := tx.ExecContext(ctx, s.q(`DELETE FROM `+table+` WHERE tenant = ? AND source_id = ?`), tenant, sourceID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// newID returns a ULID: 48 bits of milliseconds and 80 random bits in
// Crockford base32, so ids sort by creation time and page stably.
func newID(at time.Time) (string, error) {
	var b [16]byte
	binary.BigEndian.PutUint64(b[:8], uint64(at.UnixMilli())<<16)
	if _, err := rand.Read(b[6:]); err != nil {
		return "", fmt.Errorf("asset id: %w", err)
	}
	const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	hi, lo := binary.BigEndian.Uint64(b[:8]), binary.BigEndian.Uint64(b[8:])
	var out [26]byte
	for i := 25; i >= 0; i-- {
		out[i] = alphabet[lo&31]
		lo = lo>>5 | hi<<59
		hi >>= 5
	}
	return string(out[:]), nil
}
