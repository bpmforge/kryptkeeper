// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package credversions keeps versioned envelopes for the outbound credentials
// Kryptkeeper stores for its own automation, and the rotation policy of each
// (W47-02, D-341, D-385; migration 000409).
//
// # Model
//
// A credential is named by (tenant, ref), where ref is the id of its row in
// outbound_credentials. It has at most one version in each slot:
//
//	pending   a rotation that has been started but has not switched
//	current   the version every target resolves
//	previous  the version before the last switch, kept until the new one is
//	          verified and the grace period has passed
//
// A credential that was never rotated has no rows here; Current then returns
// the envelope in outbound_credentials, so nothing has to be backfilled.
//
// # Interface for W47-04, W47-05 and W47-07
//
//	Current(ctx, tenant, ref)                    the envelope to resolve now
//	BeginRotation(ctx, tenant, ref, envelope)    stage a new envelope as pending;
//	                                             ErrPreviousBusy if the previous
//	                                             slot (or pending) is taken
//	Switch(ctx, tenant, ref, grace)              pending becomes current, current
//	                                             becomes previous (one transaction)
//	MarkVerified(ctx, tenant, ref)               the new current passed its check
//	SwitchBack(ctx, tenant, ref)                 previous becomes current again and
//	                                             the failed one is dropped (one
//	                                             transaction)
//	Abort(ctx, tenant, ref)                      drop a pending version before Switch
//	Purge(ctx, tenant, ref) / PurgeDue(ctx)      drop previous, only after verify (PurgeDue: tests and tools; the hub sweeps through credrotate.Rotator.Finalize)
//	                                             and the grace period
//	GetPolicy, SetPolicy, RecordResult           the rotation policy
//
// Callers seal the secret first with the outbound credential store's
// encryption and pass the sealed envelope; this package never sees plaintext.
// To reach the existing readers, Switch and SwitchBack also write the new
// current envelope into outbound_credentials.envelope in the same transaction,
// so Resolve on the outbound store and Current here always agree.
//
// # Guarantees
//
//   - A target never resolves to no credential. Every move of a slot is one
//     transaction in which a current version exists before and after; a
//     crash or error between steps rolls the whole move back.
//   - Only one rotation per credential at a time: the previous and pending
//     slots are single-occupancy partial unique indexes in the database.
//   - No column holds a plaintext secret. An envelope must be well-formed
//     sealed data (and, when the store is built WithEnvelopeCheck, must
//     authenticate under the store key); anything else is refused and never
//     echoed in an error.
//   - A Version prints without its envelope.
package credversions

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// Defaults from D-384 and D-385.
const (
	DefaultGrace      = 24 * time.Hour
	DefaultMaxAgeDays = 90
	maxAgeDaysLimit   = 3650
	maxOwnerLen       = 128

	// The envelope layout is salt(16) || nonce(12) || ciphertext || tag(16).
	minEnvelopeBytes = 16 + 12 + 16
	maxEnvelopeBytes = 1 << 20
)

// Status is the slot a version occupies.
type Status string

const (
	StatusPending  Status = "pending"
	StatusCurrent  Status = "current"
	StatusPrevious Status = "previous"
)

// Result is the outcome of the last rotation, shown on the policy.
type Result string

const (
	ResultSucceeded    Result = "succeeded"
	ResultFailed       Result = "failed"
	ResultRolledBack   Result = "rolled_back"
	ResultVerifyFailed Result = "verify_failed"
)

var validResults = map[Result]bool{ResultSucceeded: true, ResultFailed: true, ResultRolledBack: true, ResultVerifyFailed: true}

var (
	ErrNotFound        = errors.New("credversions: credential not found")
	ErrNotRotatable    = errors.New("credversions: credential has no local envelope to version")
	ErrInvalidEnvelope = errors.New("credversions: not a sealed envelope")
	ErrPreviousBusy    = errors.New("credversions: previous slot is not free; finish or switch back the last rotation first")
	ErrNoPending       = errors.New("credversions: no pending version")
	ErrNoPrevious      = errors.New("credversions: no previous version")
	ErrNotVerified     = errors.New("credversions: current version is not verified yet")
	ErrGraceActive     = errors.New("credversions: grace period has not passed")
	ErrInvalidPolicy   = errors.New("credversions: invalid rotation policy")
)

// Version is one stored version. Envelope is sealed data; String and GoString
// leave it out so a Version in a log line or an error stays harmless.
type Version struct {
	Tenant, Ref    string
	Number         int // 0 means the envelope in outbound_credentials, never rotated
	Status         Status
	Envelope       string
	CreatedAt      time.Time
	VerifiedAt     time.Time // zero until MarkVerified
	GraceExpiresAt time.Time // set on a previous version only
}

func (v Version) String() string {
	return fmt.Sprintf("credversions.Version{%s/%s v%d %s}", v.Tenant, v.Ref, v.Number, v.Status)
}

// GoString keeps %#v from printing the envelope.
func (v Version) GoString() string { return v.String() }

// Policy is the rotation policy of one credential. Stored is false for the
// default a credential has before anyone sets one.
type Policy struct {
	Tenant, Ref  string
	MaxAgeDays   int
	Owner        string
	LastResult   Result
	LastResultAt time.Time
	Stored       bool
}

// Option configures a Store.
type Option func(*Store)

// WithEnvelopeCheck makes the store refuse an envelope the check rejects. The
// check should open the envelope with the store key (GCM authenticates it), so
// a plaintext secret that happens to look like base64 is refused. The check
// must not return the envelope or any plaintext in its error.
func WithEnvelopeCheck(check func(envelope string) error) Option {
	return func(s *Store) { s.check = check }
}

// WithClock replaces the clock, for tests.
func WithClock(now func() time.Time) Option { return func(s *Store) { s.now = now } }

// Store is the versioned credential store.
type Store struct {
	db       *sql.DB
	postgres bool
	check    func(string) error
	now      func() time.Time
	mu       sync.Mutex // serialises writers inside one process; the indexes cover the rest

	// step is a test seam called between the statements of a move; an error
	// from it behaves like a crash at that point.
	step func(name string) error
}

// NewStore returns a store over a database that has migration 000409 applied.
func NewStore(db *sql.DB, postgres bool, opts ...Option) *Store {
	s := &Store{db: db, postgres: postgres, now: time.Now}
	for _, o := range opts {
		o(s)
	}
	return s
}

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

func (s *Store) stamp() string { return s.now().UTC().Format(time.RFC3339) }

func parseTime(v string) time.Time {
	t, err := time.Parse(time.RFC3339, v)
	if err != nil {
		return time.Time{}
	}
	return t
}

func (s *Store) stepHook(name string) error {
	if s.step == nil {
		return nil
	}
	return s.step(name)
}

// validEnvelope refuses anything that cannot be a sealed envelope. The error
// never contains the value.
func (s *Store) validEnvelope(envelope string) error {
	if len(envelope) > maxEnvelopeBytes*2 {
		return ErrInvalidEnvelope
	}
	raw, err := base64.StdEncoding.DecodeString(envelope)
	if err != nil || len(raw) < minEnvelopeBytes || len(raw) > maxEnvelopeBytes {
		return ErrInvalidEnvelope
	}
	if s.check != nil {
		if err := s.check(envelope); err != nil {
			return ErrInvalidEnvelope
		}
	}
	return nil
}

const versionCols = `version, status, envelope, created_at, verified_at, grace_expires_at`

func scanVersion(tenant, ref string, sc interface{ Scan(...any) error }) (Version, error) {
	v := Version{Tenant: tenant, Ref: ref}
	var status, created, verified, grace string
	if err := sc.Scan(&v.Number, &status, &v.Envelope, &created, &verified, &grace); err != nil {
		return Version{}, err
	}
	v.Status = Status(status)
	v.CreatedAt, v.VerifiedAt, v.GraceExpiresAt = parseTime(created), parseTime(verified), parseTime(grace)
	return v, nil
}

// Current returns the version targets resolve now: the current row, else the
// envelope in outbound_credentials (Number 0). It is one statement, so it
// sees one snapshot and cannot fall between a demotion and a promotion.
func (s *Store) Current(ctx context.Context, tenant, ref string) (Version, error) {
	row := s.db.QueryRowContext(ctx, s.q(`
		SELECT version, status, envelope, created_at, verified_at, grace_expires_at
		  FROM credential_versions WHERE tenant = ? AND ref = ? AND status = 'current'
		UNION ALL
		SELECT 0, 'current', o.envelope, o.created_at, '', ''
		  FROM outbound_credentials o
		 WHERE o.id = ? AND o.tenant = ? AND COALESCE(o.source, 'local') = 'local' AND o.envelope <> ''
		   AND NOT EXISTS (SELECT 1 FROM credential_versions c WHERE c.tenant = ? AND c.ref = ? AND c.status = 'current')`),
		tenant, ref, ref, tenant, tenant, ref)
	v, err := scanVersion(tenant, ref, row)
	if errors.Is(err, sql.ErrNoRows) {
		return Version{}, ErrNotFound
	}
	return v, err
}

// Versions lists every stored version of a credential, newest first. A
// never-rotated credential has none.
func (s *Store) Versions(ctx context.Context, tenant, ref string) ([]Version, error) {
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT `+versionCols+` FROM credential_versions WHERE tenant = ? AND ref = ? ORDER BY version DESC`), tenant, ref)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Version
	for rows.Next() {
		v, err := scanVersion(tenant, ref, rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *Store) inTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback() // no-op once committed; the commit error is returned
		return err
	}
	return tx.Commit()
}

func (s *Store) slotCount(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, tenant, ref string, statuses ...Status) (int, error) {
	n := 0
	for _, st := range statuses {
		var c int
		if err := q.QueryRowContext(ctx, s.q(`SELECT COUNT(*) FROM credential_versions WHERE tenant = ? AND ref = ? AND status = ?`), tenant, ref, string(st)).Scan(&c); err != nil {
			return 0, err
		}
		n += c
	}
	return n, nil
}

// BeginRotation stages newEnvelope as the pending version. It fails with
// ErrPreviousBusy while a previous or pending version exists, so a credential
// with no free previous slot cannot start a rotation. The first rotation of a
// never-rotated credential first records its existing envelope as version 1.
func (s *Store) BeginRotation(ctx context.Context, tenant, ref, newEnvelope string) (Version, error) {
	if err := s.validEnvelope(newEnvelope); err != nil {
		return Version{}, err
	}
	var out Version
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		if busy, err := s.slotCount(ctx, tx, tenant, ref, StatusPrevious, StatusPending); err != nil {
			return err
		} else if busy > 0 {
			return ErrPreviousBusy
		}
		now := s.stamp()
		var next int
		if err := tx.QueryRowContext(ctx, s.q(`SELECT COALESCE(MAX(version), 0) FROM credential_versions WHERE tenant = ? AND ref = ?`), tenant, ref).Scan(&next); err != nil {
			return err
		}
		if cur, err := s.slotCount(ctx, tx, tenant, ref, StatusCurrent); err != nil {
			return err
		} else if cur == 0 {
			var base, createdAt string
			err := tx.QueryRowContext(ctx, s.q(`SELECT envelope, created_at FROM outbound_credentials WHERE id = ? AND tenant = ? AND COALESCE(source, 'local') = 'local'`), ref, tenant).Scan(&base, &createdAt)
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			} else if err != nil {
				return err
			}
			if s.validEnvelope(base) != nil {
				return ErrNotRotatable // empty, an expired bootstrap marker, or not sealed data
			}
			next++
			if _, err := tx.ExecContext(ctx, s.q(`INSERT INTO credential_versions (tenant, ref, version, status, envelope, created_at) VALUES (?, ?, ?, 'current', ?, ?)`), tenant, ref, next, base, createdAt); err != nil {
				return mapBusy(err)
			}
		}
		next++
		if _, err := tx.ExecContext(ctx, s.q(`INSERT INTO credential_versions (tenant, ref, version, status, envelope, created_at) VALUES (?, ?, ?, 'pending', ?, ?)`), tenant, ref, next, newEnvelope, now); err != nil {
			return mapBusy(err)
		}
		out = Version{Tenant: tenant, Ref: ref, Number: next, Status: StatusPending, Envelope: newEnvelope, CreatedAt: parseTime(now)}
		return nil
	})
	if err != nil {
		return Version{}, err
	}
	return out, nil
}

// mapBusy turns a unique-index violation (another writer took the slot first,
// possibly on another hub) into ErrPreviousBusy.
func mapBusy(err error) error {
	m := strings.ToLower(err.Error())
	if strings.Contains(m, "unique") || strings.Contains(m, "duplicate key") {
		return ErrPreviousBusy
	}
	return err
}

// exec1 runs a write that must change exactly one row; any other count is notOne.
func (s *Store) exec1(ctx context.Context, tx *sql.Tx, notOne error, query string, args ...any) error {
	res, err := tx.ExecContext(ctx, s.q(query), args...)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return notOne
	}
	return nil
}

// setBase keeps outbound_credentials.envelope equal to the current version, so
// every reader of that table resolves what Current returns.
func (s *Store) setBase(ctx context.Context, tx *sql.Tx, tenant, ref, envelope, now string) error {
	return s.exec1(ctx, tx, ErrNotFound, `UPDATE outbound_credentials SET envelope = ?, updated_at = ?, secret_changed_at = ?, secret_changed_approx = ?
		WHERE id = ? AND tenant = ? AND COALESCE(source, 'local') = 'local'`, envelope, now, now, false, ref, tenant)
}

// Switch makes the pending version current and the current version previous,
// with the previous kept until now+grace (DefaultGrace when grace <= 0). The
// whole move is one transaction; on any error nothing changes.
func (s *Store) Switch(ctx context.Context, tenant, ref string, grace time.Duration) (Version, error) {
	if grace <= 0 {
		grace = DefaultGrace
	}
	var out Version
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		var pendingEnv string
		err := tx.QueryRowContext(ctx, s.q(`SELECT envelope FROM credential_versions WHERE tenant = ? AND ref = ? AND status = 'pending'`), tenant, ref).Scan(&pendingEnv)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNoPending
		} else if err != nil {
			return err
		}
		now := s.now().UTC()
		if err := s.exec1(ctx, tx, ErrNotFound, `UPDATE credential_versions SET status = 'previous', grace_expires_at = ? WHERE tenant = ? AND ref = ? AND status = 'current'`, now.Add(grace).Format(time.RFC3339), tenant, ref); err != nil {
			return err
		}
		if err := s.stepHook("demoted"); err != nil {
			return err
		}
		if err := s.exec1(ctx, tx, ErrNoPending, `UPDATE credential_versions SET status = 'current', verified_at = '' WHERE tenant = ? AND ref = ? AND status = 'pending'`, tenant, ref); err != nil {
			return err
		}
		if err := s.stepHook("promoted"); err != nil {
			return err
		}
		if err := s.setBase(ctx, tx, tenant, ref, pendingEnv, now.Format(time.RFC3339)); err != nil {
			return err
		}
		return s.stepHook("base")
	})
	if err != nil {
		return Version{}, err
	}
	out, err = s.Current(ctx, tenant, ref)
	return out, err
}

// MarkVerified records that the current version passed its check with the
// credential (a login, a scan). Purge needs it.
func (s *Store) MarkVerified(ctx context.Context, tenant, ref string) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		return s.exec1(ctx, tx, ErrNotFound, `UPDATE credential_versions SET verified_at = ? WHERE tenant = ? AND ref = ? AND status = 'current'`, s.stamp(), tenant, ref)
	})
}

// SwitchBack makes the previous version current again and drops the version
// it replaces (the one that failed). One transaction.
func (s *Store) SwitchBack(ctx context.Context, tenant, ref string) (Version, error) {
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		var prevEnv string
		err := tx.QueryRowContext(ctx, s.q(`SELECT envelope FROM credential_versions WHERE tenant = ? AND ref = ? AND status = 'previous'`), tenant, ref).Scan(&prevEnv)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNoPrevious
		} else if err != nil {
			return err
		}
		if err := s.exec1(ctx, tx, ErrNotFound, `DELETE FROM credential_versions WHERE tenant = ? AND ref = ? AND status = 'current'`, tenant, ref); err != nil {
			return err
		}
		if err := s.stepHook("dropped"); err != nil {
			return err
		}
		if err := s.exec1(ctx, tx, ErrNoPrevious, `UPDATE credential_versions SET status = 'current', grace_expires_at = '' WHERE tenant = ? AND ref = ? AND status = 'previous'`, tenant, ref); err != nil {
			return err
		}
		if err := s.stepHook("restored"); err != nil {
			return err
		}
		if err := s.setBase(ctx, tx, tenant, ref, prevEnv, s.stamp()); err != nil {
			return err
		}
		return s.stepHook("base")
	})
	if err != nil {
		return Version{}, err
	}
	return s.Current(ctx, tenant, ref)
}

// Abort drops a pending version that was never switched, freeing the slot.
func (s *Store) Abort(ctx context.Context, tenant, ref string) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		return s.exec1(ctx, tx, ErrNoPending, `DELETE FROM credential_versions WHERE tenant = ? AND ref = ? AND status = 'pending'`, tenant, ref)
	})
}

// Purge drops the previous version, only when the current version is verified
// and the grace period has passed. The check and the delete are one statement.
// The error says which condition failed.
func (s *Store) Purge(ctx context.Context, tenant, ref string) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		now := s.stamp()
		err := s.exec1(ctx, tx, ErrNoPrevious, purgeSQL+` AND tenant = ? AND ref = ?`, now, tenant, ref)
		if !errors.Is(err, ErrNoPrevious) {
			return err
		}
		var grace, verified string
		e := tx.QueryRowContext(ctx, s.q(`SELECT grace_expires_at FROM credential_versions WHERE tenant = ? AND ref = ? AND status = 'previous'`), tenant, ref).Scan(&grace)
		if errors.Is(e, sql.ErrNoRows) {
			return ErrNoPrevious
		} else if e != nil {
			return e
		}
		if e := tx.QueryRowContext(ctx, s.q(`SELECT verified_at FROM credential_versions WHERE tenant = ? AND ref = ? AND status = 'current'`), tenant, ref).Scan(&verified); e != nil && !errors.Is(e, sql.ErrNoRows) {
			return e
		}
		if verified == "" {
			return ErrNotVerified
		}
		return ErrGraceActive
	})
}

// purgeSQL deletes a previous version whose grace has passed and whose
// credential's current version is verified. Callers append a scope.
const purgeSQL = `DELETE FROM credential_versions WHERE status = 'previous' AND grace_expires_at <= ?
	AND EXISTS (SELECT 1 FROM credential_versions c WHERE c.tenant = credential_versions.tenant AND c.ref = credential_versions.ref AND c.status = 'current' AND c.verified_at <> '')`

// PurgeDue drops every previous version that is due and returns how many it
// dropped. It only touches this table: a secret that needs a provider-side
// cleanup first (an AppRole secret id's accessor) must not be swept here, so
// the hub's scheduled sweep is credrotate.Rotator.Finalize, not this method.
func (s *Store) PurgeDue(ctx context.Context) (int, error) {
	n := 0
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, s.q(purgeSQL), s.stamp())
		if err != nil {
			return err
		}
		c, err := res.RowsAffected()
		n = int(c)
		return err
	})
	return n, err
}

// GetPolicy returns the policy of a credential, or the default (90 days, no
// owner, Stored false) when none was set. The credential must exist.
func (s *Store) GetPolicy(ctx context.Context, tenant, ref string) (Policy, error) {
	if err := s.credentialExists(ctx, tenant, ref); err != nil {
		return Policy{}, err
	}
	p := Policy{Tenant: tenant, Ref: ref, MaxAgeDays: DefaultMaxAgeDays}
	var result, at string
	err := s.db.QueryRowContext(ctx, s.q(`SELECT max_age_days, owner, last_result, last_result_at FROM rotation_policies WHERE tenant = ? AND ref = ?`), tenant, ref).
		Scan(&p.MaxAgeDays, &p.Owner, &result, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return p, nil
	}
	if err != nil {
		return Policy{}, err
	}
	p.Stored, p.LastResult, p.LastResultAt = true, Result(result), parseTime(at)
	return p, nil
}

func (s *Store) credentialExists(ctx context.Context, tenant, ref string) error {
	var n int
	if err := s.db.QueryRowContext(ctx, s.q(`SELECT COUNT(*) FROM outbound_credentials WHERE id = ? AND tenant = ?`), ref, tenant).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// SetPolicy sets the age limit (1 to 3650 days; 0 means the 90-day default)
// and the owner (a name or id, up to 128 characters, no control characters).
// It keeps the last result.
func (s *Store) SetPolicy(ctx context.Context, tenant, ref string, maxAgeDays int, owner string) (Policy, error) {
	if maxAgeDays == 0 {
		maxAgeDays = DefaultMaxAgeDays
	}
	owner = strings.TrimSpace(owner)
	if maxAgeDays < 1 || maxAgeDays > maxAgeDaysLimit || len(owner) > maxOwnerLen || strings.IndexFunc(owner, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return Policy{}, ErrInvalidPolicy
	}
	if err := s.credentialExists(ctx, tenant, ref); err != nil {
		return Policy{}, err
	}
	if _, err := s.db.ExecContext(ctx, s.q(`INSERT INTO rotation_policies (tenant, ref, max_age_days, owner, updated_at) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (tenant, ref) DO UPDATE SET max_age_days = excluded.max_age_days, owner = excluded.owner, updated_at = excluded.updated_at`),
		tenant, ref, maxAgeDays, owner, s.stamp()); err != nil {
		return Policy{}, err
	}
	return s.GetPolicy(ctx, tenant, ref)
}

// RecordResult stores the outcome of the last rotation on the policy,
// creating the default policy row if there is none.
func (s *Store) RecordResult(ctx context.Context, tenant, ref string, result Result) error {
	if !validResults[result] {
		return ErrInvalidPolicy
	}
	if err := s.credentialExists(ctx, tenant, ref); err != nil {
		return err
	}
	now := s.stamp()
	_, err := s.db.ExecContext(ctx, s.q(`INSERT INTO rotation_policies (tenant, ref, last_result, last_result_at, updated_at) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (tenant, ref) DO UPDATE SET last_result = excluded.last_result, last_result_at = excluded.last_result_at, updated_at = excluded.updated_at`),
		tenant, ref, string(result), now, now)
	return err
}
