// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"kryptkeeper/internal/logging"
)

// W43-12, D-357: a bootstrap credential is a broad account used once. It
// expires out of Kryptkeeper's store: the envelope is overwritten, the row is
// kept so references still say what they used, and every target that still
// points at it is Blocked until it is replaced.

const (
	BootstrapStateActive  = "active"
	BootstrapStateExpired = "expired"
	BootstrapStateRetired = "retired"

	bootstrapDefaultDays = 7
	bootstrapMaxDays     = 30

	// expiredEnvelope replaces the sealed secret. It is not valid base64 for
	// an envelope and openEnvelope refuses it by name, so no passphrase can
	// ever turn it back into anything. The column is NOT NULL, hence a marker.
	expiredEnvelope = "expired"

	// BlockKindCredentialExpired is persisted on managed_targets.blocked_kind.
	BlockKindCredentialExpired = "CREDENTIAL_EXPIRED"

	bootstrapExpiryInterval = time.Minute
)

// errCredentialBootstrapExpired is the one error every refused read returns.
// Fixed text: it names no secret and no source.
var errCredentialBootstrapExpired = resolveErr(resolveClassDenied,
	"bootstrap credential expired: Kryptkeeper no longer holds its secret; use a replacement credential")

// bootstrapResolveGuard fails closed: expired and retired always refuse, and
// an active credential past its expiry refuses even if the scheduler has not
// destroyed the envelope yet. An unreadable expiry counts as past.
func bootstrapResolveGuard(state, expiresAt string, now time.Time) error {
	switch state {
	case "":
		return nil
	case BootstrapStateActive:
		exp, err := time.Parse(time.RFC3339, expiresAt)
		if err != nil || !now.Before(exp) {
			return errCredentialBootstrapExpired
		}
		return nil
	default:
		return errCredentialBootstrapExpired
	}
}

// bootstrapExpired reports a credential whose copy is gone or about to be.
func bootstrapExpired(m OutboundCredentialMeta, now time.Time) bool {
	return m.Bootstrap && bootstrapResolveGuard(m.BootstrapState, m.BootstrapExpiresAt, now) != nil
}

// credentialBootstrapStore is implemented by both outbound credential stores.
type credentialBootstrapStore interface {
	// SetBootstrap marks or re-dates a bootstrap credential. It refuses once
	// the state is expired or retired.
	SetBootstrap(ctx context.Context, id string, marked, expires time.Time) error
	// ExpireBootstrap destroys the local envelope and sets state, in one
	// statement, only while the state is still active. changed is false when
	// someone else got there first.
	ExpireBootstrap(ctx context.Context, id, state string, now time.Time) (changed bool, err error)
	ConfirmSourceDisabled(ctx context.Context, id, by string, at time.Time) error
}

var errBootstrapNotActive = errors.New("bootstrap credential is not active")

func setBootstrapRow(ctx context.Context, db *sql.DB, postgres bool, id string, marked, expires time.Time) error {
	q := `UPDATE outbound_credentials SET bootstrap = ?, bootstrap_marked_at = ?, bootstrap_expires_at = ?, bootstrap_state = 'active'
		WHERE id = ? AND COALESCE(bootstrap_state, '') IN ('', 'active')`
	if postgres {
		q = rebindPostgres(q)
	}
	res, err := db.ExecContext(ctx, q, boolArg(true, postgres), marked.UTC().Format(time.RFC3339), expires.UTC().Format(time.RFC3339), id)
	return oneRowOr(res, err, errBootstrapNotActive)
}

func expireBootstrapRow(ctx context.Context, db *sql.DB, postgres bool, id, state string, now time.Time) (bool, error) {
	// CASE keeps an external credential's empty envelope as it is: there is
	// nothing of ours to destroy, only the reference state to set.
	q := `UPDATE outbound_credentials
		SET envelope = CASE WHEN COALESCE(source, 'local') = 'external' THEN envelope ELSE '` + expiredEnvelope + `' END,
		    bootstrap_state = ?, updated_at = ?
		WHERE id = ? AND bootstrap_state = 'active'`
	if postgres {
		q = rebindPostgres(q)
	}
	res, err := db.ExecContext(ctx, q, state, now.UTC().Format(time.RFC3339), id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

func confirmSourceDisabledRow(ctx context.Context, db *sql.DB, postgres bool, id, by string, at time.Time) error {
	q := `UPDATE outbound_credentials SET source_disabled_confirmed_at = ?, source_disabled_confirmed_by = ?
		WHERE id = ? AND COALESCE(bootstrap_state, '') IN ('expired', 'retired')`
	if postgres {
		q = rebindPostgres(q)
	}
	res, err := db.ExecContext(ctx, q, at.UTC().Format(time.RFC3339), by, id)
	return oneRowOr(res, err, errBootstrapNotActive)
}

func oneRowOr(res sql.Result, err error, none error) error {
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return none
	}
	return nil
}

func (s *sqliteOutboundCredentialStore) SetBootstrap(ctx context.Context, id string, marked, expires time.Time) error {
	return setBootstrapRow(ctx, s.db, false, id, marked, expires)
}
func (s *sqliteOutboundCredentialStore) ExpireBootstrap(ctx context.Context, id, state string, now time.Time) (bool, error) {
	return expireBootstrapRow(ctx, s.db, false, id, state, now)
}
func (s *sqliteOutboundCredentialStore) ConfirmSourceDisabled(ctx context.Context, id, by string, at time.Time) error {
	return confirmSourceDisabledRow(ctx, s.db, false, id, by, at)
}
func (s *postgresOutboundCredentialStore) SetBootstrap(ctx context.Context, id string, marked, expires time.Time) error {
	return setBootstrapRow(ctx, s.db, true, id, marked, expires)
}
func (s *postgresOutboundCredentialStore) ExpireBootstrap(ctx context.Context, id, state string, now time.Time) (bool, error) {
	return expireBootstrapRow(ctx, s.db, true, id, state, now)
}
func (s *postgresOutboundCredentialStore) ConfirmSourceDisabled(ctx context.Context, id, by string, at time.Time) error {
	return confirmSourceDisabledRow(ctx, s.db, true, id, by, at)
}

// BootstrapExpiry destroys expired bootstrap secrets and Blocks the targets
// that still use them. The handlers share it for the early "remove now".
type BootstrapExpiry struct {
	Creds    OutboundCredentialStore
	Targets  ManagedTargetStore
	Audit    AuditProvider
	Interval time.Duration
	Now      func() time.Time
}

func (e *BootstrapExpiry) now() time.Time {
	if e.Now != nil {
		return e.Now().UTC()
	}
	return time.Now().UTC()
}

// Retire moves an active bootstrap credential to state and blocks its targets.
// It returns the number of targets that reference it, and changed=false when
// the credential was no longer active.
func (e *BootstrapExpiry) Retire(ctx context.Context, m OutboundCredentialMeta, state string) (targets int, changed bool, err error) {
	bs, ok := e.Creds.(credentialBootstrapStore)
	if !ok {
		return 0, false, errors.New("credential store cannot expire bootstrap credentials")
	}
	changed, err = bs.ExpireBootstrap(ctx, m.ID, state, e.now())
	if err != nil || !changed {
		return 0, changed, err
	}
	targets, err = e.blockTargets(ctx, m)
	return targets, true, err
}

// blockTargets Blocks every target of the credential's tenant that uses it. A
// rollback block is left alone: it records a half-installed host and already
// keeps the target out of renewal.
func (e *BootstrapExpiry) blockTargets(ctx context.Context, m OutboundCredentialMeta) (int, error) {
	ss, ok := e.Targets.(targetStateStore)
	if !ok || e.Targets == nil {
		return 0, nil
	}
	list, err := e.Targets.List(ctx)
	if err != nil {
		return 0, err
	}
	states, err := ss.TargetStates(ctx)
	if err != nil {
		return 0, err
	}
	reason := fmt.Sprintf("credential %q was a bootstrap credential and Kryptkeeper no longer holds its secret", m.Name)
	count := 0
	var firstErr error
	for _, t := range list {
		if t.CredentialRef != m.ID || normalizeTenant(t.Tenant) != normalizeTenant(m.Tenant) {
			continue
		}
		count++
		if k := states[t.ID].BlockedKind; k == BlockKindRollback || k == BlockKindCredentialExpired {
			continue
		}
		if err := ss.SetTargetBlocked(ctx, t.ID, BlockKindCredentialExpired, reason); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return count, firstErr
}

// RunOnce expires every active bootstrap credential past its expiry, then
// re-applies the target block for credentials already expired or retired, so
// a failed block is retried on the next tick.
func (e *BootstrapExpiry) RunOnce(ctx context.Context) (expired int, err error) {
	if e == nil || e.Creds == nil {
		return 0, nil
	}
	list, err := e.Creds.List(ctx)
	if err != nil {
		return 0, err
	}
	now := e.now()
	for _, m := range list {
		if !m.Bootstrap {
			continue
		}
		switch m.BootstrapState {
		case BootstrapStateActive:
			if !bootstrapExpired(m, now) {
				continue
			}
			n, changed, rerr := e.Retire(ctx, m, BootstrapStateExpired)
			if rerr != nil {
				logging.Warnf("bootstrap expiry: credential %s: %v", m.ID, rerr)
			}
			if changed {
				expired++
				e.audit(ctx, m, n)
			}
		case BootstrapStateExpired, BootstrapStateRetired:
			if _, rerr := e.blockTargets(ctx, m); rerr != nil {
				logging.Warnf("bootstrap expiry: re-blocking targets of %s: %v", m.ID, rerr)
			}
		}
	}
	return expired, nil
}

func (e *BootstrapExpiry) audit(ctx context.Context, m OutboundCredentialMeta, targets int) {
	if e.Audit == nil {
		return
	}
	detail, _ := json.Marshal(map[string]any{"targets": targets, "source": m.Source, "expired_at": m.BootstrapExpiresAt})
	if err := e.Audit.AppendEntry(ctx, AuditEntry{
		Timestamp: e.now().Format(time.RFC3339), Action: "credential.bootstrap_expired", ActorType: "system", ActorID: "bootstrap-expiry",
		ResourceType: "credential", ResourceID: m.ID, Outcome: AuditOutcomeSuccess, ChangeSummary: string(detail), Tenant: normalizeTenant(m.Tenant),
	}); err != nil {
		logging.Warnf("bootstrap expiry: audit append failed for %s: %v", m.ID, err)
	}
}

// Start runs one sweep synchronously, so nothing resolves an expired copy
// before the hub's jobs start, then sweeps on the interval until ctx ends.
func (e *BootstrapExpiry) Start(ctx context.Context) {
	if e == nil || e.Creds == nil {
		return
	}
	run := func() {
		if _, err := e.RunOnce(ctx); err != nil {
			logging.Warnf("bootstrap expiry: sweep: %v", err)
		}
	}
	run()
	interval := e.Interval
	if interval <= 0 {
		interval = bootstrapExpiryInterval
	}
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				run()
			}
		}
	}()
}

// StartBootstrapExpiry opens the stores from the environment and starts the job.
func StartBootstrapExpiry(ctx context.Context, audit AuditProvider) {
	creds := newOutboundCredentialStoreFromEnv()
	if creds == nil {
		return
	}
	(&BootstrapExpiry{Creds: creds, Targets: newManagedTargetStoreFromEnv(), Audit: audit}).Start(ctx)
}

// credentialBlockStillApplies says whether a persisted CREDENTIAL_EXPIRED
// block is still earned: the target's credential is still an expired or
// retired bootstrap credential. Anything unreadable, or deleted, keeps the block.
func credentialBlockStillApplies(ctx context.Context, creds OutboundCredentialStore, ref string) bool {
	if creds == nil || ref == "" {
		return ref != "" // no credential reference left: nothing to be blocked on
	}
	m, err := creds.Get(ctx, ref)
	if err != nil {
		return true // including a deleted row: only repointing the target lifts the block
	}
	return m.Bootstrap && (m.BootstrapState == BootstrapStateExpired || m.BootstrapState == BootstrapStateRetired)
}
