// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"sync"
	"time"

	"kryptkeeper/internal/logging"
)

// W45-12 (D-375, D-340): notice that 2.0 removes the 1.2 response shape of
// GET /api/v1/inventory/keys. Nothing about the route's behaviour changes in
// 1.7; it only says so in its headers and counts who still calls it.
//
// Syntax checked against the RFCs on 2026-12-03:
//   - RFC 9745 s2: Deprecation is an Item Structured Header whose value is a
//     Date (RFC 9651 s3.3.7): "@" and Unix seconds, e.g. "Deprecation: @1688169599".
//     It describes the responding resource only.
//   - RFC 8594 s3: Sunset is an HTTP-date, e.g. "Sat, 31 Dec 2018 23:59:59 GMT".
//     RFC 9745 s4: Sunset must not be earlier than Deprecation.
//   - RFC 8288 Link with rel="successor-version" (RFC 5829) names the replacement.
//     rel="deprecation" (RFC 9745 s3) needs a documentation URL the hub does not
//     know, so it is omitted rather than invented.
const (
	// keyInventoryDeprecatedAt is the 1.7 release date, 2026-12-03T00:00:00Z.
	keyInventoryDeprecatedAt = 1796256000
	// keyInventorySuccessor is the replacement route (D-340).
	keyInventorySuccessor = "/api/v1/crypto/assets?kind=key"
	// keyInventoryUseRetention bounds the counter table.
	keyInventoryUseRetention = 90 * 24 * time.Hour
)

// keyInventorySunset is the planned 2.0 removal date (D-377, at least 90 days
// after the 1.7 notice; 1.7.1 moved it from 2027-06-30).
var keyInventorySunset = time.Date(2027, time.March, 5, 23, 59, 59, 0, time.UTC)

func setKeyInventoryDeprecationHeaders(h http.Header) {
	h.Set("Deprecation", fmt.Sprintf("@%d", keyInventoryDeprecatedAt))
	h.Set("Sunset", keyInventorySunset.Format(http.TimeFormat))
	h.Add("Link", fmt.Sprintf("<%s>; rel=\"successor-version\"", keyInventorySuccessor))
}

// KeyUseCount is one API key's calls to the old route since a given day.
type KeyUseCount struct {
	KeyID   string
	Calls   int64
	LastDay string // YYYY-MM-DD, UTC
}

// KeyInventoryUseStore counts calls to the old route per tenant, API key and
// UTC day. W45-13's readiness report reads it.
type KeyInventoryUseStore interface {
	EnsureSchema(ctx context.Context) error
	Record(ctx context.Context, tenant, keyID string, at time.Time) error
	CountsByKeySince(ctx context.Context, tenant string, since time.Time) ([]KeyUseCount, error)
}

// keyInventoryUseSchema mirrors migration 000406.
const keyInventoryUseSchema = `
CREATE TABLE IF NOT EXISTS key_inventory_route_calls (
    tenant     TEXT NOT NULL DEFAULT '',
    api_key_id TEXT NOT NULL,
    day        TEXT NOT NULL,
    calls      BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant, api_key_id, day)
);
CREATE INDEX IF NOT EXISTS idx_key_inventory_route_calls_day ON key_inventory_route_calls (day);`

const keyInventoryUseDayLayout = "2006-01-02"

type dbKeyInventoryUseStore struct {
	db *sql.DB
	ph func(n int) string
}

func (s *dbKeyInventoryUseStore) EnsureSchema(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, keyInventoryUseSchema)
	return err
}

func (s *dbKeyInventoryUseStore) Record(ctx context.Context, tenant, keyID string, at time.Time) error {
	day := at.UTC().Format(keyInventoryUseDayLayout)
	q := fmt.Sprintf(`INSERT INTO key_inventory_route_calls (tenant, api_key_id, day, calls) VALUES (%s, %s, %s, 1)
		ON CONFLICT (tenant, api_key_id, day) DO UPDATE SET calls = key_inventory_route_calls.calls + 1`,
		s.ph(1), s.ph(2), s.ph(3))
	if _, err := s.db.ExecContext(ctx, q, tenant, keyID, day); err != nil {
		return err
	}
	cutoff := at.Add(-keyInventoryUseRetention).UTC().Format(keyInventoryUseDayLayout)
	_, err := s.db.ExecContext(ctx, fmt.Sprintf(`DELETE FROM key_inventory_route_calls WHERE day < %s`, s.ph(1)), cutoff)
	return err
}

func (s *dbKeyInventoryUseStore) CountsByKeySince(ctx context.Context, tenant string, since time.Time) ([]KeyUseCount, error) {
	q := fmt.Sprintf(`SELECT api_key_id, SUM(calls), MAX(day) FROM key_inventory_route_calls
		WHERE tenant = %s AND day >= %s GROUP BY api_key_id ORDER BY api_key_id`, s.ph(1), s.ph(2))
	rows, err := s.db.QueryContext(ctx, q, tenant, since.UTC().Format(keyInventoryUseDayLayout))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []KeyUseCount
	for rows.Next() {
		var c KeyUseCount
		if err := rows.Scan(&c.KeyID, &c.Calls, &c.LastDay); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func newKeyInventoryUseStoreFromEnv() KeyInventoryUseStore {
	state := newDBProviderState[KeyInventoryUseStore](
		"key-inventory-use",
		discoveryDBSQLiteDSNFromEnv,
		discoveryDBPostgresDSNFromEnv,
		fmt.Errorf("postgres mode requires APP_DISCOVERY_DB_DSN, KRYPTKEEPER_DB_DSN, or DATABASE_URL"),
		func(db *sql.DB) KeyInventoryUseStore { return &dbKeyInventoryUseStore{db: db, ph: sqlitePlaceholder} },
		func(db *sql.DB) KeyInventoryUseStore { return &dbKeyInventoryUseStore{db: db, ph: postgresPlaceholder} },
	)
	if state.openErr != nil || state.store == nil {
		logging.Warnf("key inventory: use counter store unavailable: %v", state.openErr)
		return nil
	}
	if err := state.store.EnsureSchema(context.Background()); err != nil {
		logging.Warnf("key inventory: use counter schema: %v", err)
		return nil
	}
	return state.store
}

// keyInventoryUsage opens the store on the first API-key call, so hubs and
// tests that never see one do not open a database for it. W45-13 reads the
// same instance through KeyInventoryUsage.
var keyInventoryUsage struct {
	mu    sync.Mutex
	store KeyInventoryUseStore
	tried bool
}

// KeyInventoryUsage returns the counter store, or nil when the database is
// unavailable.
func KeyInventoryUsage() KeyInventoryUseStore {
	u := &keyInventoryUsage
	u.mu.Lock()
	defer u.mu.Unlock()
	if !u.tried {
		u.tried = true
		u.store = newKeyInventoryUseStoreFromEnv()
	}
	return u.store
}

// recordKeyInventoryUse counts one call by an API key. Session and bootstrap
// callers have no key id and are not counted: the readiness report asks which
// keys (integrations) still use the old route, and the console moves to the
// replacement. A counter failure never fails the request.
func recordKeyInventoryUse(ctx context.Context, pd AuthPrincipal, now time.Time) {
	if pd.AuthType != AuthTypeAPIKey || pd.Kid == "" {
		return
	}
	store := KeyInventoryUsage()
	if store == nil {
		return
	}
	if err := store.Record(ctx, pd.Tenant, pd.Kid, now); err != nil {
		logging.Warnf("key inventory: use counter: %v", err)
	}
}
