// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package codeinventory

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"slices"
	"time"

	"kryptkeeper/internal/logging"
	"kryptkeeper/internal/spki"
)

// backfillBatch bounds how many unfilled certificates one upload fills.
const backfillBatch = 500

// matchKeys returns, for each committed-key finding, the active certificates of
// the uploading tenant that carry the same public key. Matching is by the
// certificates.spki_sha256 hash only; a certificate whose hash is still NULL is
// never compared, and so is never reported as "no match" (the caller says
// "not matched"). A certificate counts for a tenant only through its own
// ownership, never through another tenant's.
func (s *Store) matchKeys(ctx context.Context, tenant string, findings []FindingInput, at time.Time) (map[string][]string, error) {
	var hashes []string
	for _, f := range findings {
		if f.SPKISHA256 != "" && f.Subtype == SubtypePrivateKey && !slices.Contains(hashes, f.SPKISHA256) {
			hashes = append(hashes, f.SPKISHA256)
		}
	}
	if len(hashes) == 0 {
		return nil, nil
	}
	if err := s.backfillSPKI(ctx, backfillBatch); err != nil {
		// Matching still works on the rows that are filled.
		logging.Warnf("code scan: fill certificate key hashes: %v", err)
	}
	byHash := map[string][]string{}
	for _, h := range hashes {
		ids, err := s.certificatesOfTenant(ctx, tenant, h, at)
		if err != nil {
			return nil, err
		}
		byHash[h] = ids
	}
	out := map[string][]string{}
	for _, f := range findings {
		if ids := byHash[f.SPKISHA256]; f.SPKISHA256 != "" && f.Subtype == SubtypePrivateKey && len(ids) > 0 {
			out[f.Fingerprint] = ids
		}
	}
	return out, nil
}

// certificatesOfTenant lists the fingerprints of the tenant's active
// certificates whose key hash is hash, in order, at most maxMatchedCerts.
func (s *Store) certificatesOfTenant(ctx context.Context, tenant, hash string, at time.Time) ([]string, error) {
	var now any = at.UTC().Format(time.RFC3339)
	if s.postgres {
		now = at.UTC()
	}
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT fingerprint_sha256, COALESCE(CAST(ca_id AS TEXT), '') FROM certificates
		WHERE spki_sha256 = ? AND revoked_at IS NULL AND COALESCE(renewal_status, '') <> 'revoked' AND valid_until > ?
		ORDER BY fingerprint_sha256`), hash, now)
	if err != nil {
		return nil, err
	}
	type candidate struct{ fingerprint, caID string }
	var candidates []candidate
	for rows.Next() {
		var c candidate
		if err := rows.Scan(&c.fingerprint, &c.caID); err != nil {
			_ = rows.Close()
			return nil, err
		}
		candidates = append(candidates, c)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	var out []string
	for _, c := range candidates {
		owners, err := s.certificateOwners(ctx, c.fingerprint, c.caID)
		if err != nil {
			return nil, err
		}
		if slices.Contains(owners, tenant) {
			out = append(out, c.fingerprint)
			if len(out) == maxMatchedCerts {
				break
			}
		}
	}
	return out, nil
}

// certificateOwners names the tenants a certificate belongs to, as inventory
// stamps. A hub-issued certificate belongs to its CA's tenant; a discovered one
// to the tenants whose endpoints serve it; a cloud one to the tenants whose
// resources hold it. A row no source claims is in the default tenant, as
// elsewhere in the hub.
func (s *Store) certificateOwners(ctx context.Context, fingerprint, caID string) ([]string, error) {
	var owners []string
	add := func(t string) {
		if t = stampTenant(t); !slices.Contains(owners, t) {
			owners = append(owners, t)
		}
	}
	collect := func(query string, args ...any) error {
		rows, err := s.db.QueryContext(ctx, s.q(query), args...)
		if err != nil {
			return err
		}
		for rows.Next() {
			var t string
			if err := rows.Scan(&t); err != nil {
				_ = rows.Close()
				return err
			}
			add(t)
		}
		return errors.Join(rows.Err(), rows.Close())
	}
	if caID != "" {
		before := len(owners)
		if err := collect(`SELECT tenant_id FROM ca_tenants WHERE ca_id = ?`, caID); err != nil {
			return nil, err
		}
		if len(owners) == before {
			add("default")
		}
	}
	if err := collect(`SELECT DISTINCT e.tenant FROM certificate_endpoints ce JOIN endpoints e ON e.id = ce.endpoint_id
		WHERE ce.certificate_fingerprint = ?`, fingerprint); err != nil {
		return nil, err
	}
	if err := collect(`SELECT DISTINCT tenant FROM certificate_cloud_resources WHERE fingerprint_sha256 = ?`, fingerprint); err != nil {
		return nil, err
	}
	if len(owners) == 0 {
		add("default")
	}
	return owners, nil
}

// backfillSPKI fills spki_sha256 on up to limit certificates written before
// 1.4, from the certificate each row already stores. The hash is derived from
// the row's own body, so it rewrites no other fact and crosses no tenant. A row
// whose body does not parse gets "" so it is not read again; "" never equals a
// hash.
func (s *Store) backfillSPKI(ctx context.Context, limit int) error {
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT fingerprint_sha256, raw_cert_b64 FROM certificates
		WHERE spki_sha256 IS NULL AND raw_cert_b64 IS NOT NULL AND raw_cert_b64 <> '' ORDER BY fingerprint_sha256 LIMIT ?`), limit)
	if err != nil {
		return err
	}
	type unfilled struct{ fingerprint, body string }
	var todo []unfilled
	for rows.Next() {
		var u unfilled
		if err := rows.Scan(&u.fingerprint, &u.body); err != nil {
			_ = rows.Close()
			return err
		}
		todo = append(todo, u)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	for _, u := range todo {
		hash := spki.FromCertificatePEM([]byte(u.body))
		if hash == "" {
			if der, err := base64.StdEncoding.DecodeString(u.body); err == nil {
				hash = spki.FromDER(der)
			}
		}
		if _, err := s.db.ExecContext(ctx, s.q(`UPDATE certificates SET spki_sha256 = ? WHERE fingerprint_sha256 = ? AND spki_sha256 IS NULL`),
			hash, u.fingerprint); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}
	return nil
}
