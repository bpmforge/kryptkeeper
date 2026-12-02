// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"database/sql"
	"testing"
)

func indexExists(db *sql.DB, engine, name string) bool {
	var n int
	if engine == "postgres" {
		_ = db.QueryRow(`SELECT COUNT(*) FROM pg_indexes WHERE indexname = $1`, name).Scan(&n)
	} else {
		_ = db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = ?`, name).Scan(&n)
	}
	return n > 0
}

// 000393 to 000396 (W42-11): the inventory takes in code scans. Each step
// widens a CHECK or adds a column, rolls back without losing what predates it,
// and re-applies.
func TestMigrations000393To000396_CodeScan(t *testing.T) {
	fingerprintEngines(t, func(t *testing.T, db *sql.DB, engine string) {
		if err := RunMigrations(db, engine); err != nil {
			t.Fatalf("RunMigrations: %v", err)
		}
		const asset = `INSERT INTO crypto_assets (id, tenant, kind, source_id, native_id, first_seen_at, last_seen_at)
			VALUES (?, 'acme', ?, ?, ?, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')`
		const source = `INSERT INTO crypto_sources (id, tenant, provider, name, scope, created_at, updated_at)
			VALUES (?, 'acme', ?, ?, '{}', 't', 't')`
		const rel = `INSERT INTO crypto_asset_relations (tenant, from_type, from_id, relation, to_type, to_id, source_id, first_seen_at, last_seen_at)
			VALUES ('acme', 'crypto_asset', ?, ?, ?, ?, ?, 't', 't')`
		for _, c := range []struct {
			name string
			q    string
			args []any
			ok   bool
		}{
			{"cloud source", source, []any{"s-aws", "aws", "acct"}, true},
			{"repository source", source, []any{"s-repo", "repository", "github.com/a/b"}, true},
			{"unknown source provider", source, []any{"s-bad", "svn", "x"}, false},
			{"key asset", asset, []any{"a-key", "key", "s-aws", "arn:1"}, true},
			{"code asset", asset, []any{"a-code", "code_usage", "s-repo", "fp1"}, true},
			{"unknown asset kind", asset, []any{"a-bad", "firmware", "s-repo", "fp2"}, false},
			{"same_key_as relation", rel, []any{"a-code", "same_key_as", "certificate", "fp-cert", "s-repo"}, true},
			{"unknown relation", rel, []any{"a-code", "owns", "certificate", "fp-cert", "s-repo"}, false},
			{"protects relation", rel, []any{"a-key", "protects", "crypto_asset", "a-code", "s-aws"}, true},
		} {
			if err := execQ(db, engine, c.q, c.args...); (err == nil) != c.ok {
				t.Errorf("%s: err=%v, want ok=%v", c.name, err, c.ok)
			}
		}

		const scanQ = `INSERT INTO code_scans (id, tenant, source_id, repository, commit_sha, ref, default_branch, scanner_version,
			ruleset_version, profile, partial, findings_total, findings_new, outcome, created_at)
			VALUES (?, 'acme', 's-repo', 'github.com/a/b', 'abc', 'refs/heads/main', ?, '1.4.0', '2026-12', 'nist-2030', ?, 3, 1, ?, 't')`
		for _, outcome := range []string{"applied", "recorded", "partial"} {
			if err := execQ(db, engine, scanQ, "scan-"+outcome, true, false, outcome); err != nil {
				t.Errorf("outcome %s: %v", outcome, err)
			}
		}
		if err := execQ(db, engine, scanQ, "scan-bad", true, false, "merged"); err == nil {
			t.Error("an unknown scan outcome was accepted")
		}
		var counts, fps string
		if err := db.QueryRow(`SELECT counts, new_fingerprints FROM code_scans WHERE id = 'scan-applied'`).Scan(&counts, &fps); err != nil || counts != "{}" || fps != "[]" {
			t.Errorf("code_scans defaults: %q %q %v", counts, fps, err)
		}
		if !indexExists(db, engine, "idx_code_scans_source") {
			t.Error("code_scans index missing")
		}

		if err := execQ(db, engine, `INSERT INTO crypto_policies (tenant, profile, updated_at) VALUES ('acme', 'nist-2030', 't')`); err != nil {
			t.Fatal(err)
		}
		var kdf int
		var tls string
		if err := db.QueryRow(`SELECT min_kdf_iterations, min_tls_version FROM crypto_policies WHERE tenant = 'acme'`).Scan(&kdf, &tls); err != nil || kdf != 600000 || tls != "1.2" {
			t.Errorf("crypto_policies defaults: %d %q %v", kdf, tls, err)
		}

		if !endpointHasColumnIn(t, db, engine, "certificates", "spki_sha256") || !indexExists(db, engine, "idx_certificates_spki_sha256") {
			t.Error("certificates.spki_sha256 or its index missing")
		}
		const cert = `INSERT INTO certificates (fingerprint_sha256, serial_number, subject_dn, issuer_dn, valid_from, valid_until,
			public_key_algorithm, signature_algorithm) VALUES ('fp-cert', '1', 'CN=x', 'CN=ca', '2026-01-01T00:00:00Z', '2027-01-01T00:00:00Z', 'ECDSA', 'ecdsa-with-SHA256')`
		if err := execQ(db, engine, cert); err != nil {
			t.Fatal(err)
		}
		var spki sql.NullString
		if err := db.QueryRow(`SELECT spki_sha256 FROM certificates WHERE fingerprint_sha256 = 'fp-cert'`).Scan(&spki); err != nil || spki.Valid {
			t.Errorf("spki_sha256 must start NULL with no SQL backfill: %+v %v", spki, err)
		}

		if err := RollbackMigration(db, engine, 392); err != nil {
			t.Fatalf("RollbackMigration: %v", err)
		}
		if cryptoTableExists(db, engine, "code_scans") {
			t.Error("code_scans survived rollback")
		}
		if endpointHasColumnIn(t, db, engine, "crypto_policies", "min_kdf_iterations") || endpointHasColumnIn(t, db, engine, "crypto_policies", "min_tls_version") {
			t.Error("crypto_policies columns survived rollback")
		}
		if endpointHasColumnIn(t, db, engine, "certificates", "spki_sha256") || indexExists(db, engine, "idx_certificates_spki_sha256") {
			t.Error("spki_sha256 or its index survived rollback")
		}
		var n int
		for q, want := range map[string]int{
			`SELECT COUNT(*) FROM crypto_assets`:                                                           1,
			`SELECT COUNT(*) FROM crypto_assets WHERE kind = 'code_usage'`:                                 0,
			`SELECT COUNT(*) FROM crypto_sources`:                                                          1,
			`SELECT COUNT(*) FROM crypto_asset_relations`:                                                  0, // the only two relations touched a code asset
			`SELECT COUNT(*) FROM crypto_asset_relations WHERE relation = 'protects' AND to_id = 'a-code'`: 0,
			`SELECT COUNT(*) FROM certificates`:                                                            1,
		} {
			if err := db.QueryRow(q).Scan(&n); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
			if n != want {
				t.Errorf("after rollback %s = %d, want %d", q, n, want)
			}
		}
		if err := execQ(db, engine, asset, "a-code2", "code_usage", "s-aws", "fp3"); err == nil {
			t.Error("code_usage must be rejected after rollback")
		}
		if err := execQ(db, engine, source, "s-repo2", "repository", "github.com/a/c"); err == nil {
			t.Error("repository must be rejected after rollback")
		}

		if err := RunMigrations(db, engine); err != nil {
			t.Fatalf("re-apply: %v", err)
		}
		if err := execQ(db, engine, asset, "a-code3", "code_usage", "s-aws", "fp4"); err != nil {
			t.Errorf("code_usage rejected after re-apply: %v", err)
		}
		if !cryptoTableExists(db, engine, "code_scans") || !endpointHasColumnIn(t, db, engine, "certificates", "spki_sha256") {
			t.Error("objects missing after re-apply")
		}
	})
}
