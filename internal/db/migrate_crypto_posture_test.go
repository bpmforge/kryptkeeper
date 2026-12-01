// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"database/sql"
	"testing"
)

func cryptoTableExists(db *sql.DB, engine, table string) bool {
	var n int
	if engine == "postgres" {
		_ = db.QueryRow(`SELECT COUNT(*) FROM information_schema.tables WHERE table_name = $1`, table).Scan(&n)
	} else {
		_ = db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, table).Scan(&n)
	}
	return n > 0
}

// 000389 to 000392 (W41): the crypto inventory tables roll back and re-apply,
// every key carries the tenant, and exceptions admit the crypto_asset target.
func TestMigrations000389To000392_CryptoPosture(t *testing.T) {
	fingerprintEngines(t, func(t *testing.T, db *sql.DB, engine string) {
		if err := RunMigrations(db, engine); err != nil {
			t.Fatalf("RunMigrations: %v", err)
		}
		const asset = `INSERT INTO crypto_assets (id, tenant, kind, source_id, native_id, first_seen_at, last_seen_at)
			VALUES (?, ?, ?, 's1', ?, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')`
		if err := execQ(db, engine, asset, "a1", "acme", "key", "arn:1"); err != nil {
			t.Fatalf("asset: %v", err)
		}
		if err := execQ(db, engine, asset, "a2", "globex", "key", "arn:1"); err != nil {
			t.Fatalf("the same native id in another tenant must be allowed: %v", err)
		}
		if err := execQ(db, engine, asset, "a3", "acme", "key", "arn:1"); err == nil {
			t.Fatal("a duplicate (tenant, source, kind, native id) was accepted")
		}
		if err := execQ(db, engine, asset, "a4", "acme", "code_usage", "x"); err == nil {
			t.Fatal("an unknown kind was accepted")
		}
		const rel = `INSERT INTO crypto_asset_relations (tenant, from_type, from_id, relation, to_type, to_id, source_id, first_seen_at, last_seen_at)
			VALUES (?, 'crypto_asset', 'a1', ?, 'crypto_asset', 'a2', 's1', 't', 't')`
		if err := execQ(db, engine, rel, "acme", "protects"); err != nil {
			t.Fatalf("relation: %v", err)
		}
		if err := execQ(db, engine, rel, "acme", "owns"); err == nil {
			t.Fatal("an unknown relation was accepted")
		}
		if err := execQ(db, engine, rel, "acme", "protects"); err == nil {
			t.Fatal("a duplicate relation was accepted")
		}
		if err := execQ(db, engine, `INSERT INTO crypto_sources (id, tenant, provider, name, scope, created_at, updated_at) VALUES ('s1','acme','aws','n','{}','t','t')`); err != nil {
			t.Fatalf("source: %v", err)
		}
		if err := execQ(db, engine, `INSERT INTO crypto_sources (id, tenant, provider, name, scope, created_at, updated_at) VALUES ('s2','acme','oci','m','{}','t','t')`); err == nil {
			t.Fatal("an unknown provider was accepted")
		}
		if err := execQ(db, engine, `INSERT INTO crypto_sources (id, tenant, provider, name, scope, created_at, updated_at) VALUES ('s3','acme','aws','n','{}','t','t')`); err == nil {
			t.Fatal("a duplicate source name in one tenant was accepted")
		}
		if err := execQ(db, engine, `INSERT INTO crypto_policies (tenant, profile, updated_at) VALUES ('acme', 'cnsa-2.0', 't')`); err != nil {
			t.Fatalf("policy: %v", err)
		}
		if err := execQ(db, engine, `INSERT INTO crypto_policies (tenant, profile, updated_at) VALUES ('globex', 'fips-186', 't')`); err == nil {
			t.Fatal("an unknown profile was accepted")
		}

		const exc = `INSERT INTO finding_exceptions (id, target_type, target_id, finding_code, justification_code, created_by, created_at, expires_at)
			VALUES (?, ?, ?, 'resource.unencrypted', 'risk_accepted', 'u', '2026-12-01T00:00:00Z', '2027-06-01T00:00:00Z')`
		for id, tt := range map[string]string{"e-cert": "certificate", "e-file": "target_file", "e-crypto": "crypto_asset"} {
			if err := execQ(db, engine, exc, id, tt, "x-"+id); err != nil {
				t.Fatalf("%s rejected: %v", tt, err)
			}
		}
		if err := execQ(db, engine, exc, "e-bad", "key", "x"); err == nil {
			t.Fatal("an unknown exception target was accepted")
		}
		if err := execQ(db, engine, `INSERT INTO finding_exception_tenants (exception_id, tenant_id) VALUES (?, ?)`, "e-crypto", "acme"); err != nil {
			t.Fatal(err)
		}

		if err := RollbackMigration(db, engine, 388); err != nil {
			t.Fatalf("RollbackMigration: %v", err)
		}
		for _, table := range []string{"crypto_assets", "crypto_asset_relations", "crypto_sources", "crypto_policies"} {
			if cryptoTableExists(db, engine, table) {
				t.Errorf("%s survived rollback", table)
			}
		}
		var n int
		if err := db.QueryRow(`SELECT COUNT(*) FROM finding_exceptions WHERE target_type = 'crypto_asset'`).Scan(&n); err != nil || n != 0 {
			t.Fatalf("crypto exceptions must go on rollback: n=%d err=%v", n, err)
		}
		if err := db.QueryRow(`SELECT COUNT(*) FROM finding_exceptions`).Scan(&n); err != nil || n != 2 {
			t.Fatalf("certificate and file exceptions must survive: n=%d err=%v", n, err)
		}
		if err := db.QueryRow(`SELECT COUNT(*) FROM finding_exception_tenants WHERE exception_id = 'e-crypto'`).Scan(&n); err != nil || n != 0 {
			t.Fatalf("the orphaned tenant stamp must go too: n=%d err=%v", n, err)
		}
		if err := execQ(db, engine, exc, "e-crypto2", "crypto_asset", "y"); err == nil {
			t.Fatal("crypto_asset must be rejected after rollback")
		}
		if err := execQ(db, engine, exc, "e-file2", "target_file", "y"); err != nil {
			t.Fatalf("target_file must still be accepted after rollback: %v", err)
		}
		if err := RunMigrations(db, engine); err != nil {
			t.Fatalf("re-apply: %v", err)
		}
		if err := execQ(db, engine, exc, "e-crypto3", "crypto_asset", "z"); err != nil {
			t.Fatalf("crypto_asset rejected after re-apply: %v", err)
		}
		if !cryptoTableExists(db, engine, "crypto_assets") || !cryptoTableExists(db, engine, "crypto_policies") {
			t.Fatal("tables missing after re-apply")
		}
	})
}
