// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"database/sql"
	"testing"
)

// 000400 (W43-11): exceptions admit the credential target; rolling back drops
// them and their tenant stamps, keeps the other targets, and re-applies.
func TestMigration000400_FindingTargetCredential(t *testing.T) {
	fingerprintEngines(t, func(t *testing.T, db *sql.DB, engine string) {
		if err := RunMigrations(db, engine); err != nil {
			t.Fatalf("RunMigrations: %v", err)
		}
		const exc = `INSERT INTO finding_exceptions (id, target_type, target_id, finding_code, justification_code, created_by, created_at, expires_at)
			VALUES (?, ?, ?, 'account.standing_superuser', 'risk_accepted', 'u', '2026-12-01T00:00:00Z', '2027-06-01T00:00:00Z')`
		for id, tt := range map[string]string{"e-cert": "certificate", "e-crypto": "crypto_asset", "e-cred": "credential"} {
			if err := execQ(db, engine, exc, id, tt, "x-"+id); err != nil {
				t.Fatalf("%s rejected: %v", tt, err)
			}
		}
		if err := execQ(db, engine, exc, "e-bad", "account", "x"); err == nil {
			t.Fatal("an unknown exception target was accepted")
		}
		if err := execQ(db, engine, `INSERT INTO finding_exception_tenants (exception_id, tenant_id) VALUES (?, ?)`, "e-cred", "acme"); err != nil {
			t.Fatal(err)
		}

		if err := RollbackMigration(db, engine, 399); err != nil {
			t.Fatalf("RollbackMigration: %v", err)
		}
		var n int
		if err := db.QueryRow(`SELECT COUNT(*) FROM finding_exceptions WHERE target_type = 'credential'`).Scan(&n); err != nil || n != 0 {
			t.Fatalf("credential exceptions must go on rollback: n=%d err=%v", n, err)
		}
		if err := db.QueryRow(`SELECT COUNT(*) FROM finding_exceptions`).Scan(&n); err != nil || n != 2 {
			t.Fatalf("the other exceptions must survive: n=%d err=%v", n, err)
		}
		if err := db.QueryRow(`SELECT COUNT(*) FROM finding_exception_tenants WHERE exception_id = 'e-cred'`).Scan(&n); err != nil || n != 0 {
			t.Fatalf("the orphaned tenant stamp must go too: n=%d err=%v", n, err)
		}
		if err := execQ(db, engine, exc, "e-cred2", "credential", "y"); err == nil {
			t.Fatal("credential must be rejected after rollback")
		}
		if err := execQ(db, engine, exc, "e-crypto2", "crypto_asset", "y"); err != nil {
			t.Fatalf("crypto_asset must still be accepted after rollback: %v", err)
		}
		if err := RunMigrations(db, engine); err != nil {
			t.Fatalf("re-apply: %v", err)
		}
		if err := execQ(db, engine, exc, "e-cred3", "credential", "z"); err != nil {
			t.Fatalf("credential rejected after re-apply: %v", err)
		}
	})
}
