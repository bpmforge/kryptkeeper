// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"database/sql"
	"testing"
)

func hostEncHasColumn(t *testing.T, db *sql.DB, engine, table, column string) bool {
	t.Helper()
	if engine == "sqlite" {
		return columnExists(t, db, table, column)
	}
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM information_schema.columns WHERE table_name = $1 AND column_name = $2", table, column).Scan(&n); err != nil {
		t.Fatalf("information_schema: %v", err)
	}
	return n > 0
}

// 000401 and 000402 (W44-09) are all-additive: defaults land on existing rows,
// rollback drops only the new columns and re-applying works.
func TestMigrations000401And000402_HostEncryption(t *testing.T) {
	fingerprintEngines(t, func(t *testing.T, db *sql.DB, engine string) {
		if err := RunMigrations(db, engine); err != nil {
			t.Fatalf("RunMigrations: %v", err)
		}
		policyCols := []string{"disk_min_argon2_mib", "keystore_min_mac_iterations", "vault_keyring_max_age_days", "secret_require_expiry"}
		fileCols := []string{"key_protection", "key_protection_detail", "keystore_protection"}
		check := func(want bool) {
			t.Helper()
			for _, c := range policyCols {
				if got := hostEncHasColumn(t, db, engine, "crypto_policies", c); got != want {
					t.Errorf("crypto_policies.%s present=%v want %v", c, got, want)
				}
			}
			for _, c := range fileCols {
				if got := hostEncHasColumn(t, db, engine, "discovered_files", c); got != want {
					t.Errorf("discovered_files.%s present=%v want %v", c, got, want)
				}
			}
		}
		check(true)

		if err := execQ(db, engine, `INSERT INTO crypto_policies (tenant, updated_at) VALUES (?, ?)`, "t", "2026-12-02T00:00:00Z"); err != nil {
			t.Fatal(err)
		}
		var mib, iters, age int
		var req any
		if err := db.QueryRow(`SELECT disk_min_argon2_mib, keystore_min_mac_iterations, vault_keyring_max_age_days, secret_require_expiry FROM crypto_policies`).Scan(&mib, &iters, &age, &req); err != nil {
			t.Fatal(err)
		}
		if mib != 64 || iters != 2048 || age != 365 {
			t.Errorf("policy defaults %d %d %d", mib, iters, age)
		}
		if err := execQ(db, engine, `INSERT INTO discovered_files (id, tenant, host, path, kind, posture, findings) VALUES (?, ?, ?, ?, ?, ?, '[]')`,
			"f1", "t", "h", "/k.pem", "key", "standard"); err != nil {
			t.Fatal(err)
		}
		var kp, kd, ks string
		if err := db.QueryRow(`SELECT key_protection, key_protection_detail, keystore_protection FROM discovered_files`).Scan(&kp, &kd, &ks); err != nil || kp != "" || kd != "" || ks != "{}" {
			t.Fatalf("file defaults %q %q %q err=%v", kp, kd, ks, err)
		}

		if err := RollbackMigration(db, engine, 401); err != nil {
			t.Fatalf("rollback 402: %v", err)
		}
		for _, c := range fileCols {
			if hostEncHasColumn(t, db, engine, "discovered_files", c) {
				t.Errorf("discovered_files.%s survives rollback", c)
			}
		}
		if err := RollbackMigration(db, engine, 400); err != nil {
			t.Fatalf("rollback 401: %v", err)
		}
		check(false)
		var n int
		if err := db.QueryRow(`SELECT COUNT(*) FROM discovered_files`).Scan(&n); err != nil || n != 1 {
			t.Fatalf("rollback must keep file rows: n=%d err=%v", n, err)
		}
		if err := RunMigrations(db, engine); err != nil {
			t.Fatalf("re-apply: %v", err)
		}
		check(true)
	})
}
