// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package hostcrypto

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func seedDatabase(f *testing.F, sub string) {
	files, _ := filepath.Glob(filepath.Join("testdata", "databases", sub))
	for _, p := range files {
		if b, err := os.ReadFile(p); err == nil {
			f.Add(b)
		}
	}
}

// checkSettings holds parser output to the hub's bar: allowlisted keys only,
// and a Database built from it validates.
func checkSettings(t *testing.T, fam string, set map[string]string) {
	t.Helper()
	for k := range set {
		if !allFamilyKeys[fam][k] {
			t.Fatalf("key %q is not on the %s allowlist", k, fam)
		}
	}
	if err := (DBConfigFile{Path: "/etc/x.conf", Family: fam, Settings: set}).validate(); err != nil {
		t.Fatal(err)
	}
	r := Report{Status: StatusOK, Databases: []Database{{Tech: DBMySQL, NativeEncryption: NativeOff, KeyManager: KeyMgrNone, Settings: set}}}
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
}

func FuzzMySQLConfig(f *testing.F) {
	seedDatabase(f, "*/etc/mysql/*/*.cnf")
	seedDatabase(f, "*/etc/mysql/*.cnf")
	f.Add([]byte("[mysqld]\nplugin-load-add=a;b=c\n!includedir /etc/mysql/\npassword=x\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		of := parseMySQLConf(bytes.NewReader(data))
		checkSettings(t, famMySQL, of.settings)
		if m := parseMySQLManifest(bytes.NewReader(data)); m != nil {
			checkSettings(t, famMySQL, m)
		}
	})
}

func FuzzPostgresConfig(f *testing.F) {
	seedDatabase(f, "postgres-*/etc/postgresql/*/main/postgresql.conf")
	f.Add([]byte("shared_preload_libraries = 'a,pg_tde'\ndata_directory='/x'\nport 5432\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		checkSettings(t, famPostgres, parsePostgresConf(bytes.NewReader(data)))
		checkSettings(t, famRedis, parseRedisConf(bytes.NewReader(data)))
		checkSettings(t, famMSSQL, parseMSSQLConf(bytes.NewReader(data)))
	})
}

func FuzzMongoConfig(f *testing.F) {
	seedDatabase(f, "mongo-*/etc/mongod.conf")
	f.Add([]byte("security: &a\n  kmip: *a\n"))
	f.Add([]byte("security:\n  enableEncryption: yes\n  kmip: {}\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if set, ok := parseMongoConf(bytes.NewReader(data)); ok {
			checkSettings(t, famMongo, set)
		}
	})
}
