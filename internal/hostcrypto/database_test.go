// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package hostcrypto

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
)

const leakMark = "LEAKMARK-"

// loadTree reads a fixture directory into an in-memory "/" and, when leak is
// set, appends secret-looking lines to every config in it: those lines are
// generated here so no secret-shaped value is committed.
func loadTree(t testing.TB, name string, leak bool) fstest.MapFS {
	t.Helper()
	root := filepath.Join("testdata", "databases", name)
	m := fstest.MapFS{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if leak {
			b = append(b, leakLines(rel)...)
		}
		m[rel] = &fstest.MapFile{Data: b, Mode: 0o644}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func leakLines(rel string) string {
	switch {
	case strings.HasSuffix(rel, "mongod.conf"):
		return "operationProfiling:\n  slowOpThresholdMs: 100\nnet2:\n  tls:\n    certificateKeyFilePassword: LEAKMARK-tls\nsetParameter:\n  ldapQueryPassword: LEAKMARK-ldap\n"
	case strings.HasSuffix(rel, "postgresql.conf"):
		return "\npassword = 'LEAKMARK-pg'\nssl_key_file = '/LEAKMARK-key'\nprimary_conninfo = 'host=x password=LEAKMARK-conn'\n"
	case strings.HasSuffix(rel, "redis.conf"):
		return "\nrequirepass LEAKMARK-req\nmasterauth LEAKMARK-master\n"
	case strings.HasSuffix(rel, "mssql.conf"):
		return "\n[sqlagent]\npassword = LEAKMARK-sql\n"
	case strings.HasSuffix(rel, ".cnf") || strings.HasSuffix(rel, "my.cnf"):
		return "\n[client]\npassword=LEAKMARK-client\nuser=LEAKMARK-user\n[mysqld]\nssl-key=/LEAKMARK-ssl\nmaster-password=LEAKMARK-m\nkey_buffer_size=\"LEAKMARK-conn\"\n"
	}
	return ""
}

func mergeTrees(ts ...fstest.MapFS) fstest.MapFS {
	out := fstest.MapFS{}
	for _, t := range ts {
		for k, v := range t {
			out[k] = v
		}
	}
	return out
}

func readOne(t *testing.T, tree fs.FS, l DBListener, vols ...Volume) Database {
	t.Helper()
	dbs, _ := ReadDatabases(DatabaseInput{Listeners: []DBListener{l}, FS: tree, Volumes: vols})
	if len(dbs) != 1 {
		t.Fatalf("want 1 database, got %d", len(dbs))
	}
	rep := Report{Status: StatusOK, Databases: dbs}
	if err := rep.Validate(); err != nil {
		t.Fatalf("database fails the hub validation: %v", err)
	}
	return dbs[0]
}

var testVols = []Volume{{Mount: "/", Role: RoleOS, Encryption: EncNone}, {Mount: "/data", Role: RoleData, Encryption: EncHostFDE}, {Mount: "/var", Role: RoleOS, Encryption: EncNone}}

func TestMySQLEncryptedPartial(t *testing.T) {
	tree := loadTree(t, "mysql-enc", true)
	tree["var/lib/mysql-keyring/keyring"].Mode = 0o640
	d := readOne(t, tree, DBListener{Tech: "mysql", Port: 3306, Comm: "mysqld"}, testVols...)
	if d.Tech != DBMySQL || d.DataDir != "/data/mysql" || d.VolumeMount != "/data" {
		t.Fatalf("tech/datadir/volume: %+v", d)
	}
	if d.NativeEncryption != NativePartial || len(d.Unencrypted) != 1 || d.Unencrypted[0] != "binlog" {
		t.Fatalf("native: %+v", d)
	}
	if d.KeyManager != KeyMgrFileOnHost || d.KeyFilePath != "/var/lib/mysql-keyring/keyring" || d.KeyFileMode != "0640" {
		t.Fatalf("key: %+v", d)
	}
	if d.Settings["innodb_undo_log_encrypt"] != "ON" || d.Settings["default_table_encryption"] != "ON" {
		t.Fatalf("settings: %v", d.Settings)
	}
	for k := range d.Settings {
		if !allFamilyKeys[famMySQL][k] {
			t.Errorf("setting %q is not on the allowlist", k)
		}
	}
}

func TestMySQLOff(t *testing.T) {
	d := readOne(t, loadTree(t, "mysql-off", true), DBListener{Tech: "mysql", Port: 3306, Comm: "mysqld"}, testVols...)
	if d.NativeEncryption != NativeOff || d.KeyManager != KeyMgrNone || d.DataDir != "/var/lib/mysql" || d.VolumeMount != "/var" || d.KeyFilePath != "" {
		t.Fatalf("%+v", d)
	}
}

func TestMySQLNoConfig(t *testing.T) {
	d := readOne(t, fstest.MapFS{}, DBListener{Tech: "mysql", Port: 3306}, testVols...)
	if d.NativeEncryption != NativeUnknown || d.UnknownReason != reasonDBNoConfig {
		t.Fatalf("%+v", d)
	}
}

func TestMariaDBEncrypted(t *testing.T) {
	tree := loadTree(t, "mariadb-enc", true)
	tree["etc/mysql/encryption/keyfile.enc"].Mode = 0o640
	d := readOne(t, tree, DBListener{Tech: "mysql", Port: 3306, Comm: "mariadbd"})
	if d.Tech != DBMariaDB || d.NativeEncryption != NativeOn || len(d.Unencrypted) != 0 {
		t.Fatalf("%+v", d)
	}
	if d.KeyManager != KeyMgrFileOnHost || d.KeyFilePath != "/etc/mysql/encryption/keyfile.enc" || d.KeyFileMode != "0640" {
		t.Fatalf("key: %+v", d)
	}
}

func TestMariaDBPartialDecidedByConfigMarker(t *testing.T) {
	// comm is mysqld (older MariaDB packages), so only the config says MariaDB.
	d := readOne(t, loadTree(t, "mariadb-partial", true), DBListener{Tech: "mysql", Port: 3306, Comm: "mysqld", Exe: "/usr/sbin/mysqld"})
	if d.Tech != DBMariaDB || d.NativeEncryption != NativePartial || d.KeyManager != KeyMgrVault {
		t.Fatalf("%+v", d)
	}
	want := []string{"redo_log", "temp", "binlog"}
	if strings.Join(d.Unencrypted, ",") != strings.Join(want, ",") {
		t.Fatalf("unencrypted %v", d.Unencrypted)
	}
}

func TestMySQLKeyringManifestOnly(t *testing.T) {
	d := readOne(t, loadTree(t, "mysql-manifest", false), DBListener{Tech: "mysql", Port: 3306, Comm: "mysqld"})
	if d.Tech != DBMySQL || d.NativeEncryption != NativePartial && d.NativeEncryption != NativeUnknown {
		t.Fatalf("%+v", d)
	}
	// Defaults off but a keyring is configured: tables may be encrypted one by one.
	if d.NativeEncryption != NativeUnknown || d.UnknownReason != reasonDBPerTable || d.KeyManager != KeyMgrKMIP {
		t.Fatalf("%+v", d)
	}
}

func TestMongo(t *testing.T) {
	tree := loadTree(t, "mongo-enc", true)
	tree["etc/mongodb/keyfile"].Mode = 0o600
	d := readOne(t, tree, DBListener{Tech: "mongodb", Port: 27017}, testVols...)
	if d.NativeEncryption != NativeOn || d.KeyManager != KeyMgrFileOnHost || d.KeyFilePath != "/etc/mongodb/keyfile" || d.KeyFileMode != "0600" || d.DataDir != "/var/lib/mongodb" || d.VolumeMount != "/var" {
		t.Fatalf("%+v", d)
	}
	k := readOne(t, loadTree(t, "mongo-kmip", true), DBListener{Tech: "mongodb", Port: 27017})
	if k.NativeEncryption != NativeOn || k.KeyManager != KeyMgrKMIP || k.KeyFilePath != "" {
		t.Fatalf("%+v", k)
	}
	o := readOne(t, loadTree(t, "mongo-off", true), DBListener{Tech: "mongodb", Port: 27017})
	if o.NativeEncryption != NativeOff || o.KeyManager != KeyMgrNone {
		t.Fatalf("%+v", o)
	}
	u := readOne(t, fstest.MapFS{}, DBListener{Tech: "mongodb", Port: 27017})
	if u.NativeEncryption != NativeUnknown {
		t.Fatalf("%+v", u)
	}
}

func TestPostgres(t *testing.T) {
	d := readOne(t, loadTree(t, "postgres-tde", true), DBListener{Tech: "postgres", Port: 5432, Exe: "/usr/lib/postgresql/17/bin/postgres"})
	if d.NativeEncryption != NativeOn || d.KeyManager != KeyMgrUnknown || d.Version != "17" || d.DataDir != "/var/lib/postgresql/17/main" {
		t.Fatalf("%+v", d)
	}
	off := readOne(t, loadTree(t, "postgres-off", true), DBListener{Tech: "postgres", Port: 5432, Cwd: "/var/lib/postgresql/16/main"}, testVols...)
	if off.NativeEncryption != NativeOff || off.KeyManager != KeyMgrNone || off.DataDir != "/var/lib/postgresql/16/main" || off.VolumeMount != "/var" {
		t.Fatalf("%+v", off)
	}
	// Two clusters: each listener matches its own config by port.
	both := mergeTrees(loadTree(t, "postgres-tde", false), loadTree(t, "postgres-off", false))
	both["etc/postgresql/16/main/postgresql.conf"].Data = bytes.ReplaceAll(both["etc/postgresql/16/main/postgresql.conf"].Data, []byte("5432"), []byte("5433"))
	dbs, _ := ReadDatabases(DatabaseInput{FS: both, Listeners: []DBListener{{Tech: "postgres", Port: 5432}, {Tech: "postgres", Port: 5433}}})
	if len(dbs) != 2 || dbs[0].NativeEncryption != NativeOn || dbs[1].NativeEncryption != NativeOff {
		t.Fatalf("%+v", dbs)
	}
}

// TestPostgresNamedCluster: a second Debian cluster lives under its own name,
// and a dedicated agent user cannot read another user's postmaster cwd, so the
// config must be found by glob and matched by port.
func TestPostgresNamedCluster(t *testing.T) {
	tree := fstest.MapFS{
		"etc/postgresql/16/main/postgresql.conf":  {Data: []byte("data_directory = '/var/lib/postgresql/16/main'\nport = 5432\n")},
		"etc/postgresql/16/vault/postgresql.conf": {Data: []byte("data_directory = '/srv/enc/pg'\nport = 5434\n")},
	}
	dbs, _ := ReadDatabases(DatabaseInput{FS: tree, Volumes: testVols, Listeners: []DBListener{{Tech: "postgres", Port: 5434}}})
	if len(dbs) != 1 || dbs[0].NativeEncryption != NativeOff || dbs[0].DataDir != "/srv/enc/pg" {
		t.Fatalf("%+v", dbs)
	}
}

func TestPostgresConfigInDataDir(t *testing.T) {
	// RHEL layout: the config sits in the postmaster's working directory.
	tree := fstest.MapFS{"srv/pg/postgresql.conf": {Data: []byte("shared_preload_libraries = 'pg_tde'\n")}}
	d := readOne(t, tree, DBListener{Tech: "postgres", Port: 5432, Cwd: "/srv/pg"})
	if d.NativeEncryption != NativeOn || d.DataDir != "/srv/pg" {
		t.Fatalf("%+v", d)
	}
	noConf := readOne(t, fstest.MapFS{}, DBListener{Tech: "postgres", Port: 5432})
	if noConf.NativeEncryption != NativeUnknown || noConf.UnknownReason != reasonDBNoConfig {
		t.Fatalf("%+v", noConf)
	}
}

func TestRedisAndMSSQL(t *testing.T) {
	r := readOne(t, loadTree(t, "redis", true), DBListener{Tech: "redis", Port: 6379}, testVols...)
	if r.NativeEncryption != NativeOff || r.KeyManager != KeyMgrNone || r.DataDir != "/var/lib/redis" || r.VolumeMount != "/var" {
		t.Fatalf("%+v", r)
	}
	r2 := readOne(t, fstest.MapFS{}, DBListener{Tech: "redis", Port: 6379, Cwd: "/data/redis"}, testVols...)
	if r2.DataDir != "/data/redis" || r2.VolumeMount != "/data" {
		t.Fatalf("%+v", r2)
	}
	m := readOne(t, loadTree(t, "mssql", true), DBListener{Tech: "mssql", Port: 1433}, testVols...)
	if m.NativeEncryption != NativeUnknown || m.UnknownReason != reasonDBTDE || m.DataDir != "/data/mssql" {
		t.Fatalf("%+v", m)
	}
	m2 := readOne(t, fstest.MapFS{}, DBListener{Tech: "mssql", Port: 1433})
	if m2.DataDir != "/var/opt/mssql/data" {
		t.Fatalf("%+v", m2)
	}
}

// dbDenyFS answers permission denied for a path and everything under it.
type dbDenyFS struct {
	fs.FS
	prefix string
}

func (d dbDenyFS) Open(name string) (fs.File, error) {
	if name == d.prefix || strings.HasPrefix(name, d.prefix+"/") {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrPermission}
	}
	return d.FS.Open(name)
}

func TestRootOnlyConfig(t *testing.T) {
	full := loadTree(t, "mysql-enc", true)
	denied := dbDenyFS{FS: full, prefix: "etc/mysql/mysql.conf.d"}
	l := DBListener{Tech: "mysql", Port: 3306, Comm: "mysqld"}

	dbs, partial := ReadDatabases(DatabaseInput{Listeners: []DBListener{l}, FS: denied})
	if len(dbs) != 1 || dbs[0].NativeEncryption != NativeUnknown || dbs[0].UnknownReason != reasonDBUnreadable || !partial {
		t.Fatalf("unprivileged: %+v partial=%v", dbs, partial)
	}

	// The root half reads the same paths with full access and returns parsed facts.
	root := ReadDBConfigs(full)
	rr := RootReport{Status: StatusOK, DBConfigs: root.Files}
	if err := rr.Validate(); err != nil {
		t.Fatal(err)
	}
	dbs, partial = ReadDatabases(DatabaseInput{Listeners: []DBListener{l}, FS: denied, Root: root.Files})
	if len(dbs) != 1 || dbs[0].NativeEncryption != NativePartial || partial || dbs[0].DataDir != "/data/mysql" {
		t.Fatalf("with root: %+v partial=%v", dbs, partial)
	}
}

func TestRootReportRejectsUnlistedSetting(t *testing.T) {
	bad := []RootReport{
		{Status: StatusOK, DBConfigs: []DBConfigFile{{Path: "/etc/my.cnf", Family: famMySQL, Settings: map[string]string{"password": "x"}}}},
		{Status: StatusOK, DBConfigs: []DBConfigFile{{Path: "/etc/my.cnf", Family: "oracle"}}},
		{Status: StatusOK, DBConfigs: []DBConfigFile{{Path: "etc/my.cnf", Family: famMySQL}}},
		{Status: StatusOK, DBConfigs: []DBConfigFile{{Path: "/etc/my.cnf", Family: famRedis, Settings: map[string]string{"dir": "/a\nb"}}}},
		{Status: StatusOK, DBConfigs: make([]DBConfigFile, MaxDBConfigFiles+1)},
	}
	for i, r := range bad {
		if r.Validate() == nil {
			t.Errorf("case %d accepted", i)
		}
	}
}

func TestIncludeLoopAndDepth(t *testing.T) {
	tree := fstest.MapFS{
		"etc/mysql/my.cnf": {Data: []byte("!include /etc/mysql/a.cnf\n[mysqld]\ndatadir=/d0\n")},
		"etc/mysql/a.cnf":  {Data: []byte("!include /etc/mysql/my.cnf\n!includedir /etc/mysql/\n[mysqld]\ndatadir=/d1\n")},
	}
	scan := ReadDBConfigs(tree)
	if len(scan.Files) == 0 || len(scan.Files) > MaxDBConfigFiles {
		t.Fatalf("files %d", len(scan.Files))
	}
	many := fstest.MapFS{}
	for i := 0; i < 200; i++ {
		many["etc/my.cnf.d/f"+string(rune('a'+i%26))+string(rune('a'+i/26))+".cnf"] = &fstest.MapFile{Data: []byte("[mysqld]\ndatadir=/x\n")}
	}
	if n := len(ReadDBConfigs(many).Files); n != MaxDBConfigFiles {
		t.Fatalf("cap: %d", n)
	}
}

func TestListenersDedupedAndUnknownIgnored(t *testing.T) {
	dbs, _ := ReadDatabases(DatabaseInput{FS: fstest.MapFS{}, Listeners: []DBListener{
		{Tech: "redis", Port: 6379}, {Tech: "redis", Port: 6379}, {Tech: "nginx", Port: 80}, {Tech: "mssql", Port: 1433},
	}})
	if len(dbs) != 2 || dbs[0].Tech != DBMSSQL || dbs[1].Tech != DBRedis {
		t.Fatalf("%+v", dbs)
	}
	if d, _ := ReadDatabases(DatabaseInput{Listeners: []DBListener{{Tech: "redis"}}}); d != nil {
		t.Fatal("nil fs read something")
	}
}

func TestVolumeFor(t *testing.T) {
	vols := []Volume{{Mount: "/"}, {Mount: "/var"}, {Mount: "/var/lib/db"}, {Mount: "C:"}}
	for p, want := range map[string]string{
		"/var/lib/db/x": "/var/lib/db", "/var/lib/db": "/var/lib/db", "/var/lib/dbx": "/var",
		"/var": "/var", "/varx": "/", "/home/u": "/", "/var/../etc": "/", "rel": "", "": "",
	} {
		if got := VolumeFor(vols, p); got != want {
			t.Errorf("%q: %q want %q", p, got, want)
		}
	}
	if VolumeFor([]Volume{{Mount: "/data"}}, "/etc") != "" {
		t.Error("no root volume should not match")
	}
}

func TestParsersDropAndSanitise(t *testing.T) {
	of := parseMySQLConf(strings.NewReader(strings.Join([]string{
		"[client]", "datadir=/client", "[mysqld]", "loose-innodb-encrypt-tables = on",
		"datadir = relative/dir", "plugin-load-add = /opt/x/file_key_management.so", "plugin-load-add=name=hashicorp_key_management.so;aws_key_management",
		"early_plugin_load = \"keyring_file.so\" # c", "password=LEAKMARK-1", "binlog_encryption = ON\x01", "[mysqld-8.0]", "default_table_encryption=1", "!includedir /etc/mysql/conf.d", "!include relative.cnf",
	}, "\n")))
	if of.settings["innodb_encrypt_tables"] != "on" || of.settings["datadir"] != "" || of.settings["binlog_encryption"] != "" || of.settings["default_table_encryption"] != "1" {
		t.Fatalf("%v", of.settings)
	}
	if got := of.settings["plugin_load_add"]; got != "name,hashicorp_key_management,aws_key_management" {
		t.Fatalf("plugins %q", got)
	}
	if of.settings["early_plugin_load"] != "keyring_file" || len(of.includes) != 1 {
		t.Fatalf("%v %v", of.settings, of.includes)
	}
	for k, v := range of.settings {
		if strings.Contains(k+v, leakMark) {
			t.Fatal("leak")
		}
	}
	if m, ok := parseMongoConf(strings.NewReader("a: [")); ok || m != nil {
		t.Fatal("bad yaml accepted")
	}
	if m, ok := parseMongoConf(strings.NewReader("security:\n  enableEncryption: maybe\n")); !ok || len(m) != 0 {
		t.Fatalf("%v", m)
	}
	if pm := parsePostgresConf(strings.NewReader("shared_preload_libraries='pg_tde'\nshared_preload_libraries = ''\nport=abc\ndata_directory='rel'\n")); len(pm) != 0 {
		t.Fatalf("last assignment must win: %v", pm)
	}
	if mm := parseMySQLManifest(strings.NewReader(`{"components":"file://component_keyring_file,file://other"}`)); mm["keyring_component"] != "component_keyring_file" {
		t.Fatalf("%v", mm)
	}
	if parseMySQLManifest(strings.NewReader("{")) != nil {
		t.Fatal("bad json")
	}
}

func TestKeyManagerOf(t *testing.T) {
	for n, want := range map[string]string{
		"keyring_okv": KeyMgrKMIP, "component_keyring_kmip": KeyMgrKMIP, "keyring_hashicorp": KeyMgrVault, "keyring_vault": KeyMgrVault,
		"keyring_aws": KeyMgrCloudKMS, "keyring_oci": KeyMgrCloudKMS, "aws_key_management": KeyMgrCloudKMS,
		"keyring_encrypted_file": KeyMgrFileOnHost, "component_keyring_file": KeyMgrFileOnHost, "file_key_management": KeyMgrFileOnHost, "other": "",
	} {
		if got := keyManagerOf([]string{n}); got != want {
			t.Errorf("%s: %q want %q", n, got, want)
		}
	}
}

// TestNoSecretReachesOutput runs every fixture with secret-looking lines
// appended and fails if any marker is in the report or the root half's JSON.
func TestNoSecretReachesOutput(t *testing.T) {
	var all [][]byte
	var rootFiles []DBConfigFile
	var dbs []Database
	for _, c := range []struct {
		name string
		l    DBListener
	}{
		{"mysql-enc", DBListener{Tech: "mysql", Port: 3306}}, {"mysql-off", DBListener{Tech: "mysql", Port: 3307}},
		{"mariadb-enc", DBListener{Tech: "mysql", Port: 3308, Comm: "mariadbd"}}, {"mariadb-partial", DBListener{Tech: "mysql", Port: 3309}},
		{"mongo-enc", DBListener{Tech: "mongodb", Port: 27017}}, {"mongo-kmip", DBListener{Tech: "mongodb", Port: 27018}},
		{"postgres-tde", DBListener{Tech: "postgres", Port: 5432}}, {"postgres-off", DBListener{Tech: "postgres", Port: 5433}},
		{"redis", DBListener{Tech: "redis", Port: 6379}}, {"mssql", DBListener{Tech: "mssql", Port: 1433}},
	} {
		tree := loadTree(t, c.name, true)
		raw := 0
		for _, f := range tree {
			if bytes.Contains(f.Data, []byte(leakMark)) {
				raw++
			}
		}
		if raw == 0 && c.name != "mysql-manifest" {
			t.Fatalf("%s: no marker was appended", c.name)
		}
		d, _ := ReadDatabases(DatabaseInput{Listeners: []DBListener{c.l}, FS: tree})
		dbs = append(dbs, d...)
		rootFiles = append(rootFiles, ReadDBConfigs(tree).Files...)
	}
	rep, _ := json.Marshal(Report{Status: StatusOK, Databases: dbs})
	root, _ := json.Marshal(RootReport{Status: StatusOK, DBConfigs: rootFiles})
	all = append(all, rep, root)
	for _, b := range all {
		if bytes.Contains(b, []byte(leakMark)) {
			t.Fatalf("marker reached output: %s", b)
		}
	}
	if len(dbs) < 10 {
		t.Fatalf("only %d databases read", len(dbs))
	}
}

func TestOpenRegularRejectsNonRegular(t *testing.T) {
	if _, _, err := openRegular(fstest.MapFS{"d/x": {Data: []byte("a")}}, "/d"); !errors.Is(err, errNotRegular) {
		t.Fatalf("dir: %v", err)
	}
}
