// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package hostcrypto

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"
)

// Database posture from the host (W44-07, D-361): no database login. The data
// directory and encryption facts come from fixed option-file paths, read
// through the allowlists in database_config.go.

const (
	MaxDBConfigFiles = 64
	maxIncludeDepth  = 4

	reasonDBUnreadable = "config is not readable by the agent"
	reasonDBNoConfig   = "no config file found"
	reasonDBParse      = "config could not be parsed"
	reasonDBTDE        = "TDE state needs a database login"
	reasonDBPerTable   = "per-table encryption needs a database login"
)

// DBListener is the part of a host listener the database reader needs. The
// agent converts its own listener type; this package stays a leaf.
type DBListener struct {
	Tech string
	Port int
	Comm string
	Exe  string
	Cwd  string
}

// DBConfigFile is one parsed option file: only allowlisted keys. Path is one
// of the fixed paths below (or a file under a fixed include directory), never
// a value from the hub.
type DBConfigFile struct {
	Path   string `json:"path"`
	Family string `json:"family"`
	// MariaDB is set when the file has a [mariadb*] section, one of the
	// markers that tells MariaDB from MySQL.
	MariaDB  bool              `json:"mariadb,omitempty"`
	Settings map[string]string `json:"settings,omitempty"`
}

func (f DBConfigFile) validate() error {
	allowed, ok := allFamilyKeys[f.Family]
	if !ok || !validPath(f.Path, false) {
		return fmt.Errorf("unknown family or bad path")
	}
	if len(f.Settings) > 32 {
		return fmt.Errorf("too many settings")
	}
	for k, v := range f.Settings {
		if !allowed[k] || len(v) > maxValueLen || strings.ContainsAny(v, "\x00\r\n") {
			return fmt.Errorf("setting is not on the allowlist")
		}
	}
	return nil
}

// DBUnreadable is a fixed config path that exists but could not be read.
type DBUnreadable struct {
	Family string
	Path   string
}

// DBConfigScan is the result of reading every fixed database config path.
type DBConfigScan struct {
	Files      []DBConfigFile
	Unreadable []DBUnreadable
}

// Fixed config locations. The root half reads exactly these; nothing here is
// derived from a listener or the hub.
var (
	mysqlRoots = []string{"/etc/my.cnf", "/etc/mysql/my.cnf", "/etc/mysql/mariadb.cnf"}
	mysqlDirs  = []string{"/etc/my.cnf.d", "/etc/mysql/conf.d", "/etc/mysql/mysql.conf.d", "/etc/mysql/mariadb.conf.d"}
	// !include and !includedir are followed only inside these.
	mysqlIncludeRoots = []string{"/etc/mysql", "/etc/my.cnf.d"}
	mysqlManifests    = []string{"/usr/sbin/mysqld.my", "/usr/libexec/mysqld.my"}
	mysqlPluginDirs   = []string{"/usr/lib/mysql/plugin", "/usr/lib64/mysql/plugin"}
	mongoConfPaths    = []string{"/etc/mongod.conf"}
	mssqlConfPath     = "/var/opt/mssql/mssql.conf"
	redisConfPaths    = []string{"/etc/redis/redis.conf", "/etc/redis.conf"}
	postgresConfFixed = []string{"/var/lib/pgsql/data/postgresql.conf"}
	// Debian/Ubuntu keep each cluster under /etc/postgresql/<ver>/<name>/, not only "main".
	postgresConfGlobs = []string{"/etc/postgresql/*/*/postgresql.conf", "/var/lib/pgsql/*/data/postgresql.conf"}
)

var errNotRegular = errors.New("not a regular file")

func relPath(p string) string {
	p = strings.TrimPrefix(path.Clean(p), "/")
	if p == "" {
		return "."
	}
	return p
}

// openRegular opens p and checks the open descriptor is a regular file, so a
// swapped node (FIFO, device) cannot be read.
func openRegular(fsys fs.FS, p string) (fs.File, fs.FileInfo, error) {
	f, err := fsys.Open(relPath(p))
	if err != nil {
		return nil, nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	if !fi.Mode().IsRegular() {
		f.Close()
		return nil, nil, errNotRegular
	}
	return f, fi, nil
}

type dbScanner struct {
	fsys fs.FS
	scan DBConfigScan
	seen map[string]bool
}

func (s *dbScanner) full() bool { return len(s.scan.Files) >= MaxDBConfigFiles }

// open returns the file, or nil after recording why it could not be read.
// A missing file is not a finding.
func (s *dbScanner) open(family, p string) fs.File {
	f, _, err := openRegular(s.fsys, p)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, errNotRegular) {
			s.scan.Unreadable = append(s.scan.Unreadable, DBUnreadable{Family: family, Path: p})
		}
		return nil
	}
	return f
}

func (s *dbScanner) add(f DBConfigFile) {
	if len(f.Settings) == 0 && !f.MariaDB {
		return
	}
	s.scan.Files = append(s.scan.Files, f)
}

func underAny(p string, roots []string) bool {
	p = path.Clean(p)
	for _, r := range roots {
		if p == r || strings.HasPrefix(p, r+"/") {
			return true
		}
	}
	return false
}

func (s *dbScanner) mysqlFile(p string, depth int, viaInclude bool) {
	p = path.Clean(p)
	if s.seen[p] || s.full() || depth > maxIncludeDepth || (viaInclude && !underAny(p, mysqlIncludeRoots)) {
		return
	}
	s.seen[p] = true
	f := s.open(famMySQL, p)
	if f == nil {
		return
	}
	of := parseMySQLConf(f)
	f.Close()
	cf := DBConfigFile{Path: p, Family: famMySQL, Settings: of.settings,
		MariaDB: of.mariadbSection || strings.Contains(p, "mariadb")}
	s.add(cf)
	for _, inc := range of.includes {
		if inc.dir {
			s.mysqlDir(inc.path, depth+1, true)
		} else {
			s.mysqlFile(inc.path, depth+1, true)
		}
	}
}

func (s *dbScanner) mysqlDir(p string, depth int, viaInclude bool) {
	p = path.Clean(p)
	if s.seen[p+"/"] || depth > maxIncludeDepth || (viaInclude && !underAny(p, mysqlIncludeRoots)) {
		return
	}
	s.seen[p+"/"] = true
	ents, err := fs.ReadDir(s.fsys, relPath(p))
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, fs.ErrInvalid) {
			s.scan.Unreadable = append(s.scan.Unreadable, DBUnreadable{Family: famMySQL, Path: p})
		}
		return
	}
	for _, e := range ents {
		n := e.Name()
		if strings.HasPrefix(n, ".") || !strings.HasSuffix(n, ".cnf") {
			continue
		}
		s.mysqlFile(path.Join(p, n), depth, false)
	}
}

// keyringComponents records the component names only. The component config
// files (component_keyring_*.cnf) can hold a Vault token or a key path, so
// they are listed by name and never opened.
func (s *dbScanner) mysqlKeyrings() {
	for _, m := range mysqlManifests {
		if f := s.open(famMySQL, m); f != nil {
			set := parseMySQLManifest(f)
			f.Close()
			s.add(DBConfigFile{Path: m, Family: famMySQL, Settings: set})
		}
	}
	var names []string
	for _, d := range mysqlPluginDirs {
		ents, err := fs.ReadDir(s.fsys, relPath(d))
		if err != nil {
			continue
		}
		for _, e := range ents {
			n := e.Name()
			if strings.HasPrefix(n, "component_keyring_") && strings.HasSuffix(n, ".cnf") {
				if c := strings.TrimSuffix(n, ".cnf"); reKeyringComp.FindString(c) == c {
					names = append(names, c)
				}
			}
		}
	}
	if len(names) > 0 {
		sort.Strings(names)
		s.add(DBConfigFile{Path: mysqlPluginDirs[0], Family: famMySQL, Settings: map[string]string{"keyring_component_config": strings.Join(names, ",")}})
	}
}

func (s *dbScanner) simple(family, p string, parse func(io.Reader) map[string]string) {
	if s.full() {
		return
	}
	if f := s.open(family, p); f != nil {
		set := parse(f)
		f.Close()
		s.add(DBConfigFile{Path: p, Family: family, Settings: set})
	}
}

func (s *dbScanner) mongo(p string) {
	f := s.open(famMongo, p)
	if f == nil {
		return
	}
	set, ok := parseMongoConf(f)
	f.Close()
	if !ok {
		// A marker file with no settings tells the deriver the config was
		// present but unusable.
		s.scan.Unreadable = append(s.scan.Unreadable, DBUnreadable{Family: famMongo, Path: p})
		return
	}
	s.add(DBConfigFile{Path: p, Family: famMongo, Settings: set})
}

// ReadDBConfigs reads every fixed database config path under fsys (the host's
// "/" in production). It never follows a path out of those locations.
func ReadDBConfigs(fsys fs.FS) DBConfigScan {
	s := &dbScanner{fsys: fsys, seen: map[string]bool{}}
	for _, p := range mysqlRoots {
		s.mysqlFile(p, 0, false)
	}
	for _, d := range mysqlDirs {
		s.mysqlDir(d, 0, false)
	}
	s.mysqlKeyrings()
	for _, p := range mongoConfPaths {
		s.mongo(p)
	}
	s.simple(famMSSQL, mssqlConfPath, parseMSSQLConf)
	for _, p := range redisConfPaths {
		s.simple(famRedis, p, parseRedisConf)
	}
	pg := append([]string{}, postgresConfFixed...)
	for _, g := range postgresConfGlobs {
		m, _ := fs.Glob(fsys, relPath(g))
		for _, x := range m {
			pg = append(pg, "/"+x)
		}
	}
	for _, p := range pg {
		s.simple(famPostgres, path.Clean(p), parsePostgresConf)
	}
	return s.scan
}

// ---- deriving Database values ---------------------------------------------

// DatabaseInput is everything ReadDatabases needs. Root holds the root half's
// parsed config files for paths the agent could not read itself.
type DatabaseInput struct {
	Listeners []DBListener
	FS        fs.FS
	Volumes   []Volume
	Root      []DBConfigFile
}

// VolumeFor returns the mount point of the volume holding p: the longest
// mount that is a path prefix of p. "" when none matches. Symlinks in p are
// not resolved.
func VolumeFor(vols []Volume, p string) string {
	if !strings.HasPrefix(p, "/") {
		return ""
	}
	p = path.Clean(p)
	best := ""
	for _, v := range vols {
		m := v.Mount
		if !strings.HasPrefix(m, "/") {
			continue
		}
		if m == "/" || p == m || strings.HasPrefix(p, m+"/") {
			if len(m) > len(best) {
				best = m
			}
		}
	}
	return best
}

var rePGVersion = regexp.MustCompile(`/postgresql/([0-9]{1,2})/bin/`)

func listenerBase(l DBListener) string {
	n := l.Comm
	if n == "" {
		n = path.Base(l.Exe)
	}
	return strings.ToLower(n)
}

// mergeFiles combines the agent's own reads with the root half's. A path the
// agent could not read stays unreadable unless the root half supplied it (or
// a file under it, for a directory).
func mergeFiles(scan DBConfigScan, root []DBConfigFile) (files []DBConfigFile, unreadable []DBUnreadable) {
	have := map[string]bool{}
	for _, f := range scan.Files {
		have[f.Path] = true
	}
	files = append(files, scan.Files...)
	for _, f := range root {
		if !have[f.Path] {
			files = append(files, f)
			have[f.Path] = true
		}
	}
	for _, u := range scan.Unreadable {
		covered := false
		for _, f := range root {
			if f.Path == u.Path || strings.HasPrefix(f.Path, u.Path+"/") {
				covered = true
				break
			}
		}
		if !covered {
			unreadable = append(unreadable, u)
		}
	}
	return files, unreadable
}

func byFamily(files []DBConfigFile, fam string) []DBConfigFile {
	var out []DBConfigFile
	for _, f := range files {
		if f.Family == fam {
			out = append(out, f)
		}
	}
	return out
}

func hasUnreadable(un []DBUnreadable, fam string) bool {
	for _, u := range un {
		if u.Family == fam {
			return true
		}
	}
	return false
}

// foldSettings merges files in read order: a later scalar wins, plugin lists
// accumulate.
func foldSettings(files []DBConfigFile) map[string]string {
	out := map[string]string{}
	for _, f := range files {
		for k, v := range f.Settings {
			if mysqlListKeys[k] || k == "keyring_component" || k == "keyring_component_config" {
				if old := out[k]; old != "" {
					v = old + "," + v
				}
			}
			out[k] = v
		}
	}
	return out
}

// pluginSet lists every plugin and component name the settings name.
func pluginSet(set map[string]string) []string {
	var names []string
	for _, k := range []string{"early_plugin_load", "plugin_load", "plugin_load_add", "keyring_component"} {
		if v := set[k]; v != "" {
			names = append(names, strings.Split(v, ",")...)
		}
	}
	for _, k := range []string{"file_key_management", "hashicorp_key_management", "aws_key_management"} {
		if v, ok := set[k]; ok && isOn(v) {
			names = append(names, k)
		}
	}
	return names
}

// keyManagerOf maps keyring and key-management plugin names to a manager.
// First match in load order wins.
func keyManagerOf(names []string) string {
	for _, n := range names {
		n = strings.ToLower(n)
		switch {
		case strings.Contains(n, "hashicorp") || strings.Contains(n, "vault"):
			return KeyMgrVault
		case strings.Contains(n, "kmip") || strings.Contains(n, "okv"):
			return KeyMgrKMIP
		case strings.Contains(n, "aws") || strings.Contains(n, "oci") || strings.Contains(n, "gcp") || strings.Contains(n, "azure"):
			return KeyMgrCloudKMS
		case strings.Contains(n, "keyring_file") || strings.Contains(n, "keyring_encrypted_file") || strings.Contains(n, "file_key_management"):
			return KeyMgrFileOnHost
		}
	}
	return ""
}

// isMariaDB decides MariaDB from the process name first (mariadbd, or a
// mysqld whose path says mariadb), then from config markers: a [mariadb*]
// section, a mariadb config path, or MariaDB-only options. Otherwise MySQL.
func isMariaDB(l DBListener, files []DBConfigFile, set map[string]string) bool {
	if strings.HasPrefix(listenerBase(l), "mariadb") || strings.Contains(strings.ToLower(l.Exe), "mariadb") {
		return true
	}
	for _, f := range files {
		if f.MariaDB {
			return true
		}
	}
	for _, k := range []string{"innodb_encrypt_tables", "innodb_encrypt_log", "encrypt_binlog", "file_key_management_filename"} {
		if _, ok := set[k]; ok {
			return true
		}
	}
	return false
}

func (in DatabaseInput) statKey(d *Database) {
	if d.KeyFilePath == "" || in.FS == nil {
		return
	}
	fi, err := fs.Stat(in.FS, relPath(d.KeyFilePath))
	if err != nil {
		return
	}
	d.KeyFileOwner, _ = ownerGroup(fi)
	d.KeyFileMode = sprintMode(fi)
}

func pickSettings(set map[string]string, keys ...string) map[string]string {
	out := map[string]string{}
	for _, k := range keys {
		if v, ok := set[k]; ok {
			out[k] = v
		}
	}
	return out
}

func (in DatabaseInput) mysql(l DBListener, files []DBConfigFile, unreadable []DBUnreadable) (Database, bool) {
	fam := byFamily(files, famMySQL)
	set := foldSettings(fam)
	tech := DBMySQL
	if isMariaDB(l, fam, set) {
		tech = DBMariaDB
	}
	d := Database{Tech: tech, Port: l.Port, DataDir: set["datadir"]}
	if d.DataDir == "" && len(fam) > 0 {
		d.DataDir = "/var/lib/mysql" // the distribution default when no option file sets it
	}
	names := pluginSet(set)
	mgr := keyManagerOf(names)
	hint := false
	if mgr == "" {
		mgr = keyManagerOf(strings.Split(set["keyring_component_config"], ","))
		hint = mgr != ""
	}
	var unenc []string
	var any bool
	check := func(on bool, part string) {
		if on {
			any = true
		} else if part != "" {
			unenc = append(unenc, part)
		}
	}
	if tech == DBMySQL {
		check(isOn(valueOr(set, "default_table_encryption", "off")), "tables")
		check(isOn(valueOr(set, "innodb_redo_log_encrypt", "off")), "redo_log")
		check(isOn(valueOr(set, "innodb_undo_log_encrypt", "off")), "undo_log")
		binlogUsed := true // MySQL 8 logs unless told not to
		if _, ok := set["skip_log_bin"]; ok {
			binlogUsed = false
		}
		if _, ok := set["disable_log_bin"]; ok {
			binlogUsed = false
		}
		if v, ok := set["log_bin"]; ok && !logBinOn(v) {
			binlogUsed = false
		}
		part := ""
		if binlogUsed {
			part = "binlog"
		}
		check(isOn(valueOr(set, "binlog_encryption", "off")), part)
		d.Settings = pickSettings(set, "default_table_encryption", "innodb_redo_log_encrypt", "innodb_undo_log_encrypt", "binlog_encryption", "early_plugin_load", "keyring_component", "datadir")
	} else {
		check(isOn(valueOr(set, "innodb_encrypt_tables", "off")), "tables")
		check(isOn(valueOr(set, "innodb_encrypt_log", "off")), "redo_log")
		check(isOn(valueOr(set, "innodb_encrypt_temporary_tables", "off")), "temp")
		part := ""
		if v, ok := set["log_bin"]; ok && logBinOn(v) {
			part = "binlog" // MariaDB logs only when log_bin is set
		}
		check(isOn(valueOr(set, "encrypt_binlog", "off")), part)
		d.Settings = pickSettings(set, "innodb_encrypt_tables", "innodb_encrypt_log", "innodb_encrypt_temporary_tables", "encrypt_binlog", "plugin_load_add", "datadir")
	}
	if p := set["file_key_management_filename"]; p != "" && tech == DBMariaDB {
		d.KeyFilePath = p
		d.Settings["file_key_management_filename"] = p
	}
	if p := firstOf(set["keyring_file_data"], set["keyring_encrypted_file_data"]); p != "" && tech == DBMySQL {
		d.KeyFilePath = p
	}
	unreadableCfg := hasUnreadable(unreadable, famMySQL)
	switch {
	case any && len(unenc) == 0:
		d.NativeEncryption = NativeOn
	case any:
		d.NativeEncryption = NativePartial
		d.Unencrypted = unenc
	case mgr != "" && !hint:
		d.NativeEncryption, d.UnknownReason = NativeUnknown, reasonDBPerTable
	case unreadableCfg:
		d.NativeEncryption, d.UnknownReason = NativeUnknown, reasonDBUnreadable
	case len(fam) == 0:
		d.NativeEncryption, d.UnknownReason = NativeUnknown, reasonDBNoConfig
	default:
		d.NativeEncryption = NativeOff
	}
	switch {
	case d.NativeEncryption == NativeOff:
		d.KeyManager = KeyMgrNone
		d.KeyFilePath = ""
	case mgr != "":
		d.KeyManager = mgr
	default:
		d.KeyManager = KeyMgrUnknown
	}
	return d, unreadableCfg && d.UnknownReason == reasonDBUnreadable
}

// logBinOn: log_bin carries a file name, so anything but an explicit off is on.
func logBinOn(v string) bool {
	switch strings.ToLower(v) {
	case "off", "0", "false", "no":
		return false
	}
	return true
}

func valueOr(m map[string]string, k, def string) string {
	if v, ok := m[k]; ok {
		return v
	}
	return def
}

func firstOf(vs ...string) string {
	for _, v := range vs {
		if v != "" {
			return v
		}
	}
	return ""
}

func (in DatabaseInput) postgres(l DBListener, files []DBConfigFile, unreadable []DBUnreadable) (Database, bool) {
	d := Database{Tech: DBPostgres, Port: l.Port}
	if m := rePGVersion.FindStringSubmatch(l.Exe); m != nil {
		d.Version = m[1]
	}
	cands := byFamily(files, famPostgres)
	badInst := false
	// The data directory's own config and auto.conf are per instance, so they
	// are read from the listener's working directory by the unprivileged side
	// only; the root half never takes a path from a listener.
	if cwd := absPathValue(l.Cwd); cwd != "" && in.FS != nil {
		for _, n := range []string{"postgresql.conf", "postgresql.auto.conf"} {
			p := path.Join(cwd, n)
			f, _, err := openRegular(in.FS, p)
			if err != nil {
				if !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, errNotRegular) {
					badInst = true
				}
				continue
			}
			set := parsePostgresConf(f)
			f.Close()
			cands = append(cands, DBConfigFile{Path: p, Family: famPostgres, Settings: set})
		}
	}
	var mine []DBConfigFile
	for _, c := range cands {
		if instanceMatches(c, l) {
			mine = append(mine, c)
		}
	}
	set := foldSettings(mine)
	switch {
	case absPathValue(l.Cwd) != "":
		d.DataDir = l.Cwd
	default:
		d.DataDir = set["data_directory"]
	}
	if set["pg_tde"] != "" {
		d.NativeEncryption, d.KeyManager = NativeOn, KeyMgrUnknown // provider lives in the catalog
		d.Settings = map[string]string{"pg_tde": "preloaded"}
		return d, false
	}
	d.KeyManager = KeyMgrNone
	switch {
	case len(mine) > 0 && !badInst:
		d.NativeEncryption = NativeOff
	case badInst || hasUnreadable(unreadable, famPostgres):
		d.NativeEncryption, d.UnknownReason, d.KeyManager = NativeUnknown, reasonDBUnreadable, KeyMgrUnknown
		return d, true
	default:
		d.NativeEncryption, d.UnknownReason, d.KeyManager = NativeUnknown, reasonDBNoConfig, KeyMgrUnknown
	}
	return d, false
}

// instanceMatches ties a postgresql.conf to a listener: the same data
// directory or port, a config inside the listener's directory, or the only
// candidate there is.
func instanceMatches(c DBConfigFile, l DBListener) bool {
	cwd := absPathValue(l.Cwd)
	if cwd != "" && strings.HasPrefix(c.Path, cwd+"/") {
		return true
	}
	if dd := c.Settings["data_directory"]; dd != "" && cwd != "" {
		return path.Clean(dd) == path.Clean(cwd)
	}
	if p := c.Settings["port"]; p != "" && l.Port != 0 {
		return p == fmt.Sprint(l.Port)
	}
	return cwd == "" || !strings.HasPrefix(c.Path, "/etc/postgresql/") && !strings.HasPrefix(c.Path, "/var/lib/pgsql/")
}

func (in DatabaseInput) mongo(l DBListener, files []DBConfigFile, unreadable []DBUnreadable) (Database, bool) {
	d := Database{Tech: DBMongoDB, Port: l.Port}
	fam := byFamily(files, famMongo)
	if len(fam) == 0 {
		d.NativeEncryption, d.KeyManager = NativeUnknown, KeyMgrUnknown
		if hasUnreadable(unreadable, famMongo) {
			d.UnknownReason = reasonDBUnreadable
			return d, true
		}
		d.UnknownReason = reasonDBNoConfig
		return d, false
	}
	set := foldSettings(fam)
	d.DataDir = set["storage.dbPath"]
	d.Settings = pickSettings(set, "storage.dbPath", "security.enableEncryption", "security.encryptionKeyFile", "security.kmip")
	if set["security.enableEncryption"] != "true" {
		d.NativeEncryption, d.KeyManager = NativeOff, KeyMgrNone
		delete(d.Settings, "security.encryptionKeyFile")
		return d, false
	}
	d.NativeEncryption = NativeOn
	switch {
	case set["security.kmip"] != "":
		d.KeyManager = KeyMgrKMIP
	case set["security.encryptionKeyFile"] != "":
		d.KeyManager = KeyMgrFileOnHost
		d.KeyFilePath = set["security.encryptionKeyFile"]
	default:
		d.KeyManager = KeyMgrUnknown
	}
	return d, false
}

func (in DatabaseInput) mssql(l DBListener, files []DBConfigFile) Database {
	d := Database{Tech: DBMSSQL, Port: l.Port, NativeEncryption: NativeUnknown, KeyManager: KeyMgrUnknown, UnknownReason: reasonDBTDE}
	set := foldSettings(byFamily(files, famMSSQL))
	d.DataDir = firstOf(set["defaultdatadir"], "/var/opt/mssql/data")
	return d
}

func (in DatabaseInput) redis(l DBListener, files []DBConfigFile) Database {
	set := foldSettings(byFamily(files, famRedis))
	// With no dir directive Redis writes into its working directory.
	dir := firstOf(set["dir"], absPathValue(l.Cwd))
	return Database{Tech: DBRedis, Port: l.Port, DataDir: dir, NativeEncryption: NativeOff, KeyManager: KeyMgrNone}
}

// ReadDatabases builds the Database list from listeners and config files.
// partial is true when a config existed but could not be read, so the caller
// can mark the report partial.
func ReadDatabases(in DatabaseInput) (dbs []Database, partial bool) {
	if in.FS == nil {
		return nil, false
	}
	files, unreadable := mergeFiles(ReadDBConfigs(in.FS), in.Root)
	seen := map[string]bool{}
	for _, l := range in.Listeners {
		key := fmt.Sprintf("%s/%d", l.Tech, l.Port)
		if seen[key] || len(dbs) >= MaxDatabases {
			continue
		}
		seen[key] = true
		var d Database
		var p bool
		switch l.Tech {
		case "mysql":
			d, p = in.mysql(l, files, unreadable)
		case "postgres":
			d, p = in.postgres(l, files, unreadable)
		case "mongodb":
			d, p = in.mongo(l, files, unreadable)
		case "mssql":
			d = in.mssql(l, files)
		case "redis":
			d = in.redis(l, files)
		default:
			continue
		}
		d.DataDir = absPathValue(d.DataDir)
		d.VolumeMount = VolumeFor(in.Volumes, d.DataDir)
		in.statKey(&d)
		if len(d.Settings) == 0 {
			d.Settings = nil
		}
		partial = partial || p
		dbs = append(dbs, d)
	}
	sort.SliceStable(dbs, func(i, j int) bool {
		if dbs[i].Tech != dbs[j].Tech {
			return dbs[i].Tech < dbs[j].Tech
		}
		return dbs[i].Port < dbs[j].Port
	})
	return dbs, partial
}
