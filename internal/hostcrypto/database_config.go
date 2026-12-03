// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package hostcrypto

import (
	"bufio"
	"encoding/json"
	"io"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Database config parsers (W44-07, D-361). Every parser keeps a key only if it
// is on that technology's allowlist and drops everything else while the line
// is read, so a password, a connection string or a TLS passphrase never gets
// as far as a variable that outlives the line.

const (
	// maxConfigBytes caps one config file; a larger file is read up to the cap.
	maxConfigBytes = 1 << 20
	maxValueLen    = 1024
)

// Config families: one per parser, and the Family of a DBConfigFile.
const (
	famMySQL    = "mysql" // MySQL and MariaDB share option files
	famPostgres = "postgres"
	famMongo    = "mongodb"
	famMSSQL    = "mssql"
	famRedis    = "redis"
)

func keySet(keys ...string) map[string]bool {
	m := make(map[string]bool, len(keys))
	for _, k := range keys {
		m[k] = true
	}
	return m
}

var (
	// mysqlKeys is the whole MySQL/MariaDB allowlist (keys normalised: lower
	// case, "-" as "_", no "loose_" prefix).
	mysqlKeys = keySet(
		"datadir",
		"default_table_encryption", "innodb_redo_log_encrypt", "innodb_undo_log_encrypt", "binlog_encryption",
		"early_plugin_load", "keyring_file_data", "keyring_encrypted_file_data",
		"innodb_encrypt_tables", "innodb_encrypt_log", "innodb_encrypt_temporary_tables", "encrypt_binlog",
		"plugin_load", "plugin_load_add", "file_key_management_filename",
		"file_key_management", "hashicorp_key_management", "aws_key_management",
		"log_bin", "skip_log_bin", "disable_log_bin",
	)
	// mysqlListKeys hold plugin names only; repeated lines accumulate.
	mysqlListKeys = keySet("early_plugin_load", "plugin_load", "plugin_load_add")
	// mysqlPathKeys keep an absolute path or nothing.
	mysqlPathKeys = keySet("datadir", "keyring_file_data", "keyring_encrypted_file_data", "file_key_management_filename")

	postgresKeys = keySet("data_directory", "shared_preload_libraries", "port")

	// allFamilyKeys is what RootReport.Validate accepts per family.
	allFamilyKeys = map[string]map[string]bool{
		famMySQL:    keySet(append(sortedKeys(mysqlKeys), "keyring_component", "keyring_component_config")...),
		famPostgres: keySet("data_directory", "pg_tde", "port"),
		famMongo:    keySet("storage.dbPath", "security.enableEncryption", "security.encryptionKeyFile", "security.kmip"),
		famMSSQL:    keySet("defaultdatadir"),
		famRedis:    keySet("dir"),
	}

	rePluginToken = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	reKeyringComp = regexp.MustCompile(`component_keyring_[a-z0-9_]{1,40}`)
	rePortValue   = regexp.MustCompile(`^[0-9]{1,5}$`)
)

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func newLineScanner(r io.Reader) *bufio.Scanner {
	sc := bufio.NewScanner(io.LimitReader(r, maxConfigBytes))
	sc.Buffer(make([]byte, 0, 4096), maxConfigBytes)
	return sc
}

func hasControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// absPathValue returns v when it is an absolute POSIX path that the hub will
// accept, else "".
func absPathValue(v string) string {
	if !strings.HasPrefix(v, "/") || !validPath(v, false) {
		return ""
	}
	return v
}

// isOn is the option-file reading of a boolean: ON, 1, true, and MariaDB's
// FORCE variants. An empty value (a bare flag) is on.
func isOn(v string) bool {
	switch strings.ToLower(v) {
	case "", "on", "1", "true", "yes", "force", "force_plus_permanent":
		return true
	}
	return false
}

// ---- MySQL and MariaDB ----------------------------------------------------

type mysqlInclude struct {
	dir  bool
	path string
}

type optionFile struct {
	settings       map[string]string
	includes       []mysqlInclude
	mariadbSection bool
}

func serverSection(s string) bool {
	switch s {
	case "mysqld", "server", "mariadb", "mariadbd":
		return true
	}
	return strings.HasPrefix(s, "mysqld-") || strings.HasPrefix(s, "mariadb-")
}

func normMySQLKey(k string) string {
	k = strings.ToLower(strings.TrimSpace(k))
	k = strings.TrimPrefix(k, "--")
	k = strings.ReplaceAll(k, "-", "_")
	return strings.TrimPrefix(k, "loose_")
}

// cleanOptionValue strips quotes and a trailing " #" comment. ok is false for
// a value with control characters or one that is too long.
func cleanOptionValue(v string) (string, bool) {
	v = strings.TrimSpace(v)
	if v != "" && (v[0] == '"' || v[0] == '\'') {
		q := v[0]
		if end := strings.IndexByte(v[1:], q); end >= 0 {
			v = v[1 : 1+end]
		} else {
			v = v[1:]
		}
	} else {
		for i := 1; i < len(v); i++ {
			if v[i] == '#' && (v[i-1] == ' ' || v[i-1] == '\t') {
				v = v[:i]
				break
			}
		}
	}
	v = strings.TrimSpace(v)
	if len(v) > maxValueLen || hasControl(v) {
		return "", false
	}
	return v, true
}

// pluginNames keeps plugin and component names, never a path or an option.
func pluginNames(v string) []string {
	var out []string
	for _, tok := range strings.FieldsFunc(v, func(r rune) bool { return r == ';' || r == ',' || r == ' ' || r == '\t' }) {
		for _, part := range strings.Split(tok, "=") {
			part = strings.TrimSuffix(strings.TrimSuffix(part, ".so"), ".dll")
			if rePluginToken.MatchString(part) {
				out = append(out, part)
			}
		}
	}
	return out
}

func parseMySQLConf(r io.Reader) optionFile {
	of := optionFile{settings: map[string]string{}}
	sc := newLineScanner(r)
	inServer := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '!' {
			kw, arg, _ := strings.Cut(line, " ")
			if len(of.includes) >= 32 {
				continue
			}
			arg = strings.TrimSpace(arg)
			if p := absPathValue(arg); p != "" {
				switch strings.ToLower(kw) {
				case "!includedir":
					of.includes = append(of.includes, mysqlInclude{dir: true, path: p})
				case "!include":
					of.includes = append(of.includes, mysqlInclude{path: p})
				}
			}
			continue
		}
		if line[0] == '[' {
			end := strings.IndexByte(line, ']')
			if end < 0 {
				continue
			}
			sec := strings.ToLower(strings.TrimSpace(line[1:end]))
			inServer = serverSection(sec)
			if strings.HasPrefix(sec, "mariadb") {
				of.mariadbSection = true
			}
			continue
		}
		if !inServer {
			continue
		}
		rawKey, rawVal, _ := strings.Cut(line, "=")
		key := normMySQLKey(rawKey)
		if !mysqlKeys[key] {
			continue // dropped here: passwords, users, ssl paths and the rest
		}
		val, ok := cleanOptionValue(rawVal)
		if !ok {
			continue
		}
		switch {
		case mysqlListKeys[key]:
			names := pluginNames(val)
			if len(names) == 0 {
				continue
			}
			joined := strings.Join(names, ",")
			if old := of.settings[key]; old != "" {
				joined = old + "," + joined
			}
			if len(joined) <= maxValueLen {
				of.settings[key] = joined
			}
		case mysqlPathKeys[key]:
			if p := absPathValue(val); p != "" {
				of.settings[key] = p
			}
		default:
			of.settings[key] = val
		}
	}
	return of
}

// parseMySQLManifest reads a mysqld.my component manifest. Only the names of
// keyring components survive.
func parseMySQLManifest(r io.Reader) map[string]string {
	var doc struct {
		Components string `json:"components"`
	}
	if err := json.NewDecoder(io.LimitReader(r, maxConfigBytes)).Decode(&doc); err != nil {
		return nil
	}
	names := reKeyringComp.FindAllString(doc.Components, 8)
	if len(names) == 0 {
		return nil
	}
	return map[string]string{"keyring_component": strings.Join(names, ",")}
}

// ---- PostgreSQL -----------------------------------------------------------

// postgresValue reads one value: 'quoted' (with ” for a quote) or a bare word,
// up to a # comment.
func postgresValue(rest string) string {
	rest = strings.TrimSpace(rest)
	if rest == "" {
		return ""
	}
	if rest[0] == '\'' {
		var b strings.Builder
		for i := 1; i < len(rest); i++ {
			if rest[i] == '\'' {
				if i+1 < len(rest) && rest[i+1] == '\'' {
					b.WriteByte('\'')
					i++
					continue
				}
				break
			}
			b.WriteByte(rest[i])
		}
		return b.String()
	}
	if i := strings.IndexByte(rest, '#'); i >= 0 {
		rest = rest[:i]
	}
	return strings.TrimSpace(rest)
}

func parsePostgresConf(r io.Reader) map[string]string {
	out := map[string]string{}
	preload := ""
	sc := newLineScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		i := strings.IndexAny(line, "= \t")
		if i <= 0 {
			continue
		}
		key := strings.ToLower(line[:i])
		if !postgresKeys[key] {
			continue
		}
		rest := strings.TrimSpace(line[i:])
		rest = strings.TrimSpace(strings.TrimPrefix(rest, "="))
		val := postgresValue(rest)
		if len(val) > maxValueLen || hasControl(val) {
			continue
		}
		switch key {
		case "data_directory":
			if p := absPathValue(val); p != "" {
				out[key] = p
			}
		case "port":
			if rePortValue.MatchString(val) {
				out[key] = val
			}
		case "shared_preload_libraries":
			preload = val // last assignment wins, like the server
		}
	}
	for _, lib := range strings.Split(preload, ",") {
		if strings.EqualFold(strings.Trim(strings.TrimSpace(lib), `'"`), "pg_tde") {
			out["pg_tde"] = "preloaded"
		}
	}
	return out
}

// ---- Redis ----------------------------------------------------------------

func parseRedisConf(r io.Reader) map[string]string {
	out := map[string]string{}
	sc := newLineScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		key, rest, _ := strings.Cut(line, " ")
		if !strings.EqualFold(key, "dir") {
			continue
		}
		rest = strings.TrimSpace(rest)
		if len(rest) >= 2 && (rest[0] == '"' || rest[0] == '\'') && rest[len(rest)-1] == rest[0] {
			rest = rest[1 : len(rest)-1]
		}
		if p := absPathValue(rest); p != "" {
			out["dir"] = p
		}
	}
	return out
}

// ---- SQL Server on Linux --------------------------------------------------

func parseMSSQLConf(r io.Reader) map[string]string {
	out := map[string]string{}
	sc := newLineScanner(r)
	inFiles := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '[' {
			end := strings.IndexByte(line, ']')
			inFiles = end > 0 && strings.EqualFold(strings.TrimSpace(line[1:end]), "filelocation")
			continue
		}
		if !inFiles {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(k), "defaultdatadir") {
			continue
		}
		if val, ok := cleanOptionValue(v); ok {
			if p := absPathValue(val); p != "" {
				out["defaultdatadir"] = p
			}
		}
	}
	return out
}

// ---- MongoDB --------------------------------------------------------------

// mongoConf declares only the keys the posture needs. yaml.v3 ignores the
// rest, so keyFile, LDAP and TLS passwords have no field to land in.
type mongoConf struct {
	Storage struct {
		DBPath string `yaml:"dbPath"`
	} `yaml:"storage"`
	Security struct {
		EnableEncryption  string    `yaml:"enableEncryption"`
		EncryptionKeyFile string    `yaml:"encryptionKeyFile"`
		KMIP              yaml.Node `yaml:"kmip"`
	} `yaml:"security"`
}

// parseMongoConf returns ok=false when the file is not usable YAML.
func parseMongoConf(r io.Reader) (map[string]string, bool) {
	data, err := io.ReadAll(io.LimitReader(r, maxConfigBytes))
	if err != nil {
		return nil, false
	}
	var c mongoConf
	if err := yaml.Unmarshal(data, &c); err != nil {
		return nil, false
	}
	out := map[string]string{}
	if p := absPathValue(c.Storage.DBPath); p != "" {
		out["storage.dbPath"] = p
	}
	if b, err := strconv.ParseBool(strings.TrimSpace(c.Security.EnableEncryption)); err == nil {
		out["security.enableEncryption"] = strconv.FormatBool(b)
	}
	if p := absPathValue(c.Security.EncryptionKeyFile); p != "" {
		out["security.encryptionKeyFile"] = p
	}
	if k := c.Security.KMIP; k.Kind == yaml.MappingNode && len(k.Content) > 0 {
		out["security.kmip"] = "present"
	}
	return out, true
}
