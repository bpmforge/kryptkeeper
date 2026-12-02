// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package btposture

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

const testAdapterAddr = "00:00:5E:00:53:A0"

// fixtureDevices maps a made-up device address (RFC 7042 documentation range)
// to its testdata/info file. The tree is built at test time because ':' in a
// file name cannot be checked out on Windows.
var fixtureDevices = map[string]string{
	"00:00:5E:00:53:10": "classic_type0", "00:00:5E:00:53:11": "classic_type1",
	"00:00:5E:00:53:12": "classic_type2", "00:00:5E:00:53:13": "classic_type3",
	"00:00:5E:00:53:14": "classic_type4", "00:00:5E:00:53:15": "classic_type5",
	"00:00:5E:00:53:16": "classic_type6", "00:00:5E:00:53:17": "classic_type7",
	"00:00:5E:00:53:18": "classic_type8", "00:00:5E:00:53:20": "classic_pin4",
	"00:00:5E:00:53:30": "le_auth0", "00:00:5E:00:53:31": "le_auth1",
	"00:00:5E:00:53:32": "le_auth2", "00:00:5E:00:53:33": "le_auth3",
	"00:00:5E:00:53:34": "le_auth4", "00:00:5E:00:53:35": "le_authbool",
	"00:00:5E:00:53:40": "le_both", "00:00:5E:00:53:41": "le_slave",
	"00:00:5E:00:53:42": "le_sigkeys", "00:00:5E:00:53:43": "le_both_reversed",
	"00:00:5E:00:53:50": "dual", "00:00:5E:00:53:60": "nokeys",
}

var fixedTime = time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)

func fixtureNow() time.Time { return fixedTime.Add(24 * time.Hour) }

func readFixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "info", name+".info"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// buildStateTree lays out a BlueZ state directory, including the non-device
// entries the parser must skip silently.
func buildStateTree(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	ad := filepath.Join(root, testAdapterAddr)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(ad, "cache"), 0o755))
	must(os.WriteFile(filepath.Join(ad, "settings"), []byte("[General]\nAlias=SecretAdapterAlias\n"), 0o644))
	must(os.WriteFile(filepath.Join(ad, "cache", "x"), []byte("junk"), 0o644))
	for addr, name := range fixtureDevices {
		dir := filepath.Join(ad, addr)
		must(os.MkdirAll(dir, 0o755))
		info := filepath.Join(dir, "info")
		must(os.WriteFile(info, []byte(readFixture(t, name)), 0o644))
		must(os.WriteFile(filepath.Join(dir, "attributes"), []byte("[Attributes]\nsecret=1\n"), 0o644))
		must(os.Chtimes(info, fixedTime.Add(time.Hour), fixedTime.Add(time.Hour)))
		must(os.Chtimes(dir, fixedTime, fixedTime))
	}
	return root
}

// recordFS records every path opened through it.
type recordFS struct {
	fs.FS
	mu     sync.Mutex
	opened []string
}

func (r *recordFS) Open(name string) (fs.File, error) {
	r.mu.Lock()
	r.opened = append(r.opened, name)
	r.mu.Unlock()
	return r.FS.Open(name)
}

var reKeyLine = regexp.MustCompile(`(?m)^(Key|Name|Alias)=(.+)$`)

// secretsIn returns every Key/Name/Alias value in all fixtures plus every full
// address, which must never appear in a marshalled report.
func secretsIn(t *testing.T) []string {
	t.Helper()
	seen := map[string]bool{testAdapterAddr: true, strings.ReplaceAll(testAdapterAddr, ":", ""): true}
	for addr, name := range fixtureDevices {
		seen[addr] = true
		seen[strings.ReplaceAll(addr, ":", "")] = true
		for _, m := range reKeyLine.FindAllStringSubmatch(readFixture(t, name), -1) {
			seen[m[2]] = true
		}
	}
	out := make([]string, 0, len(seen))
	for s := range seen {
		out = append(out, s)
	}
	return out
}

func osDirFS(root string) fs.FS { return os.DirFS(root) }
