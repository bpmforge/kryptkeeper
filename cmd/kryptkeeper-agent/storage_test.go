// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"kryptkeeper/internal/agentclient"
	"kryptkeeper/internal/hostcrypto"
)

var storageMarkers = []string{
	"MK-DIGEST-MARKER", "MK-SALT-MARKER", "SLOT-SALT-MARKER", "KDF-SALT-MARKER",
	"DIGEST-SALT-MARKER", "DIGEST-VALUE-MARKER", "TPM2-BLOB-MARKER", "FIDO2-CRED-MARKER",
	"JWE-MARKER", "HDR-SALT-MARKER",
}

func putAt(b []byte, off int, s string) { copy(b[off:], s) }

func luks1Image() []byte {
	h := make([]byte, 592)
	copy(h, []byte{'L', 'U', 'K', 'S', 0xba, 0xbe})
	binary.BigEndian.PutUint16(h[6:], 1)
	putAt(h, 8, "aes")
	putAt(h, 40, "xts-plain64")
	putAt(h, 72, "sha256")
	binary.BigEndian.PutUint32(h[104:], 4096)
	binary.BigEndian.PutUint32(h[108:], 64)
	putAt(h, 112, "MK-DIGEST-MARKER")
	putAt(h, 132, "MK-SALT-MARKER")
	binary.BigEndian.PutUint32(h[164:], 1000)
	putAt(h, 168, "0e254b46-28ad-4410-b2c1-6577126ec111")
	binary.BigEndian.PutUint32(h[208:], 0x00AC71F3)
	binary.BigEndian.PutUint32(h[212:], 2000)
	putAt(h, 216, "SLOT-SALT-MARKER")
	return h
}

func luks2Image(t *testing.T) []byte {
	t.Helper()
	slot := map[string]any{"type": "luks2", "key_size": 64,
		"af":   map[string]any{"type": "luks1", "stripes": 4000, "hash": "sha256"},
		"area": map[string]any{"type": "raw", "encryption": "aes-xts-plain64", "key_size": 64, "offset": "32768", "size": "258048"},
		"kdf":  map[string]any{"type": "argon2id", "time": 4, "memory": 65536, "cpus": 2, "salt": "KDF-SALT-MARKER"}}
	doc := map[string]any{
		"keyslots": map[string]any{"0": slot},
		"tokens": map[string]any{
			"0": map[string]any{"type": "systemd-tpm2", "keyslots": []string{"0"}, "tpm2-blob": "TPM2-BLOB-MARKER"},
			"1": map[string]any{"type": "systemd-fido2", "keyslots": []string{"0"}, "fido2-credential": "FIDO2-CRED-MARKER"},
			"2": map[string]any{"type": "clevis", "keyslots": []string{"0"}, "jwe": map[string]any{"protected": "JWE-MARKER"}},
		},
		"segments": map[string]any{"0": map[string]any{"type": "crypt", "offset": "16777216", "iv_tweak": "0", "size": "dynamic", "encryption": "aes-xts-plain64", "sector_size": 4096}},
		"digests": map[string]any{"0": map[string]any{"type": "pbkdf2", "keyslots": []string{"0"}, "segments": []string{"0"},
			"hash": "sha256", "iterations": 1000, "salt": "DIGEST-SALT-MARKER", "digest": "DIGEST-VALUE-MARKER"}},
		"config": map[string]any{"json_size": "12288", "keyslots_size": "16744448"},
	}
	js, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	const hdr = 16384
	img := make([]byte, hdr)
	copy(img, []byte{'L', 'U', 'K', 'S', 0xba, 0xbe})
	binary.BigEndian.PutUint16(img[6:], 2)
	binary.BigEndian.PutUint64(img[8:], hdr)
	binary.BigEndian.PutUint64(img[16:], 7)
	putAt(img, 72, "sha256")
	putAt(img, 104, "HDR-SALT-MARKER")
	putAt(img, 168, "6efa4e46-4d56-49f4-930f-c9c28670713b")
	copy(img[4096:], js)
	return img
}

// storageTree builds a fake sysfs and /dev: dm-0 is LUKS2 on sda3, dm-1 LUKS1
// on sdb1, dm-2 is plain dm-crypt (never opened).
func storageTree(t *testing.T) storagePaths {
	t.Helper()
	root := t.TempDir()
	sys, dev := filepath.Join(root, "sys"), filepath.Join(root, "dev")
	mk := func(p string, data string) {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for dm, c := range map[string][2]string{
		"dm-0": {"CRYPT-LUKS2-6efa4e464d5649f4930fc9c28670713b-root", "sda3"},
		"dm-1": {"CRYPT-LUKS1-0e254b4628ad4410b2c16577126ec111-data", "sdb1"},
		"dm-2": {"CRYPT-PLAIN-swap", "sdc1"},
	} {
		mk(filepath.Join(sys, dm, "dm", "uuid"), c[0]+"\n")
		if err := os.MkdirAll(filepath.Join(sys, dm, "slaves", c[1]), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mk(filepath.Join(sys, "sda3", "size"), "1") // not a dm device
	mk(filepath.Join(dev, "sda3"), string(luks2Image(t)))
	mk(filepath.Join(dev, "sdb1"), string(luks1Image()))
	mk(filepath.Join(dev, "sdc1"), "PLAIN-DEVICE-MUST-NOT-BE-READ")
	return storagePaths{SysClassBlock: sys, DevDir: dev, allowRegular: true}
}

func TestStorageHeadersArgsAndEnv(t *testing.T) {
	if !storageHeadersArgsOK([]string{"kryptkeeper-agent", "--storage-headers"}) {
		t.Fatal("exact form refused")
	}
	for _, a := range [][]string{
		{"kryptkeeper-agent", "--storage-headers", "/dev/sda"},
		{"kryptkeeper-agent", "--storage-headers", "--user=root"},
		{"kryptkeeper-agent", "--version", "--storage-headers"},
		{"kryptkeeper-agent"},
	} {
		if storageHeadersArgsOK(a) {
			t.Errorf("%q must be refused", a)
		}
	}
	for v, want := range map[string]bool{"true": true, " TRUE ": true, "": false, "1": false, "yes": false} {
		if got := storagePostureEnabled(func(string) string { return v }); got != want {
			t.Errorf("%q: got %v", v, got)
		}
	}
}

func TestStorageSudoersIsOneExactRule(t *testing.T) {
	got, err := storageSudoers("kryptkeeper-agent")
	if err != nil {
		t.Fatal(err)
	}
	const want = "kryptkeeper-agent ALL=(root) NOPASSWD: /usr/local/bin/kryptkeeper-agent --storage-headers\n"
	var rules []string
	for _, line := range strings.Split(got, "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			rules = append(rules, line)
		}
	}
	if len(rules) != 1 || rules[0]+"\n" != want || strings.Contains(rules[0], "*") {
		t.Fatalf("want exactly one exact line, got %q", rules)
	}
	if !strings.Contains(got, "/etc/sudoers.d/kryptkeeper-storage") || !strings.Contains(got, "visudo -cf") {
		t.Fatal("install instructions missing")
	}
	for _, bad := range []string{"", "Root", "a b", "a\nb", "x,ALL", "-x", "a;b", strings.Repeat("a", 33)} {
		if _, err := storageSudoers(bad); err == nil {
			t.Errorf("user %q must be refused", bad)
		}
	}
}

func TestCollectStorageHeaders(t *testing.T) {
	p := storageTree(t)
	rep := collectStorageHeaders(p)
	if rep.Status != hostcrypto.StatusOK || len(rep.Layers) != 2 {
		t.Fatalf("%+v", rep)
	}
	byDev := map[string]hostcrypto.Layer{}
	for _, l := range rep.Layers {
		byDev[l.Device] = l
	}
	if byDev["sda3"].Format != hostcrypto.LayerLUKS2 || byDev["sdb1"].Format != hostcrypto.LayerLUKS1 {
		t.Fatalf("%+v", byDev)
	}
	if _, ok := byDev["sdc1"]; ok {
		t.Fatal("plain dm-crypt device must not be opened")
	}
}

func TestStorageRejectsNonBlockAndMissing(t *testing.T) {
	p := storageTree(t)
	p.allowRegular = false // regular files are not block devices
	rep := collectStorageHeaders(p)
	if rep.Status != hostcrypto.StatusPartial || len(rep.Layers) != 0 {
		t.Fatalf("%+v", rep)
	}
	p.allowRegular = true
	if err := os.Remove(filepath.Join(p.DevDir, "sda3")); err != nil {
		t.Fatal(err)
	}
	if rep := collectStorageHeaders(p); rep.Status != hostcrypto.StatusPartial || len(rep.Layers) != 1 {
		t.Fatalf("%+v", rep)
	}
	// A symlink to a file elsewhere is not followed.
	other := filepath.Join(t.TempDir(), "x")
	if err := os.WriteFile(other, luks1Image(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, filepath.Join(p.DevDir, "sda3")); err != nil {
		t.Skip("no symlinks")
	}
	p.allowRegular = false
	if _, err := p.readLUKSDevice("sda3"); err == nil {
		t.Fatal("symlink accepted")
	}
	for _, bad := range []string{"", ".", "..", "../etc/passwd", "a/b", strings.Repeat("a", 65)} {
		if _, err := p.readLUKSDevice(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if rep := collectStorageHeaders(storagePaths{SysClassBlock: filepath.Join(t.TempDir(), "none")}); rep.Status != hostcrypto.StatusPartial {
		t.Fatalf("missing sysfs: %+v", rep)
	}
}

func TestRunStorageHeadersIgnoresStdin(t *testing.T) {
	p := storageTree(t)
	var out bytes.Buffer
	if code := runStorageHeaders(strings.NewReader(`{"device":"/etc/shadow"}`), &out, p); code != 0 {
		t.Fatalf("exit %d", code)
	}
	var root hostcrypto.RootReport
	if err := json.Unmarshal(out.Bytes(), &root); err != nil || len(root.Layers) != 2 {
		t.Fatalf("%v %s", err, out.String())
	}
}

func fakeLinux() hostcrypto.Report {
	return hostcrypto.Report{Status: hostcrypto.StatusOK, Volumes: []hostcrypto.Volume{
		{Mount: "/", Role: hostcrypto.RoleOS, Encryption: hostcrypto.EncHostFDE, Layers: []hostcrypto.Layer{{Format: hostcrypto.LayerLUKS2, UUID: "6efa4e46-4d56-49f4-930f-c9c28670713b", Device: "sda3"}}},
		{Mount: "/data", Role: hostcrypto.RoleData, Encryption: hostcrypto.EncHostFDE, Layers: []hostcrypto.Layer{{Format: hostcrypto.LayerLUKS1, Device: "sdb1"}}},
	}, Swaps: []hostcrypto.Swap{{Index: 0, Kind: hostcrypto.SwapPartition, Encryption: hostcrypto.EncHostFDE,
		Layers: []hostcrypto.Layer{{Format: hostcrypto.LayerPlain}}}}}
}

func newTestStorage(enabled bool, run storageRunner) *storageCollector {
	return &storageCollector{enabled: enabled, run: run, goos: "linux", linux: fakeLinux}
}

func TestStorageCollectorDisabledAndNotPermitted(t *testing.T) {
	called := false
	c := newTestStorage(false, func(context.Context) ([]byte, error) { called = true; return nil, nil })
	if r := c.collect(context.Background()); r == nil || r.HeadersStatus != hostcrypto.StatusDisabled || len(r.Volumes) != 2 || called {
		t.Fatalf("%+v called=%v", r, called)
	}
	c = newTestStorage(true, func(context.Context) ([]byte, error) { return nil, errors.New("exit status 1") })
	if r := c.collect(context.Background()); r.HeadersStatus != hostcrypto.StatusNotPermitted {
		t.Fatalf("%+v", r)
	}
	for name, out := range map[string]string{
		"garbage":    "not json",
		"bad status": `{"status":"great"}`,
		"bad device": `{"status":"ok","layers":[{"format":"luks2","device":"../x"}]}`,
		"not luks":   `{"status":"ok","layers":[{"format":"plain","device":"sda3"}]}`,
	} {
		c.run = func(context.Context) ([]byte, error) { return []byte(out), nil }
		if r := c.collect(context.Background()); r.HeadersStatus != hostcrypto.StatusFailed {
			t.Errorf("%s: %+v", name, r)
		}
	}
	c.run = func(context.Context) ([]byte, error) { return []byte(`{"status":"failed"}`), nil }
	if r := c.collect(context.Background()); r.HeadersStatus != hostcrypto.StatusFailed {
		t.Fatalf("%+v", r)
	}
}

func TestStorageCollectorPlatformsAndSelfCheck(t *testing.T) {
	var nilc *storageCollector
	if nilc.collect(context.Background()) != nil {
		t.Fatal("nil collector")
	}
	ok := hostcrypto.Report{Status: hostcrypto.StatusOK}
	c := &storageCollector{goos: "windows", windows: func(context.Context) hostcrypto.Report { return ok }, darwin: func(context.Context) hostcrypto.Report { return ok }}
	if r := c.collect(context.Background()); r.Status != hostcrypto.StatusOK {
		t.Fatal(r)
	}
	c.goos = "darwin"
	if r := c.collect(context.Background()); r.Status != hostcrypto.StatusOK {
		t.Fatal(r)
	}
	c.goos = "plan9"
	if r := c.collect(context.Background()); r.Status != hostcrypto.StatusUnsupported {
		t.Fatal(r)
	}
	// One bad field sends a fixed failure, no data.
	c.goos = "windows"
	c.windows = func(context.Context) hostcrypto.Report {
		return hostcrypto.Report{Status: hostcrypto.StatusOK, Volumes: []hostcrypto.Volume{{Mount: "relative", Role: "x"}}}
	}
	r := c.collect(context.Background())
	if r.Status != hostcrypto.StatusFailed || r.Detail != storageInvalidDetail || len(r.Volumes) != 0 {
		t.Fatalf("%+v", r)
	}
	if got := newStorageCollector(func(string) string { return "true" }); !got.enabled || got.run == nil {
		t.Fatal("constructor")
	}
	// On a Mac this reads the real disks; elsewhere the stub says unsupported.
	if r := collectDarwinStorage(context.Background()); r.Validate() != nil {
		t.Fatal(r)
	}
}

func TestStoragePartialWhenLUKSLayerHasNoHeader(t *testing.T) {
	p := storageTree(t)
	if err := os.Remove(filepath.Join(p.DevDir, "sdb1")); err != nil {
		t.Fatal(err)
	}
	c := newTestStorage(true, func(context.Context) ([]byte, error) {
		var out bytes.Buffer
		runStorageHeaders(nil, &out, p)
		return out.Bytes(), nil
	})
	r := c.collect(context.Background())
	if r.HeadersStatus != hostcrypto.StatusPartial {
		t.Fatalf("%+v", r)
	}
	if r.Volumes[0].Layers[0].Cipher == "" || r.Volumes[1].Layers[0].Cipher != "" {
		t.Fatalf("merge: %+v", r.Volumes)
	}
}

// TestStorageNeverLeaksHeaderSecrets runs the root half end to end and checks
// that no salt, digest or token blob survives into stdout, the merged report
// or the logs (design "Security").
func TestStorageNeverLeaksHeaderSecrets(t *testing.T) {
	p := storageTree(t)
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(old) })

	var rootOut bytes.Buffer
	c := newTestStorage(true, func(context.Context) ([]byte, error) {
		if code := runStorageHeaders(strings.NewReader(""), &rootOut, p); code != 0 {
			return nil, errors.New("exit")
		}
		return rootOut.Bytes(), nil
	})
	rep := c.collect(context.Background())
	if rep.HeadersStatus != hostcrypto.StatusPartial && rep.HeadersStatus != hostcrypto.StatusOK {
		t.Fatalf("%+v", rep)
	}
	l := rep.Volumes[0].Layers[0]
	if l.Cipher != "aes-xts-plain64" || l.KeyBits != 512 || len(l.KeySlots) != 1 || len(l.Tokens) != 3 || l.UUID == "" {
		t.Fatalf("merged layer: %+v", l)
	}
	if rep.Volumes[1].Layers[0].Hash != "sha256" || rep.Volumes[1].Layers[0].UUID == "" {
		t.Fatalf("luks1 layer: %+v", rep.Volumes[1].Layers[0])
	}
	merged, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	for name, blob := range map[string][]byte{"root stdout": rootOut.Bytes(), "merged report": merged, "logs": logs.Bytes()} {
		for _, m := range storageMarkers {
			if bytes.Contains(blob, []byte(m)) {
				t.Errorf("marker %q leaked into %s", m, name)
			}
		}
	}
	if bytes.Contains(rootOut.Bytes(), []byte("PLAIN-DEVICE")) {
		t.Fatal("plain device content read")
	}
}

func TestRootHalfReadsFixedConfigsOnly(t *testing.T) {
	root := fstest.MapFS{
		"etc/my.cnf":     {Data: []byte("[mysqld]\ndatadir=/data/mysql\ninnodb_encrypt_tables=ON\npassword=ROOTMARK-pw\n")},
		"etc/redis.conf": {Data: []byte("dir /var/lib/redis\nrequirepass ROOTMARK-req\n")},
		"var/lib/rancher/k3s/server/cred/encryption-config.json": {Data: []byte(`{"kind":"EncryptionConfiguration","apiVersion":"apiserver.config.k8s.io/v1","resources":[{"resources":["secrets"],"providers":[{"aescbc":{"keys":[{"name":"k","secret":"ROOTMARK-key"}]}},{"identity":{}}]}]}`), Mode: 0o600},
		"home/user/other.cnf": {Data: []byte("[mysqld]\ndatadir=/not-read\n")},
	}
	p := storagePaths{SysClassBlock: filepath.Join(t.TempDir(), "none"), DevDir: t.TempDir(), ConfigRoot: root}
	var out bytes.Buffer
	if code := runStorageHeaders(nil, &out, p); code != 0 {
		t.Fatal(code)
	}
	if strings.Contains(out.String(), "ROOTMARK") || strings.Contains(out.String(), "not-read") {
		t.Fatalf("secret or unlisted path in output: %s", out.String())
	}
	var rr hostcrypto.RootReport
	if err := json.Unmarshal(out.Bytes(), &rr); err != nil || rr.Validate() != nil {
		t.Fatalf("%v %v", err, rr.Validate())
	}
	if len(rr.DBConfigs) != 2 || rr.Kubernetes == nil || !rr.Kubernetes.Found || rr.Kubernetes.Rules[0].Providers[0].KeyCount != 1 {
		t.Fatalf("%+v", rr)
	}
}

// TestCollectorMergesRootDatabaseConfig: the agent cannot read the option
// file, the root half returns it, and the merged report carries the facts,
// the Kubernetes block, and none of the secret markers (also not in logs).
func TestCollectorMergesRootDatabaseConfig(t *testing.T) {
	var logBuf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer slog.SetDefault(prev)

	full := fstest.MapFS{
		"etc/my.cnf":     {Data: []byte("[mysqld]\ndatadir=/data/mysql\ninnodb_encrypt_tables=ON\npassword=ROOTMARK-pw\n")},
		"etc/redis.conf": {Data: []byte("dir /var/lib/redis\nrequirepass ROOTMARK-req\n")},
		"var/lib/rancher/k3s/server/cred/encryption-config.json": {Data: []byte(`{"kind":"EncryptionConfiguration","apiVersion":"apiserver.config.k8s.io/v1","resources":[{"resources":["secrets"],"providers":[{"identity":{}}]}]}`)},
	}
	var rootOut bytes.Buffer
	runStorageHeaders(nil, &rootOut, storagePaths{SysClassBlock: filepath.Join(t.TempDir(), "none"), DevDir: t.TempDir(), ConfigRoot: full})
	agentView := storageDenyFS{FS: full, name: "etc/my.cnf"}
	c := &storageCollector{enabled: true, goos: "linux", fsys: agentView, linux: fakeLinux,
		run: func(context.Context) ([]byte, error) { return rootOut.Bytes(), nil }}
	listeners := []agentclient.HostListener{{Tech: "mysql", Port: 3306, Comm: "mysqld"}, {Tech: "redis", Port: 6379}, {Tech: "nginx", Port: 443}}
	rep := c.collectWith(context.Background(), listeners)
	if len(rep.Databases) != 2 {
		t.Fatalf("%+v", rep.Databases)
	}
	var my hostcrypto.Database
	for _, d := range rep.Databases {
		if d.Tech == hostcrypto.DBMySQL || d.Tech == hostcrypto.DBMariaDB {
			my = d
		}
	}
	if my.DataDir != "/data/mysql" || my.NativeEncryption == hostcrypto.NativeUnknown {
		t.Fatalf("root config not merged: %+v", my)
	}
	if rep.Kubernetes == nil || rep.Kubernetes.Found != true || rep.Status != hostcrypto.StatusOK && rep.Status != hostcrypto.StatusPartial {
		t.Fatalf("%+v", rep.Kubernetes)
	}
	b, _ := json.Marshal(rep)
	if strings.Contains(string(b), "ROOTMARK") || strings.Contains(logBuf.String(), "ROOTMARK") {
		t.Fatal("secret marker in report or log")
	}
	// Without the opt-in the agent still reports what it can read itself.
	c.enabled = false
	rep = c.collectWith(context.Background(), listeners)
	if rep.HeadersStatus != hostcrypto.StatusDisabled || rep.Kubernetes != nil {
		t.Fatalf("%+v", rep)
	}
	for _, d := range rep.Databases {
		if d.Tech != hostcrypto.DBRedis && d.NativeEncryption != hostcrypto.NativeUnknown {
			t.Fatalf("read a root-only file without root: %+v", d)
		}
	}
	if rep.Status != hostcrypto.StatusPartial {
		t.Fatalf("unreadable config must mark the report partial: %s", rep.Status)
	}
}

type storageDenyFS struct {
	fs.FS
	name string
}

func (d storageDenyFS) Open(n string) (fs.File, error) {
	if n == d.name {
		return nil, &fs.PathError{Op: "open", Path: n, Err: fs.ErrPermission}
	}
	return d.FS.Open(n)
}
