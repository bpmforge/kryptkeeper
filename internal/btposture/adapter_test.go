// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package btposture

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func controllerBytes(addrLE [6]byte, version byte, supported, current uint32) []byte {
	b := make([]byte, 280)
	copy(b, addrLE[:])
	b[6] = version
	binary.LittleEndian.PutUint32(b[9:], supported)
	binary.LittleEndian.PutUint32(b[13:], current)
	return b
}

func TestDecodeControllerInfo(t *testing.T) {
	b := controllerBytes([6]byte{0xA0, 0x53, 0x00, 0x5E, 0x00, 0x00}, 12, settingSecureCon|settingLE, settingSSP|settingLE|settingDebugKeys)
	ci, err := DecodeControllerInfo(b)
	if err != nil {
		t.Fatal(err)
	}
	if ci.Address != testAdapterAddr || ci.Version != 12 || ci.Supported != settingSecureCon|settingLE {
		t.Errorf("%+v", ci)
	}
	var a Adapter
	applySettings(&a, ci)
	if !*a.SCSupported || *a.SCEnabled || !*a.SSPEnabled || !*a.LEEnabled || *a.BREDREnabled || !*a.DebugKeys || *a.HCIVersion != 12 {
		t.Errorf("settings: %+v", a)
	}
	if _, err := DecodeControllerInfo(b[:10]); err == nil {
		t.Error("short reply must fail")
	}
	if _, err := DecodeControllerInfo(nil); err == nil {
		t.Error("nil must fail")
	}
}

func TestDecodeIndexList(t *testing.T) {
	got, err := decodeIndexList([]byte{2, 0, 0, 0, 1, 0})
	if err != nil || len(got) != 2 || got[1] != 1 {
		t.Errorf("%v %v", got, err)
	}
	for _, bad := range [][]byte{nil, {1}, {2, 0, 0, 0}} {
		if _, err := decodeIndexList(bad); err == nil {
			t.Errorf("%v: want error", bad)
		}
	}
}

func pkt(ev, idx uint16, body ...byte) []byte {
	b := make([]byte, 6, 6+len(body))
	binary.LittleEndian.PutUint16(b[0:], ev)
	binary.LittleEndian.PutUint16(b[2:], idx)
	binary.LittleEndian.PutUint16(b[4:], uint16(len(body)))
	return append(b, body...)
}

func TestMgmtReply(t *testing.T) {
	p, ok, err := mgmtReply(pkt(1, 0, 4, 0, 0, 0xAA, 0xBB), 4, 0)
	if err != nil || !ok || len(p) != 2 || p[0] != 0xAA {
		t.Errorf("complete: %v %v %v", p, ok, err)
	}
	if _, ok, err := mgmtReply(pkt(1, 0, 4, 0, 0x11), 4, 0); !ok || err == nil {
		t.Error("nonzero status must be a matched error")
	}
	for name, b := range map[string][]byte{
		"other event":  pkt(4, 0, 4, 0, 0),
		"other index":  pkt(1, 1, 4, 0, 0),
		"other opcode": pkt(1, 0, 3, 0, 0),
		"pending":      pkt(2, 0, 4, 0, 0),
		"short":        {1, 2},
		"truncated":    pkt(1, 0, 4, 0, 0)[:7:7],
		"tiny params":  pkt(1, 0, 4),
	} {
		if _, ok, err := mgmtReply(b, 4, 0); ok || err != nil {
			t.Errorf("%s: matched=%v err=%v", name, ok, err)
		}
	}
}

func TestReadDebugfs(t *testing.T) {
	f := ReadDebugfs("testdata/debugfs", 0)
	if f.SCOnly == nil || *f.SCOnly || f.UseDebugKeys == nil || *f.UseDebugKeys ||
		!eq(f.MinEncryptKeySize, 7) || !eq(f.MinKeySize, 7) || !eq(f.MaxKeySize, 16) {
		t.Errorf("%+v", f)
	}
	if g := ReadDebugfs("testdata/debugfs", 3); g != (debugfsFields{}) {
		t.Errorf("missing adapter dir: %+v", g)
	}
	if g := ReadDebugfs("/nonexistent/debugfs", 0); g != (debugfsFields{}) {
		t.Errorf("missing debugfs: %+v", g)
	}
}

func TestReadDebugfsNeverOpensKeyFiles(t *testing.T) {
	rec := &recordFS{FS: osDirFS("testdata/debugfs")}
	readDebugfs(rec, 0)
	allowed := map[string]bool{"sc_only_mode": true, "use_debug_keys": true, "min_encrypt_key_size": true, "min_key_size": true, "max_key_size": true}
	if len(rec.opened) != len(allowed) {
		t.Errorf("opened %v", rec.opened)
	}
	for _, p := range rec.opened {
		if !allowed[filepath.Base(p)] {
			t.Errorf("opened %q", p)
		}
	}
}

func TestReadDebugfsRejectsJunk(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "hci0"), 0o755)
	os.WriteFile(filepath.Join(dir, "hci0", "sc_only_mode"), []byte("maybe"), 0o644)
	os.WriteFile(filepath.Join(dir, "hci0", "min_key_size"), []byte("999"), 0o644)
	if f := ReadDebugfs(dir, 0); f.SCOnly != nil || f.MinKeySize != nil {
		t.Errorf("%+v", f)
	}
}

func TestReadMainConf(t *testing.T) {
	write := func(s string) string {
		p := filepath.Join(t.TempDir(), "main.conf")
		os.WriteFile(p, []byte(s), 0o644)
		return p
	}
	cases := map[string]string{
		"[General]\nSecureConnections = only\n":                 "only",
		"[General]\n#SecureConnections = on\n":                  "",
		"[Policy]\nSecureConnections=only\n[General]\nName=x\n": "",
		"[General]\nSecureConnections=ON\n":                     "on",
		"[General]\nSecureConnections=off\n":                    "off",
		"[General]\nSecureConnections=bogus\n":                  "",
	}
	for in, want := range cases {
		if got := ReadMainConf(write(in)); got != want {
			t.Errorf("%q: got %q want %q", in, got, want)
		}
	}
	if ReadMainConf("/nonexistent/main.conf") != "" {
		t.Error("missing file")
	}
}

func TestMergeDebugfsSCOnly(t *testing.T) {
	yes := true
	var a Adapter
	mergeDebugfs(&a, debugfsFields{SCOnly: &yes}, "off")
	if *a.SCOnly != true || a.SCOnlySource != SCOnlyConfirmed || a.ConfiguredSC != "off" {
		t.Errorf("confirmed wins: %+v", a)
	}
	a = Adapter{}
	mergeDebugfs(&a, debugfsFields{}, "only")
	if a.SCOnly == nil || !*a.SCOnly || a.SCOnlySource != SCOnlyConfigured {
		t.Errorf("configured: %+v", a)
	}
	a = Adapter{}
	mergeDebugfs(&a, debugfsFields{}, "on")
	if a.SCOnly != nil || a.SCOnlySource != "" {
		t.Errorf("unknown: %+v", a)
	}
}
