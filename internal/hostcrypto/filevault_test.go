// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package hostcrypto

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fvDir(t *testing.T, name string) string {
	t.Helper()
	return filepath.Join("testdata", "filevault", name)
}

func fvLoad(t *testing.T, name string) (fde, apfs []byte, infos [][]byte) {
	t.Helper()
	d := fvDir(t, name)
	var err error
	if fde, err = os.ReadFile(filepath.Join(d, "fdesetup.txt")); err != nil {
		t.Fatal(err)
	}
	if apfs, err = os.ReadFile(filepath.Join(d, "apfs.plist")); err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob(filepath.Join(d, "info-*.plist"))
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		infos = append(infos, b)
	}
	return
}

func readFV(t *testing.T, name string, appleSilicon bool) Report {
	t.Helper()
	fde, apfs, infos := fvLoad(t, name)
	rep, err := ParseFileVault(fde, apfs, appleSilicon, infos)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if err := rep.Validate(); err != nil {
		t.Fatalf("%s: Validate: %v", name, err)
	}
	return rep
}

func fvVol(t *testing.T, rep Report, mount string) Volume {
	t.Helper()
	for _, v := range rep.Volumes {
		if v.Mount == mount {
			return v
		}
	}
	t.Fatalf("no volume %q in %+v", mount, rep.Volumes)
	return Volume{}
}

const (
	fvSys  = "/"
	fvData = "/System/Volumes/Data"
	fvExt  = "/Volumes/External Disk"
)

func TestFileVaultAppleSiliconOff(t *testing.T) {
	rep := readFV(t, "applesilicon-fv-off", true)
	if rep.Status != StatusOK || len(rep.Volumes) != 3 {
		t.Fatalf("%+v", rep)
	}
	for _, m := range []string{fvSys, fvData} {
		v := fvVol(t, rep, m)
		if v.Role != RoleOS || v.Encryption != EncHostFDE || v.FSType != "apfs" || v.SizeBytes == 0 || v.Internal == nil || !*v.Internal {
			t.Fatalf("%s: %+v", m, v)
		}
		l := v.Layers[0]
		if l.Format != LayerAppleHardware || *l.FileVaultOn || !*l.HardwareEncrypted || len(l.Unlock) != 0 || l.Cipher != fvCipher || l.KeyBits != 0 || l.UUID == "" || l.Device != "disk0s2" {
			t.Errorf("%s layer: %+v", m, l)
		}
	}
	// The sealed System volume is mounted through its snapshot but keeps its
	// own device and UUID.
	if v := fvVol(t, rep, fvSys); v.Device != "disk3s1" || v.Layers[0].UUID != "C1CB2A97-37D1-4950-9D79-579CF8C37A42" {
		t.Errorf("system: %+v", v)
	}
	ext := fvVol(t, rep, fvExt)
	if ext.Role != RoleRemovable || ext.Encryption != EncNone || len(ext.Layers) != 0 || *ext.Internal {
		t.Errorf("external: %+v", ext)
	}
	if len(rep.Swaps) != 1 {
		t.Fatalf("swaps %+v", rep.Swaps)
	}
	s := rep.Swaps[0]
	if s.Kind != SwapFile || s.Path != "/System/Volumes/VM" || s.Encryption != EncHostFDE || s.Layers[0].Format != LayerAppleHardware {
		t.Errorf("swap %+v", s)
	}
}

func TestFileVaultAppleSiliconOn(t *testing.T) {
	rep := readFV(t, "applesilicon-fv-on", true)
	for _, m := range []string{fvSys, fvData} {
		l := fvVol(t, rep, m).Layers[0]
		if l.Format != LayerFileVault || !*l.FileVaultOn || !*l.HardwareEncrypted || len(l.Unlock) != 1 || l.Unlock[0] != UnlockUserPassword {
			t.Errorf("%s: %+v", m, l)
		}
	}
	if l := rep.Swaps[0].Layers[0]; !*l.FileVaultOn {
		t.Errorf("swap should follow the boot group's FileVault state: %+v", l)
	}
	// No recovery key claim: fdesetup needs root to say.
	b, _ := json.Marshal(rep)
	if strings.Contains(string(b), UnlockRecoveryKey) {
		t.Error("recovery key reported without evidence")
	}
}

func TestFileVaultIntel(t *testing.T) {
	// Hardware not stated: never "none".
	rep := readFV(t, "intel-fv-off-unknown", false)
	v := fvVol(t, rep, fvData)
	if v.Encryption != EncUnknown || v.UnknownReason != fvReasonHardware || len(v.Layers) != 0 {
		t.Errorf("unknown: %+v", v)
	}
	if s := rep.Swaps[0]; s.Encryption != EncUnknown || s.UnknownReason != fvReasonSwap {
		t.Errorf("swap: %+v", s)
	}
	// Known absent: none.
	rep = readFV(t, "intel-nohw-fv-off", false)
	if v := fvVol(t, rep, fvSys); v.Encryption != EncNone || len(v.Layers) != 0 {
		t.Errorf("nohw: %+v", v)
	}
	// T2: hardware.
	rep = readFV(t, "intel-t2-fv-off", false)
	if l := fvVol(t, rep, fvData).Layers[0]; l.Format != LayerAppleHardware || !*l.HardwareEncrypted {
		t.Errorf("t2: %+v", l)
	}
	// FileVault on, hardware not stated.
	rep = readFV(t, "intel-fv-on", false)
	v = fvVol(t, rep, fvData)
	l := v.Layers[0]
	if v.Encryption != EncHostFDE || l.Format != LayerFileVault || !*l.FileVaultOn || l.HardwareEncrypted != nil || l.Unlock[0] != UnlockUserPassword {
		t.Errorf("intel on: %+v", v)
	}
}

func TestFileVaultExternalEncrypted(t *testing.T) {
	rep := readFV(t, "external-encrypted", true)
	v := fvVol(t, rep, fvExt)
	l := v.Layers[0]
	if v.Role != RoleRemovable || v.Encryption != EncHostFDE || l.Format != LayerFileVault || len(l.Unlock) != 1 || l.Unlock[0] != UnlockPassphrase || l.HardwareEncrypted != nil {
		t.Errorf("%+v", v)
	}
	if fvVol(t, rep, fvSys).Layers[0].Format != LayerAppleHardware {
		t.Error("internal volume changed")
	}
}

func TestFileVaultFdesetupOutput(t *testing.T) {
	for _, tc := range []struct {
		in        string
		on, known bool
	}{
		{"FileVault is On.\n", true, true},
		{"FileVault is Off.\n", false, true},
		{"FileVault is On.\nEncryption in progress: Percent completed = 12\n", true, true},
		{"FileVault is Off.\nDecryption in progress: Percent completed = 12\n", true, true},
		{"", false, false},
		{"fdesetup: something else", false, false},
	} {
		if on, known := fvFileVaultOn([]byte(tc.in)); on != tc.on || known != tc.known {
			t.Errorf("%q: on=%v known=%v", tc.in, on, known)
		}
	}
	// Unrecognised fdesetup output: partial, and the volume flags decide.
	_, apfs, infos := fvLoad(t, "applesilicon-fv-on")
	rep, err := ParseFileVault([]byte("garbage"), apfs, true, infos)
	if err != nil || rep.Status != StatusPartial || rep.Detail != fvDetailFdesetup {
		t.Fatalf("%+v %v", rep, err)
	}
	if !*fvVol(t, rep, fvData).Layers[0].FileVaultOn {
		t.Error("per-volume FileVault flag lost")
	}
	// fdesetup says On while the volume flags lag (deferred state): boot group follows fdesetup.
	_, apfs, infos = fvLoad(t, "applesilicon-fv-off")
	rep, _ = ParseFileVault([]byte("FileVault is On.\n"), apfs, true, infos)
	if l := fvVol(t, rep, fvData).Layers[0]; l.Format != LayerFileVault {
		t.Errorf("%+v", l)
	}
	if v := fvVol(t, rep, fvExt); v.Encryption != EncNone {
		t.Errorf("fdesetup is about the boot group only: %+v", v)
	}
}

func TestFileVaultPartialInputs(t *testing.T) {
	fde, apfs, infos := fvLoad(t, "applesilicon-fv-off")
	if _, err := ParseFileVault(fde, []byte("not xml"), true, infos); err == nil {
		t.Error("garbage apfs list accepted")
	}
	rep, err := ParseFileVault(fde, apfs, true, nil)
	if err != nil || rep.Status != StatusPartial || rep.Detail != fvDetailNoVolumes || len(rep.Volumes) != 0 {
		t.Errorf("no infos: %+v %v", rep, err)
	}
	rep, _ = ParseFileVault(fde, apfs, true, append([][]byte{[]byte("junk")}, infos...))
	if rep.Status != StatusPartial || rep.Detail != fvDetailInfo || len(rep.Volumes) != 3 {
		t.Errorf("bad info: %+v", rep)
	}
}

func TestFileVaultUnknownLocationAndLocked(t *testing.T) {
	const apfs = `<?xml version="1.0"?><plist version="1.0"><dict><key>Containers</key><array><dict>
<key>CapacityCeiling</key><integer>1000</integer><key>DesignatedPhysicalStore</key><string>disk9s2</string>
<key>Volumes</key><array>
<dict><key>APFSVolumeUUID</key><string>AAAAAAAA-0000</string><key>DeviceIdentifier</key><string>disk9s1</string><key>Encryption</key><false/><key>FileVault</key><false/><key>Locked</key><false/><key>Roles</key><array/></dict>
<dict><key>APFSVolumeUUID</key><string>BBBBBBBB-0000</string><key>DeviceIdentifier</key><string>disk9s2</string><key>Encryption</key><true/><key>FileVault</key><true/><key>Locked</key><true/><key>Roles</key><array/></dict>
<dict><key>APFSVolumeUUID</key><string>CCCCCCCC-0000</string><key>DeviceIdentifier</key><string>disk9s3</string><key>Encryption</key><true/><key>FileVault</key><false/><key>Locked</key><false/><key>Roles</key><array><string>Backup</string></array></dict>
</array></dict></array></dict></plist>`
	info := func(dev, mount string) []byte {
		return []byte(`<?xml version="1.0"?><plist version="1.0"><dict><key>DeviceIdentifier</key><string>` + dev + `</string><key>MountPoint</key><string>` + mount + `</string></dict></plist>`)
	}
	rep, err := ParseFileVault([]byte("FileVault is Off."), []byte(apfs), true, [][]byte{info("disk9s1", "/Volumes/A"), info("disk9s2", "/Volumes/B"), info("disk9s3", "/Volumes/C")})
	if err != nil {
		t.Fatal(err)
	}
	if err := rep.Validate(); err != nil {
		t.Fatal(err)
	}
	if len(rep.Volumes) != 2 {
		t.Fatalf("locked volume must not be reported: %+v", rep.Volumes)
	}
	a := fvVol(t, rep, "/Volumes/A")
	if a.Encryption != EncUnknown || a.UnknownReason != fvReasonLocation || a.Role != RoleData {
		t.Errorf("a: %+v", a)
	}
	c := fvVol(t, rep, "/Volumes/C")
	if c.Encryption != EncHostFDE || c.Layers[0].Format != LayerAppleHardware || c.Layers[0].HardwareEncrypted != nil {
		t.Errorf("c: %+v", c)
	}
}

func TestFVPlist(t *testing.T) {
	good := `<?xml version="1.0"?><!DOCTYPE plist PUBLIC "x" "y"><plist version="1.0"><dict>
<key>a</key><array><integer>7</integer><real>1.5</real><date>2026-01-01T00:00:00Z</date><data>QQ==</data><string>s</string></array>
<key>b</key><true/><key>c</key><false/><key>d</key><dict><key>e</key><string>x</string></dict></dict></plist>`
	m, err := fvPlist([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	if a := m["a"].([]any); a[0].(int64) != 7 || a[4].(string) != "s" {
		t.Errorf("%v", m)
	}
	if !*fvBool(m, "b") || *fvBool(m, "c") || fvBool(m, "zz") != nil || fvStr(m["d"].(map[string]any), "e") != "x" {
		t.Errorf("%v", m)
	}
	for name, bad := range map[string]string{
		"empty":    "",
		"binary":   "bplist00....",
		"notplist": `<foo/>`,
		"array":    `<plist><array/></plist>`,
		"key only": `<plist><dict><key>k</key></dict></plist>`,
		"no key":   `<plist><dict><string>k</string></dict></plist>`,
		"unknown":  `<plist><dict><key>k</key><blob/></dict></plist>`,
		"badint":   `<plist><dict><key>k</key><integer>x</integer></dict></plist>`,
		"deep":     `<plist>` + strings.Repeat("<array>", 40) + strings.Repeat("</array>", 40) + `</plist>`,
	} {
		if _, err := fvPlist([]byte(bad)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := fvPlist(make([]byte, fvMaxOutput+1)); err == nil {
		t.Error("oversized plist accepted")
	}
	deepDict := `<plist>` + strings.Repeat("<dict><key>k</key>", 40) + `<true/>` + strings.Repeat("</dict>", 40) + `</plist>`
	if _, err := fvPlist([]byte(deepDict)); err == nil {
		t.Error("deep dict accepted")
	}
}

// fvFake serves the fixture directory and records every command, so the test
// proves nothing outside the allowlisted commands is ever run.
type fvFake struct {
	dir  string
	cmds []string
	fail map[string]bool
}

func (f *fvFake) run(_ context.Context, name string, args ...string) ([]byte, error) {
	line := strings.Join(append([]string{name}, args...), " ")
	f.cmds = append(f.cmds, line)
	if f.fail[line] {
		return nil, errors.New("fail")
	}
	switch {
	case line == "fdesetup status":
		return os.ReadFile(filepath.Join(f.dir, "fdesetup.txt"))
	case line == "diskutil apfs list -plist":
		return os.ReadFile(filepath.Join(f.dir, "apfs.plist"))
	case name == "diskutil" && len(args) == 3 && args[0] == "info" && args[1] == "-plist":
		id := args[2]
		if id == "/" {
			id = "root"
		}
		return os.ReadFile(filepath.Join(f.dir, "info-"+id+".plist"))
	}
	return nil, errors.New("unexpected command")
}

func TestCollectFileVaultCommands(t *testing.T) {
	f := &fvFake{dir: fvDir(t, "applesilicon-fv-off")}
	rep := collectFileVault(context.Background(), f.run, true)
	if err := rep.Validate(); err != nil || rep.Status != StatusOK || len(rep.Volumes) != 3 || len(rep.Swaps) != 1 {
		t.Fatalf("%+v %v", rep, err)
	}
	for _, c := range f.cmds {
		ok := c == "fdesetup status" || c == "diskutil apfs list -plist" || strings.HasPrefix(c, "diskutil info -plist ")
		if !ok {
			t.Errorf("command outside the allowlist: %q", c)
		}
		if strings.Contains(c, "Preboot") || strings.Contains(c, "disk1") || strings.Contains(c, "disk2") {
			t.Errorf("infrastructure volume queried: %q", c)
		}
	}
}

func TestCollectFileVaultFailures(t *testing.T) {
	dir := fvDir(t, "applesilicon-fv-off")
	f := &fvFake{dir: dir, fail: map[string]bool{"diskutil apfs list -plist": true}}
	if rep := collectFileVault(context.Background(), f.run, true); rep.Status != StatusFailed || rep.Detail != fvDetailList {
		t.Errorf("list failure: %+v", rep)
	}
	f = &fvFake{dir: dir, fail: map[string]bool{"fdesetup status": true}}
	rep := collectFileVault(context.Background(), f.run, true)
	if rep.Status != StatusPartial || rep.Detail != fvDetailFdesetup || len(rep.Volumes) != 3 {
		t.Errorf("fdesetup failure: %+v", rep)
	}
	f = &fvFake{dir: dir, fail: map[string]bool{"diskutil info -plist disk3s5": true}}
	rep = collectFileVault(context.Background(), f.run, true)
	if rep.Status != StatusPartial || rep.Detail != fvDetailInfo || len(rep.Volumes) != 2 {
		t.Errorf("info failure: %+v", rep)
	}
	bad := func(context.Context, string, ...string) ([]byte, error) { return []byte("x"), nil }
	if rep := collectFileVault(context.Background(), bad, true); rep.Status != StatusFailed {
		t.Errorf("garbage list: %+v", rep)
	}
}

func TestFileVaultNoSecretsAndNoFreeText(t *testing.T) {
	// Volume names, container UUIDs and capacities are not Report fields; a
	// marker placed in them must not reach the output.
	const marker = "SECRET-MARKER-123456"
	fde, apfs, infos := fvLoad(t, "applesilicon-fv-on")
	apfs = []byte(strings.ReplaceAll(string(apfs), "Macintosh HD", marker))
	for i := range infos {
		infos[i] = []byte(strings.ReplaceAll(string(infos[i]), "Macintosh HD", marker))
	}
	fde = append([]byte(marker+"\n"), fde...)
	rep, err := ParseFileVault(fde, apfs, true, infos)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(rep)
	if strings.Contains(string(b), marker) {
		t.Fatal("host text reached the report")
	}
	// The source holds no command beyond the three allowed ones.
	src, _ := os.ReadFile("filevault.go")
	for _, banned := range []string{"haspersonalrecoverykey", "\"changerecovery\"", "\"enable\"", "\"disable\"", "\"authrestart\"", "\"list\", \"-users\""} {
		if strings.Contains(strings.ReplaceAll(string(src), "`fdesetup haspersonalrecoverykey` does need", ""), banned) {
			t.Errorf("source mentions %s", banned)
		}
	}
}

func TestCollectFileVaultStub(t *testing.T) {
	rep := CollectFileVault(context.Background())
	if err := rep.Validate(); err != nil {
		t.Fatal(err)
	}
	if rep.Status != StatusUnsupported && rep.Status != StatusOK && rep.Status != StatusPartial && rep.Status != StatusFailed {
		t.Errorf("%+v", rep)
	}
}

func TestFVSwapFallbackPath(t *testing.T) {
	s := fvSwap(fvVolume{device: "disk3s6"}, fvInfo{mount: "relative", internal: fvPtr(true)}, true, false)
	if s.Path != fvSwapPathFallback || s.Encryption != EncHostFDE {
		t.Errorf("%+v", s)
	}
}
