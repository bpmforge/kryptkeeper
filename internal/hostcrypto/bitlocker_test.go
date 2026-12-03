// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package hostcrypto

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"unicode/utf16"
)

const blGUID = "{11111111-2222-3333-4444-555555555555}"

func readBL(t *testing.T, name string) Report {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "bitlocker", name+".txt"))
	if err != nil {
		t.Fatal(err)
	}
	rep, err := ParseBitLocker(raw)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if err := rep.Validate(); err != nil {
		t.Fatalf("%s: Validate: %v", name, err)
	}
	return rep
}

func TestBitLockerEncryptionMethods(t *testing.T) {
	want := map[string]struct {
		cipher string
		bits   int
	}{
		"1": {"aes-cbc-128-diffuser", 128}, "2": {"aes-cbc-256-diffuser", 256},
		"3": {"aes-cbc-128", 128}, "4": {"aes-cbc-256", 256},
		"5": {"hardware", 0}, "6": {"xts-aes-128", 128}, "7": {"xts-aes-256", 256},
	}
	for m, w := range want {
		rep := readBL(t, "method-"+m)
		if rep.Status != StatusOK || len(rep.Volumes) != 1 {
			t.Fatalf("method %s: %+v", m, rep)
		}
		v := rep.Volumes[0]
		l := v.Layers[0]
		if v.Mount != "C:" || v.Role != RoleOS || v.Encryption != EncHostFDE || l.Format != LayerBitLocker {
			t.Errorf("method %s: volume %+v", m, v)
		}
		if l.Cipher != w.cipher || l.KeyBits != w.bits || l.UUID != blGUID {
			t.Errorf("method %s: layer %+v", m, l)
		}
		if l.ProtectionOn == nil || !*l.ProtectionOn || l.ConversionState != ConvFullyEncrypted || *l.ConversionPercent != 100 {
			t.Errorf("method %s: state %+v", m, l)
		}
		if l.Locked == nil || *l.Locked {
			t.Errorf("method %s: locked %+v", m, l.Locked)
		}
	}
}

func TestBitLockerProtectorTypes(t *testing.T) {
	want := []string{
		UnlockOther, UnlockTPM, UnlockExternalKey, UnlockRecoveryKey, UnlockTPMPIN, UnlockTPMStartupKey,
		UnlockTPMPINKey, UnlockCertificate, UnlockPassphrase, UnlockTPM, UnlockADAccount,
	}
	for i, u := range want {
		rep := readBL(t, "protector-"+strconv.Itoa(i))
		v := rep.Volumes[0]
		if v.Mount != "D:" || v.Role != RoleData {
			t.Errorf("type %d: volume %+v", i, v)
		}
		if got := v.Layers[0].Unlock; len(got) != 1 || got[0] != u {
			t.Errorf("type %d: unlock %v, want [%s]", i, got, u)
		}
	}
}

func TestBitLockerSuspended(t *testing.T) {
	v := readBL(t, "suspended").Volumes[0]
	l := v.Layers[0]
	if v.Encryption != EncHostFDE || l.ProtectionOn == nil || *l.ProtectionOn || l.ConversionState != ConvFullyEncrypted {
		t.Fatalf("suspended: %+v", v)
	}
	if len(l.Unlock) != 2 || l.Unlock[0] != UnlockTPM || l.Unlock[1] != UnlockRecoveryKey {
		t.Errorf("unlock %v", l.Unlock)
	}
}

func TestBitLockerEncrypting(t *testing.T) {
	v := readBL(t, "encrypting-42").Volumes[0]
	l := v.Layers[0]
	if v.Encryption != EncHostFDE || l.ConversionState != ConvEncrypting || l.ConversionPercent == nil || *l.ConversionPercent != 42 || *l.ProtectionOn {
		t.Fatalf("encrypting: %+v", l)
	}
}

func TestBitLockerRemovableUnletteredLocked(t *testing.T) {
	if v := readBL(t, "removable").Volumes[0]; v.Role != RoleRemovable || v.Mount != "E:" || v.Layers[0].Unlock[0] != UnlockPassphrase {
		t.Errorf("removable: %+v", v)
	}
	if v := readBL(t, "unlettered").Volumes[0]; v.Mount != `\\?\Volume`+blGUID {
		t.Errorf("unlettered mount %q", v.Mount)
	}
	v := readBL(t, "locked").Volumes[0]
	l := v.Layers[0]
	if v.Encryption != EncHostFDE || l.Locked == nil || !*l.Locked || l.ProtectionOn != nil || l.ConversionPercent != nil || l.ConversionState != "" {
		t.Errorf("locked: %+v", l)
	}
}

func TestBitLockerDecryptedAndMixed(t *testing.T) {
	rep := readBL(t, "decrypted")
	if rep.Status != StatusOK || len(rep.Volumes) != 2 {
		t.Fatalf("%+v", rep)
	}
	if c := rep.Volumes[0]; c.Encryption != EncNone || len(c.Layers) != 0 || c.Role != RoleOS {
		t.Errorf("C: %+v", c)
	}
	d := rep.Volumes[1]
	if d.Mount != "D:" || d.Encryption != EncHostFDE || len(d.Layers[0].Unlock) != 2 {
		t.Errorf("D: %+v", d) // protector 3 listed twice collapses to one
	}
}

func TestBitLockerDenied(t *testing.T) {
	rep := readBL(t, "access-denied")
	if rep.Status != StatusPartial || rep.Detail != bitLockerNeedsAdmin || len(rep.Volumes) != 0 {
		t.Fatalf("%+v", rep)
	}
	rep = readBL(t, "volume-denied")
	v := rep.Volumes[0]
	if v.Encryption != EncUnknown || v.UnknownReason != bitLockerNeedsAdmin || rep.Status != StatusPartial || rep.Detail != bitLockerNeedsAdmin {
		t.Fatalf("%+v", rep)
	}
	v = readBL(t, "volume-unreadable").Volumes[0]
	if v.Encryption != EncUnknown || v.UnknownReason != bitLockerUnreadable {
		t.Errorf("unreadable: %+v", v)
	}
}

func TestBitLockerNoNamespaceAndEmpty(t *testing.T) {
	rep := readBL(t, "no-namespace")
	if rep.Status != StatusUnsupported || rep.Detail != bitLockerNoNamespace || len(rep.Volumes) != 0 {
		t.Fatalf("%+v", rep)
	}
	rep = readBL(t, "empty")
	if rep.Status != StatusPartial || rep.Detail != bitLockerEmpty {
		t.Fatalf("%+v", rep)
	}
}

func TestBitLockerRejectsMalformed(t *testing.T) {
	good := "KKBL\tV\tC:\t\\\\?\\Volume" + blGUID + "\\\t0\t1\t1\t100\t6\t0\t1\t0"
	frame := func(lines ...string) string {
		return "KKBL\tBEGIN\t1\n" + strings.Join(lines, "\n") + "\nKKBL\tEND\n"
	}
	if _, err := ParseBitLocker([]byte(frame(good))); err != nil {
		t.Fatalf("baseline: %v", err)
	}
	bad := map[string]string{
		"truncated":      "KKBL\tBEGIN\t1\n" + good + "\n",
		"no begin":       good + "\nKKBL\tEND\n",
		"fields":         frame(good + "\t0"),
		"drive":          frame(strings.Replace(good, "C:", "CC", 1)),
		"device":         frame(strings.Replace(good, "Volume{", "Volume{x", 1)),
		"vtype":          frame(strings.Replace(good, "\t0\t1\t1\t100", "\t3\t1\t1\t100", 1)),
		"percent":        frame(strings.Replace(good, "\t100\t6", "\t101\t6", 1)),
		"protector":      frame(strings.Replace(good, "\t1\t0", "\tabc\t0", 1)),
		"denied flag":    frame(strings.TrimSuffix(good, "\t0") + "\t2"),
		"unknown kind":   frame("KKBL\tX"),
		"bad err":        frame("KKBL\tERR\tweird"),
		"err and volume": frame("KKBL\tERR\tdenied", good),
		"after end":      frame(good) + "KKBL\tEND\n",
		"empty":          "",
	}
	for name, raw := range bad {
		if _, err := ParseBitLocker([]byte(raw)); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	if _, err := ParseBitLocker(make([]byte, blMaxBytes+1)); err == nil {
		t.Error("oversized output accepted")
	}
	many := make([]string, MaxVolumes+1)
	for i := range many {
		many[i] = good
	}
	if _, err := ParseBitLocker([]byte(frame(many...))); err == nil {
		t.Error("too many volumes accepted")
	}
}

// Noise outside the KKBL framing is dropped and never reaches the report.
func TestBitLockerNoiseNeverReachesReport(t *testing.T) {
	const marker = "SECRET-MARKER-123456-654321"
	raw := "banner " + marker + "\r\nKKBL\tBEGIN\t1\r\n" + marker + "\r\nKKBL\tERR\tdenied\r\nKKBL\tEND\r\n"
	rep, err := ParseBitLocker([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(rep)
	if strings.Contains(string(b), marker) {
		t.Fatal("noise reached the report")
	}
}

// The script prints protector types, never the ids, and never the volume key
// material methods. It also embeds no hub-supplied text (it is a constant).
func TestBitLockerScriptShape(t *testing.T) {
	for _, m := range []string{"GetProtectionStatus", "GetConversionStatus", "GetEncryptionMethod", "GetLockStatus", "GetKeyProtectors", "GetKeyProtectorType"} {
		if !strings.Contains(BitLockerScript, "'"+m+"'") {
			t.Errorf("script lacks %s", m)
		}
	}
	// $i (the protector id) appears only as the input of GetKeyProtectorType.
	if n := strings.Count(BitLockerScript, "$i"); n != 2 {
		t.Errorf("protector id variable used %d times, want 2 (loop and input)", n)
	}
	if strings.Contains(BitLockerScript, "-ExpandProperty") || strings.Contains(BitLockerScript, "Get-BitLocker") {
		t.Error("script uses a cmdlet that can return key material")
	}
}

func TestEncodePowerShell(t *testing.T) {
	raw, err := base64.StdEncoding.DecodeString(EncodePowerShell("a€"))
	if err != nil {
		t.Fatal(err)
	}
	u := make([]uint16, len(raw)/2)
	for i := range u {
		u[i] = uint16(raw[2*i]) | uint16(raw[2*i+1])<<8
	}
	if string(utf16.Decode(u)) != "a€" {
		t.Fatalf("round trip: %q", string(utf16.Decode(u)))
	}
}

func TestCollectBitLockerWithRunner(t *testing.T) {
	raw, _ := os.ReadFile("testdata/bitlocker/method-6.txt")
	var gotArgs []string
	rep := collectBitLocker(context.Background(), func(_ context.Context, args ...string) ([]byte, error) {
		gotArgs = args
		return raw, nil
	})
	if rep.Status != StatusOK || rep.CollectedAt == "" || rep.Validate() != nil {
		t.Fatalf("%+v", rep)
	}
	if len(gotArgs) != 4 || gotArgs[2] != "-EncodedCommand" || gotArgs[3] != EncodePowerShell(BitLockerScript) {
		t.Errorf("args %v", gotArgs)
	}
	rep = collectBitLocker(context.Background(), func(context.Context, ...string) ([]byte, error) {
		return []byte("garbage C:\\Users\\secret"), errors.New("exit 1 C:\\Users\\secret")
	})
	if rep.Status != StatusFailed || rep.Detail != bitLockerUnreadable || strings.Contains(rep.Detail, "secret") || rep.Validate() != nil {
		t.Fatalf("%+v", rep)
	}
}

func TestCollectBitLockerStubOffWindows(t *testing.T) {
	rep := CollectBitLocker(context.Background())
	if rep.Validate() != nil || rep.Status == "" {
		t.Fatalf("%+v", rep)
	}
}

// forbiddenWMIMethods are every other Win32_EncryptableVolume method, and the
// cmdlet that wraps the recovery password; none may appear in the code.
var forbiddenWMIMethods = []string{
	"BackupRecoveryInformationToActiveDirectory", "ChangeExternalKey", "ChangePassphrase", "ChangePIN",
	"ClearAllAutoUnlockKeys", "Decrypt", "DeleteKeyProtector", "DeleteKeyProtectors", "DisableAutoUnlock",
	"DisableKeyProtectors", "EnableAutoUnlock", "EnableKeyProtectors", "Encrypt", "EncryptAfterHardwareTest",
	"FindValidCertificates", "GetExternalKeyFileName", "GetExternalKeyFromFile", "GetHardwareTestStatus",
	"GetIdentificationField", "GetKeyPackage", "GetKeyProtectorCertificate", "GetKeyProtectorExternalKey",
	"GetKeyProtectorFriendlyName", "GetKeyProtectorNumericalPassword", "GetKeyProtectorPlatformValidationProfile",
	"GetVersion", "IsAutoUnlockEnabled", "IsAutoUnlockKeyStored", "IsKeyProtectorAvailable",
	"IsNumericalPasswordValid", "Lock", "PauseConversion", "PrepareVolume", "ResumeConversion",
	"SaveExternalKeyToFile", "SetIdentificationField", "Get-BitLockerVolume", "Get-BitLockerVolume",
}

func TestBitLockerSourceUsesOnlyAllowedMethods(t *testing.T) {
	files, _ := filepath.Glob("bitlocker*.go")
	if len(files) < 3 {
		t.Fatalf("found %v", files)
	}
	re := regexp.MustCompile(`\b(?:` + strings.Join(forbiddenWMIMethods, "|") + `|ProtectKeyWith\w*|UnlockWith\w*)\b`)
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, _ := os.ReadFile(f)
		if m := re.Find(b); m != nil {
			t.Errorf("%s uses %s", f, m)
		}
	}
}

// TestBitLockerScriptVariableCase: PowerShell variable names are
// case-insensitive, so $t and $T are one variable. A clash once turned the
// tab separator into the protector list on real Windows (W44-16 lab).
func TestBitLockerScriptVariableCase(t *testing.T) {
	spell := map[string]string{}
	for _, m := range regexp.MustCompile(`\$([A-Za-z_][A-Za-z0-9_]*)`).FindAllStringSubmatch(BitLockerScript, -1) {
		k := strings.ToLower(m[1])
		if prev, ok := spell[k]; ok && prev != m[1] {
			t.Fatalf("variable $%s and $%s are the same in PowerShell", prev, m[1])
		}
		spell[k] = m[1]
	}
}
