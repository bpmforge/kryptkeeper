// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package btposture

import (
	"encoding/json"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

var testSalt = func() []byte {
	b := make([]byte, 32)
	for i := range b {
		b[i] = byte(i)
	}
	return b
}()

func parse(t *testing.T, s string) bondFields {
	t.Helper()
	f, err := ParseInfo(strings.NewReader(s))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func eq(p *int, want int) bool { return p != nil && *p == want }

func TestParseInfoClassicKeyTypes(t *testing.T) {
	for typ := 0; typ <= 8; typ++ {
		f := parse(t, readFixture(t, "classic_type"+string(rune('0'+typ))))
		if !eq(f.classicKeyType, typ) || !eq(f.pinLength, 0) || f.partial {
			t.Errorf("type %d: got %+v", typ, f)
		}
		if f.addressType != "" || majorClass(f.class) != ClassAudio {
			t.Errorf("type %d: addr %q class %q", typ, f.addressType, majorClass(f.class))
		}
	}
	if f := parse(t, readFixture(t, "classic_pin4")); !eq(f.pinLength, 4) || majorClass(f.class) != ClassPeripheral {
		t.Errorf("pin4: %+v", f)
	}
}

func TestParseInfoLEAuthenticated(t *testing.T) {
	for a := 0; a <= 4; a++ {
		f := parse(t, readFixture(t, "le_auth"+string(rune('0'+a))))
		if !eq(f.leKeyType, a) || !eq(f.leEncSize, 16) || !f.hasIRK || f.partial {
			t.Errorf("auth %d: %+v", a, f)
		}
	}
	if f := parse(t, readFixture(t, "le_authbool")); !eq(f.leKeyType, 0) || f.partial {
		t.Errorf("true should read as 0: %+v", f)
	}
	for _, v := range []string{"false", "FALSE", "True"} {
		f := parse(t, "[LongTermKey]\nAuthenticated="+v+"\nEncSize=16\n")
		if !eq(f.leKeyType, 0) || f.partial {
			t.Errorf("%s: %+v", v, f)
		}
	}
}

func TestParseInfoOutOfRangeIsNilAndPartial(t *testing.T) {
	cases := []string{
		"[LongTermKey]\nAuthenticated=5\n", "[LongTermKey]\nAuthenticated=-1\n", "[LongTermKey]\nAuthenticated=x\n",
		"[LongTermKey]\nEncSize=0\n", "[LongTermKey]\nEncSize=17\n", "[LinkKey]\nType=9\n", "[LinkKey]\nPINLength=99\n",
		"[General]\nClass=zz\n", "[General]\nAddressType=random\n",
	}
	for _, c := range cases {
		f := parse(t, c)
		if !f.partial || f.leKeyType != nil || f.leEncSize != nil || f.classicKeyType != nil || f.pinLength != nil || f.class != nil {
			t.Errorf("%q: %+v", c, f)
		}
	}
}

func TestParseInfoPeripheralWinsOverSlave(t *testing.T) {
	for _, name := range []string{"le_both", "le_both_reversed"} {
		f := parse(t, readFixture(t, name))
		if !eq(f.periKeyType, 3) || !eq(f.periEncSize, 16) {
			t.Errorf("%s: peripheral should win: %+v", name, f)
		}
	}
	f := parse(t, readFixture(t, "le_slave"))
	if !eq(f.periKeyType, 2) || !eq(f.periEncSize, 7) {
		t.Errorf("slave only: %+v", f)
	}
	f = parse(t, readFixture(t, "le_sigkeys"))
	if !eq(f.leEncSize, 7) || !f.hasLocalSig || !f.hasRemoteSig || f.hasIRK {
		t.Errorf("sigkeys: %+v", f)
	}
}

func TestParseInfoDiscardsEverythingElse(t *testing.T) {
	f := parse(t, "[General]\nName=n\nBogus=1\n[Other]\nType=3\nEncSize=5\nAuthenticated=4\n[LinkKey]\nKey=DEADBEEF\nRand=1\nType=4\n")
	if !eq(f.classicKeyType, 4) || f.leKeyType != nil || f.leEncSize != nil || f.pinLength != nil {
		t.Errorf("%+v", f)
	}
}

func TestParseInfoOversizedLine(t *testing.T) {
	if _, err := ParseInfo(strings.NewReader("[General]\nServices=" + strings.Repeat("a", maxLineBytes+10) + "\n")); err == nil {
		t.Error("want an error for an oversized line")
	}
}

func TestMajorClass(t *testing.T) {
	cases := map[uint32]string{0x000100: ClassComputer, 0x000200: ClassPhone, 0x000400: ClassAudio, 0x000500: ClassPeripheral,
		0x000600: ClassImaging, 0x000700: ClassWearable, 0x000900: ClassHealth, 0x000300: ClassOther, 0x001f00: ClassOther, 0x240404: ClassAudio}
	for c, want := range cases {
		c := c
		if got := majorClass(&c); got != want {
			t.Errorf("class %#x: got %q want %q", c, got, want)
		}
	}
	if majorClass(nil) != "" {
		t.Error("absent class must be empty")
	}
}

func TestReadBonds(t *testing.T) {
	root := buildStateTree(t)
	bonds, partial, err := ReadBonds(root, testSalt, fixtureNow)
	if err != nil || partial {
		t.Fatalf("err=%v partial=%v", err, partial)
	}
	if want := len(fixtureDevices) - 1; len(bonds) != want { // nokeys is not a bond
		t.Fatalf("got %d bonds, want %d", len(bonds), want)
	}
	byRef := map[string]Bond{}
	for _, b := range bonds {
		byRef[b.DeviceRef] = b
	}
	ref := func(dev string) Bond {
		r, err := DeviceRef(testSalt, testAdapterAddr, dev)
		if err != nil {
			t.Fatal(err)
		}
		b, ok := byRef[r]
		if !ok {
			t.Fatalf("no bond for %s", dev)
		}
		return b
	}
	dual := ref("00:00:5E:00:53:50")
	if dual.AddressType != AddrPublic || dual.VendorPrefix != "00:00:5E" || dual.MajorClass != ClassComputer ||
		len(dual.Technologies) != 2 || !eq(dual.ClassicKeyType, 8) || !eq(dual.LEKeyType, 3) {
		t.Errorf("dual: %+v", dual)
	}
	if dual.FirstBondedAt != "2026-03-04T05:06:07Z" || dual.LastChangedAt != "2026-03-04T06:06:07Z" {
		t.Errorf("times: %q %q", dual.FirstBondedAt, dual.LastChangedAt)
	}
	// BR/EDR with no AddressType reads as public (rule 5).
	if c := ref("00:00:5E:00:53:12"); c.AddressType != AddrPublic || c.VendorPrefix != "00:00:5E" {
		t.Errorf("classic default address type: %+v", c)
	}
	// Static address: no vendor prefix.
	if le := ref("00:00:5E:00:53:31"); le.AddressType != AddrStatic || le.VendorPrefix != "" || !le.HasIRK || le.MajorClass != "" {
		t.Errorf("le: %+v", le)
	}
	if b := ref("00:00:5E:00:53:43"); !eq(b.PeripheralKeyType, 3) {
		t.Errorf("reversed: %+v", b)
	}
}

func TestReadBondsClampsFutureTimes(t *testing.T) {
	root := buildStateTree(t)
	early := func() time.Time { return fixedTime.Add(-time.Hour) }
	bonds, _, err := ReadBonds(root, testSalt, early)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range bonds {
		if b.FirstBondedAt != "2026-03-04T04:06:07Z" || b.LastChangedAt != "2026-03-04T04:06:07Z" {
			t.Fatalf("times not clamped: %+v", b)
		}
	}
}

func TestReadBondsOpensOnlyInfo(t *testing.T) {
	root := buildStateTree(t)
	rec := &recordFS{FS: osDirFS(root)}
	if _, _, err := readBonds(rec, testSalt, fixtureNow, nil); err != nil {
		t.Fatal(err)
	}
	for _, p := range rec.opened {
		parts := strings.Split(p, "/")
		if len(parts) == 3 && parts[2] != "info" {
			t.Errorf("opened %q under a device directory", p)
		}
		if strings.Contains(p, "cache") || strings.HasSuffix(p, "settings") || strings.HasSuffix(p, "attributes") {
			t.Errorf("opened %q", p)
		}
	}
}

func TestReadBondsPartialOnUnreadableInfo(t *testing.T) {
	fsys := fstest.MapFS{
		"00:00:5E:00:53:A0/00:00:5E:00:53:01/info": {Data: []byte("[LinkKey]\nKey=DEADBEEF\nType=4\n")},
		"00:00:5E:00:53:A0/00:00:5E:00:53:02/info": {Data: []byte("[LinkKey]\nType=99\n")},
		"00:00:5E:00:53:A0/00:00:5E:00:53:03":      {Data: []byte("a file, not a device dir")},
		"00:00:5E:00:53:A0/00:00:5E:00:53:04/info": {Data: []byte("[General]\n" + "Services=" + strings.Repeat("a", maxLineBytes+1) + "\n")},
	}
	bonds, partial, err := readBonds(fsys, testSalt, fixtureNow, nil)
	if err != nil || !partial {
		t.Fatalf("err=%v partial=%v", err, partial)
	}
	if len(bonds) != 2 { // 01 ok, 02 parses with nil type (partial), 04 skipped
		t.Fatalf("got %d bonds", len(bonds))
	}
}

func TestReadBondsRootMissing(t *testing.T) {
	if _, _, err := ReadBonds("/nonexistent/btposture-test", testSalt, fixtureNow); err == nil {
		t.Error("want error")
	}
}

// The leak test: no key, name, alias or full address may reach the JSON.
func TestReportNeverContainsSecrets(t *testing.T) {
	root := buildStateTree(t)
	bonds, _, err := ReadBonds(root, testSalt, fixtureNow)
	if err != nil {
		t.Fatal(err)
	}
	rep := Report{Status: StatusOK, Bonds: bonds, Adapters: []Adapter{{Index: 0}}}
	if err := rep.Validate(); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	js := strings.ToUpper(string(b))
	secrets := secretsIn(t)
	if len(secrets) < 60 {
		t.Fatalf("only %d secrets collected; fixtures not read", len(secrets))
	}
	for _, s := range secrets {
		if strings.Contains(js, strings.ToUpper(s)) {
			t.Errorf("report leaks %q", s)
		}
	}
}
