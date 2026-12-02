// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package btposture

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeMgmt struct {
	infos   map[uint16]ControllerInfo
	idxErr  error
	infoErr map[uint16]error
}

func (f *fakeMgmt) Indexes() ([]uint16, error) {
	if f.idxErr != nil {
		return nil, f.idxErr
	}
	var out []uint16
	for i := uint16(0); i < 32; i++ {
		if _, ok := f.infos[i]; ok {
			out = append(out, i)
		} else if f.infoErr[i] != nil {
			out = append(out, i)
		}
	}
	return out, nil
}

func (f *fakeMgmt) Info(i uint16) (ControllerInfo, error) {
	if e := f.infoErr[i]; e != nil {
		return ControllerInfo{}, e
	}
	return f.infos[i], nil
}
func (f *fakeMgmt) Close() error { return nil }

func okMgmt() *fakeMgmt {
	return &fakeMgmt{infos: map[uint16]ControllerInfo{
		0: {Address: testAdapterAddr, Version: 11, Supported: settingSecureCon, Current: settingSecureCon | settingLE | settingBREDR},
	}}
}

func fixturePaths(t *testing.T) Paths {
	dir := t.TempDir()
	conf := filepath.Join(dir, "main.conf")
	os.WriteFile(conf, []byte("[General]\nSecureConnections=only\n"), 0o644)
	return Paths{StateDir: buildStateTree(t), DebugfsDir: "testdata/debugfs", MainConf: conf}
}

func TestCollectOK(t *testing.T) {
	r := collect(context.Background(), fixturePaths(t), testSalt, okMgmt(), fixtureNow)
	if r.Status != StatusOK {
		t.Fatalf("status %s (%s)", r.Status, r.Detail)
	}
	if len(r.Adapters) != 1 || len(r.Bonds) != len(fixtureDevices)-1 {
		t.Fatalf("adapters %d bonds %d", len(r.Adapters), len(r.Bonds))
	}
	a := r.Adapters[0]
	if a.Index != 0 || *a.HCIVersion != 11 || !*a.SCEnabled || *a.SCOnly || a.SCOnlySource != SCOnlyConfirmed || a.ConfiguredSC != "only" {
		t.Errorf("adapter: %+v", a)
	}
	for _, b := range r.Bonds {
		if b.AdapterIndex != 0 {
			t.Fatalf("bond adapter index %d", b.AdapterIndex)
		}
	}
	js, _ := json.Marshal(r)
	up := strings.ToUpper(string(js))
	for _, s := range secretsIn(t) {
		if strings.Contains(up, strings.ToUpper(s)) {
			t.Errorf("collected report leaks %q", s)
		}
	}
	if strings.Contains(string(js), "DEADBEEFLINKKEYSMARKER") {
		t.Error("link_keys content leaked")
	}
}

func TestCollectNoAdapter(t *testing.T) {
	p := Paths{StateDir: "/nonexistent/bluez", DebugfsDir: "testdata/debugfs", MainConf: "/nonexistent"}
	for name, m := range map[string]mgmt{"nil mgmt": nil, "no controllers": &fakeMgmt{}} {
		var mm mgmt = m
		if name == "nil mgmt" {
			mm = nil
		}
		if r := collect(context.Background(), p, testSalt, mm, fixtureNow); r.Status != StatusNoAdapter {
			t.Errorf("%s: %s", name, r.Status)
		}
	}
}

func TestCollectPartial(t *testing.T) {
	p := fixturePaths(t)
	// Out-of-range value in one info file.
	bad := filepath.Join(p.StateDir, testAdapterAddr, "00:00:5E:00:53:99")
	os.MkdirAll(bad, 0o755)
	os.WriteFile(filepath.Join(bad, "info"), []byte("[LinkKey]\nType=42\n"), 0o644)
	if r := collect(context.Background(), p, testSalt, okMgmt(), fixtureNow); r.Status != StatusPartial {
		t.Errorf("out of range: %s", r.Status)
	}
	// mgmt unavailable but state present.
	if r := collect(context.Background(), fixturePaths(t), testSalt, nil, fixtureNow); r.Status != StatusPartial || len(r.Bonds) == 0 || len(r.Adapters) != 0 {
		t.Errorf("mgmt down: %s adapters=%d bonds=%d", r.Status, len(r.Adapters), len(r.Bonds))
	}
	// One adapter's info failing.
	m := okMgmt()
	m.infoErr = map[uint16]error{1: errors.New("boom")}
	if r := collect(context.Background(), fixturePaths(t), testSalt, m, fixtureNow); r.Status != StatusPartial || len(r.Adapters) != 1 {
		t.Errorf("info error: %s", r.Status)
	}
}

func TestCollectSkipsBondsOfAbsentAdapter(t *testing.T) {
	m := &fakeMgmt{infos: map[uint16]ControllerInfo{0: {Address: "00:00:5E:00:53:A1"}}}
	r := collect(context.Background(), fixturePaths(t), testSalt, m, fixtureNow)
	if r.Status != StatusOK || len(r.Bonds) != 0 || len(r.Adapters) != 1 {
		t.Errorf("%s bonds=%d", r.Status, len(r.Bonds))
	}
}

func TestCollectFailsOnCancelAndEmptySalt(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if r := collect(ctx, fixturePaths(t), testSalt, okMgmt(), fixtureNow); r.Status != StatusFailed {
		t.Errorf("cancelled: %s", r.Status)
	}
	if r := collect(context.Background(), fixturePaths(t), nil, okMgmt(), fixtureNow); r.Status != StatusFailed {
		t.Errorf("empty salt: %s", r.Status)
	}
}

func TestCollectCapsBonds(t *testing.T) {
	p := fixturePaths(t)
	ad := filepath.Join(p.StateDir, testAdapterAddr)
	for i := 0; i < MaxBonds+5; i++ {
		d := filepath.Join(ad, "00:00:5E:01:"+hex2(i>>8)+":"+hex2(i&0xff))
		os.MkdirAll(d, 0o755)
		os.WriteFile(filepath.Join(d, "info"), []byte("[IdentityResolvingKey]\nKey=DEADBEEF\n"), 0o644)
	}
	r := collect(context.Background(), p, testSalt, okMgmt(), time.Now)
	if r.Status != StatusPartial || len(r.Bonds) != MaxBonds {
		t.Errorf("%s bonds=%d", r.Status, len(r.Bonds))
	}
}

func hex2(n int) string {
	const h = "0123456789ABCDEF"
	return string([]byte{h[n>>4&0xf], h[n&0xf]})
}
