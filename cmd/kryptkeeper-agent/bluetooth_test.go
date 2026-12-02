// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"kryptkeeper/internal/agentclient"
	"kryptkeeper/internal/btposture"
)

const btTestAdapter = "00:00:5E:00:53:A0"

func TestBluetoothPostureEnvParsing(t *testing.T) {
	for v, want := range map[string]bool{"true": true, " TRUE ": true, "True": true, "": false, "1": false, "yes": false, "false": false} {
		got := bluetoothPostureEnabled(func(string) string { return v })
		if got != want {
			t.Errorf("%q: got %v want %v", v, got, want)
		}
	}
	if bluetoothPostureEnabled(func(string) string { return "" }) {
		t.Fatal("must be off by default")
	}
}

func TestBluetoothBondsRefusesExtraArguments(t *testing.T) {
	if !bluetoothBondsArgsOK([]string{"kryptkeeper-agent", "--bluetooth-bonds"}) {
		t.Fatal("exact form refused")
	}
	for _, a := range [][]string{
		{"kryptkeeper-agent", "--bluetooth-bonds", "x"},
		{"kryptkeeper-agent", "--bluetooth-bonds", "--user=root"},
		{"kryptkeeper-agent", "--version", "--bluetooth-bonds"},
		{"kryptkeeper-agent"},
	} {
		if bluetoothBondsArgsOK(a) {
			t.Errorf("%q must be refused", a)
		}
	}
}

func TestBluetoothSudoersIsOneExactRule(t *testing.T) {
	got, err := bluetoothSudoers("kryptkeeper-agent")
	if err != nil {
		t.Fatal(err)
	}
	const want = "kryptkeeper-agent ALL=(root) NOPASSWD: /usr/local/bin/kryptkeeper-agent --bluetooth-bonds\n"
	if !strings.Contains(got, want) {
		t.Fatalf("rule text:\n%s", got)
	}
	var rules []string
	for _, line := range strings.Split(got, "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			rules = append(rules, line)
		}
	}
	if len(rules) != 1 || rules[0]+"\n" != want {
		t.Fatalf("want exactly one active line, got %q", rules)
	}
	if strings.Contains(rules[0], "*") {
		t.Fatal("wildcard in the rule")
	}
	if !strings.Contains(got, "/etc/sudoers.d/kryptkeeper-bluetooth") || !strings.Contains(got, "visudo -cf") {
		t.Fatal("install instructions missing")
	}
	for _, bad := range []string{"", "Root", "a b", "a\nb", "x,ALL", "-x", "a;b", strings.Repeat("a", 33)} {
		if _, err := bluetoothSudoers(bad); err == nil {
			t.Errorf("user %q must be refused", bad)
		}
	}
	if btUserFlag([]string{"--generate-bluetooth-sudoers", "--user=svc"}) != "svc" || btUserFlag(nil) != "kryptkeeper-agent" {
		t.Fatal("--user parsing")
	}
}

// fakeCollect stands in for btposture.Collect, which reads nothing off Linux.
func fakeCollect(t *testing.T, got *[]byte) {
	t.Helper()
	old := collectBT
	collectBT = func(_ context.Context, _ btposture.Paths, salt []byte) btposture.Report {
		*got = append([]byte(nil), salt...)
		return btposture.Report{Status: btposture.StatusNoAdapter, Detail: "x"}
	}
	t.Cleanup(func() { collectBT = old })
}

func TestRunBluetoothBondsRequest(t *testing.T) {
	var salt []byte
	fakeCollect(t, &salt)
	good := `{"salt":"` + strings.Repeat("ab", 32) + `"}`
	var out bytes.Buffer
	if code := runBluetoothBonds(strings.NewReader(good), &out, btposture.Paths{}); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if hex.EncodeToString(salt) != strings.Repeat("ab", 32) {
		t.Fatal("salt not passed through")
	}
	var rep btposture.Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil || rep.Status != btposture.StatusNoAdapter {
		t.Fatalf("stdout %q: %v", out.String(), err)
	}
	for _, bad := range []string{"", "not json", `{"salt":"abcd"}`, `{"salt":"` + strings.Repeat("zz", 32) + `"}`, good + strings.Repeat(" ", 300)} {
		salt = nil
		out.Reset()
		if code := runBluetoothBonds(strings.NewReader(bad), &out, btposture.Paths{}); code != 0 {
			t.Fatalf("%q: exit %d", bad, code)
		}
		var r btposture.Report
		if json.Unmarshal(out.Bytes(), &r) != nil || r.Status != btposture.StatusFailed || salt != nil {
			t.Fatalf("%q: want failed report without collecting, got %q", bad, out.String())
		}
	}
	if code := runBluetoothBonds(errReader{}, &out, btposture.Paths{}); code != 1 {
		t.Fatalf("unreadable stdin must exit 1, got %d", code)
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("boom") }

func newTestBT(t *testing.T, enabled bool, run btRunner) *btCollector {
	t.Helper()
	return &btCollector{enabled: enabled, goos: "linux", saltPath: filepath.Join(t.TempDir(), "state", bluetoothSaltFile), run: run}
}

func TestBTCollectorDisabledAndPlatform(t *testing.T) {
	called := false
	run := func(context.Context, []byte) ([]byte, error) { called = true; return nil, nil }
	c := newTestBT(t, false, run)
	if r := c.collect(context.Background()); r == nil || r.Status != btposture.StatusDisabled {
		t.Fatalf("not opted in: %+v", r)
	}
	if called {
		t.Fatal("must not run sudo when not opted in")
	}
	if _, err := os.Stat(c.saltPath); err == nil {
		t.Fatal("must not create a salt when not opted in")
	}
	for _, goos := range []string{"darwin", "windows"} {
		c.goos, c.enabled = goos, true
		if c.collect(context.Background()) != nil {
			t.Fatalf("%s must send no block", goos)
		}
	}
	var nilc *btCollector
	if nilc.collect(context.Background()) != nil {
		t.Fatal("nil collector")
	}
}

func TestBTCollectorNotPermittedAndFailed(t *testing.T) {
	c := newTestBT(t, true, func(context.Context, []byte) ([]byte, error) { return nil, errors.New("exit status 1") })
	r := c.collect(context.Background())
	if r == nil || r.Status != btposture.StatusNotPermitted || r.Detail != "sudo refused; install the line from --generate-bluetooth-sudoers" {
		t.Fatalf("got %+v", r)
	}
	for name, out := range map[string]string{
		"garbage":        "not json",
		"unknown status": `{"status":"great"}`,
		"bad ref":        `{"status":"ok","bonds":[{"device_ref":"AA:BB:CC:DD:EE:FF","adapter_index":0}]}`,
	} {
		c.run = func(context.Context, []byte) ([]byte, error) { return []byte(out), nil }
		if r := c.collect(context.Background()); r.Status != btposture.StatusFailed {
			t.Errorf("%s: got %+v", name, r)
		}
	}
	// An unusable salt file is a failure, not a call to sudo.
	called := false
	c.run = func(context.Context, []byte) ([]byte, error) { called = true; return nil, nil }
	if err := os.WriteFile(c.saltPath, []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := c.collect(context.Background()); r.Status != btposture.StatusFailed || called {
		t.Fatalf("bad salt: %+v called=%v", r, called)
	}
}

// buildBTFixtureTree lays the btposture fixtures out as a BlueZ state tree. It
// mirrors internal/btposture/helpers_test.go: ':' cannot be in a checked-in
// file name on Windows, so the tree is built at test time.
func buildBTFixtureTree(t *testing.T) (btposture.Paths, []string) {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("..", "..", "internal", "btposture", "testdata", "info", "*.info"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no fixtures: %v", err)
	}
	root := t.TempDir()
	adDir := filepath.Join(root, btTestAdapter)
	if err := os.MkdirAll(adDir, 0o755); err != nil {
		t.Fatal(err)
	}
	reKV := regexp.MustCompile(`(?m)^(Key|Name|Alias)=(.+)$`)
	secrets := []string{btTestAdapter, strings.ReplaceAll(btTestAdapter, ":", "")}
	for i, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		addr := fmt.Sprintf("00:00:5E:00:53:%02X", i+1)
		dir := filepath.Join(adDir, addr)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "info"), raw, 0o644); err != nil {
			t.Fatal(err)
		}
		secrets = append(secrets, addr, strings.ReplaceAll(addr, ":", ""))
		for _, m := range reKV.FindAllStringSubmatch(string(raw), -1) {
			secrets = append(secrets, strings.TrimSpace(m[2]))
		}
	}
	return btposture.Paths{StateDir: root, DebugfsDir: filepath.Join(root, "nodebugfs"), MainConf: filepath.Join(root, "nomain.conf")}, secrets
}

func TestBluetoothEndToEndLeaksNothing(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("btposture.Collect reads nothing off Linux; the Linux CI job runs this")
	}
	paths, secrets := buildBTFixtureTree(t)

	var logs bytes.Buffer
	oldLog := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(oldLog) })

	var rootStdout, rootStdin bytes.Buffer
	c := newTestBT(t, true, func(_ context.Context, stdin []byte) ([]byte, error) {
		rootStdin.Write(stdin)
		if code := runBluetoothBonds(bytes.NewReader(stdin), &rootStdout, paths); code != 0 {
			return nil, fmt.Errorf("exit %d", code)
		}
		return rootStdout.Bytes(), nil
	})
	rep := c.collect(context.Background())
	if rep == nil {
		t.Fatal("no report")
	}
	if len(rep.Bonds) == 0 {
		t.Skipf("host has a live BlueZ management socket, so fixture adapter is filtered (status %s)", rep.Status)
	}

	var body []byte
	hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
		_, _ = w.Write([]byte(`{"accepted":0}`))
	}))
	defer hub.Close()
	client := agentclient.New(hub.URL, "agent-1", "tok", nil)
	if _, err := client.PostInventoryBluetooth(context.Background(), nil, nil, nil, rep); err != nil {
		t.Fatal(err)
	}

	salt, err := os.ReadFile(c.saltPath)
	if err != nil || len(salt) != 32 {
		t.Fatalf("salt file: %v len %d", err, len(salt))
	}
	secrets = append(secrets, hex.EncodeToString(salt))
	for name, text := range map[string]string{"root stdout": rootStdout.String(), "agent logs": logs.String(), "upload body": string(body)} {
		if text == "" {
			t.Fatalf("%s is empty: the check would be vacuous", name)
		}
		for _, s := range secrets {
			if strings.Contains(strings.ToLower(text), strings.ToLower(s)) {
				t.Errorf("%s contains %q", name, s)
			}
		}
	}
	// The salt goes to the root half on stdin and nowhere else.
	if !strings.Contains(rootStdin.String(), hex.EncodeToString(salt)) {
		t.Fatal("salt was not passed on stdin")
	}
	var sent struct {
		Bluetooth btposture.Report `json:"bluetooth"`
	}
	if err := json.Unmarshal(body, &sent); err != nil || len(sent.Bluetooth.Bonds) != len(rep.Bonds) {
		t.Fatalf("body bluetooth block: %v", err)
	}
	if !strings.Contains(logs.String(), "bluetooth posture: status=") {
		t.Fatal("expected one status log line")
	}
}
