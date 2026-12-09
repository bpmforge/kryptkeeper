// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package credrotatelive_test is the 1.9 lab proof for credential rotation and
// Linux step-down (W47-03, W47-16): the real executors (internal/credrotate,
// internal/stepdown, the hub's own step-down stores in internal/bootstrap, the
// real credversions store on SQLite, the run worker and run store) against real
// sshd containers of two distributions and a Vault or OpenBao dev server. It
// runs on the lab runner against local podman and is skipped unless
// KK_LIVE_CREDROTATE=1 (run.sh sets it).
package credrotatelive_test

import (
	"os"
	"testing"
)

func TestMain(m *testing.M) {
	code := m.Run()
	if os.Getenv("KK_LIVE_CREDROTATE") == "1" {
		removeAll()
	}
	os.Exit(code)
}

func TestRotationAndStepdownLive(t *testing.T) {
	if os.Getenv("KK_LIVE_CREDROTATE") != "1" {
		t.Skip("set KK_LIVE_CREDROTATE=1 (tests/live/credrotate/run.sh does)")
	}
	only := os.Getenv("KK_CR_ONLY") // e.g. "ssh,password,approle,stepdown"
	want := func(s string) bool { return only == "" || containsWord(only, s) }

	for _, d := range distros() {
		d := d
		if f := os.Getenv("KK_CR_DISTRO"); f != "" && f != d.name {
			continue
		}
		if want("ssh") || want("password") {
			tg := startTarget(t, d)
			if want("ssh") {
				t.Run("ssh_key_"+d.name, func(t *testing.T) { runSSHKey(t, d, tg) })
			}
			if want("password") {
				t.Run("password_"+d.name, func(t *testing.T) { runPassword(t, d, tg) })
			}
			tg.stop()
		}
		if want("stepdown") {
			t.Run("stepdown_"+d.name, func(t *testing.T) {
				runStepdown(t, d)
				runStepdownInjections(t, d)
				runStepdownRetire(t, d)
				runStepdownElapsed(t, d)
				runStepdownKills(t, d)
			})
		}
	}
	if want("approle") {
		for _, p := range []struct{ name, env, def string }{
			{"openbao", "KK_CR_BAO_IMAGE", "quay.io/openbao/openbao:latest"},
			{"vault", "KK_CR_VAULT_IMAGE", "docker.io/hashicorp/vault:1.17"},
		} {
			img := os.Getenv(p.env)
			if img == "" {
				img = p.def
			}
			t.Run("approle_"+p.name, func(t *testing.T) {
				v := startVault(t, p.name, img)
				t.Cleanup(func() { _, _ = pm("rm", "-f", "-v", "-t", "1", v.name) })
				runAppRole(t, p.name, v)
			})
		}
	}
	writeResults(os.Getenv("KK_CR_RESULTS_OUT"))
	if n := failures(); n > 0 {
		t.Fatalf("%d checks failed", n)
	}
}

func containsWord(list, w string) bool {
	for _, f := range splitComma(list) {
		if f == w {
			return true
		}
	}
	return false
}

func splitComma(s string) []string {
	var out []string
	cur := ""
	for _, r := range s {
		if r == ',' {
			out = append(out, cur)
			cur = ""
			continue
		}
		cur += string(r)
	}
	return append(out, cur)
}
