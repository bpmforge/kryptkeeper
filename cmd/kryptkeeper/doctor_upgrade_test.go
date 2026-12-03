// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"kryptkeeper/internal/upgradecheck"
)

func depsWith(items ...upgradecheck.Item) (doctorDeps, *bool) {
	closed := false
	return doctorDeps{readiness: func() (*upgradecheck.Registry, func()) {
		reg := &upgradecheck.Registry{}
		reg.Register(upgradecheck.Check{ID: "t", Title: "Test finding", Action: "Do the thing.",
			List: func(context.Context, upgradecheck.Scope) ([]upgradecheck.Item, error) { return items, nil }})
		return reg, func() { closed = true }
	}}, &closed
}

func TestDoctorUpgradeListsFindings(t *testing.T) {
	d, closed := depsWith(upgradecheck.Item{Name: "acme-oncall", Tenant: "acme"}, upgradecheck.Item{Name: "globex-oncall", Tenant: "globex"})
	var out, errOut bytes.Buffer
	if code := runDoctor([]string{"upgrade"}, &out, &errOut, d); code != 1 {
		t.Fatalf("exit %d, stderr %s", code, errOut.String())
	}
	for _, want := range []string{"Test finding (2)", "- acme-oncall", "- globex-oncall", "To do: Do the thing."} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in:\n%s", want, out.String())
		}
	}
	if !*closed {
		t.Error("readiness cleanup was not run")
	}
}

func TestDoctorUpgradeCleanInstall(t *testing.T) {
	d, _ := depsWith()
	var out bytes.Buffer
	if code := runDoctor([]string{"upgrade"}, &out, &bytes.Buffer{}, d); code != 0 || !strings.Contains(out.String(), "Nothing") {
		t.Fatalf("exit %d: %s", code, out.String())
	}
}

func TestDoctorUpgradeJSON(t *testing.T) {
	d, _ := depsWith(upgradecheck.Item{Name: "x"})
	var out bytes.Buffer
	runDoctor([]string{"upgrade", "--json"}, &out, &bytes.Buffer{}, d)
	var rep upgradecheck.Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil || len(rep.Findings) != 1 || rep.Findings[0].Count != 1 {
		t.Fatalf("%v %s", err, out.String())
	}
}

func TestDoctorUsage(t *testing.T) {
	d, _ := depsWith()
	for _, args := range [][]string{nil, {"other"}, {"upgrade", "extra"}, {"upgrade", "--nope"}} {
		var errOut bytes.Buffer
		if code := runDoctor(args, &bytes.Buffer{}, &errOut, d); code != 2 || !strings.Contains(errOut.String(), "usage:") {
			t.Errorf("%v: exit %d", args, code)
		}
	}
}
