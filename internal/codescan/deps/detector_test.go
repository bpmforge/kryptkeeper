// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package deps

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"kryptkeeper/internal/codescan"
	"kryptkeeper/internal/codescan/catalogue"
	"kryptkeeper/internal/codescan/rules"
)

func scan(t *testing.T, files map[string]string) *codescan.Result {
	t.Helper()
	t.Setenv("PATH", "") // a dependency scan must never run a tool
	root := t.TempDir()
	for n, c := range files {
		p := filepath.Join(root, n)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cat, err := catalogue.Load()
	if err != nil {
		t.Fatal(err)
	}
	res, err := codescan.Run(context.Background(), codescan.Options{Root: root, Detectors: []codescan.Detector{New(cat)}})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestDeprecatedDependency(t *testing.T) {
	res := scan(t, map[string]string{"requirements.txt": "pycrypto==2.6.1\nflask==3.0\n"})
	var got []string
	for _, f := range res.Findings {
		got = append(got, f.RuleID+":"+f.Severity+":"+f.Code)
	}
	want := []string{"KK0401:medium:code.dependency_deprecated", "KK0402:info:code.dependency_no_pqc_path"}
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("findings %v", got)
	}
	if len(res.Usages) != 1 {
		t.Fatalf("usages %+v", res.Usages)
	}
	u := res.Usages[0]
	if u.Kind != "dependency" || u.Library != "pycrypto" || u.Version != "2.6.1" || u.Ecosystem != "pypi" || u.Line != 1 {
		t.Errorf("usage %+v", u)
	}
}

func TestPackageLockPerCatalogue(t *testing.T) {
	res := scan(t, map[string]string{"web/package-lock.json": `{"packages": {"node_modules/crypto-js": {"version": "4.2.0"}, "node_modules/left-pad": {"version": "1.0.0"}}}`})
	if len(res.Findings) != 1 || res.Findings[0].RuleID != "KK0401" || res.Findings[0].Path != "web/package-lock.json" {
		t.Fatalf("findings %+v", res.Findings)
	}
	if len(res.Usages) != 1 || res.Usages[0].Library != "crypto-js" || res.Usages[0].Ecosystem != "npm" {
		t.Errorf("usages %+v", res.Usages)
	}
}

func TestUnknownDependencyEmitsNothing(t *testing.T) {
	res := scan(t, map[string]string{"Cargo.lock": "[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\n"})
	if len(res.Findings) != 0 || len(res.Usages) != 0 {
		t.Errorf("%+v %+v", res.Findings, res.Usages)
	}
}

func TestMaintainedWithPQCIsQuiet(t *testing.T) {
	res := scan(t, map[string]string{"go.mod": "module m\nrequire github.com/cloudflare/circl v1.6.5\n"})
	if len(res.Findings) != 0 || len(res.Usages) != 1 {
		t.Errorf("%+v %+v", res.Findings, res.Usages)
	}
}

func TestOneFindingPerLibraryManyVersions(t *testing.T) {
	res := scan(t, map[string]string{"yarn.lock": "crypto-js@^3:\n  version \"3.1.9\"\n\ncrypto-js@^4:\n  version \"4.2.0\"\n"})
	if len(res.Findings) != 1 || len(res.Usages) != 2 {
		t.Errorf("%d findings %d usages", len(res.Findings), len(res.Usages))
	}
}

func TestUnparseableFileIsRecorded(t *testing.T) {
	res := scan(t, map[string]string{"go.mod": "not a go.mod"})
	if len(res.Summary.Skipped) != 1 || res.Summary.Skipped[0].Reason != codescan.SkipParseError || !res.Summary.Partial {
		t.Errorf("%+v", res.Summary)
	}
}

func TestAccepts(t *testing.T) {
	cat, _ := catalogue.Load()
	d := New(cat)
	for p, want := range map[string]bool{
		"go.mod": true, "a/requirements-dev.txt": true, "requirements.txt": true, "x/App.csproj": true,
		"Pipfile.lock": true, "gradle.lockfile": true, "packages.lock.json": true, "pom.xml": true,
		"main.go": false, "go.sum": false, "requirements.in": false, "notes.txt": false,
	} {
		if got := d.Accepts(&codescan.File{Path: p}); got != want {
			t.Errorf("%s: %v", p, got)
		}
	}
}

func TestOversizeInputRejected(t *testing.T) {
	cat, _ := catalogue.Load()
	_, err := New(cat).Detect(context.Background(), &codescan.File{Path: "go.mod", Content: make([]byte, maxInput+1)}, &rules.Set{})
	if err == nil {
		t.Error("accepted")
	}
}
