// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package deps

import (
	"context"
	"os"
	"path/filepath"
	"strings"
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
	if len(got) != 1 || got[0] != "KK0401:medium:code.dependency_deprecated" {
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

func ids(res *codescan.Result) string {
	var out []string
	for _, f := range res.Findings {
		out = append(out, f.RuleID)
	}
	return strings.Join(out, ",")
}

// D-349: the post-quantum finding needs a call into the library's signatures
// or key exchange; a dependency nobody calls raises none.
func TestNoPQCPathOnlyWhenCalled(t *testing.T) {
	jsCall := "import { secp256k1 } from '@noble/curves/secp256k1';\nconst s = secp256k1.sign(m, k);\n"
	cases := map[string]struct {
		files map[string]string
		want  string
	}{
		"declared but never imported": {map[string]string{"package-lock.json": nobleLock, "src/a.js": "console.log(1);\n"}, ""},
		"imported but not called":     {map[string]string{"package-lock.json": nobleLock, "src/a.js": "import { secp256k1 } from '@noble/curves/secp256k1';\nconst x = secp256k1;\n"}, ""},
		"signature call":              {map[string]string{"package-lock.json": nobleLock, "src/a.js": jsCall}, "KK0402"},
		"no source at all":            {map[string]string{"package-lock.json": nobleLock}, ""},
		"python non-key call":         {map[string]string{"requirements.txt": "cryptography==44.0.0\n", "a.py": "from cryptography.fernet import Fernet\nFernet.generate_key()\n"}, ""},
		"python key call": {map[string]string{"requirements.txt": "cryptography==44.0.0\n",
			"a.py": "from cryptography.hazmat.primitives.asymmetric import ec\nec.generate_private_key(ec.SECP256R1())\n"}, "KK0402"},
		"go call": {map[string]string{"go.mod": "module x\n\ngo 1.24\n\nrequire golang.org/x/crypto v0.30.0\n",
			"m.go": "package x\nimport \"golang.org/x/crypto/ssh\"\nfunc f() { _ = ssh.NewSignerFromKey(nil) }\n"}, "KK0402"},
		"go non-key call": {map[string]string{"go.mod": "module x\n\ngo 1.24\n\nrequire golang.org/x/crypto v0.30.0\n",
			"m.go": "package x\nimport \"golang.org/x/crypto/bcrypt\"\nfunc f() { _, _ = bcrypt.GenerateFromPassword(nil, 10) }\n"}, ""},
		"vendored source is not the app": {map[string]string{"package-lock.json": nobleLock, "node_modules/x/a.js": jsCall}, ""},
		"imports name differs from package": {map[string]string{"requirements.txt": "pycrypto==2.6.1\n",
			"a.py": "from Crypto.PublicKey import RSA\nRSA.generate(2048)\n"}, "KK0401,KK0402"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if got := ids(scan(t, c.files)); !strings.Contains(c.want, "KK0401") && strings.Contains(got, "KK0401") {
				t.Errorf("unexpected KK0401: %s", got)
			} else if strings.Contains(got, "KK0402") != strings.Contains(c.want, "KK0402") {
				t.Errorf("findings %q, want KK0402 %v", got, strings.Contains(c.want, "KK0402"))
			}
		})
	}
}

const nobleLock = `{"packages": {"node_modules/@noble/curves": {"version": "1.8.0"}}}`

func TestGoPkgName(t *testing.T) {
	for in, want := range map[string]string{"golang.org/x/crypto/ssh": "ssh", "github.com/a/b/v2": "b", "fmt": "fmt", "gopkg.in/yaml.v3": "yaml.v3"} {
		if got := goPkgName(in); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
}
