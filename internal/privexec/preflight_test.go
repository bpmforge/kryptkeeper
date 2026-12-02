// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package privexec

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
)

func TestPreflightNone(t *testing.T) {
	f := newFake()
	r := Preflight(context.Background(), f, Config{Mode: ModeNone}, RoleScan)
	if r.PrivilegedAll || len(r.Missing) != 0 {
		t.Fatalf("%+v", r)
	}
}

func TestPreflightNoPasswdOK(t *testing.T) {
	f := newFake()
	r := Preflight(context.Background(), f, Config{Mode: ModeNoPasswd}, RoleScan)
	if !r.SudoPresent || !r.NoPasswdOK || !r.PrivilegedAll {
		t.Fatalf("%+v", r)
	}
}

func TestPreflightRequireTTY(t *testing.T) {
	f := newFake()
	f.respond = func(argv []string, _ []byte) ([]byte, error) {
		switch {
		case argv[0] == "sudo":
			return []byte("sudo: sorry, you must have a tty to run sudo"), errors.New("exit 1")
		case argv[0] == "id":
			return []byte("kkscan\n"), nil
		}
		return nil, nil
	}
	r := Preflight(context.Background(), f, Config{Mode: ModeNoPasswd}, RoleScan)
	if !r.RequireTTY || r.RequireTTYFix != "Defaults:kkscan !requiretty" || r.PrivilegedAll {
		t.Fatalf("%+v", r)
	}
	if !strings.Contains(strings.Join(r.Missing, "|"), "!requiretty") {
		t.Fatalf("missing = %v", r.Missing)
	}
}

func TestPreflightNoSudo(t *testing.T) {
	f := newFake()
	f.respond = func(argv []string, _ []byte) ([]byte, error) { return nil, errors.New("not found") }
	r := Preflight(context.Background(), f, Config{Mode: ModeNoPasswd}, RoleScan)
	if r.SudoPresent || r.PrivilegedAll || len(r.Missing) == 0 {
		t.Fatalf("%+v", r)
	}
}

func TestPreflightPassword(t *testing.T) {
	f := newFake()
	r := Preflight(context.Background(), f, Config{Mode: ModePassword, Password: []byte(testPassword)}, RoleScan)
	if !r.PasswordOK || !r.PrivilegedAll {
		t.Fatalf("%+v", r)
	}
	last := f.calls[len(f.calls)-1]
	if got := strings.Join(last.argv, " "); got != "sudo -S -p  -k -l" || string(last.stdin) != testPassword+"\n" {
		t.Fatalf("probe = %q", got)
	}
	f.assertNoSecret(t, testPassword)

	f.respond = func(argv []string, _ []byte) ([]byte, error) {
		if argv[0] == "sudo" {
			return []byte("Sorry, try again."), errors.New("exit 1")
		}
		return nil, nil
	}
	r = Preflight(context.Background(), f, Config{Mode: ModePassword, Password: []byte(testPassword)}, RoleScan)
	if r.PasswordOK || r.PrivilegedAll {
		t.Fatalf("%+v", r)
	}
	f.assertNoSecret(t, testPassword, strings.Join(r.Missing, "|"))

	r = Preflight(context.Background(), noStdin{newFake()}, Config{Mode: ModePassword, Password: []byte("x")}, RoleScan)
	if r.PasswordOK || len(r.Missing) == 0 {
		t.Fatalf("%+v", r)
	}
}

func TestPreflightHelper(t *testing.T) {
	sha := HelperSHA256()
	mk := func(reported string) *fakeExec {
		f := newFake()
		f.respond = func(argv []string, _ []byte) ([]byte, error) {
			if argv[0] == "sha256sum" {
				return []byte(reported + "  h\n"), nil
			}
			return nil, nil
		}
		return f
	}
	r := Preflight(context.Background(), mk(sha), Config{Mode: ModeHelper, HelperSHA: sha}, RoleInstall)
	if !r.HelperPresent || !r.HelperSHAOK || !r.NoPasswdOK || !r.PrivilegedAll {
		t.Fatalf("%+v", r)
	}
	r = Preflight(context.Background(), mk(strings.Repeat("a", 64)), Config{Mode: ModeHelper, HelperSHA: sha}, RoleInstall)
	if r.HelperSHAOK || r.PrivilegedAll || !strings.Contains(strings.Join(r.Missing, "|"), "HELPER_TAMPERED") {
		t.Fatalf("%+v", r)
	}
}

func TestPreflightRawAllowlistGaps(t *testing.T) {
	f := newFake()
	f.respond = func(argv []string, _ []byte) ([]byte, error) {
		if len(argv) > 2 && argv[2] == "-l" {
			return []byte("User kkscan may run the following commands:\n    (root) NOPASSWD: /usr/bin/find, /usr/bin/stat, /usr/bin/cat, /usr/sbin/ss\n"), nil
		}
		return nil, nil
	}
	if r := Preflight(context.Background(), f, Config{Mode: ModeNoPasswd}, RoleScan); !r.PrivilegedAll {
		t.Fatalf("scan: %+v", r)
	}
	r := Preflight(context.Background(), f, Config{Mode: ModeNoPasswd}, RoleInstall)
	if r.PrivilegedAll || len(r.Missing) != 2 {
		t.Fatalf("install: %+v", r)
	}
}

func TestClassifySudoListing(t *testing.T) {
	cases := map[string]bool{
		"    (ALL) ALL":                                true,
		"    (ALL : ALL) ALL":                          true,
		"    (root) NOPASSWD: ALL":                     true,
		"    (root) NOPASSWD: /usr/bin/install -m * *": true,
		"    (root) NOPASSWD: /usr/bin/stat -c * /etc/nginx/ssl/*, /usr/bin/ss -ltnp": false,
		"    (root) NOPASSWD: /opt/kryptkeeper/helper":                                false,
		"": false,
	}
	for in, want := range cases {
		if got, why := classifySudoListing(in); got != want || (got && why == "") {
			t.Errorf("%q: got %v %q, want %v", in, got, why, want)
		}
	}
}

func TestPreflightPrivilegeClass(t *testing.T) {
	golden := func(name string) string {
		b, err := os.ReadFile("testdata/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	cases := []struct {
		name    string
		uid     string
		cfg     Config
		listing string
		want    string
	}{
		{"uid zero", "0", Config{Mode: ModeNone}, "", ClassRoot},
		{"root beats sudo rules", "0", Config{Mode: ModeNoPasswd}, "(ALL) NOPASSWD: ALL", ClassRoot},
		{"no sudo mode", "1001", Config{Mode: ModeNone}, "", ClassNone},
		{"sudo all", "1001", Config{Mode: ModeNoPasswd}, "User x may run:\n    (ALL) NOPASSWD: ALL", ClassSudoAll},
		{"shipped raw allowlist is narrow", "1001", Config{Mode: ModeNoPasswd}, golden("sudoers_nopasswd_default.golden"), ClassNone},
		{"broad globbed cat", "1001", Config{Mode: ModeNoPasswd}, "(root) NOPASSWD: /usr/bin/cat /etc/*, /usr/bin/stat", ClassSudoBroad},
		{"unreadable listing", "1001", Config{Mode: ModeNoPasswd}, "", ClassNone},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFake()
			f.respond = func(argv []string, _ []byte) ([]byte, error) {
				switch {
				case argv[0] == "id" && len(argv) > 1 && argv[1] == "-u":
					return []byte(c.uid + "\n"), nil
				case argv[0] == "sudo" && len(argv) == 3 && argv[2] == "-l":
					return []byte(c.listing), nil
				}
				return nil, nil
			}
			if got := Preflight(context.Background(), f, c.cfg, RoleScan).PrivilegeClass; got != c.want {
				t.Fatalf("class = %q, want %q", got, c.want)
			}
		})
	}
}

func TestPreflightPrivilegeClassHelper(t *testing.T) {
	const sha = "abc123"
	run := func(shaOut string, sudoErr error) string {
		f := newFake()
		f.respond = func(argv []string, _ []byte) ([]byte, error) {
			switch argv[0] {
			case "id":
				return []byte("1001\n"), nil
			case "sha256sum":
				return []byte(shaOut + "  /x\n"), nil
			case "sudo":
				if len(argv) > 2 && argv[len(argv)-1] == "version" {
					return nil, sudoErr
				}
			}
			return nil, nil
		}
		return Preflight(context.Background(), f, Config{Mode: ModeHelper, HelperSHA: sha}, RoleScan).PrivilegeClass
	}
	if got := run(sha, nil); got != ClassHelper {
		t.Fatalf("healthy helper = %q", got)
	}
	if got := run("deadbeef", nil); got != ClassNone {
		t.Fatalf("tampered helper = %q", got)
	}
	if got := run(sha, errors.New("exit 1")); got != ClassNone {
		t.Fatalf("helper sudo rule missing = %q", got)
	}
}
