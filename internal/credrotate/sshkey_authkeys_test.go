// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package credrotate

import (
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func keyLine(t *testing.T, options, comment string) (line string, pub ssh.PublicKey) {
	t.Helper()
	_, pub = newKeyPEM(t)
	b := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	if options != "" {
		b = options + " " + b
	}
	if comment != "" {
		b += " " + comment
	}
	return b, pub
}

func TestAuthorizedKeysEdits(t *testing.T) {
	oldLine, oldPub := keyLine(t, `from="10.0.0.0/8",no-pty`, "svc@hub")
	otherLine, _ := keyLine(t, "", "alice@laptop")
	newLine, newPub := keyLine(t, `from="10.0.0.0/8",no-pty`, "kk-rot-1234abcd")

	type tc struct {
		name    string
		content string
		do      func(c string) (string, int)
		want    string
		wantN   int
	}
	tcs := []tc{
		{"add to empty file", "", func(c string) (string, int) { o, _ := addAK(c, newLine); return o, 0 }, newLine + "\n", 0},
		{"add keeps comments and other keys", "# managed by ops\n" + otherLine + "\n", func(c string) (string, int) { o, _ := addAK(c, newLine); return o, 0 },
			"# managed by ops\n" + otherLine + "\n" + newLine + "\n", 0},
		{"add repairs a missing final newline", otherLine, func(c string) (string, int) { o, _ := addAK(c, newLine); return o, 0 },
			otherLine + "\n" + newLine + "\n", 0},
		{"add is a no-op when the key is there with other options", `command="/bin/true" ` + strings.SplitN(newLine, " ", 2)[1], func(c string) (string, int) { o, _ := addAK(c, newLine); return o, 0 },
			`command="/bin/true" ` + strings.SplitN(newLine, " ", 2)[1], 0},
		{"remove takes the key with its options", otherLine + "\n" + oldLine + "\n", func(c string) (string, int) { return removeAK(c, oldPub.Marshal()) }, otherLine + "\n", 1},
		{"remove takes every duplicate", oldLine + "\n" + otherLine + "\n" + oldLine + "\n" + oldLine + " again\n", func(c string) (string, int) { return removeAK(c, oldPub.Marshal()) }, otherLine + "\n", 3},
		{"remove matches by key, not by text", oldLine + "\n", func(c string) (string, int) {
			spaced := strings.Replace(c, " ", "   ", 2)
			return removeAK(spaced, oldPub.Marshal())
		}, "", 1},
		{"remove leaves comments, blanks and junk alone", "# note\n\nnot a key line\n" + oldLine + "\n" + otherLine + "\n", func(c string) (string, int) { return removeAK(c, oldPub.Marshal()) },
			"# note\n\nnot a key line\n" + otherLine + "\n", 1},
		{"remove of an absent key changes nothing", otherLine, func(c string) (string, int) { return removeAK(c, oldPub.Marshal()) }, otherLine, 0},
		{"marked cleanup removes only the marked line that is not kept", oldLine + "\n" + newLine + "\n" + otherLine + "\n", func(c string) (string, int) {
			return removeMarkedAK(c, "kk-rot-1234abcd", oldPub.Marshal())
		}, oldLine + "\n" + otherLine + "\n", 1},
		{"marked cleanup keeps the current key even when it carries the marker", newLine + "\n", func(c string) (string, int) {
			return removeMarkedAK(c, "kk-rot-1234abcd", newPub.Marshal())
		}, newLine + "\n", 0},
		{"marked cleanup ignores another credential's marker", strings.Replace(newLine, "kk-rot-1234abcd", "kk-rot-ffffffff", 1) + "\n", func(c string) (string, int) {
			return removeMarkedAK(c, "kk-rot-1234abcd", oldPub.Marshal())
		}, strings.Replace(newLine, "kk-rot-1234abcd", "kk-rot-ffffffff", 1) + "\n", 0},
	}
	for _, c := range tcs {
		t.Run(c.name, func(t *testing.T) {
			got, n := c.do(c.content)
			if got != c.want || n != c.wantN {
				t.Fatalf("got %q (%d), want %q (%d)", got, n, c.want, c.wantN)
			}
		})
	}
}

func TestSafeAKWriteRefusesLockout(t *testing.T) {
	a, ap := keyLine(t, "", "a")
	b, bp := keyLine(t, "", "b")
	c, _ := keyLine(t, "", "c")
	before := a + "\n" + b + "\n" + c + "\n"
	if err := safeAKWrite(before, a+"\n"+b+"\n", ap.Marshal(), 1); err != nil {
		t.Errorf("a one-line removal that was asked for: %v", err)
	}
	if err := safeAKWrite(before, a+"\n", ap.Marshal(), 1); err == nil {
		t.Error("a removal of two lines when one was named was allowed")
	}
	if err := safeAKWrite(before, b+"\n"+c+"\n", ap.Marshal(), 1); err == nil {
		t.Error("an edit that drops the key the hub is logged in with was allowed")
	}
	if err := safeAKWrite("", a+"\n", bp.Marshal(), 0); err == nil {
		t.Error("a result without the login key was allowed")
	}
}

func TestParseAKLineRejectsText(t *testing.T) {
	for _, l := range []string{"", "   ", "# ssh-ed25519 AAAA", "hello world", "ssh-ed25519 notbase64!!"} {
		if _, ok := parseAKLine(l); ok {
			t.Errorf("%q parsed as a key", l)
		}
	}
}
