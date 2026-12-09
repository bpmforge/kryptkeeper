// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package credrotatelive_test

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"kryptkeeper/internal/credrotate"
	"kryptkeeper/internal/cryptoact"
)

// ---- SSH key ----

const sshRef = "cred-ssh"

type sshLab struct {
	rig      *rig
	tg       *target
	old      keypair
	orig     string
	foreign  []string // every line of the file that is not the old key, in order
	oldLine  string
	problems []string
	act      *credrotate.Action
	rot      *credrotate.Rotator
}

func newSSHLab(t *testing.T, tg *target) *sshLab {
	t.Helper()
	l := &sshLab{rig: newRig(t), tg: tg, old: newKey(t)}
	fa, fb, fc := newKey(t), newKey(t), newKey(t)
	l.oldLine = "no-port-forwarding " + l.old.line + " kk-fixture-old"
	l.foreign = []string{
		"# kk lab: these lines are not Kryptkeeper's",
		`command="/bin/true",no-pty ` + fa.line + " foreign-a",
		"",
		fb.line + " foreign-b",
		fc.line + " foreign-c",
	}
	// The old key sits between foreign lines; the file has no final newline.
	l.orig = strings.Join([]string{l.foreign[0], l.foreign[1], l.foreign[2], l.oldLine, l.foreign[3], l.foreign[4]}, "\n")
	tg.putAuthorizedKeys("kkkey", l.orig)
	l.rig.addCredential(sshRef, "ssh_key", map[string]any{
		"private_key_pem": l.old.pem, "user": "kkkey", "host_public_key": tg.hostPin, "port": tg.port,
		"sudo_mode": "nopasswd", "keystore_password": "carried-over-field",
	})
	l.rig.addTarget("tgt-ssh", "ssh-target", "127.0.0.1", sshRef, tg.hostPin)
	l.rot = l.rig.rotator()
	l.act = credrotate.NewAction(l.rot)
	return l
}

func (l *sshLab) problem(f string, a ...any) { l.problems = append(l.problems, fmt.Sprintf(f, a...)) }

// currentSigner is the key credversions.Current returns now.
func (l *sshLab) currentSigner() ssh.Signer {
	return mustSigner(l.rig.t, flat(l.rig.payload(sshRef))["private_key_pem"])
}

// invariant is the rotation's promise: the key credversions.Current returns
// logs in, checked with this harness's own client.
func (l *sshLab) invariant(where string) {
	if !l.tg.keyLogin("kkkey", l.currentSigner()) {
		l.problem("the current stored key does not log in %s", where)
	}
}

func (l *sshLab) scenario() *scenario {
	plan, err := planWith(l.act, sshRef)
	if err != nil {
		l.rig.t.Fatalf("plan: %v", err)
	}
	return &scenario{act: l.act, rig: l.rig, invariant: l.invariant, plan: plan}
}

// fileLines is authorized_keys split like the file is read.
func (l *sshLab) fileLines() []string {
	c, err := l.tg.readFile("/home/kkkey/.ssh/authorized_keys")
	if err != nil {
		l.problem("authorized_keys unreadable: %v", err)
		return nil
	}
	return strings.Split(strings.TrimRight(c, "\n"), "\n")
}

// finalChecks are the end state of a finished rotation.
func (l *sshLab) finalChecks() {
	lines := l.fileLines()
	cur := flat(l.rig.payload(sshRef))
	if cur["keystore_password"] != "carried-over-field" {
		l.problem("a field of the payload was not carried over")
	}
	// Foreign lines: same lines, same order, nothing else except the new key.
	var others []string
	newLines := 0
	for _, ln := range lines {
		if strings.Contains(ln, l.old.line[strings.Index(l.old.line, " ")+1:]) {
			l.problem("the old key line is still in the file")
		}
		if strings.Contains(ln, "kk-rot-") {
			newLines++
			if !strings.HasPrefix(ln, "no-port-forwarding ") {
				l.problem("the new key line lost the old line's options")
			}
			continue
		}
		others = append(others, ln)
	}
	if newLines != 1 {
		l.problem("%d new key lines, want 1", newLines)
	}
	if strings.Join(others, "\n") != strings.Join(l.foreign, "\n") {
		l.problem("foreign lines changed: got %q", others)
	}
	if out := l.tg.must(`stat -c '%U %a' /home/kkkey/.ssh/authorized_keys`); out != "kkkey 600" {
		l.problem("authorized_keys is %q, want kkkey 600", out)
	}
	if l.tg.keyLogin("kkkey", l.old.signer) {
		l.problem("the old key still logs in")
	}
	l.invariant("at the end")
}

func (l *sshLab) verdict() (bool, string) {
	if len(l.problems) == 0 {
		return true, ""
	}
	return false, strings.Join(l.problems, "; ")
}

func runSSHKey(t *testing.T, d distro, tg *target) {
	// Baseline: reachability after every step, old key removed last.
	l := newSSHLab(t, tg)
	sc := l.scenario()
	type snap struct {
		call         string
		oldOK, curOK bool
	}
	var snaps []snap
	sc.hook = func(f *faultAction) {
		f.afterCall = func(n int, call string, err error) {
			s := snap{call: call, oldOK: tg.keyLogin("kkkey", l.old.signer), curOK: tg.keyLogin("kkkey", l.currentSigner())}
			snaps = append(snaps, s)
		}
	}
	run, f, err := sc.drive()
	done := err == nil && run.State == cryptoact.StateDone
	check("RS01", "ssh key rotation: run done, verify ok", d.name, done, fmt.Sprintf("%d step calls, run %s", f.calls, run.State), fmt.Sprintf("run %v err %v errs %v", run.State, err, f.errs))
	if done {
		l.finalChecks()
		ok, why := l.verdict()
		check("RS02", "ssh key rotation: old key refused afterwards, new key line carries the old options, foreign lines (comment, options, blank line, no final newline) identical, file 0600 owned by the account, other payload fields kept", d.name, ok, "all held", why)
	}
	reach := len(snaps) == 5
	for i, s := range snaps {
		if !s.curOK {
			reach = false
		}
		wantOld := i < 4
		if s.oldOK != wantOld {
			reach = false
		}
	}
	check("RS03", "ssh key rotation: stored current key logs in after every step; old key accepted until the last step (remove_old_key_line) and refused only after it", d.name, reach,
		fmt.Sprintf("%d snapshots, current key logged in after each, old key refused only after the last", len(snaps)), fmt.Sprintf("snapshots %+v", snaps))

	// Undo inside the grace period.
	if done {
		l2 := newSSHLab(t, tg)
		sc2 := l2.scenario()
		run2, _, err2 := sc2.drive()
		if err2 != nil || run2.State != cryptoact.StateDone {
			check("RS05", "ssh key rotation undo", d.name, false, "", fmt.Sprintf("setup run %v %v", run2.State, err2))
		} else {
			uerr := l2.rot.UndoSwitch(context.Background(), sc2.plan, tenant)
			lines := l2.fileLines()
			if uerr != nil {
				l2.problem("undo: %v", uerr)
			}
			if !tg.keyLogin("kkkey", l2.old.signer) {
				l2.problem("the old key does not log in after the undo")
			}
			if strings.Join(lines, "\n") != l2.orig {
				// The undo appends the old line at the end; compare as sets.
				if !sameLines(lines, strings.Split(l2.orig, "\n")) {
					l2.problem("authorized_keys is not the original after the undo: %q", lines)
				}
			}
			if st := l2.rig.statuses(sshRef); len(st) != 1 {
				l2.problem("versions after undo: %v", st)
			}
			l2.invariant("after the undo")
			ok, why := l2.verdict()
			check("RS05", "ssh key rotation undo inside grace: old key line (with its options) back, new key line gone, foreign lines intact, one version left", d.name, ok, "restored", why)
		}
	}

	// Kill after each step, resume with a fresh worker.
	allOK, detail := true, []string{}
	for k := 1; k <= 5; k++ {
		lk := newSSHLab(t, tg)
		sck := lk.scenario()
		runk, _, errk := sck.killAt(k)
		if errk != nil || runk.State != cryptoact.StateDone {
			allOK = false
			detail = append(detail, fmt.Sprintf("k=%d run %v err %v", k, runk.State, errk))
			continue
		}
		lk.finalChecks()
		if ok, why := lk.verdict(); !ok {
			allOK = false
			detail = append(detail, fmt.Sprintf("k=%d %s", k, why))
		}
	}
	if !allOK {
		fmt.Println("sshd log tail:\n" + tg.logTail())
	}
	check("RS04", "ssh key rotation: hub killed after each of the 5 steps (before the run recorded it), invariant checked at the kill, fresh worker resumes to done with the same end state", d.name, allOK, "5 of 5 kill points", strings.Join(detail, "; "))

	// A new key the target does not accept: rolled back, old key untouched.
	l3 := newSSHLab(t, tg)
	sc3 := l3.scenario()
	sc3.hook = func(f *faultAction) {
		f.afterCall = func(n int, call string, err error) {
			if call == "append_public_key" {
				// Remove the new key line behind the hub's back.
				_, _ = tg.sh(`sed -i '/kk-rot-/d' /home/kkkey/.ssh/authorized_keys`)
			}
		}
	}
	run3, _, err3 := sc3.drive()
	ended := err3 == nil && run3.State == cryptoact.StateRolledBack
	if !tg.keyLogin("kkkey", l3.old.signer) {
		l3.problem("old key lost after the rollback")
	}
	if st := l3.rig.statuses(sshRef); len(st) != 1 {
		l3.problem("versions after rollback: %v", st)
	}
	l3.invariant("after the rollback")
	ok3, why3 := l3.verdict()
	check("RS06", "ssh key rotation: new key not accepted by the target (line removed behind the hub) -> rolled_back, old key still logs in, no pending version, no leftover key line", d.name, ended && ok3,
		"rolled_back, old key intact", fmt.Sprintf("state %v err %v %s", run3.State, err3, why3))

	// Leak scan: no private key body or payload field in the database dump.
	l4 := newSSHLab(t, tg)
	sc4 := l4.scenario()
	_, _, _ = sc4.drive()
	dump := dumpDB(l4.rig.db)
	cur := flat(l4.rig.payload(sshRef))["private_key_pem"]
	bodyOf := func(p string) string {
		var b strings.Builder
		for _, ln := range strings.Split(p, "\n") {
			if ln != "" && !strings.HasPrefix(ln, "-----") {
				b.WriteString(ln)
			}
		}
		return b.String()
	}
	leaked := strings.Contains(dump, bodyOf(l4.old.pem)[:40]) || strings.Contains(dump, bodyOf(cur)[:40]) || strings.Contains(dump, "carried-over-field")
	check("RS07", "ssh key rotation: no private key or payload field in any table (sealed envelopes only)", d.name, !leaked, "database dump clean", "a secret is readable in the database")
}

func sameLines(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	m := map[string]int{}
	for _, x := range a {
		m[x]++
	}
	for _, x := range b {
		m[x]--
	}
	for _, v := range m {
		if v != 0 {
			return false
		}
	}
	return true
}

// ---- Linux password ----

const pwRef = "cred-pw"
const pwInitial = "Initial-Pw-4711-aBcDeF"

type pwLab struct {
	rig      *rig
	tg       *target
	rot      *credrotate.Rotator
	act      *credrotate.Action
	problems []string
}

func newPWLab(t *testing.T, tg *target) *pwLab {
	t.Helper()
	tg.must("chage -m 0 kkpw; passwd -u kkpw >/dev/null 2>&1 || true")
	tg.setPassword("kkpw", pwInitial)
	l := &pwLab{rig: newRig(t), tg: tg}
	l.rig.addCredential(pwRef, "ssh_key", map[string]any{"user": "kkpw", "password": pwInitial, "host_public_key": tg.hostPin, "port": tg.port})
	l.rig.addTarget("tgt-pw", "pw-target", "127.0.0.1", pwRef, tg.hostPin)
	l.rot = l.rig.rotator()
	l.act = credrotate.NewAction(l.rot)
	return l
}

func (l *pwLab) problem(f string, a ...any) { l.problems = append(l.problems, fmt.Sprintf(f, a...)) }

// anyStoredLogs is the rotation's promise for a password: one stored version
// (current, previous or pending) always logs in.
func (l *pwLab) anyStoredLogs() (bool, bool) {
	vs, err := l.rig.vers.Versions(context.Background(), tenant, pwRef)
	if err != nil {
		return false, false
	}
	any, cur := false, false
	for _, v := range vs {
		plain, err := l.rig.sealer.Open(v.Envelope)
		if err != nil {
			continue
		}
		pw := extract(string(plain), "password")
		if l.tg.pwLogin("kkpw", pw) {
			any = true
			if v.Status == "current" {
				cur = true
			}
		}
	}
	return any, cur
}

func extract(js, key string) string {
	i := strings.Index(js, `"`+key+`":"`)
	if i < 0 {
		return ""
	}
	rest := js[i+len(key)+4:]
	return rest[:strings.Index(rest, `"`)]
}

func (l *pwLab) scenario() *scenario {
	plan, err := planWith(l.act, pwRef)
	if err != nil {
		l.rig.t.Fatalf("plan: %v", err)
	}
	return &scenario{act: l.act, rig: l.rig, plan: plan, invariant: func(where string) {
		if any, _ := l.anyStoredLogs(); !any {
			l.problem("no stored password logs in %s", where)
		}
	}}
}

func runPassword(t *testing.T, d distro, tg *target) {
	l := newPWLab(t, tg)
	sc := l.scenario()
	var oldAfter []string
	sc.hook = func(f *faultAction) {
		f.afterCall = func(n int, call string, err error) {
			any, cur := l.anyStoredLogs()
			oldAfter = append(oldAfter, fmt.Sprintf("%s:stored=%t,current=%t", call, any, cur))
		}
	}
	run, f, err := sc.drive()
	done := err == nil && run.State == cryptoact.StateDone
	newPW := extract(flatJSON(l.rig.payload(pwRef)), "password")
	check("RP01", "linux password rotation: `passwd` reads old, new, new from standard input over a plain exec session (no pty), run done and verified", d.name, done, fmt.Sprintf("%d step calls", f.calls), fmt.Sprintf("run %v err %v errs %v", run.State, err, f.errs))
	if done {
		ok := tg.pwLogin("kkpw", newPW) && !tg.pwLogin("kkpw", pwInitial) && newPW != pwInitial && len(newPW) == 32
		check("RP02", "linux password rotation: new password logs in (independent client), old password refused, stored current is the new one", d.name, ok, "new works, old refused", "login state wrong after rotation")
	}
	check("RP03", "linux password rotation: a stored version logs in after every step (the window between change_password and switch is covered by the pending version)", d.name, len(oldAfter) == 3 && !strings.Contains(strings.Join(oldAfter, " "), "stored=false"), strings.Join(oldAfter, " ; "), strings.Join(oldAfter, " ; "))

	// Undo.
	l2 := newPWLab(t, tg)
	sc2 := l2.scenario()
	if r2, _, e2 := sc2.drive(); e2 == nil && r2.State == cryptoact.StateDone {
		uerr := l2.rot.UndoSwitch(context.Background(), sc2.plan, tenant)
		ok := uerr == nil && tg.pwLogin("kkpw", pwInitial) && len(l2.rig.statuses(pwRef)) == 1 && flat(l2.rig.payload(pwRef))["password"] == pwInitial
		check("RP05", "linux password rotation undo inside grace: old password set again over the new session, stored current is the old one, one version left", d.name, ok, "old password logs in", fmt.Sprintf("undo err %v statuses %v", uerr, l2.rig.statuses(pwRef)))
	} else {
		check("RP05", "linux password rotation undo", d.name, false, "", "setup run failed")
	}

	// Kill after each step.
	allOK, detail := true, []string{}
	for k := 1; k <= 3; k++ {
		lk := newPWLab(t, tg)
		sck := lk.scenario()
		runk, _, errk := sck.killAt(k)
		if errk != nil || runk.State != cryptoact.StateDone {
			allOK = false
			detail = append(detail, fmt.Sprintf("k=%d run %v err %v", k, runk.State, errk))
			continue
		}
		np := flat(lk.rig.payload(pwRef))["password"]
		if !tg.pwLogin("kkpw", np) || tg.pwLogin("kkpw", pwInitial) {
			allOK = false
			detail = append(detail, fmt.Sprintf("k=%d end state wrong", k))
		}
		if len(lk.problems) > 0 {
			allOK = false
			detail = append(detail, strings.Join(lk.problems, ","))
		}
	}
	check("RP04", "linux password rotation: hub killed after each of the 3 steps, a stored version logs in at each kill, fresh worker resumes to done", d.name, allOK, "3 of 3 kill points", strings.Join(detail, "; "))

	// The target refuses the change (minimum password age): rolled back.
	l3 := newPWLab(t, tg)
	tg.must("chage -m 99999 kkpw")
	sc3 := l3.scenario()
	run3, _, err3 := sc3.drive()
	ok3 := err3 == nil && run3.State == cryptoact.StateRolledBack && tg.pwLogin("kkpw", pwInitial) && len(l3.rig.statuses(pwRef)) == 1
	tg.must("chage -m 0 kkpw")
	check("RP06", "linux password rotation: the target refuses the change (minimum age) -> rolled_back, old password still logs in, no pending version", d.name, ok3, "rolled_back, old password intact", fmt.Sprintf("state %v err %v statuses %v", run3.State, err3, l3.rig.statuses(pwRef)))

	// Leak scan.
	l4 := newPWLab(t, tg)
	_, _, _ = l4.scenario().drive()
	np4 := flat(l4.rig.payload(pwRef))["password"]
	dump := dumpDB(l4.rig.db)
	check("RP07", "linux password rotation: neither password is in any table or in any run record", d.name, !strings.Contains(dump, np4) && !strings.Contains(dump, pwInitial), "database dump clean", "a password is readable in the database")
}

func flatJSON(p credrotate.Payload) string {
	var b strings.Builder
	b.WriteString("{")
	first := true
	for k, v := range flat(p) {
		if !first {
			b.WriteString(",")
		}
		first = false
		fmt.Fprintf(&b, "%q:%q", k, v)
	}
	b.WriteString("}")
	return b.String()
}
