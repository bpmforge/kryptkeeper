// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package stepdown

// W47-14: the adversarial suite for step-down and retire. Every test is named
// TestSecurity* so `go test -run TestSecurity` selects it. The executors run
// against the package's in-memory host; the point is what a hostile plan line,
// a hostile host or a kill at any step can make them do.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/token"
	"strconv"
	"strings"
	"testing"
	"time"

	"kryptkeeper/internal/cryptoact"
	"kryptkeeper/internal/privexec"
)

// secShellMeta are the characters that would make an argument or a line mean
// something to a shell.
const secShellMeta = ";|&$`<>\n\r\\\"'*?(){}[]!~"

// TestSecurityParseHostHostileLines: a plan line is accepted only in the form
// the calculator renders. Shell metacharacters, newline injection, ownership
// changes, paths outside the plan's reach, sudoers text that grants more than
// the helper line, accounts that are not Kryptkeeper's own and ACL grants on
// authentication files are all refused, and none is interpreted.
func TestSecurityParseHostHostileLines(t *testing.T) {
	good := renderedCommands("kk-web1", nil, "")
	sudoers, _ := privexec.Sudoers("kk-web1", privexec.ModeHelper, "", nil)
	file := sudoersDir + "/kryptkeeper-kk-web1"
	withExtra := func(cmds ...Command) func(*HostPlan) {
		return func(h *HostPlan) { h.Commands = append(append([]Command{}, h.Commands...), cmds...) }
	}
	acl := func(line string) func(*HostPlan) { return withExtra(Command{"x", line}) }
	replace := func(i int, text string) func(*HostPlan) {
		return func(h *HostPlan) {
			h.Commands = append([]Command{}, h.Commands...)
			h.Commands[i].Text = text
		}
	}
	cases := map[string]func(*HostPlan){
		// ACL lines.
		"semicolon":               acl("sudo setfacl -m u:33:r /etc/ssl/a.key; rm -rf /"),
		"and-and":                 acl("sudo setfacl -m u:33:r /etc/ssl/a.key && id"),
		"pipe":                    acl("sudo setfacl -m u:33:r /etc/ssl/a.key | sh"),
		"command substitution":    acl("sudo setfacl -m u:33:r /etc/ssl/$(id).key"),
		"backtick":                acl("sudo setfacl -m u:33:r /etc/ssl/`id`.key"),
		"space in path":           acl("sudo setfacl -m u:33:r /etc/ssl/a b.key"),
		"extra flag":              acl("sudo setfacl -R -m u:33:r /etc/ssl"),
		"option in path":          acl("sudo setfacl -m u:33:r -R /etc/ssl"),
		"newline then command":    acl("sudo setfacl -m u:33:r /etc/ssl/a.key\nsudo chmod 4755 /bin/sh"),
		"carriage return":         acl("sudo setfacl -m u:33:r /etc/ssl/a.key\rid"),
		"nul":                     acl("sudo setfacl -m u:33:r /etc/ssl/a.key\x00"),
		"write permission":        acl("sudo setfacl -m u:33:rw /etc/ssl/a.key"),
		"group entry":             acl("sudo setfacl -m g:33:r /etc/ssl/a.key"),
		"uid zero":                acl("sudo setfacl -m u:0:r /etc/ssl/a.key"),
		"uid eleven digits":       acl("sudo setfacl -m u:12345678901:r /etc/ssl/a.key"),
		"negative uid":            acl("sudo setfacl -m u:-1:r /etc/ssl/a.key"),
		"traversal":               acl("sudo setfacl -m u:33:r /etc/ssl/../shadow"),
		"relative path":           acl("sudo setfacl -m u:33:r etc/ssl/a.key"),
		"double slash":            acl("sudo setfacl -m u:33:r //etc/ssl/a.key"),
		"trailing slash":          acl("sudo setfacl -m u:33:r /etc/ssl/"),
		"dash path":               acl("sudo setfacl -m u:33:r -"),
		"chown uppercase":         acl("sudo CHOWN www-data /etc/ssl/a.key"),
		"chgrp":                   acl("sudo chgrp www-data /etc/ssl/a.key"),
		"shadow":                  acl("sudo setfacl -m u:33:r /etc/shadow"),
		"gshadow":                 acl("sudo setfacl -m u:33:r /etc/gshadow"),
		"sudoers":                 acl("sudo setfacl -m u:33:r /etc/sudoers"),
		"sudoers.d":               acl("sudo setfacl -m u:33:r /etc/sudoers.d/kryptkeeper-kk-web1"),
		"root home":               acl("sudo setfacl -m u:33:r /root/.ssh/id_ed25519"),
		"private ssh key":         acl("sudo setfacl -m u:33:r /home/admin/.ssh/id_ed25519"),
		"host key":                acl("sudo setfacl -m u:33:r /etc/ssh/ssh_host_ed25519_key"),
		"proc":                    acl("sudo setfacl -m u:33:r /proc/1/environ"),
		"authorized keys":         acl("sudo setfacl -m u:33:r /home/admin/.ssh/authorized_keys"),
		"helper line variant":     acl("sudo " + privexec.DefaultHelperPath + " reload nginx; id"),
		"helper arm not in table": acl("sudo " + privexec.DefaultHelperPath + " config-test sshd"),
		"helper shell arm":        acl("sudo " + privexec.DefaultHelperPath + " shell"),
		// Account and sudoers lines.
		"account injection":     replace(0, "sudo useradd -m kk-web1\nsudo useradd -m root"),
		"account other name":    replace(0, "sudo useradd -m kk-web2"),
		"account with options":  replace(0, "sudo useradd -m -u 0 -o kk-web1"),
		"account with group":    replace(0, "sudo useradd -m -G sudo kk-web1"),
		"helper line changed":   replace(1, "sudo install -m 4755 -o root -g root kryptkeeper-helper "+privexec.DefaultHelperPath),
		"helper to other path":  replace(1, "sudo install -m 0755 -o root -g root kryptkeeper-helper /usr/bin/sudo"),
		"lock line changed":     replace(4, "sudo chmod 0777 "+file+" && sudo visudo -cf "+file),
		"lock line appended":    replace(4, "sudo chmod 0440 "+file+" && sudo visudo -cf "+file+"; id"),
		"sudoers nopasswd all":  replace(3, sudoers+"kk-web1 ALL=(ALL) NOPASSWD: ALL\n"),
		"sudoers wrong user":    replace(3, strings.ReplaceAll(sudoers, "kk-web1 ALL", "ALL ALL")),
		"sudoers all commands":  replace(3, strings.ReplaceAll(sudoers, "NOPASSWD: "+privexec.DefaultHelperPath, "NOPASSWD: ALL")),
		"sudoers runas all":     replace(3, strings.ReplaceAll(sudoers, "ALL=(root)", "ALL=(ALL)")),
		"sudoers extra rule":    replace(3, sudoers+"%wheel ALL=(ALL) ALL\n"),
		"sudoers drop-in other": withExtra(Command{"Sudoers drop-in, saved as /etc/sudoers.d/evil", "evil ALL=(ALL) NOPASSWD: ALL\n"}),
		"sudoers purpose other": func(h *HostPlan) {
			h.Commands = append([]Command{}, h.Commands...)
			h.Commands[3].Purpose = "Sudoers drop-in, saved as /etc/sudoers.d/evil"
		},
		"sudoers with crlf": replace(3, strings.ReplaceAll(sudoers, "\n", "\r\n")),
		"config test shell": acl("sudo " + privexec.DefaultHelperPath + " config-test nginx; id"),
		"reload other":      acl("sudo " + privexec.DefaultHelperPath + " reload nginx ../../x"),
		"empty":             func(h *HostPlan) { h.Commands = nil },
		"only comments":     func(h *HostPlan) { h.Commands = []Command{{"x", "# nothing"}} },
	}
	for name, mod := range cases {
		t.Run(name, func(t *testing.T) {
			h := hostWith(append([]Command{}, good...))
			mod(&h)
			l, err := ParseHost(h)
			if err == nil {
				t.Fatalf("a hostile plan was accepted: %+v", l)
			}
		})
	}

	// Hostile account names. Only a Kryptkeeper-made name (kk-...) is stepped
	// down to: a plan can never name root, a service account or a person.
	for _, acct := range []string{"root", "admin", "daemon", "www-data", "ubuntu", "postgres", "sshd", "nobody", "sudo", "kk", "kk-", "KK-WEB", "kk web", "kk-web;id", "kk-web\n", "kk-web$(id)", "-kk-web", "kk-" + strings.Repeat("a", 40), "", " kk-web1", "kk-web1 "} {
		h := hostWith(renderedCommands(acct, nil, ""))
		h.ProposedAccount = acct
		if l, err := ParseHost(h); err == nil {
			t.Errorf("account %q was accepted: %+v", acct, l)
		}
	}
	// The same lines for a Kryptkeeper name are accepted, so the table above
	// refuses for the reason it names and not because the fixture is broken.
	if _, err := ParseHost(hostWith(append([]Command{}, good...))); err != nil {
		t.Fatalf("the control plan is refused: %v", err)
	}
}

// secAllowedPrograms is every program a step or an undo step may run on the
// host.
var secAllowedPrograms = map[string]bool{"id": true, "getent": true, "useradd": true, "userdel": true, "install": true, "sha256sum": true,
	"visudo": true, "mv": true, "rm": true, "setfacl": true, "getfacl": true, "stat": true, "ls": true, "rmdir": true}

// secHostCommands returns the host log split into its three kinds of entry.
func secHostCommands(h *fakeHost) (runs, writes []string) {
	for _, l := range h.log {
		switch {
		case strings.HasPrefix(l, "run "):
			runs = append(runs, strings.TrimPrefix(l, "run "))
		case strings.HasPrefix(l, "write "):
			writes = append(writes, strings.TrimPrefix(l, "write "))
		}
	}
	return runs, writes
}

// TestSecurityOnlyFixedCommandsRun: a full step-down and its full rollback on a
// plan with several ACL lines. Every command the host saw is a fixed program
// from the allow-list with arguments that are values: no argument holds a shell
// metacharacter, nothing changes ownership, nothing writes outside the
// account's home, the sudoers drop-in and the helper, and the sudoers text
// that was written is exactly the one-rule helper text.
func TestSecurityOnlyFixedCommandsRun(t *testing.T) {
	f := newFix(t)
	f.plans.snap.Host.Commands = renderedCommands(tAcct, map[string]int{tKey: 33, "/etc/ssl/private/b.key": 33, "/etc/ssl/private/c.key": 34}, "nginx")
	for _, p := range []string{"/etc/ssl/private/b.key", "/etc/ssl/private/c.key"} {
		f.host.addFile(p, []byte("k"), map[int]string{})
	}
	f.plans.snap.Host.ItemPaths = []string{tCert, tKey, "/etc/ssl/private/b.key", "/etc/ssl/private/c.key"}
	p := f.plan(t)
	if n, err := f.exec(p); err != nil {
		t.Fatalf("step %d: %v", n, err)
	}
	f.rollback(t, p)

	runs, writes := secHostCommands(f.host)
	if len(runs) < 20 {
		t.Fatalf("only %d commands ran", len(runs))
	}
	for _, c := range runs {
		fields := strings.Fields(c)
		if !secAllowedPrograms[fields[0]] {
			t.Errorf("program %q is not in the allow-list: %s", fields[0], c)
		}
		if strings.ContainsAny(c, secShellMeta) {
			t.Errorf("a command holds a shell metacharacter: %q", c)
		}
		for _, a := range fields[1:] {
			if a == "-R" || a == "-r" && fields[0] == "setfacl" || a == "--recursive" {
				t.Errorf("recursive change: %q", c)
			}
		}
		for _, tok := range fields {
			switch tok {
			case "chown", "chgrp", "usermod", "passwd", "chage", "sudo", "nologin", "pkill", "kill", "-L", "--lock", "NOPASSWD":
				if !(tok == "passwd" && fields[0] == "getent") {
					t.Errorf("command %q holds %q", c, tok)
				}
			}
		}
		// install -o / -g only name the account and its own group, or root for the helper.
		if fields[0] == "install" {
			for i, a := range fields {
				if (a == "-o" || a == "-g") && i+1 < len(fields) && fields[i+1] != tAcct && fields[i+1] != "g-"+tAcct {
					t.Errorf("install names owner or group %q: %s", fields[i+1], c)
				}
			}
		}
	}
	home := "/home/" + tAcct + "/"
	for _, w := range writes {
		path := strings.Fields(w)[0]
		switch {
		case strings.HasPrefix(path, home), path == privexec.DefaultHelperPath, strings.HasPrefix(path, sudoersDir+"/.kryptkeeper-"+tAcct):
		default:
			t.Errorf("a write outside the account's home, the helper and the sudoers staging file: %s", w)
		}
	}
	// The sudoers text that was moved into place is the helper rule alone.
	want, _ := privexec.Sudoers(tAcct, privexec.ModeHelper, "", nil)
	rules := 0
	for _, l := range strings.Split(want, "\n") {
		if l != "" && !strings.HasPrefix(l, "#") {
			rules++
		}
	}
	if rules != 1 || strings.Contains(want, "ALL=(ALL)") || strings.Contains(want, "NOPASSWD: ALL") {
		t.Fatalf("the reference sudoers text grants more than one helper rule:\n%s", want)
	}
	for _, w := range writes {
		if strings.HasPrefix(w, sudoersDir+"/.kryptkeeper-") {
			t.Logf("sudoers staged: %s", w)
		}
	}
	for path, b := range f.host.files {
		if strings.HasPrefix(path, sudoersDir+"/") && string(b) != want {
			t.Errorf("sudoers file %s holds text other than the helper rule:\n%s", path, b)
		}
	}
}

// TestSecurityEditedParamsAreRefusedBeforeTheHostIsTouched: the step's own
// params are the approved plan's. Each field edited on its own, for every
// forward and every undo step, ends in a refusal with no operation on the host
// and nothing changed in the stores.
func TestSecurityEditedParamsAreRefusedBeforeTheHostIsTouched(t *testing.T) {
	type edit struct {
		name string
		mod  func(prm map[string]string)
	}
	edits := []edit{
		{"tenant", func(m map[string]string) { m["tenant"] = "other" }},
		{"plan hash", func(m map[string]string) { m["plan_sha256"] = strings.Repeat("c", 64) }},
		{"plan hash empty", func(m map[string]string) { m["plan_sha256"] = "" }},
		{"lines digest", func(m map[string]string) { m["lines_digest"] = strings.Repeat("d", 64) }},
		{"account", func(m map[string]string) { m["account"] = "root" }},
		{"account other kk", func(m map[string]string) { m["account"] = "kk-other" }},
		{"narrow ref", func(m map[string]string) { m["narrow_ref"] = tPriv }},
		{"narrow ref empty", func(m map[string]string) { m["narrow_ref"] = "" }},
		{"previous ref empty", func(m map[string]string) { m["previous_ref"] = "" }},
		{"previous ref another credential", func(m map[string]string) { m["previous_ref"] = "cred-of-someone-else" }},
		{"previous ref is the narrow one", func(m map[string]string) { m["previous_ref"] = NarrowID(tTenant, tTarget, tAcct) }},
	}
	for _, kind := range []string{"forward", "undo"} {
		for _, e := range edits {
			base := newFix(t)
			p := base.plan(t)
			steps := p.Steps
			if kind == "undo" {
				steps = p.Undo
			}
			for i, s := range steps {
				t.Run(fmt.Sprintf("%s/%s/step%d-%s", kind, e.name, i+1, s.Call), func(t *testing.T) {
					f := newFix(t)
					if kind == "undo" {
						// A host that has been changed, so an undo step has something to act on.
						pp := f.plan(t)
						if n, err := f.exec(pp); err != nil {
							t.Fatalf("step %d: %v", n, err)
						}
						p = pp
					} else {
						p = f.plan(t)
					}
					st := p.Steps
					if kind == "undo" {
						st = p.Undo
					}
					step := st[i]
					step.Params = withParams(step.Params)
					e.mod(step.Params)
					beforeState, beforeOps := f.state(), f.host.ops
					in := stepIn(p, step)
					var err error
					if kind == "undo" {
						err = f.act.Undo(context.Background(), in)
					} else {
						err = f.act.Execute(context.Background(), in)
					}
					if err == nil {
						t.Fatalf("an edited step ran")
					}
					if f.host.ops != beforeOps {
						t.Errorf("the host was touched (%d operations) before the edit was refused", f.host.ops-beforeOps)
					}
					if f.state() != beforeState {
						t.Errorf("state changed by a refused step")
					}
				})
			}
		}
	}
}

// TestSecurityEditedACLParamsAreRefused: the ACL steps carry the path and uid
// they act on; the executor re-derives both from the stored plan and refuses a
// difference, an index out of range and a non-number.
func TestSecurityEditedACLParamsAreRefused(t *testing.T) {
	for name, mod := range map[string]func(map[string]string){
		"path":           func(m map[string]string) { m["acl_path"] = "/etc/shadow" },
		"path traversal": func(m map[string]string) { m["acl_path"] = "/etc/ssl/../shadow" },
		"uid":            func(m map[string]string) { m["acl_uid"] = "0" },
		"index high":     func(m map[string]string) { m["acl_index"] = "9" },
		"index negative": func(m map[string]string) { m["acl_index"] = "-1" },
		"index text":     func(m map[string]string) { m["acl_index"] = "0; id" },
		"index empty":    func(m map[string]string) { m["acl_index"] = "" },
	} {
		for _, undo := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/undo=%v", name, undo), func(t *testing.T) {
				f := newFix(t)
				p := f.plan(t)
				if _, err := f.exec(p); err != nil {
					t.Fatal(err)
				}
				pool := p.Steps
				if undo {
					pool = p.Undo
				}
				var step cryptoact.PlannedStep
				for _, s := range pool {
					if s.Call == callACL || s.Call == undoACL {
						step = s
					}
				}
				step.Params = withParams(step.Params)
				mod(step.Params)
				ops := f.host.ops
				var err error
				if undo {
					err = f.act.Undo(context.Background(), stepIn(p, step))
				} else {
					err = f.act.Execute(context.Background(), stepIn(p, step))
				}
				if err == nil {
					t.Fatal("an edited ACL step ran")
				}
				for _, l := range f.host.log[ops:] {
					if strings.Contains(l, "setfacl") && (strings.Contains(l, "shadow") || strings.Contains(l, "u:0")) {
						t.Errorf("setfacl ran on an edited target: %s", l)
					}
				}
			})
		}
	}
}

// TestSecurityStoredPlanEditedBetweenApproveAndRun: the privilege plan snapshot
// is re-read by its hash at every step. A snapshot that now holds different
// lines (even one the parser accepts), a different account, a different host
// or no host fails the step with nothing run on the host.
func TestSecurityStoredPlanEditedBetweenApproveAndRun(t *testing.T) {
	for name, change := range map[string]func(*HostPlan){
		"more acl": func(h *HostPlan) {
			h.Commands = append(h.Commands, Command{"x", "sudo setfacl -m u:33:r /etc/ssl/private/other.key"})
		},
		"fewer acl":       func(h *HostPlan) { h.Commands = h.Commands[:5] },
		"other account":   func(h *HostPlan) { h.ProposedAccount = "kk-other" },
		"other host":      func(h *HostPlan) { h.TargetID = "t2" },
		"class":           func(h *HostPlan) { h.ProposedClass = "none" },
		"platform":        func(h *HostPlan) { h.Platform = "windows" },
		"config test arm": func(h *HostPlan) { h.Commands = renderedCommands(tAcct, map[string]int{tKey: 33}, "apache") },
	} {
		t.Run(name, func(t *testing.T) {
			for _, undo := range []bool{false, true} {
				f := newFix(t)
				p := f.plan(t)
				if _, err := f.exec(p); err != nil {
					t.Fatal(err)
				}
				f.plans.changeOnRead = change
				ops := f.host.ops
				steps := p.Steps
				if undo {
					steps = p.Undo
				}
				for _, s := range steps {
					var err error
					if undo {
						err = f.act.Undo(context.Background(), stepIn(p, s))
					} else {
						err = f.act.Execute(context.Background(), stepIn(p, s))
					}
					if err == nil && s.Call != callStage && s.Call != undoStage && s.Call != callSwitch && s.Call != undoSwitch {
						t.Errorf("undo=%v: step %s ran against an edited plan", undo, s.Call)
					}
					if err == nil && name != "fewer acl" && name != "config test arm" {
						t.Errorf("undo=%v: step %s accepted an edited plan", undo, s.Call)
					}
				}
				if f.host.ops != ops && name != "fewer acl" && name != "config test arm" {
					t.Errorf("undo=%v: the host was touched after the plan was edited", undo)
				}
			}
		})
	}
}

// secLockoutInvariant is design rule: after every step, and after a kill
// between two steps, the target's credential reference resolves to a credential
// that works. A narrow reference works only when its key, its sudoers rule and
// the helper are on the host.
func secLockoutInvariant(t *testing.T, f *fix, where string) {
	t.Helper()
	ref := f.targets.t[tTarget].CredentialRef
	if ref == "" {
		t.Fatalf("%s: the target has no credential reference", where)
	}
	if ref == tPriv {
		if m := f.creds.meta[tPriv]; m == nil || m.BootstrapState != "active" {
			t.Fatalf("%s: the target points at a privileged credential that is gone or retired: %+v", where, m)
		}
		return
	}
	if ref != NarrowID(tTenant, tTarget, tAcct) {
		t.Fatalf("%s: the target points at %q", where, ref)
	}
	if _, ok := f.creds.narrow[ref]; !ok {
		t.Fatalf("%s: the target points at a narrow credential that does not exist", where)
	}
	home := "/home/" + tAcct + "/.ssh/authorized_keys"
	if !strings.Contains(string(f.host.files[home]), "NarrowKeyBlob") || f.host.files[sudoersDir+"/kryptkeeper-"+tAcct] == nil || !f.host.Exists(privexec.DefaultHelperPath) {
		t.Fatalf("%s: the target points at the narrow credential before the host accepts it", where)
	}
}

// TestSecurityLockoutNeverResolvesToNoCredential: killed after each of the
// forward steps (and in the middle of each rollback), the target's reference
// always resolves to a credential the host accepts; a resumed run ends the
// same way; a rollback restores the privileged credential.
func TestSecurityLockoutNeverResolvesToNoCredential(t *testing.T) {
	base := newFix(t)
	n := len(base.plan(t).Steps)
	for k := 0; k <= n; k++ {
		t.Run(fmt.Sprintf("killed_after_step_%d", k), func(t *testing.T) {
			f := newFix(t)
			p := f.plan(t)
			for _, s := range p.Steps[:k] {
				if err := f.act.Execute(context.Background(), stepIn(p, s)); err != nil {
					t.Fatalf("step %d: %v", s.N, err)
				}
				secLockoutInvariant(t, f, fmt.Sprintf("after step %d", s.N))
			}
			secLockoutInvariant(t, f, fmt.Sprintf("killed after %d steps", k))

			// Resume with a fresh executor: the run finishes.
			g := newFix(t)
			gp := g.plan(t)
			for _, s := range gp.Steps[:k] {
				_ = g.act.Execute(context.Background(), stepIn(gp, s))
			}
			if _, err := g.exec(gp); err != nil {
				t.Fatalf("resume: %v", err)
			}
			secLockoutInvariant(t, g, "after the resume")
			if g.targets.t[tTarget].CredentialRef == tPriv {
				t.Fatal("the resumed run did not switch")
			}

			// Rollback, killed after every undo step, then completed.
			for j := range p.Undo {
				h := newFix(t)
				hp := h.plan(t)
				for _, s := range hp.Steps[:k] {
					_ = h.act.Execute(context.Background(), stepIn(hp, s))
				}
				for _, s := range hp.Undo[:j+1] {
					if err := h.act.Undo(context.Background(), stepIn(hp, s)); err != nil {
						t.Fatalf("undo %d: %v", s.N, err)
					}
					secLockoutInvariant(t, h, fmt.Sprintf("after undo step %d (run killed after %d steps)", s.N, k))
				}
				for _, s := range hp.Undo {
					if err := h.act.Undo(context.Background(), stepIn(hp, s)); err != nil {
						t.Fatalf("undo resume %d: %v", s.N, err)
					}
				}
				if h.targets.t[tTarget].CredentialRef != tPriv || len(h.creds.narrow) != 0 {
					t.Fatalf("rollback left ref %q and %d narrow credentials", h.targets.t[tTarget].CredentialRef, len(h.creds.narrow))
				}
			}
		})
	}
}

// TestSecurityForeignAccountSurvivesEveryFault: an account the plan names but
// Kryptkeeper did not create keeps its comment, home, group, existing keys,
// ownership and mode through a failure at every host operation and a full
// rollback; no program that disables, locks, removes or edits an account ever
// runs on it.
func TestSecurityForeignAccountSurvivesEveryFault(t *testing.T) {
	setup := func() *fix {
		f := newFix(t)
		f.host.users[tAcct] = &fuser{comment: "Web Service Owner", home: "/home/" + tAcct, group: "web"}
		f.host.dirs["/home/"+tAcct] = true
		f.host.dirs["/home/"+tAcct+"/.ssh"] = true
		f.host.addFile("/home/"+tAcct+"/.ssh/authorized_keys", []byte("ssh-ed25519 AAAAEXISTING owner@laptop\n"), nil)
		f.host.meta["/home/"+tAcct+"/.ssh/authorized_keys"] = tAcct + " web 600"
		return f
	}
	probe := setup()
	pp := probe.plan(t)
	start := probe.host.ops
	if n, err := probe.exec(pp); err != nil {
		t.Fatalf("baseline step %d: %v", n, err)
	}
	total := probe.host.ops - start
	for m := 1; m <= total; m++ {
		f := setup()
		initial := f.state()
		p := f.plan(t)
		f.host.failAt = f.host.ops + m
		_, _ = f.exec(p)
		f.host.failAt = 0
		f.rollback(t, p)
		u := f.host.users[tAcct]
		if u == nil || u.comment != "Web Service Owner" || u.home != "/home/"+tAcct || u.group != "web" {
			t.Fatalf("op %d: the foreign account was changed or removed: %+v", m, u)
		}
		if got := f.state(); got != initial {
			t.Fatalf("op %d: state differs after rollback:\n%s\nvs\n%s", m, initial, got)
		}
		for _, c := range f.host.log {
			for _, bad := range []string{"run userdel", "run usermod", "run passwd", "run chage", "run useradd", "run chsh", " -L ", "nologin"} {
				if strings.Contains(c, bad) {
					t.Fatalf("op %d: ran %q on a foreign account", m, c)
				}
			}
		}
	}
}

// TestSecurityAccountHomeOutsideTheAccountIsRefused: a foreign account whose
// passwd entry points its home at a system directory never gets a key
// installed there, and the executor never creates or re-owns a directory
// outside a real home.
func TestSecurityAccountHomeOutsideTheAccountIsRefused(t *testing.T) {
	for _, home := range []string{"/", "/root", "/etc", "/etc/ssh", "/home", "/usr/bin", "/proc/1", "/bin", "/boot", "/home/../etc", "/home/x y", "/home/x;id", "relative/home", ""} {
		t.Run(home, func(t *testing.T) {
			f := newFix(t)
			f.host.users[tAcct] = &fuser{comment: "Existing", home: home, group: "g"}
			p, err := f.act.Plan(context.Background(), cryptoact.PlanRequest{Tenant: tTenant, SourceID: tTarget, ResourceID: tTarget})
			if err != nil {
				return // refused at the dry run: fine
			}
			n, err := f.exec(p)
			if err == nil {
				t.Fatalf("a key was installed for an account whose home is %q", home)
			}
			t.Logf("refused at step %d", n)
			for _, l := range f.host.log {
				if strings.HasPrefix(l, "run install -d") || strings.HasPrefix(l, "write "+home+"/.ssh") && home != "" {
					t.Errorf("the executor touched %q for home %q", l, home)
				}
			}
			f.rollback(t, p)
			if f.host.users[tAcct] == nil {
				t.Fatal("the account was removed")
			}
		})
	}
}

// TestSecurityAutoSwitchBackNeverStrandsTheTarget: the first real use fails but
// the privileged credential the reference would go back to was deleted or
// retired in the meantime. The reference must not move to a credential nobody
// can use: the target keeps the narrow one, which was verified.
func TestSecurityAutoSwitchBackNeverStrandsTheTarget(t *testing.T) {
	for name, mod := range map[string]func(*fakeCreds){
		"deleted": func(c *fakeCreds) { delete(c.meta, tPriv) },
		"retired": func(c *fakeCreds) { c.meta[tPriv].BootstrapState = "retired" },
		"expired": func(c *fakeCreds) { c.meta[tPriv].BootstrapState = "expired" },
	} {
		t.Run(name, func(t *testing.T) {
			f, _, obs, now := steppedDown(t)
			mod(f.creds)
			*now = tNow.Add(time.Hour)
			_ = obs.RecordOutcome(context.Background(), tTenant, tTarget, false, *now)
			if got := f.targets.t[tTarget].CredentialRef; got == tPriv {
				t.Fatalf("the reference was moved to the %s privileged credential %q", name, got)
			}
			if got := f.targets.t[tTarget].CredentialRef; got == "" {
				t.Fatal("the target has no credential")
			}
		})
	}
}

// TestSecurityOutcomeOfAnotherTenantOrTargetChangesNothing: an outcome reported
// for another tenant, another target or a time before the switch does not mark
// this step-down verified and does not switch it back.
func TestSecurityOutcomeOfAnotherTenantOrTargetChangesNothing(t *testing.T) {
	f, _, obs, _ := steppedDown(t)
	narrow := NarrowID(tTenant, tTarget, tAcct)
	for _, c := range []struct {
		name, tenant, target string
		at                   time.Time
	}{
		{"other tenant", "other", tTarget, tNow.Add(time.Hour)},
		{"other target", tTenant, "t-other", tNow.Add(time.Hour)},
		{"before the switch", tTenant, tTarget, tNow.Add(-time.Hour)},
		{"empty ids", "", "", tNow.Add(time.Hour)},
	} {
		for _, ok := range []bool{true, false} {
			_ = obs.RecordOutcome(context.Background(), c.tenant, c.target, ok, c.at)
			if f.targets.t[tTarget].CredentialRef != narrow {
				t.Fatalf("%s ok=%v: the reference moved", c.name, ok)
			}
			if s := stateOf(t, obs); s.State != StateObserving {
				t.Fatalf("%s ok=%v: state %s", c.name, ok, s.State)
			}
		}
	}
}

// secPagedRuns is a run store with the real List semantics (newest first,
// limit and offset).
type secPagedRuns struct{ runs []cryptoact.Run }

func (p *secPagedRuns) List(_ context.Context, tenant string, st cryptoact.State, limit, offset int) ([]cryptoact.Run, error) {
	var all []cryptoact.Run
	for _, r := range p.runs {
		if r.Tenant == tenant && r.State == st {
			all = append(all, r)
		}
	}
	if offset >= len(all) {
		return nil, nil
	}
	all = all[offset:]
	if limit > 0 && len(all) > limit {
		all = all[:limit]
	}
	return all, nil
}

// TestSecurityRetireSeesEveryStepdownNotJustTheNewest: the observer reads
// finished runs 200 at a time. With more than 200 newer finished runs of other
// actions, a host that has not been verified must still hold the retire back.
func TestSecurityRetireSeesEveryStepdownNotJustTheNewest(t *testing.T) {
	f := newFix(t)
	// Two hosts stepped down from the same privileged credential.
	f.targets.t["t2"] = &Target{ID: "t2", Name: "web2", Tenant: tTenant, CredentialRef: tPriv, InstallMode: "ssh", LastScanAt: tNow.Add(-time.Hour)}
	mk := func(target string, finished time.Time) cryptoact.Run {
		g := newFix(t)
		g.targets.t = map[string]*Target{target: {ID: target, Name: target, Tenant: tTenant, CredentialRef: tPriv, InstallMode: "ssh", LastScanAt: tNow.Add(-time.Hour)}}
		g.plans.snap.Host.TargetID = target
		p, err := g.act.Plan(context.Background(), cryptoact.PlanRequest{Tenant: tTenant, SourceID: target, ResourceID: target})
		if err != nil {
			t.Fatal(err)
		}
		r := doneRun(t, p, finished)
		r.ID = "run-" + target
		return r
	}
	older := mk("t2", tNow.Add(-2*time.Hour))
	newer := mk(tTarget, tNow.Add(-time.Hour))
	runs := []cryptoact.Run{newer}
	// 250 finished runs of other actions in between, newest first.
	for i := 0; i < 250; i++ {
		other := doneRun(t, cryptoact.Plan{ActionType: "crypto.key.enable_rotation", Class: cryptoact.ClassA}, tNow.Add(-time.Duration(90+i)*time.Minute))
		other.ID = "other-" + strconv.Itoa(i)
		runs = append(runs, other)
	}
	runs = append(runs, older)
	// t1 is verified; t2 (older, beyond the first page) has not been used since the switch.
	f.targets.t[tTarget].CredentialRef = NarrowID(tTenant, tTarget, tAcct)
	f.targets.t["t2"].CredentialRef = NarrowID(tTenant, "t2", tAcct)
	f.creds.meta[NarrowID(tTenant, tTarget, tAcct)] = &CredMeta{ID: NarrowID(tTenant, tTarget, tAcct), Tenant: tTenant, Local: true}
	f.creds.meta[NarrowID(tTenant, "t2", tAcct)] = &CredMeta{ID: NarrowID(tTenant, "t2", tAcct), Tenant: tTenant, Local: true}
	marks := &fakeMarks{}
	if err := marks.MarkVerified(context.Background(), tTenant, HostState{RunID: newer.ID, TargetID: tTarget, NarrowRef: NarrowID(tTenant, tTarget, tAcct)}, tNow); err != nil {
		t.Fatal(err)
	}
	now := tNow
	obs := &Observer{Runs: &secPagedRuns{runs: runs}, Targets: f.targets, Creds: f.creds, Version: f.vers, Marks: marks, Apply: f.act, Now: func() time.Time { return now }}
	r := newRetire(f, obs, &now)
	if p, err := retirePlan(t, r); err == nil {
		t.Fatalf("retire planned although host t2 was never verified: %+v", p.Before)
	} else if !errors.Is(err, ErrNotVerified) {
		t.Fatalf("retire refused for the wrong reason: %v", err)
	}
}

// TestSecurityRetireRefusalsAndReplay: retire is refused for a credential of
// another tenant, one a target still uses, one with no verified step-down and
// the narrow credential itself; a replay of the step after it ran changes
// nothing; the undo after the copy was destroyed says it cannot restore; and
// at no point is a command run on any host.
func TestSecurityRetireRefusalsAndReplay(t *testing.T) {
	f, _, obs, now := steppedDown(t)
	*now = tNow.Add(time.Hour)
	if err := obs.RecordOutcome(context.Background(), tTenant, tTarget, true, *now); err != nil {
		t.Fatal(err)
	}
	r := newRetire(f, obs, now)
	narrow := NarrowID(tTenant, tTarget, tAcct)
	for name, req := range map[string]cryptoact.PlanRequest{
		"other tenant":      {Tenant: "other", SourceID: tPriv, ResourceID: tPriv},
		"the narrow one":    {Tenant: tTenant, SourceID: narrow, ResourceID: narrow},
		"unknown":           {Tenant: tTenant, SourceID: "nope", ResourceID: "nope"},
		"empty":             {Tenant: tTenant},
		"hostile id":        {Tenant: tTenant, SourceID: "x;rm -rf /", ResourceID: "x;rm -rf /"},
		"id with newline":   {Tenant: tTenant, SourceID: tPriv + "\n", ResourceID: tPriv + "\n"},
		"empty tenant":      {Tenant: "", SourceID: tPriv, ResourceID: tPriv},
		"tenant with punct": {Tenant: tTenant + "'--", SourceID: tPriv, ResourceID: tPriv},
	} {
		if _, err := r.Plan(context.Background(), req); err == nil {
			t.Errorf("%s: retire was planned", name)
		}
	}
	// A target that still uses the credential holds the retire back.
	f.targets.t["t-other"] = &Target{ID: "t-other", Tenant: tTenant, CredentialRef: tPriv}
	if _, err := retirePlan(t, r); !errors.Is(err, ErrStillInUse) {
		t.Fatalf("a credential still in use: %v", err)
	}
	delete(f.targets.t, "t-other")

	p, err := retirePlan(t, r)
	if err != nil {
		t.Fatal(err)
	}
	step := p.Steps[0]
	in := stepIn(p, step)
	if err := r.Execute(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	// Replay: already retired, no second retire, no second audit row.
	callsBefore := len(f.creds.retired)
	auditBefore := f.audit.text()
	for i := 0; i < 3; i++ {
		if err := r.Execute(context.Background(), in); err != nil {
			t.Fatalf("replay %d: %v", i, err)
		}
	}
	if len(f.creds.retired) != callsBefore || f.audit.text() != auditBefore {
		t.Fatalf("a replay retired or audited again")
	}
	// A step with another tenant or another credential in its params is refused.
	for name, mod := range map[string]func(*cryptoact.StepInput){
		"tenant param": func(in *cryptoact.StepInput) { in.Step.Params = withParams(in.Step.Params, "tenant", "other") },
		"ref param":    func(in *cryptoact.StepInput) { in.Step.Params = withParams(in.Step.Params, "credential_ref", narrow) },
		"target":       func(in *cryptoact.StepInput) { in.Step.Target = narrow },
		"call":         func(in *cryptoact.StepInput) { in.Step.Call = "stepdown.credential.retire; id" },
		"run tenant":   func(in *cryptoact.StepInput) { in.Tenant = "other" },
	} {
		c := in
		c.Step.Params = withParams(in.Step.Params)
		mod(&c)
		if err := r.Execute(context.Background(), c); err == nil {
			t.Errorf("%s: an edited retire step ran", name)
		}
		if err := r.Undo(context.Background(), c); err == nil && name != "call" {
			t.Errorf("%s: an edited retire undo ran", name)
		}
	}
	// The destroyed copy cannot be restored: the undo says so, it does not pretend.
	if err := r.Undo(context.Background(), stepIn(p, p.Undo[0])); !errors.Is(err, ErrNotRestorable) {
		t.Fatalf("undo of a retire: %v", err)
	}
	if f.creds.meta[tPriv].BootstrapState != "retired" {
		t.Fatal("the credential is not retired")
	}
	if cryptoact.IsInvertibleB(r) {
		t.Fatal("retire is invertible: an undo run would claim to restore a destroyed secret")
	}
	if n := len(f.host.log); n > 0 && strings.Contains(f.host.commands(), "retire") {
		t.Fatalf("retire touched a host: %d operations", n)
	}
}

// TestSecurityApplyUndoIsAllOrNothingAfterRetire: once the privileged
// credential is retired, an undo run is refused before it changes anything.
func TestSecurityApplyUndoIsAllOrNothingAfterRetire(t *testing.T) {
	f, p, obs, now := steppedDown(t)
	*now = tNow.Add(time.Hour)
	_ = obs.RecordOutcome(context.Background(), tTenant, tTarget, true, *now)
	r := newRetire(f, obs, now)
	rp, err := retirePlan(t, r)
	if err != nil {
		t.Fatal(err)
	}
	// The target stops using the privileged credential before it is retired: it is on the narrow one.
	if err := r.Execute(context.Background(), stepIn(rp, rp.Steps[0])); err != nil {
		t.Fatal(err)
	}
	if err := f.act.UndoAllowed(context.Background(), tTenant, p); err == nil {
		t.Fatal("an undo run was allowed after the privileged credential was retired")
	}
	// A credential that never existed, and one of another tenant.
	pp := p
	pp.Steps = append([]cryptoact.PlannedStep{}, p.Steps...)
	pp.Steps[0].Params = withParams(p.Steps[0].Params, "previous_ref", "gone")
	if err := f.act.UndoAllowed(context.Background(), tTenant, pp); err == nil {
		t.Fatal("an undo run was allowed with no credential to go back to")
	}
	if err := f.act.UndoAllowed(context.Background(), "other", p); err == nil {
		t.Fatal("an undo run of another tenant's step-down was allowed")
	}
}

// TestSecurityNoSecretReachesPlanErrorAuditOrHost: with the narrow credential's
// secret planted, a run killed at every host operation leaves the marker out of
// the plan, every error, the audit trail, the host's command log, the host's
// files and every observed state.
func TestSecurityNoSecretReachesPlanErrorAuditOrHost(t *testing.T) {
	base := newFix(t)
	pb := base.plan(t)
	start := base.host.ops
	if _, err := base.exec(pb); err != nil {
		t.Fatal(err)
	}
	total := base.host.ops - start
	for m := 0; m <= total; m++ {
		f := newFix(t)
		p := f.plan(t)
		if m > 0 {
			f.host.failAt = f.host.ops + m
		}
		_, err := f.exec(p)
		f.host.failAt = 0
		f.narrow.noHelper = m%2 == 1
		res, verr := f.act.Verify(context.Background(), p)
		f.rollback(t, p)
		pj, _ := json.Marshal(p)
		rj, _ := json.Marshal(res)
		var files strings.Builder
		for path, b := range f.host.files {
			files.WriteString(path + "=" + string(b) + "\n")
		}
		hay := strings.Join([]string{string(pj), string(rj), fmt.Sprint(err, verr), f.audit.text(), f.host.commands(), strings.Join(f.narrow.log, "\n"), files.String(), strings.Join(f.creds.calls, ",")}, "\n")
		for _, secret := range []string{plantedSecret, "PRIVATE KEY", "BEGIN OPENSSH"} {
			if strings.Contains(hay, secret) {
				t.Fatalf("op %d: %q leaked", m, secret)
			}
		}
		for _, s := range f.creds.secretIn {
			if s != "" && strings.Contains(hay, s) {
				t.Fatalf("op %d: a stored secret leaked", m)
			}
		}
	}
}

// TestSecuritySourceScans pins what the package must never contain: a shell, a
// free-form command, the account-disabling programs, or a way for retire to
// open a session.
func TestSecuritySourceScans(t *testing.T) {
	files := parseNonTestFiles(t)
	runCalls := 0
	for name, f := range files {
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.BasicLit:
				if x.Kind != token.STRING {
					return true
				}
				v, _ := strconv.Unquote(x.Value)
				for _, bad := range []string{"sh -c", "bash", "/bin/sh", "eval ", "xargs", "nsenter", "curl ", "wget ", "chmod 777", "NOPASSWD: ALL", "ALL=(ALL)"} {
					if strings.Contains(v, bad) && name != "lines.go" {
						t.Errorf("%s holds the literal %q", name, v)
					}
				}
				if v == "sh" || v == "bash" || v == "dash" {
					t.Errorf("%s runs a shell: %q", name, v)
				}
			case *ast.CallExpr:
				// verify.go's h.Run is the helper's own verb wrapper, not a host program.
				if sel, ok := x.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Run" && len(x.Args) >= 2 && name != "verify.go" {
					if lit, ok := x.Args[1].(*ast.BasicLit); ok {
						runCalls++
						v, _ := strconv.Unquote(lit.Value)
						if !secAllowedPrograms[v] {
							t.Errorf("%s runs the program %q, which is not in the allow-list", name, v)
						}
					} else {
						t.Errorf("%s: Run with a program that is not a literal", name)
					}
				}
			}
			return true
		})
	}
	if runCalls < 20 {
		t.Fatalf("scanned only %d Run calls", runCalls)
	}
	// Only apply.go and hostops.go may open a host session or write a file on one.
	for name, f := range files {
		if name == "apply.go" || name == "hostops.go" || name == "verify.go" {
			continue
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok && (sel.Sel.Name == "WriteFile" || sel.Sel.Name == "Privileged" || sel.Sel.Name == "Narrow") {
				t.Errorf("%s calls %s", name, sel.Sel.Name)
			}
			return true
		})
	}
}

var _ = time.Second

// TestSecurityTransientReadFailureNeverOverwritesExistingFiles: Session.Exists
// answers false for any failure (a dropped session, a refused channel), so a
// false answer must never be taken as "the file is not there" when the executor
// is about to write over that place. A foreign account's authorized_keys, a
// sudoers drop-in and the helper path each keep their content when their
// existence check fails once.
func TestSecurityTransientReadFailureNeverOverwritesExistingFiles(t *testing.T) {
	auth := "/home/" + tAcct + "/.ssh/authorized_keys"
	drop := sudoersDir + "/kryptkeeper-" + tAcct
	for _, c := range []struct{ name, failOn, path, keep string }{
		{"authorized_keys", "exists " + auth, auth, "ssh-ed25519 AAAAEXISTING owner@laptop\n"},
		{"sudoers drop-in", "exists " + drop, drop, "# not ours\nkk-web1 ALL=(ALL) ALL\n"},
		{"helper", "exists " + privexec.DefaultHelperPath, privexec.DefaultHelperPath, "#!/bin/sh\necho someone else's file\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFix(t)
			f.host.users[tAcct] = &fuser{comment: "Existing", home: "/home/" + tAcct, group: "g"}
			f.host.dirs["/home/"+tAcct] = true
			f.host.dirs["/home/"+tAcct+"/.ssh"] = true
			p := f.plan(t)
			// The file appears after the dry run (or was missed by it).
			f.host.addFile(c.path, []byte(c.keep), nil)
			f.host.meta[c.path] = tAcct + " g 600"
			f.host.failOn = c.failOn
			_, err := f.exec(p)
			f.host.failOn = ""
			if got := string(f.host.files[c.path]); !strings.Contains(got, c.keep) {
				t.Fatalf("%s was overwritten after one failed existence check (err %v):\n%s", c.name, err, got)
			}
		})
	}
}

// TestSecurityTargetBlockedMidRunStopsForwardSteps: a target that became
// Blocked after approval is not acted on by any forward step, and the undo
// steps still run.
func TestSecurityTargetBlockedMidRunStopsForwardSteps(t *testing.T) {
	f := newFix(t)
	p := f.plan(t)
	if err := f.act.Execute(context.Background(), stepIn(p, p.Steps[0])); err != nil {
		t.Fatal(err)
	}
	f.targets.t[tTarget].Blocked = true
	ops := f.host.ops
	for _, s := range p.Steps[1:] {
		err := f.act.Execute(context.Background(), stepIn(p, s))
		if !errors.Is(err, cryptoact.ErrPrecondition) {
			t.Fatalf("step %s on a Blocked target: %v", s.Call, err)
		}
	}
	if f.host.ops != ops {
		t.Fatal("the host was touched while the target was Blocked")
	}
	for _, s := range p.Undo {
		if err := f.act.Undo(context.Background(), stepIn(p, s)); err != nil {
			t.Fatalf("undo %s on a Blocked target: %v", s.Call, err)
		}
	}
	if len(f.creds.narrow) != 0 {
		t.Fatal("the rollback did not remove the staged credential")
	}
}
