// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package stepdown

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"

	"kryptkeeper/internal/privexec"
)

var (
	// userRE is the only account name a plan may name: the form the plan
	// calculator renders (kk-<host>). A plan that names root, a service account
	// or a person is refused, so step-down never installs a key for, or grants a
	// sudoers rule to, an account that was not made for it.
	userRE = regexp.MustCompile(`^kk-[a-z0-9][a-z0-9_-]{0,28}$`)
	pathRE = regexp.MustCompile(`^/[A-Za-z0-9._/+@-]*$`)
	aclRE  = regexp.MustCompile(`^sudo setfacl -m u:([0-9]{1,10}):r (/[A-Za-z0-9._/+@-]*)$`)
	// configTestRE is the helper's config-test line; the arm names are the
	// helper's own (privexec.HelperScript).
	configTestRE = regexp.MustCompile(`^sudo ` + regexp.QuoteMeta(privexec.DefaultHelperPath) + ` config-test (nginx|apache|haproxy|tomcat)$`)
	reloadRE     = regexp.MustCompile(`^sudo ` + regexp.QuoteMeta(privexec.DefaultHelperPath) + ` reload (nginx|apache2|haproxy|tomcat)$`)
)

// ACL is one POSIX ACL grant: user UID may read Path.
type ACL struct {
	UID  int
	Path string
}

// Lines is what the executor will do, parsed from the plan's own lines.
type Lines struct {
	Account string
	// SudoersText is the helper-mode drop-in, equal to the plan's text.
	SudoersText string
	SudoersFile string
	ACLs        []ACL
	// ConfigTest is the helper arm to run in verify ("" when the plan has none).
	ConfigTest string
	// Digest binds the parsed lines: it is placed in the action plan, so an
	// approver approves these exact lines.
	Digest string
	Items  []string
}

// ParseHost turns a plan host entry into Lines. A line is accepted only in the
// exact form ComputePrivilegePlan renders; anything else, and any line that
// changes ownership, is refused rather than interpreted.
func ParseHost(h HostPlan) (Lines, error) {
	if h.Platform != linuxPlatform {
		return Lines{}, fmt.Errorf("%w: only Linux hosts", ErrNotSupported)
	}
	if h.ProposedClass != classHelper {
		return Lines{}, fmt.Errorf("%w: the plan proposes class %q, step-down applies helper mode", ErrNotSupported, h.ProposedClass)
	}
	if !userRE.MatchString(h.ProposedAccount) {
		return Lines{}, fmt.Errorf("%w: the proposed account name is not usable", ErrNotSupported)
	}
	user := h.ProposedAccount
	sudoers, err := privexec.Sudoers(user, privexec.ModeHelper, "", nil)
	if err != nil {
		return Lines{}, fmt.Errorf("%w: sudoers text: %v", ErrNotSupported, err)
	}
	file := sudoersDir + "/kryptkeeper-" + user
	hashLine := fmt.Sprintf("sha256sum %s   # must print %s", privexec.DefaultHelperPath, privexec.HelperSHA256())
	lockLine := fmt.Sprintf("sudo chmod 0440 %s && sudo visudo -cf %s", file, file)
	helperLine := fmt.Sprintf("sudo install -m 0755 -o root -g root kryptkeeper-helper %s", privexec.DefaultHelperPath)

	l := Lines{Account: user, SudoersText: sudoers, SudoersFile: file}
	var sawAccount, sawHelper, sawHash, sawSudoers, sawLock bool
	seen := map[ACL]bool{}
	for _, c := range h.Commands {
		t := strings.TrimSpace(c.Text)
		if strings.Contains(strings.ToLower(c.Text), "chown") || strings.Contains(c.Text, "chgrp") {
			return Lines{}, ErrChown
		}
		switch {
		case t == "sudo useradd -m "+user:
			sawAccount = true
		case t == helperLine:
			sawHelper = true
		case t == hashLine:
			sawHash = true
		case c.Purpose == "Sudoers drop-in, saved as "+file && c.Text == sudoers:
			sawSudoers = true
		case t == lockLine:
			sawLock = true
		case configTestRE.MatchString(t):
			l.ConfigTest = configTestRE.FindStringSubmatch(t)[1]
		case reloadRE.MatchString(t):
			// A listed capability of the helper; step-down never reloads.
		case aclRE.MatchString(t):
			m := aclRE.FindStringSubmatch(t)
			uid, err := strconv.Atoi(m[1])
			if err != nil || uid <= 0 || !pathRE.MatchString(m[2]) || strings.Contains(m[2], "..") || path.Clean(m[2]) != m[2] || sensitivePath(m[2]) {
				return Lines{}, fmt.Errorf("%w: an ACL line is not usable", ErrUnsupportedLine)
			}
			a := ACL{UID: uid, Path: m[2]}
			if !seen[a] {
				seen[a] = true
				l.ACLs = append(l.ACLs, a)
			}
		default:
			return Lines{}, fmt.Errorf("%w: %q", ErrUnsupportedLine, c.Purpose)
		}
	}
	if !(sawAccount && sawHelper && sawHash && sawSudoers && sawLock) {
		return Lines{}, fmt.Errorf("%w: the plan lacks the account, helper or sudoers lines", ErrNotSupported)
	}
	if len(l.ACLs) > maxACLs {
		return Lines{}, fmt.Errorf("%w: more than %d ACL lines; apply the rest by hand", ErrNotSupported, maxACLs)
	}
	for _, p := range h.ItemPaths {
		if pathRE.MatchString(p) && !strings.Contains(p, "..") && len(l.Items) < maxScanItems {
			l.Items = append(l.Items, p)
		}
	}
	l.Digest = digest(l)
	return l, nil
}

// sensitivePaths are the places an ACL grant never reaches, whatever a plan
// line says: authentication databases, sudo's configuration, SSH keys and
// host keys, root's home and the kernel's views of other processes. The
// calculator only renders grants for the service's own certificate and key
// files; a line for one of these is a hostile or broken plan.
var sensitivePaths = []string{"/etc/shadow", "/etc/gshadow", "/etc/passwd", "/etc/group", "/etc/sudoers", "/etc/security", "/etc/pam.d",
	"/etc/ssh", "/root", "/proc", "/sys", "/dev", "/boot"}

func sensitivePath(p string) bool {
	for _, s := range sensitivePaths {
		// "-" and "~" name the backup copies (/etc/shadow-, /etc/passwd~) that hold the same secrets.
		if p == s || strings.HasPrefix(p, s+"/") || strings.HasPrefix(p, s+".") || strings.HasPrefix(p, s+"-") || strings.HasPrefix(p, s+"~") {
			return true
		}
	}
	for _, part := range strings.Split(p, "/") {
		if part == ".ssh" || part == "authorized_keys" || part == ".gnupg" {
			return true
		}
	}
	return false
}

func digest(l Lines) string {
	var b strings.Builder
	b.WriteString(l.Account + "\n" + l.SudoersFile + "\n" + l.ConfigTest + "\n")
	for _, a := range l.ACLs {
		fmt.Fprintf(&b, "%d %s\n", a.UID, a.Path)
	}
	sum := sha256.Sum256([]byte(b.String() + l.SudoersText))
	return hex.EncodeToString(sum[:])
}

// NarrowID is the credential row id of the narrow account of one target.
func NarrowID(tenant, targetID, account string) string {
	sum := sha256.Sum256([]byte(tenant + "\x00" + targetID + "\x00" + account))
	return narrowIDPrefix + hex.EncodeToString(sum[:])[:narrowRefLength]
}
