// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package stepdown

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"

	"kryptkeeper/internal/cryptoact"
	"kryptkeeper/internal/privexec"
)

// The host operations the steps are made of. Each takes one privileged
// Session, runs fixed program names with arguments that are values (never a
// shell string), and is safe to run again.

type acct struct {
	user    string
	exists  bool
	comment string
	home    string
	group   string // primary group name
}

func lookupAccount(ctx context.Context, s Session, user string) (acct, error) {
	out, err := s.Run(ctx, "getent", "passwd", user)
	if err != nil {
		// getent exits 2 for a name that does not exist; any other failure is
		// indistinguishable here, so confirm with id before calling it absent.
		if _, ierr := s.Run(ctx, "id", "-u", user); ierr != nil {
			return acct{}, nil
		}
		return acct{}, fmt.Errorf("read account: %w", err)
	}
	f := strings.Split(strings.TrimSpace(string(out)), ":")
	if len(f) < 6 || f[0] != user {
		return acct{}, fmt.Errorf("read account: unexpected passwd entry")
	}
	a := acct{user: user, exists: true, comment: f[4], home: f[5]}
	// The primary group need not be named like the user; ask for it.
	g, err := s.Run(ctx, "id", "-gn", user)
	if err != nil || !groupRE.MatchString(strings.TrimSpace(string(g))) {
		return acct{}, fmt.Errorf("read account: no primary group")
	}
	a.group = strings.TrimSpace(string(g))
	return a, nil
}

var groupRE = regexp.MustCompile(`^[a-z_][a-z0-9_-]*$`)

// statMeta reads a file's owner, group and mode. A session that has the
// capability (privexec's elevated executors) uses it; any other root session
// asks stat.
func statMeta(ctx context.Context, s Session, p string) (privexec.FileMeta, error) {
	if st, ok := s.(privexec.Statter); ok {
		return st.StatMeta(ctx, p)
	}
	out, err := s.Run(ctx, "stat", "-c", "%U %G %a", p)
	if err != nil {
		return privexec.FileMeta{}, fmt.Errorf("stat: %w", err)
	}
	f := strings.Fields(string(out))
	if len(f) != 3 || !groupRE.MatchString(f[0]) || !groupRE.MatchString(f[1]) {
		return privexec.FileMeta{}, fmt.Errorf("stat: unexpected output")
	}
	m, err := strconv.ParseUint(f[2], 8, 32)
	if err != nil {
		return privexec.FileMeta{}, fmt.Errorf("stat: unexpected mode")
	}
	return privexec.FileMeta{Owner: f[0], Group: f[1], Mode: os.FileMode(m) & os.ModePerm}, nil
}

// writeOwned places content at p with the given owner, group and mode. sshd
// reads authorized_keys as the account, so a file this tool writes must stay
// owned by the account (or by whoever owned it).
func writeOwned(ctx context.Context, s Session, p string, content []byte, mode os.FileMode, owner, group string) error {
	if !groupRE.MatchString(owner) || !groupRE.MatchString(group) {
		return fmt.Errorf("unusable owner or group")
	}
	if w, ok := s.(privexec.OwnedWriter); ok {
		return w.WriteFileOwned(p, content, mode, owner, group)
	}
	tmp := p + ".kk-tmp"
	if err := s.WriteFile(tmp, content, 0o600); err != nil {
		return err
	}
	_, err := s.Run(ctx, "install", "-m", fmt.Sprintf("%#o", mode.Perm()), "-o", owner, "-g", group, tmp, p)
	// A staging file that cannot be removed is an error: the step is undone and
	// the undo tries again, so nothing is left behind unnoticed.
	if _, rerr := s.Run(ctx, "rm", "-f", tmp); err == nil {
		err = rerr
	}
	return err
}

func (a acct) ours() bool { return a.exists && a.comment == AccountMarker }

func requireRoot(ctx context.Context, s Session) error {
	out, err := s.Run(ctx, "id", "-u")
	if err != nil || strings.TrimSpace(string(out)) != "0" {
		return fmt.Errorf("%w: the privileged session is not root", ErrNotReady)
	}
	return nil
}

// helperState reports whether the helper exists and whether it is the pinned one.
func helperState(ctx context.Context, s Session) (present, pinned bool, err error) {
	if !s.Exists(privexec.DefaultHelperPath) {
		return false, false, nil
	}
	out, err := s.Run(ctx, "sha256sum", privexec.DefaultHelperPath)
	if err != nil {
		return true, false, fmt.Errorf("hash helper: %w", err)
	}
	f := strings.Fields(string(out))
	return true, len(f) > 0 && strings.EqualFold(f[0], privexec.HelperSHA256()), nil
}

// otherDropIns lists Kryptkeeper sudoers drop-ins besides the one for user.
func otherDropIns(ctx context.Context, s Session, user string) (int, error) {
	out, err := s.Run(ctx, "ls", "-1", sudoersDir)
	if err != nil {
		return 0, fmt.Errorf("list sudoers.d: %w", err)
	}
	n := 0
	for _, name := range strings.Fields(string(out)) {
		if strings.HasPrefix(name, "kryptkeeper-") && name != "kryptkeeper-"+user {
			n++
		}
	}
	return n, nil
}

// homeUsable says whether a passwd home is a real home directory the executor
// may create .ssh in: a clean absolute path at least two levels deep that is not
// inside a system directory. An account whose home is /, /root, /etc or the like
// is left alone: the executor never creates or re-owns a directory there.
func homeUsable(home string) bool {
	if !pathRE.MatchString(home) || strings.Contains(home, "..") || path.Clean(home) != home || strings.Count(home, "/") < 2 {
		return false
	}
	return !sensitivePath(home) && !systemDir(home)
}

func systemDir(p string) bool {
	for _, d := range []string{"/bin", "/sbin", "/usr", "/lib", "/lib64", "/etc", "/var/run", "/run", "/tmp"} {
		if p == d || strings.HasPrefix(p, d+"/") {
			return true
		}
	}
	return false
}

// confirmAbsent proves that a file is not there before the executor writes
// over its place. Session.Exists answers false for any failure (a dropped
// session, a MaxSessions refusal), so a false answer alone is not enough to
// replace a file that may hold someone's keys or rules: the directory listing
// must succeed and not name it.
func confirmAbsent(ctx context.Context, s Session, p string) error {
	out, err := s.Run(ctx, "ls", "-1A", path.Dir(p))
	if err != nil {
		return fmt.Errorf("%w: cannot confirm the file is absent", cryptoact.ErrPrecondition)
	}
	for _, name := range strings.Fields(string(out)) {
		if name == path.Base(p) {
			return fmt.Errorf("%w: the file exists but could not be read", cryptoact.ErrPrecondition)
		}
	}
	return nil
}

func readIfExists(s Session, p string) ([]byte, bool, error) {
	if !s.Exists(p) {
		return nil, false, nil
	}
	b, err := s.ReadFile(p)
	if err != nil {
		return nil, true, err
	}
	return b, true, nil
}

// aclPerm is the permission string of the named-user ACL entry for uid on p,
// or "none". getfacl -n prints numeric ids.
func aclPerm(ctx context.Context, s Session, uid int, p string) (string, error) {
	out, err := s.Run(ctx, "getfacl", "-n", "-p", "-c", p)
	if err != nil {
		return "", fmt.Errorf("read ACL: %w", err)
	}
	prefix := "user:" + strconv.Itoa(uid) + ":"
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, prefix) {
			perm := strings.TrimPrefix(line, prefix)
			if i := strings.IndexAny(perm, " \t#"); i >= 0 {
				perm = perm[:i]
			}
			return perm, nil
		}
	}
	return "none", nil
}

func validPerm(p string) bool {
	if len(p) != 3 {
		return false
	}
	for i, c := range p {
		if !strings.ContainsRune([]string{"r-", "w-", "x-"}[i], c) {
			return false
		}
	}
	return true
}

// keyLine is the authorized_keys line for the narrow account.
func keyLine(pub string) string {
	return "no-port-forwarding,no-agent-forwarding,no-X11-forwarding " + strings.TrimSpace(pub)
}

func keyBlob(pub string) string {
	f := strings.Fields(pub)
	if len(f) >= 2 {
		return f[1]
	}
	return ""
}

// addKey appends the narrow key to the account's authorized_keys, keeping the
// file's owner, group and mode if it exists and making it the account's own if
// it does not.
func addKey(ctx context.Context, s Session, ac acct, authFile, pub string) error {
	cur, exists, err := readIfExists(s, authFile)
	if err != nil {
		return fmt.Errorf("read authorized_keys: %w", err)
	}
	blob := keyBlob(pub)
	if blob == "" {
		return fmt.Errorf("%w: key has no blob", ErrNotSupported)
	}
	for _, l := range strings.Split(string(cur), "\n") {
		if strings.Contains(l, blob) {
			// Already there (a resumed run): clear a staging file a failed
			// earlier attempt may have left.
			if _, err := s.Run(ctx, "rm", "-f", authFile+".kk-tmp"); err != nil {
				return fmt.Errorf("remove staging file: %w", err)
			}
			return nil
		}
	}
	if !exists {
		if err := confirmAbsent(ctx, s, authFile); err != nil {
			return err
		}
	}
	owner, group, mode := ac.user, ac.group, os.FileMode(0o600)
	if exists {
		m, err := statMeta(ctx, s, authFile)
		if err != nil {
			return err
		}
		owner, group, mode = m.Owner, m.Group, m.Mode
	}
	next := bytes.TrimRight(cur, "\n")
	if len(next) > 0 {
		next = append(next, '\n')
	}
	next = append(next, []byte(keyLine(pub)+"\n")...)
	return writeOwned(ctx, s, authFile, next, mode, owner, group)
}

func dropKey(ctx context.Context, s Session, authFile, pub string) error {
	cur, ok, err := readIfExists(s, authFile)
	if err != nil {
		return fmt.Errorf("read authorized_keys: %w", err)
	}
	blob := keyBlob(pub)
	if !ok || blob == "" {
		return nil
	}
	var keep []string
	changed := false
	for _, l := range strings.Split(strings.TrimRight(string(cur), "\n"), "\n") {
		if strings.Contains(l, blob) {
			changed = true
			continue
		}
		keep = append(keep, l)
	}
	if !changed {
		return nil
	}
	m, err := statMeta(ctx, s, authFile)
	if err != nil {
		return err
	}
	out := strings.Join(keep, "\n")
	if out != "" {
		out += "\n"
	}
	return writeOwned(ctx, s, authFile, []byte(out), m.Mode, m.Owner, m.Group)
}
