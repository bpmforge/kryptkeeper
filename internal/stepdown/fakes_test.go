// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package stepdown

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"kryptkeeper/internal/credversions"
	"kryptkeeper/internal/cryptoact"
	"kryptkeeper/internal/privexec"
)

// plantedSecret is a marker that lives only inside the fakes' secret stores. A
// test fails if it ever reaches a plan, an error, an audit record or a host command.
const plantedSecret = "PLANTED-SECRET-MARKER-7f3a"

var errInjected = errors.New("injected fault " + plantedSecret)

type fuser struct{ comment, home, group string }

// fakeHost is an in-memory Linux host that behaves like the commands the
// executor runs. fail, when set, is asked before every operation and may
// return an error for it (fault injection at every step).
type fakeHost struct {
	mu    sync.Mutex
	users map[string]*fuser
	files map[string][]byte
	dirs  map[string]bool
	acls  map[string]map[int]string
	// meta is "owner group mode" per file; a file written by the root session
	// itself is root-owned, which is what sshd refuses for authorized_keys.
	meta map[string]string
	log  []string
	ops  int
	// failAt makes the n-th operation (1-based) fail once; 0 never.
	failAt int
	// failOn fails every operation whose log line contains the text.
	failOn string
	// isRoot controls `id -u`.
	notRoot bool
}

func newFakeHost() *fakeHost {
	return &fakeHost{users: map[string]*fuser{"admin": {comment: "Admin", home: "/home/admin", group: "staff"}}, meta: map[string]string{},
		files: map[string][]byte{}, dirs: map[string]bool{"/etc/sudoers.d": true}, acls: map[string]map[int]string{}}
}

func (h *fakeHost) addFile(p string, b []byte, acl map[int]string) {
	h.files[p] = b
	if acl != nil {
		h.acls[p] = acl
	}
}

func (h *fakeHost) op(line string) error {
	h.ops++
	h.log = append(h.log, line)
	if h.failAt > 0 && h.ops == h.failAt {
		return errInjected
	}
	if h.failOn != "" && strings.Contains(line, h.failOn) {
		return errInjected
	}
	return nil
}

func (h *fakeHost) Close() error { return nil }

func (h *fakeHost) Exists(p string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.op("exists " + p); err != nil {
		return false
	}
	_, ok := h.files[p]
	return ok || h.dirs[p]
}

func (h *fakeHost) ReadFile(p string) ([]byte, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.op("read " + p); err != nil {
		return nil, err
	}
	b, ok := h.files[p]
	if !ok {
		return nil, os.ErrNotExist
	}
	return append([]byte{}, b...), nil
}

func (h *fakeHost) WriteFile(p string, c []byte, mode os.FileMode) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.op("write " + p + " " + strconv.FormatUint(uint64(mode.Perm()), 8)); err != nil {
		return err
	}
	h.files[p] = append([]byte{}, c...)
	if _, ok := h.meta[p]; !ok {
		h.meta[p] = "root root " + strconv.FormatUint(uint64(mode.Perm()), 8)
	}
	return nil
}

func (h *fakeHost) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.op("run " + name + " " + strings.Join(args, " ")); err != nil {
		return nil, err
	}
	a := strings.Join(args, " ")
	switch name {
	case "id":
		if a == "-u" {
			if h.notRoot {
				return []byte("1000\n"), nil
			}
			return []byte("0\n"), nil
		}
		if len(args) == 2 && args[0] == "-u" {
			if _, ok := h.users[args[1]]; ok {
				return []byte("1001\n"), nil
			}
		}
		if len(args) == 2 && args[0] == "-gn" {
			if u, ok := h.users[args[1]]; ok {
				return []byte(u.group + "\n"), nil
			}
		}
		return nil, errors.New("no such user")
	case "stat":
		m, ok := h.meta[args[len(args)-1]]
		if _, have := h.files[args[len(args)-1]]; !ok || !have {
			return nil, errors.New("no such file")
		}
		return []byte(m + "\n"), nil
	case "getent":
		if u, ok := h.users[args[1]]; ok && args[0] == "passwd" {
			return []byte(fmt.Sprintf("%s:x:1001:1001:%s:%s:/bin/bash\n", args[1], u.comment, u.home)), nil
		}
		return nil, errors.New("exit 2")
	case "useradd":
		// useradd -m -c comment user
		if len(args) != 4 || args[0] != "-m" || args[1] != "-c" {
			return nil, errors.New("bad useradd")
		}
		if _, ok := h.users[args[3]]; ok {
			return nil, errors.New("exists")
		}
		// The primary group is deliberately not named like the user.
		h.users[args[3]] = &fuser{comment: args[2], home: "/home/" + args[3], group: "g-" + args[3]}
		h.dirs["/home/"+args[3]] = true
		return nil, nil
	case "userdel":
		u := args[len(args)-1]
		if _, ok := h.users[u]; !ok {
			return nil, errors.New("no such user")
		}
		for p := range h.files {
			if strings.HasPrefix(p, "/home/"+u+"/") {
				delete(h.files, p)
				delete(h.meta, p)
			}
		}
		for p := range h.dirs {
			if p == "/home/"+u || strings.HasPrefix(p, "/home/"+u+"/") {
				delete(h.dirs, p)
			}
		}
		delete(h.users, u)
		return nil, nil
	case "install":
		if len(args) >= 2 && args[0] == "-d" {
			h.dirs[args[len(args)-1]] = true
			return nil, nil
		}
		// install -m MODE -o OWNER -g GROUP SRC DST
		if len(args) == 8 && args[0] == "-m" && args[2] == "-o" && args[4] == "-g" {
			b, ok := h.files[args[6]]
			if !ok {
				return nil, errors.New("no such file")
			}
			mode := strings.TrimLeft(args[1], "0")
			h.files[args[7]] = b
			h.meta[args[7]] = args[3] + " " + args[5] + " " + mode
			return nil, nil
		}
		return nil, errors.New("unexpected install")
	case "visudo":
		b, ok := h.files[args[1]]
		if !ok || !strings.HasPrefix(string(b), "# Kryptkeeper privilege") {
			return nil, errors.New("parse error")
		}
		return nil, nil
	case "mv":
		b, ok := h.files[args[0]]
		if !ok {
			return nil, errors.New("no such file")
		}
		h.files[args[1]] = b
		h.meta[args[1]] = h.meta[args[0]]
		delete(h.files, args[0])
		delete(h.meta, args[0])
		return nil, nil
	case "rmdir":
		d := args[len(args)-1]
		for p := range h.files {
			if strings.HasPrefix(p, d+"/") {
				return nil, errors.New("not empty")
			}
		}
		delete(h.dirs, d)
		return nil, nil
	case "rm":
		delete(h.files, args[len(args)-1])
		delete(h.meta, args[len(args)-1])
		return nil, nil
	case "ls":
		var names []string
		for p := range h.files {
			if strings.HasPrefix(p, args[len(args)-1]+"/") {
				n := strings.TrimPrefix(p, args[len(args)-1]+"/")
				if !strings.HasPrefix(n, ".") {
					names = append(names, n)
				}
			}
		}
		sort.Strings(names)
		return []byte(strings.Join(names, "\n")), nil
	case "sha256sum":
		b, ok := h.files[args[0]]
		if !ok {
			return nil, errors.New("no such file")
		}
		s := sha256.Sum256(b)
		return []byte(hex.EncodeToString(s[:]) + "  " + args[0] + "\n"), nil
	case "getfacl":
		p := args[len(args)-1]
		if _, ok := h.files[p]; !ok {
			return nil, errors.New("no such file")
		}
		var b strings.Builder
		b.WriteString("user::rw-\n")
		uids := make([]int, 0)
		for uid := range h.acls[p] {
			uids = append(uids, uid)
		}
		sort.Ints(uids)
		for _, uid := range uids {
			fmt.Fprintf(&b, "user:%d:%s\n", uid, h.acls[p][uid])
		}
		return []byte(b.String()), nil
	case "setfacl":
		p := args[len(args)-1]
		if _, ok := h.files[p]; !ok {
			return nil, errors.New("no such file")
		}
		spec := args[1]
		parts := strings.Split(spec, ":")
		uid, _ := strconv.Atoi(parts[1])
		if h.acls[p] == nil {
			h.acls[p] = map[int]string{}
		}
		switch args[0] {
		case "-m":
			var perm [3]byte
			for i, c := range []byte("rwx") {
				perm[i] = '-'
				if strings.ContainsRune(parts[2], rune(c)) {
					perm[i] = c
				}
			}
			h.acls[p][uid] = string(perm[:])
		case "-x":
			delete(h.acls[p], uid)
		}
		return nil, nil
	}
	return nil, fmt.Errorf("unexpected command %s", name)
}

// snapshot is the host's whole state as one comparable string.
func (h *fakeHost) snapshot() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var parts []string
	for u, v := range h.users {
		parts = append(parts, "user:"+u+":"+v.comment)
	}
	for p, b := range h.files {
		parts = append(parts, "file:"+p+":"+string(b)+":"+h.meta[p])
	}
	for p := range h.dirs {
		parts = append(parts, "dir:"+p)
	}
	for p, m := range h.acls {
		for uid, perm := range m {
			parts = append(parts, fmt.Sprintf("acl:%s:%d:%s", p, uid, perm))
		}
	}
	sort.Strings(parts)
	return strings.Join(parts, "\n")
}

func (h *fakeHost) commands() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return strings.Join(h.log, "\n")
}

// ---- narrow session: scripted answers for the sudo and helper probes ----

type fakeNarrow struct {
	mu        sync.Mutex
	log       []string
	helperSHA string // hash the helper reports
	noHelper  bool
	sudoFails bool
	// unreadable paths make helper stat fail.
	unreadable map[string]bool
	configFail bool
	loginFail  bool
}

func (n *fakeNarrow) Close() error                    { return nil }
func (n *fakeNarrow) Exists(string) bool              { return true }
func (n *fakeNarrow) ReadFile(string) ([]byte, error) { return nil, os.ErrNotExist }
func (n *fakeNarrow) WriteFile(string, []byte, os.FileMode) error {
	return errors.New("narrow session never writes")
}
func (n *fakeNarrow) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	line := name + " " + strings.Join(args, " ")
	n.log = append(n.log, line)
	switch name {
	case "sh":
		return nil, nil // command -v sudo
	case "id":
		return []byte("1001\n"), nil
	case "test":
		if n.noHelper {
			return nil, errors.New("not found")
		}
		return nil, nil
	case "sha256sum":
		sha := n.helperSHA
		if sha == "" {
			sha = privexec.HelperSHA256()
		}
		return []byte(sha + "  " + args[0] + "\n"), nil
	case "sudo":
		if n.sudoFails {
			return nil, errors.New("sudo: a password is required")
		}
		// sudo -n -- helper verb args...
		if len(args) >= 4 && args[2] == privexec.DefaultHelperPath {
			switch args[3] {
			case "version":
				return []byte("1\n"), nil
			case "stat":
				if n.unreadable[args[4]] {
					return nil, errors.New("denied")
				}
				return []byte("ok\n"), nil
			case "config-test":
				if n.configFail {
					return nil, errors.New("config test failed")
				}
				return []byte("ok\n"), nil
			}
		}
		return nil, fmt.Errorf("unexpected sudo %s", line)
	}
	return nil, fmt.Errorf("unexpected narrow command %s", name)
}

// ---- targets, credentials, plans, hosts, versions ----

type fakeTargets struct {
	mu     sync.Mutex
	t      map[string]*Target
	failOn string
}

func (f *fakeTargets) Get(_ context.Context, tenant, id string) (Target, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	t, ok := f.t[id]
	if !ok || t.Tenant != tenant {
		return Target{}, ErrNotFound
	}
	return *t, nil
}

func (f *fakeTargets) CredentialUsers(_ context.Context, tenant, ref string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for id, t := range f.t {
		if t.Tenant == tenant && t.CredentialRef == ref {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out, nil
}

func (f *fakeTargets) SetCredentialRef(_ context.Context, tenant, id, ref string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failOn == "set" {
		return errInjected
	}
	f.t[id].CredentialRef = ref
	return nil
}

type fakeCreds struct {
	mu       sync.Mutex
	meta     map[string]*CredMeta
	narrow   map[string]string // id -> public key
	failOn   string
	retired  []string
	calls    []string
	secretIn map[string]string // secrets that must never leak
}

func (f *fakeCreds) Meta(_ context.Context, tenant, ref string) (CredMeta, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "meta")
	if m, ok := f.meta[ref]; ok && m.Tenant == tenant {
		return *m, nil
	}
	if _, ok := f.narrow[ref]; ok {
		return CredMeta{ID: ref, Tenant: tenant, Local: true}, nil
	}
	return CredMeta{}, ErrNotFound
}

func (f *fakeCreds) CreateNarrow(_ context.Context, tenant, id, name, priv, account string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "create")
	if f.failOn == "create" {
		return errInjected
	}
	if _, ok := f.narrow[id]; ok {
		return nil
	}
	f.narrow[id] = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINarrowKeyBlob" + id[len(id)-4:] + " kk-" + account
	f.secretIn[id] = plantedSecret
	return nil
}

func (f *fakeCreds) NarrowPublicKey(_ context.Context, tenant, id string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if k, ok := f.narrow[id]; ok {
		return k, nil
	}
	return "", ErrNotFound
}

func (f *fakeCreds) Delete(_ context.Context, tenant, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "delete")
	if _, ok := f.narrow[id]; !ok {
		return ErrNotFound
	}
	delete(f.narrow, id)
	delete(f.secretIn, id)
	return nil
}

func (f *fakeCreds) Retire(_ context.Context, tenant, ref string, now time.Time) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "retire")
	if f.failOn == "retire" {
		return false, errInjected
	}
	m := f.meta[ref]
	if m.BootstrapState == "retired" {
		return false, nil
	}
	m.BootstrapState = "retired"
	m.Bootstrap = true
	f.retired = append(f.retired, ref)
	return true, nil
}

type fakePlans struct {
	mu      sync.Mutex
	snap    Snapshot
	missing bool
	// change is applied to the stored snapshot's host when BySHA is read.
	changeOnRead func(*HostPlan)
}

func (f *fakePlans) Latest(_ context.Context, tenant, targetID string) (Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.missing {
		return Snapshot{}, ErrPlanNotFound
	}
	return f.snap, nil
}

func (f *fakePlans) BySHA(_ context.Context, tenant, sha, targetID string) (Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.missing || sha != f.snap.SHA256 {
		return Snapshot{}, ErrPlanNotFound
	}
	s := f.snap
	if f.changeOnRead != nil {
		h := s.Host
		h.Commands = append([]Command{}, h.Commands...)
		f.changeOnRead(&h)
		s.Host = h
	}
	return s, nil
}

type fakeHosts struct {
	priv      *fakeHost
	narrow    *fakeNarrow
	privErr   error
	narrowErr error
}

func (f *fakeHosts) Privileged(context.Context, string, string) (Session, error) {
	if f.privErr != nil {
		return nil, f.privErr
	}
	return f.priv, nil
}

func (f *fakeHosts) Narrow(context.Context, string, string, string) (Session, error) {
	if f.narrowErr != nil {
		return nil, f.narrowErr
	}
	return f.narrow, nil
}

type fakeVersions struct {
	mu      sync.Mutex
	results map[string]credversions.Policy
}

func (f *fakeVersions) RecordResult(_ context.Context, tenant, ref string, r credversions.Result) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.results[ref] = credversions.Policy{Tenant: tenant, Ref: ref, LastResult: r, LastResultAt: time.Now().UTC().Add(time.Second)}
	return nil
}

func (f *fakeVersions) GetPolicy(_ context.Context, tenant, ref string) (credversions.Policy, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.results[ref], nil
}

type fakeMarks struct {
	mu  sync.Mutex
	m   map[string]bool
	err error
}

func (f *fakeMarks) key(tenant string, hs HostState) string {
	return tenant + "/" + hs.RunID + "/" + hs.TargetID + "/" + hs.NarrowRef
}

func (f *fakeMarks) MarkVerified(_ context.Context, tenant string, hs HostState, _ time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.m == nil {
		f.m = map[string]bool{}
	}
	f.m[f.key(tenant, hs)] = true
	return nil
}

func (f *fakeMarks) Verified(_ context.Context, tenant string, hs HostState) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.m[f.key(tenant, hs)], f.err
}

type auditLog struct {
	mu sync.Mutex
	e  []string
}

func (a *auditLog) fn() Audit {
	return func(_ context.Context, tenant, action, resource, detail string) {
		a.mu.Lock()
		defer a.mu.Unlock()
		a.e = append(a.e, tenant+"|"+action+"|"+resource+"|"+detail)
	}
}

func (a *auditLog) text() string { a.mu.Lock(); defer a.mu.Unlock(); return strings.Join(a.e, "\n") }

// fakeRuns lists finished runs.
type fakeRuns struct{ runs []cryptoact.Run }

func (f *fakeRuns) List(_ context.Context, tenant string, st cryptoact.State, _, _ int) ([]cryptoact.Run, error) {
	var out []cryptoact.Run
	for _, r := range f.runs {
		if r.Tenant == tenant && r.State == st {
			out = append(out, r)
		}
	}
	return out, nil
}

var _ Versions = (*credversions.Store)(nil)
