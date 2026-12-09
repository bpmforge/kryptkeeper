// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package credrotate

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	_ "modernc.org/sqlite"

	"kryptkeeper/internal/credversions"
	"kryptkeeper/internal/cryptoact"
	kkdb "kryptkeeper/internal/db"
)

const testTenant = "acme"

// ---- clock ----

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// ---- sealer ----

// testSealer is AES-GCM under a fixed key in the layout credversions expects
// (salt 16, nonce 12, ciphertext), so what the database holds is ciphertext.
type testSealer struct{ aead cipher.AEAD }

func newTestSealer(t testing.TB) *testSealer {
	t.Helper()
	b, err := aes.NewCipher([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	g, err := cipher.NewGCM(b)
	if err != nil {
		t.Fatal(err)
	}
	return &testSealer{aead: g}
}

func (s *testSealer) Seal(plain []byte) (string, error) {
	salt := make([]byte, 16)
	nonce := make([]byte, 12)
	_, _ = rand.Read(salt)
	_, _ = rand.Read(nonce)
	ct := s.aead.Seal(nil, nonce, plain, nil)
	return base64.StdEncoding.EncodeToString(append(append(salt, nonce...), ct...)), nil
}

func (s *testSealer) Open(env string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(env)
	if err != nil || len(raw) < 28+16 {
		return nil, errors.New("bad envelope")
	}
	return s.aead.Open(nil, raw[16:28], raw[28:], nil)
}

func (s *testSealer) check(env string) error { _, err := s.Open(env); return err }

// ---- targets ----

type fakeTargets struct {
	mu sync.Mutex
	m  map[string]Target
}

func (f *fakeTargets) Lookup(_ context.Context, tenant, ref string) (Target, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	t, ok := f.m[ref]
	if !ok || t.Tenant != tenant {
		return Target{}, ErrNoTarget
	}
	return t, nil
}

func (f *fakeTargets) TenantOf(_ context.Context, ref string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if t, ok := f.m[ref]; ok {
		return t.Tenant, nil
	}
	return "", ErrNotFound
}

func (f *fakeTargets) update(ref string, fn func(*Target)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	t := f.m[ref]
	fn(&t)
	f.m[ref] = t
}

// ---- fake sshd ----

// fakeHost is an in-process SSH server for one account. Logins are checked
// against a real authorized_keys file in a temporary home directory; commands
// run through /bin/sh with that home, except `passwd`, which is emulated.
type fakeHost struct {
	t      *testing.T
	home   string
	port   int
	signer ssh.Signer
	user   string

	mu         sync.Mutex
	pw         string
	refusedFP  map[string]bool
	refusedPW  map[string]bool
	passwdFail bool
	execs      []string
	envReqs    int
	ptyReqs    int
	passwdIn   [][]byte
}

func newFakeHost(t *testing.T, user string) *fakeHost {
	t.Helper()
	_, hk, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := ssh.NewSignerFromKey(hk)
	if err != nil {
		t.Fatal(err)
	}
	h := &fakeHost{t: t, home: t.TempDir(), signer: signer, user: user, refusedFP: map[string]bool{}, refusedPW: map[string]bool{}}
	if err := os.MkdirAll(filepath.Join(h.home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			h.mu.Lock()
			refused := h.refusedFP[ssh.FingerprintSHA256(key)]
			h.mu.Unlock()
			if c.User() != h.user || refused {
				return nil, errors.New("denied")
			}
			if len(findAKLines(h.authorizedKeys(), key.Marshal())) == 0 {
				return nil, errors.New("denied")
			}
			return nil, nil
		},
		PasswordCallback: func(c ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			h.mu.Lock()
			defer h.mu.Unlock()
			if c.User() != h.user || h.pw == "" || string(pw) != h.pw || h.refusedPW[string(pw)] {
				return nil, errors.New("denied")
			}
			return nil, nil
		},
	}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h.port = ln.Addr().(*net.TCPAddr).Port
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go h.serve(conn, cfg)
		}
	}()
	return h
}

func (h *fakeHost) hostKeyLine() string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(h.signer.PublicKey())))
}

func (h *fakeHost) akPath() string { return filepath.Join(h.home, ".ssh", "authorized_keys") }

func (h *fakeHost) authorizedKeys() string {
	b, _ := os.ReadFile(h.akPath())
	return string(b)
}

func (h *fakeHost) setAuthorizedKeys(s string) {
	h.t.Helper()
	if err := os.WriteFile(h.akPath(), []byte(s), 0o600); err != nil {
		h.t.Fatal(err)
	}
}

func (h *fakeHost) setPassword(pw string) { h.mu.Lock(); h.pw = pw; h.mu.Unlock() }
func (h *fakeHost) password() string      { h.mu.Lock(); defer h.mu.Unlock(); return h.pw }
func (h *fakeHost) refuseKey(fp string, on bool) {
	h.mu.Lock()
	h.refusedFP[fp] = on
	h.mu.Unlock()
}
func (h *fakeHost) refusePassword(pw string, on bool) {
	h.mu.Lock()
	h.refusedPW[pw] = on
	h.mu.Unlock()
}

func (h *fakeHost) record() (execs []string, envs, ptys int, passwdIn [][]byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.execs...), h.envReqs, h.ptyReqs, append([][]byte(nil), h.passwdIn...)
}

// canLoginKey reports whether the key logs in now.
func (h *fakeHost) canLoginKey(t *testing.T, pemKey string) bool {
	t.Helper()
	signer, err := ssh.ParsePrivateKey([]byte(pemKey))
	if err != nil {
		t.Fatalf("parse key: %v", err)
	}
	sh, err := SSHDialer{}.Dial(context.Background(), DialSpec{Host: "127.0.0.1", Port: h.port, User: h.user, HostKey: h.signer.PublicKey(), Signer: signer})
	if err != nil {
		return false
	}
	_ = sh.Close()
	return true
}

func (h *fakeHost) canLoginPassword(t *testing.T, pw string) bool {
	t.Helper()
	sh, err := SSHDialer{}.Dial(context.Background(), DialSpec{Host: "127.0.0.1", Port: h.port, User: h.user, HostKey: h.signer.PublicKey(), Password: []byte(pw)})
	if err != nil {
		return false
	}
	_ = sh.Close()
	return true
}

func (h *fakeHost) serve(conn net.Conn, cfg *ssh.ServerConfig) {
	sc, chans, reqs, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		_ = conn.Close()
		return
	}
	defer sc.Close()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.UnknownChannelType, "no")
			continue
		}
		ch, creqs, err := nc.Accept()
		if err != nil {
			continue
		}
		go h.session(ch, creqs)
	}
}

func (h *fakeHost) session(ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer ch.Close()
	for r := range reqs {
		switch r.Type {
		case "env":
			h.mu.Lock()
			h.envReqs++
			h.mu.Unlock()
			_ = r.Reply(false, nil)
		case "pty-req":
			h.mu.Lock()
			h.ptyReqs++
			h.mu.Unlock()
			_ = r.Reply(false, nil)
		case "exec":
			var p struct{ Command string }
			if err := ssh.Unmarshal(r.Payload, &p); err != nil {
				_ = r.Reply(false, nil)
				return
			}
			_ = r.Reply(true, nil)
			h.mu.Lock()
			h.execs = append(h.execs, p.Command)
			h.mu.Unlock()
			status := h.run(ch, p.Command)
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], uint32(status))
			_, _ = ch.SendRequest("exit-status", false, b[:])
			return
		default:
			_ = r.Reply(false, nil)
		}
	}
}

func (h *fakeHost) run(ch ssh.Channel, cmd string) int {
	if cmd == "'passwd'" {
		in, _ := io.ReadAll(ch)
		h.mu.Lock()
		h.passwdIn = append(h.passwdIn, append([]byte(nil), in...))
		defer h.mu.Unlock()
		lines := strings.Split(strings.TrimRight(string(in), "\n"), "\n")
		if h.passwdFail || len(lines) != 3 || lines[0] != h.pw || lines[1] != lines[2] || lines[1] == "" {
			_, _ = io.WriteString(ch.Stderr(), "passwd: Authentication token manipulation error\n")
			return 10
		}
		h.pw = lines[1]
		return 0
	}
	c := exec.Command("/bin/sh", "-c", cmd)
	c.Env = []string{"HOME=" + h.home, "PATH=" + os.Getenv("PATH")}
	c.Stdin, c.Stdout, c.Stderr = ch, ch, ch.Stderr()
	if err := c.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ee.ExitCode()
		}
		return 127
	}
	return 0
}

// ---- keys ----

// newKeyPEM makes a key pair; pub is the authorized_keys line.
func newKeyPEM(t testing.TB) (pemKey string, pub ssh.PublicKey) {
	t.Helper()
	pk, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	blk, err := ssh.MarshalPrivateKey(sk, "")
	if err != nil {
		t.Fatal(err)
	}
	spk, err := ssh.NewPublicKey(pk)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(blk)), spk
}

// ---- harness ----

type harness struct {
	t       *testing.T
	db      *sql.DB
	clk     *clock
	sealer  *testSealer
	vers    *credversions.Store
	runs    *cryptoact.Store
	targets *fakeTargets
	rot     *Rotator
	ref     string
}

var (
	templateOnce sync.Once
	templateDir  string
	templateErr  error
)

// TestMain removes the migrated template database.
func TestMain(m *testing.M) {
	code := m.Run()
	if templateDir != "" {
		_ = os.RemoveAll(templateDir)
	}
	os.Exit(code)
}

// templatePath is a migrated SQLite database made once and copied per test,
// because the migrations take seconds under the race detector.
func templatePath() (string, error) {
	templateOnce.Do(func() {
		dir, err := os.MkdirTemp("", "credrotate-tpl-")
		if err != nil {
			templateErr = err
			return
		}
		templateDir = dir
		p := filepath.Join(dir, "tpl.db")
		db, err := sql.Open("sqlite", "file:"+p)
		if err != nil {
			templateErr = err
			return
		}
		defer db.Close()
		if err := kkdb.RunMigrations(db, "sqlite"); err != nil {
			templateErr = err
			return
		}
		_, _ = db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	})
	return filepath.Join(templateDir, "tpl.db"), templateErr
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	tpl, err := templatePath()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(tpl)
	if err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(t.TempDir(), "cr.db")
	if err := os.WriteFile(dbPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", "file:"+dbPath+"?_txlock=immediate&_pragma=busy_timeout(20000)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	clk := &clock{t: time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)}
	sl := newTestSealer(t)
	h := &harness{t: t, db: db, clk: clk, sealer: sl, ref: "cred-1", targets: &fakeTargets{m: map[string]Target{}}}
	h.vers = credversions.NewStore(db, false, credversions.WithClock(clk.now), credversions.WithEnvelopeCheck(sl.check))
	h.runs = cryptoact.NewStore(db, false)
	h.rot = &Rotator{Versions: h.vers, Sealer: sl, Targets: h.targets, Dialer: SSHDialer{}, Now: clk.now}
	return h
}

// addCredential stores a payload as the credential's current envelope.
func (h *harness) addCredential(payload map[string]any) {
	h.t.Helper()
	plain, _ := json.Marshal(payload)
	env, err := h.sealer.Seal(plain)
	if err != nil {
		h.t.Fatal(err)
	}
	ts := h.clk.now().Add(-100 * 24 * time.Hour).Format(time.RFC3339)
	_, err = h.db.Exec(`INSERT INTO outbound_credentials (id, name, credential_type, tenant, envelope, created_at, updated_at, source, secret_changed_at)
		VALUES (?, ?, 'ssh_key', ?, ?, ?, ?, 'local', ?)`, h.ref, h.ref, testTenant, env, ts, ts, ts)
	if err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) currentPayload() Payload {
	h.t.Helper()
	v, err := h.vers.Current(context.Background(), testTenant, h.ref)
	if err != nil {
		h.t.Fatal(err)
	}
	plain, err := h.sealer.Open(v.Envelope)
	if err != nil {
		h.t.Fatal(err)
	}
	var p Payload
	if err := json.Unmarshal(plain, &p); err != nil {
		h.t.Fatal(err)
	}
	return p
}

func (h *harness) versionStatuses() []string {
	h.t.Helper()
	vs, err := h.vers.Versions(context.Background(), testTenant, h.ref)
	if err != nil {
		h.t.Fatal(err)
	}
	var out []string
	for _, v := range vs {
		out = append(out, string(v.Status))
	}
	return out
}

// faultAction wraps the real action. crashAt makes the nth step call (execute
// and undo, counted together) apply and then kill the run before the worker
// records it.
type faultAction struct {
	cryptoact.Action
	mu           sync.Mutex
	calls        int
	crashAt      int
	cancel       context.CancelFunc
	beforeVerify func()
	afterVerify  func()
	afterCall    func(n int, call string)
	verifyCalls  int
	errs         []string
}

func (f *faultAction) step(ctx context.Context, in cryptoact.StepInput, inner func(context.Context, cryptoact.StepInput) error) error {
	f.mu.Lock()
	f.calls++
	n := f.calls
	f.mu.Unlock()
	err := inner(ctx, in)
	if err != nil {
		f.mu.Lock()
		f.errs = append(f.errs, err.Error())
		f.mu.Unlock()
	}
	if f.afterCall != nil {
		f.afterCall(n, in.Step.Call)
	}
	if err == nil && n == f.crashAt {
		f.cancel()
		return context.Canceled
	}
	return err
}

func (f *faultAction) Execute(ctx context.Context, in cryptoact.StepInput) error {
	return f.step(ctx, in, f.Action.Execute)
}

func (f *faultAction) Undo(ctx context.Context, in cryptoact.StepInput) error {
	return f.step(ctx, in, f.Action.Undo)
}

func (f *faultAction) Verify(ctx context.Context, p cryptoact.Plan) (cryptoact.VerifyResult, error) {
	f.mu.Lock()
	f.verifyCalls++
	f.mu.Unlock()
	if f.beforeVerify != nil {
		f.beforeVerify()
	}
	r, err := f.Action.Verify(ctx, p)
	if f.afterVerify != nil {
		f.afterVerify()
	}
	return r, err
}

func (h *harness) worker(act cryptoact.Action) *cryptoact.Worker {
	reg := cryptoact.NewRegistry()
	if err := reg.Register(act); err != nil {
		h.t.Fatal(err)
	}
	return &cryptoact.Worker{Store: h.runs, Registry: reg, Now: h.clk.now}
}

func (h *harness) newRun(plan cryptoact.Plan) (id, hash string) {
	h.t.Helper()
	hash, err := plan.Hash()
	if err != nil {
		h.t.Fatal(err)
	}
	run, err := h.runs.Create(context.Background(), cryptoact.CreateInput{Tenant: testTenant, Plan: plan, ApprovalID: "approval-1"}, h.clk.now())
	if err != nil {
		h.t.Fatal(err)
	}
	return run.ID, hash
}

func (h *harness) plan() cryptoact.Plan {
	h.t.Helper()
	p, err := NewAction(h.rot).Plan(context.Background(), cryptoact.PlanRequest{Tenant: testTenant, SourceID: h.ref, ResourceID: h.ref})
	if err != nil {
		h.t.Fatalf("plan: %v", err)
	}
	return p
}

// dump returns every table's rows as text, for the leak scans.
func (h *harness) dump() string {
	h.t.Helper()
	rows, err := h.db.Query(`SELECT name FROM sqlite_master WHERE type = 'table'`)
	if err != nil {
		h.t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var n string
		_ = rows.Scan(&n)
		tables = append(tables, n)
	}
	_ = rows.Close()
	var b strings.Builder
	for _, tb := range tables {
		r, err := h.db.Query(fmt.Sprintf(`SELECT * FROM %q`, tb))
		if err != nil {
			continue
		}
		cols, _ := r.Columns()
		for r.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			_ = r.Scan(ptrs...)
			fmt.Fprintf(&b, "%s:", tb)
			for _, v := range vals {
				fmt.Fprintf(&b, " %v", v)
			}
			b.WriteString("\n")
		}
		_ = r.Close()
	}
	return b.String()
}

func jsonUnmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }

// pemBody is the base64 body of a PEM block, which is what must not leak.
func pemBody(p string) string {
	var out []string
	for _, l := range strings.Split(p, "\n") {
		if l != "" && !strings.HasPrefix(l, "-----") {
			out = append(out, l)
		}
	}
	if len(out) > 1 {
		return out[1]
	}
	return strings.Join(out, "")
}
