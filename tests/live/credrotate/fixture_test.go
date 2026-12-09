// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package credrotatelive_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	_ "modernc.org/sqlite"

	kkdb "kryptkeeper/internal/db"
)

// ---- results ----

type resultRow struct{ id, what, distro, status, detail string }

var (
	resMu   sync.Mutex
	resRows []resultRow
)

func record(id, what, distro, status, detail string) {
	resMu.Lock()
	resRows = append(resRows, resultRow{id, what, distro, status, detail})
	resMu.Unlock()
	fmt.Printf("%s: %s [%s] %s - %s\n", status, id, distro, what, detail)
}

// check records PASS or FAIL for one row and returns ok.
func check(id, what, distro string, ok bool, passDetail, failDetail string) bool {
	if ok {
		record(id, what, distro, "PASS", passDetail)
	} else {
		record(id, what, distro, "FAIL", failDetail)
	}
	return ok
}

func writeResults(path string) {
	resMu.Lock()
	defer resMu.Unlock()
	var b strings.Builder
	b.WriteString("| Row | What | Distro | Result | Evidence |\n|---|---|---|---|---|\n")
	counts := map[string]int{}
	for _, r := range resRows {
		counts[r.status]++
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", r.id, r.what, r.distro, r.status, strings.ReplaceAll(r.detail, "|", "/"))
	}
	fmt.Fprintf(&b, "\nPASS %d, FAIL %d, SKIP %d\n", counts["PASS"], counts["FAIL"], counts["SKIP"])
	fmt.Print("\n" + b.String())
	if path != "" {
		_ = os.WriteFile(path, []byte(b.String()), 0o644)
	}
}

func failures() int {
	resMu.Lock()
	defer resMu.Unlock()
	n := 0
	for _, r := range resRows {
		if r.status == "FAIL" {
			n++
		}
	}
	return n
}

// ---- podman ----

func podmanBin() string {
	if v := os.Getenv("KK_CR_PODMAN"); v != "" {
		return v
	}
	return "podman"
}

func pm(args ...string) (string, error) {
	out, err := exec.Command(podmanBin(), args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

var (
	ctrMu sync.Mutex
	ctrs  []string
)

func track(name string) { ctrMu.Lock(); ctrs = append(ctrs, name); ctrMu.Unlock() }

func removeAll() {
	ctrMu.Lock()
	defer ctrMu.Unlock()
	for _, n := range ctrs {
		_, _ = pm("rm", "-f", "-v", "-t", "1", n)
	}
	ctrs = nil
}

// ---- distributions ----

type distro struct {
	name   string
	image  string
	svc    string // the web server's service account
	svcUID int
}

func distros() []distro {
	get := func(env, def string) string {
		if v := os.Getenv(env); v != "" {
			return v
		}
		return def
	}
	return []distro{
		{name: "debian12", image: get("KK_CR_IMAGE_DEBIAN", "localhost/kk-live-cr-debian:run"), svc: "www-data"},
		{name: "rocky9", image: get("KK_CR_IMAGE_ROCKY", "localhost/kk-live-cr-rocky:run"), svc: "nginx"},
	}
}

// ---- one sshd container ----

type target struct {
	t       *testing.T
	d       distro
	name    string
	port    int
	hostKey ssh.PublicKey
	hostPin string // authorized_keys format
}

var seq int

func startTarget(t *testing.T, d distro) *target {
	t.Helper()
	ctrMu.Lock()
	seq++
	name := fmt.Sprintf("kk-live-cr-%s-%d-%d", d.name, os.Getpid(), seq)
	ctrMu.Unlock()
	track(name)
	if out, err := pm("run", "-d", "--name", name, "-p", "127.0.0.1::22", d.image); err != nil {
		t.Fatalf("start %s: %v: %s", name, err, out)
	}
	out, err := pm("port", name, "22")
	if err != nil {
		t.Fatalf("port: %v: %s", err, out)
	}
	port, err := strconv.Atoi(out[strings.LastIndex(out, ":")+1:])
	if err != nil {
		t.Fatalf("port parse %q", out)
	}
	tg := &target{t: t, d: d, name: name, port: port}
	deadline := time.Now().Add(60 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
		if err == nil {
			buf := make([]byte, 4)
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, _ := c.Read(buf)
			_ = c.Close()
			if n == 4 && string(buf) == "SSH-" {
				break
			}
		}
		if time.Now().After(deadline) {
			logs, _ := pm("logs", name)
			t.Fatalf("sshd never answered on %s: %s", d.name, logs)
		}
		time.Sleep(500 * time.Millisecond)
	}
	pub, err := tg.sh("cat /etc/ssh/ssh_host_ed25519_key.pub")
	if err != nil {
		t.Fatalf("host key: %v", err)
	}
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(pub))
	if err != nil {
		t.Fatalf("host key parse: %v", err)
	}
	tg.hostKey = k
	tg.hostPin = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
	return tg
}

func (g *target) logTail() string {
	out, _ := pm("logs", "--tail", "40", g.name)
	return out
}

func (g *target) stop() {
	_, _ = pm("rm", "-f", "-v", "-t", "1", g.name)
}

// sh runs a script in the container as root.
func (g *target) sh(script string) (string, error) {
	return pm("exec", g.name, "sh", "-c", script)
}

// shIn runs a script as root with stdin.
func (g *target) shIn(stdin, script string) (string, error) {
	cmd := exec.Command(podmanBin(), "exec", "-i", g.name, "sh", "-c", script)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func (g *target) must(script string) string {
	g.t.Helper()
	out, err := g.sh(script)
	if err != nil {
		g.t.Fatalf("container command failed: %v: %s", err, out)
	}
	return out
}

// readFile returns a file's bytes exactly (no trimming).
func (g *target) readFile(p string) (string, error) {
	out, err := exec.Command(podmanBin(), "exec", g.name, "cat", p).Output()
	return string(out), err
}

// putAuthorizedKeys sets the account's authorized_keys exactly.
func (g *target) putAuthorizedKeys(user, content string) {
	g.t.Helper()
	if out, err := g.shIn(content, fmt.Sprintf(
		`install -d -m 0700 -o %[1]s -g %[1]s /home/%[1]s/.ssh && cat > /home/%[1]s/.ssh/authorized_keys && chown %[1]s:%[1]s /home/%[1]s/.ssh/authorized_keys && chmod 600 /home/%[1]s/.ssh/authorized_keys`, user)); err != nil {
		g.t.Fatalf("put authorized_keys: %v: %s", err, out)
	}
}

func (g *target) setPassword(user, pw string) {
	g.t.Helper()
	if out, err := g.shIn(user+":"+pw+"\n", "chpasswd"); err != nil {
		g.t.Fatalf("chpasswd: %v: %s", err, out)
	}
}

// ---- keys and independent logins ----

type keypair struct {
	signer ssh.Signer
	pem    string
	line   string // authorized_keys line without comment or options
}

func newKey(t testing.TB) keypair {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	blk, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return keypair{signer: s, pem: string(pem.EncodeToMemory(blk)), line: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey())))}
}

// login is the harness's own SSH client. It does not use the code under test.
// It returns the output of `id -un` and whether the login worked. A pty is
// never requested.
func (g *target) login(user string, auth ssh.AuthMethod) (string, bool) {
	cc, err := ssh.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", g.port), &ssh.ClientConfig{
		User: user, Auth: []ssh.AuthMethod{auth}, HostKeyCallback: ssh.FixedHostKey(g.hostKey),
		HostKeyAlgorithms: []string{g.hostKey.Type()}, Timeout: 10 * time.Second,
	})
	if err != nil {
		return err.Error(), false
	}
	defer cc.Close()
	s, err := cc.NewSession()
	if err != nil {
		return err.Error(), false
	}
	defer s.Close()
	out, err := s.CombinedOutput("id -un")
	return strings.TrimSpace(string(out)), err == nil
}

func (g *target) keyLogin(user string, s ssh.Signer) bool {
	out, ok := g.login(user, ssh.PublicKeys(s))
	return ok && out == user
}

func (g *target) pwLogin(user, pw string) bool {
	out, ok := g.login(user, ssh.Password(pw))
	return ok && out == user
}

// runAs runs a command line over a key login as user and returns its output.
// A failed connection (not a failed command) is tried again a few times and
// reported as such, so a transient dial error is never read as a command result.
func (g *target) runAs(user string, s ssh.Signer, cmdline string) (string, error) {
	var lastErr error
	for attempt := 0; attempt < 4; attempt++ {
		if attempt > 0 {
			time.Sleep(time.Second)
		}
		cc, err := ssh.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", g.port), &ssh.ClientConfig{
			User: user, Auth: []ssh.AuthMethod{ssh.PublicKeys(s)}, HostKeyCallback: ssh.FixedHostKey(g.hostKey),
			HostKeyAlgorithms: []string{g.hostKey.Type()}, Timeout: 10 * time.Second,
		})
		if err != nil {
			lastErr = fmt.Errorf("connection: %w", err)
			continue
		}
		sess, err := cc.NewSession()
		if err != nil {
			_ = cc.Close()
			lastErr = fmt.Errorf("session: %w", err)
			continue
		}
		// CombinedOutput serialises the two streams; two writers into one
		// buffer would lose stderr, where nginx -t prints.
		out, err := sess.CombinedOutput(cmdline)
		_ = sess.Close()
		_ = cc.Close()
		return string(out), err
	}
	return "", lastErr
}

// ---- database ----

var (
	tplOnce sync.Once
	tplPath string
	tplErr  error
)

// freshDB returns a migrated SQLite file in its own data directory, named
// kryptkeeper.db so the hub's own stores (KRYPTKEEPER_DATA_DIR) open the same
// file, and a handle on it.
func freshDB(t *testing.T) (*sql.DB, string) {
	t.Helper()
	tplOnce.Do(func() {
		dir, err := os.MkdirTemp("", "kk-live-cr-tpl-")
		if err != nil {
			tplErr = err
			return
		}
		tplPath = filepath.Join(dir, "tpl.db")
		db, err := sql.Open("sqlite", "file:"+tplPath)
		if err != nil {
			tplErr = err
			return
		}
		defer db.Close()
		if err := kkdb.RunMigrations(db, "sqlite"); err != nil {
			tplErr = err
			return
		}
		_, _ = db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	})
	if tplErr != nil {
		t.Fatal(tplErr)
	}
	raw, err := os.ReadFile(tplPath)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "kryptkeeper.db")
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", "file:"+p+"?_txlock=immediate&_pragma=busy_timeout(20000)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db, dir
}

// dumpDB returns every table's rows as text, for the leak scans.
func dumpDB(db *sql.DB) string {
	rows, err := db.Query(`SELECT name FROM sqlite_master WHERE type = 'table'`)
	if err != nil {
		return ""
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
		r, err := db.Query(fmt.Sprintf(`SELECT * FROM %q`, tb))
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
			if r.Scan(ptrs...) != nil {
				continue
			}
			for _, v := range vals {
				switch x := v.(type) {
				case []byte:
					b.Write(x)
				case nil:
				default:
					fmt.Fprint(&b, x)
				}
				b.WriteByte(' ')
			}
			b.WriteByte('\n')
		}
		_ = r.Close()
	}
	return b.String()
}

// ---- a clock the Rotator, credversions and the worker share ----

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *clock { return &clock{t: time.Now().UTC().Truncate(time.Second)} }

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

var _ = context.Background
