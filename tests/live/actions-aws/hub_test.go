// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package actionsaws_test

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sync"
	"testing"
	"time"
)

const (
	pepper    = "actions-live-pepper-32-characters!!"
	pollEvery = 500 * time.Millisecond
)

// ---- identities: three named principals, none of them the bootstrap token ----

// idents builds APP_API_KEYS_JSON and the bearer tokens. The bootstrap token
// and any key minted with it can propose but never approve, so the two humans
// who approve each other's work are named keys (same recipe as
// tests/live/issuance-approval/run.sh).
func idents(t *testing.T, specs [][2]string) (jsonEnv string, tokens map[string]string) {
	t.Helper()
	tokens = map[string]string{}
	var entries []map[string]any
	for _, s := range specs {
		name, role := s[0], s[1]
		raw := make([]byte, 24)
		if _, err := rand.Read(raw); err != nil {
			t.Fatal(err)
		}
		secret := hex.EncodeToString(raw)
		mac := hmac.New(sha256.New, []byte(pepper))
		mac.Write([]byte(secret))
		kid := "act" + name
		entries = append(entries, map[string]any{
			"name": name, "kid": kid, "secret_verifier": hex.EncodeToString(mac.Sum(nil)),
			"principal_id": name, "role": role, "active": true,
		})
		tokens[name] = "kk_" + kid + "_" + secret
	}
	b, _ := json.Marshal(entries)
	return string(b), tokens
}

// ---- the hub process ----

type hub struct {
	t       *testing.T
	bin     string
	dir     string // KRYPTKEEPER_DATA_DIR
	port    int
	base    string
	cmd     *exec.Cmd
	logPath string
	baseEnv []string
	tokens  map[string]string

	capMu sync.Mutex
	cap   bytes.Buffer // every API response body the harness read, for the leak scan
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for ; dir != "/"; dir = filepath.Dir(dir) {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
	}
	t.Fatal("go.mod not found")
	return ""
}

func buildHub(t *testing.T, dir string) string {
	t.Helper()
	bin := filepath.Join(dir, "kryptkeeper")
	build := exec.Command("go", "build", "-o", bin, "./cmd/kryptkeeper")
	build.Dir = repoRoot(t)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build hub: %v\n%s", err, out)
	}
	return bin
}

// start launches the hub on the same data directory and port every time, so a
// restart is a restart: the database, the credential store and any run a kill
// left behind are all still there. extra overrides or adds environment.
func (h *hub) start(extra ...string) {
	h.t.Helper()
	env := append([]string{}, h.baseEnv...)
	env = append(env, extra...)
	logFile, err := os.OpenFile(h.logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		h.t.Fatal(err)
	}
	cmd := exec.Command(h.bin)
	cmd.Env = env
	cmd.Stdout, cmd.Stderr = logFile, logFile
	if err := cmd.Start(); err != nil {
		h.t.Fatal(err)
	}
	h.cmd = cmd
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		if resp, err := http.Get(h.base + "/readyz"); err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(pollEvery)
	}
	h.t.Fatalf("hub not ready on %s (see %s)", h.base, h.logPath)
}

// kill is SIGKILL: the way a crash or an operator's kill -9 ends the process.
func (h *hub) kill() {
	if h.cmd != nil && h.cmd.Process != nil {
		_ = h.cmd.Process.Kill()
		_, _ = h.cmd.Process.Wait()
		h.cmd = nil
	}
}

func (h *hub) logTail(n int) string {
	b, _ := os.ReadFile(h.logPath)
	if len(b) > n {
		b = b[len(b)-n:]
	}
	return string(b)
}

// call sends one API request as the named principal and records the body.
func (h *hub) call(who, method, path string, body any) (int, []byte) {
	h.t.Helper()
	var rdr io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rdr = bytes.NewReader(raw)
	}
	req, _ := http.NewRequest(method, h.base+"/api/v1"+path, rdr)
	req.Header.Set("Authorization", "Bearer "+h.tokens[who])
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 60 * time.Second}).Do(req)
	if err != nil {
		h.t.Fatalf("%s %s as %s: %v", method, path, who, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	h.capMu.Lock()
	fmt.Fprintf(&h.cap, "%s %s %d\n%s\n", method, path, resp.StatusCode, raw)
	h.capMu.Unlock()
	return resp.StatusCode, raw
}

func (h *hub) captured() []byte {
	h.capMu.Lock()
	defer h.capMu.Unlock()
	return append([]byte(nil), h.cap.Bytes()...)
}

// ---- small JSON helpers ----

func asMap(b []byte) map[string]any {
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	return m
}

// dig walks nested objects: dig(m, "data", "plan_view", "plan_hash").
func dig(m map[string]any, path ...string) any {
	var cur any = m
	for _, p := range path {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = mm[p]
	}
	return cur
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

var runIDRe = regexp.MustCompile(`"run_id"\s*:\s*"([^"]+)"`)

func runIDIn(b []byte) string {
	if m := runIDRe.FindSubmatch(b); m != nil {
		return string(m[1])
	}
	return ""
}

// ---- run view, as GET /api/v1/actions/runs/{id} answers it ----

type runView struct {
	ID         string `json:"id"`
	State      string `json:"state"`
	ActionType string `json:"action_type"`
	ErrorClass string `json:"error_class"`
	PlanHash   string `json:"plan_hash"`
	Steps      []struct {
		Phase      string `json:"phase"`
		N          int    `json:"n"`
		State      string `json:"state"`
		ErrorClass string `json:"error_class"`
	} `json:"steps"`
	Undo []struct {
		Phase string `json:"phase"`
		N     int    `json:"n"`
		State string `json:"state"`
	} `json:"undo"`
	Verify *struct {
		OK         bool     `json:"ok"`
		Mismatches []string `json:"mismatches"`
	} `json:"verify"`
	CanUndo bool `json:"can_undo"`
}

func (r runView) String() string {
	v := "none"
	if r.Verify != nil {
		v = fmt.Sprintf("ok=%v mismatches=%v", r.Verify.OK, r.Verify.Mismatches)
	}
	return fmt.Sprintf("run %s state=%s error_class=%q steps=%d undo_steps=%d verify={%s}", r.ID, r.State, r.ErrorClass, len(r.Steps), len(r.Undo), v)
}

var terminalStates = map[string]bool{"done": true, "rolled_back": true, "needs_attention": true, "precondition_failed": true, "cancelled": true}

func (h *hub) run(id string) (runView, int) {
	status, body := h.call("alice", http.MethodGet, "/actions/runs/"+id, nil)
	var out struct {
		Data runView `json:"data"`
	}
	_ = json.Unmarshal(body, &out)
	return out.Data, status
}

// waitRun polls until the run is terminal or the deadline passes. The last
// view comes back either way, so a failure message can name error_class and
// the verify mismatches.
func (h *hub) waitRun(id string, within time.Duration) (runView, bool) {
	deadline := time.Now().Add(within)
	var last runView
	for time.Now().Before(deadline) {
		v, status := h.run(id)
		if status == http.StatusOK {
			last = v
			if terminalStates[v.State] {
				return v, true
			}
		}
		time.Sleep(pollEvery)
	}
	return last, false
}

// waitState polls until the run reaches one of the states (terminal or not).
func (h *hub) waitState(id string, within time.Duration, states ...string) (runView, bool) {
	deadline := time.Now().Add(within)
	var last runView
	for time.Now().Before(deadline) {
		v, status := h.run(id)
		if status == http.StatusOK {
			last = v
			for _, s := range states {
				if v.State == s {
					return v, true
				}
			}
		}
		time.Sleep(pollEvery)
	}
	return last, false
}

func (h *hub) runCount() int {
	status, body := h.call("alice", http.MethodGet, "/actions/runs?limit=200", nil)
	if status != http.StatusOK {
		h.t.Fatalf("list runs: %d %s", status, body)
	}
	var out struct {
		Data []json.RawMessage `json:"data"`
	}
	_ = json.Unmarshal(body, &out)
	return len(out.Data)
}

// ---- the action API ----

type proposal struct {
	ID, Hash string
	Status   int
	Body     []byte
}

func (h *hub) dryRun(who, assetID, typ string) (hash string, status int, body []byte) {
	status, body = h.call(who, http.MethodPost, "/actions/dry-run", map[string]string{"asset_id": assetID, "action_type": typ})
	return str(dig(asMap(body), "data", "plan_hash")), status, body
}

func (h *hub) propose(who, assetID, typ string) proposal {
	status, body := h.call(who, http.MethodPost, "/actions/proposals", map[string]string{"asset_id": assetID, "action_type": typ, "rationale": "actions-aws live harness"})
	m := asMap(body)
	return proposal{ID: str(dig(m, "data", "id")), Hash: str(dig(m, "data", "plan_view", "plan_hash")), Status: status, Body: body}
}

func (h *hub) approve(who, id, hash string) (int, []byte) {
	var body any
	if hash != "" {
		body = map[string]string{"plan_hash": hash}
	}
	return h.call(who, http.MethodPost, "/pending-actions/"+id+"/approve", body)
}

func (h *hub) reject(who, id string) (int, []byte) {
	return h.call(who, http.MethodPost, "/pending-actions/"+id+"/reject", nil)
}

func (h *hub) pendingStatus(id string) string {
	status, body := h.call("alice", http.MethodGet, "/pending-actions", nil)
	if status != http.StatusOK {
		return fmt.Sprintf("list failed %d", status)
	}
	var out struct {
		Data []struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		} `json:"data"`
	}
	_ = json.Unmarshal(body, &out)
	for _, p := range out.Data {
		if p.ID == id {
			return p.Status
		}
	}
	return "absent"
}

// ---- the inventory ----

type asset struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	NativeID string `json:"native_id"`
	Subtype  string `json:"subtype"`
}

func (h *hub) assets() []asset {
	var all []asset
	cursor := ""
	for range 50 {
		status, body := h.call("alice", http.MethodGet, "/crypto/assets?limit=500&cursor="+cursor, nil)
		if status != http.StatusOK {
			h.t.Fatalf("list assets: %d %s", status, body)
		}
		var out struct {
			Data struct {
				Assets []asset `json:"assets"`
				Next   string  `json:"next_cursor"`
			} `json:"data"`
		}
		if err := json.Unmarshal(body, &out); err != nil {
			h.t.Fatal(err)
		}
		all = append(all, out.Data.Assets...)
		if out.Data.Next == "" {
			return all
		}
		cursor = out.Data.Next
	}
	h.t.Fatal("assets did not page out")
	return nil
}

func findAsset(all []asset, subtype, nativeOrName string) *asset {
	for i := range all {
		if all[i].Subtype == subtype && (all[i].NativeID == nativeOrName || all[i].Name == nativeOrName) {
			return &all[i]
		}
	}
	return nil
}

type sourceView struct {
	ID         string `json:"id"`
	Status     string `json:"last_status"`
	ErrorClass string `json:"last_error_class"`
	Running    bool   `json:"running"`
	LastRunAt  string `json:"last_run_at"`
}

func (h *hub) source(id string) sourceView {
	status, body := h.call("alice", http.MethodGet, "/crypto/sources/"+id, nil)
	if status != http.StatusOK {
		h.t.Fatalf("get source: %d %s", status, body)
	}
	var out struct {
		Data sourceView `json:"data"`
	}
	_ = json.Unmarshal(body, &out)
	return out.Data
}

func (h *hub) refresh(id string) sourceView {
	before := h.source(id).LastRunAt
	if status, body := h.call("alice", http.MethodPost, "/crypto/sources/"+id+"/refresh", nil); status != http.StatusAccepted {
		h.t.Fatalf("refresh: %d %s", status, body)
	}
	deadline := time.Now().Add(3 * time.Minute)
	for time.Now().Before(deadline) {
		s := h.source(id)
		if !s.Running && s.LastRunAt != "" && s.LastRunAt != before {
			return s
		}
		time.Sleep(pollEvery)
	}
	h.t.Fatal("refresh did not finish")
	return sourceView{}
}

// createCredential stores a cloud_iam credential and returns its id.
func (h *hub) createCredential(name string, payload map[string]string) string {
	status, body := h.call("alice", http.MethodPost, "/credentials", map[string]any{
		"name": name, "credential_type": "cloud_iam", "payload": payload,
	})
	if status != http.StatusCreated && status != http.StatusOK {
		h.t.Fatalf("create credential %s: %d %s", name, status, body)
	}
	id := str(dig(asMap(body), "data", "id"))
	if id == "" {
		h.t.Fatalf("credential %s: no id in %s", name, body)
	}
	return id
}

func (h *hub) createSource(name, credRef, endpoint string) string {
	status, body := h.call("alice", http.MethodPost, "/crypto/sources", map[string]any{
		"provider": "aws", "name": name, "scope": map[string]any{"regions": []string{region}},
		"credential_ref": credRef, "endpoint_url": endpoint, "schedule_minutes": 10080,
	})
	if status != http.StatusCreated {
		h.t.Fatalf("create source: %d %s", status, body)
	}
	id := str(dig(asMap(body), "data", "id"))
	if id == "" {
		h.t.Fatalf("source: no id in %s", body)
	}
	return id
}

// patchSettings is PATCH /api/v1/actions/settings.
func (h *hub) patchSettings(who string, body any) (int, []byte) {
	return h.call(who, http.MethodPatch, "/actions/settings", body)
}

func (h *hub) auditDump() []byte {
	var all bytes.Buffer
	prev := ""
	for page := 0; page < 40; page++ {
		status, body := h.call("alice", http.MethodGet, fmt.Sprintf("/audit?limit=200&offset=%d", page*200), nil)
		if status != http.StatusOK {
			fmt.Fprintf(&all, "audit page %d status %d\n", page, status)
			break
		}
		if string(body) == prev || !hasListItems(body) {
			break
		}
		prev = string(body)
		all.Write(body)
		all.WriteByte('\n')
	}
	return all.Bytes()
}

// hasListItems reports whether an API answer carries a non-empty list under
// data (directly or under one key).
func hasListItems(b []byte) bool {
	m := asMap(b)
	switch d := m["data"].(type) {
	case []any:
		return len(d) > 0
	case map[string]any:
		for _, v := range d {
			if l, ok := v.([]any); ok && len(l) > 0 {
				return true
			}
		}
	}
	return false
}
