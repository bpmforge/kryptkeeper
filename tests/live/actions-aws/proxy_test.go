// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package actionsaws_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// proxy is the harness's TLS pass-through between the hub and the emulator.
// The hub's source names the proxy as its endpoint, so every call the action
// stack makes crosses it. It does four things, and nothing else:
//
//   - records every forwarded call (operation, resource, status), which is how
//     the checks count writes ("a dry run made none", "the kill switch let none
//     through");
//   - holds the next call of one operation without forwarding it, so a run can
//     be parked mid-step while the hub is killed (the held call is dropped, never
//     forwarded);
//   - runs a hook right after a write has been forwarded and before the answer
//     goes back to the hub (a second client changing the state between execute
//     and verify);
//   - rewrites GetKeyRotationStatus answers to "disabled" while a run on the
//     named key is in verifying, so verify disagrees with a state that really is
//     enabled and the undo has real work to do.
type proxy struct {
	srv *httptest.Server

	mu       sync.Mutex
	calls    []call
	holdOp   string
	heldN    int
	onWrite  func(op, res string)
	lieKey   string // key id fragment; empty means no lying
	lieOn    func() bool
	lieCount int
	needle   string
	needleN  int
}

type call struct {
	Op     string
	Res    string
	Write  bool
	Status int
}

type infoKey struct{}

type info struct{ op, res string }

func opOf(r *http.Request) string {
	if t := r.Header.Get("X-Amz-Target"); t != "" {
		if i := strings.LastIndex(t, "."); i >= 0 {
			return t[i+1:]
		}
		return t
	}
	q := r.URL.Query()
	for _, k := range []string{"encryption", "location"} {
		if _, ok := q[k]; ok {
			return r.Method + ":" + k
		}
	}
	return r.Method
}

func isWrite(op string) bool {
	switch op {
	case "EnableKeyRotation", "DisableKeyRotation", "PUT:encryption", "DELETE:encryption":
		return true
	}
	return false
}

// keyID is the part of a key ARN or id that both spellings share.
func keyID(s string) string {
	if i := strings.LastIndex(s, "key/"); i >= 0 {
		return s[i+4:]
	}
	return s
}

func newProxy(t *testing.T, tg target) *proxy {
	t.Helper()
	upstream, _ := url.Parse(tg.endpoint)
	rp := httputil.NewSingleHostReverseProxy(upstream)
	rp.Transport = httpsClient(t, tg.caPath).Transport
	p := &proxy{}
	rp.ModifyResponse = func(resp *http.Response) error {
		in, _ := resp.Request.Context().Value(infoKey{}).(info)
		w := isWrite(in.op)
		p.mu.Lock()
		p.calls = append(p.calls, call{Op: in.op, Res: in.res, Write: w, Status: resp.StatusCode})
		hook := p.onWrite
		lie := in.op == "GetKeyRotationStatus" && p.lieKey != "" && strings.Contains(in.res, p.lieKey) && p.lieOn != nil
		lieOn := p.lieOn
		p.mu.Unlock()
		if w && resp.StatusCode < 300 && hook != nil {
			hook(in.op, in.res)
		}
		if lie && resp.StatusCode == http.StatusOK && lieOn() {
			raw, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil {
				return err
			}
			var m map[string]any
			if json.Unmarshal(raw, &m) == nil {
				m["KeyRotationEnabled"] = false
				delete(m, "RotationPeriodInDays")
				delete(m, "NextRotationDate")
				raw, _ = json.Marshal(m)
				p.mu.Lock()
				p.lieCount++
				p.mu.Unlock()
			}
			resp.Body = io.NopCloser(bytes.NewReader(raw))
			resp.ContentLength = int64(len(raw))
			resp.Header.Set("Content-Length", strconv.Itoa(len(raw)))
		}
		return nil
	}
	p.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		op := opOf(r)
		res := ""
		var raw []byte
		if r.Body != nil {
			raw, _ = io.ReadAll(io.LimitReader(r.Body, 1<<20))
			_ = r.Body.Close()
			r.Body = io.NopCloser(bytes.NewReader(raw))
		}
		if r.Header.Get("X-Amz-Target") != "" {
			var m struct {
				KeyID string `json:"KeyId"`
			}
			_ = json.Unmarshal(raw, &m)
			res = m.KeyID
		} else if seg := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/"), "/", 2); len(seg) > 0 {
			res = seg[0]
		}
		p.scanForNeedle(r, raw)
		p.mu.Lock()
		hold := p.holdOp != "" && p.holdOp == op
		if hold {
			p.holdOp = ""
			p.heldN++
		}
		p.mu.Unlock()
		if hold {
			// Parked: never forwarded. The hub is killed while this waits.
			select {
			case <-r.Context().Done():
			case <-time.After(3 * time.Minute):
			}
			http.Error(w, "held by the harness and dropped", http.StatusBadGateway)
			return
		}
		rp.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), infoKey{}, info{op: op, res: res})))
	}))
	t.Cleanup(p.srv.Close)
	return p
}

func (p *proxy) host() string { return strings.TrimPrefix(p.srv.URL, "https://") }

// armHold parks the next call of op (one only).
func (p *proxy) armHold(op string) {
	p.mu.Lock()
	p.holdOp, p.heldN = op, 0
	p.mu.Unlock()
}

func (p *proxy) disarmHold() {
	p.mu.Lock()
	p.holdOp = ""
	p.mu.Unlock()
}

func (p *proxy) held() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.heldN
}

func (p *proxy) waitHeld(within time.Duration) bool {
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if p.held() > 0 {
			return true
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false
}

func (p *proxy) setOnWrite(f func(op, res string)) {
	p.mu.Lock()
	p.onWrite = f
	p.mu.Unlock()
}

func (p *proxy) setLie(keyFragment string, on func() bool) {
	p.mu.Lock()
	p.lieKey, p.lieOn, p.lieCount = keyFragment, on, 0
	p.mu.Unlock()
}

func (p *proxy) lied() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.lieCount
}

// mark is a position in the call log.
func (p *proxy) mark() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.calls)
}

// writesSince counts forwarded, successful writes on one resource (a bucket
// name or a key id fragment) since the mark, and lists their operations.
func (p *proxy) writesSince(mark int, res string) (n int, ops []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.calls[mark:] {
		if c.Write && c.Status < 300 && (c.Res == res || (res != "" && strings.Contains(c.Res, res))) {
			n++
			ops = append(ops, c.Op)
		}
	}
	return n, ops
}

// anyWritesSince counts every forwarded write since the mark.
func (p *proxy) anyWritesSince(mark int) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, c := range p.calls[mark:] {
		if c.Write && c.Status < 300 {
			n++
		}
	}
	return n
}

// ---- emulator gate and TLS ----

func httpsClient(t *testing.T, caPath string) *http.Client {
	t.Helper()
	raw, err := os.ReadFile(caPath)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(raw) {
		t.Fatalf("%s holds no certificate", caPath)
	}
	return &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
}

// watch makes the proxy count requests that carry the needle in a header or body.
func (p *proxy) watch(needle string) {
	p.mu.Lock()
	p.needle = needle
	p.mu.Unlock()
}

func (p *proxy) scanForNeedle(r *http.Request, body []byte) {
	p.mu.Lock()
	needle := p.needle
	p.mu.Unlock()
	if needle == "" {
		return
	}
	hit := bytes.Contains(body, []byte(needle)) || strings.Contains(r.URL.String(), needle)
	for _, vs := range r.Header {
		for _, v := range vs {
			if strings.Contains(v, needle) {
				hit = true
			}
		}
	}
	if hit {
		p.mu.Lock()
		p.needleN++
		p.mu.Unlock()
	}
}

func (p *proxy) needleHits() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.needleN
}
