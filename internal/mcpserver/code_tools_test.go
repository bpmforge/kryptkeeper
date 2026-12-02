// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package mcpserver

import (
	"strings"
	"testing"
)

func TestCodeToolsCallTheHubRoutes(t *testing.T) {
	f := newFakeHub(t)
	f.routes = map[string]fakeRoute{
		"/api/v1/crypto/assets/code1": {200, `{"data":{"asset":{"id":"code1","kind":"code_usage"}}}`},
		"/api/v1/crypto/assets/key1":  {200, `{"data":{"asset":{"id":"key1","kind":"key"}}}`},
		"/api/v1/crypto/assets/other": {404, `{"error":"crypto asset not found"}`},
	}
	hub := NewHubClient(f.srv.URL, "tok")

	call(t, findHandler(hub, "list_code_findings"), map[string]any{"repository": "repo-1", "severity": "high", "limit": "20", "kind": "key", "bogus": "x"})
	call(t, findHandler(hub, "list_code_findings"), map[string]any{})
	paths := strings.Join(f.paths, "\n")
	if !strings.Contains(paths, "GET /api/v1/crypto/assets?kind=code_usage&limit=20&severity=high&source=repo-1") {
		t.Errorf("filtered list path: %s", paths)
	}
	if !strings.Contains(paths, "GET /api/v1/crypto/assets?kind=code_usage&limit=50") {
		t.Errorf("default list path: %s", paths)
	}
	if strings.Contains(paths, "bogus") || strings.Contains(paths, "kind=key") {
		t.Errorf("a caller changed the kind or passed an unknown parameter: %s", paths)
	}
	if f.lastAuth != "Bearer tok" {
		t.Errorf("the hub call must carry the key's own token, got %q", f.lastAuth)
	}

	for _, limit := range []string{"201", "0", "-1", "x"} {
		if res := call(t, findHandler(hub, "list_code_findings"), map[string]any{"limit": limit}); !res.IsError {
			t.Errorf("limit %q accepted", limit)
		}
	}

	if res := call(t, findHandler(hub, "get_code_finding"), map[string]any{"id": "code1"}); res.IsError {
		t.Errorf("a code finding was refused: %+v", res)
	}
	for _, id := range []string{"key1", "other"} {
		if res := call(t, findHandler(hub, "get_code_finding"), map[string]any{"id": id}); !res.IsError {
			t.Errorf("%s: a non-code or other-tenant asset was returned as a code finding", id)
		}
	}
	if res := call(t, findHandler(hub, "get_code_finding"), map[string]any{}); !res.IsError {
		t.Error("an id is required")
	}
}

// D-334: the code tools only read, and no write tool touches code findings, so
// the assistant that drafts a fix can never approve or apply one.
func TestCodeToolsAreReadOnly(t *testing.T) {
	f := newFakeHub(t)
	hub := NewHubClient(f.srv.URL, "tok")
	want := []string{"list_code_findings", "get_code_finding"}
	for _, name := range want {
		if findHandler(hub, name) == nil {
			t.Fatalf("%s must be a read tool", name)
		}
		for _, w := range writeTools(hub) {
			if w.tool.Name == name {
				t.Fatalf("%s must not be a write tool", name)
			}
		}
	}
	var codeNamed []string
	for _, rt := range readTools(hub) {
		if strings.Contains(rt.tool.Name, "code") {
			codeNamed = append(codeNamed, rt.tool.Name)
		}
	}
	if strings.Join(codeNamed, ",") != strings.Join(want, ",") {
		t.Fatalf("code read tools: %v", codeNamed)
	}
	for _, w := range writeTools(hub) {
		n := strings.ToLower(w.tool.Name)
		if strings.Contains(n, "code") || strings.Contains(n, "finding") || strings.Contains(n, "repo") {
			t.Errorf("write tool %q touches code findings", w.tool.Name)
		}
	}
	call(t, findHandler(hub, "list_code_findings"), map[string]any{})
	call(t, findHandler(hub, "get_code_finding"), map[string]any{"id": "x"})
	for _, p := range f.paths {
		if !strings.HasPrefix(p, "GET ") {
			t.Errorf("a code tool sent %s", p)
		}
	}
}
