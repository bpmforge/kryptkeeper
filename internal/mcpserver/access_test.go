// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package mcpserver

import (
	"encoding/json"
	"strings"
	"testing"
)

const accessAccountsBody = `{"data":{"accounts":[
 {"credential_id":"c1","name":"deploy","findings":["account.standing_superuser","account.unused"]},
 {"credential_id":"c2","name":"backup","findings":["account.unused"]},
 {"credential_id":"c3","name":"ci","findings":[]}]}}`

func TestListAutomationAccountsFiltersAndLimits(t *testing.T) {
	f := newFakeHub(t)
	f.routes = map[string]fakeRoute{"/api/v1/access/accounts": {200, accessAccountsBody}}
	hub := NewHubClient(f.srv.URL, "tok")
	h := findHandler(hub, "list_automation_accounts")

	type out struct {
		Data struct {
			Accounts      []map[string]any `json:"accounts"`
			TotalMatching int              `json:"total_matching"`
		} `json:"data"`
	}
	run := func(args map[string]any) out {
		t.Helper()
		res := call(t, h, args)
		if res.IsError {
			t.Fatalf("%v: %s", args, rawResultText(res))
		}
		if !strings.HasPrefix(rawResultText(res), UntrustedPreamble) {
			t.Fatal("result is not wrapped as untrusted data")
		}
		var o out
		if err := json.Unmarshal([]byte(resultText(res)), &o); err != nil {
			t.Fatal(err)
		}
		return o
	}
	if o := run(map[string]any{}); len(o.Data.Accounts) != 3 || o.Data.TotalMatching != 3 {
		t.Errorf("all: %+v", o)
	}
	if o := run(map[string]any{"finding": "account.unused"}); len(o.Data.Accounts) != 2 || o.Data.TotalMatching != 2 {
		t.Errorf("unused: %+v", o)
	}
	if o := run(map[string]any{"finding": "account.standing_superuser"}); len(o.Data.Accounts) != 1 || o.Data.Accounts[0]["credential_id"] != "c1" {
		t.Errorf("standing: %+v", o)
	}
	if o := run(map[string]any{"limit": "1"}); len(o.Data.Accounts) != 1 || o.Data.TotalMatching != 3 {
		t.Errorf("limit: %+v", o)
	}
	for _, bad := range []map[string]any{{"limit": "0"}, {"limit": "201"}, {"limit": "x"}, {"finding": "../x"}, {"finding": "no_dot"}} {
		if !call(t, h, bad).IsError {
			t.Errorf("%v accepted", bad)
		}
	}
	for _, p := range f.paths {
		if p != "GET /api/v1/access/accounts" {
			t.Errorf("unexpected hub call %s", p)
		}
	}
	if f.lastAuth != "Bearer tok" {
		t.Errorf("the hub call must carry the key's own token, got %q", f.lastAuth)
	}
}

func TestGetPrivilegePlanLatestIDAndFormat(t *testing.T) {
	f := newFakeHub(t)
	f.routes = map[string]fakeRoute{
		"/api/v1/access/privilege-plans":          {200, `{"data":{"plans":[{"id":"plan-new"},{"id":"plan-old"}]}}`},
		"/api/v1/access/privilege-plans/plan-new": {200, `{"data":{"id":"plan-new","sha256":"abc"}}`},
		"/api/v1/access/privilege-plans/plan-old": {200, "# Privilege plan plan-old\n\n```\ncmd\n```\n"},
		"/api/v1/access/privilege-plans/other":    {404, `{"error":"privilege plan not found"}`},
	}
	hub := NewHubClient(f.srv.URL, "tok")
	h := findHandler(hub, "get_privilege_plan")

	if res := call(t, h, map[string]any{}); res.IsError || !strings.Contains(resultText(res), `"sha256":"abc"`) {
		t.Fatalf("latest: %s", rawResultText(res))
	}
	if !strings.Contains(strings.Join(f.paths, "\n"), "GET /api/v1/access/privilege-plans/plan-new?format=json") {
		t.Errorf("latest did not resolve to the newest id: %v", f.paths)
	}
	md := call(t, h, map[string]any{"id": "plan-old", "format": "md"})
	raw := rawResultText(md)
	if md.IsError || !strings.HasPrefix(raw, UntrustedPreamble) || !strings.Contains(raw, "````markdown\n# Privilege plan plan-old") {
		t.Errorf("markdown: %q", raw)
	}
	// Another tenant's id is a hub 404, surfaced as an error and not retried elsewhere.
	if res := call(t, h, map[string]any{"id": "other"}); !res.IsError {
		t.Error("an id the hub does not serve was returned")
	}
	for _, bad := range []map[string]any{{"format": "csv"}, {"id": "../x"}, {"id": "a/b"}} {
		if !call(t, h, bad).IsError {
			t.Errorf("%v accepted", bad)
		}
	}

	f.routes["/api/v1/access/privilege-plans"] = fakeRoute{200, `{"data":{"plans":[]}}`}
	if res := call(t, h, map[string]any{}); !res.IsError || !strings.Contains(rawResultText(res), "no privilege plan snapshot") {
		t.Errorf("empty list: %s", rawResultText(res))
	}
}

// D-334: the assistant that reads accounts and plans can never change either.
func TestAccessToolsAreReadOnly(t *testing.T) {
	f := newFakeHub(t)
	hub := NewHubClient(f.srv.URL, "tok")
	for _, name := range []string{"list_automation_accounts", "get_privilege_plan"} {
		if findHandler(hub, name) == nil {
			t.Fatalf("%s must be a read tool", name)
		}
		for _, w := range writeTools(hub) {
			if w.tool.Name == name {
				t.Fatalf("%s must not be a write tool", name)
			}
		}
	}
	for _, w := range writeTools(hub) {
		n := strings.ToLower(w.tool.Name)
		if strings.Contains(n, "account") || strings.Contains(n, "plan") {
			t.Errorf("write tool %q touches accounts or plans", w.tool.Name)
		}
	}
	call(t, findHandler(hub, "list_automation_accounts"), map[string]any{})
	call(t, findHandler(hub, "get_privilege_plan"), map[string]any{"id": "plan-x"})
	for _, p := range f.paths {
		if !strings.HasPrefix(p, "GET ") {
			t.Errorf("an access tool sent %s", p)
		}
	}
}
