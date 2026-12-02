// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package mcpserver

import (
	"context"
	"encoding/json"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/mark3labs/mcp-go/mcp"
)

// W43-15 (D-334, D-355, D-356): automation accounts and privilege plans are
// readable by a user's own assistant. Both tools only GET the hub's access
// routes, so the key's own tenant scope and the hub's report.read and
// credential.list checks apply; neither can write, and no access tool is
// registered among the proposal tools. The hub's account and plan responses
// carry no secret and no envelope, and this adapter adds none.

const (
	accountListDefaultLimit = 50
	accountListMaxLimit     = 200
)

var (
	findingCodeRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}\.[a-z][a-z0-9_]{0,63}$`)
	planIDRE      = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
)

// accessTools are the read tools for automation accounts and privilege plans.
func accessTools(hub *HubClient) []readTool {
	return []readTool{
		{
			mcp.NewTool("list_automation_accounts",
				mcp.WithDescription("List the automation accounts (outbound credentials) the hub uses to reach hosts, connectors and cloud sources (preview): privilege class, secret age, last use, bootstrap state and open finding codes for each. Metadata only; no secret values. Read-only. Returns JSON (accounts, total_matching)."),
				mcp.WithString("finding", mcp.Description("only accounts with this open finding code, for example account.standing_superuser")),
				mcp.WithString("limit", mcp.Description("max accounts (default 50, at most 200)")),
			),
			func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				code := strings.TrimSpace(req.GetString("finding", ""))
				if code != "" && !findingCodeRE.MatchString(code) {
					return mcp.NewToolResultError("finding must be a finding code such as account.standing_superuser"), nil
				}
				limit := accountListDefaultLimit
				if raw := strings.TrimSpace(req.GetString("limit", "")); raw != "" {
					n, err := strconv.Atoi(raw)
					if err != nil || n < 1 || n > accountListMaxLimit {
						return mcp.NewToolResultError("limit must be a whole number from 1 to 200"), nil
					}
					limit = n
				}
				body, err := hub.get(ctx, "/access/accounts", nil)
				if err != nil {
					return jsonResult(nil, err)
				}
				out, err := filterAccounts(body, code, limit)
				if err != nil {
					return mcp.NewToolResultErrorFromErr("hub response unreadable", err), nil
				}
				return jsonResult(out, nil)
			},
		},
		{
			mcp.NewTool("get_privilege_plan",
				mcp.WithDescription("Get a privilege plan snapshot (preview): the proposal to replace root and unrestricted sudo with least-privilege accounts, per host, with its SHA-256. A proposal only; Kryptkeeper runs none of it. Read-only. Returns JSON, or Markdown with format=md."),
				mcp.WithString("id", mcp.Description("snapshot id; omit for the latest")),
				mcp.WithString("format", mcp.Description("json (default) or md")),
			),
			func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				format := strings.TrimSpace(req.GetString("format", "json"))
				if format == "" {
					format = "json"
				}
				if format != "json" && format != "md" {
					return mcp.NewToolResultError("format must be json or md"), nil
				}
				id := strings.TrimSpace(req.GetString("id", ""))
				if id != "" && !planIDRE.MatchString(id) {
					return mcp.NewToolResultError("id is not a privilege plan id"), nil
				}
				if id == "" {
					list, err := hub.get(ctx, "/access/privilege-plans", nil)
					if err != nil {
						return jsonResult(nil, err)
					}
					if id = latestPlanID(list); id == "" {
						return mcp.NewToolResultError("no privilege plan snapshot"), nil
					}
				}
				body, err := hub.get(ctx, "/access/privilege-plans/"+url.PathEscape(id), url.Values{"format": {format}})
				if err != nil {
					return jsonResult(nil, err)
				}
				if format == "md" {
					return mcp.NewToolResultText(wrapUntrustedAs(body, "markdown")), nil
				}
				return jsonResult(body, nil)
			},
		},
	}
}

// filterAccounts keeps the accounts that carry code (all when empty), at most
// limit of them, and reports how many matched before the cut.
func filterAccounts(body []byte, code string, limit int) ([]byte, error) {
	var env struct {
		Data struct {
			Accounts []json.RawMessage `json:"accounts"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return nil, err
	}
	kept := []json.RawMessage{}
	matching := 0
	for _, raw := range env.Data.Accounts {
		if code != "" {
			var a struct {
				Findings []string `json:"findings"`
			}
			if json.Unmarshal(raw, &a) != nil || !contains(a.Findings, code) {
				continue
			}
		}
		matching++
		if len(kept) < limit {
			kept = append(kept, raw)
		}
	}
	return json.Marshal(map[string]any{"data": map[string]any{"accounts": kept, "total_matching": matching}})
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// latestPlanID reads the newest id from the hub's snapshot list, which is
// newest first and already limited to the caller's tenant.
func latestPlanID(body []byte) string {
	var env struct {
		Data struct {
			Plans []struct {
				ID string `json:"id"`
			} `json:"plans"`
		} `json:"data"`
	}
	if json.Unmarshal(body, &env) != nil || len(env.Data.Plans) == 0 {
		return ""
	}
	return env.Data.Plans[0].ID
}
