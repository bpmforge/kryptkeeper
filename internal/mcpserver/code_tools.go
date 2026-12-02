// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package mcpserver

import (
	"context"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"

	"github.com/mark3labs/mcp-go/mcp"
)

// W42-14 (D-334, D-348): code findings are readable by a user's own assistant
// so it can draft a pull request. Both tools only GET the hub's crypto asset
// routes, so the key's own tenant scope and RBAC apply; neither can write, and
// no code tool is registered among the proposal tools.

const (
	codeFindingKind  = "code_usage"
	codeFindingLimit = 200
	codeDefaultLimit = 50
)

// codeTools are the read tools for code scan findings.
func codeTools(hub *HubClient) []readTool {
	return []readTool{
		{
			mcp.NewTool("list_code_findings",
				mcp.WithDescription("List cryptographic findings from scanned code repositories (preview): file, line, algorithm, severity and the guidance for each. Metadata only; the hub holds no source code or key material. Read-only: use it to draft a fix in your own repository. Returns JSON (assets, next_cursor)."),
				mcp.WithString("repository", mcp.Description("repository id (crypto source id); omit for all repositories")),
				mcp.WithString("severity", mcp.Description("critical, high, medium, low or info")),
				mcp.WithString("cursor", mcp.Description("next_cursor of the previous page")),
				mcp.WithString("limit", mcp.Description("max results (default 50, at most 200)")),
			),
			func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				q := url.Values{"kind": {codeFindingKind}}
				for from, to := range map[string]string{"repository": "source", "severity": "severity", "cursor": "cursor"} {
					if v := strings.TrimSpace(req.GetString(from, "")); v != "" {
						q.Set(to, v)
					}
				}
				limit := codeDefaultLimit
				if raw := strings.TrimSpace(req.GetString("limit", "")); raw != "" {
					n, err := strconv.Atoi(raw)
					if err != nil || n < 1 || n > codeFindingLimit {
						return mcp.NewToolResultError("limit must be a whole number from 1 to 200"), nil
					}
					limit = n
				}
				q.Set("limit", strconv.Itoa(limit))
				return jsonResult(hub.get(ctx, "/crypto/assets", q))
			},
		},
		{
			mcp.NewTool("get_code_finding",
				mcp.WithDescription("Get one code finding by asset id (preview): the file and line, the rule, the algorithm, its severity, any matched certificate and the replacement guidance. Read-only. Returns JSON."),
				mcp.WithString("id", mcp.Required(), mcp.Description("code finding (crypto asset) id")),
			),
			func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				id, err := req.RequireString("id")
				if err != nil || strings.TrimSpace(id) == "" {
					return mcp.NewToolResultError("id is required"), nil
				}
				body, err := hub.get(ctx, "/crypto/assets/"+url.PathEscape(strings.TrimSpace(id)), nil)
				if err != nil {
					return jsonResult(nil, err)
				}
				// The route serves every crypto asset; this tool is for code findings only.
				var env struct {
					Data struct {
						Asset struct {
							Kind string `json:"kind"`
						} `json:"asset"`
					} `json:"data"`
				}
				if json.Unmarshal(body, &env) != nil || env.Data.Asset.Kind != codeFindingKind {
					return mcp.NewToolResultError("code finding not found"), nil
				}
				return jsonResult(body, nil)
			},
		},
	}
}
