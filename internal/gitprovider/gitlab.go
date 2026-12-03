// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package gitprovider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
)

// gitlabPaths are the only paths the GitLab client may request.
var gitlabPaths = []string{
	`/groups/[^/]+/projects`,
	`/users/[^/]+/projects`,
	`/projects/[^/]+/repository/commits/[^/]+`,
	`/projects/[^/]+/repository/archive\.tar\.gz`,
	`/personal_access_tokens/self`,
	`/user`,
	`/groups`,
	`/projects`,
}

type gitlab struct{ *base }

func newGitLab(b *base) *gitlab {
	// PRIVATE-TOKEN is the documented form for personal, project and group tokens.
	b.auth = func(r *http.Request, tok string) { r.Header.Set("PRIVATE-TOKEN", tok) }
	b.allow(gitlabPaths...)
	return &gitlab{b}
}

type glProject struct {
	Path          string          `json:"path_with_namespace"`
	WebURL        string          `json:"web_url"`
	DefaultBranch string          `json:"default_branch"`
	Archived      bool            `json:"archived"`
	ForkedFrom    json.RawMessage `json:"forked_from_project"`
	EmptyRepo     bool            `json:"empty_repo"`
	Permissions   struct {
		Project *struct {
			Level int `json:"access_level"`
		} `json:"project_access"`
		Group *struct {
			Level int `json:"access_level"`
		} `json:"group_access"`
	} `json:"permissions"`
}

// glDeveloper is the lowest role that can push.
const glDeveloper = 30

func (p glProject) writes() bool {
	return (p.Permissions.Project != nil && p.Permissions.Project.Level >= glDeveloper) ||
		(p.Permissions.Group != nil && p.Permissions.Group.Level >= glDeveloper)
}

func (g *gitlab) ListRepos(ctx context.Context, owner string, limit int) ([]Repo, error) {
	if limit <= 0 {
		limit = DefaultMaxRepos
	}
	e := url.PathEscape(owner)
	out, err := g.list(ctx, "/groups/"+e+"/projects", url.Values{"include_subgroups": {"true"}}, limit)
	if errors.Is(err, ErrNotFound) {
		out, err = g.list(ctx, "/users/"+e+"/projects", nil, limit)
	}
	return out, err
}

func (g *gitlab) list(ctx context.Context, path string, q url.Values, limit int) ([]Repo, error) {
	out := []Repo{}
	err := g.paged(ctx, path, q, "per_page", func(r io.Reader) (bool, error) {
		var page []glProject
		if err := decodeJSON(r, &page); err != nil {
			return false, err
		}
		for _, p := range page {
			fork := len(p.ForkedFrom) > 0 && string(p.ForkedFrom) != "null"
			out = append(out, Repo{FullName: p.Path, WebURL: p.WebURL, DefaultBranch: p.DefaultBranch, Archived: p.Archived, Fork: fork, Empty: p.EmptyRepo})
			if len(out) >= limit {
				return true, nil
			}
		}
		return false, nil
	})
	return out, err
}

func (g *gitlab) HeadCommit(ctx context.Context, repo, branch string) (string, error) {
	if _, _, ok := splitGitLab(repo); !ok || branch == "" {
		return "", wrap(fmt.Errorf("%w: %q", ErrNotFound, repo), g.token)
	}
	var c struct {
		ID string `json:"id"`
	}
	if _, err := g.getJSON(ctx, "/projects/"+url.PathEscape(repo)+"/repository/commits/"+url.PathEscape(branch), nil, &c); err != nil {
		return "", err
	}
	if !validSHA(c.ID) {
		return "", wrap(errors.New("gitlab: commit answer has no sha"), g.token)
	}
	return c.ID, nil
}

func (g *gitlab) Archive(ctx context.Context, repo, sha string) (io.ReadCloser, error) {
	if _, _, ok := splitGitLab(repo); !ok || !validSHA(sha) {
		return nil, wrap(fmt.Errorf("%w: %q", ErrNotFound, repo), g.token)
	}
	// LFS blobs are pointer files by design (D-371); do not pull the objects.
	return g.download(ctx, "/projects/"+url.PathEscape(repo)+"/repository/archive.tar.gz",
		url.Values{"sha": {sha}, "include_lfs_blobs": {"false"}})
}

// splitGitLab accepts namespace/project with any subgroup depth.
func splitGitLab(full string) (string, string, bool) {
	i := lastSlash(full)
	return full[:max(i, 0)], full[i+1:], i > 0 && i < len(full)-1
}

func lastSlash(s string) int {
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] == '/' {
			return i
		}
	}
	return -1
}

// TokenInfo: /personal_access_tokens/self lists a personal token's scopes
// exactly (api and write_repository can write). Whether group and project
// access tokens may call it is not documented; when it answers 404 the
// result falls back to the account's role (Developer or above) on the
// projects it can see, an upper bound.
func (g *gitlab) TokenInfo(ctx context.Context) (TokenInfo, error) {
	var self struct {
		Scopes  []string `json:"scopes"`
		Active  bool     `json:"active"`
		Revoked bool     `json:"revoked"`
	}
	info := TokenInfo{}
	_, err := g.getJSON(ctx, "/personal_access_tokens/self", nil, &self)
	switch {
	case err == nil:
		if self.Revoked || !self.Active {
			return TokenInfo{}, wrap(&StatusError{Provider: GitLab, Status: http.StatusUnauthorized, Sentinel: ErrUnauthorized}, g.token)
		}
		info.WriteKnown, info.Detection = true, "personal_access_tokens/self scopes"
		for _, s := range self.Scopes {
			if s == "api" || s == "write_repository" || s == "sudo" || s == "admin_mode" {
				info.CanWrite = true
			}
		}
	case errors.Is(err, ErrNotFound):
		info.Detection = "project-access-level"
		var projects []glProject
		if _, err := g.getJSON(ctx, "/projects", url.Values{"membership": {"true"}, "per_page": {"100"}}, &projects); err != nil {
			return TokenInfo{}, err
		}
		for _, p := range projects {
			info.CanWrite = info.CanWrite || p.writes()
		}
	default:
		return TokenInfo{}, err
	}
	var groups []struct {
		FullPath string `json:"full_path"`
	}
	if _, err := g.getJSON(ctx, "/groups", url.Values{"top_level_only": {"true"}, "min_access_level": {"10"}, "per_page": {"100"}}, &groups); err != nil {
		if err = optional(err); err != nil {
			return TokenInfo{}, err
		}
	}
	for _, gr := range groups {
		info.Owners = addOwner(info.Owners, gr.FullPath)
	}
	var me struct {
		Username string `json:"username"`
	}
	if _, err := g.getJSON(ctx, "/user", nil, &me); err != nil {
		if err = optional(err); err != nil {
			return TokenInfo{}, err
		}
	}
	info.Owners = addOwner(info.Owners, me.Username)
	return info, nil
}
