// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package gitprovider

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
)

// giteaPaths are the only paths the Gitea client may request.
var giteaPaths = []string{
	`/orgs/[^/]+/repos`,
	`/users/[^/]+/repos`,
	`/repos/[^/]+/[^/]+/branches/[^/]+`,
	`/repos/[^/]+/[^/]+/archive/[0-9a-f]{40,64}\.tar\.gz`,
	`/user`,
	`/user/orgs`,
	`/user/repos`,
}

type gitea struct{ *base }

func newGitea(b *base) *gitea {
	b.auth = func(r *http.Request, tok string) { r.Header.Set("Authorization", "token "+tok) }
	b.allow(giteaPaths...)
	return &gitea{b}
}

type gtRepo struct {
	FullName      string `json:"full_name"`
	HTMLURL       string `json:"html_url"`
	DefaultBranch string `json:"default_branch"`
	Archived      bool   `json:"archived"`
	Fork          bool   `json:"fork"`
	Empty         bool   `json:"empty"`
	Permissions   struct {
		Admin bool `json:"admin"`
		Push  bool `json:"push"`
	} `json:"permissions"`
}

func (g *gitea) ListRepos(ctx context.Context, owner string, limit int) ([]Repo, error) {
	if limit <= 0 {
		limit = DefaultMaxRepos
	}
	e := url.PathEscape(owner)
	out, err := g.list(ctx, "/orgs/"+e+"/repos", limit)
	if errors.Is(err, ErrNotFound) {
		out, err = g.list(ctx, "/users/"+e+"/repos", limit)
	}
	return out, err
}

func (g *gitea) list(ctx context.Context, path string, limit int) ([]Repo, error) {
	out := []Repo{}
	// Gitea names the page size "limit" and may cap it below 100 (MAX_RESPONSE_ITEMS);
	// paging follows the Link header, not the page length.
	err := g.paged(ctx, path, nil, "limit", func(r io.Reader) (bool, error) {
		var page []gtRepo
		if err := decodeJSON(r, &page); err != nil {
			return false, err
		}
		for _, p := range page {
			out = append(out, Repo{FullName: p.FullName, WebURL: p.HTMLURL, DefaultBranch: p.DefaultBranch, Archived: p.Archived, Fork: p.Fork, Empty: p.Empty})
			if len(out) >= limit {
				return true, nil
			}
		}
		return false, nil
	})
	return out, err
}

func (g *gitea) HeadCommit(ctx context.Context, repo, branch string) (string, error) {
	o, n, ok := splitRepo(repo)
	if !ok || branch == "" {
		return "", wrap(fmt.Errorf("%w: %q", ErrNotFound, repo), g.token)
	}
	var b struct {
		Commit struct {
			ID string `json:"id"`
		} `json:"commit"`
	}
	if _, err := g.getJSON(ctx, "/repos/"+url.PathEscape(o)+"/"+url.PathEscape(n)+"/branches/"+url.PathEscape(branch), nil, &b); err != nil {
		return "", err
	}
	if !validSHA(b.Commit.ID) {
		return "", wrap(errors.New("gitea: branch answer has no commit id"), g.token)
	}
	return b.Commit.ID, nil
}

func (g *gitea) Archive(ctx context.Context, repo, sha string) (io.ReadCloser, error) {
	o, n, ok := splitRepo(repo)
	if !ok || !validSHA(sha) {
		return nil, wrap(fmt.Errorf("%w: %q", ErrNotFound, repo), g.token)
	}
	return g.download(ctx, "/repos/"+url.PathEscape(o)+"/"+url.PathEscape(n)+"/archive/"+sha+".tar.gz", nil)
}

// TokenInfo: Gitea has no endpoint that reports a token's scopes (listing
// tokens needs the account password), so write capability is an upper bound
// from the account's push or admin permission on the repositories listed.
// Owners come from whichever of /user, /user/orgs and /user/repos the
// token's scopes allow.
func (g *gitea) TokenInfo(ctx context.Context) (TokenInfo, error) {
	info := TokenInfo{Detection: "repository-permissions"}
	var me struct {
		Login string `json:"login"`
	}
	if _, err := g.getJSON(ctx, "/user", nil, &me); err != nil {
		if errors.Is(err, ErrUnauthorized) || errors.Is(err, ErrRateLimited) {
			return TokenInfo{}, err
		}
		if err = optional(err); err != nil {
			return TokenInfo{}, err
		}
	}
	info.Owners = addOwner(info.Owners, me.Login)
	var orgs []struct {
		Name string `json:"username"`
	}
	if _, err := g.getJSON(ctx, "/user/orgs", url.Values{"limit": {"50"}}, &orgs); err != nil {
		if err = optional(err); err != nil {
			return TokenInfo{}, err
		}
	}
	for _, o := range orgs {
		info.Owners = addOwner(info.Owners, o.Name)
	}
	var repos []gtRepo
	if _, err := g.getJSON(ctx, "/user/repos", url.Values{"limit": {"50"}}, &repos); err != nil {
		if err = optional(err); err != nil {
			return TokenInfo{}, err
		}
	}
	for _, r := range repos {
		info.CanWrite = info.CanWrite || r.Permissions.Push || r.Permissions.Admin
		info.Owners = addOwner(info.Owners, ownerOf(r.FullName))
	}
	return info, nil
}
