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
	"strings"
)

// githubPaths are the only paths the GitHub client may request.
var githubPaths = []string{
	`/orgs/[^/]+/repos`,
	`/users/[^/]+/repos`,
	`/repos/[^/]+/[^/]+/commits/heads/.+`,
	`/repos/[^/]+/[^/]+/tarball/[0-9a-f]{40,64}`,
	`/user`,
	`/user/orgs`,
	`/user/repos`,
	`/installation/repositories`,
}

type github struct{ *base }

func newGitHub(b *base) *github {
	b.auth = func(r *http.Request, tok string) {
		r.Header.Set("Authorization", "Bearer "+tok)
	}
	b.allow(githubPaths...)
	return &github{b}
}

type ghRepo struct {
	FullName      string `json:"full_name"`
	HTMLURL       string `json:"html_url"`
	DefaultBranch string `json:"default_branch"`
	Archived      bool   `json:"archived"`
	Fork          bool   `json:"fork"`
	Permissions   struct {
		Admin    bool `json:"admin"`
		Maintain bool `json:"maintain"`
		Push     bool `json:"push"`
	} `json:"permissions"`
}

func (r ghRepo) writes() bool {
	return r.Permissions.Admin || r.Permissions.Maintain || r.Permissions.Push
}

func (g *github) ListRepos(ctx context.Context, owner string, limit int) ([]Repo, error) {
	if limit <= 0 {
		limit = DefaultMaxRepos
	}
	e := url.PathEscape(owner)
	// An organisation 404s on /users and a user 404s on /orgs; try the org form first.
	out, err := g.list(ctx, "/orgs/"+e+"/repos", limit)
	if errors.Is(err, ErrNotFound) {
		out, err = g.list(ctx, "/users/"+e+"/repos", limit)
	}
	return out, err
}

func (g *github) list(ctx context.Context, path string, limit int) ([]Repo, error) {
	out := []Repo{}
	err := g.paged(ctx, path, url.Values{"type": {"all"}}, "per_page", func(r io.Reader) (bool, error) {
		var page []ghRepo
		if err := decodeJSON(r, &page); err != nil {
			return false, err
		}
		for _, p := range page {
			out = append(out, Repo{FullName: p.FullName, WebURL: p.HTMLURL, DefaultBranch: p.DefaultBranch, Archived: p.Archived, Fork: p.Fork})
			if len(out) >= limit {
				return true, nil
			}
		}
		return false, nil
	})
	return out, err
}

func (g *github) HeadCommit(ctx context.Context, repo, branch string) (string, error) {
	o, n, ok := splitRepo(repo)
	if !ok || branch == "" {
		return "", wrap(fmt.Errorf("%w: %q", ErrNotFound, repo), g.token)
	}
	sha, err := g.getText(ctx, "/repos/"+url.PathEscape(o)+"/"+url.PathEscape(n)+"/commits/heads/"+escapeSegments(branch), "application/vnd.github.sha")
	if err != nil {
		return "", err
	}
	if !validSHA(sha) {
		return "", wrap(errors.New("github: commit answer is not a sha"), g.token)
	}
	return sha, nil
}

func (g *github) Archive(ctx context.Context, repo, sha string) (io.ReadCloser, error) {
	o, n, ok := splitRepo(repo)
	if !ok || !validSHA(sha) {
		return nil, wrap(fmt.Errorf("%w: %q", ErrNotFound, repo), g.token)
	}
	// 302 to codeload.github.com, which the redirect allowlist permits.
	return g.download(ctx, "/repos/"+url.PathEscape(o)+"/"+url.PathEscape(n)+"/tarball/"+sha, nil)
}

var ghWriteScopes = map[string]bool{"repo": true, "public_repo": true, "workflow": true, "delete_repo": true}

// TokenInfo: a classic token answers every request with X-OAuth-Scopes, which
// is read exactly. A fine-grained token or an app installation token sends no
// such header and has no endpoint that reports its permissions, so write
// capability is then an upper bound from the repository "permissions" objects.
func (g *github) TokenInfo(ctx context.Context) (TokenInfo, error) {
	var me struct {
		Login string `json:"login"`
	}
	hdr, err := g.getJSON(ctx, "/user", nil, &me)
	if errors.Is(err, ErrForbidden) {
		return g.installationInfo(ctx)
	}
	if err != nil {
		return TokenInfo{}, err
	}
	info := TokenInfo{Owners: addOwner(nil, me.Login)}
	if scopes, ok := hdr["X-Oauth-Scopes"]; ok {
		info.WriteKnown, info.Detection = true, "x-oauth-scopes"
		for _, s := range strings.Split(strings.Join(scopes, ","), ",") {
			s = strings.TrimSpace(s)
			if ghWriteScopes[s] || strings.HasPrefix(s, "admin:") || strings.HasPrefix(s, "write:") {
				info.CanWrite = true
			}
		}
	} else {
		info.Detection = "repository-permissions"
	}
	var orgs []struct {
		Login string `json:"login"`
	}
	if _, err := g.getJSON(ctx, "/user/orgs", url.Values{"per_page": {"100"}}, &orgs); err != nil {
		if err = optional(err); err != nil {
			return TokenInfo{}, err
		}
	}
	for _, o := range orgs {
		info.Owners = addOwner(info.Owners, o.Login)
	}
	if !info.WriteKnown {
		var repos []ghRepo
		if _, err := g.getJSON(ctx, "/user/repos", url.Values{"per_page": {"100"}}, &repos); err != nil {
			if err = optional(err); err != nil {
				return TokenInfo{}, err
			}
		}
		for _, r := range repos {
			info.CanWrite = info.CanWrite || r.writes()
			info.Owners = addOwner(info.Owners, ownerOf(r.FullName))
		}
	}
	return info, nil
}

// installationInfo serves a GitHub App installation token, which cannot call /user.
func (g *github) installationInfo(ctx context.Context) (TokenInfo, error) {
	var res struct {
		Repositories []ghRepo `json:"repositories"`
	}
	if _, err := g.getJSON(ctx, "/installation/repositories", url.Values{"per_page": {"100"}}, &res); err != nil {
		return TokenInfo{}, err
	}
	info := TokenInfo{Detection: "installation-repository-permissions"}
	for _, r := range res.Repositories {
		info.CanWrite = info.CanWrite || r.writes()
		info.Owners = addOwner(info.Owners, ownerOf(r.FullName))
	}
	return info, nil
}
