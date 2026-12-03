// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package gitprovider

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	inv "kryptkeeper/internal/cryptoinventory"
	"kryptkeeper/internal/egress"
)

// spec describes one provider's fixture set for the shared tests.
type spec struct {
	name      string
	baseURL   string
	host      string
	prefix    string
	paths     []string
	orgRepos  string // escaped path of the org/group listing for "acme"
	userRepos string // fallback listing path
	repo      string // full name used for commit/archive
	commit    string // escaped commit/branch path for repo@main
	archive   string // escaped archive path for sha
	authName  string
	authValue string
	sha       string
	routes    func() map[string]route
}

const (
	shaA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	shaB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func specs() []spec {
	return []spec{
		{
			name: GitHub, baseURL: "", host: "api.github.com", prefix: "", paths: githubPaths,
			orgRepos: "/orgs/acme/repos", userRepos: "/users/acme/repos", repo: "acme/api",
			commit: "/repos/acme/api/commits/heads/main", archive: "/repos/acme/api/tarball/" + shaA,
			authName: "Authorization", authValue: "Bearer " + secretToken, sha: shaA,
			routes: func() map[string]route {
				h := "api.github.com"
				return map[string]route{
					h + "/orgs/acme/repos?page=1":                        {file: "repos_p1.json", hdr: map[string]string{"Link": `<https://api.github.com/orgs/acme/repos?page=2&per_page=100>; rel="next"`}},
					h + "/orgs/acme/repos?page=2":                        {file: "repos_p2.json"},
					h + "/orgs/empty/repos":                              {body: "[]"},
					h + "/orgs/someone/repos":                            {status: 404, body: `{"message":"Not Found"}`},
					h + "/users/someone/repos":                           {body: "[]"},
					h + "/orgs/ghost/repos":                              {status: 404, body: "{}"},
					h + "/users/ghost/repos":                             {status: 404, body: "{}"},
					h + "/repos/acme/api/commits/heads/main":             {body: shaA + "\n"},
					h + "/repos/acme/api/commits/heads/trunk":            {body: shaB},
					h + "/repos/acme/api/tarball/" + shaA:                {status: 302, hdr: map[string]string{"Location": "https://codeload.github.com/acme/api/legacy.tar.gz/" + shaA + "?token=SIGNED-ABC"}},
					"codeload.github.com/acme/api/legacy.tar.gz/" + shaA: {body: "ARCHIVE"},
				}
			},
		},
		{
			name: GitLab, baseURL: "https://gitlab.example.test", host: "gitlab.example.test", prefix: "/api/v4", paths: gitlabPaths,
			orgRepos: "/groups/acme/projects", userRepos: "/users/acme/projects", repo: "acme/team/api",
			commit: "/projects/acme%2Fteam%2Fapi/repository/commits/main", archive: "/projects/acme%2Fteam%2Fapi/repository/archive.tar.gz",
			authName: "Private-Token", authValue: secretToken, sha: shaA,
			routes: func() map[string]route {
				h := "gitlab.example.test/api/v4"
				return map[string]route{
					h + "/groups/acme/projects?page=1":                          {file: "projects_p1.json", hdr: map[string]string{"Link": `<https://gitlab.example.test/api/v4/groups/acme/projects?page=2&per_page=100>; rel="next", <x>; rel="last"`}},
					h + "/groups/acme/projects?page=2":                          {file: "projects_p2.json"},
					h + "/groups/empty/projects":                                {body: "[]"},
					h + "/groups/someone/projects":                              {status: 404, body: `{"message":"404 Group Not Found"}`},
					h + "/users/someone/projects":                               {body: "[]"},
					h + "/groups/ghost/projects":                                {status: 404, body: "{}"},
					h + "/users/ghost/projects":                                 {status: 404, body: "{}"},
					h + "/projects/acme%2Fteam%2Fapi/repository/commits/main":   {file: "commit.json"},
					h + "/projects/acme%2Fteam%2Fapi/repository/commits/trunk":  {body: `{"id":"` + shaB + `"}`},
					h + "/projects/acme%2Fteam%2Fapi/repository/archive.tar.gz": {body: "ARCHIVE"},
				}
			},
		},
		{
			name: Gitea, baseURL: "https://gitea.example.test", host: "gitea.example.test", prefix: "/api/v1", paths: giteaPaths,
			orgRepos: "/orgs/acme/repos", userRepos: "/users/acme/repos", repo: "acme/api",
			commit: "/repos/acme/api/branches/main", archive: "/repos/acme/api/archive/" + shaA + ".tar.gz",
			authName: "Authorization", authValue: "token " + secretToken, sha: shaB,
			routes: func() map[string]route {
				h := "gitea.example.test/api/v1"
				return map[string]route{
					h + "/orgs/acme/repos?page=1":                     {file: "repos_p1.json", hdr: map[string]string{"Link": `<https://gitea.example.test/api/v1/orgs/acme/repos?page=2&limit=50>; rel="next"`}},
					h + "/orgs/acme/repos?page=2":                     {file: "repos_p2.json"},
					h + "/orgs/empty/repos":                           {body: "[]"},
					h + "/orgs/someone/repos":                         {status: 404, body: `{"message":"The target couldn't be found."}`},
					h + "/users/someone/repos":                        {body: "[]"},
					h + "/orgs/ghost/repos":                           {status: 404, body: "{}"},
					h + "/users/ghost/repos":                          {status: 404, body: "{}"},
					h + "/repos/acme/api/branches/main":               {file: "branch.json"},
					h + "/repos/acme/api/branches/trunk":              {body: `{"commit":{"id":"` + shaB + `"}}`},
					h + "/repos/acme/api/archive/" + shaA + ".tar.gz": {body: "ARCHIVE"},
				}
			},
		},
	}
}

func (s spec) client(t *testing.T, mutate func(map[string]route)) (Client, *fakeNet) {
	t.Helper()
	routes := s.routes()
	if mutate != nil {
		mutate(routes)
	}
	// Archive bodies must be gzip for the magic-number check.
	for k, r := range routes {
		if r.body == "ARCHIVE" {
			r.body = gz(t, "tar-bytes")
			routes[k] = r
		}
	}
	f := newFake(t, s.name, s.host, s.prefix, s.paths, routes)
	c, err := New(Config{Provider: s.name, BaseURL: s.baseURL, Token: secretToken, HTTPClient: fakeClient(f),
		Now: func() time.Time { return time.Unix(1_700_000_000, 0) }})
	if err != nil {
		t.Fatal(err)
	}
	return c, f
}

func (s spec) key(p string) string { return s.host + s.prefix + p }

func TestListReposPagesAndFlags(t *testing.T) {
	for _, s := range specs() {
		t.Run(s.name, func(t *testing.T) {
			c, f := s.client(t, nil)
			repos, err := c.ListRepos(t.Context(), "acme", 0)
			if err != nil {
				t.Fatal(err)
			}
			wantN := 3
			if s.name == Gitea {
				wantN = 4
			}
			if len(repos) != wantN {
				t.Fatalf("got %d repos, want %d: %+v", len(repos), wantN, repos)
			}
			if !repos[1].Archived || repos[0].Archived {
				t.Errorf("archived flags wrong: %+v", repos[:2])
			}
			if !repos[2].Fork || repos[2].DefaultBranch != "trunk" || repos[0].Fork {
				t.Errorf("fork/default branch wrong: %+v", repos)
			}
			if !strings.HasPrefix(repos[0].WebURL, "https://") || strings.Contains(repos[0].WebURL, ".git") {
				t.Errorf("web url: %q", repos[0].WebURL)
			}
			if s.name == Gitea && !repos[3].Empty {
				t.Errorf("empty flag lost: %+v", repos[3])
			}
			if !f.requested(s.key(s.orgRepos)) {
				t.Errorf("listing not requested: %v", f.log)
			}
		})
	}
}

func TestListReposLimit(t *testing.T) {
	for _, s := range specs() {
		t.Run(s.name, func(t *testing.T) {
			c, f := s.client(t, nil)
			repos, err := c.ListRepos(t.Context(), "acme", 2)
			if err != nil || len(repos) != 2 {
				t.Fatalf("got %d, %v", len(repos), err)
			}
			if len(f.log) != 1 {
				t.Errorf("a satisfied limit must stop paging: %v", f.log)
			}
		})
	}
}

func TestListReposEmptyAndUnknownOwner(t *testing.T) {
	for _, s := range specs() {
		t.Run(s.name, func(t *testing.T) {
			c, _ := s.client(t, nil)
			for _, owner := range []string{"empty", "someone"} {
				repos, err := c.ListRepos(t.Context(), owner, 0)
				if err != nil || repos == nil || len(repos) != 0 {
					t.Errorf("%s: want empty non-nil slice, got %v %v", owner, repos, err)
				}
			}
			_, err := c.ListRepos(t.Context(), "ghost", 0)
			if !errors.Is(err, ErrNotFound) || classOf(t, err) != inv.ClassInvalidSource {
				t.Errorf("unknown owner: %v", err)
			}
		})
	}
}

func TestHeadCommitRenamedDefaultBranch(t *testing.T) {
	for _, s := range specs() {
		t.Run(s.name, func(t *testing.T) {
			c, f := s.client(t, func(r map[string]route) {
				// "main" was renamed to "trunk": the old name is gone.
				r[s.key(s.commit)] = route{status: 404, body: `{"message":"Branch not found"}`}
			})
			if _, err := c.HeadCommit(t.Context(), s.repo, "main"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("old branch: %v", err)
			}
			got, err := c.HeadCommit(t.Context(), s.repo, "trunk")
			if err != nil || got != shaB {
				t.Fatalf("trunk: %q %v", got, err)
			}
			_ = f
		})
	}
}

func TestHeadCommitHappyPathAndAuthHeader(t *testing.T) {
	for _, s := range specs() {
		t.Run(s.name, func(t *testing.T) {
			c, f := s.client(t, nil)
			got, err := c.HeadCommit(t.Context(), s.repo, "main")
			if err != nil || got != s.sha {
				t.Fatalf("%q %v", got, err)
			}
			h := f.hdrs[s.key(s.commit)]
			if h.Get(s.authName) != s.authValue {
				t.Errorf("auth header %s = %q", s.authName, h.Get(s.authName))
			}
			if h.Get("User-Agent") == "" {
				t.Error("no User-Agent")
			}
			if s.name == GitHub && h.Get("Authorization") == "" {
				t.Error("github needs Authorization")
			}
		})
	}
}

func TestArchiveStreamsGzip(t *testing.T) {
	for _, s := range specs() {
		t.Run(s.name, func(t *testing.T) {
			c, f := s.client(t, nil)
			rc, err := c.Archive(t.Context(), s.repo, shaA)
			if err != nil {
				t.Fatal(err)
			}
			defer rc.Close()
			b, err := io.ReadAll(rc)
			if err != nil || len(b) < 2 || b[0] != 0x1f || b[1] != 0x8b {
				t.Fatalf("not a gzip stream: %v", err)
			}
			if !f.requested(s.key(s.archive)) {
				t.Errorf("archive path not requested: %v", f.log)
			}
			// GitHub answers 415 to Accept: application/octet-stream on the tarball route.
			if a := f.hdrs[s.key(s.archive)].Get("Accept"); a == "application/octet-stream" {
				t.Errorf("archive request sent Accept %q", a)
			}
		})
	}
}

func TestArchiveRejectsNonGzip(t *testing.T) {
	for _, s := range specs() {
		t.Run(s.name, func(t *testing.T) {
			c, _ := s.client(t, func(r map[string]route) {
				r[s.key(s.archive)] = route{body: "<html>login</html>"}
			})
			_, err := c.Archive(t.Context(), s.repo, shaA)
			if err == nil {
				t.Fatal("html accepted as an archive")
			}
			noSecret(t, err)
		})
	}
}

func TestArchiveSizeCap(t *testing.T) {
	for _, s := range specs() {
		t.Run(s.name, func(t *testing.T) {
			big := gz(t, strings.Repeat("A", 4096))
			c, _ := s.client(t, func(r map[string]route) {
				// Overrides the fixture; the gzip of 4 KiB of "A" is small, so shrink the cap below.
				r[s.key(s.archive)] = route{body: big}
				r["codeload.github.com/acme/api/legacy.tar.gz/"+shaA] = route{body: big}
			})
			setCap(c, int64(len(big)-1))
			rc, err := c.Archive(t.Context(), s.repo, shaA)
			if !errors.Is(err, ErrTooLarge) {
				t.Fatalf("Content-Length over the cap: %v", err)
			}
			if rc != nil {
				t.Error("reader returned with an error")
			}
		})
	}
}

func TestArchiveCapAppliesToStreamWithoutLength(t *testing.T) {
	big := gz(t, strings.Repeat("B", 4096))
	r := &capped{r: strings.NewReader(big), c: io.NopCloser(nil), cancel: func() {}, left: int64(len(big) - 1), token: secretToken}
	_, err := io.ReadAll(r)
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("stream over the cap: %v", err)
	}
	r = &capped{r: strings.NewReader(big), c: io.NopCloser(nil), cancel: func() {}, left: int64(len(big)), token: secretToken}
	if b, err := io.ReadAll(r); err != nil || len(b) != len(big) {
		t.Fatalf("stream at the cap must pass: %d %v", len(b), err)
	}
}

func setCap(c Client, n int64) {
	switch v := c.(type) {
	case *github:
		v.maxBytes = n
	case *gitlab:
		v.maxBytes = n
	case *gitea:
		v.maxBytes = n
	}
}

func TestRevokedTokenMapsToAccessDenied(t *testing.T) {
	for _, s := range specs() {
		t.Run(s.name, func(t *testing.T) {
			c, _ := s.client(t, func(r map[string]route) {
				r[s.key(s.orgRepos)+"?page=1"] = route{status: 401, body: `{"message":"Bad credentials ` + secretToken + `"}`}
				r[s.key(s.commit)] = route{status: 401, body: secretToken}
			})
			_, err := c.ListRepos(t.Context(), "acme", 0)
			if !errors.Is(err, ErrUnauthorized) || classOf(t, err) != inv.ClassAccessDenied {
				t.Fatalf("list: %v", err)
			}
			noSecret(t, err)
			_, err = c.HeadCommit(t.Context(), s.repo, "main")
			if !errors.Is(err, ErrUnauthorized) {
				t.Fatalf("commit: %v", err)
			}
			noSecret(t, err)
		})
	}
}

func TestPermissionDeniedIsNotRateLimit(t *testing.T) {
	for _, s := range specs() {
		t.Run(s.name, func(t *testing.T) {
			c, _ := s.client(t, func(r map[string]route) {
				r[s.key(s.commit)] = route{status: 403, body: `{"message":"Resource not accessible"}`}
			})
			_, err := c.HeadCommit(t.Context(), s.repo, "main")
			if !errors.Is(err, ErrForbidden) || errors.Is(err, ErrRateLimited) || classOf(t, err) != inv.ClassAccessDenied {
				t.Fatalf("%v", err)
			}
		})
	}
}

func TestRateLimitAnswers(t *testing.T) {
	cases := []struct {
		name string
		rt   route
		want time.Duration
	}{
		{"429 retry-after", route{status: 429, hdr: map[string]string{"Retry-After": "120"}}, 120 * time.Second},
		{"403 secondary retry-after", route{status: 403, hdr: map[string]string{"Retry-After": "60"}}, 60 * time.Second},
		{"403 remaining zero reset epoch", route{status: 403, hdr: map[string]string{"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "1700000090"}}, 90 * time.Second},
		{"429 gitlab reset epoch", route{status: 429, hdr: map[string]string{"RateLimit-Reset": "1700000030"}}, 30 * time.Second},
		{"429 no hint", route{status: 429}, 0},
	}
	for _, s := range specs() {
		for _, tc := range cases {
			t.Run(s.name+"/"+tc.name, func(t *testing.T) {
				c, _ := s.client(t, func(r map[string]route) { r[s.key(s.commit)] = tc.rt })
				_, err := c.HeadCommit(t.Context(), s.repo, "main")
				if !errors.Is(err, ErrRateLimited) || classOf(t, err) != inv.ClassUnreachable {
					t.Fatalf("%v", err)
				}
				if d, ok := RetryAfter(err); !ok || d != tc.want {
					t.Errorf("retry after = %v %v, want %v", d, ok, tc.want)
				}
				noSecret(t, err)
			})
		}
	}
}

func TestServerErrorIsUnreachable(t *testing.T) {
	s := specs()[0]
	c, _ := s.client(t, func(r map[string]route) { r[s.key(s.commit)] = route{status: 502} })
	_, err := c.HeadCommit(t.Context(), s.repo, "main")
	if !errors.Is(err, ErrUpstream) || classOf(t, err) != inv.ClassUnreachable {
		t.Fatalf("%v", err)
	}
}

func TestRedirectsStayOnAllowlist(t *testing.T) {
	gh := specs()[0]
	t.Run("allowed host is followed", func(t *testing.T) {
		c, f := gh.client(t, nil)
		rc, err := c.Archive(t.Context(), gh.repo, shaA)
		if err != nil {
			t.Fatal(err)
		}
		rc.Close()
		if h := f.hdrs["codeload.github.com/acme/api/legacy.tar.gz/"+shaA]; h.Get("Authorization") != "" {
			t.Error("token replayed to the archive host")
		}
	})
	for _, target := range []string{
		"https://evil.example.net/x.tar.gz?token=SIGNED-ABC",
		"https://127.0.0.1/x.tar.gz",
		"https://169.254.169.254/latest/meta-data",
		"https://[::1]/x",
		"http://codeload.github.com/downgrade",
		"https://codeload.github.com.evil.example/x",
	} {
		t.Run("refused "+target, func(t *testing.T) {
			c, f := gh.client(t, func(r map[string]route) {
				r[gh.key(gh.archive)] = route{status: 302, hdr: map[string]string{"Location": target}}
			})
			_, err := c.Archive(t.Context(), gh.repo, shaA)
			if !errors.Is(err, ErrRedirectRefused) && !errors.Is(err, egress.ErrBlockedDestination) {
				t.Fatalf("redirect to %s not refused: %v", target, err)
			}
			if classOf(t, err) != inv.ClassUnreachable {
				t.Errorf("class %s", classOf(t, err))
			}
			noSecret(t, err)
			if strings.Contains(err.Error(), "SIGNED-ABC") {
				t.Errorf("signed URL leaked: %v", err)
			}
			for _, l := range f.log {
				if strings.Contains(l, "evil") || strings.Contains(l, "127.0.0.1") || strings.Contains(l, "169.254") {
					t.Errorf("request reached a refused host: %s", l)
				}
			}
		})
	}
}

func TestRedirectDropsCustomAuthHeader(t *testing.T) {
	s := specs()[1]
	c, f := newWithExtra(t, s, "cdn.example.test")
	if _, err := c.Archive(t.Context(), s.repo, shaA); err != nil {
		t.Fatal(err)
	}
	h := f.hdrs["cdn.example.test/blob.tar.gz"]
	if h == nil {
		t.Fatalf("redirect not followed: %v", f.log)
	}
	if h.Get("Private-Token") != "" {
		t.Error("PRIVATE-TOKEN replayed to a different host")
	}
}

func newWithExtra(t *testing.T, s spec, extra string) (Client, *fakeNet) {
	routes := s.routes()
	routes[s.key(s.archive)] = route{status: 302, hdr: map[string]string{"Location": "https://" + extra + "/blob.tar.gz"}}
	routes[extra+"/blob.tar.gz"] = route{body: gz(t, "x")}
	f := newFake(t, s.name, s.host, s.prefix, s.paths, routes)
	c, err := New(Config{Provider: s.name, BaseURL: s.baseURL, Token: secretToken, HTTPClient: fakeClient(f), ExtraHosts: []string{extra}})
	if err != nil {
		t.Fatal(err)
	}
	return c, f
}

func TestOnlyListedPathsAreRequestable(t *testing.T) {
	for _, s := range specs() {
		t.Run(s.name, func(t *testing.T) {
			c, f := s.client(t, nil)
			var b *base
			switch v := c.(type) {
			case *github:
				b = v.base
			case *gitlab:
				b = v.base
			case *gitea:
				b = v.base
			}
			for _, p := range []string{"/repos/acme/api/git/refs", "/repos/acme/api/contents/x", "/user/keys", "/admin/users", "/projects/1/repository/files/x", "/repos/acme/api/issues"} {
				_, cancel, err := b.get(t.Context(), p, nil, "", time.Second)
				if cancel != nil {
					cancel()
				}
				if !errors.Is(err, ErrPathNotAllowed) {
					t.Errorf("%s: %v", p, err)
				}
			}
			if len(f.log) != 0 {
				t.Errorf("unlisted paths reached the network: %v", f.log)
			}
		})
	}
}

func TestTransportErrorsNeverCarryTokenOrURL(t *testing.T) {
	s := specs()[0]
	f := newFake(t, s.name, s.host, s.prefix, s.paths, nil)
	hc := fakeClient(f)
	hc.Transport = failing{err: errors.New("dial tcp: lookup " + secretToken + " failed")}
	c, err := New(Config{Provider: GitHub, Token: secretToken, HTTPClient: hc})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.HeadCommit(t.Context(), s.repo, "main")
	if err == nil || strings.Contains(err.Error(), secretToken) || strings.Contains(err.Error(), "api.github.com") {
		t.Fatalf("%v", err)
	}
}

type failing struct{ err error }

func (f failing) RoundTrip(*http.Request) (*http.Response, error) { return nil, f.err }

func TestNewValidates(t *testing.T) {
	for name, cfg := range map[string]Config{
		"no token":      {Provider: GitHub},
		"http base":     {Provider: Gitea, Token: "t", BaseURL: "http://git.example.test"},
		"gitea no base": {Provider: Gitea, Token: "t"},
		"unknown":       {Provider: "bitbucket", Token: "t"},
		"userinfo":      {Provider: GitLab, Token: "t", BaseURL: "https://u:p@gitlab.example.test"},
	} {
		if _, err := New(cfg); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	for base, want := range map[string]string{
		"https://ghe.example.test":         "/api/v3",
		"https://ghe.example.test/api/v3/": "/api/v3",
	} {
		u, err := apiURL(GitHub, base)
		if err != nil || u.Path != want {
			t.Errorf("%s -> %v %v", base, u, err)
		}
	}
	if u, _ := apiURL(GitHub, ""); u.Host != "api.github.com" || u.Path != "" {
		t.Errorf("default github: %v", u)
	}
}

func TestNextPageIgnoresServerSuppliedHost(t *testing.T) {
	h := http.Header{"Link": {`<https://evil.example/steal?page=7>; rel="next"`}}
	if nextPage(h) != "7" {
		t.Fatal("only the page number may be taken from Link")
	}
	if nextPage(http.Header{}) != "" {
		t.Fatal("no Link means no next page")
	}
}

func TestTokenInfo(t *testing.T) {
	type tc struct {
		name      string
		spec      int
		routes    map[string]route
		wantWrite bool
		wantKnown bool
		owners    []string
	}
	gh, gl, gt := specs()[0], specs()[1], specs()[2]
	cases := []tc{
		{"github classic read-only", 0, map[string]route{
			gh.key("/user"):      {file: "user.json", hdr: map[string]string{"X-OAuth-Scopes": "read:org"}},
			gh.key("/user/orgs"): {file: "user_orgs.json"}}, false, true, []string{"scanner-bot", "acme"}},
		{"github classic repo scope", 0, map[string]route{
			gh.key("/user"):      {file: "user.json", hdr: map[string]string{"X-OAuth-Scopes": "read:org, repo"}},
			gh.key("/user/orgs"): {file: "user_orgs.json"}}, true, true, []string{"scanner-bot", "acme"}},
		{"github fine-grained read role", 0, map[string]route{
			gh.key("/user"): {file: "user.json"}, gh.key("/user/orgs"): {status: 403, body: "{}"},
			gh.key("/user/repos"): {file: "user_repos_readonly.json"}}, false, false, []string{"scanner-bot", "acme"}},
		{"github fine-grained push role", 0, map[string]route{
			gh.key("/user"): {file: "user.json"}, gh.key("/user/orgs"): {file: "user_orgs.json"},
			gh.key("/user/repos"): {file: "user_repos_push.json"}}, true, false, []string{"scanner-bot", "acme"}},
		{"github installation token", 0, map[string]route{
			gh.key("/user"):                      {status: 403, body: `{"message":"Resource not accessible by integration"}`},
			gh.key("/installation/repositories"): {file: "installation_repositories.json"}}, false, false, []string{"acme"}},
		{"gitlab read scopes", 1, map[string]route{
			gl.key("/personal_access_tokens/self"): {file: "pat_self_read.json"},
			gl.key("/groups"):                      {file: "groups.json"}, gl.key("/user"): {file: "user.json"}}, false, true, []string{"acme", "scanner-bot"}},
		{"gitlab api scope", 1, map[string]route{
			gl.key("/personal_access_tokens/self"): {file: "pat_self_write.json"},
			gl.key("/groups"):                      {file: "groups.json"}, gl.key("/user"): {status: 403, body: "{}"}}, true, true, []string{"acme"}},
		{"gitlab project token falls back to role", 1, map[string]route{
			gl.key("/personal_access_tokens/self"): {status: 404, body: "{}"},
			gl.key("/projects"):                    {file: "projects_member_dev.json"},
			gl.key("/groups"):                      {file: "groups.json"}, gl.key("/user"): {file: "user.json"}}, true, false, []string{"acme", "scanner-bot"}},
		{"gitea read role", 2, map[string]route{
			gt.key("/user"): {file: "user.json"}, gt.key("/user/orgs"): {file: "user_orgs.json"},
			gt.key("/user/repos"): {file: "user_repos_readonly.json"}}, false, false, []string{"scanner-bot", "acme"}},
		{"gitea push role, narrow scopes", 2, map[string]route{
			gt.key("/user"): {status: 403, body: "{}"}, gt.key("/user/orgs"): {status: 403, body: "{}"},
			gt.key("/user/repos"): {file: "user_repos_push.json"}}, true, false, []string{"acme"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := specs()[c.spec]
			cl, _ := s.client(t, func(r map[string]route) {
				for k := range r {
					delete(r, k)
				}
				for k, v := range c.routes {
					r[k] = v
				}
			})
			got, err := cl.TokenInfo(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if got.CanWrite != c.wantWrite || got.WriteKnown != c.wantKnown || got.Detection == "" {
				t.Errorf("got %+v", got)
			}
			if strings.Join(got.Owners, ",") != strings.Join(c.owners, ",") {
				t.Errorf("owners %v, want %v", got.Owners, c.owners)
			}
		})
	}
}

func TestTokenInfoRevoked(t *testing.T) {
	for _, s := range specs() {
		t.Run(s.name, func(t *testing.T) {
			c, _ := s.client(t, func(r map[string]route) {
				for k := range r {
					delete(r, k)
				}
				r[s.key("/user")] = route{status: 401, body: "{}"}
				r[s.key("/personal_access_tokens/self")] = route{file: "pat_self_revoked.json"}
			})
			_, err := c.TokenInfo(t.Context())
			if !errors.Is(err, ErrUnauthorized) || classOf(t, err) != inv.ClassAccessDenied {
				t.Fatalf("%v", err)
			}
			noSecret(t, err)
		})
	}
}
