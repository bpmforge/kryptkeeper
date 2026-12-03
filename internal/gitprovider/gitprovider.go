// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package gitprovider reads repositories from GitHub (including Enterprise
// Server), GitLab (including self-hosted) and Gitea for scheduled code scans
// (W45, D-371). It lists the repositories of a named owner, resolves a
// branch to its head commit, downloads one commit as a gzip tar stream, and
// reports what a token can do. It never clones and never writes: every
// request is a GET to a path on a fixed per-provider list, sent through an
// internal/egress client whose redirects are limited to the connection's
// allowlisted hosts.
package gitprovider

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Provider kinds.
const (
	GitHub = "github"
	GitLab = "gitlab"
	Gitea  = "gitea"
)

// DefaultMaxRepos is the repository cap per ListRepos call when the caller
// passes no limit (D-373).
const DefaultMaxRepos = 500

// DefaultMaxArchiveMB is the archive cap when Config.MaxArchiveMB is zero.
const DefaultMaxArchiveMB = 500

// Repo is one repository as a provider lists it.
type Repo struct {
	FullName      string // owner/name; GitLab: full namespace path
	WebURL        string // browser URL; never a clone URL
	DefaultBranch string // empty for an empty repository
	Archived      bool
	Fork          bool
	Empty         bool // true only when the provider says so
}

// TokenInfo is what a token can do, as far as the provider lets us tell.
type TokenInfo struct {
	// CanWrite is true when the token can modify repositories. When
	// WriteKnown is false it is only an upper bound from the account's role
	// on the repositories it listed, which says nothing about a narrower
	// token; callers must not report it as the token's capability and raise
	// code.connection_token_scope_unverified instead of
	// code.connection_token_can_write.
	CanWrite   bool
	WriteKnown bool
	// Detection names the method used, for the connection test result.
	Detection string
	// Owners are the organisations, groups and users the token can see.
	Owners []string
}

// Client is one provider connection.
type Client interface {
	// ListRepos pages through owner's repositories, up to limit (<=0 means
	// DefaultMaxRepos). An owner with no repositories yields an empty slice;
	// an unknown owner yields ErrNotFound.
	ListRepos(ctx context.Context, owner string, limit int) ([]Repo, error)
	// HeadCommit resolves a branch of repo (FullName) to its commit sha.
	HeadCommit(ctx context.Context, repo, branch string) (string, error)
	// Archive streams the gzip tar of one commit. The stream fails with
	// ErrTooLarge once it passes the connection's cap.
	Archive(ctx context.Context, repo, sha string) (io.ReadCloser, error)
	// TokenInfo reports the token's write capability and visible owners.
	TokenInfo(ctx context.Context) (TokenInfo, error)
}

// Config describes one connection.
type Config struct {
	Provider string
	// BaseURL is the instance root for self-hosted installs ("https://git.example.com");
	// empty means github.com or gitlab.com. The API suffix is added if absent.
	BaseURL string
	Token   string
	// MaxArchiveMB caps the downloaded archive (compressed bytes). 0 = DefaultMaxArchiveMB.
	MaxArchiveMB int
	// ExtraHosts are additional redirect targets (an archive host).
	ExtraHosts []string
	// HTTPClient must come from egress.NewClient (see NewHTTPClient); nil builds one.
	HTTPClient *http.Client
	Now        func() time.Time
}

// New builds the client for cfg.Provider.
func New(cfg Config) (Client, error) {
	if strings.TrimSpace(cfg.Token) == "" {
		return nil, errors.New("gitprovider: token is required")
	}
	b, err := newBase(cfg)
	if err != nil {
		return nil, err
	}
	switch cfg.Provider {
	case GitHub:
		return newGitHub(b), nil
	case GitLab:
		return newGitLab(b), nil
	case Gitea:
		return newGitea(b), nil
	}
	return nil, fmt.Errorf("gitprovider: unknown provider %q", cfg.Provider)
}

func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}
