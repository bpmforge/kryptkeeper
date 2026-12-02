// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package upload sends a scan result to a hub (W42-12, D-346). The body is
// built field by field from codescan.Result, which has no field for source
// text, so a snippet cannot be sent by mistake: the allowlist below is the
// whole wire contract, and a test pins it.
package upload

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"kryptkeeper/internal/codescan"
)

// Environment variables the client reads. The key has its own name so a CI job
// that also holds a general hub key never uploads with it by accident.
const (
	EnvURL    = "KRYPTKEEPER_SCAN_HUB_URL"
	EnvAPIKey = "KRYPTKEEPER_SCAN_API_KEY"
)

const (
	uploadPath    = "/api/v1/code/scans"
	timeout       = 30 * time.Second
	maxReplyBytes = 1 << 20
	maxReasonLen  = 512
)

// RepoInfo names the repository, commit and ref a result belongs to.
type RepoInfo struct {
	URL, Commit, Ref string
	DefaultBranch    bool
}

// Options configure Upload.
type Options struct {
	HubURL, APIKey string
	// CAFile is a PEM bundle added to the system roots; verification is never
	// switched off.
	CAFile     string
	HTTPClient *http.Client
	Repo       RepoInfo
}

// Response is the hub's answer to an accepted upload.
type Response struct {
	ScanID        string `json:"scan_id"`
	Outcome       string `json:"outcome"`
	FindingsTotal int    `json:"findings_total"`
	FindingsNew   int    `json:"findings_new"`
	KeyMatches    int    `json:"key_matches"`
}

// OptionsFromEnv fills HubURL and APIKey from the environment.
func OptionsFromEnv(getenv func(string) string) Options {
	return Options{HubURL: strings.TrimSpace(getenv(EnvURL)), APIKey: strings.TrimSpace(getenv(EnvAPIKey))}
}

// The wire body. Each type lists exactly what may leave the runner.
type body struct {
	SchemaVersion  int           `json:"schema_version"`
	ScannerVersion string        `json:"scanner_version"`
	RulesetVersion string        `json:"ruleset_version"`
	PolicyVersion  string        `json:"policy_version,omitempty"`
	Profile        string        `json:"profile"`
	Findings       []bodyFinding `json:"findings"`
	Summary        bodySummary   `json:"summary"`
	Repository     bodyRepo      `json:"repository"`
}

type bodySummary struct {
	Partial bool `json:"partial"`
}

type bodyRepo struct {
	URL           string `json:"url"`
	Commit        string `json:"commit"`
	Ref           string `json:"ref"`
	DefaultBranch bool   `json:"default_branch"`
}

type bodyFinding struct {
	RuleID        string           `json:"rule_id"`
	Code          string           `json:"code"`
	Severity      string           `json:"severity"`
	Confidence    string           `json:"confidence"`
	Path          string           `json:"path"`
	Line          int              `json:"line"`
	Language      string           `json:"language"`
	Algorithm     string           `json:"algorithm,omitempty"`
	Mode          string           `json:"mode,omitempty"`
	Curve         string           `json:"curve,omitempty"`
	KeyBits       int              `json:"key_bits,omitempty"`
	Fingerprint   string           `json:"fingerprint"`
	SPKISHA256    string           `json:"spki_sha256,omitempty"`
	BaselineState string           `json:"baseline_state"`
	Suppression   *bodySuppression `json:"suppression,omitempty"`
}

type bodySuppression struct {
	Kind   string `json:"kind"`
	Reason string `json:"reason"`
}

var scpLike = regexp.MustCompile(`^[^/@:\s]+@([^/:\s]+:.+)$`)

// StripUserinfo removes credentials, the query and the fragment from a
// repository URL (a CI clone URL can carry a token).
func StripUserinfo(raw string) string {
	raw = strings.TrimSpace(raw)
	if !strings.Contains(raw, "://") {
		if m := scpLike.FindStringSubmatch(raw); m != nil {
			return m[1]
		}
		return raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		// An unparsable URL could hold a secret anywhere; send nothing of it.
		return ""
	}
	u.User, u.RawQuery, u.Fragment = nil, "", ""
	return u.String()
}

func buildBody(res *codescan.Result, repo RepoInfo) body {
	b := body{
		SchemaVersion: res.SchemaVersion, ScannerVersion: res.ScannerVersion, RulesetVersion: res.RulesetVersion,
		PolicyVersion: res.PolicyVersion, Profile: res.Profile, Findings: make([]bodyFinding, 0, len(res.Findings)),
		Summary:    bodySummary{Partial: res.Summary.Partial},
		Repository: bodyRepo{URL: StripUserinfo(repo.URL), Commit: repo.Commit, Ref: repo.Ref, DefaultBranch: repo.DefaultBranch},
	}
	for _, f := range res.Findings {
		bf := bodyFinding{
			RuleID: f.RuleID, Code: f.Code, Severity: f.Severity, Confidence: f.Confidence, Path: f.Path, Line: f.Line,
			Language: f.Language, Algorithm: f.Algorithm, Mode: f.Mode, Curve: f.Curve, KeyBits: f.KeyBits,
			Fingerprint: f.Fingerprint, SPKISHA256: f.SPKISHA256, BaselineState: f.BaselineState,
		}
		if f.Suppression != nil {
			reason := f.Suppression.Reason
			if len(reason) > maxReasonLen {
				reason = reason[:maxReasonLen]
			}
			bf.Suppression = &bodySuppression{Kind: f.Suppression.Kind, Reason: reason}
		}
		b.Findings = append(b.Findings, bf)
	}
	return b
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// endpoint validates the hub URL: HTTPS, or plain HTTP to a loopback host.
func endpoint(hub string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(hub))
	if err != nil || u.Host == "" || u.User != nil {
		return "", errors.New("hub URL is not a valid URL without credentials")
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && isLoopback(u.Hostname()):
	default:
		return "", errors.New("hub URL must be https (plain http is accepted only for localhost)")
	}
	u.RawQuery, u.Fragment = "", ""
	u.Path = strings.TrimRight(u.Path, "/") + uploadPath
	return u.String(), nil
}

func httpClient(o Options) (*http.Client, error) {
	if o.HTTPClient != nil {
		return o.HTTPClient, nil
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if o.CAFile != "" {
		pem, err := os.ReadFile(o.CAFile)
		if err != nil {
			return nil, fmt.Errorf("read CA file: %w", err)
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("CA file holds no PEM certificate")
		}
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}},
		// A redirect would carry the key to another host.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

// Upload sends res and returns the hub's answer. The API key is used only in
// the Authorization header and appears in no error.
func Upload(ctx context.Context, res *codescan.Result, o Options) (*Response, error) {
	if res == nil {
		return nil, errors.New("no scan result to upload")
	}
	if strings.TrimSpace(o.APIKey) == "" {
		return nil, fmt.Errorf("no API key: set %s", EnvAPIKey)
	}
	if strings.TrimSpace(o.HubURL) == "" {
		return nil, fmt.Errorf("no hub URL: set %s", EnvURL)
	}
	target, err := endpoint(o.HubURL)
	if err != nil {
		return nil, err
	}
	client, err := httpClient(o)
	if err != nil {
		return nil, err
	}
	payload, err := json.Marshal(buildBody(res, o.Repo))
	if err != nil {
		return nil, fmt.Errorf("encode upload: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(payload))
	if err != nil {
		return nil, errors.New("build upload request")
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(o.APIKey))
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // drop the URL wrapper; the cause names the TLS or network failure
		}
		return nil, fmt.Errorf("upload to hub: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxReplyBytes))
	if err != nil {
		return nil, fmt.Errorf("read hub reply: %w", err)
	}
	if resp.StatusCode != http.StatusCreated {
		return nil, fmt.Errorf("hub refused the upload: %s%s", resp.Status, hubMessage(raw))
	}
	var out struct {
		Data Response `json:"data"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, errors.New("hub reply is not the expected JSON")
	}
	return &out.Data, nil
}

// hubMessage extracts the error text of a hub refusal, bounded.
func hubMessage(raw []byte) string {
	var e struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(raw, &e) != nil || e.Message == "" {
		return ""
	}
	if len(e.Message) > 300 {
		e.Message = e.Message[:300]
	}
	return ": " + e.Message
}

// RepoInfoFromEnv reads the repository from a CI's variables: GitHub Actions
// and Forgejo-compatible Actions (GITHUB_SERVER_URL, GITHUB_REPOSITORY,
// GITHUB_SHA, GITHUB_REF) and GitLab CI (CI_PROJECT_URL, CI_COMMIT_SHA,
// CI_COMMIT_REF_NAME, CI_DEFAULT_BRANCH). GitHub sets no default-branch
// variable, so defaultBranch (the W42-15 action fills it from
// github.event.repository.default_branch) decides; empty means false.
func RepoInfoFromEnv(getenv func(string) string, defaultBranch string) RepoInfo {
	if repo := strings.TrimSpace(getenv("GITHUB_REPOSITORY")); repo != "" {
		server := strings.TrimRight(strings.TrimSpace(getenv("GITHUB_SERVER_URL")), "/")
		ref := strings.TrimSpace(getenv("GITHUB_REF"))
		return RepoInfo{
			URL: server + "/" + repo, Commit: strings.TrimSpace(getenv("GITHUB_SHA")), Ref: ref,
			DefaultBranch: defaultBranch != "" && ref == "refs/heads/"+defaultBranch,
		}
	}
	if project := strings.TrimSpace(getenv("CI_PROJECT_URL")); project != "" {
		ref := strings.TrimSpace(getenv("CI_COMMIT_REF_NAME"))
		def := strings.TrimSpace(getenv("CI_DEFAULT_BRANCH"))
		return RepoInfo{URL: project, Commit: strings.TrimSpace(getenv("CI_COMMIT_SHA")), Ref: ref, DefaultBranch: def != "" && ref == def}
	}
	return RepoInfo{}
}
