// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package gitprovider

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"kryptkeeper/internal/egress"
)

const (
	apiTimeout       = 60 * time.Second
	archiveTimeout   = 15 * time.Minute
	maxAPIBody       = 32 << 20
	maxRedirects     = 3
	maxPages         = 200
	userAgent        = "kryptkeeper-code-scan"
	headerPrivate    = "Private-Token"
	headerAuthorized = "Authorization"
)

// NewHTTPClient returns the egress-guarded client connections use. Private
// ranges stay reachable (self-hosted forges live on LANs); loopback and
// metadata space do not. KRYPTKEEPER_EGRESS_DENY_PRIVATE still applies.
func NewHTTPClient() *http.Client {
	return egress.NewClient(egress.PolicyFromEnv(egress.Policy{
		AllowPrivate: true,
		RequireHTTPS: true,
		MaxRedirects: maxRedirects,
		Timeout:      archiveTimeout,
	}))
}

// base is what the three providers share: the allowlisted client, the
// path guard and the error mapping.
type base struct {
	provider string
	api      *url.URL // includes the API path prefix, no trailing slash
	token    string
	hc       *http.Client
	allowed  []*regexp.Regexp
	maxBytes int64
	now      func() time.Time
	auth     func(*http.Request, string)
}

func newBase(cfg Config) (*base, error) {
	api, err := apiURL(cfg.Provider, cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	hosts := map[string]bool{strings.ToLower(api.Hostname()): true}
	if cfg.Provider == GitHub && strings.EqualFold(api.Hostname(), "api.github.com") {
		hosts["codeload.github.com"] = true
	}
	for _, h := range cfg.ExtraHosts {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
			hosts[h] = true
		}
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = NewHTTPClient()
	}
	c := *hc // copy, so the caller's client keeps its own redirect rules
	prev := hc.CheckRedirect
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if prev != nil {
			if err := prev(req, via); err != nil {
				return err
			}
		} else if len(via) > maxRedirects {
			return fmt.Errorf("%w: too many redirects", egress.ErrBlockedDestination)
		}
		if req.URL.Scheme != "https" || !hosts[strings.ToLower(req.URL.Hostname())] {
			return fmt.Errorf("%w: %s", ErrRedirectRefused, req.URL.Hostname())
		}
		if !strings.EqualFold(req.URL.Host, via[0].URL.Host) {
			// Go strips Authorization across domains but not custom headers.
			req.Header.Del(headerPrivate)
			req.Header.Del(headerAuthorized)
		}
		return nil
	}
	b := &base{provider: cfg.Provider, api: api, token: cfg.Token, hc: &c, now: cfg.Now}
	if b.now == nil {
		b.now = time.Now
	}
	mb := cfg.MaxArchiveMB
	if mb <= 0 {
		mb = DefaultMaxArchiveMB
	}
	b.maxBytes = int64(mb) << 20
	return b, nil
}

func apiURL(provider, raw string) (*url.URL, error) {
	suffix := map[string]string{GitHub: "/api/v3", GitLab: "/api/v4", Gitea: "/api/v1"}[provider]
	if suffix == "" {
		return nil, fmt.Errorf("gitprovider: unknown provider %q", provider)
	}
	raw = strings.TrimRight(strings.TrimSpace(raw), "/")
	if raw == "" {
		switch provider {
		case GitHub:
			raw = "https://api.github.com"
		case GitLab:
			raw = "https://gitlab.com"
		default:
			return nil, errors.New("gitprovider: base_url is required for gitea")
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("gitprovider: base_url is not a valid URL")
	}
	if u.Scheme != "https" {
		return nil, errors.New("gitprovider: base_url must be https")
	}
	// github.com's API lives on its own host without a path prefix.
	if provider == GitHub && strings.EqualFold(u.Hostname(), "api.github.com") {
		suffix = ""
	}
	if !strings.HasSuffix(u.Path, suffix) {
		u.Path += suffix
	}
	u.RawPath = ""
	return u, nil
}

// allow registers the path patterns (relative to the API prefix, escaped
// form) this provider may request.
func (b *base) allow(patterns ...string) {
	for _, p := range patterns {
		b.allowed = append(b.allowed, regexp.MustCompile("^"+p+"$"))
	}
}

// get issues one GET. path is relative to the API prefix and already
// escaped. It is the only place a request is built.
func (b *base) get(ctx context.Context, path string, q url.Values, accept string, timeout time.Duration) (*http.Response, context.CancelFunc, error) {
	ok := false
	for _, re := range b.allowed {
		if re.MatchString(path) {
			ok = true
			break
		}
	}
	if !ok {
		return nil, nil, wrap(fmt.Errorf("%w: %s", ErrPathNotAllowed, path), b.token)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	u := *b.api
	u.Path += mustUnescape(path)
	u.RawPath = b.api.EscapedPath() + path
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		cancel()
		return nil, nil, wrap(err, b.token)
	}
	req.Header.Set("User-Agent", userAgent)
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	b.auth(req, b.token)
	resp, err := b.hc.Do(req)
	if err != nil {
		cancel()
		return nil, nil, wrap(err, b.token)
	}
	if resp.StatusCode >= 300 {
		defer cancel()
		defer resp.Body.Close()
		return nil, nil, wrap(b.statusError(resp), b.token)
	}
	return resp, cancel, nil
}

func mustUnescape(p string) string {
	s, err := url.PathUnescape(p)
	if err != nil {
		return p
	}
	return s
}

// getJSON decodes a bounded JSON body into dst and returns the headers.
func (b *base) getJSON(ctx context.Context, path string, q url.Values, dst any) (http.Header, error) {
	resp, cancel, err := b.get(ctx, path, q, "", apiTimeout)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer resp.Body.Close()
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxAPIBody)).Decode(dst); err != nil {
		return nil, wrap(fmt.Errorf("%s: unreadable response: %w", b.provider, err), b.token)
	}
	return resp.Header, nil
}

func (b *base) statusError(resp *http.Response) error {
	se := &StatusError{Provider: b.provider, Status: resp.StatusCode}
	h := resp.Header
	limited := resp.StatusCode == http.StatusTooManyRequests ||
		(resp.StatusCode == http.StatusForbidden &&
			(h.Get("Retry-After") != "" || h.Get("X-Ratelimit-Remaining") == "0" || h.Get("Ratelimit-Remaining") == "0"))
	switch {
	case limited:
		se.Sentinel = ErrRateLimited
		se.RetryAfter = b.retryAfter(h)
	case resp.StatusCode == http.StatusUnauthorized:
		se.Sentinel = ErrUnauthorized
	case resp.StatusCode == http.StatusForbidden:
		se.Sentinel = ErrForbidden
	case resp.StatusCode == http.StatusNotFound:
		se.Sentinel = ErrNotFound
	case resp.StatusCode == http.StatusConflict:
		se.Sentinel = ErrEmptyRepository
	default:
		se.Sentinel = ErrUpstream
	}
	return se
}

// retryAfter prefers Retry-After (seconds or an HTTP date), then the reset
// epoch GitHub (X-RateLimit-Reset) and GitLab (RateLimit-Reset) send.
func (b *base) retryAfter(h http.Header) time.Duration {
	if v := h.Get("Retry-After"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			return time.Duration(n) * time.Second
		}
		if t, err := http.ParseTime(v); err == nil {
			return max(0, t.Sub(b.now()))
		}
	}
	for _, k := range []string{"X-Ratelimit-Reset", "Ratelimit-Reset"} {
		if n, err := strconv.ParseInt(h.Get(k), 10, 64); err == nil && n > 1e9 {
			return max(0, time.Unix(n, 0).Sub(b.now()))
		}
	}
	return 0
}

var nextRel = regexp.MustCompile(`<([^>]+)>\s*;\s*rel="?next"?`)

// nextPage returns the page number of the Link header's rel=next, or "".
// Only the number is taken: the next request is always built from our own
// host and path, never from a URL the server supplied.
func nextPage(h http.Header) string {
	for _, l := range h.Values("Link") {
		if m := nextRel.FindStringSubmatch(l); m != nil {
			if u, err := url.Parse(m[1]); err == nil {
				return u.Query().Get("page")
			}
		}
	}
	return ""
}

// paged calls each page's decode until Link has no next page or decode
// reports the limit reached.
func (b *base) paged(ctx context.Context, path string, q url.Values, sizeKey string, decode func(io.Reader) (done bool, err error)) error {
	q = cloneValues(q)
	q.Set(sizeKey, "100")
	page := "1"
	for i := 0; i < maxPages && page != ""; i++ {
		q.Set("page", page)
		resp, cancel, err := b.get(ctx, path, q, "", apiTimeout)
		if err != nil {
			return err
		}
		done, err := decode(io.LimitReader(resp.Body, maxAPIBody))
		hdr := resp.Header
		resp.Body.Close()
		cancel()
		if err != nil {
			return wrap(fmt.Errorf("%s: unreadable response: %w", b.provider, err), b.token)
		}
		if done {
			return nil
		}
		page = nextPage(hdr)
	}
	return nil
}

func cloneValues(q url.Values) url.Values {
	out := url.Values{}
	for k, v := range q {
		out[k] = append([]string(nil), v...)
	}
	return out
}

// download opens an archive and enforces the size cap on the stream.
func (b *base) download(ctx context.Context, path string, q url.Values) (io.ReadCloser, error) {
	resp, cancel, err := b.get(ctx, path, q, "*/*", archiveTimeout) // GitHub answers 415 to application/octet-stream on the tarball route
	if err != nil {
		return nil, err
	}
	if resp.ContentLength > b.maxBytes {
		resp.Body.Close()
		cancel()
		return nil, wrap(ErrTooLarge, b.token)
	}
	br := bufio.NewReader(resp.Body)
	// A forge that answers 200 with an HTML login page must not reach the
	// archive reader as if it were a tarball.
	if magic, err := br.Peek(2); err != nil || magic[0] != 0x1f || magic[1] != 0x8b {
		resp.Body.Close()
		cancel()
		return nil, wrap(fmt.Errorf("%s: archive response is not gzip", b.provider), b.token)
	}
	return &capped{r: br, c: resp.Body, cancel: cancel, left: b.maxBytes, token: b.token}, nil
}

type capped struct {
	r      io.Reader
	c      io.Closer
	cancel context.CancelFunc
	left   int64
	token  string
}

func (c *capped) Read(p []byte) (int, error) {
	if c.left < 0 {
		return 0, wrap(ErrTooLarge, c.token)
	}
	if int64(len(p)) > c.left+1 {
		p = p[:c.left+1]
	}
	n, err := c.r.Read(p)
	c.left -= int64(n)
	if c.left < 0 {
		return n - 1, wrap(ErrTooLarge, c.token)
	}
	if err != nil && err != io.EOF {
		err = wrap(err, c.token)
	}
	return n, err
}

func (c *capped) Close() error {
	err := c.c.Close()
	c.cancel()
	return err
}

func escapeSegments(s string) string {
	parts := strings.Split(s, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return strings.Join(parts, "/")
}

var shaRe = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)

func validSHA(s string) bool { return shaRe.MatchString(s) }

func splitRepo(full string) (owner, name string, ok bool) {
	owner, name, ok = strings.Cut(full, "/")
	return owner, name, ok && owner != "" && name != "" && !strings.Contains(name, "/")
}

// getText reads a small plain-text body (the sha media type).
func (b *base) getText(ctx context.Context, path, accept string) (string, error) {
	resp, cancel, err := b.get(ctx, path, nil, accept, apiTimeout)
	if err != nil {
		return "", err
	}
	defer cancel()
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return "", wrap(err, b.token)
	}
	return strings.TrimSpace(string(body)), nil
}

// ownerOf returns the owner part of a full name.
func ownerOf(full string) string {
	o, _, _ := strings.Cut(full, "/")
	return o
}

// addOwner appends o once, case-insensitively.
func addOwner(list []string, o string) []string {
	if o == "" {
		return list
	}
	for _, x := range list {
		if strings.EqualFold(x, o) {
			return list
		}
	}
	return append(list, o)
}

// optional runs a best-effort secondary lookup: a token that lacks the scope
// for it (401 is still fatal, as is throttling) simply contributes nothing.
func optional(err error) error {
	if errors.Is(err, ErrForbidden) || errors.Is(err, ErrNotFound) {
		return nil
	}
	return err
}

func decodeJSON(r io.Reader, dst any) error { return json.NewDecoder(r).Decode(dst) }
