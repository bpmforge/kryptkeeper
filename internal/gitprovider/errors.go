// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package gitprovider

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	inv "kryptkeeper/internal/cryptoinventory"
	"kryptkeeper/internal/egress"
)

// Sentinels callers branch on with errors.Is. Every error this package
// returns is also an *inv.ClassedError, so the source scheduler's class
// extraction (errorClass) works unchanged.
var (
	// ErrTooLarge: the archive passed max_archive_mb. The caller maps it to
	// the too_large job class (a later ticket owns that string).
	ErrTooLarge = errors.New("gitprovider: archive exceeds the size cap")
	// ErrUnauthorized: 401, a revoked, expired or malformed token.
	ErrUnauthorized = errors.New("gitprovider: token rejected")
	// ErrForbidden: 403 that is not a rate limit; the token lacks access.
	ErrForbidden = errors.New("gitprovider: access denied")
	// ErrRateLimited: 429, or 403 with remaining=0 / Retry-After.
	ErrRateLimited = errors.New("gitprovider: rate limited")
	// ErrUpstream: 5xx or another status the provider should not answer with.
	ErrUpstream = errors.New("gitprovider: provider error")
	// ErrNotFound: owner, repository, branch or commit not visible.
	ErrNotFound = errors.New("gitprovider: not found")
	// ErrEmptyRepository: the repository has no commits.
	ErrEmptyRepository = errors.New("gitprovider: repository is empty")
	// ErrRedirectRefused: a redirect left the connection's allowlisted hosts.
	ErrRedirectRefused = errors.New("gitprovider: redirect to a host outside the allowlist refused")
	// ErrPathNotAllowed is an internal guard: the client tried a path off its list.
	ErrPathNotAllowed = errors.New("gitprovider: request path is not on the allowed list")
)

// StatusError is the detail behind a failed provider answer. It carries no
// URL query and no token.
type StatusError struct {
	Provider   string
	Status     int
	Sentinel   error
	RetryAfter time.Duration // zero when the provider gave no hint
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("%s: HTTP %d: %v", e.Provider, e.Status, e.Sentinel)
}
func (e *StatusError) Unwrap() error { return e.Sentinel }

// RetryAfter returns the wait a rate-limit error asks for.
func RetryAfter(err error) (time.Duration, bool) {
	var se *StatusError
	if errors.As(err, &se) && errors.Is(se.Sentinel, ErrRateLimited) {
		return se.RetryAfter, true
	}
	return 0, false
}

// classify maps an error onto the W41 source-run classes (cryptoinventory
// Class*). The scheduler has no dedicated rate-limit class, so throttling is
// "unreachable" (the AWS, Azure and Vault collectors do the same) and the
// sentinel plus RetryAfter let the caller back off.
func classify(err error) string {
	var ne net.Error
	switch {
	case errors.Is(err, ErrUnauthorized), errors.Is(err, ErrForbidden):
		return inv.ClassAccessDenied
	case errors.Is(err, ErrNotFound), errors.Is(err, ErrEmptyRepository), errors.Is(err, ErrPathNotAllowed):
		return inv.ClassInvalidSource
	case errors.Is(err, ErrRateLimited), errors.Is(err, ErrUpstream), errors.Is(err, ErrRedirectRefused), errors.Is(err, egress.ErrBlockedDestination):
		return inv.ClassUnreachable
	case errors.Is(err, context.DeadlineExceeded):
		return inv.ClassTimeout
	case errors.As(err, &ne):
		if ne.Timeout() {
			return inv.ClassTimeout
		}
		return inv.ClassUnreachable
	}
	return inv.ClassInternal
}

// wrap classes err and removes the token and any URL from its text. A
// *url.Error prints the full request URL, and GitHub's redirect URL carries
// a signed token, so only the underlying error is kept.
func wrap(err error, token string) error {
	if err == nil {
		return nil
	}
	var ce *inv.ClassedError
	if errors.As(err, &ce) {
		return err
	}
	class := classify(err)
	inner := err
	var ue *url.Error
	if errors.As(err, &ue) {
		inner = ue.Err
	}
	msg := inner.Error()
	if token != "" {
		msg = strings.ReplaceAll(msg, token, "[redacted]")
	}
	return &inv.ClassedError{Class: class, Err: &scrubbed{msg: msg, cause: inner}}
}

// scrubbed keeps the cause for errors.Is while printing only the cleaned text.
type scrubbed struct {
	msg   string
	cause error
}

func (s *scrubbed) Error() string { return s.msg }
func (s *scrubbed) Unwrap() error { return s.cause }
