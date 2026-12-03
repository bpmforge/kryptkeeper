// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package codeinventory

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"

	"kryptkeeper/internal/codefetch"
	"kryptkeeper/internal/codescan"
	"kryptkeeper/internal/cryptoinventory"
	"kryptkeeper/internal/gitprovider"
)

// Job error classes the scheduler adds to the W41 set and codefetch's
// (D-373). The strings equal codefetch's so a RunError class stores as is.
const (
	ClassTooLarge    = codefetch.ClassTooLarge
	ClassScanTimeout = codefetch.ClassTimeout
	ClassBadResult   = codefetch.ClassBadResult
	// ClassInterrupted marks a job a crashed or restarted hub left running.
	ClassInterrupted = "interrupted"
)

// ScheduledScanKeyID is the api_key_id a scheduled scan is stored under, so
// the API can tell it from a pipeline upload (which never carries it). The
// bootstrap package aliases it.
const ScheduledScanKeyID = "scheduler"

// Ingester stores one scan. *Store satisfies it: a scheduled scan goes
// through exactly the code path the upload route uses (Store.Ingest), so the
// repository is the same crypto_sources row, findings upsert and retire by
// the D-323 pattern, and a Partial input retires nothing.
type Ingester interface {
	Ingest(ctx context.Context, in ScanInput) (ScanRecord, error)
}

var (
	hostRe     = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`)
	repoPartRe = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	commitRe   = regexp.MustCompile(`^[0-9a-fA-F]{7,64}$`)
)

// repositoryIdentity is the normalised host/owner/name of one of a
// connection's repositories. It reproduces the upload route's normalisation
// (bootstrap.normalizeRepositoryURL, which this package cannot import) so a
// pipeline upload and a scheduled scan resolve to one crypto_sources row.
func repositoryIdentity(conn Connection, fullName string) (string, error) {
	host := strings.ToLower(conn.Host())
	if !hostRe.MatchString(host) {
		return "", errors.New("connection host is not usable")
	}
	parts := strings.Split(strings.Trim(fullName, "/"), "/")
	if n := len(parts); n > 0 {
		parts[n-1] = strings.TrimSuffix(parts[n-1], ".git")
	}
	if len(parts) < 2 {
		return "", errors.New("repository needs an owner and a name")
	}
	for _, p := range parts {
		if p == "" || p == "." || p == ".." || !repoPartRe.MatchString(p) {
			return "", errors.New("repository has an invalid path")
		}
	}
	return host + "/" + strings.Join(parts, "/"), nil
}

// Host is the web host of the connection's provider.
func (c Connection) Host() string {
	if c.BaseURL != "" {
		if u, err := url.Parse(c.BaseURL); err == nil && u.Hostname() != "" {
			return u.Hostname()
		}
	}
	switch c.Provider {
	case ProviderGitLab:
		return "gitlab.com"
	case ProviderGitHub:
		return "github.com"
	}
	return ""
}

func printable(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) })
}

func findingSubtype(f codescan.Finding) string {
	switch {
	case f.Code == cryptoinventory.CodePrivateKeyCommitted:
		return SubtypePrivateKey
	case strings.HasPrefix(f.Code, "code.dependency_"):
		return SubtypeDependency
	case f.RuleID == "KK0304": // a certificate signed with a broken hash
		return SubtypeCertificate
	}
	return SubtypeAPICall
}

// fetched is what the parent knows about a scan independent of the child's
// result. The child cannot name a repository, so the parent supplies the
// URL, commit and ref from what it fetched (D-372).
type fetched struct {
	Tenant, Repository, Commit, Branch string
	Partial                            bool // the unpack skipped content the scanner never saw
	At                                 time.Time
}

// scanInputFromResult maps the runner's result to the store's input. The
// scanner's Repository fields do not exist on the result, so nothing from the
// child can redirect the findings to another repository.
func scanInputFromResult(res *codescan.Result, f fetched) (ScanInput, error) {
	if res.SchemaVersion != codescan.SchemaVersion {
		return ScanInput{}, fmt.Errorf("schema_version must be %d", codescan.SchemaVersion)
	}
	if !commitRe.MatchString(f.Commit) {
		return ScanInput{}, errors.New("commit is not hex")
	}
	for _, v := range []string{res.ScannerVersion, res.RulesetVersion, res.Profile} {
		if v == "" || len(v) > 64 || !printable(v) {
			return ScanInput{}, errors.New("result version fields are not acceptable")
		}
	}
	in := ScanInput{
		Tenant: f.Tenant, APIKeyID: ScheduledScanKeyID, Repository: f.Repository, Commit: strings.ToLower(f.Commit),
		Ref: "refs/heads/" + f.Branch, DefaultBranch: true,
		Partial:        res.Summary.Partial || f.Partial,
		ScannerVersion: res.ScannerVersion, RulesetVersion: res.RulesetVersion, Profile: res.Profile,
		At: f.At, Findings: make([]FindingInput, 0, len(res.Findings)),
	}
	for _, x := range res.Findings {
		fi := FindingInput{
			Fingerprint: x.Fingerprint, Code: x.Code, RuleID: x.RuleID, Severity: x.Severity, Confidence: x.Confidence,
			Path: x.Path, Line: x.Line, Language: x.Language, Algorithm: x.Algorithm, Mode: x.Mode, Curve: x.Curve,
			KeyBits: x.KeyBits, Subtype: findingSubtype(x), SPKISHA256: x.SPKISHA256, New: x.BaselineState == codescan.BaselineNew,
		}
		if x.Suppression != nil {
			fi.Suppressed, fi.SuppressionReason = true, x.Suppression.Reason
		}
		in.Findings = append(in.Findings, fi)
	}
	return in, nil
}

// errorClassOf maps any error of a job step to the class stored on the job.
func errorClassOf(err error) string {
	var re *codefetch.RunError
	var ce *cryptoinventory.ClassedError
	switch {
	case err == nil:
		return ""
	case errors.As(err, &re):
		return re.Class
	case errors.Is(err, gitprovider.ErrTooLarge), errors.Is(err, codefetch.ErrTooLarge):
		return ClassTooLarge
	case errors.As(err, &ce):
		return ce.Class
	case errors.Is(err, ErrInvalidScan):
		return ClassBadResult
	}
	return cryptoinventory.ClassInternal
}

// trackReader remembers the first read error that is not EOF, so a failure of
// the provider's stream stays visible when the unpacker wraps it.
type trackReader struct {
	r   io.Reader
	err error
}

func (t *trackReader) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) && t.err == nil {
		t.err = err
	}
	return n, err
}

const (
	maxGitmodulesEntries = 20000
	maxGitmodulesBytes   = 1 << 20
)

// moduleCounter counts the submodules named in the archive's top-level
// .gitmodules while the archive streams to the unpacker. Submodules arrive in
// the archive as empty directories (D-371), so the file is the only record.
// The goroutine always drains the pipe: a stalled reader would stall the scan.
type moduleCounter struct {
	pw   *io.PipeWriter
	done chan struct{}
	n    int
}

func startModuleCounter() *moduleCounter {
	pr, pw := io.Pipe()
	m := &moduleCounter{pw: pw, done: make(chan struct{})}
	go func() {
		defer close(m.done)
		m.n = countSubmodules(pr)
		_, _ = io.Copy(io.Discard, pr) // drain so the tee never blocks
	}()
	return m
}

// tee returns a reader that also feeds the counter.
func (m *moduleCounter) tee(r io.Reader) io.Reader { return io.TeeReader(r, m.pw) }

// finish ends the stream and returns the count.
func (m *moduleCounter) finish() int {
	_ = m.pw.Close() // Close on a pipe writer always returns nil
	<-m.done
	return m.n
}

func countSubmodules(r io.Reader) int {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return 0
	}
	tr := tar.NewReader(zr)
	for i := 0; i < maxGitmodulesEntries; i++ {
		hdr, err := tr.Next()
		if err != nil {
			return 0
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			continue
		}
		parts := strings.Split(strings.TrimPrefix(hdr.Name, "./"), "/")
		if len(parts) != 2 || parts[1] != ".gitmodules" {
			continue
		}
		b, err := io.ReadAll(io.LimitReader(tr, maxGitmodulesBytes))
		if err != nil {
			return 0
		}
		n := 0
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "[submodule") {
				n++
			}
		}
		return n
	}
	return 0
}
