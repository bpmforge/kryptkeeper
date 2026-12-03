// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package codefetch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"kryptkeeper/internal/codescan"
)

// Error classes recorded on a failed job (D-372).
const (
	ClassTimeout    = "scan_timeout"
	ClassTooLarge   = "too_large"
	ClassUnpack     = "unpack_failed"
	ClassScanFailed = "scan_failed"
	ClassBadResult  = "bad_result"
)

const (
	jobPrefix   = "job-"
	outSuffix   = ".out"
	resultFile  = "kryptkeeper-scan.json" // the scanner's --format json file name
	stderrRing  = 64 << 10
	killGrace   = 2 * time.Second
	defaultMaxR = 64 << 20
)

var jobIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// RunError carries the class the job record stores. Its message never holds
// scanned text: the child's stderr goes to the log only.
type RunError struct {
	Class string
	Err   error
}

func (e *RunError) Error() string { return e.Class + ": " + e.Err.Error() }
func (e *RunError) Unwrap() error { return e.Err }

// ErrorClass returns the job error class of err, "" for nil.
func ErrorClass(err error) string {
	var re *RunError
	if errors.As(err, &re) {
		return re.Class
	}
	if err != nil {
		return ClassScanFailed
	}
	return ""
}

// RunLimits bound the child. Zero fields take the D-372 defaults.
type RunLimits struct {
	Timeout        time.Duration
	MemoryBytes    int64
	CPUs           int
	MaxResultBytes int64
}

func (l RunLimits) withDefaults() RunLimits {
	if l.Timeout <= 0 {
		l.Timeout = 15 * time.Minute
	}
	if l.MemoryBytes <= 0 {
		l.MemoryBytes = 1 << 30
	}
	if l.CPUs <= 0 {
		l.CPUs = 2
	}
	if l.MaxResultBytes <= 0 {
		l.MaxResultBytes = defaultMaxR
	}
	return l
}

// Runner unpacks an archive and scans it in a child process of the hub
// binary. The child holds no hub credential: its environment is two limit
// variables and nothing else, so a parser bug in the scanner reaches a
// disposable directory and not the hub's keys.
type Runner struct {
	Binary   string // os.Executable() of the hub
	WorkRoot string
	Limits   RunLimits
	// ScanArgs is the subcommand before the scan flags; empty means
	// "scan code". Tests point it at a re-exec helper.
	ScanArgs []string
	Log      *slog.Logger
}

func (r *Runner) logger() *slog.Logger {
	if r.Log != nil {
		return r.Log
	}
	return slog.Default()
}

// Scan runs one job. The caller overwrites the repository URL, commit and ref
// with what it fetched: the child cannot name a different repository because
// the scanner's result carries none. A partial scan is res.Summary.Partial.
func (r *Runner) Scan(ctx context.Context, jobID string, archive io.Reader, lim Limits) (res *codescan.Result, st Stats, err error) {
	if !jobIDRe.MatchString(jobID) {
		return nil, st, &RunError{ClassUnpack, errors.New("invalid job id")}
	}
	rl := r.Limits.withDefaults()
	if err := os.MkdirAll(r.WorkRoot, 0o700); err != nil {
		return nil, st, fmt.Errorf("codefetch: work root: %w", err)
	}
	jobDir := filepath.Join(r.WorkRoot, jobPrefix+jobID)
	outDir := jobDir + outSuffix
	// Removed on every exit, including a panic, and also for a leftover from
	// a crashed earlier attempt of the same id.
	defer func() {
		_ = os.RemoveAll(jobDir)
		_ = os.RemoveAll(outDir)
	}()
	_ = os.RemoveAll(jobDir)
	_ = os.RemoveAll(outDir)
	for _, d := range []string{jobDir, outDir} {
		if err := os.Mkdir(d, 0o700); err != nil {
			return nil, st, fmt.Errorf("codefetch: job directory: %w", err)
		}
		if err := os.Chmod(d, 0o700); err != nil { // umask must not widen it
			return nil, st, fmt.Errorf("codefetch: job directory: %w", err)
		}
	}

	tctx, cancel := context.WithTimeout(ctx, rl.Timeout)
	defer cancel()

	st, err = Unpack(tctx, archive, jobDir, lim)
	if err != nil {
		return nil, st, classify(ctx, tctx, err, ClassUnpack)
	}

	if err := r.runChild(tctx, jobID, jobDir, outDir, rl); err != nil {
		return nil, st, classify(ctx, tctx, err, ClassScanFailed)
	}
	res, err = readResult(outDir, rl.MaxResultBytes)
	if err != nil {
		return nil, st, &RunError{ClassBadResult, err}
	}
	return res, st, nil
}

// classify maps an error to a RunError. A deadline of our own making is a
// timeout; a caller's cancellation is passed through unchanged.
func classify(parent, tctx context.Context, err error, def string) error {
	var re *RunError
	switch {
	case errors.As(err, &re):
		return err
	case parent.Err() != nil:
		return parent.Err()
	case errors.Is(tctx.Err(), context.DeadlineExceeded):
		return &RunError{ClassTimeout, context.DeadlineExceeded}
	case errors.Is(err, ErrTooLarge):
		return &RunError{ClassTooLarge, err}
	}
	return &RunError{def, err}
}

func (r *Runner) runChild(ctx context.Context, jobID, jobDir, outDir string, rl RunLimits) error {
	args := append([]string{}, r.ScanArgs...)
	if len(args) == 0 {
		args = []string{"scan", "code"}
	}
	// --allow-partial: an unreadable corner is reported in the result, not
	// turned into exit 2, so a job can end partial rather than failed.
	args = append(args, ".", "--format", "json", "--output-dir", outDir, "--allow-partial")
	cmd := exec.CommandContext(ctx, r.Binary, args...)
	cmd.Dir = jobDir
	cmd.Env = []string{"GOMEMLIMIT=" + strconv.FormatInt(rl.MemoryBytes, 10), "GOMAXPROCS=" + strconv.Itoa(rl.CPUs)}
	cmd.Stdin = nil
	ring := &ringBuffer{max: stderrRing}
	cmd.Stderr = ring
	cmd.WaitDelay = killGrace
	confine(cmd)

	err := cmd.Run()
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) && ee.ExitCode() == codescan.ExitFindings {
		return nil
	}
	// The tail is for an operator and is never stored with the job.
	r.logger().Warn("code scan child failed", "job_id", jobID, "stderr", ring.String())
	if errors.As(err, &ee) {
		return fmt.Errorf("scanner exited with code %d", ee.ExitCode())
	}
	return fmt.Errorf("scanner did not run: %w", err)
}

// readResult reads the scanner's JSON from outDir through os.Root, so a
// planted symlink cannot point it elsewhere, and decodes it as strictly as
// the upload route does.
func readResult(outDir string, max int64) (*codescan.Result, error) {
	root, err := os.OpenRoot(outDir)
	if err != nil {
		return nil, errors.New("no result")
	}
	defer root.Close()
	f, err := root.Open(resultFile)
	if err != nil {
		return nil, errors.New("no result")
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, errors.New("result unreadable")
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("result larger than %d bytes", max)
	}
	var res codescan.Result
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&res); err != nil {
		return nil, errors.New("result does not decode")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("result has trailing data")
	}
	if res.SchemaVersion != codescan.SchemaVersion {
		return nil, fmt.Errorf("schema_version must be %d", codescan.SchemaVersion)
	}
	return &res, nil
}

// Sweep removes job directories a crashed hub left behind. It touches only
// entries this package names, never anything else under WorkRoot.
func (r *Runner) Sweep() error {
	ents, err := os.ReadDir(r.WorkRoot)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("codefetch: sweep: %w", err)
	}
	var errs []error
	for _, e := range ents {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), jobPrefix) {
			continue
		}
		if err := os.RemoveAll(filepath.Join(r.WorkRoot, e.Name())); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// ringBuffer keeps the last max bytes written.
type ringBuffer struct {
	mu  sync.Mutex
	max int
	buf []byte
}

func (b *ringBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf = append(b.buf, p...)
	if over := len(b.buf) - b.max; over > 0 {
		b.buf = append(b.buf[:0], b.buf[over:]...)
	}
	return len(p), nil
}

func (b *ringBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.buf)
}
