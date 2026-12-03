// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package codescan

import (
	"context"
	"errors"
	"time"

	"kryptkeeper/internal/codescan/config"
	"kryptkeeper/internal/codescan/rules"
)

// Skipped reasons.
const (
	SkipTooLarge       = "too_large"
	SkipSymlinkOutside = "symlink_outside_root"
	SkipDeadline       = "deadline"
	SkipReadError      = "read_error"
	SkipParseError     = "parse_error"
	SkipNotRegular     = "not_regular"
)

// Baseline states.
const (
	BaselineNew       = "new"
	BaselineUnchanged = "unchanged"
)

// SchemaVersion is the version of the Result shape.
const SchemaVersion = 1

// Suppression records an in-source `kryptkeeper:ignore` that matched.
type Suppression struct {
	Kind   string `json:"kind"` // always "inSource"
	Reason string `json:"reason"`
}

// Finding is one judged result. It has no field that can hold source text,
// snippets or key bytes (D-346).
type Finding struct {
	RuleID     string `json:"rule_id"`
	Code       string `json:"code"`
	Severity   string `json:"severity"`
	Confidence string `json:"confidence"`
	// Path is slash-separated and relative to the scan root.
	Path               string       `json:"path"`
	Line               int          `json:"line"`
	Column             int          `json:"column"`
	Language           string       `json:"language"`
	Function           string       `json:"function"`
	Algorithm          string       `json:"algorithm,omitempty"`
	Mode               string       `json:"mode,omitempty"`
	Curve              string       `json:"curve,omitempty"`
	KeyBits            int          `json:"key_bits,omitempty"`
	Message            string       `json:"message"` // one sentence, no source text
	Fingerprint        string       `json:"fingerprint"`
	SPKISHA256         string       `json:"spki_sha256,omitempty"`
	Suppression        *Suppression `json:"suppression,omitempty"`
	BaselineState      string       `json:"baseline_state"` // "new" | "unchanged"
	SeverityOverridden string       `json:"severity_overridden,omitempty"`
	Test               bool         `json:"test"`
	// WrapperCode marks a finding in a file inside a configured wrapper,
	// where severity is never lowered (W42-07).
	WrapperCode bool `json:"wrapper_code,omitempty"`
	Fix         *Fix `json:"fix,omitempty"`
}

// Region is a span in a file: 1-based, end column exclusive.
type Region struct {
	StartLine   int `json:"start_line"`
	StartColumn int `json:"start_column"`
	EndLine     int `json:"end_line"`
	EndColumn   int `json:"end_column"`
}

// Fix is a suggestion the scanner never applies (D-348). Insert is
// replacement text the rule generates (for example "tls.VersionTLS12"), never
// text copied from the repository.
type Fix struct {
	Description string `json:"description"`
	Region      Region `json:"region"`
	Insert      string `json:"insert"`
}

// Usage is a CBOM inventory entry. Findings are a subset view: usages include
// compliant use.
type Usage struct {
	Kind       string `json:"kind"` // api_call | dependency | private_key | certificate
	Path       string `json:"path"`
	Line       int    `json:"line"`
	Language   string `json:"language"`
	Algorithm  string `json:"algorithm,omitempty"`
	Mode       string `json:"mode,omitempty"`
	Curve      string `json:"curve,omitempty"`
	KeyBits    int    `json:"key_bits,omitempty"`
	Library    string `json:"library,omitempty"`
	ViaWrapper bool   `json:"via_wrapper,omitempty"`
	// Version and Ecosystem describe a dependency usage (W42-06).
	Version   string `json:"version,omitempty"`
	Ecosystem string `json:"ecosystem,omitempty"`
	// CertSHA256 and NotAfter describe a certificate (RFC 3339 UTC).
	CertSHA256 string `json:"cert_sha256,omitempty"`
	NotAfter   string `json:"not_after,omitempty"`
}

// Skipped is a path the scan did not (fully) read. Nothing is dropped silently.
type Skipped struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// Summary counts what happened.
type Summary struct {
	FilesScanned int       `json:"files_scanned"`
	Skipped      []Skipped `json:"skipped"`
	// Degraded lists files a detector scanned with its fallback parser; their
	// findings carry reduced confidence. Sorted, never nil.
	Degraded   []string       `json:"degraded"`
	Partial    bool           `json:"partial"`
	BySeverity map[string]int `json:"by_severity"` // unsuppressed findings
	New        int            `json:"new"`
	Baselined  int            `json:"baselined"`
	Suppressed int            `json:"suppressed"`
}

// Result is the whole outcome of one scan.
type Result struct {
	SchemaVersion  int       `json:"schema_version"`
	ScannerVersion string    `json:"scanner_version"`
	RulesetVersion string    `json:"ruleset_version"`
	PolicyVersion  string    `json:"policy_version"`
	Profile        string    `json:"profile"`
	Findings       []Finding `json:"findings"`
	Usages         []Usage   `json:"usages"`
	Summary        Summary   `json:"summary"`
}

// File is one candidate file handed to detectors. Content is read only when
// some detector accepts the file, so Accepts must decide on Path and Language.
type File struct {
	Path     string // slash-separated, relative to the root
	Abs      string
	Language string // from the extension; "" when unknown
	Content  []byte
	Test     bool
	// GoModule is the module path from the closest go.mod above a Go file, ""
	// when there is none; GoModuleDir is the slash-separated directory
	// holding that go.mod, relative to the scan root ("." for the root).
	GoModule    string
	GoModuleDir string
}

// FileInfo is what a detector learned about a file's identity, for wrappers.
type FileInfo struct {
	// Package is the Go import path of the file's package, the Java package,
	// the C# namespace, the dotted Python module or the JS file path.
	Package      string
	Imports      []string
	WrapperCalls []WrapperCall
}

// WrapperCall is a call whose resolved path is under a wrapper prefix.
type WrapperCall struct {
	Line int
	Path string
}

// Describer is the optional interface a detector implements to tell the
// engine which package a file belongs to and what it imports. wrappers are the
// configured package prefixes for the file's language.
type Describer interface {
	Describe(f *File, wrappers []string) FileInfo
}

// Hit is a detector's raw observation. The engine judges it into a Finding.
type Hit struct {
	RuleID string
	Line   int
	Column int
	// Function is the enclosing function name, "" at file scope.
	Function string
	// Statement is the normalised statement text: used for the fingerprint
	// ONLY, never copied into a Finding.
	Statement  string
	Algorithm  string
	Mode       string
	Curve      string
	KeyBits    int
	SPKISHA256 string
	// Severity and Confidence override the rule's defaults when set: the
	// severity of some codes depends on context only the detector sees (a key
	// under a test path, a hash used for a signature), and a lexer fallback is
	// less certain than a parse tree.
	Severity   string
	Confidence string
	// Message replaces the rule's message when set: a detector that knows
	// something the rule cannot (the catalogue's replacement library).
	Message string
	Usage   *Usage // optional inventory entry
	// Fix is dropped by the engine unless the rule declares fix:, so a
	// detector cannot offer an unsafe fix.
	Fix *Fix
}

// ErrDegraded is returned by a detector together with its hits when it could
// not use its primary parser on a file and fell back to a coarser one (the
// lexer, W42-04). The engine keeps the hits and lists the file under
// Summary.Degraded; the scan is not partial.
var ErrDegraded = errors.New("codescan: file scanned in degraded mode")

// Detector finds hits in one language family. A detector may return
// ErrDegraded with a non-nil hit slice; any other error drops the file.
type Detector interface {
	Name() string
	Accepts(f *File) bool
	Detect(ctx context.Context, f *File, rs *rules.Set) ([]Hit, error)
}

// Options configure Run.
type Options struct {
	Root           string
	Config         *config.Config // nil = defaults
	Detectors      []Detector
	Rules          *rules.Set // nil = the embedded rules
	ScannerVersion string
	BaselinePath   string // "" = <root>/.kryptkeeper-scan-baseline.json
	UpdateBaseline bool
	AllowPartial   bool
	FailOn         string // "" = config, then "high"
	Profile        string // "" = config, then nist-2030
	// MaxFileBytes defaults to 2 MiB.
	MaxFileBytes int64
	// MaxKeyContainerBytes defaults to 1 MiB; key containers are .p12 .pfx
	// .jks .keystore .ppk .pem .key .der .crt .cer.
	MaxKeyContainerBytes int64
	// FileDeadline defaults to 5s and bounds each detector call.
	FileDeadline time.Duration
	Now          func() time.Time
}
