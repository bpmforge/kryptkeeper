// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package cli is the "code" command shared by kryptkeeper-scan and
// "kryptkeeper scan code", so both produce byte-identical output.
package cli

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"kryptkeeper/internal/codescan"
	"kryptkeeper/internal/codescan/catalogue"
	"kryptkeeper/internal/codescan/config"
	"kryptkeeper/internal/codescan/deps"
	"kryptkeeper/internal/codescan/golang"
	"kryptkeeper/internal/codescan/homemade"
	"kryptkeeper/internal/codescan/keymaterial"
	"kryptkeeper/internal/codescan/report"
	"kryptkeeper/internal/codescan/rules"
	"kryptkeeper/internal/codescan/sarif"
	"kryptkeeper/internal/codescan/syntax"
	"kryptkeeper/internal/codescan/upload"
	"kryptkeeper/internal/cryptopolicy"
)

// EnvAPIKey carries the upload key. It is never a flag, so it stays out of
// process listings and CI logs.
const EnvAPIKey = upload.EnvAPIKey

const maxConfigBytes = 1 << 20

const usage = `usage: kryptkeeper-scan code [path] [flags]

  --config FILE         repository config (default <path>/.kryptkeeper-scan.yaml)
  --baseline FILE       baseline file (default <path>/.kryptkeeper-scan-baseline.json)
  --update-baseline     record the current findings as the baseline
  --format LIST         comma list of sarif,cbom,json,text (default text)
  --output-dir DIR      where sarif/cbom/json/text files go (default .; text then
                        goes to a file instead of stdout)
  --fail-on LEVEL       none, info, low, medium, high or critical (default from config, then high)
  --profile NAME        crypto policy profile (default from config, then nist-2030)
  --changed-since REF   not available in 1.4
  --upload --hub URL    send the result to a hub (key from ` + EnvAPIKey + `;
                        the hub defaults to ` + upload.EnvURL + `)
  --ca-file FILE        PEM bundle trusted in addition to the system roots, for --upload
  --repo-url URL --commit SHA --ref REF --default-branch NAME   upload metadata
  --allow-partial       exit 0/1 even when part of the tree could not be scanned
  --sarif-new-only      leave baselined and suppressed findings out of the SARIF
                        (GitHub code scanning would list them as open alerts)

exit: 0 clean, 1 new findings at or above --fail-on, 2 usage or scan error
`

// SyntaxLanguages are the languages the tree-sitter detector handles.
var SyntaxLanguages = []string{"java", "python", "javascript", "typescript", "csharp"}

// Detectors lists every detector the scanner runs; add new ones here. The
// caller closes the syntax engine when the scan is over.
func Detectors(eng *syntax.Engine, cat *catalogue.Catalogue) []codescan.Detector {
	return []codescan.Detector{golang.New(), keymaterial.New(), deps.New(cat), homemade.New(), syntax.NewDetector(eng, SyntaxLanguages...)}
}

// formatFiles maps each output format to its file name under --output-dir.
var formatFiles = map[string]string{
	"sarif": "kryptkeeper-scan.sarif",
	"cbom":  "kryptkeeper-scan.cdx.json",
	"json":  "kryptkeeper-scan.json",
	"text":  "kryptkeeper-scan.txt",
}

type env struct {
	stdout, stderr io.Writer
	getenv         func(string) string
	now            func() time.Time
}

// Main runs "code [path] [flags]" and returns the process exit code (0/1/2 per the design).
func Main(ctx context.Context, args []string, stdout, stderr io.Writer, version string) int {
	return MainWithEnv(ctx, args, stdout, stderr, version, os.Getenv)
}

// MainWithEnv is Main with the environment supplied by the caller, so a host
// process (the demo seeder) can hand the scanner an upload key without
// putting it in its own environment.
func MainWithEnv(ctx context.Context, args []string, stdout, stderr io.Writer, version string, getenv func(string) string) int {
	return run(ctx, args, version, env{stdout: stdout, stderr: stderr, getenv: getenv, now: time.Now})
}

type flags struct {
	configPath, baseline, formats, outputDir, failOn, profile  string
	changedSince, hub, caFile, repoURL, commit, ref, defBranch string
	updateBaseline, doUpload, allowPartial, sarifNewOnly       bool
}

func run(ctx context.Context, args []string, version string, e env) int {
	if len(args) == 0 || args[0] != "code" {
		fmt.Fprint(e.stderr, usage)
		return codescan.ExitError
	}
	var f flags
	fs := flag.NewFlagSet("code", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&f.configPath, "config", "", "")
	fs.StringVar(&f.baseline, "baseline", "", "")
	fs.BoolVar(&f.updateBaseline, "update-baseline", false, "")
	fs.StringVar(&f.formats, "format", "text", "")
	fs.StringVar(&f.outputDir, "output-dir", "", "")
	fs.StringVar(&f.failOn, "fail-on", "", "")
	fs.StringVar(&f.profile, "profile", "", "")
	fs.StringVar(&f.changedSince, "changed-since", "", "")
	fs.BoolVar(&f.doUpload, "upload", false, "")
	fs.StringVar(&f.hub, "hub", "", "")
	fs.BoolVar(&f.allowPartial, "allow-partial", false, "")
	fs.BoolVar(&f.sarifNewOnly, "sarif-new-only", false, "")
	fs.StringVar(&f.caFile, "ca-file", "", "")
	fs.StringVar(&f.repoURL, "repo-url", "", "")
	fs.StringVar(&f.commit, "commit", "", "")
	fs.StringVar(&f.ref, "ref", "", "")
	fs.StringVar(&f.defBranch, "default-branch", "", "")

	// The stdlib stops at the first non-flag, but the synopsis puts path
	// before the flags, so parse in rounds and collect the positionals.
	var pos []string
	rest := args[1:]
	for {
		if err := fs.Parse(rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				fmt.Fprint(e.stdout, usage)
				return codescan.ExitOK
			}
			return usageErr(e, err.Error())
		}
		rest = fs.Args()
		if len(rest) == 0 {
			break
		}
		pos = append(pos, rest[0])
		rest = rest[1:]
	}
	if len(pos) > 1 {
		return usageErr(e, "only one path may be given")
	}
	path := "."
	if len(pos) == 1 {
		path = pos[0]
	}

	set := map[string]bool{}
	fs.Visit(func(fl *flag.Flag) { set[fl.Name] = true })
	if set["changed-since"] {
		fmt.Fprintln(e.stderr, "--changed-since is not available in 1.4; see docs/ROADMAP.md")
		return codescan.ExitError
	}
	formats, err := parseFormats(f.formats)
	if err != nil {
		return usageErr(e, err.Error())
	}
	if f.failOn != "" && f.failOn != "none" && rules.SeverityRank(f.failOn) < 0 {
		return usageErr(e, fmt.Sprintf("--fail-on %q is not none, info, low, medium, high or critical", f.failOn))
	}
	if f.profile != "" {
		if _, ok := cryptopolicy.ProfileByName(f.profile); !ok {
			return usageErr(e, fmt.Sprintf("unknown --profile %q", f.profile))
		}
	}
	if f.doUpload && f.hub == "" {
		f.hub = strings.TrimSpace(e.getenv(upload.EnvURL))
	}
	if f.doUpload && f.hub == "" {
		return usageErr(e, "--upload requires --hub URL or "+upload.EnvURL)
	}
	if f.hub != "" && !f.doUpload {
		return usageErr(e, "--hub is only used with --upload")
	}
	apiKey := strings.TrimSpace(e.getenv(EnvAPIKey))
	if f.doUpload && apiKey == "" {
		return usageErr(e, "--upload needs the API key in "+EnvAPIKey)
	}

	cfg, err := loadConfig(path, f.configPath)
	if err != nil {
		fmt.Fprintf(e.stderr, "kryptkeeper-scan: %v\n", err)
		return codescan.ExitError
	}
	cat, err := catalogue.Load()
	if err != nil {
		fmt.Fprintf(e.stderr, "kryptkeeper-scan: %v\n", err)
		return codescan.ExitError
	}
	rs, err := rules.Load()
	if err != nil {
		fmt.Fprintf(e.stderr, "kryptkeeper-scan: %v\n", err)
		return codescan.ExitError
	}
	eng, err := syntax.NewEngine(ctx)
	if err != nil {
		fmt.Fprintf(e.stderr, "kryptkeeper-scan: %v\n", err)
		return codescan.ExitError
	}
	defer func() { _ = eng.Close(context.WithoutCancel(ctx)) }()
	opts := codescan.Options{
		Root: path, Config: cfg, Detectors: Detectors(eng, cat), Rules: rs, ScannerVersion: version,
		BaselinePath: f.baseline, UpdateBaseline: f.updateBaseline, AllowPartial: f.allowPartial,
		FailOn: f.failOn, Profile: f.profile, Now: e.now,
	}
	res, err := codescan.Run(ctx, opts)
	if err != nil {
		fmt.Fprintf(e.stderr, "kryptkeeper-scan: %v\n", err)
		return codescan.ExitError
	}
	code := codescan.ExitCode(res, opts)

	absRoot, err := filepath.Abs(path)
	if err != nil {
		fmt.Fprintf(e.stderr, "kryptkeeper-scan: %v\n", err)
		return codescan.ExitError
	}
	if err := writeOutputs(e, f, formats, res, rs, absRoot, code); err != nil {
		fmt.Fprintf(e.stderr, "kryptkeeper-scan: %v\n", err)
		return codescan.ExitError
	}
	if f.doUpload {
		if err := doUpload(ctx, e, f, res, apiKey); err != nil {
			fmt.Fprintf(e.stderr, "kryptkeeper-scan: %s\n", strings.ReplaceAll(err.Error(), apiKey, "[redacted]"))
			return codescan.ExitError
		}
	}
	return code
}

func usageErr(e env, msg string) int {
	fmt.Fprintf(e.stderr, "kryptkeeper-scan: %s\n\n%s", msg, usage)
	return codescan.ExitError
}

func parseFormats(s string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if _, ok := formatFiles[p]; !ok {
			return nil, fmt.Errorf("--format %q: each entry must be sarif, cbom, json or text", p)
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out, nil
}

func loadConfig(root, explicit string) (*config.Config, error) {
	if explicit != "" {
		fh, err := os.Open(explicit)
		if err != nil {
			return nil, fmt.Errorf("config: %w", err)
		}
		defer fh.Close()
		b, err := io.ReadAll(io.LimitReader(fh, maxConfigBytes+1))
		if err != nil {
			return nil, fmt.Errorf("config: %w", err)
		}
		if len(b) > maxConfigBytes {
			return nil, fmt.Errorf("config: %s is larger than %d bytes", explicit, maxConfigBytes)
		}
		return config.Parse(b)
	}
	r, err := os.OpenRoot(root)
	if err != nil {
		return nil, fmt.Errorf("scan root: %w", err)
	}
	defer r.Close()
	return config.Load(r)
}

func writeOutputs(e env, f flags, formats []string, res *codescan.Result, rs *rules.Set, absRoot string, exit int) error {
	for _, format := range formats {
		var buf bytes.Buffer
		var err error
		switch format {
		case "sarif":
			err = sarif.Write(&buf, res, rs, sarif.Options{SrcRoot: absRoot, NewOnly: f.sarifNewOnly})
		case "cbom":
			err = codescan.WriteCBOM(&buf, res, codescan.CBOMMeta{Name: filepath.Base(absRoot), Commit: f.commit})
		case "json":
			err = report.WriteJSON(&buf, res)
		case "text":
			err = report.WriteText(&buf, res, report.TextOptions{ExitCode: exit})
		}
		if err != nil {
			return fmt.Errorf("write %s: %w", format, err)
		}
		if format == "text" && f.outputDir == "" {
			if _, err := e.stdout.Write(buf.Bytes()); err != nil {
				return err
			}
			continue
		}
		dir := f.outputDir
		if dir == "" {
			dir = "."
		}
		if err := writeFile(dir, formatFiles[format], buf.Bytes()); err != nil {
			return err
		}
	}
	return nil
}

// writeFile replaces dir/name atomically so a CI upload step never sees a
// half-written report.
func writeFile(dir, name string, b []byte) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+name+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // no-op after a successful rename
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(dir, name))
}

func doUpload(ctx context.Context, e env, f flags, res *codescan.Result, apiKey string) error {
	repo := upload.RepoInfoFromEnv(e.getenv, f.defBranch)
	if f.repoURL != "" {
		repo.URL = f.repoURL
	}
	if f.commit != "" {
		repo.Commit = f.commit
	}
	if f.ref != "" {
		repo.Ref = f.ref
		repo.DefaultBranch = f.defBranch != "" && (f.ref == f.defBranch || f.ref == "refs/heads/"+f.defBranch)
	}
	out, err := upload.Upload(ctx, res, upload.Options{HubURL: f.hub, APIKey: apiKey, CAFile: f.caFile, Repo: repo})
	if err != nil {
		return err
	}
	fmt.Fprintf(e.stderr, "uploaded: scan %s, %s, %d finding(s), %d new\n", out.ScanID, out.Outcome, out.FindingsTotal, out.FindingsNew)
	return nil
}
