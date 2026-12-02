// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package codescan

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"kryptkeeper/internal/codescan/config"
)

const (
	defaultMaxFile         = 2 << 20
	defaultMaxKeyContainer = 1 << 20
	maxGitignoreBytes      = 1 << 20
)

var keyContainerExt = map[string]bool{
	".p12": true, ".pfx": true, ".jks": true, ".keystore": true, ".ppk": true,
	".pem": true, ".key": true, ".der": true, ".crt": true, ".cer": true,
}

var languageByExt = map[string]string{
	".go": "go", ".java": "java", ".py": "python", ".js": "javascript",
	".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
	".ts": "typescript", ".tsx": "typescript", ".cs": "csharp",
}

func languageOf(p string) string { return languageByExt[strings.ToLower(path.Ext(p))] }

// candidate is a file the walk found that no ignore rule removed.
type candidate struct {
	rel   string
	size  int64
	lang  string
	test  bool
	isKey bool
	// gomod is set for Go files only.
	gomod goModule
}

type walker struct {
	root    *os.Root
	absRoot string
	exclude []ignoreRule
	tests   []ignoreRule
	// visited is bucketed by size and mtime (not name: a symlink reports its
	// own name) so the os.SameFile check
	// stays cheap on trees with tens of thousands of directories.
	visited map[dirKey][]os.FileInfo
	files   []candidate
	skipped []Skipped
}

// walk lists the files under root. Everything goes through os.Root, so a
// symlink that leaves the tree fails instead of being read.
func walk(root *os.Root, absRoot string, cfg *config.Config) ([]candidate, []Skipped, error) {
	w := &walker{root: root, absRoot: absRoot}
	for _, p := range cfg.Paths.Exclude {
		if r, ok := parseIgnoreRule(p); ok {
			w.exclude = append(w.exclude, r)
		}
	}
	for _, p := range cfg.Paths.Tests {
		if r, ok := parseIgnoreRule(p); ok {
			w.tests = append(w.tests, r)
		}
	}
	info, err := root.Stat(".")
	if err != nil {
		return nil, nil, err
	}
	w.visited = map[dirKey][]os.FileInfo{}
	w.markVisited(info)
	w.dir(".", "", nil)
	gm := newGoModules(root)
	for i := range w.files {
		if w.files[i].lang == "go" {
			w.files[i].gomod = gm.of(w.files[i].rel)
		}
	}
	sort.Slice(w.skipped, func(i, j int) bool { return w.skipped[i].Path < w.skipped[j].Path })
	return w.files, w.skipped, nil
}

func (w *walker) skip(rel, reason string) {
	w.skipped = append(w.skipped, Skipped{Path: rel, Reason: reason})
}

func (w *walker) isIgnored(sets []ignoreSet, rel string, isDir bool) bool {
	if ignored([]ignoreSet{{rules: w.exclude}}, rel, isDir) {
		return true
	}
	return ignored(sets, rel, isDir)
}

// isTest tags a file under a configured test path, by its own path or any
// parent directory's.
func (w *walker) isTest(rel string) bool {
	parts := strings.Split(rel, "/")
	for i := 1; i <= len(parts); i++ {
		p := strings.Join(parts[:i], "/")
		for _, r := range w.tests {
			if r.matches(p, i < len(parts)) {
				return true
			}
		}
	}
	return false
}

func (w *walker) dir(rel, base string, sets []ignoreSet) {
	if body := w.readGitignore(path.Join(rel, ".gitignore")); body != "" {
		sets = append(sets[:len(sets):len(sets)], ignoreSet{base: base, rules: parseIgnoreFile(body)})
	}
	entries, err := fs.ReadDir(w.root.FS(), rel)
	if err != nil {
		w.skip(displayPath(rel), SkipReadError)
		return
	}
	for _, e := range entries {
		name := e.Name()
		if name == ".git" {
			continue
		}
		child := name
		if rel != "." {
			child = rel + "/" + name
		}
		w.entry(child, e, sets)
	}
}

func displayPath(rel string) string {
	if rel == "." {
		return "."
	}
	return rel
}

// readGitignore returns the file body, or "" when absent or unreadable: an
// unreadable ignore file must not hide the rest of the tree.
func (w *walker) readGitignore(rel string) string {
	rel = strings.TrimPrefix(rel, "./")
	// Stat first: opening a FIFO named .gitignore would block the scan.
	if st, err := w.root.Stat(rel); err != nil || !st.Mode().IsRegular() {
		return ""
	}
	f, err := w.root.Open(rel)
	if err != nil {
		return ""
	}
	defer f.Close()
	b, _ := io.ReadAll(io.LimitReader(f, maxGitignoreBytes))
	return string(b)
}

func (w *walker) entry(rel string, e fs.DirEntry, sets []ignoreSet) {
	typ := e.Type()
	var info fs.FileInfo
	isDir := typ.IsDir()
	if typ&fs.ModeSymlink != 0 {
		st, err := w.root.Stat(rel)
		if err != nil {
			if w.isIgnored(sets, rel, false) {
				return
			}
			if errors.Is(err, fs.ErrNotExist) && !strings.Contains(err.Error(), "escapes") {
				w.skip(rel, SkipReadError) // dangling
			} else {
				w.skip(rel, SkipSymlinkOutside)
			}
			return
		}
		info, isDir = st, st.IsDir()
		typ = st.Mode().Type()
	}
	if w.isIgnored(sets, rel, isDir) {
		return
	}
	switch {
	case isDir:
		st, err := w.root.Stat(rel)
		if err != nil {
			w.skip(rel, SkipReadError)
			return
		}
		// A directory reached twice (a symlink to a sibling or an ancestor)
		// is walked once; this also breaks cycles.
		if !w.markVisited(st) {
			return
		}
		w.dir(rel, rel, sets)
	case typ.IsRegular():
		if info == nil {
			var err error
			if info, err = e.Info(); err != nil {
				w.skip(rel, SkipReadError)
				return
			}
		}
		ext := strings.ToLower(path.Ext(rel))
		w.files = append(w.files, candidate{rel: rel, size: info.Size(), lang: languageOf(rel), test: w.isTest(rel), isKey: keyContainerExt[ext]})
	default:
		w.files = append(w.files, candidate{rel: rel, size: -1, lang: languageOf(rel), test: w.isTest(rel)})
	}
}

// absOf joins the absolute root with a relative slash path.
func absOf(absRoot, rel string) string { return filepath.Join(absRoot, filepath.FromSlash(rel)) }

type dirKey struct {
	size  int64
	mtime int64
}

// markVisited records a directory and reports false if it was already seen.
func (w *walker) markVisited(st os.FileInfo) bool {
	k := dirKey{st.Size(), st.ModTime().UnixNano()}
	for _, v := range w.visited[k] {
		if os.SameFile(v, st) {
			return false
		}
	}
	w.visited[k] = append(w.visited[k], st)
	return true
}
