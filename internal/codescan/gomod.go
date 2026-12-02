// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package codescan

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"path"
	"strconv"
	"strings"
)

const maxGoModBytes = 1 << 20

// goModule is the module a Go file belongs to.
type goModule struct {
	path string // module path, "" when no go.mod was found
	dir  string // slash directory of the go.mod relative to the root
}

// goModules finds the closest go.mod above each directory, reading each
// directory once. It goes through os.Root, so a go.mod symlink that leaves the
// tree is not followed.
type goModules struct {
	root  *os.Root
	cache map[string]goModule
}

func newGoModules(root *os.Root) *goModules {
	return &goModules{root: root, cache: map[string]goModule{}}
}

// of returns the module of the Go file at rel.
func (g *goModules) of(rel string) goModule {
	return g.dir(path.Dir(rel))
}

func (g *goModules) dir(dir string) goModule {
	if m, ok := g.cache[dir]; ok {
		return m
	}
	var m goModule
	if p := g.read(path.Join(dir, "go.mod")); p != "" {
		m = goModule{path: p, dir: dir}
	} else if dir != "." {
		m = g.dir(path.Dir(dir))
	}
	g.cache[dir] = m
	return m
}

// read returns the module path a go.mod declares, or "" when the file is
// absent, not regular, unreadable or has no module line. Stat comes first so
// a FIFO named go.mod cannot block the scan.
func (g *goModules) read(rel string) string {
	if st, err := g.root.Stat(rel); err != nil || !st.Mode().IsRegular() {
		return ""
	}
	f, err := g.root.Open(rel)
	if err != nil {
		return ""
	}
	defer f.Close()
	b, _ := io.ReadAll(io.LimitReader(f, maxGoModBytes))
	return parseModulePath(b)
}

// parseModulePath reads the module directive: `module path`, with the path
// optionally quoted, ignoring // comments.
func parseModulePath(b []byte) string {
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(nil, maxGoModBytes)
	for sc.Scan() {
		line, _, _ := strings.Cut(sc.Text(), "//")
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), "module")
		if !ok || rest == "" || (rest[0] != ' ' && rest[0] != '\t') {
			continue
		}
		rest = strings.TrimSpace(rest)
		if rest == "" {
			return ""
		}
		if u, err := strconv.Unquote(rest); err == nil {
			return u
		}
		return strings.Fields(rest)[0]
	}
	return ""
}
