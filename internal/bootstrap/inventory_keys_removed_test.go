// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// W47-12 (D-340, D-377, D-387): no caller in ui, cmd, sdk, docs or tests uses
// the removed 1.2 key inventory route. The 410 test in this package and the
// migration notes (and the dated records of earlier waves) are the only places
// that name it. The console's own page route "/inventory/keys" is not the API
// path and is not matched.
var removedKeyRoute = regexp.MustCompile(`api/v1/inventory/keys|GET /inventory/keys`)

func TestNoCallerUsesTheRemovedKeyInventoryRoute(t *testing.T) {
	root := filepath.Join("..", "..")
	scanned := []string{"ui/src", "ui/e2e", "cmd", "sdk", "docs", "tests", "scripts"}
	// Migration notes and history: what the route was and when it went.
	allowed := []string{
		"docs/UPGRADING_2.0.md", "docs/ROADMAP.md", "docs/DECISIONS.md", "docs/STATUS.md",
		"docs/board/", "docs/security/", "docs/v1-vision/", "docs/release/",
		"scripts/validate-openapi.sh",
		// The doctor command's help names the route its readiness check reports on.
		"cmd/kryptkeeper/doctor_upgrade.go",
	}
	ext := map[string]bool{".go": true, ".ts": true, ".tsx": true, ".md": true, ".yaml": true, ".yml": true, ".json": true, ".py": true, ".sh": true}
	files := 0
	var hits []string
	for _, dir := range scanned {
		_ = filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			rel, _ := filepath.Rel(root, p)
			rel = filepath.ToSlash(rel)
			if d.IsDir() {
				if d.Name() == "node_modules" || d.Name() == "dist" {
					return fs.SkipDir
				}
				return nil
			}
			if !ext[filepath.Ext(p)] {
				return nil
			}
			for _, a := range allowed {
				if rel == a || strings.HasSuffix(a, "/") && strings.HasPrefix(rel, a) {
					return nil
				}
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return nil
			}
			files++
			for i, line := range strings.Split(string(b), "\n") {
				if removedKeyRoute.MatchString(line) {
					hits = append(hits, fmt.Sprintf("%s:%d", rel, i+1))
				}
			}
			return nil
		})
	}
	if files < 200 {
		t.Fatalf("scanned only %d files; the walk is broken", files)
	}
	if len(hits) > 0 {
		t.Fatalf("the removed key inventory route is still used:\n%s", strings.Join(hits, "\n"))
	}
}
