// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package syntax

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"kryptkeeper/internal/codescan"
)

var wantRE = regexp.MustCompile(`(?://|#) want (KK\d{4})((?: \w+=\S+)*)`)

type want struct {
	rule, alg, mode string
	bits, line      int
}

func parseWants(src string) []want {
	var out []want
	for i, l := range strings.Split(src, "\n") {
		m := wantRE.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		w := want{rule: m[1], line: i + 1}
		for _, kv := range strings.Fields(m[2]) {
			k, v, _ := strings.Cut(kv, "=")
			switch k {
			case "alg":
				w.alg = v
			case "mode":
				w.mode = v
			case "bits":
				w.bits, _ = strconv.Atoi(v)
			}
		}
		out = append(out, w)
	}
	return out
}

// degradedEngine fails every parse, so the detector takes the lexer path.
func degradedEngine(t *testing.T) *Engine {
	t.Helper()
	e, err := NewEngine(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	e.hook = func(context.Context, string) error { return ErrTrap }
	t.Cleanup(func() { _ = e.Close(context.Background()) })
	return e
}

func TestRuleSamples(t *testing.T) {
	rs := mustRules(t)
	lexEngine := degradedEngine(t)
	dirs, _ := filepath.Glob("testdata/*/KK*")
	if len(dirs) == 0 {
		t.Fatal("no samples")
	}
	pos, neg := map[string]int{}, map[string]int{}
	for _, dir := range dirs {
		id, lang := filepath.Base(dir), filepath.Base(filepath.Dir(dir))
		rule, ok := rs.ByID(id)
		if !ok {
			t.Fatalf("%s: no such rule", id)
		}
		files, _ := filepath.Glob(filepath.Join(dir, "*.txt"))
		for _, f := range files {
			raw, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			src := string(raw)
			isPos := strings.HasPrefix(filepath.Base(f), "pos")
			var wants []want
			for _, w := range parseWants(src) {
				if w.rule == id {
					wants = append(wants, w)
				}
			}
			if isPos {
				pos[id]++
			} else {
				neg[id]++
			}
			if isPos && len(wants) == 0 || !isPos && len(wants) != 0 {
				t.Fatalf("%s: a positive needs a want marker and a negative none", f)
			}
			t.Run(id+"/"+filepath.Base(f), func(t *testing.T) {
				for name, det := range map[string]codescan.Detector{"tree": NewDetector(testEngine, lang), "lexer": NewDetector(lexEngine, lang)} {
					res := scanWith(t, det, lang, src)
					var got []codescan.Finding
					for _, fd := range res.Findings {
						if fd.RuleID == id {
							got = append(got, fd)
						}
					}
					sort.Slice(got, func(i, j int) bool { return got[i].Line < got[j].Line })
					if len(got) != len(wants) {
						t.Fatalf("%s: findings %d, want %d: %+v", name, len(got), len(wants), got)
					}
					for i, w := range wants {
						g := got[i]
						if g.Line != w.line || g.Severity != rule.Severity || g.Code != rule.Code {
							t.Errorf("%s: finding %d: %+v, want line %d", name, i, g, w.line)
						}
						if w.alg != "" && g.Algorithm != w.alg || w.mode != "" && g.Mode != w.mode || w.bits != 0 && g.KeyBits != w.bits {
							t.Errorf("%s: finding %d: alg %q mode %q bits %d, want %+v", name, i, g.Algorithm, g.Mode, g.KeyBits, w)
						}
						if name == "lexer" && rule.Confidence == "high" && g.Confidence != "medium" {
							t.Errorf("lexer finding must be medium confidence, got %q", g.Confidence)
						}
					}
					if name == "lexer" && len(res.Summary.Degraded) != 1 || res.Summary.Partial {
						t.Errorf("%s: summary %+v", name, res.Summary)
					}
				}
			})
		}
	}
	for i := range rs.Rules {
		r := &rs.Rules[i]
		if inSampledRange(r.ID) && (pos[r.ID] < 2 || neg[r.ID] < 2) {
			t.Errorf("%s: %d positive and %d negative samples, need 2 of each", r.ID, pos[r.ID], neg[r.ID])
		}
	}
}

// inSampledRange is true for the rule ids this package's detectors own: Java
// and Python (KK0200-0299), JavaScript and TypeScript (KK0600-0649), C#
// (KK0650-0699).
func inSampledRange(id string) bool {
	return id >= "KK0200" && id < "KK0300" || id >= "KK0600" && id < "KK0700"
}
