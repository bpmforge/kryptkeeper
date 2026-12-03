// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package syntax

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"kryptkeeper/internal/codescan"
	"kryptkeeper/internal/codescan/rules"
)

// parseShare is the part of the file deadline the parser may use; the rest is
// kept for the lexer fallback and the matcher, so a file the parser cannot
// finish is still scanned inside the deadline and the scan stays whole.
const parseShare = 0.6

type detector struct {
	e     *Engine
	langs []string
}

// NewDetector returns the detector for the given languages. It parses with
// tree-sitter and falls back to the lexer for a file the parser traps on or
// cannot finish in time, returning codescan.ErrDegraded with the hits.
func NewDetector(e *Engine, langs ...string) codescan.Detector {
	return &detector{e: e, langs: langs}
}

func (d *detector) Name() string { return "syntax:" + fmt.Sprint(d.langs) }

func (d *detector) Accepts(f *codescan.File) bool { return slices.Contains(d.langs, f.Language) }

func (d *detector) Detect(ctx context.Context, f *codescan.File, rs *rules.Set) (hits []codescan.Hit, err error) {
	// A parser or adapter bug must not take the scan down with it.
	defer func() {
		if r := recover(); r != nil {
			hits, err = nil, fmt.Errorf("syntax detector: %v", r)
		}
	}()
	pctx := ctx
	if dl, ok := ctx.Deadline(); ok {
		var cancel context.CancelFunc
		pctx, cancel = context.WithDeadline(ctx, time.Now().Add(time.Duration(float64(time.Until(dl))*parseShare)))
		defer cancel()
	}
	tree, perr := d.e.Parse(pctx, grammarFor(f), f.Content)
	if perr == nil && len(tree.Nodes) > 0 && tree.Nodes[0].Type != "ERROR" {
		facts, ferr := treeFacts(ctx, f.Language, tree)
		if ferr != nil {
			return nil, ferr
		}
		return Apply(f.Language, rs, facts, f.Content, false), nil
	}
	if perr != nil && !errors.Is(perr, ErrTrap) && !errors.Is(perr, ErrDeadline) {
		return nil, perr
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	facts := FromTokens(f.Language, Lex(f.Language, f.Content), f.Content)
	return Apply(f.Language, rs, facts, f.Content, true), codescan.ErrDegraded
}

// grammarFor names the grammar module for a file. A .tsx file is TypeScript
// as far as the rules go, but `<T>x` is a cast in .ts and the start of an
// element in .tsx, so it needs its own grammar to parse without errors.
func grammarFor(f *codescan.File) string {
	if f.Language == "typescript" && strings.HasSuffix(strings.ToLower(f.Path), ".tsx") {
		return "tsx"
	}
	return f.Language
}

func treeFacts(ctx context.Context, lang string, t *Tree) ([]Fact, error) {
	switch lang {
	case "java":
		return FromJavaTree(ctx, t)
	case "python":
		return FromPythonTree(ctx, t)
	case "javascript", "typescript":
		return FromJSTree(ctx, t)
	case "csharp":
		return FromCSharpTree(ctx, t)
	}
	return nil, fmt.Errorf("syntax: no tree adapter for %q", lang)
}
