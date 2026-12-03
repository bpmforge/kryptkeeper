// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package syntax parses source with tree-sitter grammars compiled to WASM and
// run in wazero, so the scanner reads untrusted code inside a sandbox with a
// memory cap and a deadline (D-345, W42-01). A file the parser cannot finish
// falls back to the lexer (lex.go); both feed one matcher through facts.
package syntax

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"embed"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"
)

//go:embed grammars/*.wasm.gz grammars/grammars.sha256
var grammarFS embed.FS

// Parse failures the caller answers with the lexer fallback.
var (
	ErrDeadline = errors.New("syntax: parse deadline exceeded")
	ErrTrap     = errors.New("syntax: parser trapped")
)

const (
	memoryLimitPages = 1024     // 64 MiB per instance
	recycleBytes     = 32 << 20 // wasm memory never shrinks: drop big instances
	maxFree          = 8        // idle instances kept per language
	nodeWords        = 6
	maxNameLen       = 256
	defaultBudget    = 5000 // ms, when the context has no deadline
	maxBudget        = 60000
)

// grammarSource yields a gzipped module and the SHA-256 of its decompressed
// bytes; tests swap it to prove a corrupted module is refused.
type grammarSource func(lang string) (gz []byte, wantSHA string, err error)

func embeddedGrammars(lang string) ([]byte, string, error) {
	gz, err := grammarFS.ReadFile("grammars/" + lang + ".wasm.gz")
	if err != nil {
		return nil, "", fmt.Errorf("syntax: no grammar for %q", lang)
	}
	man, err := grammarFS.ReadFile("grammars/grammars.sha256")
	if err != nil {
		return nil, "", err
	}
	for _, l := range strings.Split(string(man), "\n") {
		if f := strings.Fields(l); len(f) == 2 && f[1] == lang+".wasm" {
			return gz, f[0], nil
		}
	}
	return nil, "", fmt.Errorf("syntax: %s is not in the manifest", lang)
}

// Engine owns one wazero runtime. Modules compile lazily per language and
// instances are pooled. It is safe for concurrent use.
type Engine struct {
	rt    wazero.Runtime
	cache wazero.CompilationCache
	src   grammarSource
	// hook, set by tests only, runs before each Parse and may force a failure.
	hook func(ctx context.Context, lang string) error

	mu     sync.Mutex
	langs  map[string]*language
	closed bool
}

// NewEngine starts the runtime. It compiles nothing yet.
func NewEngine(ctx context.Context) (*Engine, error) { return newEngine(ctx, embeddedGrammars) }

func newEngine(ctx context.Context, src grammarSource) (*Engine, error) {
	cache := wazero.NewCompilationCache()
	cfg := wazero.NewRuntimeConfigCompiler().
		WithMemoryLimitPages(memoryLimitPages).
		// The guest checks its own deadline; wazero's per-call context check
		// costs about four times the parse speed (W42-01).
		WithCloseOnContextDone(false).
		WithCompilationCache(cache)
	rt := wazero.NewRuntimeWithConfig(ctx, cfg)
	if _, err := wasi_snapshot_preview1.Instantiate(ctx, rt); err != nil {
		_ = rt.Close(ctx)
		_ = cache.Close(ctx)
		return nil, fmt.Errorf("syntax: %w", err)
	}
	return &Engine{rt: rt, cache: cache, src: src, langs: map[string]*language{}}, nil
}

// Close releases every instance and the runtime.
func (e *Engine) Close(ctx context.Context) error {
	e.mu.Lock()
	e.closed = true
	e.mu.Unlock()
	err := e.rt.Close(ctx)
	if cerr := e.cache.Close(ctx); err == nil {
		err = cerr
	}
	return err
}

// language is one compiled grammar and its instance pool.
type language struct {
	once     sync.Once
	err      error
	compiled wazero.CompiledModule
	syms     []string
	fields   []string

	mu   sync.Mutex
	free []*instance
}

type instance struct {
	mod                           api.Module
	alloc, free, parse, tableFunc api.Function
}

func (e *Engine) language(ctx context.Context, name string) (*language, error) {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return nil, errors.New("syntax: engine closed")
	}
	l := e.langs[name]
	if l == nil {
		l = &language{}
		e.langs[name] = l
	}
	e.mu.Unlock()
	// A failed load (a hash mismatch above all) is remembered: the module is
	// never retried, so it never runs.
	l.once.Do(func() { l.err = e.load(context.WithoutCancel(ctx), name, l) })
	return l, l.err
}

func (e *Engine) load(ctx context.Context, name string, l *language) error {
	gz, want, err := e.src(name)
	if err != nil {
		return err
	}
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return fmt.Errorf("syntax: %s grammar: %w", name, err)
	}
	wasm, err := io.ReadAll(io.LimitReader(zr, 64<<20))
	if err != nil {
		return fmt.Errorf("syntax: %s grammar: %w", name, err)
	}
	sum := sha256.Sum256(wasm)
	if hex.EncodeToString(sum[:]) != want {
		return fmt.Errorf("syntax: %s grammar does not match its manifest hash; refusing to run it", name)
	}
	if l.compiled, err = e.rt.CompileModule(ctx, wasm); err != nil {
		return fmt.Errorf("syntax: compile %s: %w", name, err)
	}
	inst, err := e.instantiate(ctx, l)
	if err != nil {
		return err
	}
	if l.syms, err = names(inst, "kk_symbol_count", "kk_symbol_name"); err == nil {
		l.fields, err = names(inst, "kk_field_count", "kk_field_name")
	}
	if err != nil {
		_ = inst.mod.Close(ctx)
		return err
	}
	l.free = append(l.free, inst)
	return nil
}

func (e *Engine) instantiate(ctx context.Context, l *language) (*instance, error) {
	// WithSysNanotime: the default clock is fake and would fire the guest
	// deadline after a few thousand reads. No FS, env, args or stdio.
	m, err := e.rt.InstantiateModule(ctx, l.compiled, wazero.NewModuleConfig().
		WithName("").WithStartFunctions("_initialize").WithSysNanotime())
	if err != nil {
		return nil, fmt.Errorf("syntax: instantiate: %w", err)
	}
	in := &instance{mod: m, alloc: m.ExportedFunction("kk_alloc"), free: m.ExportedFunction("kk_free"),
		parse: m.ExportedFunction("kk_parse"), tableFunc: m.ExportedFunction("kk_table")}
	if in.alloc == nil || in.free == nil || in.parse == nil || in.tableFunc == nil {
		_ = m.Close(ctx)
		return nil, errors.New("syntax: grammar module lacks the kk_* exports")
	}
	return in, nil
}

// names reads a symbol or field name table. Index 0 is kept as "" for fields.
func names(in *instance, countFn, nameFn string) ([]string, error) {
	ctx := context.Background()
	cnt, err := in.mod.ExportedFunction(countFn).Call(ctx)
	if err != nil {
		return nil, fmt.Errorf("syntax: %s: %w", countFn, err)
	}
	n := uint32(cnt[0])
	if n > 1<<16 {
		return nil, fmt.Errorf("syntax: implausible %s %d", countFn, n)
	}
	out := make([]string, n+1)
	for i := uint32(0); i <= n; i++ {
		p, err := in.mod.ExportedFunction(nameFn).Call(ctx, uint64(i))
		if err != nil {
			return nil, fmt.Errorf("syntax: %s: %w", nameFn, err)
		}
		out[i] = cString(in.mod.Memory(), uint32(p[0]))
	}
	return out, nil
}

func cString(m api.Memory, p uint32) string {
	if p == 0 {
		return ""
	}
	var b []byte
	for i := uint32(0); i < maxNameLen; i++ {
		c, ok := m.ReadByte(p + i)
		if !ok || c == 0 {
			break
		}
		b = append(b, c)
	}
	return string(b)
}

func (l *language) acquire(ctx context.Context, e *Engine) (*instance, error) {
	l.mu.Lock()
	if n := len(l.free); n > 0 {
		in := l.free[n-1]
		l.free = l.free[:n-1]
		l.mu.Unlock()
		return in, nil
	}
	l.mu.Unlock()
	return e.instantiate(context.WithoutCancel(ctx), l)
}

// release pools the instance, or closes it after a failure or when its memory
// has grown past the recycle size.
func (l *language) release(ctx context.Context, in *instance, failed bool) {
	if !failed && in.mod.Memory().Size() <= recycleBytes {
		l.mu.Lock()
		if len(l.free) < maxFree {
			l.free = append(l.free, in)
			l.mu.Unlock()
			return
		}
		l.mu.Unlock()
	}
	_ = in.mod.Close(context.WithoutCancel(ctx))
}

// budgetMS is the time left on ctx for the guest, in milliseconds.
func budgetMS(ctx context.Context) uint64 {
	d, ok := ctx.Deadline()
	if !ok {
		return defaultBudget
	}
	ms := time.Until(d).Milliseconds()
	return uint64(min(max(ms, 1), maxBudget))
}

// Parse parses src as lang ("java", "python", "javascript", "typescript", "tsx",
// "csharp"). It returns ErrDeadline or ErrTrap when the parser could not
// finish, so the caller can fall back to the lexer.
func (e *Engine) Parse(ctx context.Context, lang string, src []byte) (*Tree, error) {
	switch err := ctx.Err(); {
	case errors.Is(err, context.DeadlineExceeded):
		return nil, ErrDeadline
	case err != nil:
		return nil, err
	}
	if e.hook != nil {
		if err := e.hook(ctx, lang); err != nil {
			return nil, err
		}
	}
	l, err := e.language(ctx, lang)
	if err != nil {
		return nil, err
	}
	in, err := l.acquire(ctx, e)
	if err != nil {
		return nil, err
	}
	t, err := in.run(ctx, l, src)
	l.release(ctx, in, err != nil)
	return t, err
}

func trap(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrTrap, fmt.Sprintf(format, a...))
}

// run is one parse. After any error the instance is unusable and the caller
// discards it, so a failed parse never calls kk_free.
func (in *instance) run(ctx context.Context, l *language, src []byte) (*Tree, error) {
	mem := in.mod.Memory()
	r, err := in.alloc.Call(ctx, uint64(len(src))+1)
	if err != nil || len(r) != 1 || uint32(r[0]) == 0 {
		return nil, trap("alloc: %v", err)
	}
	ptr := uint32(r[0])
	if !mem.Write(ptr, src) {
		return nil, trap("write source")
	}
	r, err = in.parse.Call(ctx, uint64(ptr), uint64(len(src)), budgetMS(ctx))
	if err != nil {
		return nil, trap("parse: %v", err)
	}
	n := int32(uint32(r[0]))
	switch {
	case n == -4:
		return nil, ErrDeadline
	case n < 0:
		return nil, trap("kk_parse returned %d", n)
	}
	if _, err = in.free.Call(ctx, uint64(ptr)); err != nil {
		return nil, trap("free: %v", err)
	}
	tp, err := in.tableFunc.Call(ctx)
	if err != nil {
		return nil, trap("table: %v", err)
	}
	buf, ok := mem.Read(uint32(tp[0]), uint32(n)*nodeWords*4)
	if !ok {
		return nil, trap("read table")
	}
	return decode(l, buf, int(n), src)
}

func decode(l *language, buf []byte, n int, src []byte) (*Tree, error) {
	t := &Tree{Nodes: make([]Node, n), Src: src}
	for i := range n {
		w := buf[i*nodeWords*4:]
		sym, start, end := binary.LittleEndian.Uint32(w), binary.LittleEndian.Uint32(w[4:]), binary.LittleEndian.Uint32(w[8:])
		parent, flags, field := binary.LittleEndian.Uint32(w[12:]), binary.LittleEndian.Uint32(w[16:]), binary.LittleEndian.Uint32(w[20:])
		// tree-sitter's built-in error symbols sit at the top of the u16 range.
		typ := "ERROR"
		if sym < 0xfffe {
			if int(sym) >= len(l.syms) {
				return nil, trap("node %d: symbol %d", i, sym)
			}
			typ = l.syms[sym]
		}
		if int(field) >= len(l.fields) || start > end || int(end) > len(src) {
			return nil, trap("node %d out of range", i)
		}
		nd := &t.Nodes[i]
		nd.Type, nd.Field, nd.Start, nd.End = typ, l.fields[field], start, end
		nd.Named, nd.Error = flags&1 != 0, flags&2 != 0
		nd.Parent = -1
		if parent != 0xffffffff {
			if int(parent) >= i {
				return nil, trap("node %d has parent %d", i, parent)
			}
			nd.Parent = int32(parent)
		}
		t.HasError = t.HasError || nd.Error
	}
	t.link()
	return t, nil
}
