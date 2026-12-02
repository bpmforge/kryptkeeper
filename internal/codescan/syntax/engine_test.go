// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package syntax

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestParseJavaTree(t *testing.T) {
	src := "class A {\n  void f() { g(1); }\n}\n"
	tr := treeOf(t, "java", src)
	if tr.Nodes[0].Type != "program" || tr.Nodes[0].Parent != -1 || tr.HasError {
		t.Fatalf("root: %+v error=%v", tr.Nodes[0], tr.HasError)
	}
	var call int32 = -1
	for i, n := range tr.Nodes {
		if n.Type == "method_invocation" {
			call = int32(i)
		}
	}
	if call < 0 {
		t.Fatal("no method_invocation")
	}
	name := tr.ChildByField(call, "name")
	if name < 0 || tr.Text(name) != "g" || tr.Nodes[name].Field != "name" {
		t.Errorf("name child: %d", name)
	}
	if tr.ChildByField(call, "nope") != -1 || tr.Text(-1) != "" {
		t.Error("missing field must be -1 and Text(-1) empty")
	}
	if line, col := tr.Pos(tr.Nodes[call].Start); line != 2 || col != 14 {
		t.Errorf("pos: %d:%d", line, col)
	}
	if kids := tr.Children(call); len(kids) != 2 {
		t.Errorf("children: %d", len(kids))
	}
	// Every node is linked from its parent and siblings run in source order.
	for i, n := range tr.Nodes {
		for c := n.FirstChild; c >= 0; c = tr.Nodes[c].NextSibling {
			if tr.Nodes[c].Parent != int32(i) {
				t.Fatalf("node %d: child %d has parent %d", i, c, tr.Nodes[c].Parent)
			}
			if nx := tr.Nodes[c].NextSibling; nx >= 0 && tr.Nodes[nx].Start < tr.Nodes[c].End {
				t.Fatalf("siblings out of order at %d", c)
			}
		}
	}
}

func TestParseErrorFlag(t *testing.T) {
	tr := treeOf(t, "java", "class { void ( }")
	if !tr.HasError {
		t.Error("a broken file must set HasError")
	}
	tr = treeOf(t, "python", "def f(:\n  pass\n")
	if !tr.HasError {
		t.Error("a broken Python file must set HasError")
	}
}

func TestParseEmptyAndUnknown(t *testing.T) {
	tr := treeOf(t, "python", "")
	if len(tr.Nodes) == 0 {
		t.Error("an empty file still has a root")
	}
	if _, err := testEngine.Parse(context.Background(), "cobol", nil); err == nil {
		t.Error("unknown language accepted")
	}
}

func TestAllEmbeddedGrammarsLoad(t *testing.T) {
	for lang, src := range map[string]string{"java": "class A {}", "python": "x = 1", "javascript": "let x = 1", "typescript": "let x: number = 1", "csharp": "class A {}"} {
		if tr := treeOf(t, lang, src); tr.HasError {
			t.Errorf("%s: parse error on a valid file", lang)
		}
	}
}

func TestHashMismatchRefused(t *testing.T) {
	gz, want, err := embeddedGrammars("java")
	if err != nil {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		t.Fatal(err)
	}
	wasm, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	wasm[len(wasm)/2] ^= 0xff
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write(wasm)
	_ = zw.Close()
	e, err := newEngine(context.Background(), func(string) ([]byte, string, error) { return buf.Bytes(), want, nil })
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close(context.Background())
	for range 2 { // the refusal is remembered: the module never runs
		_, err = e.Parse(context.Background(), "java", []byte("class A {}"))
		if err == nil || !strings.Contains(err.Error(), "refusing") {
			t.Fatalf("a corrupted grammar must be refused: %v", err)
		}
	}
}

func TestMissingManifestEntryRefused(t *testing.T) {
	e, err := newEngine(context.Background(), func(string) ([]byte, string, error) { return nil, "", errors.New("no such grammar") })
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close(context.Background())
	if _, err := e.Parse(context.Background(), "java", nil); err == nil {
		t.Error("a missing grammar must fail")
	}
}

func bigJava(methods int) []byte {
	var b strings.Builder
	b.WriteString("class Big {\n")
	for i := 0; i < methods; i++ {
		b.WriteString("  int m(int a, int b) { return a * b + helper(a, \"text\") - b / 2; }\n")
	}
	b.WriteString("}\n")
	return []byte(b.String())
}

func TestDeadlineFallsBackAndInstanceIsDiscarded(t *testing.T) {
	src := bigJava(120000) // ~8 MB: far more than 20 ms of parsing
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := testEngine.Parse(ctx, "java", src)
	if !errors.Is(err, ErrDeadline) {
		t.Fatalf("want ErrDeadline, got %v", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Errorf("deadline not honoured: %v", time.Since(start))
	}
	if tr := treeOf(t, "java", "class A {}"); tr.HasError { // the engine still works
		t.Error("parse after a deadline failed")
	}
}

func TestExpiredContextIsADeadline(t *testing.T) {
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	if _, err := testEngine.Parse(ctx, "java", []byte("class A {}")); !errors.Is(err, ErrDeadline) {
		t.Errorf("got %v", err)
	}
	cctx, stop := context.WithCancel(context.Background())
	stop()
	if _, err := testEngine.Parse(cctx, "java", nil); !errors.Is(err, context.Canceled) {
		t.Errorf("got %v", err)
	}
}

func TestTrapOnMemoryCapDiscardsInstance(t *testing.T) {
	deep := []byte("class A { int x = " + strings.Repeat("(", 200000) + "1" + strings.Repeat(")", 200000) + "; }")
	_, err := testEngine.Parse(context.Background(), "java", deep)
	if !errors.Is(err, ErrTrap) {
		t.Fatalf("want ErrTrap, got %v", err)
	}
	if tr := treeOf(t, "java", "class A { int y; }"); tr.HasError {
		t.Error("parse after a trap failed")
	}
}

func TestBigInstanceIsRecycled(t *testing.T) {
	e, err := NewEngine(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close(context.Background())
	if _, err := e.Parse(context.Background(), "java", bigJava(100)); err != nil {
		t.Fatal(err)
	}
	l := e.langs["java"]
	if len(l.free) != 1 {
		t.Fatalf("a small instance should be pooled: %d", len(l.free))
	}
	// WASM memory never shrinks, so an instance past the recycle size is closed
	// rather than returned to the pool.
	in := l.free[0]
	if _, ok := in.mod.Memory().Grow(recycleBytes / 65536); !ok {
		t.Fatal("could not grow the instance")
	}
	l.free = nil
	l.release(context.Background(), in, false)
	if len(l.free) != 0 {
		t.Error("an instance over the recycle size was pooled")
	}
	if _, err := e.Parse(context.Background(), "java", bigJava(10)); err != nil {
		t.Errorf("parse after recycling: %v", err)
	}
}

func TestPoolIsBounded(t *testing.T) {
	e, err := NewEngine(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close(context.Background())
	if _, err := e.Parse(context.Background(), "python", []byte("x = 1\n")); err != nil {
		t.Fatal(err)
	}
	l := e.langs["python"]
	var ins []*instance
	for range maxFree + 3 {
		in, err := l.acquire(context.Background(), e)
		if err != nil {
			t.Fatal(err)
		}
		ins = append(ins, in)
	}
	for _, in := range ins {
		l.release(context.Background(), in, false)
	}
	if len(l.free) != maxFree {
		t.Errorf("pool holds %d, want %d", len(l.free), maxFree)
	}
}

func TestConcurrentParse(t *testing.T) {
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 15; i++ {
				lang, src := "java", "class A { void f() { g("+strings.Repeat("1", i+1)+"); } }"
				if g%2 == 1 {
					lang, src = "python", "def f():\n    g("+strings.Repeat("1", i+1)+")\n"
				}
				tr, err := testEngine.Parse(context.Background(), lang, []byte(src))
				if err != nil || tr.HasError {
					errs <- errors.Join(err, errors.New("bad parse"))
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestClosedEngine(t *testing.T) {
	e, err := NewEngine(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Parse(context.Background(), "java", nil); err == nil {
		t.Error("a closed engine parsed")
	}
}

func TestBudget(t *testing.T) {
	if budgetMS(context.Background()) != defaultBudget {
		t.Error("no deadline: default budget")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	if budgetMS(ctx) != maxBudget {
		t.Error("budget is capped")
	}
	ctx2, cancel2 := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel2()
	if budgetMS(ctx2) != 1 {
		t.Error("budget is at least 1 ms")
	}
}
