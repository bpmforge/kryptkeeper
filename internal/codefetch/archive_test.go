// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package codefetch

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type ent struct {
	h    tar.Header
	body []byte
}

func reg(name, body string) ent {
	return ent{h: tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o755, Size: int64(len(body))}, body: []byte(body)}
}

func dirEnt(name string) ent {
	return ent{h: tar.Header{Name: name, Typeflag: tar.TypeDir, Mode: 0o755}}
}

func link(name, target string, typ byte) ent {
	return ent{h: tar.Header{Name: name, Typeflag: typ, Linkname: target}}
}

func build(t testing.TB, ents ...ent) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for _, e := range ents {
		h := e.h
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if len(e.body) > 0 {
			if _, err := tw.Write(e.body); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// sandbox returns <parent>/job (0700) and the parent, so a case can prove
// nothing was written beside it.
func sandbox(t testing.TB) (parent, dir string) {
	t.Helper()
	parent = t.TempDir()
	dir = filepath.Join(parent, "job")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return parent, dir
}

func assertContained(t testing.TB, parent, dir string) {
	t.Helper()
	err := filepath.WalkDir(parent, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == parent || p == dir || strings.HasPrefix(p, dir+string(filepath.Separator)) {
			if d.Type()&fs.ModeSymlink != 0 || (!d.IsDir() && !d.Type().IsRegular()) {
				t.Errorf("unexpected non-regular entry %s", p)
			}
			return nil
		}
		t.Errorf("path outside job directory: %s", p)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func unpack(t *testing.T, data []byte, lim Limits) (Stats, error, string, string) {
	t.Helper()
	parent, dir := sandbox(t)
	st, err := Unpack(context.Background(), bytes.NewReader(data), dir, lim)
	assertContained(t, parent, dir)
	return st, err, parent, dir
}

func exists(dir, rel string) bool {
	_, err := os.Lstat(filepath.Join(dir, rel))
	return err == nil
}

func TestUnpackStripsWrapperAndForcesModes(t *testing.T) {
	data := build(t, dirEnt("repo-abc/"), dirEnt("repo-abc/sub/"), reg("repo-abc/sub/a.go", "package a"), reg("repo-abc/b.txt", "b"))
	st, err, _, dir := unpack(t, data, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	if st.Files != 2 || st.Dirs != 2 || st.Bytes != 10 {
		t.Fatalf("stats %+v", st)
	}
	fi, err := os.Stat(filepath.Join(dir, "sub", "a.go"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("file: %v %v", fi, err)
	}
	di, _ := os.Stat(filepath.Join(dir, "sub"))
	if di.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %v", di.Mode())
	}
	if exists(dir, "repo-abc") || exists(dir, stripTmp) {
		t.Fatal("wrapper left behind")
	}
}

func TestUnpackKeepsNamesWithoutSingleWrapper(t *testing.T) {
	data := build(t, reg("a/x", "1"), reg("b/y", "2"))
	_, err, _, dir := unpack(t, data, DefaultLimits())
	if err != nil || !exists(dir, "a/x") || !exists(dir, "b/y") {
		t.Fatalf("err=%v", err)
	}
	// A lone top-level file is not a wrapper.
	_, err, _, dir = unpack(t, build(t, reg("only", "1")), DefaultLimits())
	if err != nil || !exists(dir, "only") {
		t.Fatalf("lone file: %v", err)
	}
	// A child named like the wrapper survives the strip.
	_, err, _, dir = unpack(t, build(t, reg("w/w", "1")), DefaultLimits())
	if err != nil || !exists(dir, "w") {
		t.Fatalf("same-name child: %v", err)
	}
}

func TestUnpackRejectsUnsafeNames(t *testing.T) {
	cases := map[string]string{
		"dotdot":        "../evil",
		"dotdot-nested": "a/../../evil",
		"dotdot-folded": "a/../b",
		"absolute":      "/etc/evil",
		"depth-65":      strings.Repeat("d/", 64) + "f",
	}
	for name, n := range cases {
		t.Run(name, func(t *testing.T) {
			_, err, _, _ := unpack(t, build(t, reg(n, "x")), DefaultLimits())
			if !errors.Is(err, ErrUnsafePath) {
				t.Fatalf("err = %v", err)
			}
		})
	}
	// Exactly MaxDepth is fine.
	_, err, _, _ := unpack(t, build(t, reg(strings.Repeat("d/", 63)+"f", "x"), reg("z", "y")), DefaultLimits())
	if err != nil {
		t.Fatalf("depth 64: %v", err)
	}
}

func TestCleanNameRejectsNUL(t *testing.T) {
	// The tar reader cuts names at a NUL, so this guards the check itself.
	if _, err := cleanName("a\x00b", 8); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("err = %v", err)
	}
}

func TestUnpackSkipsLinksAndSpecials(t *testing.T) {
	data := build(t,
		link("w/passwd", "/etc/passwd", tar.TypeSymlink),
		link("w/up", "../../outside", tar.TypeSymlink),
		link("w/hard", "../../etc/passwd", tar.TypeLink),
		ent{h: tar.Header{Name: "w/null", Typeflag: tar.TypeChar, Devmajor: 1, Devminor: 3}},
		ent{h: tar.Header{Name: "w/disk", Typeflag: tar.TypeBlock, Devmajor: 8}},
		ent{h: tar.Header{Name: "w/fifo", Typeflag: tar.TypeFifo}},
		reg("w/ok", "fine"),
	)
	st, err, _, dir := unpack(t, data, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	if st.SkippedLinks != 3 || st.SkippedSpecial != 3 || st.Files != 1 {
		t.Fatalf("stats %+v", st)
	}
	for _, n := range []string{"passwd", "up", "hard", "null", "disk", "fifo", "w"} {
		if exists(dir, n) {
			t.Fatalf("%s was created", n)
		}
	}
}

func TestUnpackWriteThroughPlantedLinkImpossible(t *testing.T) {
	// A link entry followed by a file under it must not follow the link,
	// because links are never created.
	data := build(t, link("w/out", "/tmp", tar.TypeSymlink), reg("w/out/pwn", "x"))
	_, err, _, dir := unpack(t, data, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(filepath.Join(dir, "out"))
	if err != nil || !fi.IsDir() {
		t.Fatalf("out should be a plain directory: %v %v", fi, err)
	}
}

func TestUnpackLargeFileSkippedAndCounted(t *testing.T) {
	lim := DefaultLimits()
	lim.MaxFileBytes = 1024
	data := build(t, reg("w/big", strings.Repeat("a", 4096)), reg("w/small", "s"))
	st, err, _, dir := unpack(t, data, lim)
	if err != nil || st.SkippedLarge != 1 || st.Files != 1 || exists(dir, "big") || !exists(dir, "small") {
		t.Fatalf("st=%+v err=%v", st, err)
	}
}

func TestUnpackDeclaredHugeFileTruncated(t *testing.T) {
	// A header claiming 10 GiB with no data behind it: the stream ends early,
	// so the read fails and nothing is written for it.
	h := tar.Header{Name: "w/sparse", Typeflag: tar.TypeReg, Size: 10 << 30}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	if err := tw.WriteHeader(&h); err != nil {
		t.Fatal(err)
	}
	zw.Close()
	st, err, _, dir := unpack(t, buf.Bytes(), DefaultLimits())
	if err == nil || st.Bytes != 0 || exists(dir, "w/sparse") {
		t.Fatalf("st=%+v err=%v", st, err)
	}
}

func TestUnpackByteCapCheckedWhileCopying(t *testing.T) {
	lim := Limits{MaxBytes: 3000, MaxFileBytes: 2000, MaxEntries: 100, MaxDepth: 8}
	data := build(t, reg("w/a", strings.Repeat("a", 1500)), reg("w/b", strings.Repeat("b", 1500)), reg("w/c", strings.Repeat("c", 1500)))
	st, err, _, _ := unpack(t, data, lim)
	if !errors.Is(err, ErrTooLarge) || st.Bytes > lim.MaxBytes {
		t.Fatalf("st=%+v err=%v", st, err)
	}
}

func TestUnpackGzipBombOfZeros(t *testing.T) {
	lim := Limits{MaxBytes: 1 << 20, MaxFileBytes: 1 << 20, MaxEntries: 100, MaxDepth: 8}
	// 64 MiB of zeros compresses to a few tens of KiB; every file is under the
	// per-file cap but the stream is far past the total.
	var ents []ent
	for i := 0; i < 64; i++ {
		ents = append(ents, reg(fmt.Sprintf("w/z%d", i), string(make([]byte, 1<<20))))
	}
	data := build(t, ents...)
	if len(data) > 1<<20 {
		t.Fatalf("bomb too big to be a bomb: %d", len(data))
	}
	st, err, _, _ := unpack(t, data, lim)
	if !errors.Is(err, ErrTooLarge) || st.Bytes > lim.MaxBytes {
		t.Fatalf("st=%+v err=%v", st, err)
	}
	// One oversize file larger than the whole stream budget is skipped, but
	// decompressing it is still bounded.
	data = build(t, reg("w/huge", string(make([]byte, 8<<20))))
	if _, err, _, _ = unpack(t, data, lim); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("skipped bomb: %v", err)
	}
}

func TestUnpackEntryCap(t *testing.T) {
	// Links cost no filesystem work, so 200,001 of them is quick.
	ents := make([]ent, 0, 200_001)
	for i := 0; i <= 200_000; i++ {
		ents = append(ents, link(fmt.Sprintf("w/l%d", i), "x", tar.TypeSymlink))
	}
	_, err, _, _ := unpack(t, build(t, ents...), DefaultLimits())
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v", err)
	}
	small := Limits{MaxEntries: 10}
	if _, err, _, _ = unpack(t, build(t, ents[:10]...), small); err != nil {
		t.Fatalf("at the cap: %v", err)
	}
	if _, err, _, _ = unpack(t, build(t, ents[:11]...), small); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("over a small cap: %v", err)
	}
}

func TestUnpackDuplicateNamesLastWins(t *testing.T) {
	data := build(t, reg("w/f", "first"), reg("w/f", "second!"))
	_, err, _, dir := unpack(t, data, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "f"))
	if string(b) != "second!" {
		t.Fatalf("got %q", b)
	}
}

func TestUnpackFileThenDirOfSameNameFails(t *testing.T) {
	for _, ents := range [][]ent{
		{reg("w/x", "1"), dirEnt("w/x/")},
		{dirEnt("w/x/"), reg("w/x", "1")},
		{reg("w/x", "1"), reg("w/x/y", "2")},
	} {
		if _, err, _, _ := unpack(t, build(t, ents...), DefaultLimits()); err == nil {
			t.Fatal("expected error")
		}
	}
}

func TestUnpackCountsLFSPointers(t *testing.T) {
	ptr := "version https://git-lfs.github.com/spec/v1\noid sha256:abc\nsize 12345\n"
	st, err, _, dir := unpack(t, build(t, reg("w/model.bin", ptr), reg("w/readme", "version 2")), DefaultLimits())
	if err != nil || st.LFSPointers != 1 || !exists(dir, "model.bin") {
		t.Fatalf("st=%+v err=%v", st, err)
	}
}

func TestUnpackIgnoresPAXGlobalHeader(t *testing.T) {
	g := ent{h: tar.Header{Typeflag: tar.TypeXGlobalHeader, Name: "pax_global_header", PAXRecords: map[string]string{"comment": "abc"}}}
	st, err, _, dir := unpack(t, build(t, g, reg("w/a", "1")), DefaultLimits())
	if err != nil || st.Files != 1 || !exists(dir, "a") {
		t.Fatalf("st=%+v err=%v", st, err)
	}
}

func TestUnpackRefusesBadDirectory(t *testing.T) {
	data := build(t, reg("a", "1"))
	ctx := context.Background()
	parent := t.TempDir()
	if _, err := Unpack(ctx, bytes.NewReader(data), filepath.Join(parent, "missing"), DefaultLimits()); err == nil {
		t.Fatal("missing dir accepted")
	}
	open := filepath.Join(parent, "open")
	if err := os.Mkdir(open, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Unpack(ctx, bytes.NewReader(data), open, DefaultLimits()); err == nil {
		t.Fatal("mode 0755 accepted")
	}
	full := filepath.Join(parent, "full")
	if err := os.Mkdir(full, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(full, "x"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Unpack(ctx, bytes.NewReader(data), full, DefaultLimits()); err == nil {
		t.Fatal("non-empty dir accepted")
	}
	target := filepath.Join(parent, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	ln := filepath.Join(parent, "ln")
	if err := os.Symlink(target, ln); err != nil {
		t.Fatal(err)
	}
	if _, err := Unpack(ctx, bytes.NewReader(data), ln, DefaultLimits()); err == nil {
		t.Fatal("symlinked dir accepted")
	}
}

func TestUnpackNotGzipAndCancelled(t *testing.T) {
	_, dir := sandbox(t)
	if _, err := Unpack(context.Background(), strings.NewReader("not gzip"), dir, DefaultLimits()); err == nil {
		t.Fatal("expected gzip error")
	}
	_, dir = sandbox(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Unpack(ctx, bytes.NewReader(build(t, reg("a", "1"))), dir, DefaultLimits()); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
}
