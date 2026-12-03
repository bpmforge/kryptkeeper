// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package codefetch

import (
	"archive/tar"
	"bytes"
	"context"
	"strings"
	"testing"
)

// FuzzUnpack holds the reader to its two promises on arbitrary bytes: no
// panic, and nothing outside the job directory. Archives are generated here;
// none is committed.
func FuzzUnpack(f *testing.F) {
	f.Add(build(f, reg("w/a.go", "package a"), dirEnt("w/d/"), reg("w/d/b", "b")))
	f.Add(build(f, reg("../evil", "x"), reg("/abs", "x")))
	f.Add(build(f, link("w/l", "/etc/passwd", tar.TypeSymlink), link("w/h", "../x", tar.TypeLink)))
	f.Add(build(f, reg("w/big", strings.Repeat("a", 4096)), reg("w/lfs", "version https://git-lfs.github.com/spec/v1\n")))
	f.Add(build(f, reg("x", "1"), dirEnt("x/")))
	f.Add([]byte("not gzip"))
	lim := Limits{MaxBytes: 1 << 16, MaxFileBytes: 1 << 12, MaxEntries: 64, MaxDepth: 8}
	f.Fuzz(func(t *testing.T, data []byte) {
		parent, dir := sandbox(t)
		_, _ = Unpack(context.Background(), bytes.NewReader(data), dir, lim)
		assertContained(t, parent, dir)
	})
}
