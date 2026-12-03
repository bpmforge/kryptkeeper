// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package codefetch fetches source code for scheduled scans (D-371) and runs
// the scanner over it (D-372). It exists as its own package because a
// provider's archive is untrusted input, and the hub that parses it holds CA
// keys: everything that touches an archive lives here, behind hard caps, so
// the rest of the hub never sees a path or byte from one.
package codefetch

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
)

var (
	// ErrTooLarge means a total cap (bytes, entries or decompressed stream)
	// was passed; the caller records the job as too_large.
	ErrTooLarge = errors.New("codefetch: archive exceeds a size limit")
	// ErrUnsafePath means an entry name was absolute, had a ".." element, held
	// a NUL, was too deep or collided with a different entry type.
	ErrUnsafePath = errors.New("codefetch: archive entry has an unsafe path")
)

// Limits caps one unpack. Zero or negative fields mean the default.
type Limits struct {
	MaxBytes     int64 // total bytes written
	MaxFileBytes int64 // larger files are skipped and counted
	MaxEntries   int   // tar entries read
	MaxDepth     int   // path elements as named in the archive
}

// Stats is what an unpack saw. Submodules is filled by the caller from
// .gitmodules, never here.
type Stats struct {
	Files, Dirs    int
	Bytes          int64
	SkippedLinks   int
	SkippedSpecial int
	SkippedLarge   int
	Submodules     int
	LFSPointers    int
}

// DefaultLimits are the D-371 caps.
func DefaultLimits() Limits {
	return Limits{MaxBytes: 2 << 30, MaxFileBytes: 100 << 20, MaxEntries: 200_000, MaxDepth: 64}
}

const (
	lfsMagic    = "version https://git-lfs.github.com/spec/"
	lfsMaxBytes = 1024
	stripTmp    = ".kk-strip"
)

// Unpack reads a gzip-compressed tar from r into dir. dir must exist, be
// empty and be mode 0700. Only regular files (0600) and directories (0700)
// are written. On error the caller removes dir; Unpack leaves the partial
// tree so a test can inspect it.
func Unpack(ctx context.Context, r io.Reader, dir string, lim Limits) (Stats, error) {
	var st Stats
	def := DefaultLimits()
	if lim.MaxBytes <= 0 {
		lim.MaxBytes = def.MaxBytes
	}
	if lim.MaxFileBytes <= 0 {
		lim.MaxFileBytes = def.MaxFileBytes
	}
	if lim.MaxEntries <= 0 {
		lim.MaxEntries = def.MaxEntries
	}
	if lim.MaxDepth <= 0 {
		lim.MaxDepth = def.MaxDepth
	}
	if err := checkDir(dir); err != nil {
		return st, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return st, fmt.Errorf("codefetch: open job directory: %w", err)
	}
	defer root.Close()

	zr, err := gzip.NewReader(&ctxReader{ctx: ctx, r: r})
	if err != nil {
		return st, fmt.Errorf("codefetch: gzip: %w", err)
	}
	defer zr.Close()
	// Skipped files still cost CPU to decompress, so the stream itself is
	// capped, not only what is written.
	budget := &limitedStream{r: zr, left: lim.MaxBytes*2 + int64(lim.MaxEntries)*1024}
	tr := tar.NewReader(budget)

	tops := map[string]bool{}
	for entries := 0; ; {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if errors.Is(err, ErrTooLarge) {
				return st, err
			}
			return st, fmt.Errorf("codefetch: tar: %w", err)
		}
		if hdr.Typeflag == tar.TypeXGlobalHeader {
			continue
		}
		if entries++; entries > lim.MaxEntries {
			return st, fmt.Errorf("%w: more than %d entries", ErrTooLarge, lim.MaxEntries)
		}
		if err := ctx.Err(); err != nil {
			return st, err
		}
		name, err := cleanName(hdr.Name, lim.MaxDepth)
		if err != nil {
			return st, fmt.Errorf("%w (entry %d)", err, entries)
		}
		if name == "." {
			continue
		}
		switch hdr.Typeflag {
		case tar.TypeSymlink, tar.TypeLink:
			st.SkippedLinks++
			continue
		case tar.TypeReg, tar.TypeRegA, tar.TypeDir:
		default:
			st.SkippedSpecial++
			continue
		}
		top, _, nested := strings.Cut(name, "/")
		tops[top] = true
		isDir := hdr.Typeflag == tar.TypeDir
		if isDir {
			if err := root.MkdirAll(name, 0o700); err != nil {
				return st, fmt.Errorf("codefetch: create directory (entry %d): %w", entries, err)
			}
			st.Dirs++
			continue
		}
		if hdr.Size > lim.MaxFileBytes {
			st.SkippedLarge++
			continue
		}
		if nested {
			if err := root.MkdirAll(path.Dir(name), 0o700); err != nil {
				return st, fmt.Errorf("codefetch: create parent (entry %d): %w", entries, err)
			}
		}
		n, lfs, err := writeFile(root, name, tr, hdr.Size, lim.MaxBytes-st.Bytes)
		st.Bytes += n
		if err != nil {
			return st, fmt.Errorf("codefetch: write (entry %d): %w", entries, err)
		}
		st.Files++
		if lfs {
			st.LFSPointers++
		}
	}
	if len(tops) == 1 {
		for top := range tops {
			if err := stripTop(root, top); err != nil {
				return st, err
			}
		}
	}
	return st, nil
}

func checkDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("codefetch: job directory: %w", err)
	}
	if !fi.IsDir() || fi.Mode().Perm() != 0o700 {
		return errors.New("codefetch: job directory must be a real directory with mode 0700")
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("codefetch: job directory: %w", err)
	}
	if len(ents) != 0 {
		return errors.New("codefetch: job directory must be empty")
	}
	return nil
}

// cleanName rejects on the raw name: Clean would fold "a/../b" into "b" and
// hide the traversal attempt.
func cleanName(raw string, maxDepth int) (string, error) {
	if raw == "" || strings.ContainsRune(raw, 0) || strings.HasPrefix(raw, "/") {
		return "", ErrUnsafePath
	}
	for _, el := range strings.Split(raw, "/") {
		if el == ".." {
			return "", ErrUnsafePath
		}
	}
	name := path.Clean(raw)
	if name == "." {
		return name, nil
	}
	if strings.Count(name, "/")+1 > maxDepth {
		return "", fmt.Errorf("%w: deeper than %d", ErrUnsafePath, maxDepth)
	}
	return name, nil
}

// writeFile copies one entry, enforcing the running byte budget while
// copying; the header's size is only a hint. A file that is wholly a Git LFS
// pointer is reported but still written.
func writeFile(root *os.Root, name string, src io.Reader, size, budget int64) (int64, bool, error) {
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return 0, false, err
	}
	var lfs bool
	var n int64
	if size < lfsMaxBytes {
		buf, rerr := io.ReadAll(io.LimitReader(src, lfsMaxBytes))
		if int64(len(buf)) > budget {
			f.Close()
			return 0, false, ErrTooLarge
		}
		lfs = bytes.HasPrefix(buf, []byte(lfsMagic))
		w, werr := f.Write(buf)
		n = int64(w)
		if err = errors.Join(rerr, werr); err == nil {
			err = f.Close()
		} else {
			f.Close()
		}
		return n, lfs, err
	}
	n, err = io.Copy(f, &capReader{r: src, left: budget})
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return n, false, err
}

// stripTop removes the single wrapper folder providers add
// (<repo>-<sha>/). It runs after the stream so the decision can rest on every
// entry, and it only applies when the one top element is a directory.
func stripTop(root *os.Root, top string) error {
	fi, err := root.Lstat(top)
	if err != nil || !fi.IsDir() {
		return nil
	}
	if err := root.Rename(top, stripTmp); err != nil {
		return fmt.Errorf("codefetch: strip wrapper: %w", err)
	}
	d, err := root.Open(stripTmp)
	if err != nil {
		return fmt.Errorf("codefetch: strip wrapper: %w", err)
	}
	names, err := d.Readdirnames(-1)
	d.Close()
	if err != nil {
		return fmt.Errorf("codefetch: strip wrapper: %w", err)
	}
	for _, n := range names {
		if err := root.Rename(stripTmp+"/"+n, n); err != nil {
			return fmt.Errorf("codefetch: strip wrapper: %w", err)
		}
	}
	if err := root.Remove(stripTmp); err != nil {
		return fmt.Errorf("codefetch: strip wrapper: %w", err)
	}
	return nil
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c *ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

// capReader fails with ErrTooLarge instead of truncating, so a total cap never
// yields a quietly partial file.
type capReader struct {
	r    io.Reader
	left int64
}

func (c *capReader) Read(p []byte) (int, error) {
	if c.left <= 0 {
		var one [1]byte
		if n, _ := c.r.Read(one[:]); n > 0 {
			return 0, ErrTooLarge
		}
		return 0, io.EOF
	}
	if int64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.r.Read(p)
	c.left -= int64(n)
	return n, err
}

type limitedStream struct {
	r    io.Reader
	left int64
}

func (l *limitedStream) Read(p []byte) (int, error) {
	if l.left <= 0 {
		return 0, fmt.Errorf("%w: decompressed stream", ErrTooLarge)
	}
	if int64(len(p)) > l.left {
		p = p[:l.left]
	}
	n, err := l.r.Read(p)
	l.left -= int64(n)
	return n, err
}
