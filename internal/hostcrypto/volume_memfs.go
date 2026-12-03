// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package hostcrypto

import (
	"io/fs"
	"testing/fstest"
)

// memFS is the in-memory tree agentless SSH builds from a remote host's
// command output so the same reader serves both transports. A denied path
// answers permission denied, which the reader must turn into "unknown", never
// into "not encrypted".
type memFS struct {
	fstest.MapFS
	denied map[string]bool
}

// NewMemFS builds a read-only tree from slash-separated paths without a
// leading slash. Paths in denied exist but cannot be read.
func NewMemFS(files map[string]string, denied []string) fs.FS {
	m := memFS{MapFS: fstest.MapFS{}, denied: map[string]bool{}}
	for p, c := range files {
		m.MapFS[p] = &fstest.MapFile{Data: []byte(c)}
	}
	for _, p := range denied {
		m.denied[p] = true
		// Present but unreadable, so its parent directories still exist.
		m.MapFS[p] = &fstest.MapFile{}
	}
	return m
}

func (m memFS) Open(name string) (fs.File, error) {
	if m.denied[name] {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrPermission}
	}
	return m.MapFS.Open(name)
}

func (m memFS) ReadFile(name string) ([]byte, error) {
	if m.denied[name] {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrPermission}
	}
	return m.MapFS.ReadFile(name)
}
