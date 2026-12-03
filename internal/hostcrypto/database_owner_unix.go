// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package hostcrypto

import (
	"io/fs"
	"os/user"
	"strconv"
	"syscall"
)

// ownerGroup names the owner and group of a file. A name that cannot be
// resolved, or does not fit the report's shape, falls back to the numeric id.
func ownerGroup(fi fs.FileInfo) (owner, group string) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return "", ""
	}
	uid := strconv.FormatUint(uint64(st.Uid), 10)
	gid := strconv.FormatUint(uint64(st.Gid), 10)
	owner, group = uid, gid
	if u, err := user.LookupId(uid); err == nil && reShort.MatchString(u.Username) {
		owner = u.Username
	}
	if g, err := user.LookupGroupId(gid); err == nil && reShort.MatchString(g.Name) {
		group = g.Name
	}
	return owner, group
}
