// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package hostcrypto

import "io/fs"

// ownerGroup has no owner to report off Unix; the readers that use it are
// Linux-only.
func ownerGroup(fs.FileInfo) (owner, group string) { return "", "" }
