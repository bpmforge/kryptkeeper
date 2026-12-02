// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package deps

func parsePoetryLock(b []byte) ([]Dep, error) { return tomlPackages(b) }
