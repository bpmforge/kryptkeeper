// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"fmt"
	"io"
	"os/signal"
	"syscall"

	"kryptkeeper/internal/codescan/cli"
)

// runScan answers "kryptkeeper scan code ..." (args are what follows "scan").
// It reads no hub configuration and opens no database: the scanner is a
// client-side tool that happens to ship in the hub binary.
func runScan(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "code" {
		fmt.Fprintln(stderr, "usage: kryptkeeper scan code [path] [flags]   (see kryptkeeper scan code --help)")
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return cli.Main(ctx, args, stdout, stderr, version)
}
