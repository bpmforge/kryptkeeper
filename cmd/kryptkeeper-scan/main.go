// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

// kryptkeeper-scan finds cryptography in source code: "kryptkeeper-scan code
// [path]". It is static and cgo-free, runs no repository code and opens no
// network connection unless --upload is given. The same command is available
// as "kryptkeeper scan code".
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"kryptkeeper/internal/codescan/cli"
)

// Stamped at build time (-ldflags -X main.version=...).
var (
	version = "dev"
	commit  = "unknown"
	date    = "unknown"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && (args[0] == "--version" || args[0] == "version") {
		fmt.Fprintf(stdout, "kryptkeeper-scan %s (commit %s, built %s)\n", version, commit, date)
		return 0
	}
	return cli.Main(ctx, args, stdout, stderr, version)
}
