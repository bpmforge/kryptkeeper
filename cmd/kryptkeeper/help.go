// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"io"
)

// helpBanner is the first line of `kryptkeeper --help`. It states what the
// product is (D-388): crypto posture with a CA and lifecycle manager at its core.
const helpBanner = "Kryptkeeper: crypto posture for certificates, keys and encryption, with a CA and lifecycle manager at its core."

const helpBody = `
usage:
  kryptkeeper                       run the hub (configured through the environment)
  kryptkeeper migrate ...           apply or roll back database migrations
  kryptkeeper doctor upgrade        list what a major upgrade changes for this install
  kryptkeeper scan code [path]      find cryptography in a source tree
  kryptkeeper demo seed|reset       load or clear the five-minute demo data
  kryptkeeper --version             print the version
  kryptkeeper --help                print this text`

// isHelpArg reports whether the first argument asks for the top-level help.
func isHelpArg(args []string) bool {
	if len(args) < 2 {
		return false
	}
	switch args[1] {
	case "--help", "-h", "help":
		return true
	}
	return false
}

func printHelp(w io.Writer) {
	fmt.Fprintln(w, helpBanner+helpBody)
}
