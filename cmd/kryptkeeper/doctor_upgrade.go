// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"

	"kryptkeeper/internal/bootstrap"
	"kryptkeeper/internal/upgradecheck"
)

const doctorUsage = `usage:
  kryptkeeper doctor upgrade [--json]

upgrade lists what 2.0 changes for this install (D-375): Opsgenie notification
rules, API keys that called the old key inventory route in the last 30 days,
agents old enough to be on a plain http hub URL, plugins signed by a key the hub
no longer trusts, and connectors bound to another tenant's credential. It reads
the same stores the hub does, through the environment, and changes nothing.
Like the migrate command it is a local command: shell access and the database
credentials are the authority, so it shows every tenant.

Exit status: 0 nothing to do, 1 there are findings or a check could not run,
2 usage error.`

// doctorDeps lets tests supply a registry without opening any store.
type doctorDeps struct {
	readiness func() (*upgradecheck.Registry, func())
}

func defaultDoctorDeps() doctorDeps { return doctorDeps{readiness: bootstrap.UpgradeReadinessFromEnv} }

func runDoctor(args []string, out, errOut io.Writer, d doctorDeps) int {
	if len(args) == 0 || args[0] != "upgrade" {
		fmt.Fprintln(errOut, doctorUsage)
		return 2
	}
	fs := flag.NewFlagSet("doctor upgrade", flag.ContinueOnError)
	fs.SetOutput(errOut)
	asJSON := fs.Bool("json", false, "print the report as JSON")
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
		fmt.Fprintln(errOut, doctorUsage)
		return 2
	}
	reg, closeFn := d.readiness()
	defer closeFn()
	rep := reg.Run(context.Background(), upgradecheck.Scope{All: true})
	if *asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	} else {
		printUpgradeReport(out, rep)
	}
	if len(rep.Findings) > 0 || len(rep.Unchecked) > 0 {
		return 1
	}
	return 0
}

func printUpgradeReport(out io.Writer, rep upgradecheck.Report) {
	if len(rep.Findings) == 0 && len(rep.Unchecked) == 0 {
		fmt.Fprintln(out, "Nothing in this install is affected by the 2.0 changes.")
		return
	}
	for _, f := range rep.Findings {
		fmt.Fprintf(out, "%s (%d)\n", f.Title, f.Count)
		for _, n := range f.Names {
			fmt.Fprintf(out, "  - %s\n", n)
		}
		if f.Count > len(f.Names) {
			fmt.Fprintf(out, "  ... and %d more\n", f.Count-len(f.Names))
		}
		fmt.Fprintf(out, "  To do: %s\n\n", f.Action)
	}
	for _, id := range rep.Unchecked {
		fmt.Fprintf(out, "Could not run the %s check; fix its store and run again.\n", id)
	}
}
