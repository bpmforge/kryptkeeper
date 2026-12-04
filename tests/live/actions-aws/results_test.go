// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package actionsaws_test

import (
	"fmt"
	"os"
	"strings"
	"sync"
)

// checkList is the whole proof, in the order the table prints it. A check the
// run never reached prints NOT RUN, so a harness that stops early cannot look
// like a harness that passed.
var checkList = []struct{ id, name string }{
	{"A01", "emulator answers; keys and buckets created with the SDK"},
	{"A02", "hub started on the harness proxy; source refreshed; assets found"},
	{"A03", "settings: tenant enabled by a second user, write credential attached, source enabled"},
	{"B01", "enable_rotation: dry run reads only, plan hash returned, no write forwarded"},
	{"B02", "enable_rotation: proposal filed, nothing written before approval"},
	{"B03", "enable_rotation: second user approves, run done, verify ok, key rotating"},
	{"B04", "enable_rotation: undo proposal approved by a second user, rotation back to the prior state"},
	{"C01", "default_encryption.set: dry run reads only"},
	{"C02", "default_encryption.set: proposed, approved by a second user, run done, bucket default on the KMS key"},
	{"C03", "default_encryption.set: undo approved, prior default (AES256) restored"},
	{"D01", "verify failure on enable_rotation: automatic undo, rolled_back, a real disable write, key off"},
	{"D02", "verify failure on default_encryption.set (second client resets it): automatic undo, rolled_back"},
	{"E01", "kill switch while a step is parked: no forward step, rolled_back, kill_switch, no write"},
	{"E02", "kill switch set: a new proposal is refused and the settings say so"},
	{"E03", "kill switch set while a run is rolling back: the rollback still runs and the key ends off"},
	{"F01", "self-approval refused"},
	{"F02", "mcp-agent approval refused"},
	{"F03", "stale plan hash (and a missing hash) refused"},
	{"F04", "edited stored plan refused"},
	{"F05", "refusals changed nothing: proposals still pending, no run, emulator untouched"},
	{"G01", "leak: marker and secret absent from the database and every data-directory file"},
	{"G02", "leak: absent from the audit rows"},
	{"G03", "leak: absent from run, pending-action, settings and credential answers, and from provider traffic"},
	{"G04", "leak: absent from the hub log"},
	{"G05", "leak scan positive controls: the planted marker is in use, the scanners find known strings"},
	{"H01", "crypto.key.rotate_now"},
	{"H02", "OpenBao transit key rotation"},
}

type resultRow struct{ status, detail string }

type resultSet struct {
	mu   sync.Mutex
	rows map[string]resultRow
}

var results = &resultSet{rows: map[string]resultRow{}}

func (r *resultSet) set(id, status, detail string) {
	r.mu.Lock()
	r.rows[id] = resultRow{status, detail}
	r.mu.Unlock()
	fmt.Printf("%s: %s %s\n", status, id, detail)
}

func (r *resultSet) pass(id, detail string) { r.set(id, "PASS", detail) }
func (r *resultSet) fail(id, detail string) { r.set(id, "FAIL", detail) }
func (r *resultSet) skip(id, detail string) { r.set(id, "SKIP", detail) }

func (r *resultSet) check(id string, ok bool, passDetail, failDetail string) bool {
	if ok {
		r.pass(id, passDetail)
	} else {
		r.fail(id, failDetail)
	}
	return ok
}

func (r *resultSet) failures() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, c := range checkList {
		row, ok := r.rows[c.id]
		if !ok || row.status == "FAIL" {
			n++
		}
	}
	return n
}

func cell(s string) string {
	s = strings.ReplaceAll(s, "|", "/")
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > 300 {
		s = s[:300] + "..."
	}
	return s
}

// table renders the results as markdown, the format the other harnesses print.
func (r *resultSet) table(emulator string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var b strings.Builder
	b.WriteString("### Live results: actions against AWS's emulator (W46-15)\n\n")
	fmt.Fprintf(&b, "Emulator: %s. Against the emulator, not real AWS: IAM, key policies, quotas and real accounts are not proven.\n\n", emulator)
	b.WriteString("| Check | What | Result | Detail |\n|---|---|---|---|\n")
	pass, fail, skip := 0, 0, 0
	for _, c := range checkList {
		row, ok := r.rows[c.id]
		if !ok {
			row = resultRow{"NOT RUN", "an earlier step stopped the run"}
		}
		switch row.status {
		case "PASS":
			pass++
		case "SKIP":
			skip++
		default:
			fail++
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", c.id, cell(c.name), row.status, cell(row.detail))
	}
	fmt.Fprintf(&b, "\n%d pass, %d fail, %d named skips.\n", pass, fail, skip)
	return b.String()
}

// emit prints the table and, when asked, writes it to a file for run.sh.
func (r *resultSet) emit(emulator string) {
	tbl := r.table(emulator)
	fmt.Println()
	fmt.Println(tbl)
	if out := os.Getenv("KK_ACTIONS_RESULTS_OUT"); out != "" {
		_ = os.WriteFile(out, []byte(tbl), 0o600)
	}
}
