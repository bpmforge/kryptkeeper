// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"kryptkeeper/internal/btposture"
	"kryptkeeper/internal/logging"
	"kryptkeeper/internal/trustpush"
)

// bluetoothPostureEnv is the agent's local opt-in (D-352): read only from the
// agent's own env file or service settings, never from anything the hub sends.
const bluetoothPostureEnv = "KRYPTKEEPER_BLUETOOTH_POSTURE"

// bluetoothBondsArg is the one argument of the root half. The sudoers rule
// names it literally, with no wildcard.
const bluetoothBondsArg = "--bluetooth-bonds"

const (
	bluetoothSaltFile = "bluetooth-salt"
	// maxBTStdin bounds the root half's request: {"salt":"<64 hex>"} is 76 bytes.
	maxBTStdin = 256
	// maxBTOutput bounds what the unprivileged side will decode.
	maxBTOutput = 4 << 20

	btNotPermittedDetail = "sudo refused; install the line from --generate-bluetooth-sudoers"
)

// btUserRE is the account-name rule privexec applies to its sudoers users.
var btUserRE = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

func bluetoothPostureEnabled(getenv func(string) string) bool {
	return strings.EqualFold(strings.TrimSpace(getenv(bluetoothPostureEnv)), "true")
}

// bluetoothSudoers is the opt-in drop-in for Bluetooth posture: exactly one
// rule, one command, no wildcard (sudoers matches written arguments literally).
func bluetoothSudoers(user string) (string, error) {
	if !btUserRE.MatchString(user) {
		return "", fmt.Errorf("invalid sudoers user %q", user)
	}
	return fmt.Sprintf(`# Kryptkeeper Agent - Bluetooth posture privilege (W43-03, D-352, D-359). Opt-in.
#
# Install:   kryptkeeper-agent --generate-bluetooth-sudoers | sudo tee /etc/sudoers.d/kryptkeeper-bluetooth
# Secure:    sudo chmod 0440 /etc/sudoers.d/kryptkeeper-bluetooth
# Validate:  sudo visudo -cf /etc/sudoers.d/kryptkeeper-bluetooth
#
# This is the ONLY privilege it adds: the root half of the agent, with no
# arguments beyond the one written below, reading a salt on stdin. It reads
# BlueZ bond records and adapter settings and prints a report in which every
# device is a salted hash; it writes no file and never prints a key, a name or
# a full address. The binary MUST be owned by root and not writable by %[1]s,
# or this rule is a root shell. Also set KRYPTKEEPER_BLUETOOTH_POSTURE=true and
# NoNewPrivileges=false in the agent's unit.
#
# If this host sets requiretty (some older RHEL/CentOS), also add the next line
# uncommented. Leave it out on sudo-rs, whose visudo rejects it.
# Defaults:%[1]s !requiretty
%[1]s ALL=(root) NOPASSWD: %[2]s %[3]s
`, user, trustpush.HelperPath, bluetoothBondsArg), nil
}

// bluetoothBondsArgsOK is true only for exactly `kryptkeeper-agent --bluetooth-bonds`.
func bluetoothBondsArgsOK(args []string) bool {
	return len(args) == 2 && args[1] == bluetoothBondsArg
}

// btUserFlag reads --user=<name> from args, defaulting to the agent account.
func btUserFlag(args []string) string {
	for _, a := range args {
		if v, ok := strings.CutPrefix(a, "--user="); ok {
			return v
		}
	}
	return "kryptkeeper-agent"
}

// collectBT is btposture.Collect; tests swap it because Collect refuses to
// read anything off Linux.
var collectBT = btposture.Collect

// runBluetoothBonds is the root half, reached only through the one sudoers
// rule. It reads {"salt":"<64 hex>"} from stdin, prints the Report as JSON and
// writes nothing else anywhere. A request it cannot parse is reported as a
// failed Report; only an unreadable stdin is a non-zero exit.
func runBluetoothBonds(stdin io.Reader, stdout io.Writer, paths btposture.Paths) int {
	raw, err := io.ReadAll(io.LimitReader(stdin, maxBTStdin+1))
	if err != nil {
		return 1
	}
	var rep btposture.Report
	salt, perr := parseBTRequest(raw)
	if perr != nil {
		rep = btposture.Report{Status: btposture.StatusFailed, Detail: "unreadable request"}
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		rep = collectBT(ctx, paths, salt)
		cancel()
	}
	_ = json.NewEncoder(stdout).Encode(rep)
	return 0
}

func parseBTRequest(raw []byte) ([]byte, error) {
	if len(raw) > maxBTStdin {
		return nil, errors.New("request too long")
	}
	var req struct {
		Salt string `json:"salt"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, err
	}
	if len(req.Salt) != 64 {
		return nil, errors.New("salt must be 64 hex characters")
	}
	salt, err := hex.DecodeString(req.Salt)
	if err != nil {
		return nil, err
	}
	return salt, nil
}

// btRunner runs the root half with stdin and returns its stdout only.
type btRunner func(ctx context.Context, stdin []byte) ([]byte, error)

// sudoBTRunner invokes the one command the sudoers rule allows, at the same
// absolute path the rule names.
func sudoBTRunner(ctx context.Context, stdin []byte) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "sudo", "-n", trustpush.HelperPath, bluetoothBondsArg) // #nosec G204 -- fixed command, no hub-supplied input
	cmd.Stdin = bytes.NewReader(stdin)
	var out bytes.Buffer
	cmd.Stdout = &limitedWriter{w: &out, n: maxBTOutput}
	if err := cmd.Run(); err != nil {
		return nil, err // stderr is dropped: it is sudo's, not data
	}
	return out.Bytes(), nil
}

type limitedWriter struct {
	w *bytes.Buffer
	n int
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if l.w.Len()+len(p) > l.n {
		return 0, errors.New("output too large")
	}
	return l.w.Write(p)
}

// btCollector is the unprivileged side: it owns the salt and asks the root
// half for the Report.
type btCollector struct {
	enabled  bool
	goos     string
	saltPath string
	run      btRunner
}

func newBTCollector(getenv func(string) string) *btCollector {
	dir := filepath.Dir(trustpush.DefaultStatePath(runtime.GOOS, getenv))
	return &btCollector{
		enabled:  bluetoothPostureEnabled(getenv),
		goos:     runtime.GOOS,
		saltPath: filepath.Join(dir, bluetoothSaltFile),
		run:      sudoBTRunner,
	}
}

// collect returns the block for one inventory push; nil off Linux, so the
// wire shape for macOS and Windows agents does not change.
func (c *btCollector) collect(ctx context.Context) *btposture.Report {
	if c == nil || c.goos != "linux" {
		return nil
	}
	if !c.enabled {
		return &btposture.Report{Status: btposture.StatusDisabled}
	}
	rep := c.collectEnabled(ctx)
	logging.Infof("bluetooth posture: status=%s adapters=%d bonds=%d", rep.Status, len(rep.Adapters), len(rep.Bonds))
	return &rep
}

func (c *btCollector) collectEnabled(ctx context.Context) btposture.Report {
	failed := func(detail string) btposture.Report {
		return btposture.Report{Status: btposture.StatusFailed, Detail: detail}
	}
	salt, err := btposture.LoadOrCreateSalt(c.saltPath)
	if err != nil {
		return failed("salt unavailable")
	}
	req, _ := json.Marshal(map[string]string{"salt": hex.EncodeToString(salt)})
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, err := c.run(cctx, req)
	if err != nil {
		return btposture.Report{Status: btposture.StatusNotPermitted, Detail: btNotPermittedDetail}
	}
	var rep btposture.Report
	if len(out) > maxBTOutput || json.Unmarshal(out, &rep) != nil || rep.Validate() != nil {
		return failed("root half returned an unusable report")
	}
	return rep
}
