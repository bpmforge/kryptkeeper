#!/usr/bin/env bash
# W46-15 (AWS leg): live proof of acting (1.8) against AWS's own emulator. Runs on
# the emulator box, never in PR CI. It starts aws-emulator as a host process
# (tests/live/lib/aws-emulator.sh), then runs the gated Go test, which builds a
# hub from this checkout, puts a TLS pass-through the test owns between the hub
# and the emulator, and drives the real HTTP API: dry run, proposal, approval by
# a second user, run, verify, undo, injected verify failures, the kill switch
# (by restarting the hub with KRYPTKEEPER_ACTIONS_DISABLED=true), the refusals,
# and a leak scan for a marker planted in the write credential.
#
#   bash tests/live/actions-aws/run.sh
#
# A named SKIP table and exit 0 when aws-emulator is not installed (the Go test
# prints every check as SKIP with that reason). The test itself refuses any
# endpoint that is not the emulator on loopback.
set -u -o pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$HERE/../../.." && pwd)"
. "$HERE/../lib/podman.sh"
. "$HERE/../lib/aws-emulator.sh"
WORK="$(mktemp -d /tmp/kk-live-actions-aws.XXXXXX)"
trap 'kk_aws_emulator_stop; rm -rf "$WORK"' EXIT
export KK_ACTIONS_RESULTS_OUT="${KK_ACTIONS_RESULTS_OUT:-$WORK/results.md}"

kk_aws_emulator_start; rc=$?
if [ "$rc" -eq 2 ]; then
  # Not installed: the table of named SKIPs, exit 0.
  KK_ACTIONS_AWS_SKIP="aws-emulator not installed" \
    go test "$REPO_ROOT/tests/live/actions-aws/" -count=1 -run TestActionsOnTheEmulator -v 2>&1 | grep -v '^=== RUN\|^--- \|^ok \|^PASS$'
  exit 0
fi
[ "$rc" -eq 0 ] || exit 1

export KK_LIVE_ACTIONS_AWS=1
cd "$REPO_ROOT" && go test ./tests/live/actions-aws/ -count=1 -v -timeout 40m 2>&1 | tee "$WORK/test.log"
rc=${PIPESTATUS[0]}
echo "--- known gaps (named, never silent) ---"
grep -E 'NOT PROVABLE ON THE EMULATOR|KNOWN:|^SKIP:' "$WORK/test.log" | sed 's/^ *//' || true
echo "--- emulator ---"; echo "${KK_AWS_EMULATOR_VERSION:-unknown}"
if [ "$rc" -eq 0 ] && ! grep -q '^FAIL:' "$WORK/test.log"; then echo "ALL CHECKS PASSED"; else echo "FAIL: see above"; exit 1; fi
