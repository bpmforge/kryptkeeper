#!/usr/bin/env bash
# W41-13: live proof of the crypto inventory against AWS's own emulator. Runs on
# the emulator box, never in PR CI. It starts aws-emulator as a host process
# (tests/live/lib/aws-emulator.sh), then runs the gated Go test, which creates
# one resource per service, builds and starts a hub from this checkout, connects
# the emulator as a source through the hub API and checks the result.
#
#   bash tests/live/crypto-posture-aws/run.sh
#
# A named SKIP (exit 0) when aws-emulator is not installed. The test itself
# refuses any endpoint that is not the emulator on loopback.
set -u -o pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$HERE/../../.." && pwd)"
. "$HERE/../lib/podman.sh"
. "$HERE/../lib/aws-emulator.sh"
WORK="$(mktemp -d /tmp/kk-live-cryptoposture.XXXXXX)"
trap 'kk_aws_emulator_stop; rm -rf "$WORK"' EXIT

kk_aws_emulator_start; rc=$?
[ "$rc" -eq 2 ] && exit 0
[ "$rc" -eq 0 ] || exit 1

export KK_LIVE_CRYPTO_AWS=1
cd "$REPO_ROOT" && go test ./tests/live/crypto-posture-aws/ -count=1 -v -timeout 20m 2>&1 | tee "$WORK/test.log"
rc=${PIPESTATUS[0]}
echo "--- known gaps (named, never silent) ---"
grep -E 'NOT PROVABLE ON THE EMULATOR|KNOWN:' "$WORK/test.log" | sed 's/^ *//' || true
echo "--- emulator ---"; echo "${KK_AWS_EMULATOR_VERSION:-unknown}"
if [ "$rc" -eq 0 ]; then echo "ALL CHECKS PASSED"; else echo "FAIL: see above"; exit 1; fi
