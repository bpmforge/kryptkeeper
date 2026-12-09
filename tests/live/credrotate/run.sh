#!/usr/bin/env bash
# W47-03 / W47-16: lab proof of credential rotation (SSH key, Linux password,
# AppRole secret id) and Linux step-down (1.9). Runs on the lab runner against
# its local podman; never in PR CI.
#
#   bash tests/live/credrotate/run.sh                 # everything
#   KK_CR_ONLY=ssh,password bash tests/live/credrotate/run.sh   # a subset
#
# It builds two throwaway sshd images (Debian 12 and Rocky Linux 9), starts
# containers and a Vault and an OpenBao dev server on loopback, runs the Go
# harness, writes the results table to $KK_CR_RESULTS_OUT, and removes every
# container and image it created (an image that was already on the runner is
# left alone). Nothing outside podman and the temp directory is touched.
set -u -o pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$HERE/../../.." && pwd)"
. "$HERE/../lib/podman.sh"
command -v go >/dev/null 2>&1 || export PATH="$PATH:/usr/local/go/bin"
CE="${KK_CR_PODMAN:-podman}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/kk-live-credrotate.XXXXXX")"
export KK_CR_PODMAN="$CE"
export KK_CR_RESULTS_OUT="${KK_CR_RESULTS_OUT:-$WORK/results.md}"
IMG_DEB=localhost/kk-live-cr-debian:run
IMG_ROCKY=localhost/kk-live-cr-rocky:run
BAO="${KK_CR_BAO_IMAGE:-quay.io/openbao/openbao:latest}"
VAULT="${KK_CR_VAULT_IMAGE:-docker.io/hashicorp/vault:1.17}"
PULLED=()

cleanup() {
  local c
  for c in $("$CE" ps -a --format '{{.Names}}' | grep '^kk-live-cr-' || true); do kk_rm "$c"; done
  "$CE" rmi -f "$IMG_DEB" "$IMG_ROCKY" >/dev/null 2>&1 || true
  local i
  for i in "${PULLED[@]:-}"; do [ -n "$i" ] && "$CE" rmi -f "$i" >/dev/null 2>&1; done
  rm -rf "$WORK"
}
trap cleanup EXIT

for i in "$BAO" "$VAULT"; do
  if ! "$CE" image inspect "$i" >/dev/null 2>&1; then
    "$CE" pull -q "$i" >/dev/null || { echo "FAIL: pull $i"; exit 1; }
    PULLED+=("$i")
  fi
done
"$CE" build -q -t "$IMG_DEB" --build-arg BASE=docker.io/library/debian:12 --build-arg SVC=www-data "$HERE" >/dev/null || { echo "FAIL: build debian image"; exit 1; }
"$CE" build -q -t "$IMG_ROCKY" --build-arg BASE=docker.io/library/rockylinux:9 --build-arg SVC=nginx "$HERE" >/dev/null || { echo "FAIL: build rocky image"; exit 1; }

export KK_LIVE_CREDROTATE=1 KK_CR_IMAGE_DEBIAN="$IMG_DEB" KK_CR_IMAGE_ROCKY="$IMG_ROCKY" KK_CR_BAO_IMAGE="$BAO" KK_CR_VAULT_IMAGE="$VAULT"
cd "$REPO_ROOT" && go test ./tests/live/credrotate/ -count=1 -v -timeout 90m 2>&1 | tee "$WORK/test.log"
rc=${PIPESTATUS[0]}
if [ "$rc" -eq 0 ] && ! grep -q '^FAIL:' "$WORK/test.log"; then echo "ALL CHECKS PASSED"; else echo "FAIL: see above"; rc=1; fi
[ -n "${KK_CR_KEEP_RESULTS:-}" ] && cp "$KK_CR_RESULTS_OUT" "$KK_CR_KEEP_RESULTS" 2>/dev/null
exit "$rc"
