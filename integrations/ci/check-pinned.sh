#!/usr/bin/env bash
# Release gate: every reference to the scanner image in the published CI wrappers must be pinned by
# digest (the prose forms @sha256:... and @sha256:<digest> are allowed in docs). Fails if a file still holds the REPLACED_AT_RELEASE placeholder or any
# ghcr.io/bpmforge/kryptkeeper-scan reference without @sha256:<64 hex>.
#
#   check-pinned.sh [FILE...]    default: every wrapper under integrations/ci and .pre-commit-hooks.yaml
#   check-pinned.sh --self-test  prove the check against built-in fixtures
set -euo pipefail

img='ghcr\.io/bpmforge/kryptkeeper-scan'
pinned="${img}@sha256:[0-9a-f]{64}"

check() {
  local bad=0 f
  for f in "$@"; do
    if grep -n 'REPLACED_AT_RELEASE' "$f"; then
      echo "$f: placeholder not replaced" >&2; bad=1
    fi
    # every image reference token must be the pinned form
    if grep -ohE "${img}([:@][^[:space:]\"'\`)]*)?" "$f" | grep -vE "^(${pinned}|${img}@sha256:(\.\.\.|<digest>))\$"; then
      echo "$f: image reference not pinned by digest" >&2; bad=1
    fi
  done
  return "$bad"
}

self_test() {
  local d; d="$(mktemp -d)"; trap 'rm -rf "$d"' RETURN
  local digest; digest="$(printf 'a%.0s' $(seq 64))"
  echo "image: ghcr.io/bpmforge/kryptkeeper-scan@sha256:${digest}" > "$d/good.yml"
  echo "image: ghcr.io/bpmforge/kryptkeeper-scan:REPLACED_AT_RELEASE" > "$d/placeholder.yml"
  echo "image: ghcr.io/bpmforge/kryptkeeper-scan:latest" > "$d/tag.yml"
  echo "image: ghcr.io/bpmforge/kryptkeeper-scan@sha256:abc" > "$d/short.yml"
  echo "image: ghcr.io/bpmforge/kryptkeeper-scan" > "$d/bare.yml"
  check "$d/good.yml" >/dev/null 2>&1 || { echo "self-test: good fixture rejected" >&2; return 1; }
  local f
  for f in placeholder tag short bare; do
    if check "$d/$f.yml" >/dev/null 2>&1; then echo "self-test: $f fixture accepted" >&2; return 1; fi
  done
  echo "check-pinned self-test ok"
}

if [ "${1:-}" = "--self-test" ]; then self_test; exit $?; fi

here="$(cd "$(dirname "$0")" && pwd)"
if [ "$#" -eq 0 ]; then
  set -- "$here/github-action/action.yml" "$here/github-action/README.md" \
    "$here/gitlab/kryptkeeper-scan.gitlab-ci.yml" "$here"/snippets/*.md "$here/../../.pre-commit-hooks.yaml"
fi
if check "$@"; then echo "all image references pinned by digest"; else exit 1; fi
