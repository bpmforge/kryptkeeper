#!/usr/bin/env bash
# Release step: point every published CI wrapper at one scanner image digest.
#
#   pin-image.sh ghcr.io/bpmforge/kryptkeeper-scan@sha256:<64 hex>
#
# Replaces the REPLACED_AT_RELEASE placeholder, or a previously pinned digest,
# in the files check-pinned.sh checks, then runs check-pinned.sh. The digest
# comes from the scan-image workflow's summary (packaging/public/scan-image.yml).
set -euo pipefail

ref="${1:-}"
if ! [[ "$ref" =~ ^ghcr\.io/bpmforge/kryptkeeper-scan@sha256:[0-9a-f]{64}$ ]]; then
  echo "usage: pin-image.sh ghcr.io/bpmforge/kryptkeeper-scan@sha256:<64 hex>" >&2
  exit 2
fi
here="$(cd "$(dirname "$0")" && pwd)"
files=("$here/github-action/action.yml" "$here/gitlab/kryptkeeper-scan.gitlab-ci.yml" \
  "$here"/snippets/*.md "$here/../../.pre-commit-hooks.yaml")
for f in "${files[@]}"; do
  KK_REF="$ref" perl -pi -e 's{ghcr\.io/bpmforge/kryptkeeper-scan(?::REPLACED_AT_RELEASE|\@sha256:[0-9a-f]{64})}{$ENV{KK_REF}}g' "$f"
done
bash "$here/check-pinned.sh"
