#!/usr/bin/env bash
# Precision dry run (W42-17): scan pinned public repositories and write a
# triage sheet. Not part of PR CI. Never commit what it fetches or writes.
#
#   run.sh [SCRATCH_DIR] [REPO_NAME ...]
#
# SCRATCH_DIR defaults to ${TMPDIR:-/tmp}/kk-precision. KK_SCAN names a built
# kryptkeeper-scan binary; unset, it is built from this checkout into SCRATCH_DIR.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=$(cd "$here/../../.." && pwd)
scratch=${1:-${TMPDIR:-/tmp}/kk-precision}
shift || true
only=("$@")

case $scratch in "$root"|"$root"/*) echo "scratch dir must be outside the repository" >&2; exit 2 ;; esac
mkdir -p "$scratch/src" "$scratch/out"
scratch=$(cd "$scratch" && pwd)

for tool in git jq; do command -v "$tool" >/dev/null || { echo "$tool is required" >&2; exit 2; }; done

bin=${KK_SCAN:-}
if [ -z "$bin" ]; then
  bin=$scratch/kryptkeeper-scan
  (cd "$root" && go build -o "$bin" ./cmd/kryptkeeper-scan)
fi

wanted() {
  [ ${#only[@]} -eq 0 ] && return 0
  local n
  for n in "${only[@]}"; do [ "$n" = "$1" ] && return 0; done
  return 1
}

fetch() { # name url sha
  local dir=$scratch/src/$1
  if [ "$(git -C "$dir" rev-parse HEAD 2>/dev/null || true)" = "$3" ]; then return 0; fi
  rm -rf "$dir"
  mkdir -p "$dir"
  git -C "$dir" init -q
  git -C "$dir" remote add origin "$2"
  git -C "$dir" fetch -q --depth 1 origin "$3"
  git -C "$dir" -c advice.detachedHead=false checkout -q FETCH_HEAD
  [ "$(git -C "$dir" rev-parse HEAD)" = "$3" ] || { echo "$1: fetched commit is not $3" >&2; return 1; }
}

triage=$scratch/triage.csv
echo 'repo,commit,rule,code,severity,confidence,path,line,verdict,note' >"$triage"
status=0

while IFS='|' read -r name url sha licence langs kind; do
  case $name in ''|'#'*) continue ;; esac
  wanted "$name" || continue
  echo "== $name ($langs, $kind, $licence)"
  if ! fetch "$name" "$url" "$sha"; then status=1; continue; fi
  out=$scratch/out/$name
  rm -rf "$out"
  mkdir -p "$out"
  rc=0
  "$bin" code "$scratch/src/$name" --format json --output-dir "$out" --fail-on none --allow-partial >"$out/stdout.txt" 2>"$out/stderr.txt" || rc=$?
  if [ "$rc" -ne 0 ] || [ ! -s "$out/kryptkeeper-scan.json" ]; then
    echo "$name: scanner exited $rc" >&2
    status=1
    continue
  fi
  jq -r --arg repo "$name" --arg commit "$sha" \
    '.findings[] | [$repo, $commit, .rule_id, .code, .severity, .confidence, .path, .line, "", ""] | @csv' \
    "$out/kryptkeeper-scan.json" >>"$triage"
done <"$here/repos.txt"

summary=$scratch/summary.txt
{
  echo "findings per rule per repository (from $triage)"
  # shellcheck disable=SC2016
  jq -R -s -r '
    split("\n")[1:] | map(select(length > 0) | split(",")) |
    group_by(.[0] + " " + .[2]) |
    map({repo: (.[0][0] | gsub("\""; "")), rule: (.[0][2] | gsub("\""; "")), n: length}) |
    sort_by(.repo, .rule)[] | "\(.repo)\t\(.rule)\t\(.n)"' "$triage"
  echo
  echo "totals per rule"
  tail -n +2 "$triage" | awk -F, '{gsub(/"/, "", $3); n[$3]++} END {for (r in n) printf "%s\t%d\n", r, n[r]}' | sort
} >"$summary"
cat "$summary"
echo "triage sheet: $triage"
exit "$status"
