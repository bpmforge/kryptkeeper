#!/usr/bin/env bash
# W44-16: save the hub's crypto API answers for one stage into $KK/out/<tag>/.
# Usage: host-encryption-query.sh <tag> [subtype ...]. Run as root on the lab VM.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$HERE/host-encryption-common.sh"
need_root
tag="${1:?tag}"; shift || true
BASE="http://127.0.0.1:$KK_HUB_PORT"
out="$KK/out/$tag"; mkdir -p "$out"
auth=(-H "Authorization: Bearer $(cat "$KK_SECRETS/api-token")")
get() { curl -fsS "${auth[@]}" "$BASE$1"; }
types=("$@"); [ ${#types[@]} -gt 0 ] || types=(host-volume host-swap luks-volume-key db-postgres db-mariadb db-mysql k8s-cluster vault-server vault-kv2-secret vault-transit-key)
for t in "${types[@]}"; do get "/api/v1/crypto/assets?subtype=$t&limit=200" > "$out/assets-$t.json" || echo "no $t"; done
get "/api/v1/crypto/findings?limit=500" > "$out/findings.json"
get "/api/v1/crypto/summary" > "$out/summary.json"
get "/api/v1/crypto/assets?limit=500" > "$out/assets-all.json"
# Per-asset detail pages, the sources and the agent's own views are part of what the leak check reads.
python3 - "$out/assets-all.json" <<'PY' | while read -r id; do get "/api/v1/crypto/assets/$id"; echo; done > "$out/assets-detail.ndjson"
import json,sys
for a in json.load(open(sys.argv[1]))["data"]["assets"]: print(a["id"])
PY
get "/api/v1/crypto/sources" > "$out/sources.json"
get "/api/v1/agents" > "$out/agents.json"
ls -l "$out"
