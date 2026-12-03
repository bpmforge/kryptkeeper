#!/usr/bin/env bash
# W44-16 lab step 8: an OpenBao container (file storage, TLS from a lab CA, one
# Shamir share) and a hub "vault" source that reads it.
#   host-encryption-bao.sh setup     CA, trust, container, init, unseal, mounts, secrets, transit key, audit, posture token
#   host-encryption-bao.sh source    store the token as an outbound credential, create the source, run it
#   host-encryption-bao.sh rerun     run the source again (after changing the server)
#   host-encryption-bao.sh audit-on  enable the file audit device again
#   host-encryption-bao.sh audit-off disable the file audit device
#   host-encryption-bao.sh paths     list the request paths the posture token and unauthenticated calls made since the last run started
#   host-encryption-bao.sh remove    remove the container, the CA trust entry and the hosts line
# Run as root on the lab VM. Secret values are random throwaway strings kept in
# root-only files under /srv/kkw44/secrets for the leak check; nothing is printed.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$HERE/host-encryption-common.sh"
need_root
BAO_IMAGE="${BAO_IMAGE:-quay.io/openbao/openbao:2.6.6}"  # 2.7.0 removed the file storage backend
B=$KK/bao
BASE="http://127.0.0.1:$KK_HUB_PORT"
CA_TRUST=/usr/local/share/ca-certificates/kkw44-bao.crt
hubapi() { local m="$1" p="$2"; shift 2; curl -fsS -X "$m" -H "Authorization: Bearer $(cat "$KK_SECRETS/api-token")" -H 'Content-Type: application/json' "$BASE$p" "$@"; }
bao() { docker exec -e BAO_ADDR=https://127.0.0.1:8200 -e BAO_CACERT=/openbao/tls/ca.crt -e BAO_TOKEN="${BAO_TOKEN:-}" "$KK_BAO_NAME" bao "$@"; }

setup() {
  mkdir -p "$B"/{config,data,logs,tls}
  if [ ! -s "$B/tls/ca.crt" ]; then
    openssl req -x509 -newkey rsa:3072 -nodes -keyout "$B/tls/ca.key" -out "$B/tls/ca.crt" -days 3 -subj "/CN=kkw44 lab CA" 2>/dev/null
    openssl req -newkey rsa:3072 -nodes -keyout "$B/tls/server.key" -out "$B/tls/server.csr" -subj "/CN=$KK_BAO_NAME" 2>/dev/null
    printf 'subjectAltName=DNS:%s,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' "$KK_BAO_NAME" > "$B/tls/ext.cnf"
    openssl x509 -req -in "$B/tls/server.csr" -CA "$B/tls/ca.crt" -CAkey "$B/tls/ca.key" -CAcreateserial -days 3 -extfile "$B/tls/ext.cnf" -out "$B/tls/server.crt" 2>/dev/null
  fi
  install -m 0644 "$B/tls/ca.crt" "$CA_TRUST"; update-ca-certificates >/dev/null
  cat > "$B/config/bao.hcl" <<HCL
ui = false
disable_mlock = true
# OpenBao 2.6 refuses audit devices over the API unless this is set; the lab enables and disables one through the API.
unsafe_allow_api_audit_creation = true
api_addr = "https://$KK_BAO_NAME:$KK_BAO_PORT"
storage "file" { path = "/openbao/file" }
listener "tcp" {
  address       = "0.0.0.0:8200"
  tls_cert_file = "/openbao/tls/server.crt"
  tls_key_file  = "/openbao/tls/server.key"
}
HCL
  uid=$(docker run --rm --entrypoint id "$BAO_IMAGE" -u openbao)
  mkdir -p "$B/data" "$B/logs"; chown -R "$uid" "$B/data" "$B/logs"; chmod 755 "$B/tls"; chmod 644 "$B/tls/server.key"
  docker rm -f "$KK_BAO_NAME" >/dev/null 2>&1 || true
  docker run -d --name "$KK_BAO_NAME" \
    -v "$B/config:/openbao/config:ro" -v "$B/data:/openbao/file" -v "$B/logs:/openbao/logs" -v "$B/tls:/openbao/tls:ro" \
    "$BAO_IMAGE" server >/dev/null
  # The hub's egress guard never dials loopback, so the lab name points at the container's
  # bridge address (a private range) instead of 127.0.0.1.
  bao_ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$KK_BAO_NAME")
  sed -i '/# kkw44$/d' /etc/hosts; printf '%s %s # kkw44\n' "$bao_ip" "$KK_BAO_NAME" >> /etc/hosts
  for _ in $(seq 1 30); do curl -s --cacert "$B/tls/ca.crt" "https://$KK_BAO_NAME:$KK_BAO_PORT/v1/sys/seal-status" >/dev/null && break; sleep 1; done
  if [ ! -s "$KK_SECRETS/bao-init.json" ]; then
    BAO_TOKEN= bao operator init -key-shares=1 -key-threshold=1 -format=json > "$KK_SECRETS/bao-init.json"
    chmod 600 "$KK_SECRETS/bao-init.json"
    python3 - "$KK_SECRETS" <<'PY'
import json,sys
d=sys.argv[1]; j=json.load(open(d+"/bao-init.json"))
open(d+"/bao-unseal","w").write(j["unseal_keys_b64"][0]); open(d+"/bao-root","w").write(j["root_token"])
PY
    chmod 600 "$KK_SECRETS/bao-unseal" "$KK_SECRETS/bao-root"
  fi
  bao operator unseal "$(cat "$KK_SECRETS/bao-unseal")" >/dev/null
  export BAO_TOKEN; BAO_TOKEN=$(cat "$KK_SECRETS/bao-root")
  bao secrets list -format=json | grep -q '"secret/"' || bao secrets enable -path=secret -version=2 kv >/dev/null
  bao secrets list -format=json | grep -q '"transit/"' || bao secrets enable -path=transit transit >/dev/null
  # Two throwaway secret values for the leak check.
  [ -s "$KK_SECRETS/bao-values" ] || { printf 'kkw44val-%s\nkkw44val-%s\n' "$(openssl rand -hex 16)" "$(openssl rand -hex 16)" > "$KK_SECRETS/bao-values"; chmod 600 "$KK_SECRETS/bao-values"; }
  v1=$(sed -n 1p "$KK_SECRETS/bao-values"); v2=$(sed -n 2p "$KK_SECRETS/bao-values")
  bao kv put secret/kkw44/app1 password="$v1" >/dev/null
  bao kv put secret/kkw44/app2 apikey="$v2" >/dev/null
  bao read transit/keys/kkw44-key >/dev/null 2>&1 || bao write -f transit/keys/kkw44-key type=aes256-gcm96 exportable=true >/dev/null
  bao audit list -format=json | grep -q '"file/"' || bao audit enable file file_path=/openbao/logs/audit.log >/dev/null
  sed -e 's/KV_MOUNT/secret/g' -e 's/TRANSIT_MOUNT/transit/g' "$HERE/host-encryption-vault-posture.hcl" | docker exec -i -e BAO_ADDR=https://127.0.0.1:8200 -e BAO_CACERT=/openbao/tls/ca.crt -e BAO_TOKEN="$BAO_TOKEN" "$KK_BAO_NAME" bao policy write kkw44-posture - >/dev/null
  bao token create -policy=kkw44-posture -no-default-policy -ttl=24h -format=json | python3 -c 'import json,sys; print(json.load(sys.stdin)["auth"]["client_token"],end="")' > "$KK_SECRETS/bao-posture-token"
  chmod 600 "$KK_SECRETS/bao-posture-token"
  log "openbao ready (image $BAO_IMAGE)"
}

source_create() {
  # Idempotent: a source and credential from an earlier run are removed first.
  [ ! -s "$KK_SECRETS/source-id" ] || hubapi DELETE "/api/v1/crypto/sources/$(cat "$KK_SECRETS/source-id")" >/dev/null || true
  [ ! -s "$KK_SECRETS/cred-id" ] || hubapi DELETE "/api/v1/credentials/$(cat "$KK_SECRETS/cred-id")" >/dev/null || true
  tok=$(cat "$KK_SECRETS/bao-posture-token")
  cred=$(hubapi POST /api/v1/credentials -d "{\"name\":\"kkw44-bao-posture\",\"credential_type\":\"api_token\",\"payload\":{\"token\":\"$tok\"}}")
  cid=$(printf '%s' "$cred" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["id"])')
  printf '%s' "$cid" > "$KK_SECRETS/cred-id"
  src=$(hubapi POST /api/v1/crypto/sources -d "{\"provider\":\"vault\",\"name\":\"kkw44-bao\",\"endpoint_url\":\"https://$KK_BAO_NAME:$KK_BAO_PORT\",\"credential_ref\":\"$cid\",\"scope\":{\"services\":[\"server\",\"kv\",\"transit\"],\"kv_mounts\":[\"secret\"],\"transit_mounts\":[\"transit\"],\"max_secrets\":100}}")
  printf '%s' "$src" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["id"],end="")' > "$KK_SECRETS/source-id"
  rerun
}

rerun() {
  sid=$(cat "$KK_SECRETS/source-id")
  date -u +%Y-%m-%dT%H:%M:%S > "$B/t0"
  hubapi POST "/api/v1/crypto/sources/$sid/refresh" >/dev/null
  for _ in $(seq 1 60); do
    s=$(hubapi GET "/api/v1/crypto/sources/$sid")
    printf '%s' "$s" | python3 -c 'import json,sys; d=json.load(sys.stdin)["data"]; sys.exit(0 if d.get("last_status") and not d.get("running") else 1)' && break; sleep 1
  done
  printf '%s\n' "$s" | python3 -c 'import json,sys; d=json.load(sys.stdin)["data"]; print({k:d.get(k) for k in ("last_status","asset_count","last_error_class","last_error")})'
}

paths() {
  python3 - "$B/logs/audit.log" "$(cat "$B/t0")" <<'PY'
import json,sys,collections
log,t0=sys.argv[1],sys.argv[2]
c=collections.Counter()
for line in open(log):
    try: e=json.loads(line)
    except ValueError: continue
    if e.get("type")!="request" or e.get("time","")[:19]<t0: continue
    pol=(e.get("auth") or {}).get("policies") or []
    # Only the posture token's own requests: the lab's root-token setup calls and the audit
    # device's own self-test entry are not the hub. seal-status is unauthenticated and OpenBao
    # does not audit it; the hub log shows that call.
    if "kkw44-posture" not in pol: continue
    r=e["request"]; c[(r.get("operation"),r.get("path"))]+=1
for (op,p),n in sorted(c.items(),key=lambda x:(x[0][1] or "",x[0][0] or "")): print(f"{op}\t{p}\t{n}")
PY
}

case "${1:-}" in
  setup) setup ;;
  source) source_create ;;
  rerun) rerun ;;
  audit-on) BAO_TOKEN=$(cat "$KK_SECRETS/bao-root") bao audit enable file file_path=/openbao/logs/audit.log ;;
  audit-off) BAO_TOKEN=$(cat "$KK_SECRETS/bao-root") bao audit disable file ;;
  paths) paths ;;
  remove)
    docker rm -f "$KK_BAO_NAME" >/dev/null 2>&1 || true
    rm -f "$CA_TRUST"; update-ca-certificates --fresh >/dev/null 2>&1 || true
    sed -i '/# kkw44$/d' /etc/hosts ;;
  *) echo "usage: $0 setup|source|rerun|audit-on|audit-off|paths|remove" >&2; exit 2 ;;
esac
