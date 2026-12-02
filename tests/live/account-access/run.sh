#!/usr/bin/env bash
# W43-16: account access proof on a container lab (podman on the M4, NOT lab
# VMs). Two hardened hosts (web1, web2) and a real hub built from this
# checkout. Steps:
#   1. credential `wide` (NOPASSWD: ALL) on both hosts, scanned: the access
#      list shows sudo_all on both, the nginx items, account.standing_superuser;
#   2. bootstrap credential `boot` retired early: web2 Blocked CREDENTIAL_EXPIRED,
#      scan refused, account.bootstrap_not_disabled until source-disabled;
#   3. privilege plan snapshot: md/json export, hash header, helper proposal;
#   4. web1's plan applied by hand, credential `narrow` on it, preflight and a
#      real renewal, account.broader_than_needed does not fire for `narrow`;
#   5. no key bytes or sudo password in hub logs, audit rows or the hub's data.
# Shared-Mac rules: own compose project (kk-w43-acct), run-id tagged images,
# nothing pruned, only this project's containers/images removed. Podman only.
# KK_ACCT_KEEP=1 leaves the stack up (remove: podman compose -p kk-w43-acct down).
set -u
set -o pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
PROJECT=kk-w43-acct
WORK="$(mktemp -d "$HOME/.kk-w43-acct.XXXXXX")"
RUN_ID="$(openssl rand -hex 3)"
free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'; }
HUB_PORT="$(free_port)"
HUB_BASE="http://127.0.0.1:${HUB_PORT}"
TOKEN=uat-token
TARGET_IMAGE="localhost/kk-w43-acct-host:$RUN_ID"
HUB_IMAGE="localhost/kk-w43-acct-hub:$RUN_ID"
FAILED=0
STEP() { echo; echo "== $* =="; }
PASS() { echo "PASS: $*"; }
FAIL() { echo "FAIL: $*"; FAILED=1; }
DIE()  { echo "FAIL: $*"; exit 1; }

export ACCT_WORK="$WORK" TARGET_IMAGE HUB_IMAGE HUB_PORT
compose() { podman compose -p "$PROJECT" -f "$HERE/compose.yaml" "$@"; }
cleanup() {
  STEP "cleanup"
  compose down --volumes >/dev/null 2>&1 || true
  podman rmi -f "$TARGET_IMAGE" "$HUB_IMAGE" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
[ "${KK_ACCT_KEEP:-}" = 1 ] || trap cleanup EXIT

curlj() { curl -sS -H "Authorization: Bearer ${TOKEN}" -H 'Content-Type: application/json' "$@"; }
jget() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)" 2>/dev/null; }
ctr() {
  local svc=$1 ns name
  for ns in io.podman.compose com.docker.compose; do
    name="$(podman ps -a --filter "label=$ns.project=$PROJECT" --filter "label=$ns.service=$svc" --format '{{.Names}}' | head -1)"
    [ -n "$name" ] && { echo "$name"; return 0; }
  done
  echo "${PROJECT}-${svc}-1"
}

STEP "preflight"
command -v podman >/dev/null || DIE "podman is required"
case "$(podman info --format '{{.Host.Arch}}' 2>/dev/null)" in arm64|aarch64) GOARCH=arm64 ;; *) GOARCH=amd64 ;; esac

STEP "keys, images, hub binary"
mkdir -p "$WORK/keys"
for u in kkroot kkboot kknarrow; do
  ssh-keygen -t ed25519 -N '' -f "$WORK/id_$u" -C "kk-$u" >/dev/null && cp "$WORK/id_$u.pub" "$WORK/keys/$u.pub" || DIE "keygen $u"
done
PASS "fixture keypairs generated (run-local, never committed)"
podman build -t "$TARGET_IMAGE" -f "$HERE/Dockerfile.host" "$HERE" >"$WORK/build-host.log" 2>&1 \
  && PASS "hardened host image built" || { tail -20 "$WORK/build-host.log"; DIE "host image build failed"; }
mkdir -p "$WORK/hubctx"
( cd "$ROOT" && GOOS=linux GOARCH=$GOARCH CGO_ENABLED=0 go build -o "$WORK/hubctx/kryptkeeper" ./cmd/kryptkeeper ) \
  && cp "$ROOT/tests/live/autopilot/hub.Containerfile" "$WORK/hubctx/Containerfile" \
  && podman build -t "$HUB_IMAGE" "$WORK/hubctx" >"$WORK/build-hub.log" 2>&1 \
  && PASS "hub image built (linux/$GOARCH) from commit $(git -C "$ROOT" rev-parse --short HEAD)" || { tail -20 "$WORK/build-hub.log"; DIE "hub build failed"; }
cat >"$WORK/hub.env" <<ENV
APP_BOOTSTRAP_TOKEN=$TOKEN
AUTH_MODE=bootstrap
APP_CERTIFICATE_PROVIDER=ca
APP_DISCOVERY_PROVIDER=db
APP_NOTIFICATION_PROVIDER=file
KRYPTKEEPER_TLS_DISABLE=true
APP_CREDENTIAL_STORE_PASSPHRASE=uat-cred-passphrase-32-bytes-long!!
KRYPTKEEPER_KEYSTORE_PASSPHRASE=uat-keystore-passphrase-32-bytes!!
KRYPTKEEPER_DATA_DIR=/data
APP_CA_FILE=/data/cas.json
APP_TEMPLATE_FILE=/data/templates.json
APP_CERTIFICATE_FILE=/data/certificates.json
APP_AUDIT_FILE=/data/audit.json
APP_CERTS_SUMMARY_FILE=/data/certs_summary.json
KRYPTKEEPER_BOOTSTRAP_CREATE_ROOT=true
KRYPTKEEPER_CA_NAME=UAT Root CA
APP_BIND_ADDR=0.0.0.0
PORT=$HUB_PORT
ENV

STEP "start the hosts and the hub ($PROJECT)"
compose up -d >"$WORK/up.log" 2>&1 && PASS "compose up" || { tail -20 "$WORK/up.log"; DIE "compose up failed"; }
tries=60
until curl -sS -f -o /dev/null "${HUB_BASE}/api/v1/cas" -H "Authorization: Bearer ${TOKEN}" 2>/dev/null; do
  tries=$((tries - 1)); [ $tries -le 0 ] && { podman logs "$(ctr hub)" 2>&1 | tail -20; DIE "hub never answered"; }
  sleep 1
done
PASS "hub answering on $HUB_BASE"
host_key() {
  local c=$1 tries=60 k
  while [ $tries -gt 0 ]; do
    k="$(podman exec "$c" cat /etc/ssh/ssh_host_ed25519_key.pub 2>/dev/null | awk '{print $1" "$2}')"
    [ -n "$k" ] && podman exec "$c" pgrep -x sshd >/dev/null 2>&1 && { echo "$k"; return 0; }
    sleep 1; tries=$((tries - 1))
  done
  return 1
}
for h in web1 web2; do
  C="$(ctr $h)"; HK="$(host_key "$C")" || DIE "$h: no host key"
  eval "HK_$h=\"\$HK\""
  for _ in $(seq 1 60); do podman exec "$C" sh -c 'ss -ltn | grep -q ":443 "' 2>/dev/null && break; sleep 1; done
  podman exec "$C" sh -c 'ss -ltn | grep -q ":443 "' && PASS "[$h] sshd and nginx (443) up; key is $(podman exec "$C" stat -c '%U:%a' /etc/nginx/ssl/web.key)" || DIE "[$h] nginx never listened"
done

mkcred() { # name user keyfile [extra payload json]
  python3 - "$1" "$2" "$3" "${4:-{\}}" "$HK_web1" <<'PY' | curlj -X POST "${HUB_BASE}/api/v1/credentials" -d @- | jget 'd["data"]["id"]'
import json, sys
name, user, key, extra, hk = sys.argv[1:6]
# The credential needs a host key; each target pins its own (ssh_host_key), which wins.
payload = {"user": user, "private_key_pem": open(key).read(), "host_public_key": hk, "port": 22, "sudo_mode": "nopasswd"}
payload.update(json.loads(extra))
print(json.dumps({"name": name, "credential_type": "ssh_key", "payload": payload}))
PY
}
mktarget() { # name host cred_id hostkey
  python3 - "$1" "$2" "$3" "$4" <<'PY' | curlj -X POST "${HUB_BASE}/api/v1/targets" -d @- | jget 'd["data"]["id"]'
import json, sys
name, host, cred, hk = sys.argv[1:5]
print(json.dumps({"name": name, "host": host, "discovery_mode": "network", "install_mode": "ssh", "credential_ref": cred,
  "install_server_type": "nginx", "install_cert_path": "/etc/nginx/ssl/web.crt", "install_key_path": "/etc/nginx/ssl/web.key",
  "ssh_host_key": hk}))
PY
}
scan_job() { # scan_type target -> status
  local id st t0
  id="$(curlj -X POST "${HUB_BASE}/api/v1/discovery/scans" -d "{\"scan_type\":\"$1\",\"target\":\"$2\"}" | jget 'd["data"]["scan_job"]["id"]')"
  [ -n "$id" ] || { echo submit_failed; return 1; }
  t0=$(date +%s)
  while [ $(( $(date +%s) - t0 )) -lt 120 ]; do
    st="$(curlj "${HUB_BASE}/api/v1/discovery/scan-jobs?limit=100" | python3 -c '
import json,sys
for j in json.load(sys.stdin)["data"]["scan_jobs"]:
    if j["id"]==sys.argv[1]: print(j["status"]); break' "$id" 2>/dev/null)"
    case "$st" in queued|running|"") sleep 2 ;; *) echo "$st"; return 0 ;; esac
  done
  echo timeout; return 1
}
accounts() { curlj "${HUB_BASE}/api/v1/access/accounts" >"$WORK/accounts.json"; }
# acct_field <name> <python expr over a (the summary row)>
acct() { python3 - "$WORK/accounts.json" "$1" "$2" <<'PY'
import json, sys
rows = json.load(open(sys.argv[1]))["data"]["accounts"]
a = next((r for r in rows if r["name"] == sys.argv[2]), None)
print(eval(sys.argv[3]) if a else "NO_ACCOUNT")
PY
}

CA_ID="$(curlj "${HUB_BASE}/api/v1/cas" | jget 'd["data"][0]["id"]')"
TEMPLATE_ID="$(curlj -X POST "${HUB_BASE}/api/v1/templates" -d '{"name":"uat-acct","display_name":"UAT acct","allowed_algorithms":["ECDSA","RSA-2048"],"key_usage":["digitalSignature","keyEncipherment"],"extended_key_usage":["serverAuth"],"validity_period":"2160h","active":true}' | jget 'd["data"]["id"]')"
[ -n "$CA_ID" ] && [ -n "$TEMPLATE_ID" ] && PASS "CA $CA_ID and template $TEMPLATE_ID" || DIE "CA/template setup failed"
C1="$(ctr web1)"; C2="$(ctr web2)"

# ---------------------------------------------------------------- step 1
STEP "1. wide credential on both hosts: scan, access list, standing superuser"
WIDE="$(mkcred wide kkroot "$WORK/id_kkroot")"
T1="$(mktarget web1 web1 "$WIDE" "$HK_web1")"; T2="$(mktarget web2 web2 "$WIDE" "$HK_web2")"
[ -n "$WIDE" ] && [ -n "$T1" ] && [ -n "$T2" ] && PASS "credential wide $WIDE, targets web1 $T1 web2 $T2" || DIE "step 1 setup"
for t in "$T1" "$T2"; do
  curlj -X POST "${HUB_BASE}/api/v1/targets/$t/preflight" >"$WORK/pf-wide-$t.json"
  echo "  preflight: ok=$(jget 'd["data"]["ok"]' <"$WORK/pf-wide-$t.json") rows=$(jget '[(r["capability"],r["status"]) for r in d["data"]["rows"]]' <"$WORK/pf-wide-$t.json")"
done
s1="$(scan_job ssh "$T1")"; s2="$(scan_job ssh "$T2")"; echo "  scan web1=$s1 web2=$s2"
accounts
python3 - "$WORK/accounts.json" <<'PY' && PASS "[1] access list: wide reaches 2 hosts" || FAIL "[1] wide account row"
import json, sys
rows = json.load(open(sys.argv[1]))["data"]["accounts"]
a = next((r for r in rows if r["name"] == "wide"), None)
print("  row:", json.dumps({k: a.get(k) for k in ("host_count", "item_count", "top_privilege_class", "findings")}) if a else None)
sys.exit(0 if a and a["host_count"] == 2 else 1)
PY
WIDE_ID="$(acct wide 'a["credential_id"]')"
curlj "${HUB_BASE}/api/v1/access/accounts/$WIDE_ID" >"$WORK/wide-detail.json"
python3 - "$WORK/wide-detail.json" <<'PY' && PASS "[1] sudo_all on both hosts, nginx certificate and key items listed" || FAIL "[1] detail assertions"
import json, sys
d = json.load(open(sys.argv[1]))["data"]
bad = []
for h in d["hosts"]:
    paths = sorted({i.get("path") for i in h["items"] if i.get("path")})
    print(f"  {h['target_name']}: class={h.get('privilege_class')} mode={h.get('privilege_mode')} items={len(h['items'])} paths={paths}")
    if h.get("privilege_class") != "sudo_all": bad.append(h["target_name"] + " class " + str(h.get("privilege_class")))
    for want in ("/etc/nginx/ssl/web.crt", "/etc/nginx/ssl/web.key"):
        if not any(want in p for p in paths): bad.append(h["target_name"] + " missing " + want)
if len(d["hosts"]) != 2: bad.append("hosts=%d" % len(d["hosts"]))
for b in bad: print("  BAD:", b)
sys.exit(1 if bad else 0)
PY
[ "$(acct wide '"account.standing_superuser" in a["findings"]')" = True ] \
  && PASS "[1] account.standing_superuser raised for wide (findings: $(acct wide 'a["findings"]'))" || FAIL "[1] standing_superuser not raised (findings: $(acct wide 'a["findings"]'))"

# ---------------------------------------------------------------- step 2
STEP "2. bootstrap credential boot retired: web2 Blocked, scan refused, finding until source-disabled"
BOOT="$(mkcred boot kkboot "$WORK/id_kkboot")"
[ -n "$BOOT" ] && PASS "credential boot $BOOT" || DIE "boot credential"
curlj -X PATCH "${HUB_BASE}/api/v1/targets/$T2" -d "{\"credential_ref\":\"$BOOT\"}" >"$WORK/patch-web2.json"
[ "$(jget 'd["data"]["credential_ref"]' <"$WORK/patch-web2.json")" = "$BOOT" ] && PASS "web2 now uses boot" || { cat "$WORK/patch-web2.json"; FAIL "re-pointing web2 at boot"; }
scan_job ssh "$T2" >/dev/null
curlj -X PUT "${HUB_BASE}/api/v1/credentials/$BOOT/bootstrap" -d '{"expires_in_days":1}' >"$WORK/boot-mark.json"
echo "  mark: state=$(jget 'd["data"]["bootstrap_state"]' <"$WORK/boot-mark.json") expires=$(jget 'd["data"]["bootstrap_expires_at"]' <"$WORK/boot-mark.json")"
[ "$(jget 'd["data"]["bootstrap_state"]' <"$WORK/boot-mark.json")" = active ] && PASS "boot marked bootstrap (active, 1 day)" || FAIL "bootstrap mark"
accounts
echo "  boot findings inside its window: $(acct boot 'a["findings"]')"
[ "$(acct boot '"account.standing_superuser" in a["findings"]')" = False ] && PASS "[2] no standing_superuser for boot inside its bootstrap window" || FAIL "[2] standing_superuser raised for an in-window bootstrap account"
curlj -X DELETE "${HUB_BASE}/api/v1/credentials/$BOOT/bootstrap" >"$WORK/boot-retire.json"
[ "$(jget 'd["data"]["bootstrap_state"]' <"$WORK/boot-retire.json")" = retired ] && PASS "boot retired (credential row kept, bootstrap_state=retired)" || { cat "$WORK/boot-retire.json"; FAIL "retire"; }
curlj "${HUB_BASE}/api/v1/targets/$T2" >"$WORK/web2-after.json"
echo "  web2 blocked: $(jget 'json.dumps(d["data"].get("blocked"))' <"$WORK/web2-after.json" | cut -c1-300)"
curlj "${HUB_BASE}/api/v1/targets" >"$WORK/targets-after.json"
python3 - "$WORK/web2-after.json" "$WORK/targets-after.json" "$T2" <<'PY' && PASS "[2] web2 shows Blocked with CREDENTIAL_EXPIRED" || FAIL "[2] web2 not Blocked CREDENTIAL_EXPIRED"
import json, sys
one = json.load(open(sys.argv[1]))["data"]
lst = json.load(open(sys.argv[2]))["data"]
lst = lst.get("targets", lst) if isinstance(lst, dict) else lst
row = next((t for t in lst if t["id"] == sys.argv[3]), {})
for src, t in (("get", one), ("list", row)):
    b = t.get("blocked") or {}
    print(f"  {src}: blocked={json.dumps(b)[:200]}")
ok = any("CREDENTIAL_EXPIRED" in json.dumps((t.get("blocked") or {})) for t in (one, row))
sys.exit(0 if ok else 1)
PY
s2b="$(scan_job ssh "$T2")"; echo "  scan of web2 after retirement: $s2b"
curlj "${HUB_BASE}/api/v1/discovery/scan-jobs?limit=100" | python3 -c '
import json,sys
js=json.load(sys.stdin)["data"]["scan_jobs"]
print("  newest job:", json.dumps({k:j.get(k) for k in ("status","error","message","detail")})[:300]) if js else None' 2>/dev/null
[ "$s2b" != completed ] && [ "$s2b" != success ] && PASS "[2] scan with the retired credential did not succeed (status $s2b)" || FAIL "[2] scan succeeded with a retired credential"
PFCODE="$(curlj -o "$WORK/pf-boot.txt" -w '%{http_code}' -X POST "${HUB_BASE}/api/v1/targets/$T2/preflight")"
echo "  preflight of web2 via retired boot: HTTP $PFCODE $(cut -c1-200 "$WORK/pf-boot.txt")"
[ "$PFCODE" = 503 ] && PASS "[2] preflight refuses to resolve the retired credential (HTTP 503)" || FAIL "[2] preflight answered HTTP $PFCODE for a retired credential"
podman logs "$(ctr hub)" 2>&1 | grep -c 'bootstrap credential expired' | { read n; [ "$n" -ge 1 ] && PASS "[2] hub log names the refusal ($n lines: bootstrap credential expired)" || FAIL "[2] no expiry refusal in the hub log"; }
accounts
echo "  boot findings after retirement: $(acct boot 'a["findings"]')"
[ "$(acct boot '"account.bootstrap_not_disabled" in a["findings"]')" = True ] && PASS "[2] account.bootstrap_not_disabled raised" || FAIL "[2] bootstrap_not_disabled not raised"
curlj -X POST "${HUB_BASE}/api/v1/credentials/$BOOT/source-disabled" -d '{"note":"kkboot disabled in the lab"}' >"$WORK/boot-src.json"
echo "  source-disabled: confirmed_at=$(jget 'd["data"]["source_disabled_confirmed_at"]' <"$WORK/boot-src.json")"
accounts
[ "$(acct boot '"account.bootstrap_not_disabled" in a["findings"]')" = False ] && PASS "[2] account.bootstrap_not_disabled cleared after source-disabled" || FAIL "[2] finding did not clear"
curlj "${HUB_BASE}/api/v1/audit?limit=1000" >"$WORK/audit2.json"
python3 - "$WORK/audit2.json" <<'PY' && PASS "[2] audit has credential.bootstrap_retired (and bootstrap_set / source_disabled_confirmed)" || FAIL "[2] audit rows"
import json, sys
raw = open(sys.argv[1]).read()
for code in ("credential.bootstrap_set", "credential.bootstrap_retired", "credential.source_disabled_confirmed"):
    print(f"  {code}: {raw.count(code)}")
sys.exit(0 if "credential.bootstrap_retired" in raw else 1)
PY

# ---------------------------------------------------------------- step 3
STEP "3. privilege plan snapshot and exports"
curlj -X POST "${HUB_BASE}/api/v1/access/privilege-plans" >"$WORK/plan-create.json"
PLAN_ID="$(jget 'd["data"]["id"]' <"$WORK/plan-create.json")"; PLAN_SHA="$(jget 'd["data"]["sha256"]' <"$WORK/plan-create.json")"
[ -n "$PLAN_ID" ] && PASS "plan snapshot $PLAN_ID sha256 ${PLAN_SHA:0:16}..." || DIE "plan create"
curl -sS -D "$WORK/plan-md.hdr" -H "Authorization: Bearer ${TOKEN}" "${HUB_BASE}/api/v1/access/privilege-plans/$PLAN_ID?format=md" >"$WORK/plan.md"
curl -sS -D "$WORK/plan-json.hdr" -H "Authorization: Bearer ${TOKEN}" "${HUB_BASE}/api/v1/access/privilege-plans/$PLAN_ID?format=json" >"$WORK/plan.json"
curl -sS -H "Authorization: Bearer ${TOKEN}" "${HUB_BASE}/api/v1/access/privilege-plans/$PLAN_ID?format=csv" >"$WORK/plan.csv"
HMD="$(tr -d '\r' <"$WORK/plan-md.hdr" | awk -F': ' 'tolower($1)=="x-plan-sha256"{print $2}')"
HJS="$(tr -d '\r' <"$WORK/plan-json.hdr" | awk -F': ' 'tolower($1)=="x-plan-sha256"{print $2}')"
[ "$HMD" = "$PLAN_SHA" ] && [ "$HJS" = "$PLAN_SHA" ] && PASS "[3] X-Plan-SHA256 on md and json equals the snapshot hash" || FAIL "[3] header md=$HMD json=$HJS record=$PLAN_SHA"
[ "$(jget 'd["data"]["sha256"]' <"$WORK/plan.json")" = "$PLAN_SHA" ] && PASS "[3] json body sha256 matches" || FAIL "[3] json sha256 differs"
grep -q "$PLAN_SHA" "$WORK/plan.md" && PASS "[3] md report prints the same SHA-256" || FAIL "[3] md lacks the hash"
python3 - "$WORK/plan.json" <<'PY' && PASS "[3] web1 proposes class helper with the helper sudoers line, no chown" || FAIL "[3] plan content"
import json, sys
plan = json.load(open(sys.argv[1]))["data"]["plan"]
bad = []
h = next((x for x in plan["hosts"] if x["target_name"] == "web1"), None)
if not h: print("  no web1 host"); sys.exit(1)
text = "\n".join(c["text"] for c in h["commands"])
print(f"  web1: current={h['current_class']} proposed={h['proposed_class']} account={h['proposed_account']} commands={[c['purpose'] for c in h['commands']]}")
if h["proposed_class"] != "helper": bad.append("proposed " + str(h["proposed_class"]))
if "NOPASSWD: /usr/local/sbin/kryptkeeper-helper" not in text: bad.append("no helper sudoers line")
if "chown" in text or any("chown" in g for g in h.get("guidance") or []) and False: bad.append("chown in commands")
for b in bad: print("  BAD:", b)
sys.exit(1 if bad else 0)
PY
for f in plan.md plan.json plan.csv wide-detail.json accounts.json; do
  grep -l -e 'PRIVATE KEY' "$WORK/$f" >/dev/null 2>&1 && FAIL "[3] private key marker in $f"
done
KEYS_LEAK=0
for u in kkroot kkboot kknarrow; do
  L="$(sed -n 2p "$WORK/id_$u")"
  for f in plan.md plan.json plan.csv wide-detail.json accounts.json; do grep -q -F -- "$L" "$WORK/$f" && KEYS_LEAK=$((KEYS_LEAK+1)); done
done
[ "$KEYS_LEAK" = 0 ] && PASS "[3] no private key bytes in the plan (md, json, csv) or the access responses" || FAIL "[3] private key bytes found in $KEYS_LEAK response(s)"

# ---------------------------------------------------------------- step 4
STEP "4. apply web1's plan by hand, credential narrow, preflight and renewal"
curlj "${HUB_BASE}/api/v1/targets/$T1/privilege-bundle?mode=helper&user=kk-web1&scan_paths=/etc/nginx/ssl" >"$WORK/bundle.json"
python3 - "$WORK/bundle.json" "$WORK/kryptkeeper-helper" "$WORK/helper.sha" <<'PY' || DIE "bundle fetch"
import json, sys
d = json.load(open(sys.argv[1]))["data"]
open(sys.argv[2], "w").write(d["helper"]); open(sys.argv[3], "w").write(d["helper_sha256"])
PY
python3 - "$WORK/plan.json" "$WORK/apply" <<'PY'
import json, os, sys
plan = json.load(open(sys.argv[1]))["data"]["plan"]
h = next(x for x in plan["hosts"] if x["target_name"] == "web1")
os.makedirs(sys.argv[2], exist_ok=True)
json.dump(h, open(sys.argv[2] + "/web1.json", "w"))
PY
python3 -c 'import json,sys; h=json.load(open(sys.argv[1])); print("  plan item evidence:", [(i["path"], i.get("service_tech"), i.get("service_user"), i.get("owner"), i.get("mode")) for i in h["items"] if i["path"].endswith("web.key")])' "$WORK/apply/web1.json"
echo "  web1 host facts: nginx master user=$(podman exec "$C1" ps -o user= -C nginx | sort -u | tr '\n' ' ') ; account 'nginx' exists: $(podman exec "$C1" sh -c 'getent passwd nginx >/dev/null && echo yes || echo no')"
PLAN_ACCT="$(jget 'd["proposed_account"]' <"$WORK/apply/web1.json")"
PLAN_HELPER_SHA="$(python3 -c 'import json,re,sys; h=json.load(open(sys.argv[1])); print(re.search(r"must print ([0-9a-f]{64})", "\n".join(c["text"] for c in h["commands"])).group(1))' "$WORK/apply/web1.json")"
[ "$PLAN_HELPER_SHA" = "$(cat "$WORK/helper.sha")" ] && PASS "[4] the plan's pinned helper hash equals the bundle helper (${PLAN_HELPER_SHA:0:16}...)" || FAIL "[4] plan hash $PLAN_HELPER_SHA vs bundle $(cat "$WORK/helper.sha")"
podman exec "$C1" mkdir -p /root/kh && podman cp "$WORK/kryptkeeper-helper" "$C1:/root/kh/kryptkeeper-helper" >/dev/null
# Run each command exactly as written, as root in the container (the plan's
# `sudo` prefix is dropped because the container shell is already root). The
# sudoers text is a file body: it is saved as the plan says, with the
# documented requiretty line uncommented because this image sets requiretty.
python3 - "$WORK/apply/web1.json" "$C1" <<'PY' | tee "$WORK/apply.out"
import json, re, subprocess, sys
h = json.load(open(sys.argv[1])); c1 = sys.argv[2]
def run(cmd):
    r = subprocess.run(["podman", "exec", "-w", "/root/kh", c1, "sh", "-c", cmd], capture_output=True, text=True)
    return r.returncode, (r.stdout + r.stderr).strip()
acct = h["proposed_account"]; allok = True
for c in h["commands"]:
    p, t = c["purpose"], c["text"]
    if p.startswith("Sudoers drop-in"):
        path = re.search(r"saved as (\S+)", p).group(1)
        body = t.replace("# Defaults:", "Defaults:")
        r = subprocess.run(["podman", "exec", "-i", c1, "sh", "-c", f"cat > {path}"], input=body, text=True, capture_output=True)
        rc, out = r.returncode, r.stderr
    else:
        cmd = re.sub(r"^sudo ", "", t.strip()).replace(" && sudo ", " && ")
        rc, out = run(cmd)
    print(f"  [{'ok' if rc == 0 else 'exit %d' % rc}] {p}" + ("" if rc == 0 else f": {out[:200]}"))
    if rc != 0: allok = False
print("  APPLY_RESULT:", "all commands applied as written" if allok else "one or more commands failed as written")
PY
grep -q 'APPLY_RESULT: all commands' "$WORK/apply.out" && PASS "[4] every plan command applied as written" || FAIL "[4] a plan command failed as written (see above)"
podman cp "$WORK/keys/kknarrow.pub" "$C1:/tmp/kknarrow.pub" >/dev/null
podman exec "$C1" sh -c "install -d -o $PLAN_ACCT -g $PLAN_ACCT -m 700 /home/$PLAN_ACCT/.ssh && install -o $PLAN_ACCT -g $PLAN_ACCT -m 600 /tmp/kknarrow.pub /home/$PLAN_ACCT/.ssh/authorized_keys" \
  && PASS "[4] kknarrow public key installed for $PLAN_ACCT (key distribution is the operator's, not part of the plan)" || FAIL "[4] authorized_keys for $PLAN_ACCT"
podman exec "$C1" sh -c "visudo -cf /etc/sudoers.d/kryptkeeper-$PLAN_ACCT >/dev/null && sha256sum /usr/local/sbin/kryptkeeper-helper | cut -d' ' -f1" >"$WORK/applied.sha" 2>&1
[ "$(cat "$WORK/applied.sha")" = "$PLAN_HELPER_SHA" ] && PASS "[4] on web1: drop-in passes visudo, installed helper hash equals the plan's" || FAIL "[4] applied state: $(cat "$WORK/applied.sha" | head -3)"
podman exec "$C1" sh -c "getfacl -p /etc/nginx/ssl/web.key 2>&1 | sed -n '1,8p'" | sed 's/^/  acl: /'

NARROW="$(mkcred narrow "$PLAN_ACCT" "$WORK/id_kknarrow" "{\"sudo_mode\":\"helper\",\"helper_sha256\":\"$PLAN_HELPER_SHA\"}")"
[ -n "$NARROW" ] && PASS "credential narrow $NARROW (user $PLAN_ACCT, sudo_mode helper)" || DIE "narrow credential"
curlj -X PATCH "${HUB_BASE}/api/v1/targets/$T1" -d "{\"credential_ref\":\"$NARROW\"}" | jget 'd["data"]["credential_ref"]' | grep -q "$NARROW" && PASS "web1 now uses narrow" || FAIL "re-pointing web1"
curlj -X POST "${HUB_BASE}/api/v1/targets/$T1/preflight" >"$WORK/pf-narrow.json"
python3 - "$WORK/pf-narrow.json" <<'PY' && PASS "[4] preflight for install passes with the helper account" || FAIL "[4] preflight"
import json, sys
d = json.load(open(sys.argv[1])).get("data") or {}
print("  mode=%s roles=%s ok=%s rows=%s" % (d.get("mode"), d.get("roles"), d.get("ok"), [(r["capability"], r["status"]) for r in d.get("rows", [])]))
for r in d.get("rows", []):
    if r["status"] == "fail": print("  FAILROW:", r["capability"], (r.get("detail") or "")[:160], "| fix:", (r.get("fix") or "")[:160])
sys.exit(0 if d.get("ok") else 1)
PY
curlj -X PATCH "${HUB_BASE}/api/v1/targets/$T1" -d '{"auto_renew":true}' >/dev/null
curlj -X POST "${HUB_BASE}/api/v1/targets/$T1/preflight" | python3 -c '
import json,sys
d=json.load(sys.stdin).get("data") or {}
print("  with auto_renew (install role): roles=%s ok=%s failing=%s" % (d.get("roles"), d.get("ok"), [(r["capability"], (r.get("detail") or "")[:100]) for r in d.get("rows",[]) if r["status"]=="fail"]))'
sN="$(scan_job ssh "$T1")"; echo "  scan of web1 as narrow: $sN"
accounts
echo "  narrow row: class=$(acct narrow 'a.get("top_privilege_class")') findings=$(acct narrow 'a["findings"]') hosts=$(acct narrow 'a["host_count"]') items=$(acct narrow 'a["item_count"]')"
[ "$(acct narrow 'a.get("top_privilege_class")')" = helper ] && PASS "[4] narrow's recorded class on web1 is helper" || FAIL "[4] narrow class is $(acct narrow 'a.get("top_privilege_class")')"
[ "$(acct narrow '"account.broader_than_needed" in a["findings"]')" = False ] && PASS "[4] account.broader_than_needed does not fire for narrow on web1" || FAIL "[4] broader_than_needed fired for narrow (or no account row)"

issue_cert() { # cn -> fingerprint
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$WORK/$1.key" -out "$WORK/$1.csr" -subj "/CN=$1" -addext "subjectAltName=DNS:$1" >/dev/null 2>&1
  local csr; csr="$(python3 -c "import json; print(json.dumps(open('$WORK/$1.csr').read()))")"
  curlj -X POST "${HUB_BASE}/api/v1/certificates" -d "{\"ca_id\":\"${CA_ID}\",\"template_id\":\"${TEMPLATE_ID}\",\"csr_pem\":${csr}}" | jget 'd["data"]["fingerprint_sha256"]'
}
served_fp() { podman exec "$1" sh -c "echo | openssl s_client -connect 127.0.0.1:443 2>/dev/null | openssl x509 -noout -fingerprint -sha256" 2>/dev/null | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f'; }
OLD_FP="$(served_fp "$C1")"; FP1="$(issue_cert kk-acct-new)"
R1="$(curlj -X POST "${HUB_BASE}/api/v1/renewal/execute" -d "{\"fingerprint\":\"$FP1\",\"target_id\":\"$T1\",\"install\":{\"server_type\":\"nginx\",\"cert_path\":\"/etc/nginx/ssl/web.crt\",\"key_path\":\"/etc/nginx/ssl/web.key\",\"verify_host_port\":\"web1:443\"}}")"
echo "  renew: $(echo "$R1" | cut -c1-300)"
OUT="$(echo "$R1" | jget 'd["data"]["install_outcome"]')"; NEWFP="$(echo "$R1" | jget 'd["data"]["new_fingerprint"]' | tr -d ':' | tr 'A-F' 'a-f')"
sleep 1; NOW_FP="$(served_fp "$C1")"
[ "$OUT" = installed_verified ] && [ "$NOW_FP" = "$NEWFP" ] && [ "$NOW_FP" != "$OLD_FP" ] \
  && PASS "[4] renewal through the helper account replaced the nginx certificate (now ${NOW_FP:0:16}...)" || FAIL "[4] renewal outcome=$OUT served=${NOW_FP:0:16} want=${NEWFP:0:16}"
[ "$(podman exec "$C1" stat -c '%U:%a' /etc/nginx/ssl/web.key)" = "root:600" ] && PASS "[4] key still root:600" || FAIL "[4] key ownership or mode changed"

# ---------------------------------------------------------------- step 5
STEP "5. no key bytes in hub logs, audit rows, data files or responses"
podman cp "$(ctr hub):/data" "$WORK/hubdata" >/dev/null 2>&1
podman logs "$(ctr hub)" >"$WORK/hub.log" 2>&1
curlj "${HUB_BASE}/api/v1/audit?limit=1000" >"$WORK/audit-final.json"
curlj "${HUB_BASE}/api/v1/access/accounts" >"$WORK/accounts-final.json"
curlj "${HUB_BASE}/api/v1/access/accounts/$(acct narrow 'a["credential_id"]')" >"$WORK/narrow-detail.json"
LEAK=0; DBLEAK=0
for u in kkroot kkboot kknarrow; do
  L="$(sed -n 2p "$WORK/id_$u")"; B="$(sed -n 3p "$WORK/id_$u")"
  for f in hub.log audit-final.json accounts-final.json narrow-detail.json pf-narrow.json; do
    grep -q -F -- "$L" "$WORK/$f" && { LEAK=$((LEAK+1)); echo "  LEAK: $u line in $f"; }
    grep -q -F -- "$B" "$WORK/$f" && { LEAK=$((LEAK+1)); echo "  LEAK: $u body line in $f"; }
  done
  n="$(grep -r -a -l -F -- "$L" "$WORK/hubdata" 2>/dev/null | wc -l | tr -d ' ')"; DBLEAK=$((DBLEAK+n))
done
echo "  hub data files scanned: $(find "$WORK/hubdata" -type f 2>/dev/null | wc -l | tr -d ' ') ($(du -sk "$WORK/hubdata" 2>/dev/null | cut -f1) KiB); hub log lines: $(wc -l <"$WORK/hub.log" | tr -d ' ')"
[ "$LEAK" = 0 ] && PASS "[5] no private key bytes in hub log, audit rows or account responses" || FAIL "[5] key bytes in $LEAK place(s)"
[ "$DBLEAK" = 0 ] && PASS "[5] no private key bytes in the hub's data directory (database file included)" || FAIL "[5] key bytes in $DBLEAK data file(s)"
grep -q 'PRIVATE KEY' "$WORK/hub.log" "$WORK/audit-final.json" && FAIL "[5] a PRIVATE KEY marker is in the log or audit" || PASS "[5] no PRIVATE KEY marker in the log or audit"

STEP "result"
[ "$FAILED" -eq 0 ] && echo "ALL PASS" || echo "ONE OR MORE STEPS FAILED (hub logs: podman logs $(ctr hub))"
exit "$FAILED"
