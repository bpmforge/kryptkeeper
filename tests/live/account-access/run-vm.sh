#!/usr/bin/env bash
# W45-15: the account access proof (W43-16) on REAL virtual machines instead of
# containers: two Linux hosts with real systemd and real sudo, the hub as a
# local process on the operator's machine (throwaway SQLite) reaching them over
# ssh. Needs two cloud-image VMs reachable as `kk` with passwordless sudo:
#   KK_VM1  an Ubuntu 24.04 host        KK_VM2  a Rocky 9 host (SELinux enforcing)
# (addresses are given by the environment and never committed). The script
# installs nginx and the hardening via vm-host-setup.sh, then runs steps 1-5 of
# run.sh against them plus: 2b automatic bootstrap expiry by the hub's job on a
# time-shifted row, 5 sudo-password handling and its leak check, and a check for
# SELinux denials. Destroying the VMs is the caller's job.
set -u
set -o pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
: "${KK_VM1:?set KK_VM1 to the Ubuntu VM address}" "${KK_VM2:?set KK_VM2 to the Rocky VM address}"
WORK="$(mktemp -d "$HOME/.kk-w45-acct.XXXXXX")"
free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'; }
HUB_PORT="$(free_port)"; HUB_BASE="http://127.0.0.1:${HUB_PORT}"; TOKEN=uat-token
DATA="$WORK/data"; FAILED=0; HUB_PID=""
STEP() { echo; echo "== $* =="; }
PASS() { echo "PASS: $*"; }
FAIL() { echo "FAIL: $*"; FAILED=1; }
DIE()  { echo "FAIL: $*"; exit 1; }
cleanup() { STEP "cleanup"; [ -n "$HUB_PID" ] && kill "$HUB_PID" 2>/dev/null; [ "${KK_ACCT_KEEP:-}" = 1 ] || rm -rf "$WORK"; }
trap cleanup EXIT
SSHO=(-o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new)
rs() { local n=$1; shift; local h; eval "h=\$KK_VM$n"; ssh "${SSHO[@]}" "kk@$h" "$@"; }
curlj() { curl -sS -H "Authorization: Bearer ${TOKEN}" -H 'Content-Type: application/json' "$@"; }
jget() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)" 2>/dev/null; }

STEP "keys, setup of both VMs, hub binary"
mkdir -p "$WORK/keys" "$DATA"
for u in kkroot kkboot kkpw kknarrow; do
  ssh-keygen -t ed25519 -N '' -f "$WORK/id_$u" -C "kk-$u" >/dev/null && cp "$WORK/id_$u.pub" "$WORK/keys/$u.pub" || DIE "keygen $u"
done
SUDOPW="Pw$(openssl rand -hex 10)"; SUDOPW_WRONG="Bad$(openssl rand -hex 10)"
for n in 1 2; do
  h=KK_VM$n; rs "$n" 'rm -rf /tmp/kk-keys; mkdir -p /tmp/kk-keys' || DIE "VM$n unreachable"
  printf '%s' "$SUDOPW" >"$WORK/pw.txt"
  scp "${SSHO[@]}" -q "$WORK"/keys/*.pub "$WORK/pw.txt" "$HERE/vm-host-setup.sh" "kk@${!h}:/tmp/kk-keys/" || DIE "copy to VM$n"
  # The password travels in a file: an argv password would land in sudo's own log and fake a leak.
  rs "$n" "sudo bash /tmp/kk-keys/vm-host-setup.sh /tmp/kk-keys /tmp/kk-keys/pw.txt; rm -f /tmp/kk-keys/pw.txt" 2>&1 | tail -2 | sed "s/^/  VM$n: /"
  rs "$n" 'sudo systemctl is-active nginx' | grep -q '^active' && PASS "[VM$n] real systemd runs nginx ($(rs $n 'sudo systemctl --version | head -1'))" || DIE "[VM$n] nginx not active"
done
( cd "$ROOT" && go build -o "$WORK/kryptkeeper" ./cmd/kryptkeeper ) && PASS "hub built from commit $(git -C "$ROOT" rev-parse --short HEAD)" || DIE "hub build"
cat >"$WORK/hub.env" <<ENV
APP_BOOTSTRAP_TOKEN=$TOKEN
AUTH_MODE=bootstrap
APP_CERTIFICATE_PROVIDER=ca
APP_DISCOVERY_PROVIDER=db
APP_NOTIFICATION_PROVIDER=file
KRYPTKEEPER_TLS_DISABLE=true
APP_CREDENTIAL_STORE_PASSPHRASE=uat-cred-passphrase-32-bytes-long!!
KRYPTKEEPER_KEYSTORE_PASSPHRASE=uat-keystore-passphrase-32-bytes!!
KRYPTKEEPER_DATA_DIR=$DATA
APP_CA_FILE=$DATA/cas.json
APP_TEMPLATE_FILE=$DATA/templates.json
APP_CERTIFICATE_FILE=$DATA/certificates.json
APP_AUDIT_FILE=$DATA/audit.json
APP_CERTS_SUMMARY_FILE=$DATA/certs_summary.json
KRYPTKEEPER_BOOTSTRAP_CREATE_ROOT=true
KRYPTKEEPER_CA_NAME='UAT Root CA'
APP_BIND_ADDR=127.0.0.1
PORT=$HUB_PORT
ENV
start_hub() {
  ( set -a; . "$WORK/hub.env"; set +a; exec "$WORK/kryptkeeper" >>"$WORK/hub.log" 2>&1 ) &
  HUB_PID=$!
  local tries=60
  until curl -sS -f -o /dev/null "${HUB_BASE}/api/v1/cas" -H "Authorization: Bearer ${TOKEN}" 2>/dev/null; do
    tries=$((tries - 1)); [ $tries -le 0 ] && { tail -20 "$WORK/hub.log"; DIE "hub never answered"; }; sleep 1
  done
}
start_hub; PASS "hub answering on $HUB_BASE (SQLite in a throwaway dir)"
hostkey() { rs "$1" 'cut -d" " -f1,2 /etc/ssh/ssh_host_ed25519_key.pub'; }
HK1="$(hostkey 1)"; HK2="$(hostkey 2)"; [ -n "$HK1" ] && [ -n "$HK2" ] || DIE "host keys"

mkcred() { # name user keyfile [extra payload json]
  python3 - "$1" "$2" "$3" "${4:-{\}}" "$HK1" <<'PY' | curlj -X POST "${HUB_BASE}/api/v1/credentials" -d @- | jget 'd["data"]["id"]'
import json, sys
name, user, key, extra, hk = sys.argv[1:6]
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
scan_job() { # scan_type target [jit password] -> status
  local id st t0 body
  body="{\"scan_type\":\"$1\",\"target\":\"$2\"}"
  [ -n "${3:-}" ] && body="{\"scan_type\":\"$1\",\"target\":\"$2\",\"jit_sudo_password\":\"$3\"}"
  id="$(curlj -X POST "${HUB_BASE}/api/v1/discovery/scans" -d "$body" | jget 'd["data"]["scan_job"]["id"]')"
  [ -n "$id" ] || { echo submit_failed; return 1; }
  t0=$(date +%s); LAST_JOB="$id"
  while [ $(( $(date +%s) - t0 )) -lt 150 ]; do
    st="$(curlj "${HUB_BASE}/api/v1/discovery/scan-jobs?limit=100" | python3 -c '
import json,sys
for j in json.load(sys.stdin)["data"]["scan_jobs"]:
    if j["id"]==sys.argv[1]: print(j["status"]); break' "$id" 2>/dev/null)"
    case "$st" in queued|running|"") sleep 2 ;; *) echo "$st"; return 0 ;; esac
  done
  echo timeout; return 1
}
accounts() { curlj "${HUB_BASE}/api/v1/access/accounts" >"$WORK/accounts.json"; }
acct() { python3 - "$WORK/accounts.json" "$1" "$2" <<'PY'
import json, sys
rows = json.load(open(sys.argv[1]))["data"]["accounts"]
a = next((r for r in rows if r["name"] == sys.argv[2]), None)
print(eval(sys.argv[3]) if a else "NO_ACCOUNT")
PY
}
CA_ID="$(curlj "${HUB_BASE}/api/v1/cas" | jget 'd["data"][0]["id"]')"
TEMPLATE_ID="$(curlj -X POST "${HUB_BASE}/api/v1/templates" -d '{"name":"uat-acct","display_name":"UAT acct","allowed_algorithms":["ECDSA","RSA-2048"],"key_usage":["digitalSignature","keyEncipherment"],"extended_key_usage":["serverAuth"],"validity_period":"2160h","active":true}' | jget 'd["data"]["id"]')"
[ -n "$CA_ID" ] && [ -n "$TEMPLATE_ID" ] && PASS "CA and template ready" || DIE "CA/template setup failed"

# ---------------------------------------------------------------- step 1
STEP "1. wide credential on both VMs: scan, access list, standing superuser"
WIDE="$(mkcred wide kkroot "$WORK/id_kkroot")"
T1="$(mktarget web1 "$KK_VM1" "$WIDE" "$HK1")"; T2="$(mktarget web2 "$KK_VM2" "$WIDE" "$HK2")"
[ -n "$WIDE" ] && [ -n "$T1" ] && [ -n "$T2" ] && PASS "credential wide, targets web1 (Ubuntu) web2 (Rocky)" || DIE "step 1 setup"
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
    print(f"  {h['target_name']}: class={h.get('privilege_class')} mode={h.get('privilege_mode')} items={len(h['items'])}")
    if h.get("privilege_class") != "sudo_all": bad.append(h["target_name"] + " class " + str(h.get("privilege_class")))
    for want in ("/etc/nginx/ssl/web.crt", "/etc/nginx/ssl/web.key"):
        if not any(want in p for p in paths): bad.append(h["target_name"] + " missing " + want)
if len(d["hosts"]) != 2: bad.append("hosts=%d" % len(d["hosts"]))
for b in bad: print("  BAD:", b)
sys.exit(1 if bad else 0)
PY
[ "$(acct wide '"account.standing_superuser" in a["findings"]')" = True ] && PASS "[1] account.standing_superuser raised for wide" || FAIL "[1] standing_superuser not raised"

# ---------------------------------------------------------------- step 2
STEP "2. bootstrap credential boot retired early: web2 Blocked, scan refused, finding until source-disabled"
BOOT="$(mkcred boot kkboot "$WORK/id_kkboot")"; [ -n "$BOOT" ] && PASS "credential boot" || DIE "boot credential"
curlj -X PATCH "${HUB_BASE}/api/v1/targets/$T2" -d "{\"credential_ref\":\"$BOOT\"}" >/dev/null
s="$(scan_job ssh "$T2")"; echo "  scan of web2 as boot (before marking): $s"
curlj -X PUT "${HUB_BASE}/api/v1/credentials/$BOOT/bootstrap" -d '{"expires_in_days":1}' >"$WORK/boot-mark.json"
[ "$(jget 'd["data"]["bootstrap_state"]' <"$WORK/boot-mark.json")" = active ] && PASS "boot marked bootstrap (active, 1 day)" || FAIL "bootstrap mark"
accounts
[ "$(acct boot '"account.standing_superuser" in a["findings"]')" = False ] && PASS "[2] no standing_superuser for boot inside its window" || FAIL "[2] standing_superuser for in-window bootstrap"
curlj -X DELETE "${HUB_BASE}/api/v1/credentials/$BOOT/bootstrap" >"$WORK/boot-retire.json"
[ "$(jget 'd["data"]["bootstrap_state"]' <"$WORK/boot-retire.json")" = retired ] && PASS "boot retired (row kept)" || FAIL "retire"
curlj "${HUB_BASE}/api/v1/targets/$T2" >"$WORK/web2-after.json"
grep -q CREDENTIAL_EXPIRED "$WORK/web2-after.json" && PASS "[2] web2 Blocked CREDENTIAL_EXPIRED" || FAIL "[2] web2 not blocked"
s2b="$(scan_job ssh "$T2")"; echo "  scan of web2 after retirement: $s2b"
[ "$s2b" != completed ] && [ "$s2b" != success ] && PASS "[2] scan with the retired credential did not succeed ($s2b)" || FAIL "[2] scan succeeded with a retired credential"
PFCODE="$(curlj -o /dev/null -w '%{http_code}' -X POST "${HUB_BASE}/api/v1/targets/$T2/preflight")"
[ "$PFCODE" = 503 ] && PASS "[2] preflight refuses the retired credential (HTTP 503)" || FAIL "[2] preflight HTTP $PFCODE"
accounts
[ "$(acct boot '"account.bootstrap_not_disabled" in a["findings"]')" = True ] && PASS "[2] account.bootstrap_not_disabled raised" || FAIL "[2] bootstrap_not_disabled not raised"
curlj -X POST "${HUB_BASE}/api/v1/credentials/$BOOT/source-disabled" -d '{"note":"kkboot disabled in the lab"}' >/dev/null; accounts
[ "$(acct boot '"account.bootstrap_not_disabled" in a["findings"]')" = False ] && PASS "[2] finding cleared after source-disabled" || FAIL "[2] finding did not clear"

STEP "2b. automatic expiry by the hub's expiry job (time-shifted row: the minimum window is 1 day)"
BOOT2="$(mkcred boot2 kkboot "$WORK/id_kkboot")"
curlj -X PATCH "${HUB_BASE}/api/v1/targets/$T2" -d "{\"credential_ref\":\"$BOOT2\"}" >/dev/null
curlj -X PUT "${HUB_BASE}/api/v1/credentials/$BOOT2/bootstrap" -d '{"expires_in_days":1}' >/dev/null
s="$(scan_job ssh "$T2")"; echo "  scan of web2 as boot2 inside its window: $s"
[ "$s" = completed ] && PASS "[2b] boot2 usable inside its window" || FAIL "[2b] boot2 scan inside window: $s"
NOW="$(date -u +%Y-%m-%dT%H:%M:%SZ)"; PAST="$(date -u -v-2H +%Y-%m-%dT%H:%M:%SZ)"
sqlite3 "$DATA/kryptkeeper.db" "UPDATE outbound_credentials SET bootstrap_marked_at='$PAST', bootstrap_expires_at='$PAST' WHERE id='$BOOT2' AND bootstrap_state='active';" && echo "  TIME-SHIFTED ROW: boot2 expires_at set to $PAST (real expiry would need 24 h)"
PFCODE="$(curlj -o /dev/null -w '%{http_code}' -X POST "${HUB_BASE}/api/v1/targets/$T2/preflight")"
[ "$PFCODE" = 503 ] && PASS "[2b] use is refused the moment the time passes, before the sweep (HTTP 503)" || FAIL "[2b] preflight HTTP $PFCODE past expiry"
st=""; for _ in $(seq 1 40); do
  st="$(sqlite3 "$DATA/kryptkeeper.db" "SELECT bootstrap_state FROM outbound_credentials WHERE id='$BOOT2';")"
  [ "$st" = expired ] && break; sleep 5
done
echo "  boot2 bootstrap_state after waiting for the scheduler: $st"
[ "$st" = expired ] && PASS "[2b] the hub's expiry job moved boot2 to expired without any API call" || FAIL "[2b] state $st"
ENV_NOW="$(sqlite3 "$DATA/kryptkeeper.db" "SELECT envelope FROM outbound_credentials WHERE id='$BOOT2';")"
[ "$ENV_NOW" = expired ] && PASS "[2b] stored secret overwritten (envelope replaced)" || FAIL "[2b] envelope still present"
curlj "${HUB_BASE}/api/v1/targets/$T2" | grep -q CREDENTIAL_EXPIRED && PASS "[2b] web2 Blocked CREDENTIAL_EXPIRED by the job" || FAIL "[2b] web2 not blocked"
curlj "${HUB_BASE}/api/v1/audit?limit=1000" | grep -q 'credential.bootstrap_expired' && PASS "[2b] audit has credential.bootstrap_expired" || FAIL "[2b] no bootstrap_expired audit row"

# ---------------------------------------------------------------- step 3
STEP "3. privilege plan snapshot and exports"
curlj -X POST "${HUB_BASE}/api/v1/access/privilege-plans" >"$WORK/plan-create.json"
PLAN_ID="$(jget 'd["data"]["id"]' <"$WORK/plan-create.json")"; PLAN_SHA="$(jget 'd["data"]["sha256"]' <"$WORK/plan-create.json")"
[ -n "$PLAN_ID" ] && PASS "plan snapshot sha256 ${PLAN_SHA:0:16}..." || DIE "plan create"
curl -sS -D "$WORK/plan-md.hdr" -H "Authorization: Bearer ${TOKEN}" "${HUB_BASE}/api/v1/access/privilege-plans/$PLAN_ID?format=md" >"$WORK/plan.md"
curl -sS -D "$WORK/plan-json.hdr" -H "Authorization: Bearer ${TOKEN}" "${HUB_BASE}/api/v1/access/privilege-plans/$PLAN_ID?format=json" >"$WORK/plan.json"
curl -sS -H "Authorization: Bearer ${TOKEN}" "${HUB_BASE}/api/v1/access/privilege-plans/$PLAN_ID?format=csv" >"$WORK/plan.csv"
HMD="$(tr -d '\r' <"$WORK/plan-md.hdr" | awk -F': ' 'tolower($1)=="x-plan-sha256"{print $2}')"
HJS="$(tr -d '\r' <"$WORK/plan-json.hdr" | awk -F': ' 'tolower($1)=="x-plan-sha256"{print $2}')"
[ "$HMD" = "$PLAN_SHA" ] && [ "$HJS" = "$PLAN_SHA" ] && PASS "[3] X-Plan-SHA256 on md and json equals the snapshot hash" || FAIL "[3] header hashes"
[ "$(jget 'd["data"]["sha256"]' <"$WORK/plan.json")" = "$PLAN_SHA" ] && grep -q "$PLAN_SHA" "$WORK/plan.md" && PASS "[3] json body and md text carry the same hash" || FAIL "[3] hash in body/md"
python3 - "$WORK/plan.json" <<'PY' && PASS "[3] both hosts propose class helper with the helper sudoers line, no chown" || FAIL "[3] plan content"
import json, sys
plan = json.load(open(sys.argv[1]))["data"]["plan"]
bad = []
for name in ("web1", "web2"):
    h = next((x for x in plan["hosts"] if x["target_name"] == name), None)
    if not h: bad.append("no host " + name); continue
    text = "\n".join(c["text"] for c in h["commands"])
    print(f"  {name}: current={h['current_class']} proposed={h['proposed_class']} account={h['proposed_account']} commands={[c['purpose'][:40] for c in h['commands']]}")
    if h["proposed_class"] != "helper": bad.append(name + " proposed " + str(h["proposed_class"]))
    if "NOPASSWD: /usr/local/sbin/kryptkeeper-helper" not in text: bad.append(name + " no helper sudoers line")
    if "chown" in text: bad.append(name + " chown in commands")
for b in bad: print("  BAD:", b)
sys.exit(1 if bad else 0)
PY
KEYS_LEAK=0
for u in kkroot kkboot kkpw kknarrow; do L="$(sed -n 2p "$WORK/id_$u")"
  for f in plan.md plan.json plan.csv wide-detail.json accounts.json; do grep -q -F -- "$L" "$WORK/$f" && KEYS_LEAK=$((KEYS_LEAK+1)); grep -q 'PRIVATE KEY' "$WORK/$f" && KEYS_LEAK=$((KEYS_LEAK+1)); done
done
[ "$KEYS_LEAK" = 0 ] && PASS "[3] no private key bytes in the plan or the access responses" || FAIL "[3] key bytes in $KEYS_LEAK response(s)"

# ---------------------------------------------------------------- step 4
STEP "4. apply each host's plan by hand (real sudo, real systemd), credential narrow, preflight, renewal"
issue_cert() { # cn -> fingerprint
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$WORK/$1.key" -out "$WORK/$1.csr" -subj "/CN=$1" -addext "subjectAltName=DNS:$1" >/dev/null 2>&1
  local csr; csr="$(python3 -c "import json; print(json.dumps(open('$WORK/$1.csr').read()))")"
  curlj -X POST "${HUB_BASE}/api/v1/certificates" -d "{\"ca_id\":\"${CA_ID}\",\"template_id\":\"${TEMPLATE_ID}\",\"csr_pem\":${csr}}" | jget 'd["data"]["fingerprint_sha256"]'
}
served_fp() { echo | openssl s_client -connect "$1:443" 2>/dev/null | openssl x509 -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f'; }
apply_host() { # n name target_id vm_addr
  local n=$1 name=$2 tid=$3 addr=$4 nname="narrow$1"
  curlj "${HUB_BASE}/api/v1/targets/$tid/privilege-bundle?mode=helper&user=kk-$name&scan_paths=/etc/nginx/ssl" >"$WORK/bundle$n.json"
  python3 - "$WORK/bundle$n.json" "$WORK/kryptkeeper-helper$n" <<'PY' || DIE "bundle fetch $name"
import json, sys
d = json.load(open(sys.argv[1]))["data"]; open(sys.argv[2], "w").write(d["helper"]); open(sys.argv[2] + ".sha", "w").write(d["helper_sha256"])
PY
  python3 - "$WORK/plan.json" "$name" "$WORK/apply$n.json" <<'PY'
import json, sys
plan = json.load(open(sys.argv[1]))["data"]["plan"]
json.dump(next(x for x in plan["hosts"] if x["target_name"] == sys.argv[2]), open(sys.argv[3], "w"))
PY
  local acct_name; acct_name="$(jget 'd["proposed_account"]' <"$WORK/apply$n.json")"
  local phash; phash="$(python3 -c 'import json,re,sys; h=json.load(open(sys.argv[1])); print(re.search(r"must print ([0-9a-f]{64})", "\n".join(c["text"] for c in h["commands"])).group(1))' "$WORK/apply$n.json")"
  [ "$phash" = "$(cat "$WORK/kryptkeeper-helper$n.sha")" ] && PASS "[4/$name] the plan's pinned helper hash equals the bundle helper" || FAIL "[4/$name] helper hash mismatch"
  rs "$n" 'rm -rf ~/kh; mkdir -p ~/kh' && scp "${SSHO[@]}" -q "$WORK/kryptkeeper-helper$n" "kk@$addr:kh/kryptkeeper-helper"
  # Each command runs as written, with its own `sudo`, as the operator on the VM. The sudoers
  # drop-in is a file body saved as the plan says; the documented requiretty line is
  # uncommented because these hosts set requiretty.
  python3 - "$WORK/apply$n.json" "$addr" <<'PY' | tee "$WORK/apply$n.out"
import json, re, subprocess, sys
h = json.load(open(sys.argv[1])); addr = sys.argv[2]
ssh = ["ssh", "-o", "BatchMode=yes", "-T", f"kk@{addr}"]
ok = True
for c in h["commands"]:
    p, t = c["purpose"], c["text"]
    if p.startswith("Sudoers drop-in"):
        path = re.search(r"saved as (\S+)", p).group(1)
        r = subprocess.run(ssh + [f"sudo tee {path} >/dev/null && sudo chmod 0440 {path}"], input=t.replace("# Defaults:", "Defaults:"), text=True, capture_output=True)
    else:
        r = subprocess.run(ssh + ["cd ~/kh && bash -s"], input=t + "\n", text=True, capture_output=True)
    print(f"  [{'ok' if r.returncode == 0 else 'exit %d' % r.returncode}] {p[:70]}" + ("" if r.returncode == 0 else ": " + (r.stdout + r.stderr)[:200].replace("\n", " ")))
    ok = ok and r.returncode == 0
print("  APPLY_RESULT:", "all commands applied as written" if ok else "one or more commands failed as written")
PY
  grep -q 'APPLY_RESULT: all commands' "$WORK/apply$n.out" && PASS "[4/$name] every plan command applied as written under real sudo" || FAIL "[4/$name] a plan command failed as written"
  scp "${SSHO[@]}" -q "$WORK/keys/kknarrow.pub" "kk@$addr:/tmp/kknarrow.pub"
  rs "$n" "sudo install -d -o $acct_name -g $acct_name -m 700 /home/$acct_name/.ssh && sudo install -o $acct_name -g $acct_name -m 600 /tmp/kknarrow.pub /home/$acct_name/.ssh/authorized_keys" \
    && PASS "[4/$name] kknarrow public key installed for $acct_name (operator step, not in the plan)" || FAIL "[4/$name] authorized_keys"
  rs "$n" "sudo visudo -cf /etc/sudoers.d/kryptkeeper-$acct_name >/dev/null && sudo sha256sum /usr/local/sbin/kryptkeeper-helper | cut -d' ' -f1" >"$WORK/applied$n.sha" 2>/dev/null
  [ "$(cat "$WORK/applied$n.sha")" = "$phash" ] && PASS "[4/$name] drop-in passes visudo, installed helper hash equals the plan's" || FAIL "[4/$name] applied state $(head -c 200 "$WORK/applied$n.sha")"
  [ "$n" = 2 ] && echo "  SELinux: $(rs 2 'getenforce'); labels: $(rs 2 'ls -Zd /home/'$acct_name'/.ssh /home/'$acct_name'/.ssh/authorized_keys /usr/local/sbin/kryptkeeper-helper' | awk '{print $1}' | tr '\n' ' ')"
  local cid; cid="$(mkcred "$nname" "$acct_name" "$WORK/id_kknarrow" "{\"sudo_mode\":\"helper\",\"helper_sha256\":\"$phash\"}")"
  [ -n "$cid" ] && PASS "[4/$name] credential $nname (user $acct_name, helper mode)" || DIE "credential $nname"
  curlj -X PATCH "${HUB_BASE}/api/v1/targets/$tid" -d "{\"credential_ref\":\"$cid\",\"auto_renew\":true,\"ssh_host_key\":\"$(hostkey $n)\"}" | grep -q "$cid" && PASS "[4/$name] target now uses $nname" || FAIL "[4/$name] re-pointing"
  curlj -X POST "${HUB_BASE}/api/v1/targets/$tid/preflight" >"$WORK/pf-$nname.json"
  python3 - "$WORK/pf-$nname.json" <<'PY' && PASS "[4/$name] preflight (scan+install) passes with the helper account" || FAIL "[4/$name] preflight"
import json, sys
d = json.load(open(sys.argv[1])).get("data") or {}
print("  roles=%s ok=%s rows=%s" % (d.get("roles"), d.get("ok"), [(r["capability"], r["status"]) for r in d.get("rows", [])]))
for r in d.get("rows", []):
    if r["status"] == "fail": print("  FAILROW:", r["capability"], (r.get("detail") or "")[:200], "| fix:", (r.get("fix") or "")[:200])
sys.exit(0 if d.get("ok") else 1)
PY
  sN="$(scan_job ssh "$tid")"; echo "  scan of $name as $nname: $sN"
  accounts
  [ "$(acct $nname 'a.get("top_privilege_class")')" = helper ] && PASS "[4/$name] $nname recorded class helper ($(acct $nname 'a["item_count"]') items)" || FAIL "[4/$name] class $(acct $nname 'a.get("top_privilege_class")')"
  [ "$(acct $nname '"account.broader_than_needed" in a["findings"]')" = False ] && PASS "[4/$name] account.broader_than_needed does not fire for $nname" || FAIL "[4/$name] broader_than_needed fired"
  local oldfp fp r out newfp nowfp
  oldfp="$(served_fp "$addr")"; fp="$(issue_cert "kk-acct-$name")"
  r="$(curlj -X POST "${HUB_BASE}/api/v1/renewal/execute" -d "{\"fingerprint\":\"$fp\",\"target_id\":\"$tid\",\"install\":{\"server_type\":\"nginx\",\"cert_path\":\"/etc/nginx/ssl/web.crt\",\"key_path\":\"/etc/nginx/ssl/web.key\",\"verify_host_port\":\"$addr:443\"}}")"
  echo "  renew: $(echo "$r" | cut -c1-300)"
  out="$(echo "$r" | jget 'd["data"]["install_outcome"]')"; newfp="$(echo "$r" | jget 'd["data"]["new_fingerprint"]' | tr -d ':' | tr 'A-F' 'a-f')"
  sleep 2; nowfp="$(served_fp "$addr")"
  [ "$out" = installed_verified ] && [ "$nowfp" = "$newfp" ] && [ "$nowfp" != "$oldfp" ] && PASS "[4/$name] renewal through the helper replaced the served certificate; nginx reloaded by real systemd" || FAIL "[4/$name] renewal outcome=$out served=${nowfp:0:16} want=${newfp:0:16}"
  [ "$(rs "$n" 'sudo stat -c %U:%a /etc/nginx/ssl/web.key')" = "root:600" ] && PASS "[4/$name] key still root:600" || FAIL "[4/$name] key ownership or mode changed: $(rs "$n" 'sudo stat -c %U:%a /etc/nginx/ssl/web.key')"
  rs "$n" 'sudo systemctl is-active nginx; sudo journalctl -u nginx --no-pager -n 4 -o cat' | sed 's/^/  nginx: /'
  if [ "$n" = 2 ]; then
    echo "  SELinux contexts after renewal: $(rs 2 'sudo ls -Z /etc/nginx/ssl/' | tr '\n' ' ')"
    rs 2 'sudo ausearch -m avc -ts recent 2>/dev/null | grep -c denied' >"$WORK/avc.n" 2>/dev/null; echo "  AVC denials since boot (recent): $(cat "$WORK/avc.n")"
  fi
}
apply_host 1 web1 "$T1" "$KK_VM1"
apply_host 2 web2 "$T2" "$KK_VM2"

# ---------------------------------------------------------------- step 5
STEP "5. sudo password account (real sudo password policy) and its leak check"
PW="$(mkcred pw kkpw "$WORK/id_kkpw" "{\"sudo_mode\":\"password\",\"sudo_password\":\"$SUDOPW\"}")"
[ -n "$PW" ] && PASS "credential pw (sudo_mode password, stored password)" || FAIL "[5] pw credential not created"
TP="$(mktarget web1-pw "$KK_VM1" "$PW" "$HK1")"
curlj -X POST "${HUB_BASE}/api/v1/targets/$TP/preflight" >"$WORK/pf-pw.json"
echo "  preflight: ok=$(jget 'd["data"]["ok"]' <"$WORK/pf-pw.json") rows=$(jget '[(r["capability"],r["status"]) for r in d["data"]["rows"]]' <"$WORK/pf-pw.json" | cut -c1-300)"
sP="$(scan_job ssh "$TP")"; echo "  scan as pw: $sP"
accounts; echo "  pw row: class=$(acct pw 'a.get("top_privilege_class")') findings=$(acct pw 'a["findings"]') items=$(acct pw 'a["item_count"]')"
[ "$sP" = completed ] && PASS "[5] scan with the stored sudo password completed under the host's password policy" || FAIL "[5] scan as pw: $sP"
curlj "${HUB_BASE}/api/v1/access/accounts/$(acct pw 'a["credential_id"]')" >"$WORK/pw-detail.json"
echo "  pw detail: mode=$(jget '[h.get("privilege_mode") for h in d["data"]["hosts"]]' <"$WORK/pw-detail.json")"
CJ="$(mkcred pwjit kkpw "$WORK/id_kkpw" '{"sudo_mode":"none"}')"; echo "  credential with sudo_mode none (password supplied per scan): id=${CJ:-REFUSED}"
if [ -n "$CJ" ]; then
  TJ="$(mktarget web1-jit "$KK_VM1" "$CJ" "$HK1")"
  sJ="$(scan_job ssh "$TJ" "$SUDOPW")"; echo "  scan with the JIT sudo password: $sJ"
  [ "$sJ" = completed ] && PASS "[5] scan with a just-in-time sudo password completed" || FAIL "[5] JIT scan: $sJ"
  sW="$(scan_job ssh "$TJ" "$SUDOPW_WRONG")"; echo "  scan with a WRONG JIT password: $sW"
  curlj "${HUB_BASE}/api/v1/discovery/scan-jobs?limit=5" >"$WORK/jobs-wrong.json"
  case "$sW" in failed|completed_with_errors) PASS "[5] a wrong sudo password fails the scan cleanly ($sW)" ;; timeout) FAIL "[5] a wrong sudo password left the scan job running past 150 s (job $LAST_JOB)" ;; *) FAIL "[5] wrong sudo password scan ended $sW" ;; esac
fi
LEAKPW=0
curlj "${HUB_BASE}/api/v1/audit?limit=1000" >"$WORK/audit-final.json"; accounts; cp "$WORK/accounts.json" "$WORK/accounts-final.json"
curlj "${HUB_BASE}/api/v1/discovery/scan-jobs?limit=200" >"$WORK/jobs-final.json"; curlj "${HUB_BASE}/api/v1/targets" >"$WORK/targets-final.json"
curlj "${HUB_BASE}/api/v1/credentials" >"$WORK/creds-final.json"
for pwv in "$SUDOPW" "$SUDOPW_WRONG"; do
  for f in hub.log audit-final.json accounts-final.json pw-detail.json pf-pw.json jobs-final.json jobs-wrong.json targets-final.json creds-final.json; do
    grep -q -F -- "$pwv" "$WORK/$f" 2>/dev/null && { LEAKPW=$((LEAKPW+1)); echo "  LEAK: password in $f"; }
  done
  n="$(grep -r -a -l -F -- "$pwv" "$DATA" 2>/dev/null | wc -l | tr -d ' ')"; [ "$n" -gt 0 ] && { LEAKPW=$((LEAKPW+n)); echo "  LEAK: password in $n hub data file(s)"; }
  printf '%s\n' "$pwv" >"$WORK/pat.txt"
  for vm in 1 2; do
    scp "${SSHO[@]}" -q "$WORK/pat.txt" "kk@$(eval echo \$KK_VM$vm):/tmp/kk-pat" 
    c="$(rs $vm "sudo sh -c 'journalctl --no-pager 2>/dev/null | grep -c -F -f /tmp/kk-pat; grep -r -s -l -F -f /tmp/kk-pat /var/log 2>/dev/null | head -3'; rm -f /tmp/kk-pat" 2>/dev/null | tr '\n' ' ')"
    echo "  VM$vm logs (journal match count; other log files with a match): $c"
    case "$c" in "0 "|"0") : ;; *) LEAKPW=$((LEAKPW+1)) ;; esac
  done
done
echo "  hub data files scanned: $(find "$DATA" -type f | wc -l | tr -d ' '); hub log lines: $(wc -l <"$WORK/hub.log" | tr -d ' ')"
[ "$LEAKPW" = 0 ] && PASS "[5] the sudo password (right and wrong) is in no hub log, audit row, API response, hub data file or VM log" || FAIL "[5] sudo password found in $LEAKPW place(s)"
LEAK=0
for u in kkroot kkboot kkpw kknarrow; do
  L="$(sed -n 2p "$WORK/id_$u")"; B="$(sed -n 3p "$WORK/id_$u")"
  for f in hub.log audit-final.json accounts-final.json jobs-final.json targets-final.json creds-final.json pf-narrow1.json pf-narrow2.json pf-pw.json; do
    grep -q -F -- "$L" "$WORK/$f" 2>/dev/null && { LEAK=$((LEAK+1)); echo "  LEAK: $u line in $f"; }
    grep -q -F -- "$B" "$WORK/$f" 2>/dev/null && { LEAK=$((LEAK+1)); echo "  LEAK: $u body in $f"; }
  done
  n="$(grep -r -a -l -F -- "$L" "$DATA" 2>/dev/null | wc -l | tr -d ' ')"; LEAK=$((LEAK+n))
done
grep -q 'PRIVATE KEY' "$WORK/hub.log" "$WORK/audit-final.json" && LEAK=$((LEAK+1))
[ "$LEAK" = 0 ] && PASS "[5] no private key bytes or PRIVATE KEY marker in logs, audit, responses or the hub data directory" || FAIL "[5] key bytes in $LEAK place(s)"

STEP "result"
[ "$FAILED" -eq 0 ] && echo "ALL PASS" || echo "ONE OR MORE STEPS FAILED"
exit "$FAILED"
