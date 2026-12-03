#!/usr/bin/env bash
# W44-16 lab step 6: search the hub's database, the hub and agent logs and every
# saved API answer for secret values the lab created or the hosts hold: LUKS header
# salts and digests, the LUKS passphrase, the MariaDB key, the k3s encryption key,
# the OpenBao secret values, unseal key and tokens. Each is looked for as the exact
# string, in base64 and hex, and (for base64 values) as the decoded bytes.
# Values are never printed, only labels and hit counts. The LUKS header dump is kept
# in a root-only temp file and deleted on exit. Run as root on the lab VM.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$HERE/host-encryption-common.sh"
need_root
umask 077
DUMP="$KK_SECRETS/luks-meta.json"
trap 'rm -f "$DUMP" "$KK_SECRETS/leak-targets"' EXIT
LOOP=$(losetup -j "$KK/enc.img" | cut -d: -f1 | head -1)
cryptsetup luksDump --dump-json-metadata "$LOOP" > "$DUMP"
journalctl -u kkw44-hub --no-pager > "$KK/out/hub-journal.log"
journalctl -u kkw44-agent --no-pager > "$KK/out/agent-journal.log"
journalctl -t sudo --no-pager | grep kkw44agent > "$KK/out/sudo-journal.log" || true
chmod 600 "$KK/out/"*-journal.log

python3 - "$DUMP" "$KK" "$KK_SECRETS" <<'PY'
import base64, binascii, glob, json, os, sys

dump, kk, sec = sys.argv[1:4]
needles = []   # (label, bytes)

def add(label, s):
    if isinstance(s, str):
        s = s.encode()
    if len(s) < 8:
        return
    needles.append((label + " exact", s))
    needles.append((label + " base64", base64.b64encode(s)))
    needles.append((label + " hex", binascii.hexlify(s)))

def add_b64(label, s):
    add(label, s)
    try:
        raw = base64.b64decode(s, validate=True)
    except Exception:
        return
    if len(raw) >= 8:
        needles.append((label + " decoded", raw))
        needles.append((label + " decoded-hex", binascii.hexlify(raw)))

# LUKS: every salt and digest in the JSON metadata.
n = 0
def walk(o, path=""):
    global n
    if isinstance(o, dict):
        for k, v in o.items():
            if k in ("salt", "digest") and isinstance(v, str):
                n += 1
                add_b64(f"luks {path}/{k}", v)
            else:
                walk(v, f"{path}/{k}")
    elif isinstance(o, list):
        for i, v in enumerate(o):
            walk(v, f"{path}[{i}]")
walk(json.load(open(dump)))

def read(p):
    return open(p).read().strip()

add("luks passphrase", read(f"{sec}/luks.pass"))
# MariaDB: the key file line "1;<hex>" and the hex alone.
line = read("/etc/mysql/kkw44-keys/keyfile")
add("mariadb keyfile line", line)
add("mariadb key hex", line.split(";", 1)[1])
# k3s: every aescbc key secret in the encryption config.
cfg = json.load(open("/var/lib/rancher/k3s/server/cred/encryption-config.json"))
for r in cfg["resources"]:
    for p in r["providers"]:
        for kind, body in p.items():
            for k in (body or {}).get("keys", []):
                add_b64("k3s key", k["secret"])
# OpenBao values and tokens.
for i, v in enumerate(read(f"{sec}/bao-values").splitlines()):
    add(f"openbao secret value {i+1}", v)
add_b64("openbao unseal key", read(f"{sec}/bao-unseal"))
add("openbao root token", read(f"{sec}/bao-root"))
add("openbao posture token", read(f"{sec}/bao-posture-token"))
init = json.load(open(f"{sec}/bao-init.json"))
add("openbao unseal key hex", init["unseal_keys_hex"][0])
# Hub credentials: agent token and enrolment secret.
for l in read(f"{sec}/agent.env").splitlines():
    if l.startswith("KRYPTKEEPER_AGENT_TOKEN="):
        add("agent token", l.split("=", 1)[1])
add("enrollment secret", read(f"{sec}/enroll-secret"))
add("hub api token", read(f"{sec}/api-token"))

# Targets: the hub's data directory (not its env file), logs and saved API JSON.
targets = [p for p in glob.glob(f"{kk}/hub/**", recursive=True) if os.path.isfile(p) and not p.endswith("hub.env")]
targets += [p for p in glob.glob(f"{kk}/out/**", recursive=True) if os.path.isfile(p)]
# Positive control: a copy of one needle in a scratch file must be found, or the
# search itself is broken.
ctl = f"{sec}/leak-control"
open(ctl, "wb").write(b"prefix " + needles[0][1] + b" suffix")
targets.append(ctl)
sizes = {t: os.path.getsize(t) for t in targets}
print(f"needles: {len(needles)} forms from {len(set(l.rsplit(' ',1)[0] for l,_ in needles))} values ({n} luks salt/digest strings)")
print(f"targets: {len(targets)} files, {sum(sizes.values())/1048576:.1f} MiB")
hits = {}
for t in targets:
    data = open(t, "rb").read()
    for label, nd in needles:
        c = data.count(nd)
        if c:
            hits.setdefault(os.path.basename(t) if t != ctl else "CONTROL", []).append((label, c))
os.remove(ctl)
ctl_hit = "CONTROL" in hits
print("positive control found:", ctl_hit)
real = {k: v for k, v in hits.items() if k != "CONTROL"}
if real:
    print("HITS:")
    for k, v in real.items():
        for label, c in v:
            print(f"  {k}: {label} x{c}")
    sys.exit(1)
print("hits: 0")
sys.exit(0 if ctl_hit else 2)
PY
