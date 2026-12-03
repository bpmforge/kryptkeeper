#!/usr/bin/env bash
# W44-16 (1.6.1 re-run): agentless SSH discovery of the lab VM itself. Creates the
# unprivileged account kkw44ssh (no sudo) with a throwaway key under $KK/secrets/ssh,
# stores it as an ssh_key credential, creates a managed target for the VM's own address
# and starts an ssh scan. Needs the hub from host-encryption-hub.sh. Run as root on the
# lab VM:  KK_VM_IP=<address> host-encryption-ssh-target.sh. Teardown removes the account.
set -euo pipefail
KK=/srv/kkw44; BASE=http://127.0.0.1:58443; IP=${KK_VM_IP:?address of this VM}
id kkw44ssh >/dev/null 2>&1 || useradd -m -s /bin/bash kkw44ssh
mkdir -p $KK/secrets/ssh; [ -e $KK/secrets/ssh/k ] || ssh-keygen -q -t ed25519 -N '' -f $KK/secrets/ssh/k
install -d -m700 -o kkw44ssh -g kkw44ssh /home/kkw44ssh/.ssh
install -m600 -o kkw44ssh -g kkw44ssh $KK/secrets/ssh/k.pub /home/kkw44ssh/.ssh/authorized_keys
python3 - <<PY
import json,urllib.request
KK="$KK";BASE="$BASE";IP="$IP"
tok=open(KK+"/secrets/api-token").read().strip()
def call(m,p,b=None):
    r=urllib.request.Request(BASE+p,method=m,data=json.dumps(b).encode() if b is not None else None,headers={"Authorization":"Bearer "+tok,"Content-Type":"application/json"})
    try: return json.load(urllib.request.urlopen(r))
    except urllib.error.HTTPError as e: return {"err":e.code,"body":e.read().decode()[:300]}
hk=open("/etc/ssh/ssh_host_ed25519_key.pub").read().split()[:2]
c=call("POST","/api/v1/credentials",{"name":"kkw44-ssh","credential_type":"ssh_key","payload":{"private_key_pem":open(KK+"/secrets/ssh/k").read(),"host_public_key":" ".join(hk),"user":"kkw44ssh","port":22}})
print("cred",{k:v for k,v in (c.get("data") or c).items() if k in("id","err","body","name")})
cid=c["data"]["id"]
t=call("POST","/api/v1/targets",{"name":"kkw44-ssh","host":IP,"discovery_mode":"network","install_mode":"ssh","renewal_method":"acme","credential_ref":cid,"ssh_host_key":" ".join(hk)})
print("target",{k:v for k,v in (t.get("data") or t).items() if k in("id","err","body","name","tenant")})
tid=t["data"]["id"]
open(KK+"/out/target-id","w").write(tid)
s=call("POST","/api/v1/discovery/scans",{"scan_type":"ssh","target":tid})
print("scan",json.dumps(s)[:300])
PY
