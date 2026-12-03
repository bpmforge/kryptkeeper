#!/usr/bin/env bash
# W44-16 lab step 7: single-node k3s with --secrets-encryption, then identity first.
#   host-encryption-k8s.sh install     install k3s (pinned) and wait until it is ready
#   host-encryption-k8s.sh identity    switch to identity first with `k3s secrets-encrypt disable`
#   host-encryption-k8s.sh remove      run k3s's own uninstall script
# Run as root on the lab VM. The install script is a third-party download run as
# root on a VM we own; its URL and the k3s version are recorded in the results doc.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$HERE/host-encryption-common.sh"
need_root
K3S_VERSION="${K3S_VERSION:-v1.37.2+k3s1}"
CFG=/var/lib/rancher/k3s/server/cred/encryption-config.json

case "${1:-}" in
  install)
    if ! command -v k3s >/dev/null; then
      # traefik and servicelb are off so the VM's host ports (80, 443) stay free; the
      # encryption settings are k3s's own defaults.
      curl -sfL https://get.k3s.io | INSTALL_K3S_VERSION="$K3S_VERSION" sh -s - --secrets-encryption \
        --disable traefik --disable servicelb --disable metrics-server
    fi
    for _ in $(seq 1 90); do k3s kubectl get nodes 2>/dev/null | grep -q ' Ready' && break; sleep 2; done
    k3s kubectl get nodes
    k3s secrets-encrypt status || true
    stat -c '%a %U:%G %n' "$CFG" /var/lib/rancher/k3s/server/cred
    # The keys are never printed: only the provider order and the key count.
    python3 - "$CFG" <<'PY'
import json,sys
c=json.load(open(sys.argv[1]))
for r in c["resources"]:
    print(r["resources"], [ (list(p)[0], len(p[list(p)[0]].get("keys",[])) if isinstance(p[list(p)[0]],dict) else 0) for p in r["providers"]])
PY
    ;;
  identity)
    # https://docs.k3s.io/cli/secrets-encrypt : "disable" writes identity first, aescbc second; restart applies it.
    k3s secrets-encrypt disable
    systemctl restart k3s
    for _ in $(seq 1 90); do k3s kubectl get nodes 2>/dev/null | grep -q ' Ready' && break; sleep 2; done
    k3s secrets-encrypt status || true
    python3 - "$CFG" <<'PY'
import json,sys
c=json.load(open(sys.argv[1]))
for r in c["resources"]:
    print(r["resources"], [ (list(p)[0], len(p[list(p)[0]].get("keys",[])) if isinstance(p[list(p)[0]],dict) else 0) for p in r["providers"]])
PY
    ;;
  remove)
    [ -x /usr/local/bin/k3s-uninstall.sh ] && /usr/local/bin/k3s-uninstall.sh || log "k3s not installed"
    ;;
  *) echo "usage: $0 install|identity|remove" >&2; exit 2 ;;
esac
