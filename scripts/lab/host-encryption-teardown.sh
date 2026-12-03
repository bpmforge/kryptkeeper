#!/usr/bin/env bash
# W44-16 teardown: remove everything the host encryption lab created and leave the
# VM as found. Only kkw44-named things are touched; other containers, images and
# services are never stopped, removed or pruned. Packages: the postgresql and
# mariadb packages are purged; libraries pulled in as dependencies are left.
# Re-runnable: every step tolerates a missing target. Run as root on the lab VM.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$HERE/host-encryption-common.sh"
need_root
step() { log "$*"; }

step "agent and hub"
systemctl disable --now kkw44-agent kkw44-hub 2>/dev/null
rm -f /etc/systemd/system/kkw44-agent.service /etc/systemd/system/kkw44-hub.service
rm -f /etc/sudoers.d/kkw44-storage /etc/sudoers.d/kkw44-ss
# Only remove the agent binary when it is the lab's own build.
[ ! -e "$KK_AGENT_BIN" ] || ! cmp -s "$KK_AGENT_BIN" "$KK/bin/kryptkeeper-agent" || rm -f "$KK_AGENT_BIN"
id "$KK_AGENT_USER" >/dev/null 2>&1 && userdel "$KK_AGENT_USER"
# The agentless SSH step (host-encryption-ssh-target.sh) creates this account and its home.
id kkw44ssh >/dev/null 2>&1 && userdel -r kkw44ssh 2>/dev/null
systemctl daemon-reload

step "k3s"
[ -x /usr/local/bin/k3s-uninstall.sh ] && /usr/local/bin/k3s-uninstall.sh >/dev/null 2>&1

step "openbao container, CA trust, hosts line, image"
bash "$HERE/host-encryption-bao.sh" remove 2>/dev/null
# 2.7.3 was pulled first and found to have dropped the file storage backend; 2.6.6 is the lab version.
for v in 2.6.6 2.7.3; do docker rmi "quay.io/openbao/openbao:$v" >/dev/null 2>&1; done

step "databases"
systemctl disable --now mariadb 2>/dev/null
for c in kkw44enc kkw44plain; do pg_dropcluster --stop 16 "$c" 2>/dev/null; done
rm -f /etc/mysql/mariadb.conf.d/99-kkw44.cnf
rm -rf /etc/mysql/kkw44-keys /etc/apparmor.d/local/usr.sbin.mariadbd.kkw44
export DEBIAN_FRONTEND=noninteractive
pk=$(dpkg-query -W -f='${binary:Package}\n' 'postgresql*' 'mariadb*' 2>/dev/null | sort -u)
[ -z "$pk" ] || apt-get purge -y -qq $pk >/dev/null 2>&1

# The package scripts leave their service accounts and data directories behind.
for u in postgres mysql _galera; do id "$u" >/dev/null 2>&1 && userdel "$u" 2>/dev/null; done
rm -rf /var/lib/postgresql /var/lib/mysql /var/log/postgresql
rm -rf /etc/rancher  # only k3s created it on this VM (its uninstall leaves node/password)

step "swap and volumes"
swapoff "$KK/swapfile" 2>/dev/null
mountpoint -q "$KK/enc" && umount "$KK/enc"
mountpoint -q "$KK/plain" && umount "$KK/plain"
[ -e "/dev/mapper/$KK_ENC_MAPPER" ] && cryptsetup close "$KK_ENC_MAPPER"
for img in enc plain; do
  for l in $(losetup -j "$KK/$img.img" 2>/dev/null | cut -d: -f1); do losetup -d "$l"; done
done

step "files (secrets are shredded first)"
[ ! -d "$KK_SECRETS" ] || find "$KK_SECRETS" -type f -exec shred -u {} + 2>/dev/null
rm -rf "$KK"
log "teardown done"
