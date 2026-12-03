#!/usr/bin/env bash
# W44-16 lab step 3 and 4: one LUKS2 volume, one plain volume, unencrypted swap,
# two PostgreSQL clusters (one per volume) and MariaDB with file_key_management.
# Run as root on the lab VM. Idempotent: every step checks before it acts.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$HERE/host-encryption-common.sh"
need_root

mkdir -p "$KK/bin" "$KK/hub" "$KK/enc" "$KK/plain" "$KK_SECRETS"
chmod 755 "$KK"; chmod 700 "$KK_SECRETS"

# Passphrase: random, root-only, never printed. Teardown shreds it.
[ -s "$KK_SECRETS/luks.pass" ] || { head -c 48 /dev/urandom | base64 -w0 > "$KK_SECRETS/luks.pass"; chmod 600 "$KK_SECRETS/luks.pass"; }

# Record whether the VM already had swap, before the lab adds its own.
[ -e "$KK/pre-swap.txt" ] || { swapon --show > "$KK/pre-swap.txt"; log "pre-run swap recorded ($(wc -l < "$KK/pre-swap.txt") lines)"; }

# --- LUKS2 volume ---
[ -e "$KK/enc.img" ] || { truncate -s 256M "$KK/enc.img"; }
ENC_LOOP=$(losetup -j "$KK/enc.img" | cut -d: -f1 | head -1)
[ -n "$ENC_LOOP" ] || ENC_LOOP=$(losetup -f --show "$KK/enc.img")
if ! cryptsetup isLuks "$ENC_LOOP" 2>/dev/null; then
  cryptsetup luksFormat --batch-mode --type luks2 --pbkdf argon2id --pbkdf-memory 262144 --pbkdf-force-iterations 4 --pbkdf-parallel 4 \
    --key-file "$KK_SECRETS/luks.pass" "$ENC_LOOP"
  log "luksFormat done"
fi
# A benchmarked luksFormat lowers the memory cost to fit the VM (211 MiB seen on 3 GB), so
# the cost is pinned: exactly 256 MiB, 4 iterations, 4 lanes.
if ! cryptsetup luksDump "$ENC_LOOP" | grep -q 'Memory:[[:space:]]*262144'; then
  cryptsetup luksConvertKey --batch-mode --pbkdf argon2id --pbkdf-memory 262144 --pbkdf-force-iterations 4 --pbkdf-parallel 4 \
    --key-file "$KK_SECRETS/luks.pass" "$ENC_LOOP"
  log "keyslot cost pinned to 256 MiB"
fi
[ -e "/dev/mapper/$KK_ENC_MAPPER" ] || cryptsetup open --key-file "$KK_SECRETS/luks.pass" "$ENC_LOOP" "$KK_ENC_MAPPER"
blkid "/dev/mapper/$KK_ENC_MAPPER" >/dev/null 2>&1 || mkfs.ext4 -q -L kkw44enc "/dev/mapper/$KK_ENC_MAPPER"
mountpoint -q "$KK/enc" || mount "/dev/mapper/$KK_ENC_MAPPER" "$KK/enc"

# --- plain volume ---
[ -e "$KK/plain.img" ] || truncate -s 256M "$KK/plain.img"
PLAIN_LOOP=$(losetup -j "$KK/plain.img" | cut -d: -f1 | head -1)
[ -n "$PLAIN_LOOP" ] || PLAIN_LOOP=$(losetup -f --show "$KK/plain.img")
blkid "$PLAIN_LOOP" >/dev/null 2>&1 || mkfs.ext4 -q -L kkw44plain "$PLAIN_LOOP"
mountpoint -q "$KK/plain" || mount "$PLAIN_LOOP" "$KK/plain"

# --- swap: unencrypted file on the root file system ---
if ! swapon --show=NAME --noheadings | grep -qx "$KK/swapfile"; then
  [ -e "$KK/swapfile" ] || { dd if=/dev/zero of="$KK/swapfile" bs=1M count=128 status=none; chmod 600 "$KK/swapfile"; mkswap -q "$KK/swapfile"; }
  swapon "$KK/swapfile"
fi

# --- packages ---
export DEBIAN_FRONTEND=noninteractive
dpkg -s postgresql >/dev/null 2>&1 && dpkg -s mariadb-server >/dev/null 2>&1 || { apt-get update -qq; apt-get install -y -qq postgresql mariadb-server >/dev/null; }
systemctl stop mariadb || true

# --- PostgreSQL: one cluster per volume, ports away from the defaults ---
PGV=$(ls /usr/lib/postgresql | sort -V | tail -1)
# The package's default "main" cluster lives on the root file system; the lab owns it, so drop it.
pg_lsclusters --no-header | awk '$2=="main"{print $1}' | while read -r v; do pg_dropcluster --stop "$v" main || true; done
for pair in "kkw44enc:$KK/enc/pg:$KK_PG_ENC_PORT" "kkw44plain:$KK/plain/pg:$KK_PG_PLAIN_PORT"; do
  IFS=: read -r name dir port <<<"$pair"
  pg_lsclusters --no-header | awk '{print $2}' | grep -qx "$name" || pg_createcluster "$PGV" "$name" -d "$dir" -p "$port" --start
  pg_ctlcluster "$PGV" "$name" status >/dev/null 2>&1 || pg_ctlcluster "$PGV" "$name" start
done

# --- MariaDB: data on the plain volume, key file beside the config on the same host ---
install -d -m 0755 -o root -g root /etc/mysql/kkw44-keys
if [ ! -s /etc/mysql/kkw44-keys/keyfile ]; then
  printf '1;%s\n' "$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')" > /etc/mysql/kkw44-keys/keyfile
fi
chown mysql:mysql /etc/mysql/kkw44-keys/keyfile; chmod 0600 /etc/mysql/kkw44-keys/keyfile
cat > /etc/mysql/mariadb.conf.d/99-kkw44.cnf <<CNF
[mysqld]
datadir = $KK/plain/mysql
port = $KK_MARIA_PORT
bind-address = 127.0.0.1
plugin_load_add = file_key_management
file_key_management_filename = /etc/mysql/kkw44-keys/keyfile
innodb_encrypt_tables = ON
innodb_encrypt_log = ON
innodb_buffer_pool_size = 64M
CNF
if [ ! -d "$KK/plain/mysql/mysql" ]; then
  install -d -o mysql -g mysql -m 0750 "$KK/plain/mysql"
  mysql_install_db --user=mysql --datadir="$KK/plain/mysql" --auth-root-authentication-method=socket >/dev/null
fi
# AppArmor, when the mariadb profile is enforced, must be told about the new datadir.
if [ -f /etc/apparmor.d/usr.sbin.mariadbd ] || [ -f /etc/apparmor.d/usr.sbin.mysqld ]; then
  for f in /etc/apparmor.d/local/usr.sbin.mariadbd /etc/apparmor.d/local/usr.sbin.mysqld; do
    [ -d "$(dirname "$f")" ] && printf '%s/plain/mysql/ r,\n%s/plain/mysql/** rwk,\n' "$KK" "$KK" > "$f"
  done
  systemctl reload apparmor 2>/dev/null || true
fi
systemctl start mariadb
log "volumes, swap, postgres and mariadb ready"
