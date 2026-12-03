#!/usr/bin/env bash
# W45-15: turns a fresh Ubuntu 24.04 or Rocky 9 cloud-image VM into the same
# hardened host the container harness builds (Dockerfile.host), but with the
# distribution's real systemd, real nginx unit and real sudo. Run as root with
# the run's public keys in $1 (kkroot.pub, kkboot.pub, kkpw.pub, kknarrow.pub)
# and the sudo password for kkpw in $2. Nothing here is committed with secrets.
set -eu
KEYS=$1; PW="$(cat "$2")"
if command -v apt-get >/dev/null; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq && apt-get install -y -qq nginx openssl acl iproute2 procps >/dev/null
  WEBUSER=www-data
else
  dnf install -y -q nginx openssl acl iproute procps-ng policycoreutils >/dev/null
  WEBUSER=nginx
fi
# Re-runs start from a clean slate: drop what an earlier plan application created.
for u in $(getent passwd | cut -d: -f1 | grep -E "^kk-web" || true); do userdel -r "$u" 2>/dev/null || true; done
rm -f /etc/sudoers.d/kryptkeeper-* /usr/local/sbin/kryptkeeper-helper
for u in kkroot kkboot kkpw; do
  id "$u" >/dev/null 2>&1 || useradd -m -s /bin/bash "$u"
  usermod -p '*' "$u"
  install -d -o "$u" -g "$u" -m 700 "/home/$u/.ssh"
  install -o "$u" -g "$u" -m 600 "$KEYS/$u.pub" "/home/$u/.ssh/authorized_keys"
done
echo "kkpw:$PW" | chpasswd
for u in kkroot kkboot; do
  printf '%s ALL=(ALL) NOPASSWD: ALL\nDefaults:%s !requiretty\n' "$u" "$u" > "/etc/sudoers.d/10-$u"
done
# kkpw: a password-mode sudo account (no NOPASSWD), as a real site would grant it.
printf 'kkpw ALL=(ALL) ALL\nDefaults:kkpw !requiretty\nDefaults:kkpw !lecture\n' > /etc/sudoers.d/10-kkpw
# The operator account used to drive this setup keeps working under requiretty.
printf 'Defaults:kk !requiretty\n' > /etc/sudoers.d/05-kk
printf 'Defaults requiretty\n' > /etc/sudoers.d/00-hardening
chmod 0440 /etc/sudoers.d/*
for f in /etc/sudoers.d/*; do visudo -cf "$f" >/dev/null; done
printf 'PermitRootLogin no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n' > /etc/ssh/sshd_config.d/10-kk-hardening.conf
install -d /etc/nginx/ssl
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
  -keyout /etc/nginx/ssl/web.key -out /etc/nginx/ssl/web.crt -subj "/CN=placeholder.kk-acct.local" 2>/dev/null
chown root:root /etc/nginx/ssl/web.key /etc/nginx/ssl/web.crt
chmod 600 /etc/nginx/ssl/web.key; chmod 644 /etc/nginx/ssl/web.crt
cat > /etc/nginx/nginx.conf <<NG
user $WEBUSER;
worker_processes 1;
pid /run/nginx.pid;
events { worker_connections 64; }
http {
  server {
    listen 443 ssl;
    ssl_certificate /etc/nginx/ssl/web.crt;
    ssl_certificate_key /etc/nginx/ssl/web.key;
    location / { return 200 "ok\n"; }
  }
}
NG
command -v restorecon >/dev/null && restorecon -R /etc/nginx || true
if command -v firewall-cmd >/dev/null && systemctl is-active -q firewalld; then
  firewall-cmd -q --permanent --add-port=443/tcp && firewall-cmd -q --reload
fi
systemctl enable nginx >/dev/null 2>&1; systemctl restart nginx
systemctl reload sshd 2>/dev/null || systemctl reload ssh
echo "setup ok: $(. /etc/os-release; echo $PRETTY_NAME) selinux=$(getenforce 2>/dev/null || echo none) nginx=$(systemctl is-active nginx)"
