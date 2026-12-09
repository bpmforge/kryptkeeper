#!/bin/sh
# Fresh host keys per container, then sshd in the foreground.
set -e
rm -f /etc/ssh/ssh_host_*_key /etc/ssh/ssh_host_*_key.pub
ssh-keygen -A >/dev/null
# OpenSSH 9.8 and later (Rocky 9.7+) penalise a source address after failed
# logins. The harness makes deliberate refused logins (the old key, the old
# password) from one address, so the fixture turns the penalty off where the
# option exists. Debian 12 (9.2) does not know it.
if /usr/sbin/sshd -T 2>/dev/null | grep -qi '^persourcepenalties '; then
  echo 'PerSourcePenalties no' > /etc/ssh/sshd_config.d/01-kk-penalty.conf
fi
exec /usr/sbin/sshd -D -e
