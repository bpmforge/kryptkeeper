#!/usr/bin/env bash
# W44-16 lab step 2 and 5: run a hub (SQLite in /srv/kkw44/hub, loopback only)
# and the agent as the dedicated kkw44agent user.
#   host-encryption-hub.sh hub              start the hub, write the API token to the secrets dir
#   host-encryption-hub.sh agent plain      agent without the opt-in
#   host-encryption-hub.sh agent optin      agent with KRYPTKEEPER_STORAGE_POSTURE=true and the sudoers line
# Run as root on the lab VM. Binaries must already be in /srv/kkw44/bin.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$HERE/host-encryption-common.sh"
need_root
BASE="http://127.0.0.1:$KK_HUB_PORT"

hub() {
  [ -e "$KK/bin/kryptkeeper" ] || { echo "hub binary missing in $KK/bin" >&2; exit 1; }
  ss -ltn | awk '{print $4}' | grep -q ":$KK_HUB_PORT\$" && ! systemctl is-active --quiet kkw44-hub && { echo "port $KK_HUB_PORT busy" >&2; exit 1; }
  for f in api-token cred-pass keystore-pass enroll-secret; do
    [ -s "$KK_SECRETS/$f" ] || { openssl rand -hex 24 > "$KK_SECRETS/$f"; chmod 600 "$KK_SECRETS/$f"; }
  done
  cat > "$KK/hub/hub.env" <<ENV
APP_BOOTSTRAP_TOKEN=$(cat "$KK_SECRETS/api-token")
AUTH_MODE=bootstrap
APP_CERTIFICATE_PROVIDER=ca
APP_DISCOVERY_PROVIDER=db
APP_NOTIFICATION_PROVIDER=file
KRYPTKEEPER_TLS_DISABLE=true
APP_CREDENTIAL_STORE_PASSPHRASE=$(cat "$KK_SECRETS/cred-pass")
KRYPTKEEPER_KEYSTORE_PASSPHRASE=$(cat "$KK_SECRETS/keystore-pass")
KRYPTKEEPER_DATA_DIR=$KK/hub
APP_CA_FILE=$KK/hub/cas.json
APP_TEMPLATE_FILE=$KK/hub/templates.json
APP_CERTIFICATE_FILE=$KK/hub/certificates.json
APP_AUDIT_FILE=$KK/hub/audit.json
APP_CERTS_SUMMARY_FILE=$KK/hub/certs_summary.json
KRYPTKEEPER_BOOTSTRAP_CREATE_ROOT=true
KRYPTKEEPER_CA_NAME=kkw44 lab root
APP_BIND_ADDR=127.0.0.1
PORT=$KK_HUB_PORT
KRYPTKEEPER_AGENT_ENROLLMENT_SECRETS=$(cat "$KK_SECRETS/enroll-secret")
KRYPTKEEPER_BASE_URL=$BASE
KRYPTKEEPER_CRYPTO_SOURCE_ENDPOINT_ALLOW=$KK_BAO_NAME:$KK_BAO_PORT
ENV
  chmod 600 "$KK/hub/hub.env"
  cat > /etc/systemd/system/kkw44-hub.service <<UNIT
[Unit]
Description=kkw44 lab hub
After=network.target
[Service]
EnvironmentFile=$KK/hub/hub.env
WorkingDirectory=$KK/hub
ExecStart=$KK/bin/kryptkeeper
Restart=no
[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload
  systemctl restart kkw44-hub
  for _ in $(seq 1 60); do curl -fs "$BASE/healthz" >/dev/null 2>&1 && break; sleep 1; done
  curl -fs "$BASE/healthz" >/dev/null && log "hub answers on $BASE"
}

agent() {
  mode="$1"
  id "$KK_AGENT_USER" >/dev/null 2>&1 || useradd --system --shell /usr/sbin/nologin --home-dir /nonexistent "$KK_AGENT_USER"
  # The sudoers rule names this exact path; refuse to replace anything that is not ours.
  if [ -e "$KK_AGENT_BIN" ] && ! cmp -s "$KK_AGENT_BIN" "$KK/bin/kryptkeeper-agent"; then
    echo "STOP: $KK_AGENT_BIN exists and differs from the lab build" >&2; exit 1
  fi
  [ -e "$KK_AGENT_BIN" ] || install -m 0755 -o root -g root "$KK/bin/kryptkeeper-agent" "$KK_AGENT_BIN"
  if [ ! -s "$KK_SECRETS/agent.env" ]; then
    resp=$(curl -fsS -X POST "$BASE/api/v1/agent/register" -H 'Content-Type: application/json' \
      -d "{\"name\":\"kkw44-agent\",\"type\":\"linux\",\"enrollment_secret\":\"$(cat "$KK_SECRETS/enroll-secret")\"}")
    id=$(printf '%s' "$resp" | grep -o '"agent_id":"[^"]*"' | cut -d'"' -f4)
    tok=$(printf '%s' "$resp" | grep -o '"token":"[^"]*"' | cut -d'"' -f4)
    [ -n "$id" ] && [ -n "$tok" ] || { echo "registration failed" >&2; exit 1; }
    printf 'KRYPTKEEPER_AGENT_ID=%s\nKRYPTKEEPER_AGENT_TOKEN=%s\n' "$id" "$tok" > "$KK_SECRETS/agent.env"
    chmod 640 "$KK_SECRETS/agent.env"; chgrp "$KK_AGENT_USER" "$KK_SECRETS/agent.env"
  fi
  # The agent user must reach agent.env under the root-only secrets dir.
  chmod 710 "$KK_SECRETS"; chgrp "$KK_AGENT_USER" "$KK_SECRETS"
  opt=false; case "$mode" in optin|optin-ss|root) opt=true ;; esac
  runas="$KK_AGENT_USER"; [ "$mode" = root ] && runas=root
  # optin-ss adds the discovery rule from --generate-sudoers (it allows `ss -ltnp` as root). Without it an
  # unprivileged agent sees only its own listeners, so it cannot tell which process serves a database.
  priv=none
  if [ "$mode" = optin-ss ]; then
    # The shipped discovery rule (--generate-sudoers); it names the account kryptkeeper-agent.
    "$KK_AGENT_BIN" --generate-sudoers | sed "s/^kryptkeeper-agent /$KK_AGENT_USER /" > /etc/sudoers.d/kkw44-ss
    chmod 0440 /etc/sudoers.d/kkw44-ss; visudo -cf /etc/sudoers.d/kkw44-ss; priv=nopasswd
  else
    rm -f /etc/sudoers.d/kkw44-ss
  fi
  if [ "$opt" = true ]; then
    "$KK_AGENT_BIN" --generate-storage-sudoers --user="$KK_AGENT_USER" > /etc/sudoers.d/kkw44-storage
    chmod 0440 /etc/sudoers.d/kkw44-storage
    visudo -cf /etc/sudoers.d/kkw44-storage
  else
    rm -f /etc/sudoers.d/kkw44-storage
  fi
  cat > /etc/systemd/system/kkw44-agent.service <<UNIT
[Unit]
Description=kkw44 lab agent
After=kkw44-hub.service
[Service]
User=$runas
EnvironmentFile=$KK_SECRETS/agent.env
Environment=KRYPTKEEPER_HUB_URL=$BASE
Environment=KRYPTKEEPER_AGENT_NAME=kkw44-agent
Environment=KRYPTKEEPER_POLL_INTERVAL=20
Environment=KRYPTKEEPER_STORAGE_POSTURE=$opt
Environment=KRYPTKEEPER_PRIVILEGE_MODE=$priv
Environment=KRYPTKEEPER_AGENT_CREDENTIALS_FILE=/nonexistent/none
Environment=KRYPTKEEPER_OPS_ADDR=127.0.0.1:58099
NoNewPrivileges=false
ExecStart=$KK_AGENT_BIN
Restart=no
UNIT
  systemctl daemon-reload
  systemctl restart kkw44-agent
  log "agent started, opt-in=$opt"
}

case "${1:-}" in
  hub) hub ;;
  agent) agent "${2:?plain|optin|optin-ss|root}" ;;
  *) echo "usage: $0 hub | agent plain|optin|optin-ss|root" >&2; exit 2 ;;
esac
