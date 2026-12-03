#!/usr/bin/env bash
# Shared settings for the W44-16 host encryption lab scripts. Sourced on the
# lab VM as root. Everything the lab creates is named kkw44 so teardown can
# remove it without touching the VM's other containers or services.
KK=/srv/kkw44
KK_ENC_MAPPER=kkw44-enc
KK_PG_ENC_PORT=55432
KK_PG_PLAIN_PORT=55433
KK_MARIA_PORT=53306
KK_HUB_PORT=58443
KK_BAO_PORT=8200  # the container port; no host port is published
KK_BAO_NAME=kkw44-bao
KK_AGENT_USER=kkw44agent
KK_AGENT_BIN=/usr/local/bin/kryptkeeper-agent
KK_SECRETS=$KK/secrets
log() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }
need_root() { [ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }; }
