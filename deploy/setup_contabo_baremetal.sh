#!/usr/bin/env bash
# Bare-metal setup for an isolated EU VPS (Ubuntu 22.04/24.04) — ~50 MB footprint, zero Docker.
# Includes a strict 18 GB free-disk guard and installs the pinned official c2patool (SHA-256 checked).
set -euo pipefail

APP_DIR="${1:-/opt/abouit-ai-audit}"

echo "[1/5] Checking free disk space and EU egress country..."
AVAIL_GB=$(df -BG --output=avail / | tail -1 | tr -dc '0-9')
COUNTRY=$(curl -sS --max-time 5 https://ipinfo.io/country || echo "UNKNOWN")
echo "Disk free: ${AVAIL_GB} GB | Egress country: ${COUNTRY}"
if [ "${AVAIL_GB}" -lt 18 ]; then
  echo "ABORT: Less than 18 GB free on /. Free space or use a dedicated worker VPS."
  exit 1
fi

echo "[2/5] Installing OS packages (python3-venv, openssl, ffmpeg, curl, jq)..."
sudo apt-get update -qq
sudo apt-get install -y -qq python3 python3-venv curl ca-certificates openssl ffmpeg tar

echo "[3/5] Installing the pinned official c2patool (x86_64 only, SHA-256 checked)..."
cd "$APP_DIR"
sudo bash deploy/install_c2patool.sh

echo "[4/5] Python venv, unit tests, official C2PA trust lists, trust self-check..."
python3 -m venv .venv
.venv/bin/pip install --quiet --upgrade pip
.venv/bin/pip install --quiet -r requirements.txt
.venv/bin/python -m pytest -q
# Signer + TSA lists land in ${APP_DIR}/config beside the settings file the runner passes to c2patool.
.venv/bin/python audit.py init-trust
bash deploy/trust_selfcheck.sh .venv/bin/python

# The weekly sweep publishes receipts on its own (--publish-http), so it is opt-in: review a dry run first.
if [ "${INSTALL_CRON:-0}" = "1" ]; then
  echo "[5/5] Installing weekly Sunday 04:00 UTC sweep cron (guarded at >=18 GB free)..."
  CRON_LINE="0 4 * * 0 [ \$(df -BG --output=avail / | tail -1 | tr -dc '0-9') -ge 18 ] && cd ${APP_DIR} && set -a && . ${APP_DIR}/.env && set +a && ${APP_DIR}/.venv/bin/python audit.py init-trust && bash deploy/trust_selfcheck.sh ${APP_DIR}/.venv/bin/python && ${APP_DIR}/.venv/bin/python audit.py sweep --providers ${SWEEP_PROVIDERS:-openai,google,bfl,elevenlabs,runway,synthesia,mistral,anthropic,kling,bytedance} --egress ${COUNTRY} --out ${APP_DIR}/receipts --publish-http >> /var/log/abouit-ai-audit.log 2>&1"
  (crontab -l 2>/dev/null | grep -v "abouit-ai-audit" ; echo "$CRON_LINE") | crontab -
else
  echo "[5/5] No cron installed. After a reviewed dry run, re-run with INSTALL_CRON=1 (optional SWEEP_PROVIDERS=openai,google)."
fi

echo "Ready! Copy ${APP_DIR}/.env.example -> ${APP_DIR}/.env with ISOLATED prepaid ABOUIT_AUDIT_* keys + ABOUIT_AUDIT_INGEST_TOKEN."
