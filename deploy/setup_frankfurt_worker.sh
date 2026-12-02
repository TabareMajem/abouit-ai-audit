#!/usr/bin/env bash
# Setup script for a dedicated $6/mo Frankfurt (DE) EU-egress audit worker VPS (Ubuntu 24.04).
# Keeps audit keys, Docker images, and raw media binaries completely isolated from abouit.online production.
set -euo pipefail

APP_DIR="/opt/abouit-ai-audit"
IMAGE_NAME="abouit-ai-audit:latest"

echo "[1/4] Checking Docker installation..."
if ! command -v docker >/dev/null 2>&1; then
  curl -fsSL https://get.docker.com | sh
fi

echo "[2/4] Verifying EU egress IP location..."
curl -sS https://ipinfo.io/country || true
echo ""

echo "[3/4] Building abouit-ai-audit Docker image (pulls official C2PA Conformance Trust List)..."
cd "$APP_DIR"
docker build --platform linux/amd64 --no-cache -t "$IMAGE_NAME" .

if [ "${INSTALL_CRON:-0}" = "1" ]; then
  echo "[4/4] Installing weekly Sunday 04:00 UTC sweep cron job (with disk guard >5 GB free)..."
  CRON_CMD='0 4 * * 0 [ $(df -BG --output=avail / | tail -1 | tr -dc 0-9) -ge 5 ] && docker run --rm --platform linux/amd64 --env-file /opt/abouit-ai-audit/.env -v /opt/abouit-ai-audit/receipts:/app/receipts --entrypoint bash abouit-ai-audit:latest -c "python audit.py init-trust && bash deploy/trust_selfcheck.sh python && python audit.py sweep --providers openai,google,bfl,elevenlabs,runway,synthesia,mistral,anthropic,kling,bytedance --egress DE --out /app/receipts --publish-http" >> /var/log/abouit-ai-audit.log 2>&1'
  (crontab -l 2>/dev/null | grep -v "abouit-ai-audit:latest" ; echo "$CRON_CMD") | crontab -
else
  echo "[4/4] No cron installed (it publishes on its own). After a reviewed dry run, re-run with INSTALL_CRON=1."
fi

echo "Done. Populate /opt/abouit-ai-audit/.env with ISOLATED prepaid ABOUIT_AUDIT_* keys before first sweep."
