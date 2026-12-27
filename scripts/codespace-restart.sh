#!/usr/bin/env bash
# Update to the latest code and restart Apkris on port 8000.
#   bash scripts/codespace-restart.sh
set -uo pipefail
cd "$(dirname "$0")/.."
mkdir -p .logs

echo "[1/4] Pulling the latest code ..."
git pull --ff-only || { echo "git pull failed - fix the message above first."; exit 1; }

echo "[2/4] Installing packages and building the web UI ..."
pip install -q -r requirements.txt > .logs/pip.log 2>&1 || echo "  (pip reported a problem, see .logs/pip.log)"
npm ci --prefix FrontendUI > .logs/npm.log 2>&1 || true
npm run build --prefix FrontendUI > .logs/build.log 2>&1 || { echo "Build failed, see .logs/build.log"; exit 1; }

# PDF reports need a TrueType Chinese font (older Codespaces were set up without one).
if ! fc-list 2>/dev/null | grep -qi "wqy"; then
  echo "Installing the Chinese font for PDF reports ..."
  (sudo apt-get update -y && sudo apt-get install -y --no-install-recommends fonts-wqy-zenhei) > .logs/font.log 2>&1 \
    || echo "  (font install failed, see .logs/font.log)"
fi

echo "[3/4] Stopping the old server ..."
pkill -f "uvicorn apps.api.main:app" 2>/dev/null || true
for _ in $(seq 1 20); do
  curl -fs http://127.0.0.1:8000/health >/dev/null 2>&1 || break
  sleep 0.5
done
sleep 1

echo "[4/4] Starting Apkris ..."
export CELERY_TASK_ALWAYS_EAGER=1
(cd apk-platform && nohup python -m uvicorn apps.api.main:app --host 127.0.0.1 --port 8000 \
  > ../.logs/api.log 2>&1 &)
for _ in $(seq 1 40); do
  curl -fs http://127.0.0.1:8000/health >/dev/null 2>&1 && break
  sleep 0.5
done

if curl -fs http://127.0.0.1:8000/health >/dev/null 2>&1; then
  if [ -n "${CODESPACE_NAME:-}" ] && command -v gh >/dev/null 2>&1; then
    gh codespace ports visibility 8000:public -c "$CODESPACE_NAME" >/dev/null 2>&1 || true
  fi
  echo
  echo "Apkris is running."
  [ -n "${CODESPACE_NAME:-}" ] && echo "Link: https://${CODESPACE_NAME}-8000.${GITHUB_CODESPACES_PORT_FORWARDING_DOMAIN:-app.github.dev}"
  echo "If others get HTTP 401: Ports tab -> right-click 8000 -> Port Visibility -> Public."
else
  echo
  echo "Apkris did not start. Last lines of .logs/api.log:"
  tail -n 25 .logs/api.log
  exit 1
fi
