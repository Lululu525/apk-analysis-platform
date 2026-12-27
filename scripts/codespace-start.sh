#!/usr/bin/env bash
# Starts Apkris every time the Codespace starts: one service on port 8000
# serves both the web UI (FrontendUI/dist) and the API.
# Open the "Apkris" port (8000) from the Ports tab. Set it to Public to share the link.
set -uo pipefail
cd "$(dirname "$0")/.."
mkdir -p .logs

if [ ! -f FrontendUI/dist/index.html ]; then
  echo "Building the web UI ..."
  npm run build --prefix FrontendUI > .logs/build.log 2>&1 || { echo "Build failed, see .logs/build.log"; exit 1; }
fi

# PDF reports need a TrueType Chinese font (older Codespaces were set up without one).
if ! fc-list 2>/dev/null | grep -qi "wqy"; then
  echo "Installing the Chinese font for PDF reports ..."
  (sudo apt-get update -y && sudo apt-get install -y --no-install-recommends fonts-wqy-zenhei) > .logs/font.log 2>&1 \
    || echo "  (font install failed, see .logs/font.log)"
fi

# Local analysis mode: runs analysis in a background thread, no Redis or Celery worker needed.
export CELERY_TASK_ALWAYS_EAGER=1

if ! curl -fs http://127.0.0.1:8000/health >/dev/null 2>&1; then
  (cd apk-platform && nohup python -m uvicorn apps.api.main:app --host 127.0.0.1 --port 8000 \
    > ../.logs/api.log 2>&1 &)
fi

# Try to make the port public; if the token cannot do it, set it in the Ports tab.
if [ -n "${CODESPACE_NAME:-}" ] && command -v gh >/dev/null 2>&1; then
  gh codespace ports visibility 8000:public -c "$CODESPACE_NAME" >/dev/null 2>&1 || true
fi

echo "Apkris is starting on port 8000. Log: .logs/api.log"
