#!/usr/bin/env bash
# Starts the API and the web UI in the background every time the Codespace starts.
# Open the "Apkris" port (5173) from the Ports tab. Set it to Public to share the link.
set -uo pipefail
cd "$(dirname "$0")/.."
mkdir -p .logs

# Local analysis mode: runs analysis in a background thread, no Redis or Celery worker needed.
export CELERY_TASK_ALWAYS_EAGER=1

if ! curl -fs http://127.0.0.1:8000/health >/dev/null 2>&1; then
  (cd apk-platform && nohup python -m uvicorn apps.api.main:app --host 127.0.0.1 --port 8000 \
    > ../.logs/api.log 2>&1 &)
fi

if ! curl -fs http://127.0.0.1:5173/ >/dev/null 2>&1; then
  (cd FrontendUI && nohup npm run dev -- --host 0.0.0.0 --port 5173 > ../.logs/web.log 2>&1 &)
fi

# Try to make the UI port public; if the token cannot do it, set it in the Ports tab.
if [ -n "${CODESPACE_NAME:-}" ] && command -v gh >/dev/null 2>&1; then
  gh codespace ports visibility 5173:public -c "$CODESPACE_NAME" >/dev/null 2>&1 || true
fi

echo "Apkris is starting. Logs: .logs/api.log and .logs/web.log"
