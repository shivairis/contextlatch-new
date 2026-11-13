#!/bin/zsh
set -e

PROJECT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$PROJECT_DIR"

if [[ ! -x "$PROJECT_DIR/venv/bin/python" ]]; then
  python3 -m venv "$PROJECT_DIR/venv"
fi

APP_PYTHON="$PROJECT_DIR/venv/bin/python"
if ! "$APP_PYTHON" -c 'import attack_lab.app, httpx, uvicorn' >/dev/null 2>&1; then
  "$APP_PYTHON" -m pip install --editable "[app]"
fi

echo "Starting the controlled test lab at http://127.0.0.1:8010"
echo "Only local example requests are used. Keep this Terminal open; press Control+C to stop."
exec "$APP_PYTHON" -m uvicorn attack_lab.app:app --host 127.0.0.1 --port 8010 --no-proxy-headers
