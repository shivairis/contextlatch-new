#!/bin/zsh
set -e

PROJECT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$PROJECT_DIR"

if [[ ! -x "$PROJECT_DIR/venv/bin/python" ]]; then
  python3 -m venv "$PROJECT_DIR/venv"
fi

APP_PYTHON="$PROJECT_DIR/venv/bin/python"
if ! "$APP_PYTHON" -c 'import flask; import contextlatch' >/dev/null 2>&1; then
  "$APP_PYTHON" -m pip install --editable "[flask]"
fi

echo "Starting the separate Flask host at http://127.0.0.1:8011"
echo "This is a local-only example host; do not expose it to a network. Keep this Terminal open; press Control+C to stop."
exec "$APP_PYTHON" examples/flask_host_demo.py
