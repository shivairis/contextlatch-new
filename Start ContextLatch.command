#!/bin/zsh
set -e

PROJECT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$PROJECT_DIR"

# Optional local mail settings live in an untracked .env file copied from
# .env.example. Never commit real SMTP credentials.
if [[ -f "$PROJECT_DIR/.env" ]]; then
  set -a
  source "$PROJECT_DIR/.env"
  set +a
fi

# Observe real local incidents for the agent screen; action mode remains dry_run.
export CONTEXTLATCH_AGENT_MONITOR="${CONTEXTLATCH_AGENT_MONITOR:-1}"
export CONTEXTLATCH_AGENT_MODE="${CONTEXTLATCH_AGENT_MODE:-dry_run}"

if ! command -v node >/dev/null 2>&1 || ! command -v npm >/dev/null 2>&1; then
  echo "ContextLatch needs Node.js and npm to build its React interface. Install the current Node.js LTS release, then reopen this launcher."
  read -r "?Press Return to close this window."
  exit 1
fi

if [[ ! -x "$PROJECT_DIR/venv/bin/python" ]]; then
  python3 -m venv "$PROJECT_DIR/venv"
fi

APP_PYTHON="$PROJECT_DIR/venv/bin/python"
if ! "$APP_PYTHON" -c 'import contextlatch_core, fastapi, sklearn, uvicorn, httpx, webauthn; from importlib.metadata import version; assert version("contextlatch-session-middleware") == "0.4.0"' >/dev/null 2>&1; then
  "$APP_PYTHON" -m pip install --upgrade pip
  "$APP_PYTHON" -m pip install --editable ".[app]"
fi

TLS_ARGS=()
SCHEME="http"
if [[ "${CONTEXTLATCH_TLS_TERMINATED:-0}" == "1" || "${CONTEXTLATCH_TLS_TERMINATED:-0}" == "true" || "${CONTEXTLATCH_TLS_TERMINATED:-0}" == "yes" ]]; then
  echo "CONTEXTLATCH_TLS_TERMINATED is for production behind a trusted HTTPS reverse proxy, not the local launcher."
  read -r "?Press Return to close this window."
  exit 1
fi
if [[ -n "${CONTEXTLATCH_TLS_CERTFILE:-}" || -n "${CONTEXTLATCH_TLS_KEYFILE:-}" ]]; then
  if [[ -z "${CONTEXTLATCH_TLS_CERTFILE:-}" || -z "${CONTEXTLATCH_TLS_KEYFILE:-}" || ! -r "$CONTEXTLATCH_TLS_CERTFILE" || ! -r "$CONTEXTLATCH_TLS_KEYFILE" ]]; then
    echo "Set both CONTEXTLATCH_TLS_CERTFILE and CONTEXTLATCH_TLS_KEYFILE to readable PEM files, or leave both unset."
    read -r "?Press Return to close this window."
    exit 1
  fi
  TLS_ARGS=(--ssl-certfile "$CONTEXTLATCH_TLS_CERTFILE" --ssl-keyfile "$CONTEXTLATCH_TLS_KEYFILE")
  SCHEME="https"
fi

cd "$PROJECT_DIR/web"
if [[ ! -d node_modules ]]; then
  npm --cache "${TMPDIR:-/tmp}/contextlatch-npm-cache" ci --no-audit --no-fund
fi
npm run build
cd "$PROJECT_DIR"

export CONTEXTLATCH_CONTROL_URL="${SCHEME}://localhost:8000"
echo "Starting the complete ContextLatch product at ${SCHEME}://localhost:8000"
echo "The middleware-protected Session Lab is built into ${SCHEME}://localhost:8000/session-lab/"
echo "Keep this Terminal window open. Press Control+C to stop ContextLatch."
"$APP_PYTHON" -m uvicorn backend.main:app --host 127.0.0.1 --port 8000 --no-proxy-headers "${TLS_ARGS[@]}"
