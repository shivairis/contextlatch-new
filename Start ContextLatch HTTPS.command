#!/bin/zsh
set -e
umask 077

PROJECT_DIR="$(cd "$(dirname "$0")" && pwd)"
CERT_DIR="$PROJECT_DIR/instance/local-tls"
CERT_FILE="$CERT_DIR/localhost-cert.pem"
KEY_FILE="$CERT_DIR/localhost-key.pem"

if ! command -v openssl >/dev/null 2>&1; then
  echo "OpenSSL is required to create the local development certificate."
  read -r "?Press Return to close this window."
  exit 1
fi

mkdir -p "$CERT_DIR"
chmod 700 "$CERT_DIR"
if [[ ! -f "$CERT_FILE" || ! -f "$KEY_FILE" ]]; then
  openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$KEY_FILE" -out "$CERT_FILE" -days 90 \
    -subj "/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
  chmod 600 "$KEY_FILE"
  chmod 644 "$CERT_FILE"
fi

export CONTEXTLATCH_TLS_CERTFILE="$CERT_FILE"
export CONTEXTLATCH_TLS_KEYFILE="$KEY_FILE"
echo "Starting local HTTPS. Open https://localhost:8000 after startup."
echo "The self-signed certificate is for this Mac's development demo only; the browser will show a trust warning."
exec "$PROJECT_DIR/Start ContextLatch.command"
