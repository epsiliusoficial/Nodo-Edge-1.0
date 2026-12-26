#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
if [[ ! -x .venv/bin/python ]]; then
  echo "Primero iniciá NODO e instalá las dependencias con run_linux_mac.sh." >&2
  exit 1
fi
if ! command -v cloudflared >/dev/null 2>&1; then
  echo "cloudflared no está instalado. Consultá https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/downloads/" >&2
  exit 1
fi
export PYTHONPATH="$PWD/src"
export NODO_MCP_GATEWAY_HOST=127.0.0.1
export NODO_MCP_GATEWAY_PORT=8766
export NODO_MCP_GATEWAY_UPSTREAM=http://127.0.0.1:8765/mcp
.venv/bin/python -m nodo_edge.remote_gateway &
GATEWAY_PID=$!
cleanup() { kill "$GATEWAY_PID" 2>/dev/null || true; }
trap cleanup EXIT INT TERM
ready=false
for _ in $(seq 1 20); do
  if curl --silent --fail --max-time 1 http://127.0.0.1:8766/health >/dev/null; then
    ready=true
    break
  fi
  sleep 0.5
done
if [[ "$ready" != true ]]; then
  echo "El gateway local no respondió en 127.0.0.1:8766." >&2
  exit 1
fi
echo "Copiá la URL trycloudflare y agregale /mcp en Claude."
cloudflared tunnel --url http://127.0.0.1:8766
