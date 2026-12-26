#!/usr/bin/env sh
set -eu
cd "$(dirname "$0")"
echo "NODO se abrira en la red local. Usa solo una Wi-Fi de confianza."
echo "No expongas el puerto 8765 a Internet ni compartas $LOCALAPPDATA/NODO Edge/data/admin.token."
BOOTSTRAP="$(command -v python3 || command -v python)"
if [ -z "${BOOTSTRAP:-}" ]; then
  echo "Python 3.7+ is required to run the NODO bootstrap."
  exit 1
fi
exec "$BOOTSTRAP" nodo_bootstrap.py --host 0.0.0.0 --port 8765
