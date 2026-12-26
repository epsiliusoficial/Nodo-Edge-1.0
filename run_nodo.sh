#!/usr/bin/env sh
set -eu
cd "$(dirname "$0")"
BOOTSTRAP="$(command -v python3 || command -v python)"
if [ -z "${BOOTSTRAP:-}" ]; then
  echo "Python 3.7+ is required to run the NODO bootstrap."
  exit 1
fi
exec "$BOOTSTRAP" nodo_bootstrap.py "$@"
