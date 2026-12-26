#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
python3 -c 'import sys; assert sys.version_info >= (3, 7), "El bootstrap de NODO requiere Python 3.7+ y selecciona un runtime Python 3.11+"'
exec python3 nodo_bootstrap.py "$@"
