"""PyInstaller entrypoint for the standalone NODO Edge desktop binary."""
from __future__ import annotations

import os


def main() -> int:
    import uvicorn
    from nodo_edge.api import app

    host = os.getenv("NODO_HOST", "127.0.0.1").strip() or "127.0.0.1"
    port = int(os.getenv("NODO_PORT", "8765"))
    if host not in {"127.0.0.1", "localhost", "0.0.0.0"} or not 1 <= port <= 65535:
        raise SystemExit("Configuración de escucha NODO_HOST/NODO_PORT inválida.")
    if host == "0.0.0.0":
        print("AVISO: NODO se expondrá en todas las interfaces. No lo publiques sin proxy HTTPS y firewall.")
    print(f"NODO Edge {__import__('nodo_edge').__version__} iniciando en http://{host}:{port}")
    uvicorn.run(app, host=host, port=port, access_log=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
