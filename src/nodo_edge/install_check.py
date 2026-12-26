"""Read-only installation and local deployment diagnostics for NODO Edge."""
from __future__ import annotations

import argparse
import json
import re
import tomllib
from importlib import metadata as importlib_metadata
import os
import socket
import sqlite3
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .config import default_data_dir, default_projects_dir, private_home_dir
from .sqlite_utils import connect_sqlite


def _is_inside(path: Path, parent: Path) -> bool:
    try:
        path.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False




def _runtime_dependency_pins(project_metadata: Path) -> tuple[bool, str]:
    """Compare installed distributions with exact runtime pins in pyproject.toml."""
    try:
        project = tomllib.loads(project_metadata.read_text(encoding="utf-8"))["project"]
        requirements = project.get("dependencies", [])
    except (OSError, KeyError, tomllib.TOMLDecodeError, TypeError):
        return False, "No se pudieron leer las dependencias de ejecución declaradas."

    problems: list[str] = []
    checked = 0
    for requirement in requirements:
        text = str(requirement).strip()
        name = re.split(r"[<>=!~;\[]", text, maxsplit=1)[0].strip()
        pinned = text.split("==", 1)[1].split(",", 1)[0].strip() if "==" in text else ""
        if not name or not pinned:
            continue
        checked += 1
        try:
            installed = importlib_metadata.version(name)
        except importlib_metadata.PackageNotFoundError:
            problems.append("%s (falta; requiere %s)" % (name, pinned))
            continue
        if installed != pinned:
            problems.append("%s (requiere %s; detectada %s)" % (name, pinned, installed))

    if problems:
        return False, "%d dependencias fijadas comprobadas; revisar: %s." % (checked, "; ".join(problems[:6]))
    return True, "%d dependencias de ejecución coinciden con los pines del proyecto." % checked


def _read_only_sqlite_check(path: Path) -> tuple[bool, str]:
    try:
        connection = connect_sqlite(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=5)
        try:
            result = connection.execute("PRAGMA quick_check(1)").fetchone()
            if not result or result[0] != "ok":
                return False, "SQLite no superó quick_check."
            return True, "SQLite íntegra (quick_check)."
        finally:
            connection.close()
    except (OSError, sqlite3.DatabaseError, ValueError):
        return False, "No se pudo verificar la integridad SQLite en modo de solo lectura."


def build_report(project_root: Path | str | None = None) -> dict[str, Any]:
    """Inspect local installation state without modifying user files or showing secrets."""
    root = Path(project_root or Path.cwd()).expanduser().resolve()
    checks: list[dict[str, str]] = []

    def add(name: str, status: str, detail: str) -> None:
        checks.append({"check": name, "status": status, "detail": detail})

    runtime_ok = sys.version_info >= (3, 11)
    add(
        "python_runtime",
        "ok" if runtime_ok else "failed",
        "Runtime Python %d.%d; NODO requiere 3.11 o superior." % (sys.version_info.major, sys.version_info.minor),
    )
    project_metadata = root / "pyproject.toml"
    try:
        declared_version = tomllib.loads(project_metadata.read_text(encoding="utf-8"))["project"]["version"]
    except (OSError, KeyError, tomllib.TOMLDecodeError):
        add("package_version", "warning", "No se pudo leer la versión declarada en pyproject.toml.")
    else:
        add(
            "package_version",
            "ok" if declared_version == __version__ else "failed",
            "La versión del módulo coincide con la versión declarada del proyecto." if declared_version == __version__
            else "La versión del módulo y la versión declarada del proyecto no coinciden.",
        )

    home = private_home_dir()
    if home.is_symlink():
        add("private_home", "failed", "La carpeta privada de NODO no puede ser un enlace simbólico.")
    elif _is_inside(home, root):
        add("private_home", "failed", "NODO_HOME_DIR debe estar fuera de la carpeta del código fuente.")
    elif home.is_dir():
        add("private_home", "ok", "Carpeta privada de usuario encontrada fuera del código fuente.")
    else:
        add("private_home", "warning", "La carpeta privada todavía no existe; ejecutá iniciar.bat para crearla.")

    configured_env = (os.environ.get("NODO_PRIVATE_ENV_FILE") or "").strip()
    env_file = Path(configured_env).expanduser() if configured_env else home / "server.env"
    if not env_file.is_absolute():
        env_file = (root / env_file).resolve()
    if env_file.is_symlink():
        add("private_config", "failed", "server.env no puede ser un enlace simbólico.")
    elif _is_inside(env_file, root):
        add("private_config", "failed", "server.env debe permanecer fuera del código fuente.")
    elif env_file.is_file() and env_file.stat().st_size <= 256 * 1024:
        add("private_config", "ok", "server.env privado encontrado; sus valores no se muestran.")
        if os.name != "nt":
            mode = stat.S_IMODE(env_file.stat().st_mode)
            add(
                "private_config_permissions",
                "ok" if mode & 0o077 == 0 else "failed",
                "Permisos de server.env %04o; se requiere 0600 o más restrictivo." % mode,
            )
        else:
            add("private_config_permissions", "warning", "Las ACL NTFS requieren comprobación específica en Windows; no se muestran entradas de permisos.")
    elif env_file.exists():
        add("private_config", "failed", "server.env no es un archivo regular válido o supera 256 KiB.")
    else:
        add("private_config", "warning", "Falta server.env; se creará una plantilla segura al iniciar NODO.")

    leaked = [name for name in (".env", "server.env") if (root / name).exists()]
    add(
        "source_tree_secrets",
        "failed" if leaked else "ok",
        "Se encontraron archivos de configuración privada dentro del código: %s." % ", ".join(leaked)
        if leaked else "No hay .env ni server.env en la raíz del código fuente.",
    )

    paths = {
        "private_data_dir": Path(os.environ.get("NODO_DATA_DIR") or default_data_dir()).expanduser(),
        "private_projects_dir": Path(os.environ.get("NODO_PROJECTS_DIR") or default_projects_dir()).expanduser(),
    }
    data_path = paths["private_data_dir"]
    for label, path in paths.items():
        if path.is_symlink():
            add(label, "failed", "La carpeta privada no puede ser un enlace simbólico.")
        elif _is_inside(path, root):
            add(label, "failed", "La carpeta debe estar fuera del código fuente.")
        elif path.is_dir():
            writable = os.access(path, os.R_OK | os.W_OK)
            add(label, "ok" if writable else "failed", "Carpeta privada encontrada y %s." % ("accesible" if writable else "sin permisos de lectura/escritura"))
        else:
            add(label, "warning", "Carpeta todavía no creada; el bootstrap la prepara al iniciar NODO.")

    if data_path.is_dir() and not data_path.is_symlink():
        databases = sorted(
            path for path in data_path.iterdir()
            if path.is_file() and not path.is_symlink() and path.suffix.casefold() in {".db", ".sqlite", ".sqlite3"}
        )[:64]
        if not databases:
            add("sqlite_databases", "warning", "Todavía no hay bases SQLite privadas para comprobar.")
        else:
            bad = []
            for database in databases:
                ok, _detail = _read_only_sqlite_check(database)
                if not ok:
                    bad.append(database.name)
            add(
                "sqlite_databases",
                "failed" if bad else "ok",
                "%d bases verificadas; %d con errores." % (len(databases), len(bad))
                + (" Bases afectadas: " + ", ".join(bad[:8]) + "." if bad else " No se modificó ninguna base."),
            )
    else:
        add("sqlite_databases", "warning", "No se verificaron bases porque la carpeta de datos todavía no está disponible.")

    backup_dir = home / "backups"
    verifier = root / "scripts" / "verify_private_backups.py"
    if not backup_dir.is_dir() or backup_dir.is_symlink():
        add("private_backups", "warning", "Todavía no hay carpeta de backups privados; creá el primer backup antes de publicar.")
    elif not verifier.is_file():
        add("private_backups", "warning", "No está disponible el verificador de backups en esta carpeta del proyecto.")
    else:
        try:
            completed = subprocess.run(
                [sys.executable, str(verifier), "--backup-dir", str(backup_dir), "--json"],
                cwd=str(root), capture_output=True, text=True, timeout=45, check=False,
            )
            report = json.loads(completed.stdout) if completed.stdout.strip() else {}
            if completed.returncode == 0 and report.get("valid"):
                add("private_backups", "ok", "Backups verificados: %s/%s; secretos excluidos." % (report.get("verified", 0), report.get("checked", 0)))
            elif report.get("checked", 0) == 0:
                add("private_backups", "warning", "No se encontraron backups válidos; creá uno antes de publicar.")
            else:
                add("private_backups", "failed", "Uno o más backups no superaron la verificación; no restaures esas copias.")
        except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError):
            add("private_backups", "warning", "No se pudo ejecutar el verificador de backups en este entorno.")

    pins_ok, pins_detail = _runtime_dependency_pins(project_metadata)
    add("python_dependencies", "ok" if pins_ok else "failed", pins_detail)
    try:
        pip_check = subprocess.run(
            [sys.executable, "-m", "pip", "check"],
            cwd=str(root), capture_output=True, text=True, timeout=30, check=False,
        )
        add(
            "environment_dependency_consistency",
            "ok" if pip_check.returncode == 0 else "warning",
            "pip check no detectó conflictos en el entorno." if pip_check.returncode == 0 else "pip check detectó conflictos en el entorno Python completo; pueden corresponder a paquetes ajenos a NODO. Revisalos antes del despliegue.",
        )
    except (OSError, subprocess.TimeoutExpired):
        add("environment_dependency_consistency", "warning", "No se pudo ejecutar pip check; no se instalaron ni actualizaron paquetes.")

    required_groups = {
        "claude_mcp_tunnel": ("run_claude_mcp_gateway.bat", "setup_claude_mcp_stable_tunnel.bat"),
        "web_tunnel": ("run_public_web_tunnel.bat", "setup_cloudflare_web_tunnel.bat"),
    }
    group_ok: dict[str, bool] = {}
    for group, names in required_groups.items():
        found = all((root / name).is_file() for name in names)
        group_ok[group] = found
        add(group, "ok" if found else "warning", "Scripts independientes encontrados." if found else "Falta uno o más scripts de este túnel; revisá la instalación.")
    if group_ok.get("claude_mcp_tunnel") and group_ok.get("web_tunnel"):
        distinct = (root / "run_claude_mcp_gateway.bat").read_bytes() != (root / "run_public_web_tunnel.bat").read_bytes()
        add("tunnel_separation", "ok" if distinct else "failed", "El túnel web y el gateway MCP tienen lanzadores separados." if distinct else "Los lanzadores web y MCP no deben ser el mismo archivo.")

    port_text = (os.environ.get("NODO_PORT") or "8765").strip()
    try:
        port = int(port_text)
        if 1 <= port <= 65535:
            with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                listening = True
        else:
            listening = False
            port = 0
    except (OSError, ValueError):
        listening = False
        port = 0
    if port:
        add("local_dashboard", "info" if listening else "warning", "Hay un servicio respondiendo en el puerto local %d." % port if listening else "No se detectó un panel escuchando en el puerto local %d; iniciá NODO para comprobarlo." % port)

    counts = {status: sum(1 for item in checks if item["status"] == status) for status in ("ok", "warning", "failed", "info")}
    return {
        "schema": "nodo.install-diagnostics.v1",
        "application_version": __version__,
        "python_version": "%d.%d.%d" % sys.version_info[:3],
        "ready": counts["failed"] == 0,
        "checks": checks,
        "summary": counts,
        "mutated_files": False,
        "secrets_disclosed": False,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Diagnóstico local de instalación NODO; solo lectura, no modifica datos ni muestra secretos.")
    parser.add_argument("--project-root", type=Path, default=Path.cwd(), help="Carpeta donde está instalado el ZIP de NODO.")
    parser.add_argument("--json", action="store_true", help="Emitir JSON sin valores secretos.")
    args = parser.parse_args(argv)
    report = build_report(args.project_root)
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print("NODO EDGE — DIAGNÓSTICO DE INSTALACIÓN")
        print("Estado:", "SIN BLOQUEOS DETECTADOS" if report["ready"] else "REQUIERE ATENCIÓN")
        print("Versión:", report["application_version"], "| Python:", report["python_version"])
        for item in report["checks"]:
            marker = {"ok": "[OK]", "warning": "[AVISO]", "failed": "[ERROR]", "info": "[INFO]"}[item["status"]]
            print(marker, item["detail"])
        print("No se modificaron archivos ni se mostraron valores secretos.")
    return 0 if report["ready"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
