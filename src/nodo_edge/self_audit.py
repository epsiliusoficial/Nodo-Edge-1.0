from __future__ import annotations

import ast
import importlib.metadata
import os
import re
import sqlite3
import stat
import sys
import tomllib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote

from . import __version__
from .sqlite_utils import connect_sqlite


_SCHEMA = "nodo.self-audit.report.v1"
_DEP_RE = re.compile(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?==([A-Za-z0-9_.+-]+)$")
_CRITICAL_DEPENDENCIES = frozenset({"fastapi", "starlette", "uvicorn", "paho-mqtt", "cryptography"})
# Each exception is intentionally explicit: public liveness/UI routes, or endpoints
# whose protocol uses a signed envelope / one-time invitation instead of Bearer auth.
_ROUTE_AUTH_EXCEPTIONS = {
    ("GET", "/"): "public_dashboard",
    ("GET", "/health"): "public_health",
    ("GET", "/health/live"): "public_liveness",
    ("GET", "/health/ready"): "public_readiness",
    ("GET", "/favicon.ico"): "public_static_favicon",
    ("GET", "/sw.js"): "public_pwa_service_worker_required_for_root_scope",
    ("GET", "/.well-known/nodo-edge.json"): "public_non_secret_product_protocol_discovery_manifest",
    ("POST", "/api/mesh/inbox"): "signed_mesh_envelope",
    ("POST", "/api/federation/inbox"): "signed_federation_envelope",
    ("POST", "/api/cloud/enroll"): "one_time_invitation_and_signed_enrollment",
    ("POST", "/api/cloud/heartbeat"): "signed_node_heartbeat",
    ("GET", "/api/integrations/{connector_id}/oauth/callback"): "oauth_one_time_state_callback_query",
    ("POST", "/api/integrations/{connector_id}/oauth/callback"): "oauth_one_time_state_callback_form_post",
}


class SelfAuditError(ValueError):
    pass


class SelfAuditService:
    """Read-only inspection of NODO's own package, dependencies and data tree.

    It never reads token contents, environment values, arbitrary external paths,
    nor modifies permissions. Windows ACL state is reported as not assessed
    unless an external Windows integration runner verifies it.
    """

    def __init__(
        self,
        project_root: Path,
        data_dir: Path,
        *,
        max_files: int = 1500,
        max_databases: int = 50,
        max_entries: int = 6000,
    ) -> None:
        self.project_root = Path(os.path.abspath(Path(project_root).expanduser()))
        self.data_dir = Path(os.path.abspath(Path(data_dir).expanduser()))
        if isinstance(max_files, bool) or not isinstance(max_files, int) or not 10 <= max_files <= 10000:
            raise ValueError("max_files must be an integer between 10 and 10000.")
        if isinstance(max_databases, bool) or not isinstance(max_databases, int) or not 1 <= max_databases <= 200:
            raise ValueError("max_databases must be an integer between 1 and 200.")
        if isinstance(max_entries, bool) or not isinstance(max_entries, int) or not 100 <= max_entries <= 40000:
            raise ValueError("max_entries must be an integer between 100 and 40000.")
        self.max_files = max_files
        self.max_databases = max_databases
        self.max_entries = max_entries

    @staticmethod
    def _finding(code: str, severity: str, title: str, message: str, evidence: dict[str, Any] | None = None, recommendation: str = "") -> dict[str, Any]:
        return {
            "code": code, "severity": severity, "title": title,
            "message": message, "evidence": evidence or {}, "recommendation": recommendation,
        }

    def _declared_dependencies(self, findings: list[dict[str, Any]], checks: list[dict[str, Any]]) -> tuple[list[str], str] | None:
        """Read direct requirements from source metadata or installed wheel metadata.

        The wheel fallback is essential: ``pyproject.toml`` is not shipped as a
        runtime package file, while importlib.metadata exposes Requires-Dist.
        Optional extras are excluded because they are not required at runtime.
        """
        manifest = self.project_root / "pyproject.toml"
        if manifest.is_file() and not manifest.is_symlink():
            try:
                if manifest.stat().st_size > 256 * 1024:
                    raise SelfAuditError("pyproject.toml exceeds 256 KiB.")
                payload = tomllib.loads(manifest.read_text(encoding="utf-8"))
                dependencies = payload.get("project", {}).get("dependencies", [])
                if not isinstance(dependencies, list):
                    raise ValueError("project.dependencies must be a list")
                return [item for item in dependencies if isinstance(item, str)], "source_manifest"
            except (OSError, UnicodeError, tomllib.TOMLDecodeError, ValueError, SelfAuditError):
                findings.append(self._finding(
                    "dependency_manifest_invalid", "critical", "Manifiesto de dependencias inválido",
                    "No se pudo interpretar de forma segura pyproject.toml.",
                    recommendation="Corregí el manifiesto y validá el artefacto de instalación.",
                ))
                checks.append({"id": "dependency_manifest", "status": "error", "source": "source_manifest"})
                return None
        try:
            requirements = importlib.metadata.requires("nodo-edge")
        except importlib.metadata.PackageNotFoundError:
            requirements = None
        if requirements is None:
            findings.append(self._finding(
                "dependency_metadata_missing", "warning", "Metadata de dependencias no disponible",
                "No se encontró pyproject.toml ni metadata instalada de nodo-edge; no se puede contrastar el entorno.",
                recommendation="Ejecutá Self-Audit desde el source tree o instalá el wheel oficial.",
            ))
            checks.append({"id": "dependency_manifest", "status": "not_assessed"})
            return None
        # Extra requirements contain an environment marker such as `extra == 'test'`.
        # They are not mandatory runtime dependencies and must not be reported as missing.
        runtime_requirements = [item.split(";", 1)[0].strip() for item in requirements if "; extra" not in item]
        checks.append({"id": "dependency_manifest", "status": "ok", "source": "installed_distribution_metadata", "requirements": len(runtime_requirements)})
        return runtime_requirements, "installed_distribution_metadata"

    def _dependency_findings(self, findings: list[dict[str, Any]], checks: list[dict[str, Any]]) -> None:
        declared = self._declared_dependencies(findings, checks)
        if declared is None:
            return
        dependencies, source = declared
        pinned: list[tuple[str, str]] = []
        unpinned: list[str] = []
        for item in dependencies:
            match = _DEP_RE.fullmatch(item.strip())
            if match:
                pinned.append((match.group(1).lower().replace("_", "-"), match.group(2)))
            else:
                unpinned.append(item[:120])
        # When source metadata already added the check, update it with pin statistics.
        check = next((item for item in reversed(checks) if item.get("id") == "dependency_manifest"), None)
        if check is None:
            checks.append({"id": "dependency_manifest", "status": "ok", "source": source})
            check = checks[-1]
        check.update({"source": source, "pinned": len(pinned), "unpinned": len(unpinned)})
        if unpinned and check.get("status") == "ok":
            check["status"] = "warning"
        for requirement in unpinned:
            findings.append(self._finding(
                "dependency_unpinned", "warning", "Dependencia sin versión exacta",
                "Una dependencia directa no está fijada a una versión exacta.",
                {"requirement": requirement}, "Generá un lockfile reproducible con hashes y validalo en CI.",
            ))
        for name, expected in pinned:
            severity = "critical" if name in _CRITICAL_DEPENDENCIES else "warning"
            try:
                actual = importlib.metadata.version(name)
            except importlib.metadata.PackageNotFoundError:
                findings.append(self._finding(
                    "dependency_missing", severity, "Dependencia declarada no instalada",
                    f"No se encontró la dependencia requerida {name}.",
                    {"package": name, "expected": expected},
                    "Instalá el proyecto desde el wheel o desde un lockfile validado.",
                ))
                continue
            if actual != expected:
                findings.append(self._finding(
                    "dependency_version_mismatch", severity, "Versión de dependencia distinta",
                    f"La dependencia {name} no coincide con la versión fijada por el proyecto.",
                    {"package": name, "expected": expected, "installed": actual},
                    "Creá un entorno limpio e instalá exactamente las versiones declaradas.",
                ))

    def _data_tree_findings(self, findings: list[dict[str, Any]], checks: list[dict[str, Any]]) -> dict[str, Any]:
        empty = {"files_scanned": 0, "databases_checked": 0, "entries_scanned": 0, "truncated": False}
        try:
            root_lstat = self.data_dir.lstat()
        except FileNotFoundError:
            checks.append({"id": "data_directory", "status": "not_initialized"})
            return empty
        except OSError:
            findings.append(self._finding("data_root_stat_failed", "warning", "No se pudo inspeccionar el directorio de datos", "No se pudo consultar la metadata del directorio raíz."))
            checks.append({"id": "data_directory", "status": "error"})
            return empty
        if stat.S_ISLNK(root_lstat.st_mode) or not stat.S_ISDIR(root_lstat.st_mode):
            findings.append(self._finding("data_root_unsafe", "critical", "Directorio de datos inseguro", "La ruta de datos no es un directorio privado ordinario o es un enlace simbólico." if stat.S_ISLNK(root_lstat.st_mode) else "La ruta de datos no es un directorio ordinario.", recommendation="Detené NODO y verificá manualmente la ruta de datos antes de continuar."))
            checks.append({"id": "data_directory", "status": "error"})
            return empty
        root_mode = stat.S_IMODE(root_lstat.st_mode)
        if os.name != "nt" and root_mode & 0o077:
            findings.append(self._finding("directory_permissions_open", "critical", "Permisos de directorio demasiado abiertos", "El directorio raíz de datos permite acceso de grupo u otros usuarios.", {"path": ".", "mode": oct(root_mode)}, "Aplicá permisos 0700 después de revisar propietarios y ACL."))
        checks.append({"id": "data_directory", "status": "warning" if os.name != "nt" and root_mode & 0o077 else "ok"})
        file_count = 0
        db_count = 0
        entry_count = 0
        truncated = False
        if os.name == "nt":
            findings.append(self._finding("windows_acl_not_assessed", "info", "ACL de Windows no verificadas", "Este entorno no permite confirmar las ACL efectivas del directorio de datos.", recommendation="Ejecutá la comprobación en Windows con el usuario y ACL reales."))
            checks.append({"id": "windows_data_acl", "status": "not_assessed"})
        pending = [self.data_dir]
        while pending and not truncated:
            current = pending.pop()
            try:
                iterator = os.scandir(current)
            except OSError:
                findings.append(self._finding("directory_scan_failed", "warning", "No se pudo recorrer un directorio", "La enumeración de un directorio del árbol privado falló.", {"path": current.relative_to(self.data_dir).as_posix() or "."}))
                continue
            with iterator:
                for entry in iterator:
                    if entry_count >= self.max_entries:
                        truncated = True
                        break
                    entry_count += 1
                    candidate = Path(entry.path)
                    relative = candidate.relative_to(self.data_dir).as_posix()
                    try:
                        if entry.is_symlink():
                            findings.append(self._finding("data_symlink", "critical", "Enlace simbólico en datos", "Se encontró un enlace simbólico dentro del árbol privado de datos.", {"path": relative}, "Revisá y aislá el enlace manualmente; Self-Audit no lo sigue ni lo elimina."))
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            if os.name != "nt":
                                mode = stat.S_IMODE(entry.stat(follow_symlinks=False).st_mode)
                                if mode & 0o077:
                                    findings.append(self._finding("directory_permissions_open", "critical", "Permisos de directorio demasiado abiertos", "Un directorio del árbol de datos permite acceso de grupo u otros usuarios.", {"path": relative, "mode": oct(mode)}, "Aplicá permisos 0700 al directorio después de revisar propietarios y ACL."))
                            pending.append(candidate)
                            continue
                        if not entry.is_file(follow_symlinks=False):
                            continue
                        if file_count >= self.max_files:
                            truncated = True
                            break
                        file_count += 1
                        metadata = entry.stat(follow_symlinks=False)
                        mode = stat.S_IMODE(metadata.st_mode)
                        if os.name != "nt" and mode & 0o077:
                            findings.append(self._finding("file_permissions_open", "critical", "Permisos de archivo demasiado abiertos", "Un archivo del árbol de datos permite lectura o escritura de grupo/otros usuarios.", {"path": relative, "mode": oct(mode)}, "Aplicá permisos 0600 después de revisar el archivo y sus respaldos."))
                        if candidate.suffix.lower() in {".db", ".sqlite", ".sqlite3"}:
                            if db_count >= self.max_databases:
                                truncated = True
                                break
                            db_count += 1
                            self._check_sqlite(candidate, findings)
                    except OSError:
                        findings.append(self._finding("data_stat_failed", "warning", "No se pudo inspeccionar una entrada", "La metadata de una entrada del árbol de datos no pudo leerse.", {"path": relative}))
        if truncated:
            findings.append(self._finding("scan_limit_reached", "info", "Inspección limitada por cuota", "El recorrido alcanzó uno de sus máximos configurados y el reporte es parcial.", {"max_files": self.max_files, "max_databases": self.max_databases, "max_entries": self.max_entries}, "Aumentá la cuota conscientemente o ejecutá auditorías focalizadas."))
        checks.append({"id": "data_tree_permissions", "status": "partial" if truncated else "ok", "files_scanned": file_count, "entries_scanned": entry_count, "databases_checked": db_count})
        return {"files_scanned": file_count, "databases_checked": db_count, "entries_scanned": entry_count, "truncated": truncated}

    @staticmethod
    def _route_method(call: ast.Call, decorator_name: str) -> list[str]:
        if decorator_name == "api_route":
            for keyword in call.keywords:
                if keyword.arg == "methods" and isinstance(keyword.value, (ast.List, ast.Tuple, ast.Set)):
                    return [item.value.upper() for item in keyword.value.elts if isinstance(item, ast.Constant) and isinstance(item.value, str)]
            # Dynamic methods cannot be safely inferred: the caller will emit a manual-review finding.
            return []
        return [decorator_name.upper()]

    @staticmethod
    def _has_principal_dependency(function: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
        accepted_dependencies = {
            "principal": {"require_principal"},
        }
        positional = list(function.args.posonlyargs) + list(function.args.args)
        defaults = [None] * (len(positional) - len(function.args.defaults)) + list(function.args.defaults)
        parameter_defaults = list(zip(positional, defaults))
        parameter_defaults.extend(zip(function.args.kwonlyargs, function.args.kw_defaults))
        for argument, default in parameter_defaults:
            expected = accepted_dependencies.get(argument.arg, set())
            if not expected or default is None:
                continue
            for node in ast.walk(default):
                if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "Depends" and node.args):
                    continue
                target = node.args[0]  # require_principal or core.require_principal
                name = target.id if isinstance(target, ast.Name) else target.attr if isinstance(target, ast.Attribute) else ""
                if name in expected:
                    return True
        return False

    @classmethod
    def _uses_guarded_dependency(cls, function: Any, siblings: dict[str, Any]) -> bool:
        """``Depends(operator)`` counts when ``operator`` itself requires a principal."""
        defaults = [*function.args.defaults, *(item for item in function.args.kw_defaults if item is not None)]
        return any(
            isinstance(call, ast.Call) and isinstance(call.func, ast.Name) and call.func.id == "Depends" and call.args
            and isinstance(call.args[0], ast.Name) and call.args[0].id in siblings
            and cls._has_principal_dependency(siblings[call.args[0].id])
            for call in defaults)

    def _route_findings(self, findings: list[dict[str, Any]], checks: list[dict[str, Any]]) -> None:
        here = Path(__file__).parent
        functions: list[tuple[Any, dict[str, Any]]] = []
        try:
            for source in [here / "api.py", *sorted((here / "routes").glob("*.py"))]:
                if source.stat().st_size > 2 * 1024 * 1024:
                    raise SelfAuditError(f"{source.name} exceeds 2 MiB")
                tree = ast.parse(source.read_text(encoding="utf-8"), filename=source.name)
                found = [node for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]
                functions += [(node, {item.name: item for item in found}) for node in found]
        except (OSError, UnicodeError, SyntaxError, SelfAuditError):
            findings.append(self._finding(
                "api_route_audit_unavailable", "warning", "No se pudo revisar la superficie HTTP",
                "El AST de api.py no está disponible o no pudo analizarse.",
                recommendation="Inspeccioná el wheel y ejecutá los tests de autenticación de rutas.",
            ))
            checks.append({"id": "api_route_authentication", "status": "not_assessed"})
            return
        route_count = 0
        authenticated = 0
        exempted = 0
        issues = 0
        for node, siblings in functions:
            for decorator in node.decorator_list:
                if not (
                    isinstance(decorator, ast.Call)
                    and isinstance(decorator.func, ast.Attribute)
                    and isinstance(decorator.func.value, ast.Name)
                    and decorator.func.value.id in {"app", "router"}
                    and decorator.func.attr in {"get", "post", "put", "patch", "delete", "api_route"}
                ):
                    continue
                route_count += 1
                path = decorator.args[0].value if decorator.args and isinstance(decorator.args[0], ast.Constant) and isinstance(decorator.args[0].value, str) else None
                methods = self._route_method(decorator, decorator.func.attr)
                if not methods:
                    issues += 1
                    findings.append(self._finding(
                        "dynamic_api_route_methods", "warning", "Métodos HTTP dinámicos",
                        "La ruta no declara métodos HTTP como lista literal y requiere revisión manual.",
                        {"path": path or "unknown", "handler": node.name},
                        "Declarar methods como lista literal para permitir la auditoría estática.",
                    ))
                    continue
                if path is None:
                    issues += 1
                    findings.append(self._finding(
                        "dynamic_api_route_path", "warning", "Ruta HTTP dinámica",
                        "La ruta no usa un path literal y requiere revisión manual.",
                        {"handler": node.name}, "Preferí rutas literales para permitir auditoría estática fiable.",
                    ))
                    continue
                if self._has_principal_dependency(node) or self._uses_guarded_dependency(node, siblings):
                    authenticated += 1
                    continue
                missing = [(method, path) for method in methods if (method, path) not in _ROUTE_AUTH_EXCEPTIONS]
                if missing:
                    issues += len(missing)
                    for method, route_path in missing:
                        findings.append(self._finding(
                            "unguarded_api_route", "critical", "Endpoint sin autenticación declarada",
                            "Una ruta HTTP no declara Depends(require_principal) ni una excepción protocolaria documentada.",
                            {"method": method, "path": route_path, "handler": node.name},
                            "Agregá autenticación y scope explícitos o documentá una excepción de protocolo revisada.",
                        ))
                else:
                    exempted += len(methods)
        checks.append({
            "id": "api_route_authentication", "status": "error" if issues else "ok",
            "routes": route_count, "authenticated": authenticated, "explicit_exceptions": exempted, "issues": issues,
        })

    @staticmethod
    def _check_sqlite(path: Path, findings: list[dict[str, Any]]) -> None:
        try:
            encoded = quote(str(path), safe="/")
            with connect_sqlite(f"file:{encoded}?mode=ro", uri=True, timeout=3) as conn:
                rows = conn.execute("PRAGMA quick_check(1)").fetchall()
            ok = len(rows) == 1 and rows[0][0] == "ok"
        except (sqlite3.Error, OSError, ValueError):
            ok = False
        if not ok:
            findings.append(SelfAuditService._finding("sqlite_quick_check_failed", "critical", "Comprobación SQLite fallida", "Una base SQLite no pasó quick_check o no pudo abrirse en modo de solo lectura.", {"database": path.name}, "Detené NODO, conservá una copia forense y ejecutá recuperación desde un backup verificado."))

    def report(self) -> dict[str, Any]:
        findings: list[dict[str, Any]] = []
        checks: list[dict[str, Any]] = []
        if sys.version_info < (3, 11):
            findings.append(self._finding("python_version_unsupported", "critical", "Python fuera del mínimo soportado", "NODO requiere Python 3.11 o posterior.", {"runtime": sys.version.split()[0]}, "Actualizá a una versión de Python soportada y reinstalá NODO."))
            checks.append({"id": "python_runtime", "status": "error"})
        else:
            checks.append({"id": "python_runtime", "status": "ok", "version": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"})
        source_manifest = self.project_root / "pyproject.toml"
        if source_manifest.is_file() and not source_manifest.is_symlink():
            checks.append({"id": "project_files", "status": "ok", "mode": "source_tree"})
        else:
            checks.append({"id": "project_files", "status": "partial", "mode": "installed_distribution"})
        self._dependency_findings(findings, checks)
        self._route_findings(findings, checks)
        data_summary = self._data_tree_findings(findings, checks)
        severities = [item["severity"] for item in findings]
        critical = severities.count("critical")
        warnings = severities.count("warning")
        partial = any(item.get("status") in {"not_assessed", "partial", "not_initialized"} for item in checks) or bool(data_summary.get("truncated"))
        status = "critical" if critical else "attention_required" if warnings else "partial" if partial else "healthy"
        score = max(0, 100 - critical * 20 - warnings * 7)
        return {
            "schema": _SCHEMA,
            "generated_at": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "node_version": __version__, "status": status, "score": score,
            "summary": {"checks": len(checks), "findings": len(findings), "critical": critical, "warnings": warnings, "info": severities.count("info")},
            "checks": checks, "findings": findings[:500], "data_tree": data_summary,
            "dependency_audit_scope": "direct_runtime_requirements_only",
            "route_audit_scope": "literal_app_routes_with_explicit_auth_exceptions",
            "read_only": True, "secrets_collected": False, "file_contents_collected": False,
            "commands_executed": False, "network_accessed": False, "permissions_modified": False,
            "interpretation": "Self-Audit es una inspección local acotada. Contrasta dependencias desde el source manifest o metadata del wheel, revisa rutas HTTP mediante AST y limita el recorrido de datos por archivos, bases y entradas. No corrige permisos, no ejecuta comandos, no accede a la red y no sustituye un análisis externo de seguridad.",
        }
