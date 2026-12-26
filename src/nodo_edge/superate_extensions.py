from __future__ import annotations

import ast
import hashlib
import io
import json
import re
import sqlite3
import statistics
import threading
import time
import zipfile
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .marketplace import ConnectorMarketplace
from .sandbox import OciSandbox, SandboxError
from .signing import generate_keypair, sign_connector_package, trust_public_key
from .sqlite_utils import connect_sqlite


class SuperateExtensionError(ValueError):
    """A Superate extension failed validation, ownership, signing or execution."""


_SLUG_RE = re.compile(r"^[a-z][a-z0-9-]{1,23}$")
_OWNER_RE = re.compile(r"^[A-Za-z0-9_.:@-]{1,160}$")
_ALLOWED_IMPORTS = frozenset({
    "math", "json", "re", "statistics", "decimal", "fractions", "datetime",
    "collections", "itertools", "functools", "operator", "string", "textwrap",
    "hashlib", "hmac", "base64", "binascii", "uuid", "typing",
})
_FORBIDDEN_NAMES = frozenset({
    "eval", "exec", "compile", "__import__", "open", "input", "breakpoint",
    "globals", "locals", "vars", "dir", "getattr", "setattr", "delattr",
})
_MAX_SOURCE_BYTES = 48 * 1024
_MAX_AST_NODES = 2500
_MAX_INPUT_BYTES = 16 * 1024
_MAX_OUTPUT_BYTES = 64 * 1024


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _owner(value: Any) -> str:
    owner = str(value or "")
    if not _OWNER_RE.fullmatch(owner):
        raise SuperateExtensionError("Principal inválido para Superate Extensions.")
    return owner


class SuperateExtensionService:
    """Creates owner-scoped Python extensions and executes them only in verified OCI.

    Drafts are signed by a host-local Ed25519 key solely so the existing, attested
    connector sandbox can verify package integrity. Source is never imported by
    the NODO process. Docker/Podman and an attested image are mandatory.
    """

    def __init__(self, database: Path, marketplace: ConnectorMarketplace, sandbox: OciSandbox, key_dir: Path) -> None:
        self.database = Path(database)
        self.database.parent.mkdir(parents=True, exist_ok=True)
        self.marketplace = marketplace
        self.sandbox = sandbox
        self.key_dir = Path(key_dir)
        self.private_key = self.key_dir / "extension-signing-private.pem"
        self.public_key = self.key_dir / "extension-signing-public.pem"
        self._lock = threading.RLock()
        self._init_db()
        self._ensure_signing_identity()

    def _connect(self) -> sqlite3.Connection:
        conn = connect_sqlite(self.database, timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=10000")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA journal_mode=WAL")
        return conn

    @contextmanager
    def _connection(self):
        """Commit/rollback through sqlite's context manager and always close the handle."""
        conn = self._connect()
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._connection() as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS superate_extensions (
                    extension_id TEXT PRIMARY KEY,
                    owner_id TEXT NOT NULL,
                    slug TEXT NOT NULL,
                    title TEXT NOT NULL,
                    description TEXT NOT NULL,
                    current_version INTEGER NOT NULL,
                    published_version INTEGER,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE(owner_id, slug)
                );
                CREATE INDEX IF NOT EXISTS idx_superate_extensions_owner
                    ON superate_extensions(owner_id, updated_at DESC);
                CREATE TABLE IF NOT EXISTS superate_extension_versions (
                    extension_id TEXT NOT NULL REFERENCES superate_extensions(extension_id),
                    version INTEGER NOT NULL,
                    package_key TEXT NOT NULL UNIQUE,
                    source_sha256 TEXT NOT NULL,
                    status TEXT NOT NULL,
                    last_test_ok INTEGER NOT NULL DEFAULT 0,
                    last_test_sha256 TEXT,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY(extension_id, version)
                );
                CREATE TABLE IF NOT EXISTS superate_extension_audit (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    owner_id TEXT NOT NULL,
                    extension_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    metadata_json TEXT NOT NULL,
                    previous_hash TEXT NOT NULL,
                    record_hash TEXT NOT NULL UNIQUE,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS superate_extension_test_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    owner_id TEXT NOT NULL,
                    extension_id TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    test_suite_sha256 TEXT NOT NULL,
                    status TEXT NOT NULL,
                    case_count INTEGER NOT NULL,
                    passed_count INTEGER NOT NULL,
                    total_duration_ms REAL NOT NULL,
                    case_results_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_superate_extension_test_runs_owner
                    ON superate_extension_test_runs(owner_id, extension_id, id DESC);
                CREATE TABLE IF NOT EXISTS superate_extension_probe_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    owner_id TEXT NOT NULL,
                    extension_id TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    corpus_sha256 TEXT NOT NULL,
                    status TEXT NOT NULL,
                    probe_count INTEGER NOT NULL,
                    completed_count INTEGER NOT NULL,
                    error_count INTEGER NOT NULL,
                    nondeterministic INTEGER NOT NULL DEFAULT 0,
                    findings_json TEXT NOT NULL,
                    probe_results_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_superate_extension_probe_owner
                    ON superate_extension_probe_runs(owner_id, extension_id, id DESC);
            """)

    def _ensure_signing_identity(self) -> None:
        if self.key_dir.is_symlink():
            raise SuperateExtensionError("El directorio de claves de extensiones no puede ser un enlace simbólico.")
        self.key_dir.mkdir(parents=True, exist_ok=True)
        if self.private_key.is_symlink() or self.public_key.is_symlink():
            raise SuperateExtensionError("La identidad de firma local no puede usar enlaces simbólicos.")
        if self.private_key.exists() or self.public_key.exists():
            if not (self.private_key.is_file() and self.public_key.is_file()) or self.private_key.stat().st_nlink > 1 or self.public_key.stat().st_nlink > 1:
                raise SuperateExtensionError("La identidad de firma local está incompleta o usa hard links; se bloqueó Superate Extensions.")
        else:
            generate_keypair(self.private_key, self.public_key)
        try:
            self.private_key.chmod(0o600)
            self.public_key.chmod(0o644)
            trust_public_key(self.public_key, self.marketplace.trusted_publishers_dir)
        except OSError as exc:
            raise SuperateExtensionError("No se pudieron asegurar los permisos de la clave de firma local.") from exc

    @staticmethod
    def validate_source(source_code: Any) -> dict[str, Any]:
        if not isinstance(source_code, str) or not source_code.strip():
            raise SuperateExtensionError("El código de la extensión no puede estar vacío.")
        encoded = source_code.encode("utf-8")
        if len(encoded) > _MAX_SOURCE_BYTES:
            raise SuperateExtensionError(f"El código supera el límite de {_MAX_SOURCE_BYTES} bytes.")
        try:
            tree = ast.parse(source_code, filename="extension.py", mode="exec")
        except SyntaxError as exc:
            raise SuperateExtensionError(f"Error de sintaxis en línea {exc.lineno or 0}.") from exc
        except RecursionError as exc:
            raise SuperateExtensionError("El código tiene anidamiento demasiado profundo para analizarlo de forma segura.") from exc
        nodes = list(ast.walk(tree))
        if len(nodes) > _MAX_AST_NODES:
            raise SuperateExtensionError("La extensión supera el límite de complejidad estática.")
        top_level_functions = [node for node in tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]
        if len(top_level_functions) != 1 or not isinstance(top_level_functions[0], ast.FunctionDef) or top_level_functions[0].name != "handle":
            raise SuperateExtensionError("La extensión debe declarar exactamente una función síncrona de nivel superior: handle(payload).")
        handler = top_level_functions[0]
        if handler.decorator_list or handler.returns is not None or handler.args.posonlyargs or any(arg.annotation is not None for arg in handler.args.args) or handler.args.vararg or handler.args.kwarg or handler.args.kwonlyargs or len(handler.args.args) != 1 or handler.args.defaults:
            raise SuperateExtensionError("handle debe aceptar exactamente un argumento posicional y no usar decoradores ni parámetros dinámicos.")
        if handler.args.args[0].arg != "payload":
            raise SuperateExtensionError("El único parámetro de handle debe llamarse payload.")
        for statement in tree.body:
            if statement is handler:
                continue
            if isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Constant) and isinstance(statement.value.value, str):
                continue
            if isinstance(statement, (ast.Import, ast.ImportFrom)):
                continue
            if isinstance(statement, (ast.Assign, ast.AnnAssign)):
                targets = statement.targets if isinstance(statement, ast.Assign) else [statement.target]
                if isinstance(statement, ast.AnnAssign):
                    raise SuperateExtensionError("No se permiten anotaciones de nivel superior en extensiones.")
                if not all(isinstance(target, ast.Name) and not target.id.startswith("_") for target in targets):
                    raise SuperateExtensionError("Solo se permiten constantes simples de nivel superior.")
                try:
                    ast.literal_eval(statement.value)
                except (ValueError, TypeError, SyntaxError):
                    raise SuperateExtensionError("Las asignaciones de nivel superior deben contener solo literales JSON/Python, nunca llamadas.")
                continue
            raise SuperateExtensionError("Solo se permiten imports aprobados, constantes simples y la función handle(payload).")
        for node in nodes:
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                names = [alias.name for alias in node.names] if isinstance(node, ast.Import) else [node.module or ""]
                if isinstance(node, ast.ImportFrom) and node.level:
                    raise SuperateExtensionError("No se permiten imports relativos.")
                for imported in names:
                    root = imported.split(".", 1)[0]
                    if root not in _ALLOWED_IMPORTS:
                        raise SuperateExtensionError(f"Import no permitido en extensiones Superate: {root}.")
            elif isinstance(node, ast.Name) and (node.id in _FORBIDDEN_NAMES or node.id.startswith("__")):
                raise SuperateExtensionError(f"Identificador dinámico o sensible no permitido: {node.id}.")
            elif isinstance(node, ast.Attribute) and node.attr.startswith("__"):
                raise SuperateExtensionError("No se permiten atributos dunder ni introspección de runtime.")
            elif isinstance(node, ast.FunctionDef) and node is not handler:
                raise SuperateExtensionError("No se permiten funciones anidadas ni auxiliares; mantené una única función handle(payload).")
            elif isinstance(node, (ast.Global, ast.Nonlocal, ast.AsyncFunctionDef, ast.Await, ast.Yield, ast.YieldFrom, ast.ClassDef, ast.Lambda)):
                raise SuperateExtensionError(f"Construcción Python no permitida: {type(node).__name__}.")
        return {"status": "valid", "source_sha256": hashlib.sha256(encoded).hexdigest(), "source_bytes": len(encoded), "ast_nodes": len(nodes), "allowed_imports": sorted(_ALLOWED_IMPORTS)}

    def _audit(self, owner_id: str, extension_id: str, action: str, metadata: dict[str, Any]) -> None:
        created = _now()
        body = {"owner_id": owner_id, "extension_id": extension_id, "action": action, "metadata": metadata, "created_at": created}
        with self._lock, self._connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT record_hash FROM superate_extension_audit WHERE owner_id=? ORDER BY id DESC LIMIT 1", (owner_id,)).fetchone()
            previous = row["record_hash"] if row else "0" * 64
            digest = hashlib.sha256((previous + _canonical(body)).encode("utf-8")).hexdigest()
            conn.execute("INSERT INTO superate_extension_audit(owner_id,extension_id,action,metadata_json,previous_hash,record_hash,created_at) VALUES(?,?,?,?,?,?,?)",
                         (owner_id, extension_id, action, _canonical(metadata), previous, digest, created))

    def verify_audit(self, owner_id: str) -> dict[str, Any]:
        owner = _owner(owner_id)
        with self._connection() as conn:
            rows = conn.execute("SELECT * FROM superate_extension_audit WHERE owner_id=? ORDER BY id", (owner,)).fetchall()
        previous = "0" * 64
        for row in rows:
            body = {"owner_id": owner, "extension_id": row["extension_id"], "action": row["action"],
                    "metadata": json.loads(row["metadata_json"]), "created_at": row["created_at"]}
            digest = hashlib.sha256((previous + _canonical(body)).encode("utf-8")).hexdigest()
            if row["previous_hash"] != previous or row["record_hash"] != digest:
                return {"status": "invalid", "checked": len(rows), "failed_record": row["id"]}
            previous = digest
        return {"status": "valid", "checked": len(rows), "head_sha256": previous if rows else None}

    def _build_package(self, owner: str, slug: str, title: str, description: str, version: int, source_code: str) -> tuple[str, str]:
        owner_hash = hashlib.sha256(owner.encode("utf-8")).hexdigest()[:8]
        package_id = f"sx-{owner_hash}-{slug}"
        semver = f"0.{version // 100}.{version % 100}"
        manifest = {
            "id": package_id,
            "name": title[:80],
            "version": semver,
            "description": (description or "Superate isolated extension")[:500],
            "protocol": "simulator",
            "entrypoint": "extension.py:handle",
            "capabilities": ["compute.transform"],
            "permissions": [],
            "publisher": "Nodo Edge Local",
            "license": "UNLICENSED",
            "nodo_sdk_min": "0.65.0",
            "nodo_sdk_max": "1.0.0",
        }
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
            archive.writestr("manifest.json", json.dumps(manifest, ensure_ascii=False, indent=2) + "\n")
            archive.writestr("extension.py", source_code)
            archive.writestr("README.md", f"# {title}\n\nGenerated by Nodo Edge. Executed only by the verified OCI sandbox.\n")
        imported = self.marketplace.import_archive(buffer.getvalue())
        package_key = imported["package_key"]
        folder_name = f"{package_id}__{semver}"
        package_dir = self.marketplace.quarantine / folder_name
        if not package_dir.is_dir() or package_dir.is_symlink():
            raise SuperateExtensionError("No se pudo localizar el paquete en cuarentena.")
        sign_connector_package(package_dir, self.private_key, self.public_key)
        promoted = self.marketplace.promote(package_key)
        if promoted.get("lifecycle") != "catalog" or promoted.get("execution_enabled") is not False:
            raise SuperateExtensionError("El paquete firmado no pudo incorporarse al catálogo seguro.")
        return package_key, hashlib.sha256(source_code.encode("utf-8")).hexdigest()

    def create(self, owner_id: str, slug: str, title: str, source_code: str, description: str = "") -> dict[str, Any]:
        owner = _owner(owner_id)
        if not isinstance(slug, str) or not _SLUG_RE.fullmatch(slug):
            raise SuperateExtensionError("slug debe ser 2-24 caracteres en minúsculas y guiones.")
        if not isinstance(title, str) or not title.strip() or len(title) > 80:
            raise SuperateExtensionError("title debe tener entre 1 y 80 caracteres.")
        if not isinstance(description, str) or len(description) > 500:
            raise SuperateExtensionError("description supera 500 caracteres.")
        checked = self.validate_source(source_code)
        extension_id = "sxe_" + hashlib.sha256(f"{owner}:{slug}".encode()).hexdigest()[:16]
        with self._lock, self._connection() as conn:
            existing = conn.execute("SELECT * FROM superate_extensions WHERE extension_id=?", (extension_id,)).fetchone()
            if existing:
                raise SuperateExtensionError("La extensión ya existe; utilizá update para crear una nueva versión.")
        package_key, digest = self._build_package(owner, slug, title.strip(), description, 1, source_code)
        now = _now()
        with self._connection() as conn:
            conn.execute("INSERT INTO superate_extensions(extension_id,owner_id,slug,title,description,current_version,published_version,status,created_at,updated_at) VALUES(?,?,?,?,?,1,NULL,'draft',?,?)",
                         (extension_id, owner, slug, title.strip(), description, now, now))
            conn.execute("INSERT INTO superate_extension_versions(extension_id,version,package_key,source_sha256,status,created_at) VALUES(?,1,?,?,'draft',?)",
                         (extension_id, package_key, digest, now))
        self._audit(owner, extension_id, "created", {"version": 1, "source_sha256": digest, "source_bytes": checked["source_bytes"]})
        return {"status": "draft", "extension_id": extension_id, "version": 1, "package_key": package_key,
                "source_sha256": digest, "validation": checked, "sandbox_required": True, "next_step": "Run extension test with expected output, then publish."}

    def update(self, owner_id: str, extension_id: str, source_code: str, description: str | None = None) -> dict[str, Any]:
        owner = _owner(owner_id)
        checked = self.validate_source(source_code)
        with self._lock, self._connection() as conn:
            row = conn.execute("SELECT * FROM superate_extensions WHERE extension_id=? AND owner_id=?", (extension_id, owner)).fetchone()
            if not row or row["status"] == "archived":
                raise SuperateExtensionError("Extensión no encontrada o archivada.")
            version = int(row["current_version"]) + 1
            title = row["title"]
            slug = row["slug"]
            desc = description if description is not None else row["description"]
            if not isinstance(desc, str) or len(desc) > 500:
                raise SuperateExtensionError("description supera 500 caracteres.")
        package_key, digest = self._build_package(owner, slug, title, desc, version, source_code)
        now = _now()
        with self._lock, self._connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            current = conn.execute("SELECT current_version FROM superate_extensions WHERE extension_id=? AND owner_id=?", (extension_id, owner)).fetchone()
            if not current or int(current["current_version"]) + 1 != version:
                raise SuperateExtensionError("La extensión cambió durante la actualización; repetí la operación.")
            conn.execute("INSERT INTO superate_extension_versions(extension_id,version,package_key,source_sha256,status,created_at) VALUES(?, ?, ?, ?, 'draft', ?)",
                         (extension_id, version, package_key, digest, now))
            conn.execute("UPDATE superate_extensions SET current_version=?,status='draft',updated_at=? WHERE extension_id=? AND owner_id=?",
                         (version, now, extension_id, owner))
        self._audit(owner, extension_id, "updated", {"version": version, "source_sha256": digest, "source_bytes": checked["source_bytes"]})
        return {"status": "draft", "extension_id": extension_id, "version": version, "package_key": package_key, "source_sha256": digest, "validation": checked}

    def _owned_version(self, owner: str, extension_id: str, version: int | None = None) -> tuple[sqlite3.Row, sqlite3.Row]:
        with self._connection() as conn:
            ext = conn.execute("SELECT * FROM superate_extensions WHERE extension_id=? AND owner_id=?", (extension_id, owner)).fetchone()
            if not ext:
                raise SuperateExtensionError("Extensión no encontrada.")
            version_no = version if version is not None else int(ext["current_version"])
            item = conn.execute("SELECT * FROM superate_extension_versions WHERE extension_id=? AND version=?", (extension_id, version_no)).fetchone()
            if not item:
                raise SuperateExtensionError("Versión de extensión no encontrada.")
            return ext, item

    @staticmethod
    def _normalize_test_cases(cases: Any) -> tuple[list[dict[str, Any]], str]:
        if not isinstance(cases, list) or not 1 <= len(cases) <= 16:
            raise SuperateExtensionError("cases debe contener entre 1 y 16 casos de prueba.")
        normalized: list[dict[str, Any]] = []
        digests: list[dict[str, str]] = []
        total_bytes = 0
        for index, case in enumerate(cases, start=1):
            if not isinstance(case, dict) or set(case) != {"inputs", "expected"}:
                raise SuperateExtensionError(f"El caso {index} debe contener exactamente inputs y expected.")
            inputs, expected = case.get("inputs"), case.get("expected")
            if not isinstance(inputs, dict) or not isinstance(expected, dict):
                raise SuperateExtensionError(f"inputs y expected del caso {index} deben ser objetos JSON.")
            try:
                inputs_bytes = _canonical(inputs).encode("utf-8")
                expected_bytes = _canonical(expected).encode("utf-8")
            except (TypeError, ValueError) as exc:
                raise SuperateExtensionError(f"El caso {index} contiene valores que no son JSON válido.") from exc
            if len(inputs_bytes) > _MAX_INPUT_BYTES:
                raise SuperateExtensionError(f"Las entradas del caso {index} superan {_MAX_INPUT_BYTES} bytes.")
            if len(expected_bytes) > _MAX_OUTPUT_BYTES:
                raise SuperateExtensionError(f"La salida esperada del caso {index} supera {_MAX_OUTPUT_BYTES} bytes.")
            total_bytes += len(inputs_bytes) + len(expected_bytes)
            if total_bytes > 384 * 1024:
                raise SuperateExtensionError("La batería supera el presupuesto total de 384 KiB.")
            input_hash = hashlib.sha256(inputs_bytes).hexdigest()
            expected_hash = hashlib.sha256(expected_bytes).hexdigest()
            digests.append({"inputs_sha256": input_hash, "expected_sha256": expected_hash})
            normalized.append({"inputs": inputs, "expected": expected, "inputs_sha256": input_hash, "expected_sha256": expected_hash})
        suite_hash = hashlib.sha256(_canonical(digests).encode("utf-8")).hexdigest()
        return normalized, suite_hash

    def test_suite(self, owner_id: str, extension_id: str, cases: list[dict[str, Any]], *, _include_first_result: bool = False) -> dict[str, Any]:
        """Run a bounded multi-case acceptance suite against one immutable version.

        Test payloads/results are processed in memory only. SQLite receives only
        per-case hashes, pass/fail flags and timing metadata.
        """
        owner = _owner(owner_id)
        normalized, suite_hash = self._normalize_test_cases(cases)
        ext, version = self._owned_version(owner, extension_id)
        if ext["status"] == "archived":
            raise SuperateExtensionError("La extensión está archivada.")
        sandbox_status = self.sandbox.status()
        if sandbox_status.get("execution_enabled") is not True:
            raise SandboxError("El sandbox OCI no está listo y atestado. No se ejecutará código de extensión en el proceso principal.")
        case_results: list[dict[str, Any]] = []
        passed_count = 0
        total_duration = 0.0
        first_actual: dict[str, Any] | None = None
        started = time.monotonic()
        for index, case in enumerate(normalized, start=1):
            execution_error = False
            try:
                result = self.sandbox.run_package(version["package_key"], case["inputs"])
            except SandboxError:
                # Runtime errors become failed cases without exposing container stderr,
                # source paths, raw inputs or arbitrary exception messages.
                result = None
                execution_error = True
            actual = result.get("result") if isinstance(result, dict) else None
            if index == 1 and isinstance(actual, dict):
                first_actual = actual
            completed = isinstance(result, dict) and result.get("status") == "completed" and isinstance(actual, dict)
            passed = bool(completed and actual == case["expected"])
            duration = result.get("duration_ms", 0) if isinstance(result, dict) else 0
            if isinstance(duration, bool) or not isinstance(duration, (int, float)) or duration < 0 or duration != duration:
                duration = 0.0
            duration = round(float(duration), 3)
            total_duration += duration
            if passed:
                passed_count += 1
            output_hash = hashlib.sha256(_canonical(actual if isinstance(actual, dict) else {}).encode("utf-8")).hexdigest()
            case_result = {"case": index, "status": "passed" if passed else "failed", "duration_ms": duration, "output_sha256": output_hash}
            if execution_error:
                case_result["error_code"] = "sandbox_execution_error"
            case_results.append(case_result)
        wall_duration = round((time.monotonic() - started) * 1000, 3)
        all_passed = passed_count == len(normalized)
        with self._lock, self._connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            current = conn.execute("SELECT current_version,status FROM superate_extensions WHERE extension_id=? AND owner_id=?", (extension_id, owner)).fetchone()
            stale = not current or int(current["current_version"]) != int(version["version"]) or current["status"] == "archived"
            status = "stale" if stale else ("passed" if all_passed else "failed")
            conn.execute("UPDATE superate_extension_versions SET last_test_ok=?,last_test_sha256=? WHERE extension_id=? AND version=?",
                         (1 if all_passed else 0, suite_hash, extension_id, version["version"]))
            conn.execute("INSERT INTO superate_extension_test_runs(owner_id,extension_id,version,test_suite_sha256,status,case_count,passed_count,total_duration_ms,case_results_json,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                         (owner, extension_id, version["version"], suite_hash, status, len(normalized), passed_count, total_duration, _canonical(case_results), _now()))
        self._audit(owner, extension_id, "test_suite_" + status, {"version": int(version["version"]), "suite_sha256": suite_hash, "case_count": len(normalized), "passed_count": passed_count, "total_duration_ms": round(total_duration, 3), "wall_duration_ms": wall_duration})
        response = {"status": status, "extension_id": extension_id, "version": int(version["version"]), "case_count": len(normalized),
                    "passed_count": passed_count, "failed_count": len(normalized) - passed_count, "suite_sha256": suite_hash,
                    "total_duration_ms": round(total_duration, 3), "wall_duration_ms": wall_duration, "case_results": case_results,
                    "sandboxed": True, "stale_version": stale}
        if _include_first_result and status == "passed" and first_actual is not None:
            response["result"] = first_actual
        return response

    def test(self, owner_id: str, extension_id: str, inputs: dict[str, Any], expected: dict[str, Any]) -> dict[str, Any]:
        """Backward-compatible single-case test API, implemented by the suite runner."""
        suite = self.test_suite(owner_id, extension_id, [{"inputs": inputs, "expected": expected}], _include_first_result=True)
        ok = suite["status"] == "passed"
        return {"status": "passed" if ok else suite["status"], "extension_id": extension_id, "version": suite["version"],
                "expected_match": ok, "result": suite.get("result", {"mismatch": True}),
                "test_sha256": suite["suite_sha256"], "duration_ms": suite["total_duration_ms"], "sandboxed": True}

    def compare_versions(self, owner_id: str, extension_id: str, base_version: int, candidate_version: int,
                         cases: list[dict[str, Any]]) -> dict[str, Any]:
        """Compare two immutable versions on identical test vectors; never promotes either one."""
        owner = _owner(owner_id)
        if isinstance(base_version, bool) or not isinstance(base_version, int) or base_version < 1:
            raise SuperateExtensionError("base_version debe ser un entero positivo.")
        if isinstance(candidate_version, bool) or not isinstance(candidate_version, int) or candidate_version < 1:
            raise SuperateExtensionError("candidate_version debe ser un entero positivo.")
        if base_version == candidate_version:
            raise SuperateExtensionError("Las versiones base y candidata deben ser diferentes.")
        normalized, suite_hash = self._normalize_test_cases(cases)
        ext, base = self._owned_version(owner, extension_id, base_version)
        _, candidate = self._owned_version(owner, extension_id, candidate_version)
        if ext["status"] == "archived":
            raise SuperateExtensionError("La extensión está archivada.")
        if self.sandbox.status().get("execution_enabled") is not True:
            raise SandboxError("Sandbox OCI no disponible/atestado; la comparación fue rechazada sin fallback.")
        base_durations: list[float] = []
        candidate_durations: list[float] = []
        base_passed = 0
        candidate_passed = 0
        base_execution_errors = 0
        candidate_execution_errors = 0
        for index, case in enumerate(normalized):
            # Alternate order to reduce systematic warm-up bias.
            ordered = (("base", base), ("candidate", candidate)) if index % 2 == 0 else (("candidate", candidate), ("base", base))
            outcomes: dict[str, tuple[bool, float, bool]] = {}
            for label, version_row in ordered:
                execution_error = False
                try:
                    result = self.sandbox.run_package(version_row["package_key"], case["inputs"])
                except SandboxError:
                    result = None
                    execution_error = True
                actual = result.get("result") if isinstance(result, dict) else None
                passed = bool(isinstance(result, dict) and result.get("status") == "completed" and isinstance(actual, dict) and actual == case["expected"])
                duration = result.get("duration_ms", 0) if isinstance(result, dict) else 0
                if isinstance(duration, bool) or not isinstance(duration, (int, float)) or duration < 0 or duration != duration:
                    duration = 0.0
                outcomes[label] = (passed, float(duration), execution_error)
            if outcomes["base"][0]:
                base_passed += 1
            if outcomes["candidate"][0]:
                candidate_passed += 1
            if outcomes["base"][2]:
                base_execution_errors += 1
            if outcomes["candidate"][2]:
                candidate_execution_errors += 1
            if not outcomes["base"][2]:
                base_durations.append(outcomes["base"][1])
            if not outcomes["candidate"][2]:
                candidate_durations.append(outcomes["candidate"][1])
        base_median = float(statistics.median(base_durations)) if base_durations else None
        candidate_median = float(statistics.median(candidate_durations)) if candidate_durations else None
        speed_delta = round(((base_median - candidate_median) / base_median) * 100, 2) if base_median is not None and candidate_median is not None and base_median > 0 else None
        if candidate_passed > base_passed:
            correctness_decision = "candidate_improved_correctness"
        elif candidate_passed < base_passed:
            correctness_decision = "candidate_regressed_correctness"
        else:
            correctness_decision = "candidate_same_correctness"
        result = {"status": "compared", "extension_id": extension_id, "base_version": base_version, "candidate_version": candidate_version,
                  "suite_sha256": suite_hash, "case_count": len(normalized), "base_passed": base_passed,
                  "candidate_passed": candidate_passed, "base_execution_errors": base_execution_errors,
                  "candidate_execution_errors": candidate_execution_errors, "base_timing_samples": len(base_durations),
                  "candidate_timing_samples": len(candidate_durations), "base_median_duration_ms": base_median,
                  "candidate_median_duration_ms": candidate_median, "candidate_speed_delta_percent": speed_delta,
                  "promotion_decision": correctness_decision,
                  "promotion_automatic": False, "timing_is_informational": True, "sandboxed": True}
        self._audit(owner, extension_id, "versions_compared", {key: value for key, value in result.items() if key not in {"status", "sandboxed", "timing_is_informational", "promotion_automatic"}})
        return result



    def adversarial_probe_history(self, owner_id: str, extension_id: str | None = None, limit: int = 20) -> dict[str, Any]:
        owner = _owner(owner_id)
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise SuperateExtensionError("limit debe estar entre 1 y 100.")
        if extension_id is not None:
            self._owned_version(owner, extension_id)
        with self._connection() as conn:
            if extension_id is None:
                rows = conn.execute("SELECT * FROM superate_extension_probe_runs WHERE owner_id=? ORDER BY id DESC LIMIT ?",
                                    (owner, limit)).fetchall()
            else:
                rows = conn.execute("SELECT * FROM superate_extension_probe_runs WHERE owner_id=? AND extension_id=? ORDER BY id DESC LIMIT ?",
                                    (owner, extension_id, limit)).fetchall()
        return {"runs": [{"id": row["id"], "extension_id": row["extension_id"], "version": row["version"],
                          "corpus_sha256": row["corpus_sha256"], "status": row["status"], "probe_count": row["probe_count"],
                          "completed_count": row["completed_count"], "error_count": row["error_count"],
                          "nondeterministic": bool(row["nondeterministic"]), "findings": json.loads(row["findings_json"]),
                          "probe_results": json.loads(row["probe_results_json"]), "created_at": row["created_at"]} for row in rows],
                "count": len(rows)}

    def test_history(self, owner_id: str, extension_id: str | None = None, limit: int = 20) -> dict[str, Any]:
        owner = _owner(owner_id)
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise SuperateExtensionError("limit debe estar entre 1 y 100.")
        if extension_id is not None:
            self._owned_version(owner, extension_id)
        with self._connection() as conn:
            if extension_id is None:
                rows = conn.execute("SELECT * FROM superate_extension_test_runs WHERE owner_id=? ORDER BY id DESC LIMIT ?", (owner, limit)).fetchall()
            else:
                rows = conn.execute("SELECT * FROM superate_extension_test_runs WHERE owner_id=? AND extension_id=? ORDER BY id DESC LIMIT ?", (owner, extension_id, limit)).fetchall()
        return {"runs": [{"id": row["id"], "extension_id": row["extension_id"], "version": row["version"],
                          "suite_sha256": row["test_suite_sha256"], "status": row["status"], "case_count": row["case_count"],
                          "passed_count": row["passed_count"], "total_duration_ms": row["total_duration_ms"],
                          "case_results": json.loads(row["case_results_json"]), "created_at": row["created_at"]} for row in rows],
                "count": len(rows)}

    def publish(self, owner_id: str, extension_id: str) -> dict[str, Any]:
        owner = _owner(owner_id)
        with self._lock, self._connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            ext = conn.execute("SELECT * FROM superate_extensions WHERE extension_id=? AND owner_id=?", (extension_id, owner)).fetchone()
            if not ext or ext["status"] == "archived":
                raise SuperateExtensionError("Extensión no encontrada o archivada.")
            version = conn.execute("SELECT * FROM superate_extension_versions WHERE extension_id=? AND version=?", (extension_id, ext["current_version"])).fetchone()
            if not version or int(version["last_test_ok"]) != 1:
                raise SuperateExtensionError("La versión actual necesita una prueba de sandbox aprobada antes de publicar.")
            conn.execute("UPDATE superate_extension_versions SET status='published' WHERE extension_id=? AND version=?", (extension_id, ext["current_version"]))
            conn.execute("UPDATE superate_extensions SET published_version=current_version,status='published',updated_at=? WHERE extension_id=? AND owner_id=?",
                         (_now(), extension_id, owner))
            version_no = int(ext["current_version"])
        self._audit(owner, extension_id, "published", {"version": version_no})
        return {"status": "published", "extension_id": extension_id, "version": version_no, "command": "nodo_superate_extension_run"}

    def run(self, owner_id: str, extension_id: str, inputs: dict[str, Any]) -> dict[str, Any]:
        owner = _owner(owner_id)
        if not isinstance(inputs, dict) or len(_canonical(inputs).encode()) > _MAX_INPUT_BYTES:
            raise SuperateExtensionError("inputs debe ser un objeto JSON de hasta 16 KiB.")
        ext, version = self._owned_version(owner, extension_id)
        if ext["status"] != "published" or int(ext["published_version"] or 0) != int(version["version"]):
            raise SuperateExtensionError("Solo se puede ejecutar la versión publicada actual.")
        sandbox_status = self.sandbox.status()
        if sandbox_status.get("execution_enabled") is not True:
            raise SandboxError("Sandbox OCI no disponible/atestado; ejecución rechazada sin fallback.")
        result = self.sandbox.run_package(version["package_key"], inputs)
        self._audit(owner, extension_id, "executed", {"version": version["version"], "status": result.get("status"), "duration_ms": result.get("duration_ms")})
        # Do not persist or echo arbitrary source inputs in audit records.
        return {"extension_id": extension_id, "version": version["version"], **result}

    def list(self, owner_id: str, limit: int = 50) -> dict[str, Any]:
        owner = _owner(owner_id)
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise SuperateExtensionError("limit debe estar entre 1 y 100.")
        with self._connection() as conn:
            rows = conn.execute("SELECT * FROM superate_extensions WHERE owner_id=? ORDER BY updated_at DESC LIMIT ?", (owner, limit)).fetchall()
            result = []
            for row in rows:
                versions = conn.execute("SELECT version,source_sha256,status,last_test_ok,last_test_sha256,created_at FROM superate_extension_versions WHERE extension_id=? ORDER BY version DESC", (row["extension_id"],)).fetchall()
                result.append({"extension_id": row["extension_id"], "slug": row["slug"], "title": row["title"], "description": row["description"],
                               "current_version": row["current_version"], "published_version": row["published_version"], "status": row["status"],
                               "versions": [dict(item) for item in versions]})
        return {"extensions": result, "count": len(result)}

    def archive(self, owner_id: str, extension_id: str) -> dict[str, Any]:
        owner = _owner(owner_id)
        with self._connection() as conn:
            cursor = conn.execute("UPDATE superate_extensions SET status='archived',updated_at=? WHERE extension_id=? AND owner_id=?", (_now(), extension_id, owner))
            if cursor.rowcount != 1:
                raise SuperateExtensionError("Extensión no encontrada.")
        self._audit(owner, extension_id, "archived", {})
        return {"status": "archived", "extension_id": extension_id}
