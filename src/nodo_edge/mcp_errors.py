"""Bounded, actionable public errors for REST and MCP tool callers."""
from __future__ import annotations

import re
from typing import Any

_ABSOLUTE_PATH_PATTERNS = (
    re.compile(r"(?i)(?<![A-Za-z0-9])(?:[A-Z]:\\)(?:[^\\\s\"'<>|]+\\)*[^\\\s\"'<>|]*"),
    re.compile(r"(?<![:A-Za-z0-9])/(?:[^/\s\"'<>|,;]+/)*[^/\s\"'<>|,;]+"),
)


def sanitize_error_message(value: Any, limit: int = 600) -> str:
    message = str(value or "").replace("\x00", " ").replace("\r", " ").replace("\n", " ")
    message = _redact_secret_text(message)
    for pattern in _ABSOLUTE_PATH_PATTERNS:
        message = pattern.sub("[ruta interna]", message)
    message = re.sub(r"\s+", " ", message).strip()
    return message[:max(80, min(int(limit), 1000))]



_ERROR_TEXT_KEYS = frozenset({"error", "errors", "message", "detail", "reason", "stderr", "traceback", "stacktrace", "stack_trace"})
_SECRET_PATTERNS = (
    re.compile(r"(?i)(\b(?:authorization\s*[:=]\s*)?bearer\s+)[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"(?i)(\b(?:api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|password|passwd|secret)\s*[:=]\s*)[^\s,;]+"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
)


def _redact_secret_text(message: str) -> str:
    for index, pattern in enumerate(_SECRET_PATTERNS):
        replacement = r"\1[secreto oculto]" if index in {0, 1} else "[credencial oculta]"
        message = pattern.sub(replacement, message)
    return message

def sanitize_tool_result_errors(payload: Any, *, _depth: int = 0) -> Any:
    """Copy a tool result while redacting absolute host paths in error-like fields.

    Success-path fields such as project-relative artifact paths are preserved.
    The traversal is bounded to avoid turning response sanitation into a DoS vector.
    """
    if _depth > 16:
        return "[contenido anidado omitido]"
    if isinstance(payload, dict):
        cleaned: dict[str, Any] = {}
        for index, (key, value) in enumerate(payload.items()):
            if index >= 10_000:
                cleaned["_nodo_sanitization_truncated"] = True
                break
            normalized = str(key).casefold() if isinstance(key, str) else ""
            if normalized in {"traceback", "stacktrace", "stack_trace"}:
                cleaned["stack_trace_redacted"] = True
            elif normalized in _ERROR_TEXT_KEYS and isinstance(value, str):
                cleaned[key] = sanitize_error_message(value, limit=1000)
            elif normalized in _ERROR_TEXT_KEYS and isinstance(value, (list, tuple)):
                cleaned[key] = [sanitize_error_message(item, limit=1000) if isinstance(item, str)
                                else sanitize_tool_result_errors(item, _depth=_depth + 1)
                                for item in value[:10_000]]
            else:
                cleaned[key] = sanitize_tool_result_errors(value, _depth=_depth + 1) if isinstance(value, (dict, list, tuple)) else value
        return cleaned
    if isinstance(payload, (list, tuple)):
        return [sanitize_tool_result_errors(item, _depth=_depth + 1) if isinstance(item, (dict, list, tuple)) else item for item in payload[:10_000]]
    return payload


def tool_error_payload(tool_name: str, exc: BaseException) -> dict[str, Any]:
    name = str(tool_name or "tool")[:120]
    kind = type(exc).__name__
    message = sanitize_error_message(exc) or kind
    if isinstance(exc, PermissionError):
        code = "permission_denied"
        next_steps = ["Revisá los scopes de la credencial en Accesos IA.", "Pedí al propietario que conceda el permiso mínimo necesario; no uses el token administrador como atajo."]
        limitations = ["La operación no se ejecutó porque el principal no está autorizado."]
    elif kind == "ObjectiveOrchestratorError" and "approval" in message.casefold():
        code = "human_approval_required"
        next_steps = ["Abrí el objetivo en la pantalla de revisión.", "Solicitá una aprobación humana explícita y reintentá el despacho con la revisión vigente."]
        limitations = ["No se despacharon tareas ni se invocaron proveedores porque falta la aprobación humana."]
    elif isinstance(exc, (FileExistsError,)) or "already exists" in message.casefold():
        code = "resource_conflict"
        next_steps = ["Elegí un asset_id o nombre nuevo.", "Inspeccioná el recurso existente antes de decidir si debe conservarse o versionarse."]
        limitations = ["NODO no sobrescribe automáticamente el recurso existente."]
    elif isinstance(exc, FileNotFoundError):
        code = "resource_not_found"
        next_steps = ["Comprobá project_id y la ruta relativa al proyecto.", "Listá los archivos del proyecto antes de reintentar."]
        limitations = ["No se revelan rutas internas del servidor."]
    elif isinstance(exc, TimeoutError):
        code = "operation_timeout"
        next_steps = ["Reducí el tamaño o la calidad de la tarea.", "Comprobá el estado del proceso o servicio antes de reintentar para evitar duplicar efectos."]
        limitations = ["El timeout no demuestra que una operación externa no haya terminado."]
    elif isinstance(exc, OSError):
        code = "io_error"
        next_steps = ["Comprobá permisos, espacio disponible y que el archivo no esté bloqueado.", "Volvé a ejecutar el diagnóstico del entorno y reintentá solo después de verificar el estado del recurso."]
        limitations = ["El detalle del sistema de archivos se oculta para no exponer rutas internas."]
    elif isinstance(exc, (ValueError, TypeError)):
        code = "invalid_arguments_or_state"
        next_steps = ["Consultá nodo_tool_describe para revisar el esquema y sus ejemplos.", "Corregí los parámetros indicados y volvé a intentar."]
        limitations = ["La validación ocurrió antes de completar la operación."]
    else:
        code = "tool_execution_failed"
        next_steps = ["Revisá los logs locales de NODO usando el identificador de herramienta.", "Ejecutá una prueba de diagnóstico de solo lectura antes de repetir la operación."]
        limitations = ["Se ocultan detalles internos, trazas y rutas del servidor."]
    return {
        "schema": "nodo.tool-error.v1", "ok": False, "status": "error",
        "error": {"code": code, "type": kind, "message": message, "tool": name},
        "next_steps": next_steps, "limitations": limitations,
        "evidence": {"tool": name, "exception_type": kind, "execution_completed": False, "server_paths_redacted": True},
    }
