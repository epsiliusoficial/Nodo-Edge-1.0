from __future__ import annotations

import ast
import csv
import difflib
import hashlib
import io
import json
import math
import re
import statistics
import tomllib
from collections import Counter
from pathlib import Path
from typing import Any


SPECIALIST_TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {"name": "cyber_project_secret_scan", "description": "Busca credenciales y claves privadas candidatas en archivos de un proyecto NODO. Solo lectura; nunca devuelve valores detectados, únicamente ruta, línea, tipo y recomendación. No contacta servicios externos.", "inputSchema": {"type": "object", "properties": {"project_id": {"type": "string"}}, "required": ["project_id"], "additionalProperties": False}},
    {"name": "cyber_dependency_inventory", "description": "Inventaría dependencias declaradas en package.json, pyproject.toml y requirements*.txt; identifica rangos no fijados. No descarga paquetes ni consulta CVE, por lo que no afirma que una versión sea vulnerable o segura.", "inputSchema": {"type": "object", "properties": {"project_id": {"type": "string"}}, "required": ["project_id"], "additionalProperties": False}},
    {"name": "cyber_security_headers_review", "description": "Revisa cabeceras HTTP, política CORS y flags de cookies aportados por el usuario contra recomendaciones defensivas. No realiza solicitudes HTTP ni escanea dominios.", "inputSchema": {"type": "object", "properties": {"headers": {"type": "object", "additionalProperties": {"type": "string", "maxLength": 4000}}, "https": {"type": "boolean", "default": True}, "cors_allow_origin": {"type": "string", "maxLength": 500}, "cookie_flags": {"type": "object", "properties": {"secure": {"type": "boolean"}, "httpOnly": {"type": "boolean"}, "sameSite": {"type": "string", "enum": ["strict", "lax", "none", "unset"]}}, "additionalProperties": False}}, "required": ["headers"], "additionalProperties": False}},
    {"name": "cyber_hash_project_file", "description": "Calcula SHA-256 o SHA-512 de un archivo dentro del workspace del proyecto y opcionalmente compara un hash esperado. Solo lectura, rutas confinadas al proyecto.", "inputSchema": {"type": "object", "properties": {"project_id": {"type": "string"}, "path": {"type": "string", "maxLength": 240}, "algorithm": {"type": "string", "enum": ["sha256", "sha512"], "default": "sha256"}, "expected_hash": {"type": "string", "pattern": "^[a-fA-F0-9]{64,128}$"}}, "required": ["project_id", "path"], "additionalProperties": False}},
    {"name": "cyber_threat_model", "description": "Genera un modelo de amenazas STRIDE inicial a partir de una descripción, activos y puntos de entrada. Es una guía de revisión defensiva, no una certificación ni un pentest.", "inputSchema": {"type": "object", "properties": {"application": {"type": "string", "minLength": 10, "maxLength": 3000}, "assets": {"type": "array", "items": {"type": "string", "minLength": 1, "maxLength": 120}, "maxItems": 12}, "entry_points": {"type": "array", "items": {"type": "string", "minLength": 1, "maxLength": 120}, "maxItems": 12}}, "required": ["application"], "additionalProperties": False}},
    {"name": "cyber_incident_triage", "description": "Clasifica señales defensivas en logs pegados por el operador, redacta posibles secretos y propone prioridades de investigación. No ejecuta comandos, no contacta hosts y no identifica personas.", "inputSchema": {"type": "object", "properties": {"log_text": {"type": "string", "minLength": 1, "maxLength": 20000}}, "required": ["log_text"], "additionalProperties": False}},
    {"name": "cyber_authorized_lab_plan", "description": "Prepara una práctica educativa segura para un laboratorio aislado o plataforma CTF autorizada. Rechaza objetivos reales de terceros y no incluye cadenas de explotación, payloads ni instrucciones de intrusión.", "inputSchema": {"type": "object", "properties": {"objective": {"type": "string", "enum": ["web_security_basics", "secure_coding", "network_defense", "incident_response", "cloud_configuration"]}, "environment": {"type": "string", "enum": ["local_isolated", "docker_lab", "authorized_ctf"]}, "authorization_confirmed": {"type": "boolean"}}, "required": ["objective", "environment", "authorization_confirmed"], "additionalProperties": False}},
    {"name": "study_notes_summary", "description": "Crea un resumen extractivo y palabras clave desde apuntes aportados. No inventa fuentes ni hechos; muestra que el resumen se deriva del texto recibido.", "inputSchema": {"type": "object", "properties": {"notes": {"type": "string", "minLength": 30, "maxLength": 30000}, "max_bullets": {"type": "integer", "minimum": 3, "maximum": 12, "default": 6}}, "required": ["notes"], "additionalProperties": False}},
    {"name": "study_flashcards_generate", "description": "Convierte apuntes en tarjetas de estudio a partir de definiciones, encabezados y conceptos detectables. Cada tarjeta conserva una cita breve del texto original para que el estudiante pueda verificarla.", "inputSchema": {"type": "object", "properties": {"notes": {"type": "string", "minLength": 30, "maxLength": 30000}, "max_cards": {"type": "integer", "minimum": 1, "maximum": 30, "default": 12}}, "required": ["notes"], "additionalProperties": False}},
    {"name": "study_quiz_generate", "description": "Genera preguntas de repaso desde apuntes provistos. Usa respuesta corta cuando no hay distractores fiables, y nunca presenta contenido inventado como si estuviera en los apuntes.", "inputSchema": {"type": "object", "properties": {"notes": {"type": "string", "minLength": 30, "maxLength": 30000}, "question_count": {"type": "integer", "minimum": 1, "maximum": 20, "default": 8}}, "required": ["notes"], "additionalProperties": False}},
    {"name": "study_citation_format", "description": "Formatea una referencia bibliográfica con los datos suministrados en APA 7, IEEE o BibTeX. No busca fuentes ni completa datos faltantes por inferencia.", "inputSchema": {"type": "object", "properties": {"authors": {"type": "array", "items": {"type": "string", "minLength": 1, "maxLength": 100}, "minItems": 1, "maxItems": 20}, "year": {"type": "string", "minLength": 1, "maxLength": 20}, "title": {"type": "string", "minLength": 1, "maxLength": 500}, "source": {"type": "string", "maxLength": 300}, "publisher": {"type": "string", "maxLength": 200}, "url": {"type": "string", "maxLength": 1000}, "doi": {"type": "string", "maxLength": 200}, "style": {"type": "string", "enum": ["apa7", "ieee", "bibtex"], "default": "apa7"}}, "required": ["authors", "year", "title", "style"], "additionalProperties": False}},
    {"name": "study_plan_create", "description": "Construye un plan de estudio con repasos espaciados, bloques diarios y distribución de temas. Usa días restantes aportados; no crea alarmas ni modifica calendarios.", "inputSchema": {"type": "object", "properties": {"topics": {"type": "array", "items": {"type": "string", "minLength": 1, "maxLength": 160}, "minItems": 1, "maxItems": 20}, "days_until_exam": {"type": "integer", "minimum": 1, "maximum": 365}, "minutes_per_day": {"type": "integer", "minimum": 10, "maximum": 600, "default": 90}, "confidence": {"type": "string", "enum": ["low", "medium", "high"], "default": "medium"}}, "required": ["topics", "days_until_exam"], "additionalProperties": False}},
    {"name": "study_grade_calculate", "description": "Calcula promedio ponderado y nota necesaria en el porcentaje pendiente para alcanzar una meta. Requiere pesos y calificaciones proporcionados; no altera registros académicos.", "inputSchema": {"type": "object", "properties": {"assessments": {"type": "array", "minItems": 1, "maxItems": 30, "items": {"type": "object", "properties": {"name": {"type": "string", "minLength": 1, "maxLength": 80}, "score": {"type": "number", "minimum": 0, "maximum": 100}, "weight": {"type": "number", "minimum": 0.0001, "maximum": 100}}, "required": ["name", "score", "weight"], "additionalProperties": False}}, "target_grade": {"type": "number", "minimum": 0, "maximum": 100}}, "required": ["assessments", "target_grade"], "additionalProperties": False}},
    {"name": "study_math_calculate", "description": "Calculadora matemática offline con aritmética, paréntesis y potencias acotadas. Evalúa un AST permitido, nunca usa eval ni ejecuta código arbitrario.", "inputSchema": {"type": "object", "properties": {"expression": {"type": "string", "minLength": 1, "maxLength": 200}}, "required": ["expression"], "additionalProperties": False}},
    {"name": "study_research_outline", "description": "Crea un esquema de investigación académica con problema, objetivos, método posible, límites y verificación de fuentes. No inventa bibliografía ni resultados.", "inputSchema": {"type": "object", "properties": {"topic": {"type": "string", "minLength": 5, "maxLength": 500}, "discipline": {"type": "string", "maxLength": 120}, "research_question": {"type": "string", "maxLength": 500}}, "required": ["topic"], "additionalProperties": False}},
    {"name": "utility_unit_convert", "description": "Convierte unidades comunes de longitud, masa, volumen, tiempo y almacenamiento digital con factores explícitos. No consulta servicios externos.", "inputSchema": {"type": "object", "properties": {"value": {"type": "number"}, "from_unit": {"type": "string", "enum": ["mm", "cm", "m", "km", "in", "ft", "mi", "mg", "g", "kg", "lb", "ml", "l", "m3", "gal_us", "s", "min", "h", "day", "B", "kB", "MB", "GB", "KiB", "MiB", "GiB"]}, "to_unit": {"type": "string", "enum": ["mm", "cm", "m", "km", "in", "ft", "mi", "mg", "g", "kg", "lb", "ml", "l", "m3", "gal_us", "s", "min", "h", "day", "B", "kB", "MB", "GB", "KiB", "MiB", "GiB"]}}, "required": ["value", "from_unit", "to_unit"], "additionalProperties": False}},
    {"name": "utility_text_analyze", "description": "Analiza texto sin enviarlo a servicios externos: conteos, tiempo de lectura estimado, frases y términos frecuentes. No guarda el contenido.", "inputSchema": {"type": "object", "properties": {"text": {"type": "string", "minLength": 1, "maxLength": 30000}, "reading_wpm": {"type": "integer", "minimum": 80, "maximum": 500, "default": 220}}, "required": ["text"], "additionalProperties": False}},
    {"name": "cyber_static_code_audit", "description": "Analiza estáticamente código Python, JavaScript y TypeScript del proyecto local para detectar patrones de riesgo frecuentes. No ejecuta el código, no hace pruebas de intrusión ni afirma cobertura exhaustiva; devuelve archivo, línea, regla, severidad y corrección recomendada, sin fragmentos de código.", "inputSchema": {"type": "object", "properties": {"project_id": {"type": "string"}, "max_files": {"type": "integer", "minimum": 1, "maximum": 500, "default": 250}}, "required": ["project_id"], "additionalProperties": False}},
    {"name": "cyber_configuration_audit", "description": "Revisa configuraciones locales de Docker, Kubernetes, Python, Node y variables de entorno para detectar opciones inseguras comunes. Solo lectura; no inspecciona servicios remotos ni corrige archivos automáticamente.", "inputSchema": {"type": "object", "properties": {"project_id": {"type": "string"}, "max_files": {"type": "integer", "minimum": 1, "maximum": 500, "default": 250}}, "required": ["project_id"], "additionalProperties": False}},
    {"name": "cyber_lab_exercise", "description": "Genera un ejercicio práctico de seguridad para un laboratorio aislado/CTF autorizado, con tareas, criterios de seguridad y rúbrica. No proporciona exploits, objetivos externos ni ejecuta código; el aprendizaje se realiza en el laboratorio propio.", "inputSchema": {"type": "object", "properties": {"objective": {"type": "string", "enum": ["input_validation", "authentication_sessions", "secrets_management", "dependency_integrity", "incident_triage", "secure_headers"]}, "environment": {"type": "string", "enum": ["local_isolated", "docker_lab", "authorized_ctf"]}, "difficulty": {"type": "string", "enum": ["beginner", "intermediate"]}, "authorization_confirmed": {"type": "boolean"}}, "required": ["objective", "environment", "difficulty", "authorization_confirmed"], "additionalProperties": False}},
    {"name": "cyber_lab_exercise_review", "description": "Realiza un autocontrol orientativo de una respuesta a un ejercicio defensivo mediante criterios explícitos y coincidencias transparentes. No certifica competencias, no ejecuta pruebas y no almacena respuestas.", "inputSchema": {"type": "object", "properties": {"exercise_id": {"type": "string", "minLength": 8, "maxLength": 64}, "objective": {"type": "string", "enum": ["input_validation", "authentication_sessions", "secrets_management", "dependency_integrity", "incident_triage", "secure_headers"]}, "response": {"type": "string", "minLength": 20, "maxLength": 8000}}, "required": ["exercise_id", "objective", "response"], "additionalProperties": False}},
    {"name": "cyber_project_risk_assessment", "description": "Correlaciona el análisis estático, configuraciones y secretos del workspace local en un informe priorizado por contexto y rutas compartidas. No ejecuta código ni realiza actividad de red; los puntajes son heurísticos y requieren revisión humana.", "inputSchema": {"type": "object", "properties": {"project_id": {"type": "string"}, "max_files": {"type": "integer", "minimum": 1, "maximum": 500, "default": 250}}, "required": ["project_id"], "additionalProperties": False}},
    {"name": "cyber_patch_preview", "description": "Genera una vista previa diff de un cambio propuesto por el operador sobre un archivo de código propio del workspace. No escribe el archivo ni ejecuta el parche; incluye hash base para revisión y control de concurrencia. Los secretos detectados se redactan en el diff.", "inputSchema": {"type": "object", "properties": {"project_id": {"type": "string"}, "path": {"type": "string", "minLength": 1, "maxLength": 240}, "start_line": {"type": "integer", "minimum": 1}, "end_line": {"type": "integer", "minimum": 1}, "replacement_content": {"type": "string", "maxLength": 16000}, "expected_base_sha256": {"type": "string", "pattern": "^[a-fA-F0-9]{64}$"}}, "required": ["project_id", "path", "start_line", "end_line", "replacement_content"], "additionalProperties": False}},
    {"name": "cyber_verification_plan", "description": "Convierte hallazgos de auditoría local en un plan de pruebas de regresión manuales, con precondición, verificación y resultado esperado. No genera payloads de explotación ni ejecuta pruebas.", "inputSchema": {"type": "object", "properties": {"project_id": {"type": "string"}, "max_files": {"type": "integer", "minimum": 1, "maximum": 500, "default": 250}, "max_cases": {"type": "integer", "minimum": 1, "maximum": 100, "default": 40}}, "required": ["project_id"], "additionalProperties": False}},
    {"name": "study_spaced_review_schedule", "description": "Distribuye repasos espaciados por tema según dominio declarado y días hasta el examen. Es una planificación orientativa; no crea recordatorios ni modifica calendarios.", "inputSchema": {"type": "object", "properties": {"topics": {"type": "array", "minItems": 1, "maxItems": 30, "items": {"type": "object", "properties": {"topic": {"type": "string", "minLength": 1, "maxLength": 160}, "mastery": {"type": "string", "enum": ["low", "medium", "high"], "default": "medium"}}, "required": ["topic"], "additionalProperties": False}}, "days_until_exam": {"type": "integer", "minimum": 1, "maximum": 365}, "minutes_per_day": {"type": "integer", "minimum": 10, "maximum": 600, "default": 90}}, "required": ["topics", "days_until_exam"], "additionalProperties": False}},
    {"name": "study_assignment_rubric", "description": "Construye una rúbrica académica transparente con criterios, ponderaciones y checklist para ensayo, informe, programación, laboratorio, presentación o investigación. Es una guía editable, no asigna calificaciones automáticas.", "inputSchema": {"type": "object", "properties": {"task_type": {"type": "string", "enum": ["essay", "report", "programming", "lab", "presentation", "research"]}, "topic": {"type": "string", "minLength": 3, "maxLength": 500}, "level": {"type": "string", "enum": ["secondary", "university", "advanced"], "default": "university"}}, "required": ["task_type", "topic"], "additionalProperties": False}},
    {"name": "study_dataset_profile", "description": "Perfila un CSV aportado en memoria: columnas, valores faltantes, tipos inferidos y estadísticas descriptivas acotadas. No guarda ni transmite los datos y no establece causalidad.", "inputSchema": {"type": "object", "properties": {"csv_text": {"type": "string", "minLength": 5, "maxLength": 200000}, "max_rows": {"type": "integer", "minimum": 1, "maximum": 3000, "default": 2000}}, "required": ["csv_text"], "additionalProperties": False}},
]


class SpecialistToolkit:
    """Deterministic, local-only specialist utilities for cyber defense, study and daily work."""

    _STOP = set("a al algo algunas algunos ante antes como con contra cual cuando de del desde donde dos durante e el ella ellas ellos en entre era es esa esas ese eso esos esta estaba estaban estas este esto estos fue ha hasta hay la las le les lo los mas me mi mis mucha muy ni no nos o otra otras otro otros para pero por porque que quien se sin sobre su sus te tiene tu tus un una uno unas unos y ya the a an and are as at be by for from has have in into is it its of on or our that the to was were will with you your".split())
    _SECRET_PATTERNS = [
        ("private_key_block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
        ("aws_access_key_candidate", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
        ("github_token_candidate", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
        ("credential_assignment", re.compile(r"(?i)\b(?:api[_-]?key|client[_-]?secret|secret|password|passwd|access[_-]?token|refresh[_-]?token)\b\s*[:=]\s*['\"]?([A-Za-z0-9_./+=:-]{8,})")),
        ("database_url_candidate", re.compile(r"(?i)\b(?:postgres|mysql|mongodb(?:\+srv)?)://[^\s:'\"]+:[^\s@'\"]+@")),
    ]

    _UNITS = {
        "length": {"mm": 0.001, "cm": 0.01, "m": 1.0, "km": 1000.0, "in": 0.0254, "ft": 0.3048, "mi": 1609.344},
        "mass": {"mg": 0.000001, "g": 0.001, "kg": 1.0, "lb": 0.45359237},
        "volume": {"ml": 0.001, "l": 1.0, "m3": 1000.0, "gal_us": 3.785411784},
        "time": {"s": 1.0, "min": 60.0, "h": 3600.0, "day": 86400.0},
        "data": {"B": 1.0, "kB": 1000.0, "MB": 1000.0**2, "GB": 1000.0**3, "KiB": 1024.0, "MiB": 1024.0**2, "GiB": 1024.0**3},
    }

    def __init__(self, workbench: Any) -> None:
        self.workbench = workbench

    def execute(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        handler = getattr(self, f"_{name}", None)
        if handler is None:
            raise ValueError("Unknown specialist tool.")
        return handler(args)

    def _project_text_files(self, project_id: str, *, limit: int = 500) -> list[tuple[str, str]]:
        records = self.workbench.list_files(project_id, limit)["files"]
        out: list[tuple[str, str]] = []
        allowed = {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".html", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".sh", ".ps1", ".env", ".txt", ".properties", ".xml"}
        for item in records:
            rel = str(item["path"])
            path = Path(rel)
            if path.suffix.lower() not in allowed and path.name not in {".env", "Dockerfile", "Makefile"}:
                continue
            if item.get("size_bytes", 0) > 512_000:
                continue
            try:
                content = self.workbench.read_file(project_id, rel)["content"]
            except Exception:
                continue
            out.append((rel, content))
        return out

    def _cyber_project_secret_scan(self, args: dict[str, Any]) -> dict[str, Any]:
        files = self._project_text_files(args["project_id"])
        findings: list[dict[str, Any]] = []
        scanned = 0
        for rel, content in files:
            scanned += 1
            for line_no, line in enumerate(content.splitlines(), 1):
                stripped = line.strip()
                if not stripped or stripped.startswith(("#", "//", "*")):
                    continue
                for code, pattern in self._SECRET_PATTERNS:
                    match = pattern.search(line)
                    if not match:
                        continue
                    candidate = match.group(1) if match.lastindex else match.group(0)
                    if candidate.lower() in {"your_api_key", "example", "changeme", "placeholder", "password", "secret", "token", "test-token", "replace_me"}:
                        continue
                    findings.append({"type": code, "path": rel, "line": line_no,
                                     "severity": "high" if code in {"private_key_block", "aws_access_key_candidate", "github_token_candidate", "database_url_candidate"} else "medium",
                                     "value_returned": False, "recommendation": "Verificar si es un secreto real; revocarlo/rotarlo y moverlo a un gestor de secretos o variable protegida."})
                    break
                if len(findings) >= 250:
                    break
            if len(findings) >= 250:
                break
        return {"ok": True, "project_id": args["project_id"], "files_scanned": scanned, "finding_count": len(findings),
                "findings": findings, "truncated": len(findings) >= 250,
                "scope": "local static pattern scan; heuristic only; no file contents or secret values returned",
                "limitations": ["Puede haber falsos positivos y falsos negativos.", "No reemplaza un gestor de secretos ni un escáner especializado.", "No se consultaron repositorios externos ni servicios de reputación."]}

    def _cyber_dependency_inventory(self, args: dict[str, Any]) -> dict[str, Any]:
        files = self._project_text_files(args["project_id"])
        inventory: list[dict[str, str]] = []
        manifests: list[str] = []
        warnings: list[str] = []
        for rel, content in files:
            name = Path(rel).name.lower()
            try:
                if name == "package.json":
                    payload = json.loads(content)
                    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
                        for package, version in (payload.get(section) or {}).items():
                            value = str(version)
                            inventory.append({"ecosystem": "npm", "name": str(package), "declared": value, "section": section,
                                              "pinned": bool(re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?", value))})
                    manifests.append(rel)
                elif name == "pyproject.toml":
                    payload = tomllib.loads(content)
                    deps = payload.get("project", {}).get("dependencies", []) or []
                    for raw in deps:
                        m = re.match(r"\s*([A-Za-z0-9_.-]+)\s*(.*)", str(raw))
                        if m:
                            spec = m.group(2).strip() or "unspecified"
                            inventory.append({"ecosystem": "pypi", "name": m.group(1), "declared": spec, "section": "project.dependencies",
                                              "pinned": bool(re.fullmatch(r"==\s*\d+(?:\.\d+){1,3}(?:[.-][A-Za-z0-9]+)*", spec))})
                    manifests.append(rel)
                elif name.startswith("requirements") and name.endswith(".txt"):
                    for raw in content.splitlines():
                        line = raw.split("#", 1)[0].strip()
                        if not line or line.startswith(("-", "git+", "http://", "https://")):
                            continue
                        m = re.match(r"^([A-Za-z0-9_.-]+)(.*)$", line)
                        if m:
                            spec = m.group(2).strip() or "unspecified"
                            inventory.append({"ecosystem": "pypi", "name": m.group(1), "declared": spec, "section": name,
                                              "pinned": bool(re.fullmatch(r"==\s*\d+(?:\.\d+){1,3}(?:[.-][A-Za-z0-9]+)*", spec))})
                    manifests.append(rel)
            except (ValueError, TypeError, tomllib.TOMLDecodeError):
                warnings.append(f"No se pudo interpretar el manifiesto {rel}.")
        unique: dict[tuple[str, str, str], dict[str, str]] = {}
        for item in inventory:
            unique[(item["ecosystem"], item["name"].lower(), item["section"])] = item
        items = list(unique.values())
        unpinned = sum(not item["pinned"] for item in items)
        return {"ok": True, "project_id": args["project_id"], "manifests": sorted(set(manifests)), "dependency_count": len(items),
                "unpinned_count": unpinned, "dependencies": items[:500], "warnings": warnings,
                "security_status": "not_assessed", "note": "Inventario de declaraciones, no análisis CVE. Para conocer vulnerabilidades se necesita una base de avisos actualizada y validar versiones resueltas/lockfiles."}

    def _cyber_security_headers_review(self, args: dict[str, Any]) -> dict[str, Any]:
        headers = {str(k).strip().lower(): str(v).strip() for k, v in args["headers"].items()}
        findings = []
        recommendations = [
            ("content-security-policy", "high", "Definir una CSP ajustada a los recursos reales y evitar unsafe-inline/unsafe-eval cuando sea posible."),
            ("x-content-type-options", "medium", "Configurar X-Content-Type-Options: nosniff."),
            ("referrer-policy", "low", "Definir una política de referrer restrictiva, por ejemplo strict-origin-when-cross-origin."),
            ("permissions-policy", "low", "Deshabilitar APIs del navegador que la aplicación no necesita."),
        ]
        for key, severity, guidance in recommendations:
            if key not in headers:
                findings.append({"code": "MISSING_" + key.upper().replace("-", "_"), "severity": severity, "recommendation": guidance})
        csp = headers.get("content-security-policy", "").lower()
        if csp and ("unsafe-inline" in csp or "unsafe-eval" in csp):
            findings.append({"code": "CSP_UNSAFE_DIRECTIVE", "severity": "medium", "recommendation": "Revisar directivas unsafe-inline/unsafe-eval; preferir nonce/hash y una política por recurso."})
        if "x-frame-options" not in headers and "frame-ancestors" not in csp:
            findings.append({"code": "MISSING_FRAME_PROTECTION", "severity": "medium", "recommendation": "Configurar frame-ancestors en CSP o X-Frame-Options según compatibilidad."})
        if args.get("https", True) and "strict-transport-security" not in headers:
            findings.append({"code": "MISSING_HSTS", "severity": "medium", "recommendation": "Activar HSTS solo después de verificar HTTPS correcto en todos los subdominios previstos."})
        cors = args.get("cors_allow_origin", "").strip()
        if cors == "*":
            findings.append({"code": "CORS_WILDCARD", "severity": "high", "recommendation": "Restringir CORS a orígenes explícitos y nunca combinar wildcard con credenciales."})
        cookie = args.get("cookie_flags", {}) or {}
        for key, guidance in (("secure", "Activar Secure en cookies servidas por HTTPS."), ("httpOnly", "Activar HttpOnly para cookies de sesión que no necesiten JavaScript.")):
            if cookie.get(key) is False:
                findings.append({"code": "COOKIE_" + key.upper() + "_DISABLED", "severity": "medium", "recommendation": guidance})
        if cookie.get("sameSite") in {"unset", "none"}:
            findings.append({"code": "COOKIE_SAMESITE_REVIEW", "severity": "medium", "recommendation": "Revisar SameSite; None requiere Secure y una justificación de flujo cross-site."})
        return {"ok": True, "finding_count": len(findings), "findings": findings, "headers_provided": sorted(headers),
                "request_performed": False, "limitations": ["No se verificó un servidor real ni el comportamiento efectivo del navegador.", "La configuración recomendada depende del caso de uso y debe probarse para evitar bloquear funciones legítimas."]}

    def _cyber_hash_project_file(self, args: dict[str, Any]) -> dict[str, Any]:
        path = self.workbench._file(args["project_id"], args["path"])
        algorithm = args.get("algorithm", "sha256")
        digest = hashlib.new(algorithm, path.read_bytes()).hexdigest()
        expected = args.get("expected_hash")
        matches = digest.lower() == str(expected).lower() if expected else None
        return {"ok": True, "project_id": args["project_id"], "path": args["path"], "algorithm": algorithm,
                "hash": digest, "expected_hash_provided": bool(expected), "matches_expected": matches,
                "file_size_bytes": path.stat().st_size, "scope": "local file only"}

    def _cyber_threat_model(self, args: dict[str, Any]) -> dict[str, Any]:
        assets = args.get("assets", [])
        entries = args.get("entry_points", [])
        categories = [
            ("Spoofing", "¿Cómo demuestra su identidad cada usuario, servicio y agente?", "MFA, sesiones seguras, autenticación mutua cuando corresponda y rotación de credenciales."),
            ("Tampering", "¿Quién puede modificar datos, binarios, prompts, modelos o registros?", "Validación del lado servidor, firmas/hashes, control de integridad y cambios revisados."),
            ("Repudiation", "¿Se puede reconstruir quién hizo qué y cuándo sin exponer secretos?", "Auditoría con identidad, timestamps, retención y protección contra alteraciones."),
            ("Information Disclosure", "¿Qué datos sensibles podrían filtrarse por respuestas, logs o respaldos?", "Minimización, cifrado, redacción, aislamiento por usuario y pruebas de autorización."),
            ("Denial of Service", "¿Qué rutas pueden agotar CPU, memoria, cuota o servicios externos?", "Límites, timeouts, colas, rate limiting, circuit breakers y presupuestos."),
            ("Elevation of Privilege", "¿Puede un rol o componente obtener permisos que no necesita?", "Mínimo privilegio, autorización por recurso, separación de funciones y pruebas negativas."),
        ]
        return {"ok": True, "framework": "STRIDE", "application": args["application"], "assets": assets,
                "entry_points": entries, "threats": [{"category": c, "review_question": q, "defensive_controls": controls} for c, q, controls in categories],
                "next_steps": ["Dibujar límites de confianza y flujos de datos.", "Asignar dueño y severidad a cada riesgo confirmado.", "Validar controles mediante pruebas autorizadas y documentar riesgo residual."],
                "limitation": "Modelo inicial basado únicamente en la descripción suministrada; no verifica arquitectura real."}

    def _cyber_incident_triage(self, args: dict[str, Any]) -> dict[str, Any]:
        text = args["log_text"]
        patterns = [
            ("auth_failure", re.compile(r"(?i)(failed password|authentication failed|login failed|invalid credentials|401 unauthorized)"), "medium", "Revisar tasa, origen, cuentas afectadas y si hay patrón distribuido."),
            ("auth_success", re.compile(r"(?i)(login success|authenticated successfully|user authenticated|200.*login)"), "info", "Correlacionar con fallos previos, MFA y ubicación esperada."),
            ("authorization_denied", re.compile(r"(?i)(permission denied|access denied|403 forbidden|privilege check failed)"), "low", "Confirmar si el rechazo era esperado y revisar intentos repetidos."),
            ("service_failure", re.compile(r"(?i)(panic|fatal|unhandled exception|segmentation fault|service unavailable| 5\d\d )"), "medium", "Revisar disponibilidad, cambios recientes y trazas sin datos sensibles."),
            ("input_attack_signal", re.compile(r"(?i)(\bunion\s+select\b|<script\b|\.\./\.\./|%2e%2e%2f|command injection|path traversal)"), "high", "Tratar como señal sospechosa; conservar evidencia, revisar validación y controles perimetrales sin reproducir el contenido."),
            ("rate_limit", re.compile(r"(?i)(rate.?limit|too many requests|429)"), "low", "Revisar límites, endpoint, ventana y si el tráfico es legítimo."),
        ]
        redactor = re.compile(r"(?i)(password|passwd|token|api[_-]?key|secret|authorization)(\s*[:=]\s*)([^\s,;]+)")
        lines = text.splitlines()[:500]
        events = []
        counts: Counter[str] = Counter()
        for number, line in enumerate(lines, 1):
            for code, pattern, severity, recommendation in patterns:
                if pattern.search(line):
                    counts[code] += 1
                    safe_excerpt = redactor.sub(r"\1\2[REDACTED]", line)[:240]
                    events.append({"line": number, "signal": code, "severity": severity, "excerpt_redacted": safe_excerpt,
                                   "recommendation": recommendation})
                    break
            if len(events) >= 200:
                break
        priority = "high" if counts.get("input_attack_signal", 0) else "medium" if counts.get("auth_failure", 0) >= 5 or counts.get("service_failure", 0) else "low" if events else "none"
        return {"ok": True, "lines_received": len(lines), "signals_found": len(events), "priority_hint": priority,
                "counts_by_signal": dict(counts), "events": events, "log_lines_omitted": max(0, len(text.splitlines()) - len(lines)),
                "limitations": ["Las coincidencias son heurísticas y no demuestran compromiso.", "No se correlacionaron fuentes externas ni se ejecutó respuesta automática.", "Revisar la evidencia en el SIEM o sistema de origen."]}

    def _cyber_authorized_lab_plan(self, args: dict[str, Any]) -> dict[str, Any]:
        if args["authorization_confirmed"] is not True:
            return {"ok": False, "status": "blocked", "reason": "La práctica requiere un entorno propio/aislado o una plataforma CTF con permiso explícito."}
        objectives = {
            "web_security_basics": ["Crear una aplicación local de demostración con datos ficticios.", "Revisar autenticación, autorización, validación y manejo de sesiones.", "Ejecutar pruebas negativas sobre la propia app y registrar evidencia.", "Corregir hallazgos y repetir la misma suite."],
            "secure_coding": ["Seleccionar un módulo local pequeño.", "Identificar entradas no confiables y límites de confianza.", "Agregar validación, codificación de salida y pruebas unitarias negativas.", "Revisar dependencias y cambios con análisis estático."],
            "network_defense": ["Usar una red virtual aislada sin rutas hacia redes ajenas.", "Documentar subredes, servicios previstos y reglas de firewall.", "Generar tráfico de laboratorio benigno y observar registros locales.", "Validar segmentación, puertos necesarios y reglas de denegación."],
            "incident_response": ["Usar un conjunto de logs sintéticos o anonimizados.", "Construir una línea de tiempo con señales verificables.", "Practicar severidad, contención simulada, comunicación y recuperación.", "Cerrar con lecciones aprendidas y controles preventivos."],
            "cloud_configuration": ["Usar una cuenta de laboratorio sin datos reales ni privilegios amplios.", "Revisar IAM, exposición pública, cifrado, logging y backups.", "Aplicar un checklist de mínimo privilegio y registrar excepciones.", "Destruir los recursos del laboratorio y verificar costos."],
        }
        constraints = ["Solo activos propios o con autorización escrita.", "No usar datos reales, credenciales reales ni persistencia.", "No ejecutar pruebas de carga ni acciones destructivas.", "Detenerse ante cualquier activo fuera del alcance."]
        return {"ok": True, "status": "lab_plan_ready", "objective": args["objective"], "environment": args["environment"],
                "steps": objectives[args["objective"]], "safety_constraints": constraints,
                "scope_record": {"authorization_confirmed": True, "target": "isolated training environment only", "external_targets": False}}

    _CODE_SUFFIXES = {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}
    _CONFIG_NAMES = {"Dockerfile", "docker-compose.yml", "compose.yml", "compose.yaml", "Chart.yaml", "values.yaml", "kustomization.yaml", ".env", ".env.example"}

    @staticmethod
    def _finding(rule: str, severity: str, path: str, line: int, title: str, recommendation: str, confidence: str = "medium") -> dict[str, Any]:
        return {"rule": rule, "severity": severity, "file": path, "line": max(1, int(line)), "title": title,
                "recommendation": recommendation, "confidence": confidence, "code_excerpt_returned": False}

    @staticmethod
    def _call_name(node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            base = SpecialistToolkit._call_name(node.value)
            return f"{base}.{node.attr}" if base else node.attr
        return ""

    def _cyber_static_code_audit(self, args: dict[str, Any]) -> dict[str, Any]:
        project_id = args["project_id"]
        maximum = int(args.get("max_files", 250))
        files = [(path, content) for path, content in self._project_text_files(project_id, limit=500) if Path(path).suffix.lower() in self._CODE_SUFFIXES]
        findings: list[dict[str, Any]] = []
        scanned, parse_errors = 0, 0
        for rel, content in files[:maximum]:
            scanned += 1
            suffix = Path(rel).suffix.lower()
            if suffix == ".py":
                try:
                    tree = ast.parse(content, filename=rel)
                except (SyntaxError, ValueError, RecursionError, MemoryError):
                    parse_errors += 1
                    continue
                for node in ast.walk(tree):
                    if not isinstance(node, ast.Call):
                        continue
                    name = self._call_name(node.func)
                    if name in {"eval", "exec", "builtins.eval", "builtins.exec"}:
                        findings.append(self._finding("PY_DYNAMIC_CODE_EXECUTION", "high", rel, node.lineno,
                            "Ejecución dinámica de código", "Evitar eval/exec; usar un parser de formato limitado o una lista explícita de operaciones.", "high"))
                    elif name in {"pickle.load", "pickle.loads", "_pickle.load", "_pickle.loads"}:
                        findings.append(self._finding("PY_UNTRUSTED_DESERIALIZATION", "high", rel, node.lineno,
                            "Deserialización pickle", "No deserializar datos no confiables con pickle; preferir formatos de datos simples y validación de esquema.", "high"))
                    elif name in {"yaml.load", "yaml.full_load", "yaml.unsafe_load"}:
                        loader = next((kw.value for kw in node.keywords if kw.arg == "Loader"), None)
                        safe_loader = isinstance(loader, ast.Attribute) and loader.attr == "SafeLoader"
                        if not safe_loader:
                            findings.append(self._finding("PY_UNSAFE_YAML_LOAD", "high", rel, node.lineno,
                                "Carga YAML sin SafeLoader explícito", "Usar yaml.safe_load o yaml.load con yaml.SafeLoader y validar el esquema.", "high"))
                    elif name.startswith("subprocess.") and name.rsplit(".", 1)[-1] in {"run", "Popen", "call", "check_call", "check_output"}:
                        shell_true = any(kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True for kw in node.keywords)
                        if shell_true:
                            findings.append(self._finding("PY_SUBPROCESS_SHELL_TRUE", "high", rel, node.lineno,
                                "Subprocess con shell=True", "Usar una lista de argumentos sin shell=True; validar cada argumento y evitar concatenar entradas del usuario.", "high"))
                    elif name.startswith(("requests.", "httpx.")):
                        verify_false = any(kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False for kw in node.keywords)
                        if verify_false:
                            findings.append(self._finding("PY_TLS_VERIFY_DISABLED", "high", rel, node.lineno,
                                "Verificación TLS desactivada", "Mantener verificación TLS activa y corregir la cadena de certificados en vez de deshabilitarla.", "high"))
                    elif name.endswith(".execute") and node.args and isinstance(node.args[0], (ast.JoinedStr, ast.BinOp)):
                        findings.append(self._finding("PY_SQL_DYNAMIC_QUERY", "medium", rel, node.lineno,
                            "Consulta SQL construida dinámicamente", "Usar consultas parametrizadas; no interpolar datos en la cadena SQL.", "medium"))
            else:
                patterns = [
                    (r"\beval\s*\(", "JS_DYNAMIC_CODE_EXECUTION", "high", "Ejecución dinámica con eval", "Eliminar eval; usar estructuras de datos y parsers con esquema."),
                    (r"\bnew\s+Function\s*\(", "JS_DYNAMIC_FUNCTION", "high", "Constructor Function dinámico", "Evitar compilar código desde cadenas; usar funciones declaradas y datos validados."),
                    (r"\.innerHTML\s*=", "JS_DOM_HTML_SINK", "medium", "Asignación a innerHTML", "Preferir textContent o construir nodos; sanitizar HTML cuando sea imprescindible."),
                    (r"\bdocument\.write\s*\(", "JS_DOCUMENT_WRITE", "medium", "Uso de document.write", "Usar APIs DOM seguras y evitar insertar contenido no confiable como HTML."),
                    (r"(?:(?:token|secret|session|password)[^\n]{0,100}Math\.random\s*\(|Math\.random\s*\([^\n]{0,100}(?:token|secret|session|password))", "JS_WEAK_SECURITY_RANDOM", "medium", "Aleatoriedad no criptográfica en contexto sensible", "Usar crypto.getRandomValues o el generador criptográfico del entorno."),
                    (r"rejectUnauthorized\s*:\s*false", "JS_TLS_VERIFY_DISABLED", "high", "Verificación TLS desactivada", "Mantener la verificación TLS habilitada y corregir certificados."),
                ]
                for line_no, line in enumerate(content.splitlines(), 1):
                    for pattern, rule, severity, title, recommendation in patterns:
                        if re.search(pattern, line, re.IGNORECASE):
                            findings.append(self._finding(rule, severity, rel, line_no, title, recommendation,
                                "high" if severity == "high" else "medium"))
        findings.sort(key=lambda item: ({"critical": 0, "high": 1, "medium": 2, "low": 3}.get(item["severity"], 4), item["file"], item["line"], item["rule"]))
        counts = Counter(item["severity"] for item in findings)
        return {"ok": True, "scope": "local static source analysis; no code execution or network activity", "project_id": project_id,
                "files_scanned": scanned, "files_skipped_parse_error": parse_errors, "finding_count": len(findings),
                "counts_by_severity": dict(counts), "findings": findings[:500], "truncated_findings": max(0, len(findings)-500),
                "limitations": ["Heurísticas limitadas a patrones conocidos; los falsos positivos y negativos son posibles.",
                    "No sustituye SAST especializado, revisión humana, pruebas dinámicas ni análisis de dependencias/CVE.",
                    "No se ejecutó código y no se devolvieron fragmentos potencialmente sensibles."]}

    def _cyber_configuration_audit(self, args: dict[str, Any]) -> dict[str, Any]:
        project_id = args["project_id"]
        maximum = int(args.get("max_files", 250))
        files = self._project_text_files(project_id, limit=500)
        findings: list[dict[str, Any]] = []
        scanned = 0
        checks = [
            (r"(?i)\bDEBUG\s*[:=]\s*(?:true|1|yes)\b", "CFG_DEBUG_ENABLED", "high", "Modo debug habilitado", "Desactivar debug fuera del entorno local y mantener trazas sin exponer secretos."),
            (r"(?i)(?:allow_origins|allowed_origins|cors_allow_origin)\s*[:=]\s*['\"]?\*", "CFG_CORS_WILDCARD", "medium", "Origen CORS comodín", "Restringir CORS a orígenes explícitos y revisar si se permiten credenciales."),
            (r"(?i)(?:verify|ssl_verify|tls_verify|reject_unauthorized)\s*[:=]\s*(?:false|0|no)\b", "CFG_TLS_VERIFY_DISABLED", "high", "Verificación TLS deshabilitada", "Volver a habilitar TLS y configurar correctamente los certificados."),
            (r"(?i)privileged\s*:\s*true\b", "CFG_CONTAINER_PRIVILEGED", "high", "Contenedor privilegiado", "Eliminar privileged y conceder únicamente capacidades mínimas necesarias."),
            (r"(?i)allowPrivilegeEscalation\s*:\s*true\b", "CFG_K8S_PRIV_ESCALATION", "high", "Escalada de privilegios permitida", "Establecer allowPrivilegeEscalation: false salvo justificación aprobada."),
            (r"(?i)runAsNonRoot\s*:\s*false\b", "CFG_K8S_ROOT_CONTAINER", "high", "Pod configurado para ejecutarse como root", "Usar runAsNonRoot: true y un UID no privilegiado."),
            (r"(?i)hostPath\s*:", "CFG_K8S_HOSTPATH", "medium", "Montaje hostPath", "Evitar hostPath o restringirlo con rutas de solo lectura y controles de nodo."),
            (r"(?i)readOnlyRootFilesystem\s*:\s*false\b", "CFG_K8S_WRITABLE_ROOT", "medium", "Filesystem raíz del contenedor modificable", "Activar readOnlyRootFilesystem y definir volúmenes explícitos para las rutas necesarias."),
            (r"(?i)automountServiceAccountToken\s*:\s*true\b", "CFG_K8S_SERVICE_TOKEN", "medium", "Token de ServiceAccount montado automáticamente", "Desactivar automount si el workload no necesita acceso a Kubernetes API."),
            (r"(?i)capabilities\s*:\s*add[\s\S]{0,160}SYS_ADMIN", "CFG_CONTAINER_SYS_ADMIN", "high", "Capacidad SYS_ADMIN añadida", "Eliminar SYS_ADMIN o justificarlo mediante revisión de riesgo y aislamiento reforzado."),
            (r"(?i)network_mode\s*:\s*host\b", "CFG_CONTAINER_HOST_NETWORK", "medium", "Red del host compartida", "Usar una red dedicada y exponer únicamente los puertos necesarios."),
        ]
        for rel, content in files[:maximum]:
            scanned += 1
            name = Path(rel).name
            if name == ".env":
                findings.append(self._finding("CFG_ENV_FILE_IN_WORKSPACE", "medium", rel, 1,
                    "Archivo .env presente en el workspace", "Verificar que esté excluido del control de versiones y que sus secretos no se incluyan en artefactos públicos.", "high"))
            if name == "Dockerfile" and not re.search(r"(?im)^\s*USER\s+(?!root\b|0\b)\S+", content):
                findings.append(self._finding("CFG_DOCKER_USER_UNDECLARED", "medium", rel, 1,
                    "Dockerfile sin usuario no privilegiado explícito", "Añadir USER con UID/GID no privilegiado después de preparar los archivos necesarios.", "medium"))
            for line_no, line in enumerate(content.splitlines(), 1):
                for pattern, rule, severity, title, recommendation in checks:
                    if re.search(pattern, line):
                        findings.append(self._finding(rule, severity, rel, line_no, title, recommendation,
                            "high" if severity == "high" else "medium"))
        unique = {(item["rule"], item["file"], item["line"]): item for item in findings}
        findings = sorted(unique.values(), key=lambda item: ({"high": 0, "medium": 1, "low": 2}.get(item["severity"], 3), item["file"], item["line"]))
        counts = Counter(item["severity"] for item in findings)
        return {"ok": True, "scope": "local configuration review; no services changed and no network activity", "project_id": project_id,
                "files_scanned": scanned, "finding_count": len(findings), "counts_by_severity": dict(counts),
                "findings": findings[:500], "truncated_findings": max(0, len(findings)-500),
                "limitations": ["Las reglas son heurísticas y requieren validar el contexto de despliegue.",
                    "No se inspeccionó el estado real de nube, clúster, DNS ni firewall.",
                    "No se modificó ningún archivo; los hallazgos requieren revisión humana."]}

    def _cyber_lab_exercise(self, args: dict[str, Any]) -> dict[str, Any]:
        if args["authorization_confirmed"] is not True:
            return {"ok": False, "status": "blocked", "reason": "Confirmá que el entorno es propio, aislado o una plataforma CTF autorizada."}
        objectives = {
            "input_validation": {"title": "Validación de entradas", "scenario": "Una aplicación local recibe datos de formularios y debe validar estructura, longitud y tipo antes de procesarlos.", "tasks": ["Definir reglas de validación en el servidor, no solo en el navegador.", "Diseñar pruebas con valores vacíos, límites, tipos inesperados y Unicode.", "Comprobar que los mensajes de error no revelen datos internos."], "criteria": ["validación del lado servidor", "listas permitidas", "límites de longitud", "pruebas negativas", "errores sin filtrar internos"]},
            "authentication_sessions": {"title": "Autenticación y sesiones", "scenario": "Un portal ficticio debe proteger sesiones de usuario y separar autenticación de autorización.", "tasks": ["Dibujar el ciclo de vida de sesión y su expiración.", "Definir controles de cookies Secure, HttpOnly y SameSite.", "Documentar regeneración de sesión al iniciar/cerrar sesión y controles de acceso por recurso."], "criteria": ["secure", "httponly", "samesite", "expiración", "autorización por recurso"]},
            "secrets_management": {"title": "Gestión de secretos", "scenario": "Un proyecto de prácticas contiene valores de configuración que deben separarse del código fuente.", "tasks": ["Clasificar valores públicos, configuración y secretos.", "Definir almacenamiento fuera del repositorio y permisos mínimos.", "Preparar un procedimiento de rotación y respuesta ante exposición."], "criteria": ["variables de entorno", "gestor de secretos", "mínimo privilegio", "rotación", "revocación"]},
            "dependency_integrity": {"title": "Integridad de dependencias", "scenario": "Una aplicación de aula usa bibliotecas de terceros y necesita reproducibilidad de builds.", "tasks": ["Inventariar dependencias directas y transitivas.", "Fijar versiones y mantener un lockfile verificable.", "Definir revisión de avisos, procedencia y actualización controlada."], "criteria": ["lockfile", "versiones fijadas", "inventario", "procedencia", "actualizaciones revisadas"]},
            "incident_triage": {"title": "Triage de incidentes", "scenario": "Un conjunto de logs sintéticos contiene errores de autenticación y cambios de configuración inesperados.", "tasks": ["Separar hechos observados de hipótesis.", "Construir una línea de tiempo con timestamps.", "Proponer contención reversible, preservación de evidencia y comunicación."], "criteria": ["línea de tiempo", "evidencia", "contención", "preservación", "recuperación"]},
            "secure_headers": {"title": "Cabeceras y transporte seguro", "scenario": "Un sitio de laboratorio debe definir políticas defensivas de navegador y transporte.", "tasks": ["Revisar HSTS, CSP, nosniff y política de referrer.", "Restringir CORS a los orígenes necesarios.", "Verificar HTTPS y cookies seguras según el flujo de autenticación."], "criteria": ["hsts", "csp", "nosniff", "cors restringido", "https"]},
        }
        spec = objectives[args["objective"]]
        identity = hashlib.sha256(json.dumps({k: args[k] for k in ("objective", "environment", "difficulty")}, sort_keys=True).encode()).hexdigest()[:16]
        return {"ok": True, "status": "exercise_ready", "exercise_id": "lab_" + identity, "objective": args["objective"],
                "difficulty": args["difficulty"], "environment": args["environment"], **spec,
                "deliverables": ["Resumen de riesgos y límites del entorno.", "Cambios defensivos propuestos y justificados.", "Pruebas de verificación y resultado observado.", "Lecciones aprendidas y controles pendientes."],
                "safety_rules": ["Solo entorno local aislado o CTF autorizado.", "Usar datos y credenciales ficticios.", "No escanear activos externos ni ejecutar acciones destructivas.", "No publicar secretos ni evidencias con datos personales."],
                "review_tool": "cyber_lab_exercise_review", "execution_performed": False, "persistence": False}

    def _cyber_lab_exercise_review(self, args: dict[str, Any]) -> dict[str, Any]:
        criteria = {
            "input_validation": ["validación del lado servidor", "listas permitidas", "límites de longitud", "pruebas negativas", "errores sin filtrar internos"],
            "authentication_sessions": ["secure", "httponly", "samesite", "expiración", "autorización por recurso"],
            "secrets_management": ["variables de entorno", "gestor de secretos", "mínimo privilegio", "rotación", "revocación"],
            "dependency_integrity": ["lockfile", "versiones fijadas", "inventario", "procedencia", "actualizaciones revisadas"],
            "incident_triage": ["línea de tiempo", "evidencia", "contención", "preservación", "recuperación"],
            "secure_headers": ["hsts", "csp", "nosniff", "cors restringido", "https"],
        }
        response = args["response"].casefold()
        matched = [item for item in criteria[args["objective"]] if item.casefold() in response]
        missing = [item for item in criteria[args["objective"]] if item.casefold() not in response]
        ratio = round(len(matched) / len(criteria[args["objective"]]), 2)
        return {"ok": True, "exercise_id": args["exercise_id"], "objective": args["objective"],
                "criteria_total": len(criteria[args["objective"]]), "criteria_mentioned": len(matched),
                "coverage_estimate": ratio, "mentioned": matched, "not_explicitly_mentioned": missing,
                "next_step": "Revisá cada criterio contra tu implementación y evidencias; la coincidencia textual no demuestra que el control funcione.",
                "review_method": "transparent_keyword_self_check", "competence_certified": False, "response_stored": False}

    def _cyber_project_risk_assessment(self, args: dict[str, Any]) -> dict[str, Any]:
        project_id = args["project_id"]
        maximum = int(args.get("max_files", 250))
        static = self._cyber_static_code_audit({"project_id": project_id, "max_files": maximum})
        config = self._cyber_configuration_audit({"project_id": project_id, "max_files": maximum})
        secrets = self._cyber_project_secret_scan({"project_id": project_id})
        combined: list[dict[str, Any]] = []
        for item in static.get("findings", []):
            combined.append({"source": "static_code", "rule": item["rule"], "severity": item["severity"], "file": item["file"], "line": item["line"], "title": item["title"], "recommendation": item["recommendation"], "confidence": item["confidence"]})
        for item in config.get("findings", []):
            combined.append({"source": "configuration", "rule": item["rule"], "severity": item["severity"], "file": item["file"], "line": item["line"], "title": item["title"], "recommendation": item["recommendation"], "confidence": item["confidence"]})
        for item in secrets.get("findings", []):
            combined.append({"source": "secret_scan", "rule": item["type"], "severity": item["severity"], "file": item["path"], "line": item["line"], "title": "Posible secreto presente", "recommendation": item["recommendation"], "confidence": "medium"})
        by_file: dict[str, list[dict[str, Any]]] = {}
        for item in combined:
            by_file.setdefault(item["file"], []).append(item)
        correlations = []
        for filename, items in sorted(by_file.items()):
            rules = sorted({item["rule"] for item in items})
            if len(rules) > 1:
                correlations.append({"file": filename, "finding_count": len(items), "rule_ids": rules,
                                    "signal": "multiple_security_signals_in_same_file", "review_priority": "high" if any(x["severity"] == "high" for x in items) else "medium"})
        all_rules = {item["rule"] for item in combined}
        if "CFG_ENV_FILE_IN_WORKSPACE" in all_rules and any(item["source"] == "secret_scan" for item in combined):
            correlations.append({"file": None, "finding_count": None, "rule_ids": ["CFG_ENV_FILE_IN_WORKSPACE", "secret_scan"], "signal": "secret_and_environment_file_coexist", "review_priority": "high"})
        if "PY_SUBPROCESS_SHELL_TRUE" in all_rules and "PY_DYNAMIC_CODE_EXECUTION" in all_rules:
            correlations.append({"file": None, "finding_count": None, "rule_ids": ["PY_SUBPROCESS_SHELL_TRUE", "PY_DYNAMIC_CODE_EXECUTION"], "signal": "multiple_dynamic_execution_surfaces", "review_priority": "high"})
        weights = {"critical": 40, "high": 20, "medium": 8, "low": 2, "info": 0}
        raw_score = sum(weights.get(item["severity"], 0) for item in combined) + 8 * len(correlations)
        score = min(100, raw_score)
        priority = "critical" if score >= 80 else "high" if score >= 40 else "medium" if score >= 15 else "low" if combined else "no_findings"
        combined.sort(key=lambda item: (-(weights.get(item["severity"], 0)), item["file"], item["line"], item["rule"]))
        return {"ok": True, "project_id": project_id, "assessment": "heuristic_local_only", "risk_score": score,
                "priority": priority, "finding_count": len(combined), "correlation_count": len(correlations),
                "counts_by_severity": dict(Counter(item["severity"] for item in combined)),
                "files_scanned": {"static_code": static["files_scanned"], "configuration": config["files_scanned"], "secret_scan": secrets["files_scanned"]},
                "findings": combined[:500], "correlations": correlations[:100],
                "source_reports": {"static_parse_errors": static.get("files_skipped_parse_error", 0), "secret_scan_truncated": secrets.get("truncated", False)},
                "prioritized_next_steps": ["Validar primero los hallazgos high y críticos en su contexto real.", "Rotar secretos reales confirmados y revisar historial del repositorio.", "Separar configuración de desarrollo y producción.", "Crear pruebas de regresión antes de aplicar cambios."],
                "limitations": ["El score pondera patrones detectados y coincidencias entre fuentes; no es una probabilidad ni una calificación certificada.", "No se ejecutó código, no hubo tráfico de red y no se modificaron archivos.", "No se evaluaron CVE, servicios cloud ni estado real de despliegue."]}

    @staticmethod
    def _redact_patch_line(line: str, patterns: list[tuple[str, re.Pattern[str]]]) -> tuple[str, bool]:
        redacted = line
        changed = False
        for _, pattern in patterns:
            newer, count = pattern.subn("[REDACTED_SECRET]", redacted)
            if count:
                redacted, changed = newer, True
        return redacted, changed

    def _cyber_patch_preview(self, args: dict[str, Any]) -> dict[str, Any]:
        rel = str(args["path"])
        suffix = Path(rel).suffix.lower()
        if suffix not in self._CODE_SUFFIXES or Path(rel).name.startswith("."):
            raise ValueError("La vista previa solo admite archivos de código del workspace; no archivos ocultos ni de configuración de secretos.")
        path = self.workbench._file(args["project_id"], rel)
        if path.stat().st_size > 128_000:
            raise ValueError("El archivo supera el límite de 128 KiB para vista previa.")
        original_bytes = path.read_bytes()
        try:
            original = original_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("El archivo debe ser UTF-8 para generar una vista previa segura.") from exc
        base_hash = hashlib.sha256(original_bytes).hexdigest()
        expected = args.get("expected_base_sha256")
        if expected and expected.lower() != base_hash:
            return {"ok": False, "status": "stale_base", "base_sha256": base_hash,
                    "reason": "El archivo cambió desde la revisión; regenerá la propuesta sobre la versión actual.", "patch_applied": False}
        lines = original.splitlines(keepends=True)
        start, end = int(args["start_line"]), int(args["end_line"])
        if start > end or end > max(1, len(lines)):
            raise ValueError("El rango de líneas está fuera del archivo o es inválido.")
        proposed = str(args["replacement_content"])
        if "\x00" in proposed:
            raise ValueError("El contenido propuesto contiene bytes NUL no permitidos.")
        replacement_lines = proposed.splitlines(keepends=True)
        if proposed and not replacement_lines:
            replacement_lines = [proposed]
        if proposed and not proposed.endswith(("\n", "\r")):
            replacement_lines[-1] += "\n"
        candidate_lines = lines[:start-1] + replacement_lines + lines[end:]
        candidate = "".join(candidate_lines)
        before = lines[start-1:end]
        after = replacement_lines
        diff = list(difflib.unified_diff(before, after, fromfile=f"a/{rel}", tofile=f"b/{rel}", n=3, lineterm=""))
        redacted_diff = []
        redactions = 0
        for line in diff:
            safe, changed = self._redact_patch_line(line, self._SECRET_PATTERNS)
            redactions += int(changed)
            redacted_diff.append(safe)
        return {"ok": True, "status": "preview_ready", "project_id": args["project_id"], "path": rel,
                "line_range": {"start": start, "end": end}, "base_sha256": base_hash,
                "proposed_sha256": hashlib.sha256(candidate.encode("utf-8")).hexdigest(),
                "unified_diff": "\n".join(redacted_diff), "redacted_diff_lines": redactions,
                "patch_applied": False, "execution_performed": False, "human_review_required": True,
                "limitations": ["La propuesta no fue aplicada ni validada por ejecución.", "Las líneas que parecen contener secretos se redactan, por lo que el diff puede requerir revisión en el editor local.", "Volvé a generar la propuesta si el hash base cambió."]}

    def _cyber_verification_plan(self, args: dict[str, Any]) -> dict[str, Any]:
        assessment = self._cyber_project_risk_assessment({"project_id": args["project_id"], "max_files": args.get("max_files", 250)})
        checks = {
            "PY_DYNAMIC_CODE_EXECUTION": ("Revisar que la ruta ya no evalúe cadenas dinámicas.", "Agregar prueba que aporte una entrada de texto y confirme que se trata como dato, no como código."),
            "PY_SUBPROCESS_SHELL_TRUE": ("Confirmar que el proceso use argumentos separados y shell desactivado.", "Probar argumentos con espacios y metacaracteres como valores inertes."),
            "PY_UNTRUSTED_DESERIALIZATION": ("Confirmar que solo se acepten formatos de datos validados.", "Probar que un documento malformado o con campos inesperados sea rechazado sin ejecución."),
            "PY_TLS_VERIFY_DISABLED": ("Confirmar verificación de certificados activa.", "Probar fallo controlado ante certificado no confiable en un entorno de test."),
            "JS_DOM_HTML_SINK": ("Confirmar que el contenido no confiable se inserta como texto o se sanitiza.", "Probar cadenas HTML de demostración y verificar que se muestren como texto."),
            "CFG_DEBUG_ENABLED": ("Confirmar que debug esté desactivado en el perfil de producción.", "Cargar la configuración de producción y comprobar el valor efectivo."),
            "CFG_CONTAINER_PRIVILEGED": ("Confirmar que el contenedor no use modo privilegiado.", "Inspeccionar la configuración renderizada y las capacidades efectivas del contenedor."),
            "CFG_TLS_VERIFY_DISABLED": ("Confirmar que TLS esté activado en configuración.", "Revisar cliente de test con certificados válidos y no válidos."),
            "secret_scan": ("Verificar si el candidato es un secreto real sin copiarlo a reportes.", "Comprobar rotación/revocación y revisar historial con herramientas locales aprobadas."),
        }
        cases = []
        seen = set()
        for finding in assessment["findings"]:
            rule = finding["rule"]
            if rule in seen:
                continue
            seen.add(rule)
            matched = checks.get(rule)
            if not matched:
                matched = (finding["recommendation"], "Crear una prueba negativa y otra de caso válido; documentar resultado antes y después del cambio.")
            cases.append({"case_id": f"verify_{len(cases)+1:03d}", "rule": rule, "file": finding["file"],
                          "precondition": "Entorno de test propio, con datos ficticios y sin servicios externos.",
                          "verification": matched[0], "regression_test": matched[1], "expected_result": "El control corregido permanece activo y los casos legítimos siguen funcionando."})
            if len(cases) >= int(args.get("max_cases", 40)):
                break
        return {"ok": True, "project_id": args["project_id"], "source_assessment_priority": assessment["priority"],
                "case_count": len(cases), "test_cases": cases, "test_execution_performed": False,
                "automated_code_generated": False, "limitations": ["Son planes de verificación, no pruebas ejecutadas.", "Adaptar cada caso al diseño y al framework del proyecto.", "No se realizan pruebas sobre sistemas externos."]}

    def _study_spaced_review_schedule(self, args: dict[str, Any]) -> dict[str, Any]:
        topics = args["topics"]
        days = int(args["days_until_exam"])
        minutes = int(args.get("minutes_per_day", 90))
        mastery_weight = {"low": 0, "medium": 1, "high": 2}
        ordered = sorted(topics, key=lambda item: (mastery_weight[item.get("mastery", "medium")], item["topic"].casefold()))
        offsets = [0, 1, 3, 7, 14, 21]
        sessions = []
        for index, item in enumerate(ordered):
            slot = index % max(1, min(3, len(ordered)))
            review_days = sorted({min(days, max(1, offset + 1 + slot)) for offset in offsets if offset + 1 + slot <= days} | {days})
            mastery = item.get("mastery", "medium")
            base = max(10, minutes // max(1, min(len(ordered), 4)))
            duration = min(base + (15 if mastery == "low" else 5 if mastery == "medium" else 0), 120)
            sessions.append({"topic": item["topic"], "declared_mastery": mastery, "review_day_numbers": review_days,
                             "minutes_per_session": duration, "method": "recall_active + ejercicios + revisión de errores"})
        day_map: dict[int, list[str]] = {}
        for session in sessions:
            for day in session["review_day_numbers"]:
                day_map.setdefault(day, []).append(session["topic"])
        return {"ok": True, "days_until_exam": days, "minutes_per_day_target": minutes,
                "topic_count": len(topics), "topic_sessions": sessions,
                "daily_outline": [{"day": day, "topics": names} for day, names in sorted(day_map.items())],
                "final_day_guidance": "Usar el último bloque para repaso liviano, sueño adecuado y preparación; no aprender todo desde cero.",
                "calendar_modified": False, "limitations": ["Los niveles de dominio son autoevaluados.", "Ajustar la carga a clases, descanso y necesidades reales."]}

    def _study_assignment_rubric(self, args: dict[str, Any]) -> dict[str, Any]:
        rubrics = {
            "essay": [("Tesis y enfoque", 20), ("Argumentación y evidencia", 30), ("Estructura y coherencia", 20), ("Fuentes y citas", 15), ("Redacción y presentación", 15)],
            "report": [("Objetivo y alcance", 15), ("Método reproducible", 25), ("Resultados y evidencia", 25), ("Análisis y límites", 20), ("Claridad y referencias", 15)],
            "programming": [("Corrección funcional", 30), ("Diseño y legibilidad", 20), ("Pruebas y casos límite", 20), ("Seguridad y manejo de errores", 15), ("Documentación y reproducibilidad", 15)],
            "lab": [("Hipótesis y objetivo", 15), ("Procedimiento seguro", 20), ("Registro de datos", 20), ("Análisis de resultados", 25), ("Conclusiones y límites", 20)],
            "presentation": [("Mensaje y estructura", 20), ("Precisión del contenido", 25), ("Apoyos visuales", 15), ("Comunicación", 20), ("Respuestas y fuentes", 20)],
            "research": [("Pregunta y relevancia", 20), ("Marco teórico y fuentes", 20), ("Método y ética", 20), ("Análisis y discusión", 25), ("Limitaciones y referencias", 15)],
        }
        criteria = [{"criterion": name, "weight_percent": weight, "self_check": f"¿El trabajo demuestra {name.casefold()} con evidencia verificable?"} for name, weight in rubrics[args["task_type"]]]
        return {"ok": True, "task_type": args["task_type"], "topic": args["topic"], "level": args.get("level", "university"),
                "total_weight_percent": sum(item["weight_percent"] for item in criteria), "criteria": criteria,
                "submission_checklist": ["Responder a la consigna y respetar el alcance.", "Citar toda fuente externa utilizada.", "Separar hechos, interpretaciones y limitaciones.", "Revisar formato, accesibilidad y ortografía.", "Comprobar requisitos de integridad académica de la institución."],
                "grading_performed": False, "limitations": ["La rúbrica es una plantilla editable y no reemplaza las pautas del docente.", "No se evaluó ni calificó ningún trabajo."]}

    def _study_dataset_profile(self, args: dict[str, Any]) -> dict[str, Any]:
        raw = args["csv_text"]
        if len(raw.encode("utf-8")) > 200_000:
            raise ValueError("El CSV supera el límite de 200 KB.")
        try:
            dialect = csv.Sniffer().sniff(raw[:4096], delimiters=",;\\t|")
        except csv.Error:
            dialect = csv.excel
        reader = csv.reader(io.StringIO(raw), dialect)
        try:
            header = next(reader)
        except StopIteration:
            raise ValueError("El CSV está vacío.")
        if not header or len(header) > 40:
            raise ValueError("El CSV debe tener entre 1 y 40 columnas.")
        header = [str(name).strip() or f"column_{index+1}" for index, name in enumerate(header)]
        rows = []
        truncated = False
        for row in reader:
            if len(rows) >= int(args.get("max_rows", 2000)):
                truncated = True
                break
            if len(row) > len(header):
                row = row[:len(header)]
            row += [""] * (len(header) - len(row))
            rows.append([cell.strip() for cell in row])
        profiles = []
        missing_tokens = {"", "na", "n/a", "null", "none", "nan"}
        for column_index, name in enumerate(header):
            values = [row[column_index] for row in rows]
            present = [value for value in values if value.casefold() not in missing_tokens]
            numeric = []
            for value in present:
                try:
                    number = float(value.replace(",", "."))
                    if math.isfinite(number):
                        numeric.append(number)
                except ValueError:
                    pass
            if present and len(numeric) / len(present) >= 0.8:
                kind = "numeric"
            elif present and all(value.casefold() in {"true", "false", "yes", "no", "0", "1"} for value in present):
                kind = "boolean_like"
            elif present and all(re.fullmatch(r"\d{4}-\d{2}-\d{2}(?:[T ].*)?", value) for value in present):
                kind = "date_like"
            else:
                kind = "categorical_or_text"
            distinct = Counter(value[:120] for value in present)
            profile = {"column": name, "inferred_type": kind, "missing_count": len(values)-len(present),
                       "non_missing_count": len(present), "distinct_count_in_sample": len(distinct),
                       "top_value_counts": [count for _, count in distinct.most_common(5)] if kind != "numeric" else []}
            if kind == "numeric" and numeric:
                profile["numeric_summary"] = {"min": min(numeric), "max": max(numeric), "mean": round(statistics.mean(numeric), 6), "numeric_count": len(numeric)}
            profiles.append(profile)
        return {"ok": True, "row_count_sampled": len(rows), "column_count": len(header), "truncated": truncated,
                "columns": profiles, "data_returned": False, "stored": False,
                "limitations": ["El perfil solo describe la muestra recibida; no establece causalidad ni significancia estadística.", "Los tipos se infieren mediante heurísticas y pueden requerir corrección manual.", "No se calculan correlaciones ni se eliminan valores atípicos automáticamente."]}

    @classmethod
    def _tokens(cls, text: str) -> list[str]:
        return [word.lower() for word in re.findall(r"[A-Za-zÁÉÍÓÚÜÑáéíóúüñ0-9]{3,}", text) if word.lower() not in cls._STOP]

    @classmethod
    def _sentences(cls, text: str) -> list[str]:
        return [part.strip() for part in re.split(r"(?<=[.!?])\s+|\n+", text) if len(part.strip()) >= 20]

    @classmethod
    def _flashcards(cls, notes: str, maximum: int) -> list[dict[str, str]]:
        cards = []
        seen = set()
        for line in notes.splitlines():
            raw = line.strip().lstrip("-•* ").strip()
            if not raw:
                continue
            match = re.match(r"^(.{2,100}?)(?::|\s+[—–-]\s+)\s*(.{12,500})$", raw)
            if match:
                question = "¿Qué significa " + match.group(1).rstrip(" .?") + "?"
                answer = match.group(2).strip()
            elif raw.startswith("#"):
                question = "¿Qué idea central desarrolla " + raw.lstrip("# ").strip(" .") + "?"
                answer = "Revisar el apartado correspondiente en los apuntes originales."
            else:
                continue
            key = (question.lower(), answer.lower())
            if key not in seen:
                cards.append({"question": question, "answer": answer[:500], "source_excerpt": raw[:220]})
                seen.add(key)
            if len(cards) >= maximum:
                break
        if not cards:
            sentences = cls._sentences(notes)
            for sentence in sentences[:maximum]:
                cards.append({"question": "Explicá con tus palabras esta idea: " + sentence[:150],
                              "answer": sentence[:500], "source_excerpt": sentence[:220]})
        return cards[:maximum]

    def _study_notes_summary(self, args: dict[str, Any]) -> dict[str, Any]:
        notes = args["notes"]
        sentences = self._sentences(notes)
        freq = Counter(self._tokens(notes))
        scored = []
        for index, sentence in enumerate(sentences):
            tokens = self._tokens(sentence)
            score = sum(freq[token] for token in tokens) / max(1, len(tokens))
            scored.append((score, index, sentence))
        selected = sorted(sorted(scored, reverse=True)[:args.get("max_bullets", 6)], key=lambda item: item[1])
        return {"ok": True, "method": "extractive_frequency", "summary": [item[2] for item in selected],
                "keywords": [{"term": term, "count": count} for term, count in freq.most_common(12)],
                "source_sentence_count": len(sentences), "note": "Resumen automático extractivo; comprobar definiciones, fórmulas y excepciones en el material original."}

    def _study_flashcards_generate(self, args: dict[str, Any]) -> dict[str, Any]:
        cards = self._flashcards(args["notes"], args.get("max_cards", 12))
        return {"ok": True, "cards": cards, "card_count": len(cards), "method": "definition_and_heading_extraction",
                "note": "Las tarjetas son un borrador de estudio y deben revisarse contra la bibliografía o clase."}

    def _study_quiz_generate(self, args: dict[str, Any]) -> dict[str, Any]:
        cards = self._flashcards(args["notes"], min(30, args.get("question_count", 8)))
        questions = []
        for index, card in enumerate(cards[:args.get("question_count", 8)], 1):
            questions.append({"number": index, "type": "short_answer", "question": card["question"],
                              "expected_answer": card["answer"], "source_excerpt": card["source_excerpt"],
                              "self_check": "Compará tu respuesta con el fragmento original y agregá un ejemplo propio."})
        return {"ok": True, "questions": questions, "question_count": len(questions),
                "note": "Se usa respuesta corta para no inventar opciones incorrectas ni distractores no sustentados."}

    @staticmethod
    def _apa_author(author: str) -> str:
        author = author.strip()
        if "," in author:
            family, given = [part.strip() for part in author.split(",", 1)]
        else:
            bits = author.split()
            family, given = (bits[-1], " ".join(bits[:-1])) if len(bits) > 1 else (author, "")
        initials = " ".join(f"{part[0].upper()}." for part in given.split() if part)
        return family + (", " + initials if initials else "")

    def _study_citation_format(self, args: dict[str, Any]) -> dict[str, Any]:
        authors = args["authors"]
        year, title = args["year"].strip(), args["title"].strip()
        source, publisher = args.get("source", "").strip(), args.get("publisher", "").strip()
        url, doi, style = args.get("url", "").strip(), args.get("doi", "").strip(), args["style"]
        apa_authors = ", ".join(self._apa_author(item) for item in authors[:20])
        if len(authors) > 1:
            if len(authors) <= 20:
                apa_authors = ", ".join(self._apa_author(item) for item in authors[:-1]) + ", & " + self._apa_author(authors[-1])
        if style == "apa7":
            reference = f"{apa_authors} ({year}). {title}."
            if source:
                reference += f" *{source}*."
            if publisher:
                reference += f" {publisher}."
            if doi:
                reference += f" https://doi.org/{doi.removeprefix('https://doi.org/')}"
            elif url:
                reference += f" {url}"
        elif style == "ieee":
            reference = ", ".join(authors) + f', "{title},"'
            if source:
                reference += f", {source}"
            if publisher:
                reference += f", {publisher}"
            reference += f", {year}."
            if doi:
                reference += f" doi: {doi}."
            elif url:
                reference += f" [Online]. Available: {url}"
        else:
            first = authors[0].split(",", 1)[0].split()[-1]
            key = re.sub(r"[^A-Za-z0-9]", "", first + year + title.split()[0]) or "reference"
            def esc(value: str) -> str:
                return value.replace("\\", "\\\\").replace("{", "\\{").replace("}", "\\}")
            fields = {"author": " and ".join(authors), "title": title, "year": year}
            if source:
                fields["journal"] = source
            if publisher:
                fields["publisher"] = publisher
            if doi:
                fields["doi"] = doi
            if url:
                fields["url"] = url
            field_text = ",\n".join(f"  {name} = {{{esc(value)}}}" for name, value in fields.items())
            reference = f"@article{{{key},\n{field_text}\n}}"
        return {"ok": True, "style": style, "reference": reference,
                "missing_fields": [field for field in ("source", "publisher", "url_or_doi") if not (source if field == "source" else publisher if field == "publisher" else url or doi)],
                "note": "Revisar el tipo de fuente y las reglas de la institución; no se verificó la existencia de la obra."}

    def _study_plan_create(self, args: dict[str, Any]) -> dict[str, Any]:
        topics = args["topics"]
        days = args["days_until_exam"]
        minutes = args.get("minutes_per_day", 90)
        confidence = args.get("confidence", "medium")
        weights = {"low": 2, "medium": 1, "high": 0}
        ordered = sorted(topics, key=lambda topic: (-weights[confidence], len(topic)))
        intervals = [0, 1, 3, 7, 14, 21, 30]
        schedule = []
        for day in range(days + 1):
            due = [topic for index, topic in enumerate(ordered) if (day - (index % min(days, 3))) in intervals]
            if not due and day % max(1, math.ceil(days / max(1, min(len(topics), 7)))) == 0:
                due = [ordered[(day // max(1, math.ceil(days / max(1, min(len(topics), 7))))) % len(ordered)]]
            if due:
                schedule.append({"day_before_exam": day, "session_minutes": minutes,
                                 "tasks": [{"topic": topic, "method": "active_recall + spaced_review"} for topic in due[:5]],
                                 "breaks": "5-10 min after each 25-50 min focus block"})
        return {"ok": True, "days_until_exam": days, "daily_minutes": minutes, "study_days": len(schedule),
                "schedule": schedule, "exam_day": {"day_before_exam": days, "tasks": ["Repaso ligero de conceptos clave", "Preparar materiales y descansar", "No introducir temas nuevos"]},
                "method": "simple_spaced_intervals", "note": "Ajustar el plan según evaluaciones, energía, materias y días realmente disponibles."}

    def _study_grade_calculate(self, args: dict[str, Any]) -> dict[str, Any]:
        assessments = args["assessments"]
        total_weight = sum(float(item["weight"]) for item in assessments)
        if total_weight > 100.000001:
            raise ValueError("La suma de ponderaciones completadas no puede superar 100%.")
        earned = sum(float(item["score"]) * float(item["weight"]) / 100.0 for item in assessments)
        remaining = max(0.0, 100.0 - total_weight)
        target = float(args["target_grade"])
        required = (target - earned) / (remaining / 100.0) if remaining > 0 else None
        return {"ok": True, "weighted_points_earned": round(earned, 3), "completed_weight_percent": round(total_weight, 3),
                "remaining_weight_percent": round(remaining, 3), "target_grade": target,
                "required_average_on_remaining": round(required, 3) if required is not None else None,
                "target_reachable": (required <= 100.0 if required is not None else earned >= target),
                "current_weighted_average": round(earned / (total_weight / 100), 3) if total_weight else None,
                "note": "Asume una escala 0-100 y que los pesos suman 100% al finalizar."}

    def _study_math_calculate(self, args: dict[str, Any]) -> dict[str, Any]:
        try:
            tree = ast.parse(args["expression"], mode="eval")
        except SyntaxError as exc:
            raise ValueError("Expresión matemática inválida.") from exc
        operators = {ast.Add: lambda a, b: a + b, ast.Sub: lambda a, b: a - b, ast.Mult: lambda a, b: a * b,
                     ast.Div: lambda a, b: a / b, ast.FloorDiv: lambda a, b: a // b, ast.Mod: lambda a, b: a % b,
                     ast.Pow: lambda a, b: a ** b}
        unary = {ast.UAdd: lambda a: a, ast.USub: lambda a: -a}
        def visit(node: ast.AST) -> float:
            if isinstance(node, ast.Expression):
                return visit(node.body)
            if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
                if abs(float(node.value)) > 1e12:
                    raise ValueError("Número fuera del límite permitido.")
                return float(node.value)
            if isinstance(node, ast.BinOp) and type(node.op) in operators:
                left, right = visit(node.left), visit(node.right)
                if isinstance(node.op, ast.Pow) and abs(right) > 12:
                    raise ValueError("El exponente absoluto máximo es 12.")
                result = operators[type(node.op)](left, right)
                if not math.isfinite(result) or abs(result) > 1e18:
                    raise ValueError("El resultado excede el rango permitido.")
                return result
            if isinstance(node, ast.UnaryOp) and type(node.op) in unary:
                return unary[type(node.op)](visit(node.operand))
            raise ValueError("Solo se permiten números, +, -, *, /, //, %, ** y paréntesis.")
        result = visit(tree)
        return {"ok": True, "expression": args["expression"], "result": result, "integer_result": result.is_integer() if isinstance(result, float) else True}

    def _study_research_outline(self, args: dict[str, Any]) -> dict[str, Any]:
        topic = args["topic"].strip()
        discipline = args.get("discipline", "")
        question = args.get("research_question", "").strip() or f"¿Cómo influye {topic} en el contexto delimitado por el trabajo?"
        return {"ok": True, "topic": topic, "discipline": discipline, "research_question_draft": question,
                "outline": ["Introducción y relevancia del problema", "Antecedentes y conceptos clave", "Marco teórico y definiciones operativas", "Pregunta, objetivos e hipótesis (si aplica)", "Metodología y criterios de selección de evidencia", "Resultados y análisis (solo después de recolectar datos)", "Limitaciones, sesgos y consideraciones éticas", "Conclusiones y líneas futuras"],
                "research_design_prompts": ["Delimitar población, período, lugar y variables.", "Elegir método cualitativo, cuantitativo o mixto según la pregunta.", "Definir cómo se verificará la calidad y trazabilidad de las fuentes.", "Documentar consentimiento, privacidad y conflictos de interés."],
                "source_policy": "No se generaron citas ni resultados; incorporar solo fuentes consultadas y verificables."}

    def _utility_unit_convert(self, args: dict[str, Any]) -> dict[str, Any]:
        value, source, target = float(args["value"]), args["from_unit"], args["to_unit"]
        dimension = next((name for name, units in self._UNITS.items() if source in units and target in units), None)
        if dimension is None:
            raise ValueError("Las unidades pertenecen a dimensiones distintas o no compatibles.")
        result = value * self._UNITS[dimension][source] / self._UNITS[dimension][target]
        return {"ok": True, "value": value, "from_unit": source, "to_unit": target,
                "result": result, "dimension": dimension, "precision_note": "Resultado sin redondear; el uso práctico puede requerir precisión y tolerancia específicas."}

    def _utility_text_analyze(self, args: dict[str, Any]) -> dict[str, Any]:
        content = args["text"]
        words = re.findall(r"\b[\wÁÉÍÓÚÜÑáéíóúüñ'-]+\b", content)
        sentences = self._sentences(content)
        paragraphs = [item for item in re.split(r"\n\s*\n", content) if item.strip()]
        freq = Counter(self._tokens(content))
        wpm = args.get("reading_wpm", 220)
        return {"ok": True, "characters": len(content), "characters_without_spaces": len(re.sub(r"\s", "", content)),
                "words": len(words), "sentences": len(sentences), "paragraphs": len(paragraphs),
                "estimated_reading_minutes": round(len(words) / wpm, 2), "reading_wpm": wpm,
                "frequent_terms": [{"term": term, "count": count} for term, count in freq.most_common(15)],
                "stored": False}
