"""Bounded local-environment probes and evidence-based task readiness reports.

The probe only checks whether allowlisted executable names are discoverable in
PATH and whether Python modules are import-resolvable. It never executes those
binaries, opens network connections, reads credential values, executes project
code, installs packages, scans arbitrary folders or changes the host. Results describe the machine running NODO, which may not be
the user's own device when NODO is remote.
"""
from __future__ import annotations

import importlib.util
import os
import platform
import shutil
import time
from pathlib import Path
from typing import Any, Iterable

_SCHEMA = "nodo.task-readiness.v1"

# Presence-only allowlist. No external executable is invoked.
_EXECUTABLES: dict[str, str] = {
    "python": "python", "node": "node", "npm": "npm", "git": "git",
    "ffmpeg": "ffmpeg", "ffprobe": "ffprobe", "blender": "blender",
    "godot": "godot", "adb": "adb", "java": "java", "gradle": "gradle",
    "docker": "docker", "chromium": "chromium",
    "google_chrome": "google-chrome", "firefox": "firefox",
}
_PYTHON_MODULES = (
    "PIL", "numpy", "trimesh", "open3d", "soundfile", "pydub", "cv2",
    "playwright", "selenium", "pytest", "fastapi", "mcp", "scipy",
    "pandas", "openpyxl", "docx", "pypdf", "bpy",
)

_TASK_PROFILES: dict[str, dict[str, Any]] = {
    "general": {
        "required_executables": (), "recommended_executables": ("git",),
        "required_modules": (), "recommended_modules": (),
        "native_tools": ("nodo_tool_intelligence_recommend", "nodo_tool_registry_health"),
        "caveats": ("La calidad semántica de una respuesta o entrega requiere evidencia del dominio y revisión independiente.",),
    },
    "software": {
        "required_executables": (), "recommended_executables": ("python", "node", "git"),
        "required_modules": (), "recommended_modules": (),
        "native_tools": ('nodo_repair_candidate_generate',),
        "caveats": ("La comprobación estática no demuestra que la aplicación funcione en producción.", "Los tests deben ejecutarse en el runtime y configuración objetivo para cerrar la validación."),
    },
    "web_app": {
        "required_executables": (), "recommended_executables": ("node", "npm", "git", "chromium", "google_chrome", "firefox"),
        "required_modules": (), "recommended_modules": ("playwright", "selenium"),
        "native_tools": ('dev_preview_start', 'dev_ui_e2e_suite_generate', 'dev_runtime_probe_script'),
        "caveats": ("Sin un navegador real conectado, no puede certificarse el flujo de usuario end-to-end.", "Las APIs externas requieren conectores autorizados y credenciales configuradas fuera de este diagnóstico."),
    },
    "image": {
        "required_executables": (), "recommended_executables": (),
        "required_modules": (), "recommended_modules": ("PIL", "numpy", "cv2"),
        "native_tools": ('dev_graphics_style_bible_generate',),
        "caveats": ("Las métricas de imagen detectan defectos técnicos, no garantizan estética, composición ni fidelidad a una intención.",),
    },
    "audio": {
        "required_executables": (), "recommended_executables": ("ffmpeg", "ffprobe"),
        "required_modules": (), "recommended_modules": ("soundfile", "pydub", "numpy"),
        "native_tools": (),
        "caveats": ("La inteligibilidad, mezcla, emoción y calidad perceptual requieren escucha humana o un evaluador de audio especializado.",),
    },
    "video": {
        "required_executables": (), "recommended_executables": ("ffmpeg", "ffprobe"),
        "required_modules": (), "recommended_modules": ("cv2", "numpy"),
        "native_tools": ('dev_storyboard_generate', 'dev_cinematic_delivery_package_generate'),
        "caveats": ("Los metadatos y fotogramas muestreados no prueban continuidad narrativa, sincronía ni calidad perceptual completa.",),
    },
    "3d": {
        "required_executables": (), "recommended_executables": ("blender",),
        "required_modules": (), "recommended_modules": ("trimesh", "numpy", "open3d"),
        "native_tools": (),
        "caveats": ("La auditoría geométrica no garantiza apariencia en el motor final, calidad artística, deformación visual correcta ni rendimiento en el dispositivo destino.",),
    },
    "android": {
        "required_executables": ("java",), "recommended_executables": ("adb", "gradle", "git"),
        "required_modules": (), "recommended_modules": (),
        "native_tools": ("dev_android_project_create", "dev_android_build", "dev_android_smoke_test", "dev_android_ui_test", "dev_android_install"),
        "caveats": ("Sin Android SDK/dispositivo o emulador accesible no se demuestra instalación ni funcionamiento real en Android.",),
    },
    "data": {
        "required_executables": (), "recommended_executables": (),
        "required_modules": (), "recommended_modules": ("pandas", "numpy", "openpyxl"),
        "native_tools": ("study_dataset_profile", "pro_research_lab_replicate_stats", "pro_research_lab_linear_calibration_fit"),
        "caveats": ("Los análisis descriptivos no prueban causalidad ni representatividad; las conclusiones dependen de la procedencia y calidad de los datos.",),
    },
    "documents": {
        "required_executables": (), "recommended_executables": (),
        "required_modules": (), "recommended_modules": ("docx", "openpyxl", "pypdf"),
        "native_tools": ('study_notes_summary', 'study_citation_format', 'pro_legal_checklist_validate'),
        "caveats": ("La estructura del documento no demuestra exactitud legal, financiera, técnica ni editorial de su contenido.",),
    },
    "cybersecurity": {
        "required_executables": (), "recommended_executables": ("docker", "git"),
        "required_modules": (), "recommended_modules": (),
        "native_tools": ("cyber_static_code_audit", "cyber_dependency_inventory", "cyber_project_secret_scan", "cyber_project_risk_assessment", "cyber_threat_model"),
        "caveats": ("Las comprobaciones locales no equivalen a un pentest completo ni autorizan escanear activos de terceros.", "Todo test activo debe limitarse a activos propios o con autorización explícita."),
    },
    "browser_e2e": {
        "required_executables": (), "recommended_executables": ("chromium", "google_chrome", "firefox"),
        "required_modules": (), "recommended_modules": ("playwright", "selenium"),
        "native_tools": ('dev_runtime_probe_script',),
        "caveats": ("Un script de probe o un navegador instalado no demuestran que una sesión real esté conectada; el test debe ejecutarse contra la app objetivo.",),
    },
}


class TaskReadinessError(ValueError):
    """Invalid task-readiness request."""


class TaskReadinessAssessor:
    """Probe local execution prerequisites and produce an actionable task preflight."""

    def __init__(self, workspace: Path | str | None = None) -> None:
        self.workspace = Path(workspace).expanduser() if workspace is not None else None
        if self.workspace is not None and not self.workspace.is_absolute():
            self.workspace = (Path.cwd() / self.workspace).resolve()

    def _probe_executable(self, key: str, executable_name: str) -> tuple[str, dict[str, Any]]:
        # Presence-only: never execute a PATH-resolved binary, even with --version.
        # A hostile executable earlier on PATH must not gain code execution via a diagnostic.
        executable = shutil.which(executable_name)
        return key, {
            "available": bool(executable),
            "version": None,
            "version_probe": "not_executed_for_safety" if executable else "not_found",
        }

    @staticmethod
    def _module_available(name: str) -> bool:
        try:
            return importlib.util.find_spec(name) is not None
        except (ImportError, ValueError, AttributeError):
            return False

    def probe(self) -> dict[str, Any]:
        started = time.perf_counter()
        commands: dict[str, dict[str, Any]] = {}
        for name, executable_name in _EXECUTABLES.items():
            key, item = self._probe_executable(name, executable_name)
            commands[key] = item
        modules = {name: self._module_available(name) for name in _PYTHON_MODULES}
        workspace: dict[str, Any] = {"configured": self.workspace is not None}
        if self.workspace is not None:
            try:
                exists = self.workspace.exists()
                is_dir = self.workspace.is_dir() if exists else False
                workspace.update({"exists": exists, "is_directory": is_dir, "readable": bool(is_dir and os.access(self.workspace, os.R_OK)),
                                  "writable": bool(is_dir and os.access(self.workspace, os.W_OK))})
                if is_dir:
                    try:
                        workspace["free_bytes"] = shutil.disk_usage(self.workspace).free
                    except OSError:
                        workspace["free_bytes"] = None
            except OSError:
                workspace.update({"exists": False, "is_directory": False, "readable": False, "writable": False, "free_bytes": None})
        return {
            "schema": "nodo.environment-capability-probe.v1",
            "status": "completed",
            "host": {"os": platform.system(), "os_release": platform.release()[:80], "architecture": platform.machine()[:40],
                     "python": platform.python_version(), "python_implementation": platform.python_implementation()},
            "execution_boundary": {
                "describes": "el proceso/host donde está ejecutándose NODO",
                "user_device_access_verified": False,
                "executable_commands_run": 0,
                "versions_verified": False,
                "network_probed": False,
                "credentials_read": False,
                "project_code_executed": False,
                "packages_installed": False,
                "note": "Si NODO corre en un servidor, estos datos describen el servidor y no el PC del usuario. El acceso al dispositivo requiere un worker local enlazado y autenticado.",
            },
            "executables": commands,
            "python_modules": modules,
            "workspace": workspace,
            "summary": {
                "executables_available": sum(1 for item in commands.values() if item["available"]),
                "executables_checked": len(commands),
                "python_modules_available": sum(modules.values()),
                "python_modules_checked": len(modules),
                "duration_ms": round((time.perf_counter() - started) * 1000, 2),
            },
            "privacy": {"credential_values_read": False, "environment_values_exposed": False, "arbitrary_paths_scanned": False},
        }

    def assess(self, task_type: str, objective: str, environment: dict[str, Any], visible_tools: Iterable[str] = ()) -> dict[str, Any]:
        if not isinstance(task_type, str) or task_type not in _TASK_PROFILES:
            raise TaskReadinessError(f"task_type must be one of: {', '.join(sorted(_TASK_PROFILES))}.")
        if not isinstance(objective, str) or not 3 <= len(objective.strip()) <= 500:
            raise TaskReadinessError("objective must contain 3 to 500 characters.")
        if not isinstance(environment, dict) or not isinstance(environment.get("executables"), dict) or not isinstance(environment.get("python_modules"), dict):
            raise TaskReadinessError("A valid environment probe result is required.")
        profile = _TASK_PROFILES[task_type]
        visible = set(visible_tools)
        commands = environment["executables"]
        modules = environment["python_modules"]
        missing_required = [name for name in profile["required_executables"] if not commands.get(name, {}).get("available")]
        missing_required_modules = [name for name in profile["required_modules"] if not modules.get(name, False)]
        missing_recommended = [name for name in profile["recommended_executables"] if not commands.get(name, {}).get("available")]
        missing_recommended_modules = [name for name in profile["recommended_modules"] if not modules.get(name, False)]
        native = [name for name in profile["native_tools"] if name in visible]
        required_gaps = missing_required + [f"python:{name}" for name in missing_required_modules]
        optional_gaps = missing_recommended + [f"python:{name}" for name in missing_recommended_modules]
        blockers = [{"code": "required_capability_missing", "capability": name,
                     "impact": "La ejecución o comprobación solicitada no puede completarse con garantías en este host."} for name in required_gaps]
        warnings = [{"code": "recommended_capability_missing", "capability": name,
                     "impact": "Se puede avanzar parcialmente, pero falta esta validación o capacidad auxiliar."} for name in optional_gaps]
        if not native:
            warnings.append({"code": "native_tools_not_visible", "impact": "La credencial actual no descubre las herramientas NODO sugeridas para este tipo de tarea."})
        if environment.get("execution_boundary", {}).get("user_device_access_verified") is not True:
            warnings.append({"code": "user_device_bridge_unverified", "impact": "No está verificado el acceso al PC/teléfono del usuario desde este proceso NODO."})
        status = "blocked" if blockers else ("ready_with_gaps" if warnings else "ready")
        suggested_steps = []
        for name in missing_required:
            suggested_steps.append(f"Instalar o conectar {name} en el host de NODO y repetir el preflight.")
        for name in missing_required_modules:
            suggested_steps.append(f"Instalar el módulo Python {name} en el entorno virtual de NODO y repetir el preflight.")
        if missing_recommended or missing_recommended_modules:
            suggested_steps.append("Agregar las capacidades opcionales faltantes solo cuando la tarea requiera esa validación adicional.")
        if environment.get("execution_boundary", {}).get("user_device_access_verified") is not True:
            suggested_steps.append("Para operar sobre el dispositivo del usuario, ejecutar NODO allí o enlazar un worker local autenticado con permisos mínimos.")
        if not suggested_steps:
            suggested_steps.append("Comenzar con las herramientas visibles y validar cada resultado según los criterios de aceptación de la tarea.")
        return {
            "schema": _SCHEMA,
            "task_type": task_type,
            "objective": objective.strip(),
            "status": status,
            "readiness": {"blocker_count": len(blockers), "warning_count": len(warnings), "visible_native_tool_count": len(native)},
            "available_nodo_tools": native,
            "environment_gaps": {"required": required_gaps, "recommended": optional_gaps},
            "blockers": blockers,
            "warnings": warnings,
            "limitations_to_disclose": list(profile["caveats"]),
            "execution_limits": [
                "El preflight no verifica credenciales ni autenticación contra servicios externos.",
                "No ejecuta binarios ni verifica sus versiones; detecta su presencia en PATH.",
                "No valida que el modelo conectado tenga la calidad necesaria para generar el resultado.",
                "La disponibilidad de una herramienta no demuestra que una tarea concreta vaya a completarse correctamente.",
            ],
            "next_steps": suggested_steps,
            "verification_policy": {"execute_project_code": False, "execute_host_binaries": False,
                                    "network_requests": 0, "install_dependencies": False,
                                    "modify_projects": False, "approve_side_effects_automatically": False},
        }

    @staticmethod
    def supported_task_types() -> list[str]:
        return sorted(_TASK_PROFILES)


__all__ = ["TaskReadinessAssessor", "TaskReadinessError"]
