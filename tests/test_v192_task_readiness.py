from __future__ import annotations

from pathlib import Path

import pytest

from nodo_edge.security import Policy, Principal
from nodo_edge.storage import Store
from nodo_edge.task_readiness import TaskReadinessAssessor, TaskReadinessError
from nodo_edge.tools import TOOL_DEFINITIONS, ToolService
from nodo_edge.tool_quality import ToolOutcomeQualityIntelligence, ToolQualityError
from release_files import app_script


def _environment(*, java: bool = False) -> dict:
    executable_names = (
        "python", "node", "npm", "git", "ffmpeg", "ffprobe", "blender", "godot",
        "adb", "java", "gradle", "docker", "chromium", "google_chrome", "firefox",
    )
    module_names = (
        "PIL", "numpy", "trimesh", "open3d", "soundfile", "pydub", "cv2", "playwright",
        "selenium", "pytest", "fastapi", "mcp", "scipy", "pandas", "openpyxl", "docx", "pypdf", "bpy",
    )
    return {
        "executables": {
            name: {"available": name == "java" and java, "version": "JDK test" if name == "java" and java else None,
                   "version_probe": "ok" if name == "java" and java else "not_found"}
            for name in executable_names
        },
        "python_modules": {name: False for name in module_names},
        "host": {"os": "TestOS", "python": "3.13"},
        "summary": {"executables_available": int(java), "executables_checked": len(executable_names),
                    "python_modules_available": 0, "python_modules_checked": len(module_names), "duration_ms": 0},
        "execution_boundary": {"user_device_access_verified": False, "executable_commands_run": 0, "versions_verified": False, "network_probed": False,
                               "credentials_read": False, "project_code_executed": False,
                               "packages_installed": False,
                               "note": "Test host boundary."},
    }


def test_preflight_requires_a_trusted_probe_shape_and_known_task_type():
    assessor = TaskReadinessAssessor()
    with pytest.raises(TaskReadinessError):
        assessor.assess("unknown_task", "A valid objective", _environment())
    with pytest.raises(TaskReadinessError):
        assessor.assess("software", "ok", {"executables": {}})


def test_environment_probe_only_returns_bounded_metadata_and_no_paths_or_secrets(tmp_path: Path):
    assessor = TaskReadinessAssessor(tmp_path)
    report = assessor.probe()
    assert report["schema"] == "nodo.environment-capability-probe.v1"
    assert report["execution_boundary"]["network_probed"] is False
    assert report["execution_boundary"]["credentials_read"] is False
    assert report["execution_boundary"]["executable_commands_run"] == 0
    assert report["execution_boundary"]["versions_verified"] is False
    assert report["privacy"]["environment_values_exposed"] is False
    assert report["workspace"]["exists"] is True
    assert report["summary"]["executables_checked"] == 15
    assert all("path" not in str(item).lower() for item in report["executables"].values())


def test_quality_feedback_has_specific_environment_runtime_and_perceptual_categories(tmp_path: Path):
    service = ToolOutcomeQualityIntelligence(tmp_path / "quality.db")
    service.record("dev_model_generate", 2, ["environment_gap", "perceptual_quality", "missing_evidence"])
    report = service.report(["dev_model_generate"])
    top_issues = {item["code"]: item["label"] for item in report["tools"][0]["top_issues"]}
    assert top_issues["environment_gap"] == "Faltó una dependencia o capacidad del entorno"
    assert top_issues["perceptual_quality"] == "Calidad visual, sonora o perceptual insuficiente"
    assert top_issues["missing_evidence"] == "Faltó evidencia o verificación"
    with pytest.raises(ToolQualityError):
        service.record("dev_model_generate", 1, ["prompt text=secret"])


def test_readiness_pack_is_part_of_the_reproducible_benchmark():
    from nodo_edge.capability_benchmarks import ToolCapabilityBenchmarkSuite

    report = ToolCapabilityBenchmarkSuite().run(["environment_readiness"])
    assert report["status"] == "passed"
    assert report["summary"]["domains_tested"] == 1
    assert report["summary"]["failed_checks"] == 0
    assert report["domains"][0]["passed_checks"] == 7


def test_preflight_dashboard_controls_and_new_quality_labels_are_present():
    root = Path(__file__).resolve().parents[1] / "src/nodo_edge/static"
    html = (root / "index.html").read_text(encoding="utf-8")
    script = app_script(root)
    for element_id in ("taskReadinessType", "taskReadinessObjective", "taskReadinessRunBtn", "taskReadinessOutput"):
        assert html.count(f'id="{element_id}"') == 1
    assert "task-readiness" in script
    assert "Elegí como máximo tres categorías" in script
    assert 'value="environment_gap"' in html
    assert 'value="perceptual_quality"' in html
    assert 'value="runtime_mismatch"' in html
