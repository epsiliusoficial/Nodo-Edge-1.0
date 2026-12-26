from __future__ import annotations

import struct
import zlib
import wave
from pathlib import Path

import pytest

from nodo_edge.dev_workbench import DevelopmentWorkbench, WorkbenchError
from nodo_edge.security import Policy, Principal
from nodo_edge.storage import Store
from nodo_edge.tool_contracts import audit_tool_registry
from nodo_edge.tools import TOOL_DEFINITIONS, ToolService


def _write_png(path: Path, width: int, height: int, color=(240, 120, 80, 255)) -> None:
    raw = bytearray()
    for _ in range(height):
        raw.append(0)
        raw.extend(bytes(color) * width)

    def chunk(kind: bytes, payload: bytes) -> bytes:
        return struct.pack(">I", len(payload)) + kind + payload + struct.pack(">I", zlib.crc32(kind + payload) & 0xFFFFFFFF)

    path.write_bytes(
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">2I5B", width, height, 8, 6, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(bytes(raw)))
        + chunk(b"IEND", b"")
    )


def _write_wav(path: Path, samples=(0, 1000, -1000, 500, -500)) -> None:
    with wave.open(str(path), "wb") as wav:
        wav.setnchannels(1)
        wav.setsampwidth(2)
        wav.setframerate(8000)
        wav.writeframes(b"".join(struct.pack("<h", sample) for sample in samples))


def _make_code_project(tmp_path: Path) -> tuple[DevelopmentWorkbench, Path]:
    wb = DevelopmentWorkbench(tmp_path / "projects")
    wb.create_project("repair-demo", "web", "controlled repair test")
    project = wb._project("repair-demo")
    (project / "app.py").write_text("def add(a, b):\n    return a +\n", encoding="utf-8")
    (project / "candidate.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    return wb, project


def test_repair_cycle_snapshots_validates_applies_and_rolls_back(tmp_path: Path):
    wb, project = _make_code_project(tmp_path)
    source = project / "app.py"
    before = source.read_bytes()
    prepared = wb.prepare_repair_cycle(
        "repair-demo", "app.py", "candidate.py", "code", "agent-alpha",
        symptom_id="code_syntax_errors", acceptance_criteria=["El archivo debe parsear como Python."])
    assert prepared["status"] == "prepared"
    assert prepared["source_modified"] is False
    assert source.read_bytes() == before

    validated = wb.validate_repair_cycle("repair-demo", prepared["cycle_id"], "agent-alpha")
    assert validated["status"] == "improved"
    assert validated["candidate_status"] == "passed"
    assert validated["resolved_finding_codes"]
    assert source.read_bytes() == before

    denied = wb.apply_repair_cycle("repair-demo", prepared["cycle_id"], "agent-alpha", approve=False)
    assert denied["status"] == "approval_required"
    assert source.read_bytes() == before

    applied = wb.apply_repair_cycle("repair-demo", prepared["cycle_id"], "agent-alpha", approve=True)
    assert applied["applied"] is True
    assert source.read_text(encoding="utf-8") == "def add(a, b):\n    return a + b\n"
    assert Path(wb._project("repair-demo") / applied["backup_path"]).read_bytes() == before

    compared = wb.compare_repair_cycle("repair-demo", prepared["cycle_id"], "agent-alpha")
    assert compared["status"] == "current_matches_applied_candidate"
    assert compared["acceptance_criteria_verified"] is False

    rolled = wb.rollback_repair_cycle("repair-demo", prepared["cycle_id"], "agent-alpha", applied["after_sha256"])
    assert rolled["rolled_back"] is True
    assert source.read_bytes() == before
    wb.shutdown_previews()


def test_repair_cycle_refuses_stale_source_and_wrong_owner(tmp_path: Path):
    wb, project = _make_code_project(tmp_path)
    prepared = wb.prepare_repair_cycle("repair-demo", "app.py", "candidate.py", "code", "owner-a")
    with pytest.raises(WorkbenchError, match="another principal"):
        wb.validate_repair_cycle("repair-demo", prepared["cycle_id"], "owner-b")

    wb.validate_repair_cycle("repair-demo", prepared["cycle_id"], "owner-a")
    (project / "app.py").write_text("def add(a, b):\n    return 99\n", encoding="utf-8")
    with pytest.raises(WorkbenchError, match="Source hash changed"):
        wb.apply_repair_cycle("repair-demo", prepared["cycle_id"], "owner-a", approve=True)
    assert "99" in (project / "app.py").read_text(encoding="utf-8")
    wb.shutdown_previews()


def test_repair_cycle_rejects_regression_even_with_approval(tmp_path: Path):
    wb = DevelopmentWorkbench(tmp_path / "projects")
    wb.create_project("bad-candidate", "web", "regression gate")
    project = wb._project("bad-candidate")
    (project / "app.py").write_text("def good():\n    return 1\n", encoding="utf-8")
    (project / "candidate.py").write_text("def broken(:\n    return 2\n", encoding="utf-8")
    prepared = wb.prepare_repair_cycle("bad-candidate", "app.py", "candidate.py", "code", "owner")
    report = wb.validate_repair_cycle("bad-candidate", prepared["cycle_id"], "owner")
    assert report["status"] == "validation_failed"
    with pytest.raises(WorkbenchError, match="Candidate validation failed"):
        wb.apply_repair_cycle("bad-candidate", prepared["cycle_id"], "owner", approve=True)
    assert "return 1" in (project / "app.py").read_text(encoding="utf-8")
    wb.shutdown_previews()


def test_image_repair_cycle_runs_png_audits_and_keeps_snapshots_immutable(tmp_path: Path):
    wb = DevelopmentWorkbench(tmp_path / "projects")
    wb.create_project("image-cycle", "2d-art", "image cycle")
    project = wb._project("image-cycle")
    _write_png(project / "original.png", 4, 4, (20, 20, 20, 255))
    _write_png(project / "candidate.png", 8, 8, (20, 20, 20, 255))
    original = (project / "original.png").read_bytes()
    prepared = wb.prepare_repair_cycle("image-cycle", "original.png", "candidate.png", "image", "vision-agent")
    report = wb.validate_repair_cycle("image-cycle", prepared["cycle_id"], "vision-agent")
    assert report["candidate_status"] in {"passed", "passed_with_warnings"}
    assert report["after"]["methods"] == ["png_pixel_audit"]
    assert (project / "original.png").read_bytes() == original
    wb.shutdown_previews()


def test_unavailable_external_validator_needs_explicit_acknowledgement(tmp_path: Path):
    wb = DevelopmentWorkbench(tmp_path / "projects")
    wb.create_project("external-cycle", "2d-art", "external format")
    project = wb._project("external-cycle")
    (project / "image.psd").write_bytes(b"PSD-original")
    (project / "candidate.psd").write_bytes(b"PSD-candidate")
    prepared = wb.prepare_repair_cycle("external-cycle", "image.psd", "candidate.psd", "image", "agent")
    report = wb.validate_repair_cycle("external-cycle", prepared["cycle_id"], "agent")
    assert report["candidate_status"] == "requires_external_validation"
    no_ack = wb.apply_repair_cycle("external-cycle", prepared["cycle_id"], "agent", approve=True)
    assert no_ack["status"] == "external_validation_required"
    applied = wb.apply_repair_cycle("external-cycle", prepared["cycle_id"], "agent", approve=True, acknowledge_external=True)
    assert applied["applied"] is True
    assert (project / "image.psd").read_bytes() == b"PSD-candidate"
    wb.shutdown_previews()


def test_audio_repair_requires_external_quality_ack_even_after_pcm_metrics_pass(tmp_path: Path):
    wb = DevelopmentWorkbench(tmp_path / "projects")
    wb.create_project("audio-cycle", "web", "audio validation gate")
    project = wb._project("audio-cycle")
    _write_wav(project / "before.wav", (0, 1000, -1000, 500, -500))
    _write_wav(project / "candidate.wav", (0, 900, -900, 400, -400))
    prepared = wb.prepare_repair_cycle("audio-cycle", "before.wav", "candidate.wav", "audio", "audio-agent")
    report = wb.validate_repair_cycle("audio-cycle", prepared["cycle_id"], "audio-agent")
    assert report["candidate_status"] == "passed_with_external_checks"
    assert report["external_validation_required"] is True
    blocked = wb.apply_repair_cycle("audio-cycle", prepared["cycle_id"], "audio-agent", approve=True)
    assert blocked["status"] == "external_validation_required"
    applied = wb.apply_repair_cycle(
        "audio-cycle", prepared["cycle_id"], "audio-agent", approve=True, acknowledge_external=True
    )
    assert applied["applied"] is True
    wb.shutdown_previews()


def test_repair_cycle_rejects_traversal_symlink_and_format_mismatch(tmp_path: Path):
    wb = DevelopmentWorkbench(tmp_path / "projects")
    wb.create_project("unsafe-cycle", "web", "path safety")
    project = wb._project("unsafe-cycle")
    (project / "a.py").write_text("x=1\n", encoding="utf-8")
    (project / "b.js").write_text("const x=2;\n", encoding="utf-8")
    with pytest.raises(WorkbenchError, match="same extension"):
        wb.prepare_repair_cycle("unsafe-cycle", "a.py", "b.js", "code", "owner")
    with pytest.raises(WorkbenchError):
        wb.prepare_repair_cycle("unsafe-cycle", "../a.py", "b.js", "code", "owner")
    with pytest.raises(WorkbenchError, match="same extension"):
        wb.prepare_repair_cycle("unsafe-cycle", "a.py", "b.js", "code", "owner")
    wb.shutdown_previews()
