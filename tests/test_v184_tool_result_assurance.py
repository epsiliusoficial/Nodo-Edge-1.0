from __future__ import annotations

import math
from pathlib import Path

from nodo_edge.security import Policy, Principal
from nodo_edge.storage import Store
from nodo_edge.tool_result_assurance import ToolResultAssurance
from nodo_edge.tools import ToolService
from nodo_edge.scene_studio import _GLBBuilder, inspect_asset


def test_assurance_distinguishes_structural_completion_from_semantic_truth():
    assurance = ToolResultAssurance()
    original = {
        "ok": True,
        "cards": [{"front": "Concepto", "back": "Definición", "source_quote": "texto fuente"}],
        "limitations": ["Las tarjetas son extractivas y deben revisarse."],
    }
    report = assurance.assess("study_flashcards_generate", original, {"study_quiz_generate"})

    assert report["status"] == "completed"
    assert report["verification_level"] == "structural_only_not_semantic_correctness"
    assert report["summary"]["evidence_item_count"] == 1
    assert report["summary"]["limitation_count"] == 1
    assert report["suggested_next_tools"] == [{
        "tool": "study_quiz_generate",
        "reason": "Comprobar recuperación activa de los conceptos de las tarjetas.",
        "arguments_required": "yes",
    }]
    assert report["privacy"]["content_persisted"] is False
    assert "Definición" not in str(report)


def test_assurance_detects_explicit_failure_warnings_and_empty_results():
    assurance = ToolResultAssurance()
    failed = assurance.assess("dev_model_generate", {"ok": False, "error": "generation_failed"})
    warning = assurance.assess("dev_model_generate", {"ok": True, "files": ["model.glb"], "warnings": ["Texture fallback used"]})
    empty = assurance.assess("utility_text_analyze", {"ok": True})

    assert failed["status"] == "failed"
    assert failed["suggested_next_tools"] == []
    assert warning["status"] == "completed_with_warnings"
    assert warning["summary"]["warning_count"] == 1
    assert empty["status"] == "insufficient_output"


def test_assurance_flags_non_finite_json_values_without_raising():
    assurance = ToolResultAssurance()
    report = assurance.assess("utility_unit_convert", {"ok": True, "value": math.nan})
    assert report["status"] == "review_required"
    assert report["summary"]["serialized_bytes"] is None
    assert "result_not_json_safe_or_exceeds_size_limit" in report["caveats"]


def test_external_tool_calls_receive_assurance_but_internal_dependency_calls_do_not(tmp_path: Path):
    service = ToolService(Store(tmp_path / "nodo.db"), Policy())
    principal = Principal("agent:study", frozenset({"study:read"}), "credential-study")
    service._call_impl = lambda name, arguments, actor: {
        "ok": True, "cards": [{"front": "Q", "back": "A"}],
    }

    external = service.call("study_flashcards_generate", {"notes": "apuntes suficientes"}, principal)
    internal = service.call_internal("study_flashcards_generate", {"notes": "apuntes suficientes"}, principal)

    assert external["nodo_assurance"]["status"] == "completed"
    assert [item["tool"] for item in external["nodo_assurance"]["suggested_next_tools"]] == ["study_quiz_generate"]
    assert "nodo_assurance" not in internal


def test_procedural_cylinder_and_cone_caps_keep_outward_face_winding(tmp_path: Path):
    for primitive in ("cylinder", "cone"):
        builder = _GLBBuilder()
        builder.add_part(
            {
                "primitive": primitive,
                "name": f"Test_{primitive}",
                "color": (0.3, 0.5, 0.7),
                "position": (0, 0, 0),
                "scale": (1, 1, 1),
            },
            {},
        )
        path = tmp_path / f"{primitive}.glb"
        path.write_bytes(builder.finish(f"Test {primitive}", {}))
        report = inspect_asset(path)
        assert report["inconsistent_winding_edges"] == 0
        assert report["boundary_edges"] == 0
        assert report["nonmanifold_edges"] == 0
