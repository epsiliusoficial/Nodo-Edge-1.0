from __future__ import annotations

import json
from pathlib import Path

import pytest

from nodo_edge.dev_workbench import DevelopmentWorkbench, WorkbenchError
from nodo_edge.security import Policy, Principal
from nodo_edge.tools import TOOL_DEFINITIONS, ToolService
from nodo_edge.storage import Store


def _workbench(tmp_path: Path) -> tuple[DevelopmentWorkbench, Path]:
    wb = DevelopmentWorkbench(tmp_path / "projects")
    wb.create_project("candidate-lab", "web", "v1.91 candidate generation")
    return wb, wb._project("candidate-lab")


def test_json_trailing_comma_candidate_is_generated_and_staged_without_touching_source(tmp_path: Path):
    wb, project = _workbench(tmp_path)
    source = project / "settings.json"
    original = b'\xef\xbb\xbf{\n  "label": "comma, inside string",\n  "items": [1, 2,],\n}\n'
    source.write_bytes(original)

    result = wb.generate_repair_candidate(
        "candidate-lab", "settings.json", "settings.candidate.json", "data_docs",
        "json_trailing_commas", "agent-json", acceptance_criteria=["El JSON debe parsear sin claves duplicadas."],
    )
    candidate = project / result["candidate_path"]
    assert result["status"] == "candidate_staged"
    assert result["generator"] == "deterministic_local_no_provider_call"
    assert result["source_modified"] is False
    assert result["generation"]["trailing_commas_removed"] == 2
    assert result["generation"]["utf8_bom_removed"] is True
    assert source.read_bytes() == original
    assert candidate.read_text(encoding="utf-8").count('"comma, inside string"') == 1
    assert json.loads(candidate.read_text(encoding="utf-8")) == {"label": "comma, inside string", "items": [1, 2]}

    cycle_id = result["cycle"]["cycle_id"]
    validated = wb.validate_repair_cycle("candidate-lab", cycle_id, "agent-json")
    assert validated["candidate_status"] == "passed"
    assert validated["status"] == "improved"
    assert source.read_bytes() == original
    denied = wb.apply_repair_cycle("candidate-lab", cycle_id, "agent-json", approve=False)
    assert denied["status"] == "approval_required"
    wb.shutdown_previews()


def test_json_candidate_rejects_duplicate_keys_comments_and_unsupported_repairs(tmp_path: Path):
    wb, project = _workbench(tmp_path)
    source = project / "duplicate.json"
    source.write_text('{"mode": 1, "mode": 2,}\n', encoding="utf-8")
    with pytest.raises(WorkbenchError, match="Duplicate JSON object key"):
        wb.generate_repair_candidate("candidate-lab", "duplicate.json", "duplicate.fixed.json", "code", "json_trailing_commas", "agent")
    assert not (project / "duplicate.fixed.json").exists()
    assert source.read_text(encoding="utf-8") == '{"mode": 1, "mode": 2,}\n'

    source.write_text('{// comments are not JSON\n"x": 1,}\n', encoding="utf-8")
    with pytest.raises(WorkbenchError, match="remains invalid"):
        wb.generate_repair_candidate("candidate-lab", "duplicate.json", "comment.fixed.json", "code", "json_trailing_commas", "agent")
    assert not (project / "comment.fixed.json").exists()

    source.write_text('{"x": 1}\n', encoding="utf-8")
    with pytest.raises(WorkbenchError, match="No supported deterministic JSON repair"):
        wb.generate_repair_candidate("candidate-lab", "duplicate.json", "nochange.fixed.json", "code", "json_trailing_commas", "agent")
    wb.shutdown_previews()


def test_text_normalization_removes_only_bom_and_line_ending_variants(tmp_path: Path):
    wb, project = _workbench(tmp_path)
    source = project / "module.py"
    original = b"\xef\xbb\xbfdef answer():\r\n    return 42\r\n"
    source.write_bytes(original)
    result = wb.generate_repair_candidate(
        "candidate-lab", "module.py", "module.candidate.py", "code",
        "text_bom_newlines", "agent-text",
    )
    candidate = project / result["candidate_path"]
    assert source.read_bytes() == original
    assert candidate.read_bytes() == b"def answer():\n    return 42\n"
    validated = wb.validate_repair_cycle("candidate-lab", result["cycle"]["cycle_id"], "agent-text")
    assert validated["candidate_status"] == "passed"
    assert validated["status"] == "improved"
    wb.shutdown_previews()


def test_candidate_generator_refuses_overwrite_private_paths_and_bad_strategy(tmp_path: Path):
    wb, project = _workbench(tmp_path)
    (project / "data.json").write_text('{"x": 1,}\n', encoding="utf-8")
    (project / "already.json").write_text("{}\n", encoding="utf-8")
    with pytest.raises(WorkbenchError, match="never overwrite"):
        wb.generate_repair_candidate("candidate-lab", "data.json", "already.json", "code", "json_trailing_commas", "agent")
    with pytest.raises(WorkbenchError, match="private, dependency or credential"):
        wb.generate_repair_candidate("candidate-lab", "data.json", ".nodo/out.json", "code", "json_trailing_commas", "agent")
    with pytest.raises(WorkbenchError, match="strategy must be"):
        wb.generate_repair_candidate("candidate-lab", "data.json", "out.json", "code", "auto_magic", "agent")
    assert (project / "data.json").read_text(encoding="utf-8") == '{"x": 1,}\n'
    wb.shutdown_previews()


def test_mcp_tool_contract_requires_dev_write_and_runs_real_generation(tmp_path: Path):
    names = {item["name"] for item in TOOL_DEFINITIONS}
    assert "nodo_repair_candidate_generate" in names
    assert Policy.TOOL_SCOPES["nodo_repair_candidate_generate"] == {"dev:write"}

    store = Store(tmp_path / "nodo.db")
    service = ToolService(store, Policy())
    service.dev_workbench = DevelopmentWorkbench(tmp_path / "projects")
    service.dev_workbench.create_project("mcp-candidate", "web", "MCP candidate generation")
    project = service.dev_workbench._project("mcp-candidate")
    (project / "broken.json").write_text('{"values": [1, 2,],}\n', encoding="utf-8")
    result = service.call("nodo_repair_candidate_generate", {
        "project_id": "mcp-candidate", "source_path": "broken.json",
        "candidate_path": "broken.candidate.json", "domain": "code", "strategy": "json_trailing_commas",
    }, Principal("mcp-agent", frozenset({"dev:write"})), apply_ahorro=False)
    assert result["ok"] is True
    assert result["result"]["cycle"]["candidate_staged_privately"] is True
    assert (project / "broken.json").read_text(encoding="utf-8") == '{"values": [1, 2,],}\n'
    service.dev_workbench.shutdown_previews()


def test_obj_candidate_generation_uses_existing_conservative_repair_and_stages_cycle(tmp_path: Path):
    wb, project = _workbench(tmp_path)
    source_dir = project / "models"
    source_dir.mkdir()
    source = source_dir / "tetra.obj"
    source.write_text("\n".join([
        "o tetra", "v 0 0 0", "v 1 0 0", "v 0 1 0", "v 0 0 1", "v 0 0 1.000001",
        "f 1 3 2", "f 1 2 5", "f 2 3 5", "f 3 1 4", "",
    ]), encoding="utf-8")
    original = source.read_bytes()
    result = wb.generate_repair_candidate(
        "candidate-lab", "models/tetra.obj", "models/tetra.candidate.obj", "3d",
        "obj_conservative_mesh", "agent-3d", weld_epsilon=0.00001,
    )
    assert source.read_bytes() == original
    assert (project / "models/tetra.candidate.obj").is_file()
    assert result["generation"]["original_preserved"] is True
    assert result["generation"]["welded_vertices"] >= 1
    assert result["cycle"]["candidate_staged_privately"] is True
    assert result["preflight"]["executed_project_code"] is False
    validated = wb.validate_repair_cycle("candidate-lab", result["cycle"]["cycle_id"], "agent-3d")
    assert validated["status"] == "improved"
    assert validated["candidate_status"] == "passed_with_warnings"
    gated = wb.apply_repair_cycle("candidate-lab", result["cycle"]["cycle_id"], "agent-3d", approve=True)
    assert gated["status"] == "warning_acknowledgement_required"
    applied = wb.apply_repair_cycle("candidate-lab", result["cycle"]["cycle_id"], "agent-3d", approve=True, acknowledge_warnings=True)
    assert applied["applied"] is True
    rolled_back = wb.rollback_repair_cycle("candidate-lab", result["cycle"]["cycle_id"], "agent-3d", applied["after_sha256"])
    assert rolled_back["rolled_back"] is True
    assert source.read_bytes() == original
    wb.shutdown_previews()
