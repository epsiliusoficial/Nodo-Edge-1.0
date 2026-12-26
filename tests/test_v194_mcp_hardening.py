from __future__ import annotations

import base64


def test_tool_error_payload_redacts_posix_and_windows_paths_and_is_actionable():
    from nodo_edge.mcp_errors import tool_error_payload

    payload = tool_error_payload(
        "dev_model_generate",
        RuntimeError(r"Failed at C:\\Users\\runner\\AppData\\Local\\NODO\\private.obj and /srv/nodo/data/projects/secret/model.glb"),
    )
    rendered = str(payload)
    assert "C:\\Users" not in rendered
    assert "/srv/nodo" not in rendered
    assert "[ruta interna]" in payload["error"]["message"]
    assert payload["next_steps"]
    assert payload["limitations"]
    assert payload["evidence"]["server_paths_redacted"] is True


def test_mcp_content_moves_all_generated_image_fields_out_of_json():
    from nodo_edge.mcp_content import tool_result_blocks

    payload = {
        "result": {
            "screenshot_base64": base64.b64encode(b"\x89PNG\r\n\x1a\n" + b"png-bytes").decode("ascii"),
            "screenshot_mime_type": "image/png",
            "analysis_image_base64": base64.b64encode(b"\x89PNG\r\n\x1a\n" + b"analysis").decode("ascii"),
            "analysis_image_mime_type": "image/png",
            "preview_base64": base64.b64encode(b"\x89PNG\r\n\x1a\n" + b"preview").decode("ascii"),
            "diff_preview_base64": base64.b64encode(b"\x89PNG\r\n\x1a\n" + b"diff").decode("ascii"),
            "diff_preview_mime_type": "image/png",
            "filename": "model.glb",
        }
    }
    blocks, structured = tool_result_blocks(payload)
    image_blocks = [block for block in blocks if block["type"] == "image"]
    assert len(image_blocks) == 4
    assert all(block["mimeType"] == "image/png" for block in image_blocks)
    text_block = blocks[0]["text"]
    # Field names remain in the compact manifest, but payload bytes do not.
    for raw in (b"png-bytes", b"analysis", b"preview", b"diff"):
        assert base64.b64encode(raw).decode("ascii") not in text_block
    assert structured["result"]["filename"] == "model.glb"
    assert len(structured["media_assets"]) == 4


def test_oversized_or_invalid_image_payload_is_removed_not_embedded():
    from nodo_edge.mcp_content import tool_result_blocks

    payload = {"preview_base64": "!not-base64!", "screenshot_base64": "A" * 3_800_000}
    blocks, structured = tool_result_blocks(payload)
    assert not any(block["type"] == "image" for block in blocks)
    rendered = str(structured)
    assert "!not-base64!" not in rendered
    assert "A" * 1000 not in rendered
    assert {item["delivery"] for item in structured["media_assets"]} == {
        "omitted_invalid_or_unsupported", "omitted_size_limit"
    }
    assert len(blocks) >= 2


def test_rest_tool_call_can_omit_media_without_changing_default(monkeypatch):
    from fastapi.testclient import TestClient
    from nodo_edge import api
    from nodo_edge.security import Principal

    # Earlier API integration classes may have removed their temporary data root.
    api.settings.data_dir.mkdir(parents=True, exist_ok=True)

    def fake_call(name, arguments, principal):
        return {
            "tool": name,
            "ok": True,
            "result": {
                "screenshot_base64": base64.b64encode(b"\x89PNG\r\n\x1a\n" + b"image").decode("ascii"),
                "screenshot_mime_type": "image/png",
                "project_file": "assets/preview.png",
            },
        }

    principal = Principal("v194-test", frozenset({"tools:discover", "dev:read", "dev:write"}), "v194-cred")
    monkeypatch.setattr(api.tool_service, "call", fake_call)
    api.app.dependency_overrides[api.require_principal] = lambda: principal
    try:
        client = TestClient(api.app)
        default = client.post("/api/tools/dev_model_generate/call", json={"arguments": {}})
        assert default.status_code == 200, default.text
        assert "screenshot_base64" in default.json()["result"]

        compact = client.post("/api/tools/dev_model_generate/call", json={"arguments": {}, "include_media": False})
        assert compact.status_code == 200, compact.text
        body = compact.json()
        assert base64.b64encode(b"\x89PNG\r\n\x1a\n" + b"image").decode("ascii") not in str(body)
        assert "screenshot_base64" not in body["result"]
        assert body["result"]["project_file"] == "assets/preview.png"
        assert body["media_assets"][0]["delivery"] == "mcp_image_block"
    finally:
        api.app.dependency_overrides.pop(api.require_principal, None)


def test_tool_discovery_route_does_not_shadow_health_endpoint(monkeypatch):
    from fastapi.testclient import TestClient
    from nodo_edge import api
    from nodo_edge.security import Principal

    api.settings.data_dir.mkdir(parents=True, exist_ok=True)

    monkeypatch.setattr(api.tool_service, "definitions", lambda *args, **kwargs: [
        {"name": "dev_model_generate", "description": "Generate", "inputSchema": {"type": "object"}}
    ])
    monkeypatch.setattr(api.tool_service, "reliability_report", lambda *args, **kwargs: {"status": "healthy", "tools": {}})
    principal = Principal("v194-discovery", frozenset({"tools:discover", "system:read"}), "v194-discovery-cred")
    api.app.dependency_overrides[api.require_principal] = lambda: principal
    try:
        client = TestClient(api.app)
        search = client.get("/api/tools/search", params={"q": "model generate"})
        assert search.status_code == 200, search.text
        describe = client.get("/api/tools/describe/dev_model_generate")
        assert describe.status_code == 200, describe.text
        health = client.get("/api/tools/health")
        assert health.status_code == 200, health.text
    finally:
        api.app.dependency_overrides.pop(api.require_principal, None)



def test_unique_items_is_enforced_by_runtime_schema_validator():
    from nodo_edge.tool_contracts import ToolContractError, validate_tool_arguments

    definition = {"name": "unique_ids", "inputSchema": {
        "type": "object", "properties": {"ids": {"type": "array", "uniqueItems": True, "items": {"type": "string"}}},
        "required": ["ids"], "additionalProperties": False,
    }}
    validate_tool_arguments("unique_ids", {"ids": ["a", "b"]}, definition)
    try:
        validate_tool_arguments("unique_ids", {"ids": ["a", "a"]}, definition)
    except ToolContractError as exc:
        assert "unique" in str(exc)
    else:
        raise AssertionError("duplicate array entries must be rejected")


def test_tool_result_redacts_nested_error_paths_but_preserves_relative_asset_paths():
    from nodo_edge.mcp_errors import sanitize_tool_result_errors

    source = {
        "status": "failed",
        "result": {
            "errors": [r"Could not read C:\Program Files\NODO\private.glb", "Failed at /srv/nodo/private.obj"],
            "reason": "See /opt/nodo/cache/log.txt",
            "traceback": "Traceback at /srv/nodo/main.py",
            "project_file": "assets/models/hero.glb",
        },
    }
    cleaned = sanitize_tool_result_errors(source)
    rendered = str(cleaned)
    assert r"C:\Program Files" not in rendered
    assert "/srv/nodo" not in rendered
    assert "/opt/nodo" not in rendered
    assert "stack_trace_redacted" in rendered
    assert cleaned["result"]["project_file"] == "assets/models/hero.glb"


def test_tool_search_and_describe_obey_authenticated_discovery_scope(tmp_path):
    from nodo_edge.security import Policy, Principal, ADMIN_SCOPES
    from nodo_edge.storage import Store
    from nodo_edge.tools import ToolService

    service = ToolService(Store(tmp_path / "discover.db"), Policy())
    limited = Principal("limited", frozenset({"tools:discover"}), "limited-credential")
    with __import__("pytest").raises(PermissionError):
        service.call("nodo_tool_describe", {"name": "dev_model_generate"}, limited, apply_ahorro=False)
    admin = Principal("admin", frozenset(ADMIN_SCOPES), "admin-credential")
    found = service.call("nodo_tool_search", {"query": "dev_model_generate", "limit": 5}, admin, apply_ahorro=False)["result"]
    assert any(item["name"] == "dev_model_generate" for item in found["matches"])
    described = service.call("nodo_tool_describe", {"name": "dev_model_generate"}, admin, apply_ahorro=False)["result"]
    assert described["tool"]["annotations"]
    assert described["tool"]["outputSchema"]


def test_benchmark_plan_accepts_paired_host_measurement_records(tmp_path):
    from nodo_edge.performance_lab import PerformanceLabService

    lab = PerformanceLabService(tmp_path / "paired.db")
    plan = lab.plan(suite_id="v194", case_ids=["code-fix-001"], provider="Local provider", model="Model A", replicates=1, seed=9)
    assert plan["evidence"]["provider_calls"] == 0
    for run in plan["runs"]:
        baseline = run["condition"] == "baseline"
        lab.record(
            suite_id=run["suite_id"], case_id=run["case_id"], replicate=run["replicate"],
            condition=run["condition"], provider=run["provider"], model=run["model"],
            elapsed_ms=1000 if baseline else 700,
            input_tokens=1000 if baseline else 600,
            output_tokens=200, cost_usd=0.02 if baseline else 0.01,
            quality_score=80 if baseline else 82, success=True, defects=2 if baseline else 1,
        )
    report = lab.report(suite_id="v194")
    assert report["complete_pairs"] == 1
    assert report["summary"]["median_time_speedup_x"] == round(1000 / 700, 4)
    assert report["evidence_grade"] == "very_limited"
