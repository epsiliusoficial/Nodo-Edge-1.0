from __future__ import annotations

import base64


def test_assurance_inspects_nested_tool_result_failure_even_when_outer_envelope_is_ok():
    from nodo_edge.tool_result_assurance import ToolResultAssurance

    result = {
        "tool": "cyber_training_lab",
        "ok": True,
        "result": {
            "ok": False,
            "status": "blocked",
            "reason": "The practice requires an isolated authorized environment.",
        },
    }
    report = ToolResultAssurance().assess(
        "cyber_training_lab", result, {"cyber_verification_plan"}
    )
    assert report["status"] == "failed"
    assert report["summary"]["operation_succeeded"] is False
    assert report["summary"]["envelope_depth"] == 2
    assert report["summary"]["observed_statuses"] == ["blocked"]
    assert report["suggested_next_tools"] == []
    assert any(item["id"] == "operation_status" and not item["passed"] for item in report["checks"])


def test_assurance_inspects_nested_review_state_warnings_and_empty_payload():
    from nodo_edge.tool_result_assurance import ToolResultAssurance

    assurance = ToolResultAssurance()
    review = assurance.assess("dev_model_generate", {
        "tool": "dev_model_generate", "ok": True,
        "result": {"status": "needs_review", "warnings": ["UV unwrap incomplete"], "model_id": "m-1"},
    })
    empty = assurance.assess("dev_model_generate", {
        "tool": "dev_model_generate", "ok": True, "result": {},
    })
    assert review["status"] == "review_required"
    assert review["summary"]["warning_count"] == 1
    assert empty["status"] == "insufficient_output"


def test_assurance_accepts_nested_success_without_confusing_envelope_for_payload():
    from nodo_edge.tool_result_assurance import ToolResultAssurance

    report = ToolResultAssurance().assess("study_notes_summary", {
        "tool": "study_notes_summary", "ok": True,
        "result": {"summary": "Conceptos principales", "topics": ["A", "B"]},
    })
    assert report["status"] == "completed"
    assert report["summary"]["payload_fields"] == 2
    assert report["summary"]["operation_succeeded"] is True


def test_mcp_media_is_validated_by_file_signature_and_mime():
    from nodo_edge.mcp_content import tool_result_blocks

    png_bytes = b"\x89PNG\r\n\x1a\n" + b"test-image-payload"
    png = base64.b64encode(png_bytes).decode("ascii")
    jpeg_bytes = b"\xff\xd8\xff" + b"test-jpeg-payload"
    jpeg = base64.b64encode(jpeg_bytes).decode("ascii")
    blocks, structured = tool_result_blocks({
        "png_base64": "not-a-media-key",
        "preview_base64": png,
        "preview_mime_type": "image/png",
        "screenshot_base64": jpeg,
        "screenshot_mime_type": "image/png",
    })
    images = [item for item in blocks if item["type"] == "image"]
    assert len(images) == 1
    assert images[0]["mimeType"] == "image/png"
    assert base64.b64encode(png_bytes).decode("ascii") == images[0]["data"]
    assert jpeg not in str(structured)
    assert "omitted_mime_mismatch" in str(structured)
    assert any(item["delivery"] == "omitted_mime_mismatch" for item in structured["media_assets"])


def test_mcp_media_omits_oversize_invalid_and_wrong_signature_payloads():
    from nodo_edge.mcp_content import tool_result_blocks

    payload = {
        "preview_base64": base64.b64encode(b"not an image").decode("ascii"),
        "preview_mime_type": "image/png",
        "thumbnail_base64": "!invalid-base64!",
        "texture_preview_base64": "A" * 3_800_000,
    }
    blocks, structured = tool_result_blocks(payload)
    assert not any(block["type"] == "image" for block in blocks)
    assert "!invalid-base64!" not in str(structured)
    assert "A" * 1000 not in str(structured)
    deliveries = {item["delivery"] for item in structured["media_assets"]}
    assert deliveries == {"omitted_invalid_or_unsupported", "omitted_size_limit"}


def test_mcp_media_traversal_is_bounded_and_does_not_leave_unvisited_tail():
    from nodo_edge.mcp_content import tool_result_blocks

    items = [{"id": index} for index in range(5002)]
    items[-1] = {"preview_base64": base64.b64encode(b"secret-not-image").decode("ascii")}
    blocks, structured = tool_result_blocks({"items": items})
    rendered = str(structured)
    assert "secret-not-image" not in rendered
    assert structured["content_truncations"][0]["reason"] == "container_item_limit"
    assert structured["content_truncations"][0]["omitted_items"] == 2
    assert len(blocks) == 1


def test_error_sanitizer_redacts_common_credentials_and_keeps_actionable_message():
    from nodo_edge.mcp_errors import sanitize_error_message

    message = "Request failed: Bearer abcdefghijklmnopqrstuvwxyz API_KEY=secret-value sk-1234567890abcdefghijklmnop"
    cleaned = sanitize_error_message(message)
    assert "abcdefghijklmnopqrstuvwxyz" not in cleaned
    assert "secret-value" not in cleaned
    assert "sk-1234567890" not in cleaned
    assert "[secreto oculto]" in cleaned
    assert "Request failed" in cleaned


def test_tool_service_outer_ok_is_false_when_specialist_handler_returns_blocked(tmp_path):
    from nodo_edge.security import Policy, Principal
    from nodo_edge.storage import Store
    from nodo_edge.tools import ToolService

    service = ToolService(Store(tmp_path / "nodo.db"), Policy())
    service.specialist_tools.execute = lambda name, arguments: {
        "ok": False, "status": "blocked", "reason": "Authorization was not confirmed.",
    }
    principal = Principal("agent:study", frozenset({"study:read"}), "cred-study")
    response = service.call("study_quiz_generate", {"notes": "Concepts to review for the upcoming examination"}, principal)
    assert response["ok"] is False
    assert response["result"]["status"] == "blocked"
    assert response["nodo_assurance"]["status"] == "failed"


def test_assurance_handles_cyclic_and_deeply_nested_result_envelopes():
    from nodo_edge.tool_result_assurance import ToolResultAssurance

    cyclic = {"ok": True}
    cyclic["result"] = cyclic
    report = ToolResultAssurance().assess("utility_text_analyze", cyclic)
    assert report["status"] == "review_required"
    assert report["summary"]["serialized_bytes"] is None
    assert report["summary"]["envelope_depth"] == 1

    deep = {"payload": "value"}
    for _ in range(20):
        deep = {"result": deep}
    report_deep = ToolResultAssurance().assess("utility_text_analyze", deep)
    assert report_deep["summary"]["envelope_depth"] == 8
    assert report_deep["status"] == "review_required"
    assert "result_envelope_depth_limited" in report_deep["caveats"]


def test_assurance_recomputes_and_does_not_trust_handler_supplied_assurance():
    from nodo_edge.tool_result_assurance import ToolResultAssurance

    source = {
        "tool": "study_quiz_generate", "ok": True,
        "result": {"ok": False, "status": "blocked"},
        "nodo_assurance": {"status": "completed", "verification_level": "forged"},
    }
    attached = ToolResultAssurance().attach("study_quiz_generate", source)
    assert attached["nodo_assurance"]["status"] == "failed"
    assert attached["nodo_assurance"]["verification_level"] == "structural_only_not_semantic_correctness"
    assert source["nodo_assurance"]["verification_level"] == "forged"


def test_mcp_text_payload_size_is_bounded_with_explicit_truncation():
    from nodo_edge.mcp_content import tool_result_blocks

    blocks, structured = tool_result_blocks({"document": "X" * (3 * 1024 * 1024 + 128)})
    assert structured["document"] == "[contenido omitido por límite de tamaño]"
    assert structured["content_truncations"][0]["reason"] == "text_byte_limit"
    assert len(blocks[0]["text"].encode("utf-8")) < 1024


def test_mcp_media_infers_jpeg_and_webp_from_signature_without_mime_field():
    from nodo_edge.mcp_content import tool_result_blocks

    jpeg = base64.b64encode(b"\xff\xd8\xff" + b"jpeg-payload").decode("ascii")
    webp = base64.b64encode(b"RIFF" + (18).to_bytes(4, "little") + b"WEBP" + b"webp-payload").decode("ascii")
    for encoded, expected in ((jpeg, "image/jpeg"), (webp, "image/webp")):
        blocks, structured = tool_result_blocks({"image_base64": encoded})
        images = [item for item in blocks if item["type"] == "image"]
        assert len(images) == 1
        assert images[0]["mimeType"] == expected
        assert structured["media_assets"][0]["delivery"] == "mcp_image_block"


