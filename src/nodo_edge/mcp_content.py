"""MCP content block helpers for bounded structured results and verified image media."""
from __future__ import annotations

import base64
import json
from typing import Any
from itertools import islice

_MEDIA_KEYS = {
    "screenshot_base64", "analysis_image_base64", "preview_base64", "image_base64",
    "thumbnail_base64", "texture_preview_base64", "diff_preview_base64",
}
_MEDIA_MIME_KEYS = {
    "screenshot_base64": "screenshot_mime_type",
    "analysis_image_base64": "analysis_image_mime_type",
    "preview_base64": "preview_mime_type",
    "image_base64": "image_mime_type",
    "thumbnail_base64": "thumbnail_mime_type",
    "texture_preview_base64": "texture_preview_mime_type",
    "diff_preview_base64": "diff_preview_mime_type",
}
_MAX_MEDIA_BYTES = 2_800_000
_MAX_DEPTH = 32
_MAX_NODES = 20_000
_MAX_CONTAINER_ITEMS = 5_000
_MAX_TEXT_BYTES = 3 * 1024 * 1024


def _sniff_image_mime(data: bytes) -> str | None:
    """Identify only the raster formats supported by MCP from their file signature."""
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    return None


def tool_result_blocks(payload: dict[str, Any]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Move verified image payloads to MCP image blocks and bound recursive traversal.

    Binary data is never copied into JSON text. Image MIME values are checked against
    the actual file signature; malformed, oversized, unsupported, and mismatched media
    are omitted with a metadata-only descriptor. Traversal limits prevent pathological
    nested results from exhausting the MCP server.
    """
    content: list[dict[str, Any]] = []
    media_descriptors: list[dict[str, Any]] = []
    truncations: list[dict[str, Any]] = []
    budget = {"nodes": 0, "text_bytes": 0}
    active_ids: set[int] = set()

    def visit(value: Any, path: str = "result", depth: int = 0) -> Any:
        budget["nodes"] += 1
        if budget["nodes"] > _MAX_NODES:
            truncations.append({"path": path, "reason": "node_budget", "max_nodes": _MAX_NODES})
            return {"_nodo_omitted": "node_budget"}
        if depth > _MAX_DEPTH:
            truncations.append({"path": path, "reason": "max_depth", "max_depth": _MAX_DEPTH})
            return {"_nodo_omitted": "max_depth"}

        if isinstance(value, dict):
            object_id = id(value)
            if object_id in active_ids:
                truncations.append({"path": path, "reason": "cyclic_reference"})
                return {"_nodo_omitted": "cyclic_reference"}
            active_ids.add(object_id)
            try:
                output: dict[str, Any] = {}
                # Inspect at most the configured window; never materialize an
                # arbitrarily large dictionary merely to find its first entries.
                entries = list(islice(value.items(), _MAX_CONTAINER_ITEMS + 1))
                for index, (key, child) in enumerate(entries[:_MAX_CONTAINER_ITEMS]):
                    if not isinstance(key, str):
                        key = str(key)[:200]
                    if len(key) > 256:
                        truncations.append({"path": path, "reason": "key_length_limit", "original_characters": len(key)})
                        key = key[:256]
                    if key in _MEDIA_KEYS:
                        mime_key = _MEDIA_MIME_KEYS[key]
                        declared_mime = value.get(mime_key)
                        if not isinstance(child, str):
                            media_descriptors.append({"path": path, "field": key, "delivery": "omitted_invalid_or_unsupported"})
                            continue
                        encoded_size_limit = ((_MAX_MEDIA_BYTES + 2) // 3) * 4 + 8
                        if len(child) > encoded_size_limit:
                            approx_bytes = (len(child) * 3) // 4
                            media_descriptors.append({"path": path, "field": key, "mime_type": declared_mime if isinstance(declared_mime, str) else None,
                                                      "bytes": approx_bytes, "delivery": "omitted_size_limit"})
                            continue
                        try:
                            decoded = base64.b64decode(child, validate=True)
                        except (ValueError, base64.binascii.Error):
                            media_descriptors.append({"path": path, "field": key, "delivery": "omitted_invalid_or_unsupported"})
                            continue
                        detected_mime = _sniff_image_mime(decoded)
                        normalized_declared = declared_mime.strip().lower() if isinstance(declared_mime, str) else None
                        if detected_mime is None:
                            media_descriptors.append({"path": path, "field": key, "delivery": "omitted_invalid_or_unsupported"})
                        elif normalized_declared and normalized_declared != detected_mime:
                            media_descriptors.append({"path": path, "field": key, "mime_type": detected_mime,
                                                      "declared_mime_type": normalized_declared, "bytes": len(decoded),
                                                      "delivery": "omitted_mime_mismatch"})
                        elif len(decoded) > _MAX_MEDIA_BYTES:
                            media_descriptors.append({"path": path, "field": key, "mime_type": detected_mime,
                                                      "bytes": len(decoded), "delivery": "omitted_size_limit"})
                        else:
                            content.append({"type": "image", "data": child, "mimeType": detected_mime})
                            media_descriptors.append({"path": path, "field": key, "mime_type": detected_mime,
                                                      "bytes": len(decoded), "delivery": "mcp_image_block"})
                        continue
                    if key in _MEDIA_MIME_KEYS.values():
                        # The matching MIME field is metadata for the binary field and
                        # must not survive when its associated payload was removed.
                        continue
                    output[key] = visit(child, f"{path}.{key}", depth + 1)
                if len(value) > _MAX_CONTAINER_ITEMS:
                    truncations.append({"path": path, "reason": "container_item_limit", "omitted_items": len(value) - _MAX_CONTAINER_ITEMS})
                return output
            finally:
                active_ids.remove(object_id)

        if isinstance(value, list):
            object_id = id(value)
            if object_id in active_ids:
                truncations.append({"path": path, "reason": "cyclic_reference"})
                return [{"_nodo_omitted": "cyclic_reference"}]
            active_ids.add(object_id)
            try:
                output = [visit(child, f"{path}[{index}]", depth + 1)
                          for index, child in enumerate(value[:_MAX_CONTAINER_ITEMS])]
                if len(value) > _MAX_CONTAINER_ITEMS:
                    truncations.append({"path": path, "reason": "container_item_limit", "omitted_items": len(value) - _MAX_CONTAINER_ITEMS})
                return output
            finally:
                active_ids.remove(object_id)
        if isinstance(value, str):
            byte_count = len(value.encode("utf-8", errors="replace"))
            if budget["text_bytes"] + byte_count > _MAX_TEXT_BYTES:
                truncations.append({"path": path, "reason": "text_byte_limit", "omitted_bytes": byte_count})
                return "[contenido omitido por límite de tamaño]"
            budget["text_bytes"] += byte_count
        return value

    structured = visit(payload)
    if not isinstance(structured, dict):
        structured = {"result": structured}
    if media_descriptors:
        structured["media_assets"] = media_descriptors
    if truncations:
        structured["content_truncations"] = truncations
    for item in media_descriptors:
        if item.get("delivery") != "mcp_image_block":
            content.append({"type": "text", "text": f"Media omitted ({item.get('field')}): {item.get('delivery')}. Use the project file path returned by the tool when available."})
    content.insert(0, {"type": "text", "text": json.dumps(structured, ensure_ascii=False, separators=(",", ":"))})
    return content, structured
