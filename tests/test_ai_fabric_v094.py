from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from nodo_edge.ai_fabric import AIFabricError, AIFabricService


def _service(tmp_path: Path) -> tuple[AIFabricService, Path]:
    root = tmp_path / "projects"
    project = root / "demo"
    project.mkdir(parents=True)
    source = project / "main.py"
    source.write_text("def answer():\n    return 1\n", encoding="utf-8")
    service = AIFabricService(tmp_path / "data" / "fabric.db", root)
    return service, source


def test_provider_catalog_never_exposes_secret_values(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "super-secret-value-should-not-leak")
    service, _ = _service(tmp_path)
    data = service.providers()
    openai = next(item for item in data["providers"] if item["provider"] == "openai")
    assert openai["configured"] is True
    assert openai["credential_present"] is True
    assert "super-secret-value-should-not-leak" not in repr(data)
    assert all(item["secret_values_exposed"] is False for item in data["providers"])


def test_patch_secret_scan_and_path_traversal_are_rejected(tmp_path: Path) -> None:
    service, source = _service(tmp_path)
    digest = hashlib.sha256(source.read_bytes()).hexdigest()
    with pytest.raises(AIFabricError, match="credential assignment"):
        service.create_patch("author", "demo", "main.py", digest,
                             'API_TOKEN = "this-is-not-a-real-key-but-secret"\n', "Bad sample")
    with pytest.raises(AIFabricError, match="outside the permitted"):
        service.create_patch("author", "demo", "../outside.py", digest, "x=1\n", "Escape")


