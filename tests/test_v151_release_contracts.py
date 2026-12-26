from __future__ import annotations

from nodo_edge import __version__
import json, tomllib
from pathlib import Path
from release_files import ReleaseRoot
ROOT = ReleaseRoot(Path(__file__).resolve().parents[1])

def test_v151_tools_have_explicit_local_only_contracts():
    source=(ROOT/"src/nodo_edge/specialist_tools.py").read_text(encoding="utf-8")
    policy=(ROOT/"src/nodo_edge/security.py").read_text(encoding="utf-8")
    for name in ("cyber_static_code_audit","cyber_configuration_audit","cyber_lab_exercise","cyber_lab_exercise_review"):
        assert name in source and f'"{name}": {{"cyber:read"}}' in policy
    assert "execution_performed" in source and "response_stored" in source
