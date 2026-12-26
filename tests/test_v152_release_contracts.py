from __future__ import annotations
import json
from pathlib import Path
from release_files import ReleaseRoot
ROOT = ReleaseRoot(Path(__file__).resolve().parents[1])

def test_v152_safe_patch_and_data_contracts():
    source = (ROOT / "src/nodo_edge/specialist_tools.py").read_text(encoding="utf-8")
    security = (ROOT / "src/nodo_edge/security.py").read_text(encoding="utf-8")
    for name, scope in (
        ("cyber_project_risk_assessment", "cyber:read"), ("cyber_patch_preview", "cyber:read"),
        ("cyber_verification_plan", "cyber:read"), ("study_spaced_review_schedule", "study:read"),
        ("study_assignment_rubric", "study:read"), ("study_dataset_profile", "study:read"),
    ):
        assert name in source and f'"{name}": {{"{scope}"}}' in security
    assert '"patch_applied": False' in source
    assert '"execution_performed": False' in source
    assert '"stored": False' in source
