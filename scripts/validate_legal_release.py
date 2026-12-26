#!/usr/bin/env python3
"""Fail a release while any legal decision is pending. Only the holder may approve."""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

REQUIRED = ("license_selected", "legal_holder_confirmed", "license_placeholders_resolved",
            "contribution_policy_approved", "third_party_licenses_reviewed", "commercial_terms_approved")


def problems(root: Path) -> list[str]:
    found: list[str] = []
    try:
        license_text = (root / "LICENSE").read_text(encoding="utf-8")
    except OSError:
        return ["LICENSE no existe."]
    if not license_text.strip():
        found.append("LICENSE está vacío.")
    for marker in re.findall(r"\[(?:NOMBRE|TITULAR|HOLDER|NAME|YEAR|TODO)[^\]]*\]", license_text, re.IGNORECASE):
        found.append(f"LICENSE conserva el marcador {marker}.")
    try:
        approval = json.loads((root / "LEGAL_RELEASE_APPROVAL.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return found + ["LEGAL_RELEASE_APPROVAL.json falta o no es JSON válido."]
    if not isinstance(approval, dict):
        return found + ["LEGAL_RELEASE_APPROVAL.json debe ser un objeto."]
    found += [f"Aprobación pendiente: {key}." for key in REQUIRED if approval.get(key) is not True]
    return found


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    pending = problems(parser.parse_args(argv).root)
    for item in pending:
        print(f"::error::{item}")
    return 1 if pending else 0


if __name__ == "__main__":
    raise SystemExit(main())
