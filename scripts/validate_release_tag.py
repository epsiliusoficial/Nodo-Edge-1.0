#!/usr/bin/env python3
"""Fail closed unless a release workflow runs from the exact pyproject version tag."""
from __future__ import annotations

import os
import re
import tomllib
from pathlib import Path

SEMVER_TAG = re.compile(r"^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")


def validate_release_ref(ref: str, ref_name: str, version: str) -> None:
    if not ref.startswith("refs/tags/"):
        raise ValueError("Release artifacts must be built from a Git tag, not a branch.")
    if not SEMVER_TAG.fullmatch(ref_name):
        raise ValueError("Release tag must use the exact vMAJOR.MINOR.PATCH format.")
    expected = f"v{version}"
    if ref_name != expected or ref != f"refs/tags/{expected}":
        raise ValueError(
            f"Release tag/version mismatch: tag is {ref_name!r}, pyproject.toml requires {expected!r}."
        )


def main() -> int:
    pyproject = Path(__file__).resolve().parents[1] / "pyproject.toml"
    version = tomllib.loads(pyproject.read_text(encoding="utf-8"))["project"]["version"]
    ref = os.getenv("GITHUB_REF", "")
    ref_name = os.getenv("GITHUB_REF_NAME", "")
    try:
        validate_release_ref(ref, ref_name, version)
    except ValueError as exc:
        print(f"::error::{exc}")
        return 1
    print(f"Release tag {ref_name} matches pyproject.toml version {version}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
