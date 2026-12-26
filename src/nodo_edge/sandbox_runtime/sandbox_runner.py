#!/usr/bin/env python3
"""Minimal in-container runner. This file is copied into the immutable sandbox image."""
from __future__ import annotations

import argparse
import contextlib
import importlib.util
import json
import os
import re
import resource
import sys
import time
from pathlib import Path


def apply_process_limits() -> None:
    limits = (
        (resource.RLIMIT_CPU, (6, 6)),
        (resource.RLIMIT_FSIZE, (1_048_576, 1_048_576)),
        (resource.RLIMIT_NOFILE, (32, 32)),
        (resource.RLIMIT_CORE, (0, 0)),
    )
    for resource_id, value in limits:
        try:
            resource.setrlimit(resource_id, value)
        except (OSError, ValueError, AttributeError):
            pass
    if hasattr(resource, "RLIMIT_NPROC"):
        try:
            resource.setrlimit(resource.RLIMIT_NPROC, (16, 16))
        except (OSError, ValueError):
            pass


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--entrypoint", required=True)
    args = parser.parse_args()
    match = re.fullmatch(r"([A-Za-z0-9_./-]+\.py):([A-Za-z_][A-Za-z0-9_]*)", args.entrypoint)
    if not match:
        print("Invalid connector entrypoint.", file=sys.stderr)
        return 2
    package_root = Path("/plugin").resolve()
    module_path = (package_root / match.group(1)).resolve()
    if package_root not in module_path.parents or not module_path.is_file() or module_path.is_symlink():
        print("Connector module is outside the package or is not a regular file.", file=sys.stderr)
        return 2
    try:
        raw_input = sys.stdin.buffer.read(16 * 1024 + 1)
        if len(raw_input) > 16 * 1024:
            raise ValueError("Input exceeds the runtime limit.")
        payload = json.loads(raw_input.decode("utf-8"))
        if not isinstance(payload, dict):
            raise ValueError("Input must be a JSON object.")
        apply_process_limits()
        sys.dont_write_bytecode = True
        sys.path.insert(0, str(package_root))
        spec = importlib.util.spec_from_file_location("nodo_isolated_connector", module_path)
        if spec is None or spec.loader is None:
            raise RuntimeError("Unable to load connector module.")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        handler = getattr(module, match.group(2), None)
        if not callable(handler):
            raise TypeError("Declared connector entrypoint is not callable.")
        start = time.monotonic()
        # Connector stdout is redirected so stdout remains a bounded machine-readable channel.
        with open(os.devnull, "w", encoding="utf-8") as sink, contextlib.redirect_stdout(sink):
            result = handler(payload)
        if not isinstance(result, dict):
            raise TypeError("Connector handle(input) must return a dictionary.")
        duration_ms = round((time.monotonic() - start) * 1000, 3)
        response = {"ok": True, "result": result, "duration_ms": duration_ms}
        encoded = json.dumps(response, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")
        if len(encoded) > 64 * 1024:
            raise ValueError("Connector result exceeds the output limit.")
        sys.stdout.buffer.write(encoded)
        return 0
    except BaseException as exc:
        print(f"{type(exc).__name__}: {str(exc)[:500]}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
