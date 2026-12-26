#!/usr/bin/env python3
"""Fixed pytest entrypoint for NODO's network-disabled project QA image."""
from __future__ import annotations

import argparse
import json
import os
import re
import resource
import subprocess
import sys
import time
from pathlib import Path


def apply_limits() -> None:
    for resource_id, values in (
        (resource.RLIMIT_CPU, (150, 150)),
        (resource.RLIMIT_FSIZE, (1_048_576, 1_048_576)),
        (resource.RLIMIT_NOFILE, (64, 64)),
        (resource.RLIMIT_CORE, (0, 0)),
    ):
        try:
            resource.setrlimit(resource_id, values)
        except (OSError, ValueError, AttributeError):
            pass


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", required=True, choices=("tests", "qa/tests"))
    args = parser.parse_args()
    target = Path("/workspace") / args.target
    if target.is_symlink() or not target.is_dir() or Path("/workspace").resolve() not in target.resolve().parents:
        print(json.dumps({"schema": "nodo.project-qa.result.v1", "errors": 1, "output": "Invalid test target."}))
        return 2
    apply_limits()
    environment = {"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"), "HOME": "/tmp",
                   "TMPDIR": "/tmp", "PYTHONDONTWRITEBYTECODE": "1", "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
                   "PYTHONNOUSERSITE": "1"}
    if Path("/workspace/src").is_dir():
        environment["PYTHONPATH"] = "/workspace/src"
    command = [sys.executable, "-m", "pytest", "-q", "--disable-warnings", "--maxfail=1", "-p", "no:cacheprovider", args.target]
    started = time.monotonic()
    try:
        process = subprocess.run(command, cwd="/workspace", env=environment, stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT, text=True, timeout=150, check=False)
        output = process.stdout[-96_000:]
        counts = {name: 0 for name in ("passed", "failed", "skipped", "errors")}
        summary = output.splitlines()[-1] if output.splitlines() else ""
        for name in counts:
            match = re.search(rf"\b(\d+)\s+{name}\b", summary)
            if match:
                counts[name] = int(match.group(1))
        result = {"schema": "nodo.project-qa.result.v1", **counts, "duration_ms": round((time.monotonic() - started) * 1000, 2),
                  "output": output, "timed_out": False}
        print(json.dumps(result, ensure_ascii=False, separators=(",", ":")))
        return process.returncode
    except subprocess.TimeoutExpired as exc:
        partial = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        result = {"schema": "nodo.project-qa.result.v1", "passed": 0, "failed": 0, "skipped": 0, "errors": 1,
                  "duration_ms": round((time.monotonic() - started) * 1000, 2), "output": (partial + "\nQA suite timed out.")[-96_000:], "timed_out": True}
        print(json.dumps(result, ensure_ascii=False, separators=(",", ":")))
        return 124


if __name__ == "__main__":
    raise SystemExit(main())
