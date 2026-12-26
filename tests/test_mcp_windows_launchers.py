from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def test_bootstrap_print_runtime_resolves_private_venv_with_spaces(tmp_path: Path) -> None:
    if sys.version_info < (3, 11):
        pytest.skip("El runtime de NODO requiere Python 3.11+.")
    home = tmp_path / "Local App Data" / "NODO Edge"
    runtime = home / "runtime" / ".venv-nodo311"
    subprocess.run([sys.executable, "-m", "venv", str(runtime)], check=True)
    expected = runtime / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    env = os.environ.copy()
    env["NODO_HOME_DIR"] = str(home)
    completed = subprocess.run(
        [sys.executable, str(ROOT / "nodo_bootstrap.py"), "--print-runtime"],
        cwd=ROOT, env=env, text=True, capture_output=True, check=False,
    )
    assert completed.returncode == 0, completed.stderr + completed.stdout
    assert Path(completed.stdout.strip().splitlines()[-1]) == expected.resolve()


def test_bootstrap_print_runtime_fails_with_actionable_message_when_missing(tmp_path: Path) -> None:
    home = tmp_path / "NODO Edge"
    env = os.environ.copy()
    env["NODO_HOME_DIR"] = str(home)
    completed = subprocess.run(
        [sys.executable, str(ROOT / "nodo_bootstrap.py"), "--print-runtime"],
        cwd=ROOT, env=env, text=True, capture_output=True, check=False,
    )
    assert completed.returncode == 5
    assert "Ejecuta run_windows.bat primero" in completed.stderr


def test_mcp_bat_launchers_use_bootstrap_runtime_and_do_not_assume_project_venv() -> None:
    resolver = (ROOT / "scripts" / "resolve_nodo_runtime.bat").read_text(encoding="utf-8")
    assert "--print-runtime" in resolver
    assert "NODO_RUNTIME_PY" in resolver
    assert ".venv\\Scripts\\python.exe" not in resolver
    for name in ("run_remote_mcp_gateway_local.bat", "run_mcp_windows.bat"):
        source = (ROOT / name).read_text(encoding="utf-8")
        assert "resolve_nodo_runtime.bat" in source
        assert "NODO_RUNTIME_PY" in source
    local_gateway = (ROOT / "run_remote_mcp_gateway_local.bat").read_text(encoding="utf-8")
    assert "http://127.0.0.1:8765/health" in local_gateway
    claude = (ROOT / "run_claude_mcp_gateway.bat").read_text(encoding="utf-8")
    assert "resolve_nodo_runtime.bat" in claude
    assert "http://127.0.0.1:8765/health" in claude
    assert "stable-tunnel.json" in claude
