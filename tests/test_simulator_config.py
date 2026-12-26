from __future__ import annotations

from nodo_edge.config import Settings


def _load(monkeypatch, tmp_path, *, allow_remote: str, simulator: str | None = None):
    monkeypatch.setenv("NODO_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("NODO_HOST", "0.0.0.0" if allow_remote == "true" else "127.0.0.1")
    monkeypatch.setenv("NODO_ALLOW_REMOTE", allow_remote)
    if simulator is None:
        monkeypatch.delenv("NODO_SIMULATOR_ENABLED", raising=False)
    else:
        monkeypatch.setenv("NODO_SIMULATOR_ENABLED", simulator)
    return Settings.load()


def test_simulator_defaults_on_for_local_and_off_for_remote(monkeypatch, tmp_path):
    assert _load(monkeypatch, tmp_path, allow_remote="false").simulator_enabled is True
    assert _load(monkeypatch, tmp_path, allow_remote="true").simulator_enabled is False


def test_simulator_can_be_explicitly_enabled_or_disabled(monkeypatch, tmp_path):
    assert _load(monkeypatch, tmp_path, allow_remote="true", simulator="true").simulator_enabled is True
    assert _load(monkeypatch, tmp_path, allow_remote="false", simulator="false").simulator_enabled is False
