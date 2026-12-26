import pytest

from nodo_edge.execution_engine import ExecutionEngineError, ExecutionEngineService


def _reserve(engine, key, owner):
    return engine._reserve_run(idempotency_key=key, request_sha256="h", provider="openai", model="m", owner=owner)


def test_daily_allowance_is_per_account_and_skips_the_local_operator(tmp_path, monkeypatch):
    monkeypatch.setenv("NODO_HOSTED_DAILY_AI_RUNS", "2")
    engine = ExecutionEngineService(tmp_path / "e.db")
    _reserve(engine, "a1", "community:a")
    _reserve(engine, "a2", "community:a")
    with pytest.raises(ExecutionEngineError):
        _reserve(engine, "a3", "community:a")
    assert _reserve(engine, "a1", "community:a")[1] is False  # retries of a known run still resolve
    _reserve(engine, "b1", "community:b")
    for i in range(3):
        _reserve(engine, f"l{i}", "local-admin")


def test_token_allowance(tmp_path, monkeypatch):
    monkeypatch.setenv("NODO_HOSTED_DAILY_AI_TOKENS", "0")
    with pytest.raises(ExecutionEngineError):
        _reserve(ExecutionEngineService(tmp_path / "e.db"), "a1", "community:a")


def test_concurrent_reservations_cannot_exceed_the_token_allowance(tmp_path, monkeypatch):
    """Tokens are held at admission, not discovered after the provider answered."""
    from concurrent.futures import ThreadPoolExecutor

    from nodo_edge import execution_engine as module

    monkeypatch.setenv("NODO_HOSTED_DAILY_AI_TOKENS", "1000")
    monkeypatch.setattr(module, "is_self_registered", lambda owner: True)
    engine = module.ExecutionEngineService(tmp_path / "e.db")

    def admit(index):
        try:
            engine._reserve_run(idempotency_key=f"k{index}", request_sha256="h", provider="openai",
                                model="m", owner="usr_x", reserved_tokens=300)
            return True
        except module.ExecutionEngineError:
            return False

    with ThreadPoolExecutor(8) as pool:
        assert sum(pool.map(admit, range(8))) == 3
    status = engine.quota_status("usr_x")
    assert status["tokens"]["reserved"] == 900 and status["tokens"]["alert"] == 90


def test_finishing_releases_the_unused_reservation_and_dead_leases_expire(tmp_path, monkeypatch):
    from nodo_edge import execution_engine as module

    monkeypatch.setenv("NODO_HOSTED_DAILY_AI_TOKENS", "1000")
    monkeypatch.setattr(module, "is_self_registered", lambda owner: True)
    engine = module.ExecutionEngineService(tmp_path / "e.db")

    def admit(key, lease=240):
        return engine._reserve_run(idempotency_key=key, request_sha256="h", provider="openai", model="m",
                                   owner="usr_x", reserved_tokens=900, lease_seconds=lease)[0]

    run = admit("a")
    engine._finish_run(run, status="completed", provider="openai", model="m", attempts=[], elapsed_ms=1.0,
                       input_tokens=20, output_tokens=30)
    assert engine.quota_status("usr_x")["tokens"]["used"] == 50
    admit("dead", lease=-5)
    admit("b")


def test_optional_monthly_cap_counts_older_usage(tmp_path, monkeypatch):
    from nodo_edge import execution_engine as module

    monkeypatch.setenv("NODO_HOSTED_MONTHLY_AI_TOKENS", "500")
    monkeypatch.setattr(module, "is_self_registered", lambda owner: True)
    engine = module.ExecutionEngineService(tmp_path / "e.db")
    engine._reserve_run(idempotency_key="a", request_sha256="h", provider="openai", model="m",
                        owner="usr_m", reserved_tokens=400)
    try:
        engine._reserve_run(idempotency_key="b", request_sha256="h", provider="openai", model="m",
                            owner="usr_m", reserved_tokens=200)
        raise AssertionError("the monthly cap was not enforced")
    except module.ExecutionEngineError as error:
        assert "mensual" in str(error)
