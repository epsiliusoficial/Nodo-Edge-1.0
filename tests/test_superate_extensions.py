from __future__ import annotations

from pathlib import Path

import pytest

from nodo_edge.marketplace import ConnectorMarketplace
from nodo_edge.superate_extensions import SuperateExtensionError, SuperateExtensionService


class FakeSandbox:
    def __init__(self, *, ready: bool = True, result=None):
        self.ready = ready
        self.result = result
        self.calls = []

    def status(self):
        return {"status": "ready" if self.ready else "unavailable", "execution_enabled": self.ready}

    def run_package(self, package_key, payload):
        self.calls.append((package_key, payload))
        result = self.result(package_key, payload) if callable(self.result) else (self.result or {"echo": payload})
        return {"status": "completed", "package_key": package_key, "result": result, "duration_ms": 1.25, "sandboxed": True}


@pytest.fixture()
def extension_env(tmp_path: Path):
    marketplace = ConnectorMarketplace(tmp_path / "private-marketplace", tmp_path / "keys" / "trusted_publishers")
    sandbox = FakeSandbox(result=lambda package_key, payload: ({"triple": payload["value"] * 3} if package_key.endswith("@0.0.2") else {"double": payload["value"] * 2}))
    service = SuperateExtensionService(tmp_path / "extensions.db", marketplace, sandbox, tmp_path / "keys")
    return service, marketplace, sandbox


def test_validate_source_accepts_bounded_pure_transform():
    source = """import math\ndef handle(payload):\n    value = float(payload['value'])\n    return {'root': math.sqrt(value)}\n"""
    result = SuperateExtensionService.validate_source(source)
    assert result["status"] == "valid"
    assert result["source_bytes"] == len(source.encode())


@pytest.mark.parametrize("source", [
    "import os\ndef handle(payload):\n    return {'ok': True}\n",
    "import subprocess\ndef handle(payload):\n    return {'ok': True}\n",
    "def handle(payload):\n    return eval(payload['code'])\n",
    "def handle(payload: evil()):\n    return {}\n",
    "def helper(payload):\n    return {}\ndef handle(payload):\n    return helper(payload)\n",
    "result = open('/etc/passwd').read()\ndef handle(payload):\n    return {'x': result}\n",
    "def handle(payload):\n    return payload.__class__\n",
])
def test_validate_source_rejects_unsafe_or_ambiguous_python(source):
    with pytest.raises(SuperateExtensionError):
        SuperateExtensionService.validate_source(source)


def test_create_signs_and_promotes_private_extension_package(extension_env):
    service, marketplace, _ = extension_env
    source = "def handle(payload):\n    return {'double': payload['value'] * 2}\n"
    created = service.create("credential-A", "double-number", "Double number", source)
    assert created["status"] == "draft"
    assert created["extension_id"].startswith("sxe_")
    package_key = created["package_key"]
    item = marketplace._resolve(package_key)
    inspection = item[1].inspect(item[0].name)
    assert inspection["publisher_signature"]["status"] == "signature_valid"
    assert inspection["publisher_signature"]["trusted"] is True
    assert inspection["declared_integrity"] == "match"


def test_publish_requires_successful_sandbox_test(extension_env):
    service, _, _ = extension_env
    created = service.create("credential-A", "double-number", "Double number", "def handle(payload):\n    return {'double': payload['value'] * 2}\n")
    with pytest.raises(SuperateExtensionError):
        service.publish("credential-A", created["extension_id"])


def test_create_test_publish_run_and_owner_isolation(extension_env):
    service, _, sandbox = extension_env
    created = service.create("credential-A", "double-number", "Double number", "def handle(payload):\n    return {'double': payload['value'] * 2}\n")
    tested = service.test("credential-A", created["extension_id"], {"value": 21}, {"double": 42})
    assert tested["status"] == "passed"
    published = service.publish("credential-A", created["extension_id"])
    assert published["status"] == "published"
    result = service.run("credential-A", created["extension_id"], {"value": 3})
    assert result["result"] == {"double": 6}
    assert len(sandbox.calls) == 2
    with pytest.raises(SuperateExtensionError):
        service.run("credential-B", created["extension_id"], {"value": 3})
    assert service.list("credential-B")["count"] == 0


def test_extension_execution_fails_closed_without_attested_oci(extension_env):
    service, _, sandbox = extension_env
    created = service.create("credential-A", "double-number", "Double number", "def handle(payload):\n    return {'double': payload['value'] * 2}\n")
    sandbox.ready = False
    with pytest.raises(Exception, match="sandbox OCI"):
        service.test("credential-A", created["extension_id"], {"value": 2}, {"double": 4})
    assert sandbox.calls == []


def test_update_invalidates_published_state_until_retested(extension_env):
    service, _, _ = extension_env
    created = service.create("credential-A", "double-number", "Double number", "def handle(payload):\n    return {'double': payload['value'] * 2}\n")
    service.test("credential-A", created["extension_id"], {"value": 2}, {"double": 4})
    service.publish("credential-A", created["extension_id"])
    updated = service.update("credential-A", created["extension_id"], "def handle(payload):\n    return {'triple': payload['value'] * 3}\n")
    assert updated["version"] == 2
    with pytest.raises(SuperateExtensionError):
        service.run("credential-A", created["extension_id"], {"value": 2})
    tested = service.test("credential-A", created["extension_id"], {"value": 2}, {"triple": 6})
    assert tested["status"] == "passed"
    assert service.publish("credential-A", created["extension_id"])["version"] == 2


def test_archive_and_audit_chain(extension_env):
    service, _, _ = extension_env
    created = service.create("credential-A", "double-number", "Double number", "def handle(payload):\n    return {'double': payload['value'] * 2}\n")
    service.test("credential-A", created["extension_id"], {"value": 2}, {"double": 4})
    service.publish("credential-A", created["extension_id"])
    archived = service.archive("credential-A", created["extension_id"])
    assert archived["status"] == "archived"
    with pytest.raises(SuperateExtensionError):
        service.run("credential-A", created["extension_id"], {"value": 2})
    assert service.verify_audit("credential-A")["status"] == "valid"


def test_top_level_annotations_are_rejected():
    source = "value: int = 7\ndef handle(payload):\n    return {'value': value}\n"
    with pytest.raises(SuperateExtensionError):
        SuperateExtensionService.validate_source(source)


def test_multi_case_suite_passes_and_persists_only_hashes(extension_env):
    service, _, sandbox = extension_env
    created = service.create("credential-A", "double-number", "Double number", "def handle(payload):\n    return {'double': payload['value'] * 2}\n")
    cases = [
        {"inputs": {"value": 2}, "expected": {"double": 4}},
        {"inputs": {"value": 0}, "expected": {"double": 0}},
        {"inputs": {"value": -3}, "expected": {"double": -6}},
    ]
    result = service.test_suite("credential-A", created["extension_id"], cases)
    assert result["status"] == "passed"
    assert result["case_count"] == 3
    assert result["passed_count"] == 3
    history = service.test_history("credential-A", created["extension_id"])
    assert history["count"] == 1
    serialized = str(history["runs"])
    assert "inputs" not in serialized and "expected" not in serialized
    assert len(sandbox.calls) == 3
    assert service.publish("credential-A", created["extension_id"])["status"] == "published"


def test_multi_case_suite_failure_blocks_publication(extension_env):
    service, _, _ = extension_env
    created = service.create("credential-A", "double-number", "Double number", "def handle(payload):\n    return {'double': payload['value'] * 2}\n")
    cases = [
        {"inputs": {"value": 2}, "expected": {"double": 4}},
        {"inputs": {"value": 3}, "expected": {"double": 10}},
    ]
    result = service.test_suite("credential-A", created["extension_id"], cases)
    assert result["status"] == "failed"
    assert result["passed_count"] == 1
    assert result["failed_count"] == 1
    with pytest.raises(SuperateExtensionError):
        service.publish("credential-A", created["extension_id"])


def test_version_comparison_uses_same_cases_and_never_promotes(extension_env):
    service, _, sandbox = extension_env
    created = service.create("credential-A", "double-number", "Double number", "def handle(payload):\n    return {'double': payload['value'] * 2}\n")
    updated = service.update("credential-A", created["extension_id"], "def handle(payload):\n    return {'triple': payload['value'] * 3}\n")
    result = service.compare_versions("credential-A", created["extension_id"], 1, updated["version"], [
        {"inputs": {"value": 2}, "expected": {"triple": 6}},
        {"inputs": {"value": 4}, "expected": {"triple": 12}},
    ])
    assert result["status"] == "compared"
    assert result["base_passed"] == 0
    assert result["candidate_passed"] == 2
    assert result["promotion_decision"] == "candidate_improved_correctness"
    assert result["promotion_automatic"] is False
    assert len(sandbox.calls) == 4
    with pytest.raises(SuperateExtensionError):
        service.publish("credential-A", created["extension_id"])


def test_test_suite_rejects_more_than_sixteen_cases(extension_env):
    service, _, _ = extension_env
    created = service.create("credential-A", "double-number", "Double number", "def handle(payload):\n    return {'double': payload['value'] * 2}\n")
    cases = [{"inputs": {"value": index}, "expected": {"double": index * 2}} for index in range(17)]
    with pytest.raises(SuperateExtensionError, match="1 y 16"):
        service.test_suite("credential-A", created["extension_id"], cases)


def test_test_history_isolated_by_owner(extension_env):
    service, _, _ = extension_env
    created = service.create("credential-A", "double-number", "Double number", "def handle(payload):\n    return {'double': payload['value'] * 2}\n")
    service.test_suite("credential-A", created["extension_id"], [{"inputs": {"value": 1}, "expected": {"double": 2}}])
    assert service.test_history("credential-B")["count"] == 0
    with pytest.raises(SuperateExtensionError):
        service.test_history("credential-B", created["extension_id"])


def test_sandbox_runtime_exception_is_recorded_as_failed_case_without_leaking_error(extension_env):
    from nodo_edge.sandbox import SandboxError

    service, _, sandbox = extension_env
    created = service.create("credential-A", "double-number", "Double number", "def handle(payload):\n    return {'double': payload['value'] * 2}\n")
    original = sandbox.run_package

    def flaky(package_key, payload):
        if payload.get("value") == 1:
            raise SandboxError("private path and traceback must not be returned")
        return original(package_key, payload)

    sandbox.run_package = flaky
    result = service.test_suite("credential-A", created["extension_id"], [
        {"inputs": {"value": 1}, "expected": {"double": 2}},
        {"inputs": {"value": 2}, "expected": {"double": 4}},
    ])
    assert result["status"] == "failed"
    assert result["passed_count"] == 1
    assert result["case_results"][0]["error_code"] == "sandbox_execution_error"
    assert "private path" not in str(result)
    assert service.test_history("credential-A", created["extension_id"])["runs"][0]["case_results"][0]["error_code"] == "sandbox_execution_error"


def test_version_comparison_excludes_failed_runs_from_timing_metrics(extension_env):
    from nodo_edge.sandbox import SandboxError

    service, _, sandbox = extension_env
    created = service.create("credential-A", "double-number", "Double number", "def handle(payload):\n    return {'double': payload['value'] * 2}\n")
    updated = service.update("credential-A", created["extension_id"], "def handle(payload):\n    return {'triple': payload['value'] * 3}\n")
    original = sandbox.run_package

    def flaky(package_key, payload):
        if package_key.endswith("@0.0.1"):
            raise SandboxError("internal sandbox detail")
        return original(package_key, payload)

    sandbox.run_package = flaky
    result = service.compare_versions("credential-A", created["extension_id"], 1, updated["version"], [
        {"inputs": {"value": 2}, "expected": {"triple": 6}},
    ])
    assert result["base_execution_errors"] == 1
    assert result["candidate_execution_errors"] == 0
    assert result["base_timing_samples"] == 0
    assert result["base_median_duration_ms"] is None
    assert result["candidate_passed"] == 1


def test_legacy_single_case_test_keeps_returning_its_verified_output(extension_env):
    service, _, _ = extension_env
    created = service.create("credential-A", "double-number", "Double number", "def handle(payload):\n    return {'double': payload['value'] * 2}\n")
    result = service.test("credential-A", created["extension_id"], {"value": 3}, {"double": 6})
    assert result["status"] == "passed"
    assert result["result"] == {"double": 6}


def test_superate_extension_connection_context_commits_and_always_closes(extension_env, monkeypatch, tmp_path):
    import sqlite3

    service, _, _ = extension_env
    opened = []

    class TrackingConnection(sqlite3.Connection):
        closed = False

        def close(self):
            self.closed = True
            super().close()

    database = tmp_path / "connection-close.db"
    def tracking_connect():
        connection = sqlite3.connect(database, factory=TrackingConnection)
        opened.append(connection)
        return connection

    monkeypatch.setattr(service, "_connect", tracking_connect)
    with service._connection() as connection:
        connection.execute("CREATE TABLE committed_table (value INTEGER)")
        connection.execute("INSERT INTO committed_table(value) VALUES(7)")
    assert opened[-1].closed is True
    with service._connection() as connection:
        assert connection.execute("SELECT value FROM committed_table").fetchone()[0] == 7
    assert opened[-1].closed is True

    with pytest.raises(RuntimeError, match="rollback"):
        with service._connection() as connection:
            connection.execute("INSERT INTO committed_table(value) VALUES(9)")
            raise RuntimeError("rollback")
    assert opened[-1].closed is True
    with service._connection() as connection:
        values = [row[0] for row in connection.execute("SELECT value FROM committed_table ORDER BY value")]
    assert values == [7]
    assert opened[-1].closed is True
