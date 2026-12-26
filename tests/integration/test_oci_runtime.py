from __future__ import annotations

import io
import json
import os
import subprocess
import zipfile
from pathlib import Path

import pytest

from nodo_edge.marketplace import ConnectorMarketplace
from nodo_edge.sandbox import OciSandbox
from nodo_edge.signing import generate_keypair, sign_connector_package, trust_public_key


pytestmark = pytest.mark.skipif(
    os.getenv("NODO_RUN_OCI_INTEGRATION") != "1",
    reason="Requires a real Docker or Podman daemon; enabled only by the OCI CI job.",
)


def _zip_package(root: Path) -> bytes:
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(root.rglob("*")):
            if path.is_file():
                archive.write(path, path.relative_to(root).as_posix())
    return stream.getvalue()


def _signed_catalog(marketplace_root: Path) -> tuple[ConnectorMarketplace, str]:
    trusted = marketplace_root / "trusted_publishers"
    market = ConnectorMarketplace(marketplace_root, trusted)
    package = marketplace_root / "source" / "ci-echo"
    package.mkdir(parents=True)
    (package / "manifest.json").write_text(json.dumps({
        "id": "ci-echo", "name": "CI Echo", "version": "1.0.0",
        "description": "Minimal integration connector for OCI runtime validation.",
        "protocol": "http", "entrypoint": "connector.py:handle",
        "capabilities": ["telemetry.read"], "permissions": ["telemetry:read"],
        "publisher": "NODO CI", "license": "MIT",
        "nodo_sdk_min": "0.1.0", "nodo_sdk_max": "1.0.0",
    }), encoding="utf-8")
    (package / "connector.py").write_text(
        "def handle(payload):\n    return {'echo': payload.get('value', 'ok'), 'sandbox': True}\n",
        encoding="utf-8",
    )
    private_key = marketplace_root / "ci-private.pem"
    public_key = marketplace_root / "ci-public.pem"
    password = b"nodo-ci-integration-password"
    generate_keypair(private_key, public_key, password)
    trust_public_key(public_key, trusted)
    sign_connector_package(package, private_key, public_key, password)
    imported = market.import_archive(_zip_package(package))
    assert imported["lifecycle"] == "quarantined_verified", imported
    market.promote(imported["package_key"])
    return market, imported["package_key"]


def test_real_oci_build_attestation_execution_and_cleanup(tmp_path: Path) -> None:
    runtime = os.getenv("NODO_SANDBOX_RUNTIME", "docker")
    assert runtime in {"docker", "podman"}
    assert os.getenv("NODO_SANDBOX_BASE_IMAGE", "").endswith("@sha256:" + os.getenv("NODO_TEST_BASE_DIGEST", ""))
    market, package_key = _signed_catalog(tmp_path / "nodo-data")
    sandbox = OciSandbox(market, runtime=runtime)

    built = sandbox.build_image(timeout_seconds=900)
    assert built["image_attestation"] is True
    status = sandbox.status()
    assert status["status"] == "ready", status
    assert status["execution_enabled"] is True

    result = sandbox.run_package(package_key, {"value": "real-runtime"})
    assert result["sandboxed"] is True
    assert result["result"] == {"echo": "real-runtime", "sandbox": True}

    # The execution path uses --rm. No stopped or running per-invocation
    # container should remain after a successful request.
    command = [runtime, "ps", "-aq"]
    containers = subprocess.run(command, capture_output=True, text=True, timeout=15, check=True).stdout.strip()
    assert not containers, f"OCI runtime left containers behind: {containers}"
