from __future__ import annotations

import json
import re
from pathlib import Path

from . import SDK_VERSION


CONNECTOR_ID_RE = re.compile(r"^[a-z][a-z0-9-]{2,47}$")


def create_connector_scaffold(connector_id: str, name: str, destination: Path, force: bool = False) -> Path:
    """Generate a read-only connector starter package; generated code is never auto-loaded."""
    connector_id = connector_id.strip()
    name = name.strip()
    if not CONNECTOR_ID_RE.fullmatch(connector_id):
        raise ValueError("connector_id must be 3-48 lowercase letters, digits or hyphens and start with a letter.")
    if not name or len(name) > 80:
        raise ValueError("name must contain 1 to 80 characters.")
    target = destination.expanduser().resolve()
    if target.exists() and any(target.iterdir()) and not force:
        raise FileExistsError(f"Destination is not empty: {target}")
    target.mkdir(parents=True, exist_ok=True)
    class_name = "".join(part.capitalize() for part in connector_id.split("-")) + "Connector"
    manifest = {
        "id": connector_id,
        "name": name,
        "version": "0.1.0",
        "description": "Read-only NODO connector starter. Implement protocol access with explicit timeouts and validation.",
        "protocol": "http",
        "entrypoint": "connector.py:handle",
        "capabilities": ["telemetry.read"],
        "permissions": ["telemetry:read"],
        "nodo_sdk_min": SDK_VERSION,
    }
    (target / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    module = '''from __future__ import annotations

from typing import Any


class CLASS_NAME:
    """Read-only connector implementation; keep protocol work bounded."""
    metadata = {
        "connector_id": "CONNECTOR_ID",
        "version": "0.1.0",
        "protocol": "http",
        "capabilities": ("telemetry.read",),
    }

    def health(self) -> dict[str, Any]:
        # TODO: Return protocol status without exposing passwords or tokens.
        return {"connector": "CONNECTOR_ID", "status": "not_configured", "read_only": True}

    def read(self, resource_id: str) -> dict[str, Any]:
        if not isinstance(resource_id, str) or not resource_id or len(resource_id) > 80:
            raise ValueError("resource_id must be a bounded non-empty string")
        # TODO: Add a read-only protocol adapter, explicit timeout, response
        # validation, and unit/timestamp normalization. Do not add write methods.
        raise NotImplementedError("Implement the external read-only protocol adapter.")


def handle(payload: dict[str, Any]) -> dict[str, Any]:
    """Sandbox ABI: JSON object in, JSON object out. No NODO host imports."""
    if not isinstance(payload, dict):
        raise TypeError("payload must be an object")
    connector = CLASS_NAME()
    action = payload.get("action", "health")
    if action == "health":
        return connector.health()
    if action == "read":
        return connector.read(payload.get("resource_id"))
    raise ValueError("action must be 'health' or 'read'")
'''.replace("CLASS_NAME", class_name).replace("CONNECTOR_ID", connector_id)
    (target / "connector.py").write_text(module, encoding="utf-8")
    (target / "README.md").write_text(
        f"""# {name}\n\nRead-only NODO connector starter `{connector_id}`.\n\n## Safety checklist\n\n- Keep credentials outside this directory and manifest.\n- Use bounded timeouts, retries with backoff, and response-size limits.\n- Validate every remote field and normalize timestamps/units.\n- Implement `health()` and `read()` only; do not add actuation methods.\n- Add unit tests with mocked protocol responses.\n- Inspect the package with `nodo-edge connector inspect`.\n\nNODO scans manifests and source without importing third-party code. A signed, locally trusted and promoted package may run only through the OCI sandbox (`nodo-edge sandbox run`); if Docker/Podman is unavailable, execution is refused.\n""",
        encoding="utf-8",
    )
    tests = target / "tests"
    tests.mkdir(exist_ok=True)
    (tests / "test_contract.py").write_text(
        """import unittest\n\nfrom nodo_edge.connectors.manifest import validate_manifest\nimport json\nfrom pathlib import Path\n\n\nclass ConnectorContractTests(unittest.TestCase):\n    def test_manifest_is_valid(self):\n        manifest = json.loads((Path(__file__).parents[1] / 'manifest.json').read_text(encoding='utf-8'))\n        self.assertEqual([], validate_manifest(manifest))\n\n\nif __name__ == '__main__':\n    unittest.main()\n""",
        encoding="utf-8",
    )
    return target


