"""Example: ask NODO Gate for a human review using a least-privilege token.

Set NODO_API_URL and NODO_AGENT_TOKEN in the environment. The token must have
approval:request. This creates a pending record only; it does not run any action.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request


BASE_URL = os.environ.get("NODO_API_URL", "http://127.0.0.1:8765").rstrip("/")
TOKEN = os.environ.get("NODO_AGENT_TOKEN", "")


def main() -> None:
    if not TOKEN:
        raise SystemExit("Set NODO_AGENT_TOKEN to an agent token with approval:request.")

    payload = {
        "arguments": {
            "action_kind": "maintenance.inspection",
            "target_id": "compressor-01",
            "reason": "The recent trend should be reviewed by a qualified human operator.",
        }
    }
    request = urllib.request.Request(
        f"{BASE_URL}/api/tools/request_approval/call",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {TOKEN}",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            result = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise SystemExit(f"NODO returned HTTP {exc.code}: {detail}") from exc
    print(json.dumps(result, ensure_ascii=False, indent=2))
    print("Human review was requested. No physical or external action was executed.")


if __name__ == "__main__":
    main()
