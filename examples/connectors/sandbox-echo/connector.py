"""Minimal standard-library-only NODO Sandbox example connector."""
from __future__ import annotations

from typing import Any


def handle(payload: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise TypeError("payload must be an object")
    action = payload.get("action", "health")
    if action == "health":
        return {"connector": "sandbox-echo-demo", "status": "ok", "sandbox_contract": "v0.9"}
    if action == "echo":
        value = payload.get("value")
        if not isinstance(value, (str, int, float, bool, type(None))):
            raise ValueError("value must be a JSON scalar")
        return {"echo": value, "received": True}
    raise ValueError("action must be 'health' or 'echo'")
