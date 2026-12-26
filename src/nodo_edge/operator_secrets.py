"""Server environment secrets belong to the operator, never to self-registered accounts."""
from __future__ import annotations

import os


def is_self_registered(owner: str) -> bool:
    return str(owner).startswith("community:")


def public_server() -> bool:
    return os.getenv("NODO_PUBLIC_MODE", "0").strip().lower() in {"1", "true", "yes"}


def may_use_server_secret(owner: str) -> bool:
    return not is_self_registered(owner)
