#!/usr/bin/env python3
"""Fail-closed scan for private paths and high-confidence credential leaks."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Iterable

PRIVATE_NAMES = {
    ".env", "server.env", "admin.token", "credentials.json", "secrets.json",
    "id_rsa", "id_ed25519", "authorized_keys", "token.json", "client_secret.json",
    "service-account.json", "google-credentials.json", "oauth-token.json",
}
PRIVATE_DIRS = {
    ".git", ".venv", ".venv-nodo311", "__pycache__", ".pytest_cache", "data",
    "projects", "backups", "secrets", "private", "private-data", "user-data",
    "uploads", "release-artifacts", "dist", "build", "node_modules",
}
TEXT_CONFIG_SUFFIXES = {".env", ".ini", ".conf", ".cfg", ".properties", ".yaml", ".yml", ".toml", ".md", ".txt"}
PLACEHOLDER_EXACT = {
    "CHANGE_ME", "REPLACE_ME", "YOUR_API_KEY", "YOUR_TOKEN", "YOUR_SECRET",
    "USE_A_SECRET_MANAGER", "PLACEHOLDER", "EXAMPLE", "DUMMY", "MOCK", "TEST",
    "INITIAL", "REPLACE-WITH", "TU-CLAVE", "TU_CLAVE",
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "1234567890",
}
PLACEHOLDER_PATTERN = re.compile(
    r"(?i)^(?:(?:YOUR|TU|EXAMPLE|TEST|DUMMY|MOCK|PLACEHOLDER|REPLACE|CHANGE)(?:[_ -][A-Z0-9]+)*|USE[_ -]A(?:[_ -][A-Z0-9]+)*|X{4,}|\*{4,}|\.{4,})$"
)

# High-confidence opaque tokens/keys. Samples marked as mock/test/example are ignored.
OPAQUE_PATTERNS = [
    ("PEM private key", re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[ \t\r\n]+[A-Za-z0-9+/=\r\n]{80,}?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("GitHub token", re.compile(rb"\b(?:ghp_|github_pat_)[A-Za-z0-9_]{20,}\b")),
    ("Slack token", re.compile(rb"\bxox[baprs]-[A-Za-z0-9-]{20,}\b")),
    ("AWS access key", re.compile(rb"\bAKIA[0-9A-Z]{16}\b")),
    ("Stripe live secret", re.compile(rb"\bsk_live_[A-Za-z0-9]{20,}\b")),
    ("OpenAI API key", re.compile(rb"\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b")),
    ("Anthropic API key", re.compile(rb"\bsk-ant-[A-Za-z0-9_-]{24,}\b")),
]

SECRET_KEY = re.compile(r"(?i)(?:^|_)(?:API_KEY|ACCESS_TOKEN|REFRESH_TOKEN|CLIENT_SECRET|SECRET|PASSWORD|PRIVATE_KEY|CREDENTIALS?)(?:$|_)")


def private_path(path: Path) -> bool:
    parts = {part.casefold() for part in path.parts}
    name = path.name.casefold()
    if name in PRIVATE_NAMES or parts & PRIVATE_DIRS:
        return True
    if name.startswith(".env.") and name != ".env.example":
        return True
    return path.suffix.casefold() in {".db", ".sqlite", ".sqlite3", ".pem", ".key", ".p12", ".pfx", ".p8", ".token", ".pyc", ".log", ".bak", ".backup", ".secret"}


def _looks_like_placeholder(value: str) -> bool:
    # Only complete placeholder values are ignored. A genuine secret must not
    # escape scanning merely because it contains a common word or digit run.
    normalized = value.strip().strip("\"'").strip()
    if not normalized:
        return True
    upper = normalized.upper()
    return upper in PLACEHOLDER_EXACT or bool(PLACEHOLDER_PATTERN.fullmatch(upper))


def _config_assignment_findings(data: bytes, relative: Path) -> list[str]:
    if relative.suffix.casefold() not in TEXT_CONFIG_SUFFIXES:
        return []
    findings: list[str] = []
    text = data.decode("utf-8", errors="replace")
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", ";", "//")) or "=" not in stripped:
            continue
        # Only plain KEY=VALUE configuration lines qualify. Python/JS function
        # arguments and object literals are not environment assignments.
        key, value = stripped.split("=", 1)
        key = key.strip().strip("export ").strip()
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{1,127}", key):
            continue
        if not SECRET_KEY.search(key):
            continue
        if _looks_like_placeholder(value):
            continue
        findings.append(f"Posible secreto asignado a {key} en {relative.as_posix()}")
    return findings


def scan_paths(paths: Iterable[Path], root: Path) -> list[str]:
    findings: list[str] = []
    for path in paths:
        relative = path.relative_to(root)
        if private_path(relative):
            findings.append(f"Ruta privada: {relative.as_posix()}")
            continue
        try:
            data = path.read_bytes()
        except OSError as exc:
            findings.append(f"No se pudo leer {relative.as_posix()}: {exc}")
            continue
        # Scan only reasonably sized text candidates; binary assets are not decoded.
        if len(data) > 8 * 1024 * 1024 or b"\x00" in data[:4096]:
            continue
        findings.extend(_config_assignment_findings(data, relative))
        for label, pattern in OPAQUE_PATTERNS:
            for match in pattern.finditer(data):
                token = match.group(0).decode("ascii", errors="ignore")
                if _looks_like_placeholder(token):
                    continue
                findings.append(f"Posible secreto ({label}) en {relative.as_posix()}")
                break
    return findings
