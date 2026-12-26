from __future__ import annotations

import re


_CAMEL_BOUNDARY_1 = re.compile(r"([A-Z]+)([A-Z][a-z])")
_CAMEL_BOUNDARY_2 = re.compile(r"([a-z0-9])([A-Z])")
_WORDS = re.compile(r"[a-z0-9]+")
_DIRECT_SECRET_WORDS = frozenset({
    "password", "passwd", "secret", "secrets", "credential", "credentials",
    "authorization", "cookie", "cookies", "privatekey", "apikey", "clientsecret",
    "refreshtoken", "accesstoken", "signingkey", "jwtsecret", "authtoken",
    "sessiontoken", "idtoken", "csrftoken", "bearertoken", "oauthsecret",
})
_TOKEN_PREFIXES = frozenset({"api", "access", "refresh", "session", "id", "csrf", "bearer", "auth", "oauth", "jwt", "mcp"})
_KEY_PREFIXES = frozenset({"api", "private", "signing", "encryption", "client", "service", "ssh", "aws", "gcp", "azure", "secret", "jwt", "oauth"})


def is_sensitive_field_name(value: str) -> bool:
    """Detect credential-like names across snake_case, kebab-case and camelCase.

    Deliberately tokenizes words instead of substring matching: ``secretary_name``
    remains a normal field while ``privateKeyPem`` and ``api_token_value`` are
    rejected. This is a conservative heuristic, not a data-loss-prevention system.
    """
    if not isinstance(value, str) or not value:
        return False
    expanded = _CAMEL_BOUNDARY_1.sub(r"\1_\2", value)
    expanded = _CAMEL_BOUNDARY_2.sub(r"\1_\2", expanded)
    words = _WORDS.findall(expanded.casefold())
    if not words:
        return False
    compact = "".join(words)
    if compact in _DIRECT_SECRET_WORDS:
        return True
    if any(word in {"password", "passwd", "secret", "secrets", "credential", "credentials", "authorization", "cookie", "cookies"} for word in words):
        return True
    if "token" in words:
        token_index = words.index("token")
        safe_metric_suffixes = {"count", "total", "used", "limit", "remaining", "rate"}
        if len(words) == 1 or any(word in _TOKEN_PREFIXES for word in words[:token_index]):
            return True
        if token_index == 0 and len(words) > 1 and words[1] not in safe_metric_suffixes:
            return True
        if token_index > 0:
            return True
    if "key" in words and any(word in _KEY_PREFIXES for word in words[:words.index("key")]):
        return True
    # Catch common compound forms with suffixes such as Pem, Encoded or Value.
    return any(compact.startswith(prefix) for prefix in (
        "apikey", "privatekey", "clientsecret", "refreshtoken", "accesstoken",
        "signingkey", "jwtsecret", "authtoken", "sessiontoken", "idtoken",
        "csrftoken", "bearertoken", "oauthsecret", "secretkey",
    ))
