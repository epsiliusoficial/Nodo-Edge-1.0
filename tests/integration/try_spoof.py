from __future__ import annotations

import urllib.error
import urllib.request

URL = "http://nodo-api-ci:8765/health/live"


def assert_rejected(headers: dict[str, str], label: str) -> None:
    request = urllib.request.Request(URL, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            raise SystemExit(f"{label}: untrusted HTTP client unexpectedly received {response.status}")
    except urllib.error.HTTPError as error:
        if error.code != 426:
            raise SystemExit(f"{label}: expected 426, got {error.code}")


# A direct remote HTTP request is rejected.
assert_rejected({}, "plain HTTP")
# A remote peer cannot bypass the TLS requirement by spoofing the proxy header.
assert_rejected({"X-Forwarded-Proto": "https"}, "spoofed X-Forwarded-Proto")
