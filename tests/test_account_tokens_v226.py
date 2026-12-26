"""A token delegated by a hosted account must obey the account's plan, quotas and restrictions."""
import asyncio
import uuid

import pytest
from starlette.requests import Request

from nodo_edge import api
from nodo_edge.operator_secrets import may_use_server_secret


def _principal(token):
    request = Request({"type": "http", "method": "GET", "path": "/", "headers": [], "query_string": b"", "client": ("127.0.0.1", 1)})
    return asyncio.run(api.require_principal(request, authorization=f"Bearer {token}", x_csrf_token=None))


@pytest.fixture
def account_token(monkeypatch):
    plan = {"plan": "max", "name": "Max", "scopes": ["ai:execute", "tools:discover"], "max_output_tokens": 100, "max_parallel": 1}
    monkeypatch.setattr(api.billing_service, "get_entitlement", lambda account: dict(plan))
    account = f"usr_{uuid.uuid4().hex[:12]}"
    made = api.credential_manager.create("ChatGPT", ["ai:execute", "tools:discover"], owner_id=f"community:{account}")
    return account, made["token"], plan


def test_no_route_is_hidden_by_an_earlier_one():
    def flat(router):
        for route in router.routes:
            nested = getattr(route, "original_router", None)
            if nested is not None:
                yield from flat(nested)
            elif getattr(route, "methods", None):
                yield route

    routes = list(flat(api.app))
    hidden = [route.path for index, route in enumerate(routes) if "{" not in route.path for earlier in routes[:index]
              if "{" in earlier.path and earlier.methods & route.methods and earlier.path_regex.match(route.path)]
    assert not hidden
