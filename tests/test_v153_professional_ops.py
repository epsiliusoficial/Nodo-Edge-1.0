from pathlib import Path

from nodo_edge.professional_ops import DOMAINS, PROFESSIONAL_TOOL_DEFINITIONS, ProfessionalOps
from nodo_edge.security import Policy, ADMIN_SCOPES, ISSUABLE_SCOPES


def test_professional_catalog_retains_128_base_operations_and_expands_additively():
    assert len(PROFESSIONAL_TOOL_DEFINITIONS) >= 128
    names = [x["name"] for x in PROFESSIONAL_TOOL_DEFINITIONS]
    assert len(names) == len(set(names))
    assert len(DOMAINS) == 16


def test_every_professional_tool_has_least_privilege_scope():
    assert len(Policy.TOOL_SCOPES) == len(set(Policy.TOOL_SCOPES))
    for item in PROFESSIONAL_TOOL_DEFINITIONS:
        scopes = Policy.TOOL_SCOPES[item["name"]]
        assert scopes in ({"professional:read"}, {"professional:write"})
        assert scopes <= ADMIN_SCOPES and scopes <= ISSUABLE_SCOPES


