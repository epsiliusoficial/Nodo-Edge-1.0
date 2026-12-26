from __future__ import annotations

import json
import unittest
from pathlib import Path
from urllib.parse import urlsplit

from nodo_edge.integration_hub import IntegrationHubService

ROOT = Path(__file__).resolve().parents[1]


class GovernedConnectorTemplatesV137Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        payload = json.loads((ROOT / "src/nodo_edge/static/openapi-connector-templates.json").read_text(encoding="utf-8"))
        cls.templates = payload["templates"]

    def test_catalog_contains_unique_templates_and_schema_version(self):
        payload = json.loads((ROOT / "src/nodo_edge/static/openapi-connector-templates.json").read_text(encoding="utf-8"))
        self.assertEqual(1, payload["schema_version"])
        self.assertEqual(len(self.templates), len({item["id"] for item in self.templates}))
        self.assertGreaterEqual(len(self.templates), 3)

    def test_templates_pin_confirmed_hostname_and_keep_credentials_out_of_specs(self):
        for template in self.templates:
            with self.subTest(template=template["id"]):
                parts = urlsplit(template["base_url"])
                self.assertEqual("https", parts.scheme)
                self.assertEqual(parts.hostname, template["confirmed_host"])
                if template.get("oauth_provider_key"):
                    # OAuth presets start unauthenticated. After the owner completes
                    # Authorization Code + PKCE, OAuth2Vault changes auth_mode to
                    # oauth2 and injects the encrypted owner-bound token at runtime.
                    self.assertEqual("none", template["auth_mode"])
                    self.assertEqual("", template.get("auth_env_key", ""))
                    self.assertRegex(template["oauth_provider_key"], r"^[a-z0-9-]{3,64}$")
                else:
                    self.assertEqual("bearer", template["auth_mode"])
                    self.assertRegex(template["auth_env_key"], r"^NODO_INTEGRATION_SECRET_[A-Z0-9_]+$")
                spec_text = json.dumps(template["spec"]).casefold()
                # Pagination fields such as pageToken/nextPageToken are not credentials.
                # The OpenAPI contract must not embed an Authorization header or client secret.
                self.assertNotIn('"authorization"', spec_text)
                self.assertNotIn('"client_secret"', spec_text)
                self.assertNotIn('"securityschemes"', spec_text)

    def test_catalog_notes_make_registration_and_credential_setup_explicit(self):
        for template in self.templates:
            with self.subTest(template=template["id"]):
                self.assertTrue(template["notes"])
                self.assertIn("get", template["notes"].casefold())
                if template.get("oauth_provider_key"):
                    self.assertIn("oauth", template["notes"].casefold())
