from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from nodo_edge.config import Settings


class SettingsTests(unittest.TestCase):
    def load_with(self, **overrides):
        env = {
            "NODO_DATA_DIR": str(Path(tempfile.gettempdir()) / "nodo-edge-settings-tests"),
            "NODO_HOST": "127.0.0.1",
            "NODO_PORT": "8765",
            "NODO_SIMULATOR_INTERVAL": "5",
            "NODO_ALLOW_REMOTE": "false",
            "NODO_MESH_SYNC_ENABLED": "false",
            "NODO_MESH_SYNC_INTERVAL_SECONDS": "30",
        }
        env.update({key: str(value) for key, value in overrides.items()})
        with patch.dict(os.environ, env, clear=True):
            return Settings.load()

    def test_mesh_sync_is_opt_in_by_default(self):
        settings = self.load_with()
        self.assertFalse(settings.mesh_sync_enabled)
        self.assertEqual(30.0, settings.mesh_sync_interval)

    def test_dashboard_burst_default_covers_initial_request_fanout(self):
        self.assertEqual(100, self.load_with().rate_limit_burst)

    def test_sqlite_storage_preflight_creates_writes_reads_and_cleans_up(self):
        from nodo_edge.config import verify_sqlite_storage
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "node-data"
            result = verify_sqlite_storage(root)
            self.assertEqual({"writable": True, "wal": True, "readback": True}, result)
            self.assertEqual([], list(root.iterdir()))

    def test_mesh_sync_accepts_explicit_true_and_custom_interval(self):
        settings = self.load_with(NODO_MESH_SYNC_ENABLED="yes", NODO_MESH_SYNC_INTERVAL_SECONDS="60")
        self.assertTrue(settings.mesh_sync_enabled)
        self.assertEqual(60.0, settings.mesh_sync_interval)

    def test_mesh_sync_accepts_explicit_false_spellings(self):
        for value in ("false", "no", "0"):
            with self.subTest(value=value):
                self.assertFalse(self.load_with(NODO_MESH_SYNC_ENABLED=value).mesh_sync_enabled)

    def test_mesh_sync_rejects_ambiguous_boolean_value(self):
        with self.assertRaisesRegex(ValueError, "NODO_MESH_SYNC_ENABLED"):
            self.load_with(NODO_MESH_SYNC_ENABLED="sometimes")

    def test_private_lan_http_requires_explicit_remote_binding(self):
        settings = self.load_with(NODO_HOST="0.0.0.0", NODO_ALLOW_REMOTE="true", NODO_ALLOW_PRIVATE_LAN_HTTP="true")
        self.assertTrue(settings.allow_remote)
        self.assertTrue(settings.allow_private_lan_http)
        with self.assertRaisesRegex(ValueError, "requires NODO_ALLOW_REMOTE"):
            self.load_with(NODO_HOST="0.0.0.0", NODO_ALLOW_REMOTE="false", NODO_ALLOW_PRIVATE_LAN_HTTP="true")

    def test_public_mode_rejects_proxy_ranges_that_are_not_entirely_loopback(self):
        for proxy_ranges in ("0.0.0.0/0", "127.0.0.1/32,10.0.0.0/8", "::/0", "203.0.113.4/32", ""):
            with self.subTest(proxy_ranges=proxy_ranges), self.assertRaisesRegex(ValueError, "only loopback"):
                self.load_with(NODO_PUBLIC_MODE="1", NODO_TRUSTED_PROXIES=proxy_ranges)

    def test_public_mode_accepts_loopback_proxy_ranges(self):
        settings = self.load_with(NODO_PUBLIC_MODE="1", NODO_TRUSTED_PROXIES="127.0.0.1/32,::1/128")
        self.assertEqual(("127.0.0.1/32", "::1/128"), settings.trusted_proxies)

    def test_public_mode_rejects_ambiguous_boolean_value(self):
        with self.assertRaisesRegex(ValueError, "NODO_PUBLIC_MODE"):
            self.load_with(NODO_PUBLIC_MODE="maybe")

    def test_mesh_sync_interval_must_be_between_five_seconds_and_one_hour(self):
        for value in ("4", "3601", "nan", "inf", "-inf", "broken"):
            with self.subTest(value=value):
                with self.assertRaisesRegex(ValueError, "NODO_MESH_SYNC_INTERVAL_SECONDS"):
                    self.load_with(NODO_MESH_SYNC_INTERVAL_SECONDS=value)


if __name__ == "__main__":
    unittest.main()
