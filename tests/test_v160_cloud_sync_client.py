from __future__ import annotations

import io
import json
import tempfile
import unittest
import urllib.parse
from pathlib import Path
from unittest.mock import patch

from nodo_edge.cloud_sync_client import (
    CloudSyncError,
    CloudSyncPullClient,
    SnapshotRequired,
    SyncReplicaStore,
    validate_sync_base_url,
)


def make_event(change_id: int, *, payload=None):
    return {
        "change_id": change_id,
        "org_id": "org_0123456789abcdef",
        "site_id": "site_0123456789abcdef",
        "entity_type": "node",
        "entity_id": "node_0123456789abcdef",
        "action": "heartbeat",
        "occurred_at": "2026-11-21T00:00:00Z",
        "payload": payload or {"seq": change_id, "status": "healthy"},
    }


def make_page(events, *, cursor, latest, has_more=False):
    return {
        "schema": "nodo.control-plane.sync.v1",
        "events": events,
        "next_cursor": cursor,
        "latest_cursor": latest,
        "oldest_cursor": 0,
        "has_more": has_more,
        "snapshot_required": False,
        "remote_commands_enabled": False,
    }


class FakeResponse(io.BytesIO):
    def __init__(self, payload: dict, *, content_type="application/json", declared_length=None, status=200):
        raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        super().__init__(raw)
        self.status = status
        self.headers = {"Content-Type": content_type, "Content-Length": str(declared_length if declared_length is not None else len(raw))}


class FakeOpener:
    def __init__(self, pages):
        self.pages = list(pages)
        self.requests = []

    def open(self, request, timeout=0):
        self.requests.append((request, timeout))
        if not self.pages:
            raise AssertionError("Unexpected extra request")
        page = self.pages.pop(0)
        return FakeResponse(page)


class CloudSyncClientTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = Path(self.temp.name) / "replica.db"
        self.store = SyncReplicaStore(self.db)

    def tearDown(self):
        self.temp.cleanup()

    def test_url_requires_https_for_remote_hosts(self):
        self.assertEqual("http://127.0.0.1:8765", validate_sync_base_url("http://127.0.0.1:8765/"))
        self.assertEqual("https://nodo.example", validate_sync_base_url("https://nodo.example/"))
        with self.assertRaisesRegex(CloudSyncError, "HTTPS"):
            validate_sync_base_url("http://nodo.example")
        with self.assertRaisesRegex(CloudSyncError, "credentials"):
            validate_sync_base_url("https://user:pass@nodo.example")
        with self.assertRaisesRegex(CloudSyncError, "query parameters"):
            validate_sync_base_url("https://nodo.example?token=secret")

    def test_store_commits_events_before_advancing_cursor(self):
        page = make_page([make_event(2), make_event(4)], cursor=4, latest=6, has_more=True)
        result = self.store.apply_page(page, requested_cursor=0)
        self.assertEqual(2, result["inserted"])
        self.assertEqual(4, self.store.cursor())
        self.assertEqual([2, 4], [item["change_id"] for item in self.store.list_events()])
        status = self.store.status()
        self.assertEqual(6, status["remote_latest_cursor"])
        self.assertFalse(status["remote_commands_enabled"])

    def test_exact_page_retry_is_idempotent(self):
        page = make_page([make_event(1)], cursor=1, latest=1)
        self.store.apply_page(page, requested_cursor=0)
        duplicate = self.store.apply_page(page, requested_cursor=0)
        self.assertEqual(0, duplicate["inserted"])
        self.assertEqual(1, duplicate["duplicates"])
        self.assertEqual(1, self.store.cursor())
        self.assertEqual(1, len(self.store.list_events()))

    def test_filtered_empty_page_advances_to_global_high_watermark(self):
        page = make_page([], cursor=7, latest=7)
        result = self.store.apply_page(page, requested_cursor=0)
        self.assertEqual(0, result["inserted"])
        self.assertEqual(7, self.store.cursor())
        self.assertEqual(7, self.store.status()["remote_latest_cursor"])

    def test_same_change_id_with_different_payload_is_rejected(self):
        first = make_page([make_event(1)], cursor=1, latest=1)
        self.store.apply_page(first, requested_cursor=0)
        changed = make_page([make_event(1, payload={"seq": 1, "status": "degraded"})], cursor=1, latest=1)
        with self.assertRaisesRegex(CloudSyncError, "different content"):
            self.store.apply_page(changed, requested_cursor=0)

    def test_out_of_order_ids_and_bad_cursor_bounds_are_rejected(self):
        page = make_page([make_event(5), make_event(4)], cursor=4, latest=5)
        with self.assertRaisesRegex(CloudSyncError, "strictly increasing"):
            self.store.apply_page(page, requested_cursor=0)
        page = make_page([make_event(1)], cursor=2, latest=1)
        with self.assertRaisesRegex(CloudSyncError, "cursor bounds"):
            self.store.apply_page(page, requested_cursor=0)

    def test_snapshot_required_does_not_advance_replica(self):
        page = {
            "schema": "nodo.control-plane.sync.v1", "events": [], "next_cursor": 0,
            "latest_cursor": 100, "oldest_cursor": 90, "has_more": False,
            "snapshot_required": True, "snapshot_endpoint": "/api/cloud/snapshot",
        }
        with self.assertRaises(SnapshotRequired):
            self.store.apply_page(page, requested_cursor=0)
        self.assertEqual(0, self.store.cursor())

    def test_remote_command_flag_and_secret_payloads_are_rejected(self):
        page = make_page([make_event(1)], cursor=1, latest=1)
        page["remote_commands_enabled"] = True
        with self.assertRaisesRegex(CloudSyncError, "must not enable"):
            self.store.apply_page(page, requested_cursor=0)
        page = make_page([make_event(1, payload={"clientSecret": "do-not-store"})], cursor=1, latest=1)
        with self.assertRaisesRegex(CloudSyncError, "credential-like"):
            self.store.apply_page(page, requested_cursor=0)
        self.assertEqual(0, self.store.cursor())

    def test_pull_client_fetches_pages_and_advances_after_local_commit(self):
        pages = [
            make_page([make_event(1), make_event(2)], cursor=2, latest=3, has_more=True),
            make_page([make_event(3)], cursor=3, latest=3, has_more=False),
        ]
        opener = FakeOpener(pages)
        client = CloudSyncPullClient(self.db, opener=opener)
        result = client.pull("https://nodo.example", "x" * 40, limit=2, max_pages=5)
        self.assertEqual(2, result["pages_fetched"])
        self.assertEqual(3, result["events_inserted"])
        self.assertEqual(3, result["cursor"])
        self.assertEqual(2, len(opener.requests))
        first_query = urllib.parse.parse_qs(urllib.parse.urlsplit(opener.requests[0][0].full_url).query)
        second_query = urllib.parse.parse_qs(urllib.parse.urlsplit(opener.requests[1][0].full_url).query)
        self.assertEqual(["0"], first_query["cursor"])
        self.assertEqual(["2"], second_query["cursor"])
        self.assertEqual("Bearer " + "x" * 40, opener.requests[0][0].get_header("Authorization"))

    def test_default_https_transport_pins_connection_to_validated_public_ip(self):
        from unittest.mock import patch

        page = make_page([], cursor=0, latest=0)

        class RawResponse(FakeResponse):
            pass

        class FakePinnedConnection:
            def __init__(self, hostname, ip, port, timeout):
                self.hostname, self.ip, self.port, self.timeout = hostname, ip, port, timeout
                self.requested = None
                self.closed = False

            def request(self, method, target, headers=None):
                self.requested = (method, target, headers or {})

            def getresponse(self):
                return RawResponse(page)

            def close(self):
                self.closed = True

        with patch("nodo_edge.cloud_sync_client._resolve_public_ip", return_value="93.184.216.34") as resolver, \
             patch("nodo_edge.cloud_sync_client._PinnedHTTPSConnection", FakePinnedConnection):
            client = CloudSyncPullClient(self.db)
            result = client.pull("https://nodo.example", "x" * 40)

        self.assertEqual(0, result["events_inserted"])
        resolver.assert_called_once_with("nodo.example", 443)

    def test_default_https_transport_rejects_private_dns_answers(self):
        from nodo_edge.integration_hub import IntegrationHubError

        with patch("nodo_edge.cloud_sync_client._resolve_public_ip", side_effect=IntegrationHubError("private answer")):
            client = CloudSyncPullClient(self.db)
            with self.assertRaisesRegex(CloudSyncError, "exclusively to public IP"):
                client.pull("https://nodo.example", "x" * 40)
        self.assertEqual(0, self.store.cursor())

    def test_url_validation_rejects_nonstandard_remote_https_ports(self):
        with self.assertRaisesRegex(CloudSyncError, "port 443"):
            validate_sync_base_url("https://nodo.example:8443")

    def test_pull_client_respects_max_pages(self):
        pages = [
            make_page([make_event(1)], cursor=1, latest=3, has_more=True),
            make_page([make_event(2)], cursor=2, latest=3, has_more=True),
        ]
        opener = FakeOpener(pages)
        client = CloudSyncPullClient(self.db, opener=opener)
        result = client.pull("https://nodo.example", "x" * 40, limit=1, max_pages=1)
        self.assertEqual(1, result["pages_fetched"])
        self.assertTrue(result["has_more"])
        self.assertEqual(1, self.store.cursor())

    def test_pull_client_rejects_redirects_without_following(self):
        import urllib.error

        class RedirectOpener:
            def open(self, request, timeout=0):
                raise urllib.error.HTTPError(request.full_url, 302, "Found", {}, io.BytesIO())

        client = CloudSyncPullClient(self.db, opener=RedirectOpener())
        with self.assertRaisesRegex(CloudSyncError, "redirects are disabled"):
            client.pull("https://nodo.example", "x" * 40)
        self.assertEqual(0, self.store.cursor())

    def test_pull_client_rejects_non_json_and_large_responses(self):
        class NonJsonOpener:
            def open(self, request, timeout=0):
                return FakeResponse({}, content_type="text/html")

        client = CloudSyncPullClient(self.db, opener=NonJsonOpener())
        with self.assertRaisesRegex(CloudSyncError, "application/json"):
            client.pull("https://nodo.example", "x" * 40)

        class LargeOpener:
            def open(self, request, timeout=0):
                return FakeResponse({}, declared_length=3 * 1024 * 1024)

        client = CloudSyncPullClient(self.db, opener=LargeOpener())
        with self.assertRaisesRegex(CloudSyncError, "exceeds 2 MiB"):
            client.pull("https://nodo.example", "x" * 40)

    def test_pull_client_validates_limits_scopes_and_token(self):
        client = CloudSyncPullClient(self.db, opener=FakeOpener([]))
        with self.assertRaisesRegex(CloudSyncError, "24 to 256"):
            client.pull("https://nodo.example", "short")
        with self.assertRaisesRegex(CloudSyncError, "limit"):
            client.pull("https://nodo.example", "x" * 40, limit=True)
        with self.assertRaisesRegex(CloudSyncError, "max_pages"):
            client.pull("https://nodo.example", "x" * 40, max_pages=101)
        with self.assertRaisesRegex(CloudSyncError, "org_id"):
            client.pull("https://nodo.example", "x" * 40, org_id="../x")

    def test_cli_parser_exposes_cloud_sync_pull(self):
        from nodo_edge.cli import _parser
        args = _parser().parse_args(["cloud", "sync-pull", "--url", "https://nodo.example", "--db", "replica.db"])
        self.assertEqual("sync-pull", args.cloud_command)
        self.assertEqual("replica.db", args.db)


if __name__ == "__main__":
    unittest.main()
