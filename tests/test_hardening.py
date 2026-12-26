from __future__ import annotations

import asyncio
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from nodo_edge.config import secure_data_tree, secure_private_directory, secure_private_file
from nodo_edge.hardening import RequestGuardMiddleware, _SqliteTokenBucket, _TokenBucket


class RequestGuardTests(unittest.TestCase):
    def call(self, middleware, *, scheme="http", client=("127.0.0.1", 1234), headers=None, query=b"", messages=None):
        sent = []
        incoming = list(messages or [{"type": "http.request", "body": b"", "more_body": False}])

        async def receive():
            if incoming:
                return incoming.pop(0)
            return {"type": "http.disconnect"}

        async def send(message):
            sent.append(message)

        scope = {
            "type": "http", "method": "POST", "path": "/test", "scheme": scheme,
            "client": client, "query_string": query, "headers": headers or [],
            "http_version": "1.1", "server": ("nodo", 8765),
        }
        asyncio.run(middleware(scope, receive, send))
        start = next((item for item in sent if item["type"] == "http.response.start"), None)
        body = b"".join(item.get("body", b"") for item in sent if item["type"] == "http.response.body")
        return start, body, sent

    def app_factory(self, *, consume=False):
        async def app(scope, receive, send):
            if consume:
                while True:
                    message = await receive()
                    if message.get("type") != "http.request" or not message.get("more_body"):
                        break
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})
        return app

    def test_remote_http_is_rejected_without_trusted_proxy(self):
        guard = RequestGuardMiddleware(self.app_factory(), allow_remote=True, trusted_proxies=("10.0.0.2/32",))
        start, body, _ = self.call(guard, client=("198.51.100.20", 1000), headers=[(b"x-forwarded-proto", b"https")])
        self.assertEqual(426, start["status"])
        self.assertIn(b"requires HTTPS", body)

    def test_private_lan_http_requires_explicit_opt_in_and_only_allows_private_addresses(self):
        guard = RequestGuardMiddleware(self.app_factory(), allow_remote=True, allow_private_lan_http=True)
        lan, _, _ = self.call(guard, client=("192.168.1.44", 4321))
        public, body, _ = self.call(guard, client=("198.51.100.20", 4321))
        self.assertEqual(200, lan["status"])
        self.assertEqual(426, public["status"])
        self.assertIn(b"requires HTTPS", body)

    def test_remote_mode_keeps_loopback_operator_access_available(self):
        guard = RequestGuardMiddleware(self.app_factory(), allow_remote=True)
        start, _, _ = self.call(guard, client=("127.0.0.1", 1234))
        self.assertEqual(200, start["status"])

    def test_remote_https_from_direct_tls_or_trusted_proxy_is_accepted(self):
        guard = RequestGuardMiddleware(self.app_factory(), allow_remote=True, trusted_proxies=("10.0.0.2/32",))
        direct, _, _ = self.call(guard, scheme="https", client=("198.51.100.20", 1000))
        proxy, _, _ = self.call(guard, client=("10.0.0.2", 8080), headers=[(b"x-forwarded-proto", b"https")])
        self.assertEqual(200, direct["status"])
        self.assertEqual(200, proxy["status"])

    def test_duplicate_forwarded_proto_is_not_trusted(self):
        guard = RequestGuardMiddleware(self.app_factory(), allow_remote=True, trusted_proxies=("10.0.0.2/32",))
        start, _, _ = self.call(guard, client=("10.0.0.2", 8080), headers=[
            (b"x-forwarded-proto", b"https"), (b"x-forwarded-proto", b"http"),
        ])
        self.assertEqual(400, start["status"])

    def test_duplicate_authorization_and_conflicting_framing_are_rejected(self):
        guard = RequestGuardMiddleware(self.app_factory(), allow_remote=False)
        duplicate_auth, _, _ = self.call(guard, headers=[
            (b"authorization", b"Bearer one"), (b"authorization", b"Bearer two"),
        ])
        conflicting_framing, _, _ = self.call(guard, headers=[
            (b"content-length", b"0"), (b"transfer-encoding", b"chunked"),
        ])
        duplicate_transfer_encoding, _, _ = self.call(guard, headers=[
            (b"transfer-encoding", b"chunked"), (b"transfer-encoding", b"identity"),
        ])
        self.assertEqual(400, duplicate_auth["status"])
        self.assertEqual(400, conflicting_framing["status"])
        self.assertEqual(400, duplicate_transfer_encoding["status"])

    def test_content_length_requires_ascii_decimal_digits(self):
        guard = RequestGuardMiddleware(self.app_factory(), allow_remote=False)
        for invalid in (b"+1", b"-1", b" 1", b"1 ", "١".encode("utf-8"), b""):
            with self.subTest(invalid=invalid):
                start, _, _ = self.call(guard, headers=[(b"content-length", invalid)])
                self.assertEqual(400, start["status"])

    def test_query_and_header_bytes_are_bounded(self):
        guard = RequestGuardMiddleware(self.app_factory(), allow_remote=False, max_query_bytes=10, max_header_bytes=32)
        query, _, _ = self.call(guard, query=b"a" * 11)
        header, _, _ = self.call(guard, headers=[(b"x-long-header", b"x" * 50)])
        self.assertEqual(414, query["status"])
        self.assertEqual(431, header["status"])

    def test_streamed_body_is_bounded_even_without_content_length(self):
        guard = RequestGuardMiddleware(self.app_factory(consume=True), allow_remote=False, max_body_bytes=5)
        start, body, _ = self.call(guard, messages=[
            {"type": "http.request", "body": b"1234", "more_body": True},
            {"type": "http.request", "body": b"56", "more_body": False},
        ])
        self.assertEqual(413, start["status"])
        self.assertIn(b"body exceeds", body)

    def test_dashboard_initial_burst_does_not_reject_a_normal_load(self):
        guard = RequestGuardMiddleware(self.app_factory(), allow_remote=False, requests_per_minute=120, burst=100)
        for index in range(70):
            start, _, _ = self.call(guard, client=("192.0.2.20", 5000))
            self.assertEqual(200, start["status"], f"dashboard request {index + 1} was rate limited")

    def test_large_loopback_dashboard_fanout_uses_separate_bounded_bucket(self):
        guard = RequestGuardMiddleware(self.app_factory(), allow_remote=True, requests_per_minute=10, burst=1)
        for index in range(300):
            start, _, _ = self.call(guard, client=("127.0.0.1", 5000))
            self.assertEqual(200, start["status"], f"local dashboard request {index + 1} was rate limited")

    def test_trusted_tunnel_uses_forwarded_visitor_ip_and_public_limit(self):
        guard = RequestGuardMiddleware(
            self.app_factory(), allow_remote=True, trusted_proxies=("127.0.0.1/32",),
            requests_per_minute=10, burst=1,
        )
        headers = [(b"x-forwarded-proto", b"https"), (b"cf-connecting-ip", b"198.51.100.55")]
        first, _, _ = self.call(guard, client=("127.0.0.1", 5000), headers=headers)
        second, _, _ = self.call(guard, client=("127.0.0.1", 5000), headers=headers)
        self.assertEqual(200, first["status"])
        self.assertEqual(429, second["status"])

    def test_request_rate_limit_returns_429(self):
        guard = RequestGuardMiddleware(self.app_factory(), allow_remote=False, requests_per_minute=10, burst=1)
        first, _, _ = self.call(guard, client=("192.0.2.10", 5000))
        second, body, _ = self.call(guard, client=("192.0.2.10", 5000))
        self.assertEqual(200, first["status"])
        self.assertEqual(429, second["status"])
        self.assertIn(b"Rate limit", body)

    def test_token_bucket_enforces_burst_and_refills(self):
        bucket = _TokenBucket(rate_per_minute=60, burst=2)
        self.assertTrue(bucket.allow("a", now=10.0))
        self.assertTrue(bucket.allow("a", now=10.0))
        self.assertFalse(bucket.allow("a", now=10.0))
        self.assertTrue(bucket.allow("a", now=11.0))

    def test_response_has_baseline_security_headers(self):
        guard = RequestGuardMiddleware(self.app_factory(), allow_remote=False)
        start, _, _ = self.call(guard)
        headers = dict(start["headers"])
        self.assertEqual(b"nosniff", headers[b"x-content-type-options"])
        self.assertEqual(b"DENY", headers[b"x-frame-options"])
        self.assertIn(b"default-src 'self'", headers[b"content-security-policy"])
        self.assertNotIn(b"strict-transport-security", headers)

    def test_hsts_is_emitted_only_for_direct_https_or_trusted_https_proxy(self):
        guard = RequestGuardMiddleware(
            self.app_factory(), allow_remote=True, trusted_proxies=("10.0.0.2/32",)
        )
        direct, _, _ = self.call(guard, scheme="https", client=("198.51.100.20", 1000))
        proxied, _, _ = self.call(
            guard, client=("10.0.0.2", 8080),
            headers=[(b"x-forwarded-proto", b"https")],
        )
        plain_http, _, _ = self.call(guard, client=("127.0.0.1", 1000))
        self.assertEqual(b"max-age=31536000", dict(direct["headers"])[b"strict-transport-security"])
        self.assertEqual(b"max-age=31536000", dict(proxied["headers"])[b"strict-transport-security"])
        self.assertNotIn(b"strict-transport-security", dict(plain_http["headers"]))

    def test_hsts_is_also_added_to_preflight_rejection_responses_over_https(self):
        guard = RequestGuardMiddleware(
            self.app_factory(), allow_remote=True, max_header_bytes=32,
        )
        start, _, _ = self.call(
            guard, scheme="https", client=("198.51.100.20", 1000),
            headers=[(b"x-long-header", b"x" * 50)],
        )
        self.assertEqual(431, start["status"])
        self.assertEqual(b"max-age=31536000", dict(start["headers"])[b"strict-transport-security"])


    def test_sqlite_rate_limit_is_shared_between_worker_instances(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "request-rates.db"
            first_worker = RequestGuardMiddleware(
                self.app_factory(), allow_remote=False, requests_per_minute=10, burst=1,
                shared_rate_limit_db=database,
            )
            second_worker = RequestGuardMiddleware(
                self.app_factory(), allow_remote=False, requests_per_minute=10, burst=1,
                shared_rate_limit_db=database,
            )
            first, _, _ = self.call(first_worker, client=("192.0.2.81", 5000))
            second, body, _ = self.call(second_worker, client=("192.0.2.81", 5000))
            self.assertEqual(200, first["status"])
            self.assertEqual(429, second["status"])
            self.assertIn(b"Rate limit", body)

    def test_sqlite_rate_limit_is_shared_across_os_processes(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "request-rates-process.db"
            _SqliteTokenBucket(database, 1, 1, namespace="process")
            script = (
                "from nodo_edge.hardening import _SqliteTokenBucket; "
                "import sys; "
                "print('1' if _SqliteTokenBucket(sys.argv[1],1,1,namespace='process').allow('same-ip') else '0')"
            )
            environment = os.environ.copy()
            src = str(Path(__file__).resolve().parents[1] / "src")
            environment["PYTHONPATH"] = src + os.pathsep + environment.get("PYTHONPATH", "")
            processes = [
                subprocess.Popen([sys.executable, "-c", script, str(database)],
                                 cwd=str(Path(__file__).resolve().parents[1]), env=environment,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                for _ in range(2)
            ]
            results = []
            for process in processes:
                stdout, stderr = process.communicate(timeout=15)
                self.assertEqual(0, process.returncode, stderr)
                results.append(stdout.strip())
            self.assertEqual(["0", "1"], sorted(results))


class DataPermissionTests(unittest.TestCase):
    def test_existing_data_tree_is_restricted_under_permissive_umask(self):
        if os.name == "nt":
            self.skipTest("POSIX mode bits are not the Windows ACL contract.")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "nodo-data"
            child = root / "nested"
            child.mkdir(parents=True)
            database = child / "nodo.db"
            database.write_text("sensitive", encoding="utf-8")
            root.chmod(0o755)
            child.chmod(0o755)
            database.chmod(0o644)
            old_umask = os.umask(0)
            try:
                secure_data_tree(root)
            finally:
                os.umask(old_umask)
            self.assertEqual(0o700, root.stat().st_mode & 0o777)
            self.assertEqual(0o700, child.stat().st_mode & 0o777)
            self.assertEqual(0o600, database.stat().st_mode & 0o777)

    def test_store_creates_private_database_and_directory(self):
        if os.name == "nt":
            self.skipTest("Windows uses ACLs rather than POSIX mode bits.")
        from nodo_edge.storage import Store
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "private-data"
            old_umask = os.umask(0o022)
            try:
                Store(root / "nodo.db")
                self.assertEqual(0o700, root.stat().st_mode & 0o777)
                self.assertEqual(0o600, (root / "nodo.db").stat().st_mode & 0o777)
            finally:
                os.umask(old_umask)

    def test_new_private_file_is_owner_only(self):
        if os.name == "nt":
            self.skipTest("POSIX mode bits are not the Windows ACL contract.")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "private"
            secure_private_directory(root)
            target = root / "identity.json"
            target.write_text("secret", encoding="utf-8")
            secure_private_file(target)
            self.assertEqual(0o700, root.stat().st_mode & 0o777)
            self.assertEqual(0o600, target.stat().st_mode & 0o777)




if __name__ == "__main__":
    unittest.main()
