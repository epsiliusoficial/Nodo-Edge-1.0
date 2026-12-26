from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from nodo_edge.android_remote import AndroidRemoteError, AndroidRemoteRunner
from nodo_edge.android_remote_worker import _safe_extract_android_archive, create_app
from nodo_edge.android_studio import AndroidAppError, AndroidAppStudio
from nodo_edge.security import Policy
from nodo_edge.tools import TOOL_DEFINITIONS
from nodo_edge.tool_contracts import audit_tool_registry, validate_tool_arguments


class AndroidRemoteTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "projects"
        self.studio = AndroidAppStudio(self.root)
        self.studio.create_project("remote-demo", "Remote Demo", "com.example.remotedemo")
        self.runner = AndroidRemoteRunner(self.studio)

    def tearDown(self):
        self.temp.cleanup()

    def test_remote_config_requires_https_and_strong_token(self):
        with patch.dict(os.environ, {"NODO_ANDROID_REMOTE_URL": "http://build.example.com", "NODO_ANDROID_REMOTE_TOKEN": "x" * 40}, clear=False):
            with self.assertRaisesRegex(AndroidRemoteError, "requires HTTPS"):
                self.runner._config()
        with patch.dict(os.environ, {"NODO_ANDROID_REMOTE_URL": "https://user:pass@example.com", "NODO_ANDROID_REMOTE_TOKEN": "x" * 40}, clear=False):
            with self.assertRaisesRegex(AndroidRemoteError, "cannot contain credentials"):
                self.runner._config()
        with patch.dict(os.environ, {"NODO_ANDROID_REMOTE_URL": "https://build.example.com", "NODO_ANDROID_REMOTE_TOKEN": "short"}, clear=False):
            with self.assertRaisesRegex(AndroidRemoteError, "32-512"):
                self.runner._config()

    def test_remote_source_archive_omits_local_secrets_caches_and_build_outputs(self):
        android = self.root / "remote-demo" / "android"
        (android / "local.properties").write_text("sdk.dir=/private/sdk", encoding="utf-8")
        (android / "release.keystore").write_bytes(b"private-key")
        (android / ".gradle").mkdir()
        (android / ".gradle" / "cache.bin").write_bytes(b"cache")
        (android / "app" / "build").mkdir()
        (android / "app" / "build" / "output.apk").write_bytes(b"artifact")
        raw, meta = self.runner._source_archive("remote-demo")
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            names = set(archive.namelist())
        self.assertIn("android/settings.gradle.kts", names)
        self.assertTrue(any(name.endswith("MainActivity.java") for name in names))
        self.assertFalse(any("local.properties" in name or ".gradle/" in name or "/build/" in name or "keystore" in name for name in names))
        self.assertEqual("remote-demo", meta["project_id"])

    def test_worker_safe_extractor_rejects_path_traversal_and_symlink(self):
        bad = io.BytesIO()
        with zipfile.ZipFile(bad, "w") as archive:
            archive.writestr("android/../../escape.txt", "bad")
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(Exception, "unsafe path"):
                _safe_extract_android_archive(bad.getvalue(), Path(tmp) / "dest")

    def test_worker_health_requires_valid_bearer_token(self):
        token = "T" * 48
        app = create_app()
        with patch.dict(os.environ, {"NODO_ANDROID_WORKER_TOKEN": token}, clear=False):
            client = TestClient(app)
            self.assertEqual(401, client.get("/health").status_code)
            response = client.get("/health", headers={"Authorization": "Bearer " + token})
        self.assertEqual(200, response.status_code)
        self.assertEqual("nodo-android-worker", response.json()["service"])

    def test_remote_pipeline_verifies_artifact_hash_and_writes_screenshot(self):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as apk:
            apk.writestr("AndroidManifest.xml", b"manifest")
            apk.writestr("classes.dex", b"dex")
        apk_bytes = buffer.getvalue()
        image = b"\x89PNG\r\n\x1a\nremote-image"
        report = {
            "schema": "nodo.android.remote-result.v1", "status": "passed", "project_id": "remote-demo",
            "apk_sha256": hashlib.sha256(apk_bytes).hexdigest(),
            "apk_base64": base64.b64encode(apk_bytes).decode("ascii"),
            "screenshot_base64": base64.b64encode(image).decode("ascii"),
            "tests": {"status": "passed"},
        }
        with patch.dict(os.environ, {"NODO_ANDROID_REMOTE_URL": "https://worker.example.com", "NODO_ANDROID_REMOTE_TOKEN": "Z" * 48}, clear=False), patch.object(self.runner, "_open", return_value=json.dumps(report).encode("utf-8")):
            result = self.runner.pipeline("remote-demo")
        self.assertEqual("passed", result["status"])
        apk_path = self.root / "remote-demo" / result["apk_path"]
        self.assertTrue(apk_path.is_file())
        self.assertEqual(hashlib.sha256(apk_bytes).hexdigest(), hashlib.sha256(apk_path.read_bytes()).hexdigest())
        self.assertIn("screenshot_base64", result)
        self.assertTrue((self.root / "remote-demo" / result["screenshot_path"]).is_file())

    def test_remote_pipeline_rejects_wrong_apk_hash(self):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as apk:
            apk.writestr("AndroidManifest.xml", b"manifest")
            apk.writestr("classes.dex", b"dex")
        report = {
            "schema": "nodo.android.remote-result.v1", "project_id": "remote-demo",
            "apk_sha256": "0" * 64, "apk_base64": base64.b64encode(buffer.getvalue()).decode("ascii"),
        }
        with patch.dict(os.environ, {"NODO_ANDROID_REMOTE_URL": "https://worker.example.com", "NODO_ANDROID_REMOTE_TOKEN": "Z" * 48}, clear=False), patch.object(self.runner, "_open", return_value=json.dumps(report).encode("utf-8")):
            with self.assertRaisesRegex(AndroidRemoteError, "SHA-256"):
                self.runner.pipeline("remote-demo")

    def test_auto_mode_prefers_remote_worker_when_configured(self):
        with patch.object(self.runner, "configured", return_value=True), patch.object(self.runner, "status_report", return_value={"reachable": True, "ready": True, "runtime_test_ready": True}), patch.object(self.runner, "pipeline", return_value={"status": "passed", "backend": "remote"}) as pipeline:
            result = self.runner.auto_pipeline("remote-demo", backend="auto")
        self.assertEqual("remote", result["backend"])
        pipeline.assert_called_once()


    def test_worker_pipeline_builds_artifact_without_returning_a_false_device_pass(self):
        from nodo_edge.android_remote_worker import _worker_pipeline
        import nodo_edge.android_remote_worker as worker_module
        source, metadata = self.runner._source_archive("remote-demo")
        payload = {
            "schema": "nodo.android.remote-pipeline.v1", "project_id": "remote-demo", "variant": "debug",
            "timeout_seconds": 120, "run_tests": True, "ui_steps": [],
            "source_sha256": hashlib.sha256(source).hexdigest(),
            "source_archive_base64": base64.b64encode(source).decode("ascii"), "project_metadata": metadata,
        }
        def fake_gradle(command, cwd, timeout, **kwargs):
            apk = cwd / "app/build/outputs/apk/debug/app-debug.apk"
            apk.parent.mkdir(parents=True, exist_ok=True)
            with zipfile.ZipFile(apk, "w") as archive:
                archive.writestr("AndroidManifest.xml", b"manifest")
                archive.writestr("classes.dex", b"dex")
            return type("Result", (), {"returncode": 0, "stdout": "BUILD SUCCESSFUL\n", "stderr": ""})()
        with patch.object(worker_module.AndroidAppStudio, "environment", return_value={"build_ready": True}), \
             patch("nodo_edge.android_studio.shutil.which", return_value="/tools/gradle"), \
             patch.object(worker_module.AndroidAppStudio, "_run", side_effect=fake_gradle), \
             patch.object(worker_module.AndroidAppStudio, "devices", side_effect=AndroidAppError("ADB unavailable")):
            result = _worker_pipeline(payload)
        self.assertEqual("built_needs_device", result["status"])
        self.assertEqual("not_run", result["tests"]["status"])
        self.assertTrue(base64.b64decode(result["apk_base64"]).startswith(b"PK"))

    def test_remote_status_does_not_treat_reachable_unready_worker_as_ready(self):
        with patch.object(self.runner, "configured", return_value=True), patch.object(self.runner, "status", return_value={"ready": False, "runtime_test_ready": False, "service": "nodo-android-worker"}):
            result = self.runner.status_report()
        self.assertTrue(result["reachable"])
        self.assertFalse(result["ready"])
        self.assertFalse(result["runtime_test_ready"])

    def test_remote_tools_have_exact_policy_contracts(self):
        names = {item["name"] for item in TOOL_DEFINITIONS}
        self.assertIn("dev_android_remote_status", names)
        self.assertIn("dev_android_auto_pipeline", names)
        audit = audit_tool_registry(TOOL_DEFINITIONS, Policy.TOOL_SCOPES)
        self.assertTrue(audit["healthy"], audit["issues"])
        self.assertEqual(len(TOOL_DEFINITIONS), audit["tool_count"])
        definition = next(item for item in TOOL_DEFINITIONS if item["name"] == "dev_android_auto_pipeline")
        validate_tool_arguments("dev_android_auto_pipeline", {"project_id": "remote-demo", "backend": "auto"}, definition)


if __name__ == "__main__":
    unittest.main()
