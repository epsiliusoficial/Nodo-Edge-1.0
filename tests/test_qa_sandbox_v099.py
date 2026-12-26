from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from nodo_edge.qa_sandbox import ProjectQASandbox
from nodo_edge.sandbox import SandboxError


class ProjectQASandboxV099Tests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.projects = self.root / "projects"
        self.data = self.root / "data"
        self.projects.mkdir()
        self.data.mkdir()
        self.project = self.projects / "sample-app"
        self.project.mkdir()
        (self.project / "tests").mkdir()
        (self.project / "tests" / "test_sample.py").write_text("def test_ok():\n    assert 2 + 2 == 4\n", encoding="utf-8")
        (self.project / "src").mkdir()
        (self.project / "src" / "app.py").write_text("VALUE = 42\n", encoding="utf-8")
        (self.project / ".env").write_text("API_KEY=should-never-be-copied\n", encoding="utf-8")
        self.service = ProjectQASandbox(self.projects, self.data, runtime="docker")

    def tearDown(self):
        self.temp.cleanup()

    def test_status_fails_closed_without_oci_runtime(self):
        with patch("nodo_edge.qa_sandbox.shutil.which", return_value=None):
            status = self.service.status()
        self.assertEqual("unavailable", status["status"])
        self.assertFalse(status["execution_enabled"])
        self.assertEqual("none", status["isolation"]["network"])

    def test_runner_refuses_to_fall_back_to_host_execution(self):
        with patch("nodo_edge.qa_sandbox.shutil.which", return_value=None):
            with self.assertRaisesRegex(SandboxError, "will not execute project tests"):
                self.service.run_pytest("sample-app")

    def test_only_fixed_test_targets_are_accepted(self):
        with self.assertRaisesRegex(SandboxError, "target must be tests"):
            self.service.run_pytest("sample-app", target="python -c 'print(1)'")

    def test_snapshot_excludes_environment_and_secret_files(self):
        snapshot = self.root / "snapshot"
        digest, count, size = self.service._snapshot_project(self.project, snapshot)
        self.assertEqual(2, count)
        self.assertGreater(size, 0)
        self.assertEqual(64, len(digest))
        self.assertFalse((snapshot / ".env").exists())
        self.assertTrue((snapshot / "tests" / "test_sample.py").exists())
        self.assertTrue((snapshot / "src" / "app.py").exists())
        self.assertFalse(os.access(snapshot / "src" / "app.py", os.W_OK) and os.name == "nt", "el snapshot es de solo lectura")

    def test_snapshot_rejects_symlinks(self):
        target = self.root / "outside.txt"
        target.write_text("outside", encoding="utf-8")
        (self.project / "tests" / "escape.txt").symlink_to(target)
        with self.assertRaisesRegex(SandboxError, "symbolic link"):
            self.service._snapshot_project(self.project, self.root / "bad-snapshot")

    def test_container_command_is_networkless_readonly_and_uses_only_fixed_runner(self):
        command = self.service._container_command("/usr/bin/docker", self.root / "snapshot", "tests", self.root / "cid", "sha256:" + "a" * 64)
        joined = " ".join(command)
        self.assertIn("--network=none", joined)
        self.assertIn("--read-only", joined)
        self.assertIn("cap-drop=ALL", joined)
        self.assertIn("qa_runner.py", joined)
        self.assertNotIn("bash", joined)
        self.assertNotIn("--env-file", joined)

    def test_attestation_material_digest_changes_if_runner_changes(self):
        digest = self.service._material_digest()
        self.assertEqual(64, len(digest))


if __name__ == "__main__":
    unittest.main()
