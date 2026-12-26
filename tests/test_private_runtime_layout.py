from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from nodo_bootstrap import prepare_private_runtime, VENV


class PrivateRuntimeLayoutTests(unittest.TestCase):
    def test_bootstrap_moves_legacy_state_outside_release_and_loads_private_env(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            root = base / "install"
            home = base / "LocalAppData" / "NODO Edge"
            (root / "data").mkdir(parents=True)
            (root / "data" / "admin.token").write_text("local-token-never-print\n", encoding="utf-8")
            (root / "projects" / "demo").mkdir(parents=True)
            (root / "projects" / "demo" / "README.md").write_text("private project", encoding="utf-8")
            (root / ".env").write_text(
                "NODO_PUBLIC_MODE=1\nNODO_SMTP_PASSWORD=mail-secret\nNODO_DATA_DIR=./data\n",
                encoding="utf-8",
            )
            environment = {"NODO_PUBLIC_MODE": "0"}

            layout = prepare_private_runtime(root, environment, private_home=home)

            self.assertEqual(home / "data", layout["data"])
            self.assertEqual(home / "projects", layout["projects"])
            self.assertTrue((home / "data" / "admin.token").is_file())
            self.assertTrue((home / "projects" / "demo" / "README.md").is_file())
            self.assertTrue(layout["env_file"].is_file())
            self.assertFalse((root / "data").exists())
            self.assertFalse((root / "projects").exists())
            self.assertFalse((root / ".env").exists())
            # Existing process configuration wins over private file values.
            self.assertEqual("0", environment["NODO_PUBLIC_MODE"])
            self.assertEqual("mail-secret", environment["NODO_SMTP_PASSWORD"])
            self.assertEqual(str(home / "data"), environment["NODO_DATA_DIR"])
            self.assertEqual(str(home / "projects"), environment["NODO_PROJECTS_DIR"])

    def test_bootstrap_refuses_to_merge_two_nonempty_data_directories(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            root = base / "install"
            home = base / "private"
            (root / "data").mkdir(parents=True)
            (root / "data" / "old.db").write_bytes(b"old")
            (home / "data").mkdir(parents=True)
            (home / "data" / "new.db").write_bytes(b"new")
            with self.assertRaisesRegex(RuntimeError, "No se fusionarán automáticamente"):
                prepare_private_runtime(root, {}, private_home=home)
            self.assertEqual(b"old", (root / "data" / "old.db").read_bytes())
            self.assertEqual(b"new", (home / "data" / "new.db").read_bytes())


    def test_first_boot_copies_only_placeholder_server_environment_and_keeps_runtime_external(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            root = base / "install"
            template = root / "ops" / "server" / "server.env.example"
            template.parent.mkdir(parents=True)
            template.write_text("NODO_PUBLIC_MODE=0\nNODO_COOKIE_SECURE=0\n# NODO_SMTP_PASSWORD=\n", encoding="utf-8")
            home = base / "LocalAppData" / "NODO Edge"
            layout = prepare_private_runtime(root, {}, private_home=home)
            self.assertTrue(layout["env_file"].is_file())
            self.assertIn("NODO_PUBLIC_MODE=0", layout["env_file"].read_text(encoding="utf-8"))
            self.assertNotIn("NODO_SMTP_PASSWORD=real-secret", layout["env_file"].read_text(encoding="utf-8"))
            self.assertFalse((root / "server.env").exists())
            self.assertFalse(VENV.is_relative_to(root))

    def test_private_directory_migration_refuses_symlink_and_preserves_both_copies(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            root = base / "install"
            home = base / "private"
            (root / "data").mkdir(parents=True)
            (root / "data" / "old.db").write_bytes(b"old")
            outside = base / "outside"
            outside.mkdir()
            try:
                (root / "projects").symlink_to(outside, target_is_directory=True)
            except (OSError, NotImplementedError):
                self.skipTest("El sistema de archivos no permite crear symlinks en este entorno.")
            with self.assertRaisesRegex(RuntimeError, "enlace simbólico"):
                prepare_private_runtime(root, {}, private_home=home)
            self.assertEqual(b"old", (root / "data" / "old.db").read_bytes())


    def test_bootstrap_refuses_to_leave_competing_env_inside_source(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            root = base / "install"
            root.mkdir()
            (root / ".env").write_text("NODO_SMTP_PASSWORD=source-secret\n", encoding="utf-8")
            home = base / "private"
            (home).mkdir(parents=True)
            (home / "server.env").write_text("NODO_PUBLIC_MODE=0\n", encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "Hay un .env dentro del código"):
                prepare_private_runtime(root, {}, private_home=home)
            self.assertTrue((root / ".env").is_file())
            self.assertIn("source-secret", (root / ".env").read_text(encoding="utf-8"))

    def test_private_env_parser_does_not_execute_shell_or_override_process_env(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            root = base / "install"
            root.mkdir()
            home = base / "private"
            environment = {"NODO_SMTP_USERNAME": "process-user"}
            layout = prepare_private_runtime(root, environment, private_home=home)
            layout["env_file"].write_text(
                "# comments are ignored\nNODO_SMTP_USERNAME=file-user\nNODO_SMTP_PASSWORD='quoted secret'\n"
                "PATH=/malicious/path\nNODO_BAD=$(touch /tmp/should-not-execute)\n",
                encoding="utf-8",
            )
            # Load again from the private file. It only parses assignments; no shell evaluation occurs.
            from nodo_bootstrap import load_private_env_file
            loaded = load_private_env_file(layout["env_file"], environment)
            self.assertEqual(2, loaded)
            self.assertEqual("process-user", environment["NODO_SMTP_USERNAME"])
            self.assertEqual("quoted secret", environment["NODO_SMTP_PASSWORD"])
            self.assertNotEqual("/malicious/path", environment.get("PATH"))
            self.assertEqual("$(touch /tmp/should-not-execute)", environment["NODO_BAD"])
            self.assertFalse(Path("/tmp/should-not-execute").exists())


if __name__ == "__main__":
    unittest.main()
