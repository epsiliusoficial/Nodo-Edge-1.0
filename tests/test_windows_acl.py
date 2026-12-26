from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from nodo_edge.config import secure_private_directory, secure_private_file


@unittest.skipUnless(os.name == "nt", "Real NTFS ACL assertions run on the Windows CI runner.")
class WindowsPrivateAclIntegrationTests(unittest.TestCase):
    def _acl_output(self, path: Path) -> list[str]:
        result = subprocess.run(["icacls", str(path)], capture_output=True, text=True, errors="replace", timeout=20, check=False)
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        return result.stdout.splitlines()

    def _assert_explicit_owner_grant(self, path: Path, expected_flags: str) -> None:
        username = os.environ.get("USERNAME", "").lower()
        domain = os.environ.get("USERDOMAIN", "").lower()
        self.assertTrue(username, "USERNAME missing on Windows runner")
        lines = self._acl_output(path)
        account = f"{domain}\\{username}:" if domain else f"{username}:"
        owner_lines = [line.lower() for line in lines if account in line.lower()]
        self.assertTrue(owner_lines, "Current user ACE not found: " + "\n".join(lines))
        self.assertTrue(any(expected_flags.lower() in line for line in owner_lines), "Expected explicit owner-only grant missing.")
        self.assertTrue(all("(i)" not in line for line in owner_lines), "Owner grant unexpectedly inherited.")
        joined = "\n".join(line.lower() for line in lines)
        self.assertNotIn("builtin\\users:", joined)
        self.assertNotIn("everyone:", joined)
        # Localized Windows: compare the well-known identities, not only their English names.
        for sid in ("S-1-1-0", "S-1-5-32-545", "S-1-5-11"):
            found = subprocess.run(["icacls", str(path), "/findsid", "*" + sid], capture_output=True, text=True, errors="replace", timeout=20, check=False)
            self.assertNotIn(str(path).lower(), found.stdout.lower(), sid)

    def test_directory_and_file_acl_are_explicitly_owner_only(self) -> None:
        with tempfile.TemporaryDirectory(prefix="nodo-acl-") as directory:
            root = Path(directory) / "private"
            secure_private_directory(root)
            self._assert_explicit_owner_grant(root, "(f)")
            self.assertTrue(any("(oi)(ci)(f)" in line.lower() for line in self._acl_output(root)))

            secret = root / "state.db"
            secret.write_bytes(b"sqlite-placeholder")
            secure_private_file(secret)
            self._assert_explicit_owner_grant(secret, "(f)")


if __name__ == "__main__":
    unittest.main()
