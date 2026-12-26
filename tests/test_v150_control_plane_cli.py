from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from nodo_edge.cli import main
from nodo_edge.control_plane import load_encrypted_node_identity


class ControlPlaneCliTests(unittest.TestCase):
    def test_cli_generates_local_identity_and_signed_heartbeat_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            identity_path = root / "node-identity.json"
            passphrase = "correct-horse-battery-staple"
            with patch("sys.argv", ["nodo-edge", "cloud", "identity", "--output", str(identity_path)]), patch("nodo_edge.cli.getpass.getpass", side_effect=[passphrase, passphrase]), contextlib.redirect_stdout(io.StringIO()):
                main()
            self.assertTrue(identity_path.is_file())
            identity = json.loads(identity_path.read_text(encoding="utf-8"))
            self.assertIn("encrypted_private_key_pem_b64", identity)
            self.assertNotIn("private_key_b64", identity)
            self.assertEqual(32, len(__import__("base64").b64decode(load_encrypted_node_identity(identity, passphrase))))
            heartbeat_path = root / "heartbeat.json"
            with patch("sys.argv", ["nodo-edge", "cloud", "heartbeat", "--identity", str(identity_path), "--seq", "1", "--software-version", "0.16.0", "--capabilities", "telemetry.read,mqtt.read", "--output", str(heartbeat_path)]), patch("nodo_edge.cli.getpass.getpass", return_value=passphrase), contextlib.redirect_stdout(io.StringIO()):
                main()
            envelope = json.loads(heartbeat_path.read_text(encoding="utf-8"))
            self.assertEqual(identity["node_id"], envelope["node_id"])
            self.assertEqual(1, envelope["seq"])
            self.assertIn("signature", envelope)

    def test_cli_refuses_identity_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "identity.json"
            target.write_text("preserve", encoding="utf-8")
            with patch("sys.argv", ["nodo-edge", "cloud", "identity", "--output", str(target)]), patch("nodo_edge.cli.getpass.getpass") as getpass_prompt, contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(SystemExit):
                    main()
            getpass_prompt.assert_not_called()
            self.assertEqual("preserve", target.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
