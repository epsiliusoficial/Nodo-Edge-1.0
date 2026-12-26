from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from nodo_edge.agent_swarm import AgentSwarmError, AgentSwarmService
from nodo_edge.office_viewcode import OfficeService, OfficeViewcodeError, ViewcodeService


class ApprovedViewcodePatchV083Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.viewcode = ViewcodeService(Path(self.temp.name) / "viewcode.db")

    def test_patch_export_requires_approval_and_never_applies_files(self) -> None:
        proposal = self.viewcode.propose_change("owner-a", action="improve", file_path="src/app.py",
            summary="Add input validation", before="def run():\n    return True\n",
            after="def run(value):\n    if not value:\n        raise ValueError()\n    return True\n")
        with self.assertRaisesRegex(OfficeViewcodeError, "approved"):
            self.viewcode.export_approved_patch("owner-a", proposal["event_id"])
        self.viewcode.decide("owner-a", proposal["event_id"], "approved", "Reviewed the change")
        exported = self.viewcode.export_approved_patch("owner-a", proposal["event_id"])
        self.assertIn("--- a/src/app.py", exported["patch"])
        self.assertIn("+++ b/src/app.py", exported["patch"])
        self.assertIn("raise ValueError", exported["patch"])
        self.assertEqual(64, len(exported["patch_sha256"]))
        self.assertFalse(exported["applied"])

    def test_patch_export_is_principal_scoped(self) -> None:
        proposal = self.viewcode.propose_change("owner-a", action="add", file_path="src/new.py",
            summary="Add file", before="", after="VALUE = 1\n")
        self.viewcode.decide("owner-a", proposal["event_id"], "approved")
        with self.assertRaisesRegex(OfficeViewcodeError, "not found"):
            self.viewcode.export_approved_patch("owner-b", proposal["event_id"])


if __name__ == "__main__":
    unittest.main()
