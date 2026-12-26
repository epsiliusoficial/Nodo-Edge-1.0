from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from nodo_edge.agent_swarm import AgentSwarmError, AgentSwarmService
from nodo_edge.office_viewcode import OfficeViewcodeError, ViewcodeService


class IsolatedViewcodeValidationV084Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.viewcode = ViewcodeService(self.root / "viewcode.db", retention=500)

    def test_valid_python_change_is_checked_in_temporary_workspace_without_execution(self) -> None:
        proposal = self.viewcode.propose_change(
            "owner-a", action="improve", file_path="src/module.py", summary="Validate argument",
            before="def run():\n    return True\n",
            after="def run(value):\n    if not value:\n        raise ValueError('required')\n    return True\n",
        )
        result = self.viewcode.validate_in_isolated_workspace("owner-a", proposal["event_id"])
        self.assertEqual("passed", result["status"])
        self.assertTrue(result["isolated_workspace"])
        self.assertFalse(result["code_executed"])
        self.assertFalse(result["project_files_modified"])
        self.assertIn("python_syntax", {item["name"] for item in result["checks"]})
        self.assertTrue(self.viewcode.verify_chain("owner-a")["valid"])
        self.assertFalse((self.root / "src" / "module.py").exists())

    def test_invalid_python_is_reported_without_running_it(self) -> None:
        proposal = self.viewcode.propose_change(
            "owner-a", action="fix", file_path="src/broken.py", summary="Broken syntax",
            before="VALUE = 1\n", after="def broken(:\n    pass\n",
        )
        result = self.viewcode.validate_in_isolated_workspace("owner-a", proposal["event_id"])
        self.assertEqual("failed", result["status"])
        self.assertTrue(any(item["status"] == "failed" and item["name"] == "py_syntax" for item in result["checks"]))
        self.assertFalse(result["code_executed"])

    def test_json_change_is_parsed_and_never_written_to_original_project(self) -> None:
        proposal = self.viewcode.propose_change(
            "owner-a", action="add", file_path="config/settings.json", summary="Add setting",
            before="{}\n", after='{"enabled": true, "limit": 5}\n',
        )
        result = self.viewcode.validate_in_isolated_workspace("owner-a", proposal["event_id"])
        self.assertEqual("passed", result["status"])
        self.assertTrue(any(item["name"] == "json_syntax" and item["status"] == "passed" for item in result["checks"]))
        self.assertFalse((self.root / "config" / "settings.json").exists())

    def test_validation_is_principal_scoped(self) -> None:
        proposal = self.viewcode.propose_change("owner-a", action="add", file_path="src/new.py", summary="Add file", before="", after="VALUE = 1\n")
        with self.assertRaisesRegex(OfficeViewcodeError, "not found"):
            self.viewcode.validate_in_isolated_workspace("owner-b", proposal["event_id"])

    def test_rejected_change_cannot_enter_validation(self) -> None:
        proposal = self.viewcode.propose_change("owner-a", action="fix", file_path="src/a.py", summary="Change", before="x=1", after="x=2")
        self.viewcode.decide("owner-a", proposal["event_id"], "rejected", "Not approved")
        with self.assertRaisesRegex(OfficeViewcodeError, "rejected"):
            self.viewcode.validate_in_isolated_workspace("owner-a", proposal["event_id"])


if __name__ == "__main__":
    unittest.main()
