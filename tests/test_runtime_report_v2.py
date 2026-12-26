from __future__ import annotations

import unittest

from nodo_edge.dev_workbench import DevelopmentWorkbench, WorkbenchError


class RuntimeReportV2Tests(unittest.TestCase):
    def report(self, **overrides):
        payload = {
            "schema": "nodo.runtime-probe.v1",
            "url": "http://localhost:8000/",
            "title": "Demo",
            "errors": [{"kind": "window.error", "message": "boom", "file": "app.js"}],
            "failedResources": [{"url": "/missing.js", "status": 404}],
            "brokenImages": [],
            "interactions": [{"id": "save", "noObservableChange": True, "disabled": False}],
            "buttons": [{"id": "icon", "text": "", "disabled": False, "visible": True,
                         "pointerEvents": "auto", "rect": {"width": 0, "height": 0}}],
            "roots": [], "canvases": [], "blackScreen": {"possibleBlank": False},
            "canvasProblems": [], "canvasEvents": [], "placeholderLinks": [],
            "layoutIssues": [{"kind": "control_outside_viewport", "id": "menu"}],
            "duplicateIds": [{"id": "root"}],
            "unlabeledInputs": [{"tag": "INPUT", "id": "email"}],
            "capturedAt": "2026-11-25T00:00:00Z",
        }
        payload.update(overrides)
        return payload

    def test_probe_contains_layout_and_accessibility_inventory(self):
        script = DevelopmentWorkbench.runtime_probe_script()["script"]
        self.assertIn("control_outside_viewport", script)
        self.assertIn("duplicateIds", script)
        self.assertIn("unlabeledInputs", script)


if __name__ == "__main__":
    unittest.main()
