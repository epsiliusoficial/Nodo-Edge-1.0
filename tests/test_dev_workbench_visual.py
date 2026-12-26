from __future__ import annotations

import base64
import tempfile
import unittest
from pathlib import Path

from nodo_edge.dev_workbench import DevelopmentWorkbench


class WorkbenchOfflineSceneTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "projects"
        self.workbench = DevelopmentWorkbench(self.root)
        self.workbench.create_project("offline-3d", "3d-scene")

    def tearDown(self):
        self.workbench.shutdown_previews()
        self.temp.cleanup()

    def test_asset_inspector_reports_mesh_topology(self):
        model = self.workbench.generate_3d_model("offline-3d", "TestCreature", "fantasy_creature", "stylized", "fly")
        inspection = self.workbench.inspect_3d_mesh("offline-3d", model["file"])
        self.assertGreater(inspection["vertices"], 0)
        self.assertGreater(inspection["triangles"], 0)
        self.assertEqual("passed", inspection["status"])

