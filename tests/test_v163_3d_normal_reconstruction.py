from __future__ import annotations

import json
import struct
import tempfile
import unittest
from pathlib import Path

from nodo_edge.dev_workbench import DevelopmentWorkbench
from nodo_edge.scene_studio import _read_glb


def _write_glb(path: Path, document: dict, binary: bytes) -> None:
    json_chunk = json.dumps(document, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    json_chunk += b" " * ((4 - len(json_chunk) % 4) % 4)
    binary += b"\x00" * ((4 - len(binary) % 4) % 4)
    total = 12 + 8 + len(json_chunk) + 8 + len(binary)
    data = bytearray(struct.pack("<III", 0x46546C67, 2, total))
    data.extend(struct.pack("<II", len(json_chunk), 0x4E4F534A))
    data.extend(json_chunk)
    data.extend(struct.pack("<II", len(binary), 0x004E4942))
    data.extend(binary)
    path.write_bytes(data)


class NormalReconstructionV163Tests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.projects = Path(self.temp.name) / "projects"
        self.workbench = DevelopmentWorkbench(self.projects)
        self.workbench.create_project("normal-test", "3d-scene", "Normal reconstruction test")

    def tearDown(self):
        self.workbench.shutdown_previews()
        self.temp.cleanup()

    def test_generated_glb_declares_normals_for_all_position_vertices(self):
        generated = self.workbench.generate_3d_model("normal-test", "CompleteNormals", "robot", quality="draft")
        inspected = self.workbench.inspect_3d_mesh("normal-test", generated["file"])
        self.assertEqual(100.0, inspected["normal_accessor_coverage_pct"])
        self.assertEqual(0, inspected["missing_normal_primitives"])
        self.assertEqual(0, inspected["invalid_normal_vectors"])
        self.assertEqual(0, inspected["zero_normal_vectors"])


if __name__ == "__main__":
    unittest.main()
