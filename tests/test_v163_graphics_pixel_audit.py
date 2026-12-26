from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from nodo_edge.dev_workbench import DevelopmentWorkbench, WorkbenchError
from nodo_edge.graphics_lab import write_png_rgba


class SpritePixelAuditV163Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.workbench = DevelopmentWorkbench(self.root / "projects")
        self.workbench.create_project("sprite-audit", "2d-art", "Sprite pixel audit test")
        self.project = self.root / "projects" / "sprite-audit"

    def tearDown(self):
        self.workbench.shutdown_previews()
        self.tmp.cleanup()

    def _make_fixture(self, empty_declared_frame: bool = False):
        folder = self.project / "assets" / "2d" / "fixture"
        folder.mkdir(parents=True, exist_ok=True)
        width, height, frame = 16, 8, 8
        pixels = bytearray(width * height * 4)
        if not empty_declared_frame:
            for y in range(1, 7):
                for x in range(1, 7):
                    offset = (y * width + x) * 4
                    pixels[offset:offset + 4] = bytes((220, 90, 45, 255))
        write_png_rgba(folder / "sheet.png", width, height, pixels)
        manifest = {
            "schema": "nodo.graphics.2d-sprite-animation.v1",
            "frame_size": [frame, frame],
            "sheet_size": [width, height],
            "columns": 2,
            "rows": 1,
            "animations": {"idle": {"frames": 1, "loop": True, "fps": 6}},
            "frames": [{"clip": "idle", "frame": 0, "x": 0, "y": 0, "width": frame, "height": frame,
                        "duration_ms": 160, "pivot": [4, 7], "hitbox": {"x": 1, "y": 1, "width": 6, "height": 6}}],
            "files": {"spritesheet": "assets/2d/fixture/sheet.png", "normal_map": None},
        }
        (folder / "sprite_animation.json").write_text(json.dumps(manifest), encoding="utf-8")
        return folder

    def test_audit_inspects_pixels_and_does_not_treat_unused_atlas_cells_as_empty_frames(self):
        self._make_fixture()
        report = self.workbench.production_2d_sprite_audit(
            "sprite-audit", "assets/2d/fixture/sheet.png", 8, 8,
            expected_frames=2, manifest_path="assets/2d/fixture/sprite_animation.json",
        )
        self.assertEqual("nodo.sprite-sheet-audit.v2", report["schema"])
        self.assertTrue(report["pixel_analysis"]["supported"])
        self.assertEqual(2, report["frame_count"])
        self.assertEqual(1, report["declared_animation_frames"])
        self.assertEqual(1, report["unused_grid_cells"])
        self.assertFalse(any(item["code"] == "empty_declared_frames" for item in report["findings"]))
        self.assertEqual([1, 1, 6, 6], report["pixel_analysis"]["frames"][0]["bbox"])
        self.assertEqual(0, report["pixel_analysis"]["frames"][1]["opaque_pixels"])
        self.assertEqual("legacy_manifest_without_metrics", report["frame_geometry"]["status"])
        self.assertEqual(1, report["frame_geometry"]["missing_metrics"])

    def test_audit_fails_when_a_manifest_declared_animation_frame_is_fully_transparent(self):
        self._make_fixture(empty_declared_frame=True)
        report = self.workbench.production_2d_sprite_audit(
            "sprite-audit", "assets/2d/fixture/sheet.png", 8, 8,
            expected_frames=2, manifest_path="assets/2d/fixture/sprite_animation.json",
        )
        self.assertEqual("needs_attention", report["status"])
        finding = next(item for item in report["findings"] if item["code"] == "empty_declared_frames")
        self.assertEqual([0], finding["frame_indices"])

    def test_audit_rejects_corrupted_png_chunk_crc(self):
        folder = self._make_fixture()
        path = folder / "sheet.png"
        data = bytearray(path.read_bytes())
        data[-5] ^= 0x01
        path.write_bytes(data)
        with self.assertRaises(WorkbenchError):
            self.workbench.production_2d_sprite_audit("sprite-audit", "assets/2d/fixture/sheet.png", 8, 8)

if __name__ == "__main__":
    unittest.main()
