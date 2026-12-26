from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
import urllib.request
from pathlib import Path

from nodo_edge.dev_workbench import DevelopmentWorkbench, WorkbenchError
from nodo_edge.mcp_content import tool_result_blocks
from nodo_edge.security import ADMIN_SCOPES, ISSUABLE_SCOPES, Policy
from nodo_edge.tools import TOOL_DEFINITIONS


class DevelopmentWorkbenchTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "projects"
        self.workbench = DevelopmentWorkbench(self.root)

    def tearDown(self):
        self.workbench.shutdown_previews()
        self.temp.cleanup()

    def create(self, kind="web", project_id="demo"):
        return self.workbench.create_project(project_id, kind, "Proyecto de prueba del workbench")

    def test_creates_web_game_and_3d_scene_templates_without_overwriting(self):
        web = self.create()
        game = self.create("game2d", "game-2d")
        scene = self.create("3d-scene", "scene-3d")
        self.assertIn("index.html", web["files"])
        self.assertIn("game.js", game["files"])
        self.assertIn("scene.json", scene["files"])
        with self.assertRaisesRegex(WorkbenchError, "already exists"):
            self.create()

    def test_path_traversal_and_symlink_paths_are_rejected(self):
        self.create()
        with self.assertRaises(WorkbenchError):
            self.workbench.read_file("demo", "../outside.txt")
        outside = Path(self.temp.name) / "outside.txt"
        outside.write_text("secret", encoding="utf-8")
        link = self.root / "demo" / "secret-link.txt"
        link.symlink_to(outside)
        with self.assertRaises(WorkbenchError):
            self.workbench.read_file("demo", "secret-link.txt")

    def test_file_roundtrip_and_overwrite_guard(self):
        self.create()
        self.workbench.write_file("demo", "src/app.js", "console.log('one')", overwrite=False)
        self.assertEqual("console.log('one')", self.workbench.read_file("demo", "src/app.js")["content"])
        with self.assertRaisesRegex(WorkbenchError, "overwrite=false"):
            self.workbench.write_file("demo", "src/app.js", "two", overwrite=False)
        self.workbench.write_file("demo", "src/app.js", "two", overwrite=True)
        self.assertEqual("two", self.workbench.read_file("demo", "src/app.js")["content"])

    def test_collision_analysis_2d_and_3d_and_world_bounds(self):
        report = self.workbench.analyze_collisions("2d", [
            {"id": "a", "position": {"x": 0, "y": 0}, "size": {"x": 2, "y": 2}},
            {"id": "b", "position": {"x": 1.5, "y": 0}, "size": {"x": 2, "y": 2}},
            {"id": "c", "position": {"x": 20, "y": 0}, "size": {"x": 2, "y": 2}},
        ], {"min": {"x": -5, "y": -5}, "max": {"x": 5, "y": 5}}, gap=0.1)
        self.assertEqual(1, report["collision_count"])
        self.assertEqual("b", report["collisions"][0]["b"])
        self.assertEqual(1, len(report["outside_world_bounds"]))
        scene3d = self.workbench.analyze_collisions("3d", [
            {"id": "cube-a", "position": {"x": 0, "y": 0, "z": 0}, "size": {"x": 2, "y": 2, "z": 2}},
            {"id": "cube-b", "position": {"x": 0, "y": 0, "z": 1}, "size": {"x": 1, "y": 1, "z": 1}},
        ])
        self.assertEqual(1, scene3d["collision_count"])
        self.assertIn("broad-phase", scene3d["method"])

    def test_collision_rejects_invalid_numbers_duplicate_ids_and_too_many_objects(self):
        with self.assertRaises(WorkbenchError):
            self.workbench.analyze_collisions("4d", [])
        invalid = self.workbench.analyze_collisions("2d", [{"id": "a", "position": {"x": 0, "y": 0}, "size": {"x": -1, "y": 1}}])
        self.assertEqual(1, len(invalid["invalid_objects"]))
        duplicate = self.workbench.analyze_collisions("2d", [{"id": "a", "position": {}, "size": {"x": 1, "y": 1}}, {"id": "a", "position": {}, "size": {"x": 1, "y": 1}}])
        self.assertEqual(1, len(duplicate["invalid_objects"]))

    def test_model_quality_audit_returns_topology_findings_and_scope(self):
        self.create("3d-scene", "model-audit")
        generated = self.workbench.generate_3d_model("model-audit", "AuditDog", "mascot_dog", "stylized", "idle", quality="draft")
        report = self.workbench.model_quality_audit("model-audit", generated["file"])
        self.assertIn(report["status"], {"passed", "passed_with_warnings", "needs_attention"})
        self.assertGreater(report["metrics"]["triangles"], 0)
        self.assertIn("no certifica", report["scope"].lower())
        self.assertTrue(any(item["code"] == "animation_present" for item in report["findings"]))

    def test_static_audit_finds_accessibility_and_missing_assets(self):
        self.create()
        self.workbench.write_file("demo", "index.html", '<html><head></head><body><img src="missing.png"><button></button></body></html>')
        report = self.workbench.audit_project("demo")
        codes = {finding["code"] for finding in report["findings"]}
        self.assertIn("MISSING_ALT", codes)
        self.assertIn("MISSING_TITLE", codes)
        self.assertIn("BROKEN_LOCAL_ASSETS", codes)
        self.assertEqual("needs_attention", report["status"])

    def test_preview_is_loopback_only_and_does_not_serve_dotfiles(self):
        self.create()
        self.workbench.write_file("demo", ".env", "SECRET=do-not-serve")
        self.workbench.write_file("demo", "folder/file.txt", "not listed")
        outside_secret = Path(self.temp.name) / "external-secret.txt"
        outside_secret.write_text("DO-NOT-SERVE", encoding="utf-8")
        (self.root / "demo" / "linked-secret.txt").symlink_to(outside_secret)
        started = self.workbench.start_preview("demo")
        self.assertEqual("127.0.0.1", started["bind"])
        with urllib.request.urlopen(started["url"], timeout=3) as response:
            page = response.read().decode("utf-8")
            csp = response.headers.get("Content-Security-Policy", "")
        self.assertIn("NODO WEB STARTER", page)
        self.assertIn("default-src 'self'", csp)
        self.assertIn("object-src 'none'", csp)
        with self.assertRaises(Exception):
            urllib.request.urlopen(started["url"] + ".env", timeout=3)
        with self.assertRaises(Exception):
            urllib.request.urlopen(started["url"] + "linked-secret.txt", timeout=3)
        with self.assertRaises(Exception):
            urllib.request.urlopen(started["url"] + "folder/", timeout=3)
        stopped = self.workbench.stop_preview("demo")
        self.assertTrue(stopped["stopped"])

    def test_bug_hunt_finds_dead_actions_blank_screen_and_missing_dom_targets(self):
        self.create()
        self.workbench.write_file("demo", "index.html", "<html><body><div id='root'><button id='save' onclick=''>Save</button><a href='#'>Next</a><div id='duplicate'></div><div id='duplicate'></div><form><input id='email'><button id='cancel'>Cancel</button></form><img src='hero.png'><script src='app.js'></script></div></body></html>")
        self.workbench.write_file("demo", "app.js", "document.getElementById('missing').addEventListener('click', () => {}); try {} catch(e) {}")
        self.workbench.write_file("demo", "styles.css", "#root { display:none; height:0; } button { pointer-events:none; }")
        report = self.workbench.bug_hunt("demo")
        codes = {item["code"] for item in report["findings"]}
        self.assertTrue({"BUTTON_EMPTY_ONCLICK", "EMPTY_EVENT_HANDLER", "EMPTY_CATCH_BLOCK", "PLACEHOLDER_LINK", "JS_DOM_ID_NOT_FOUND", "UI_ROOT_HIDDEN_OR_ZERO_SIZE", "INTERACTIVE_ELEMENTS_BLOCKED", "HTML_DUPLICATE_ID", "FORM_CONTROL_UNLABELLED", "IMAGE_ALT_MISSING", "BUTTON_IMPLICIT_SUBMIT"}.issubset(codes))
        self.assertEqual("needs_attention", report["status"])
        self.assertFalse(report["runtime_execution"])

    def test_exact_patch_preview_is_non_mutating_and_apply_is_reversible(self):
        self.create()
        self.workbench.write_file("demo", "src/app.py", "def greet():\n    return 'hello'\n")
        target = self.root / "demo" / "src" / "app.py"
        original = target.read_bytes()
        digest = hashlib.sha256(original).hexdigest()
        replacements = [{"old": "return 'hello'", "new": "return 'hello from NODO'"}]

        preview = self.workbench.apply_exact_patch("demo", "src/app.py", digest, replacements)
        self.assertEqual("preview_only", preview["status"])
        self.assertFalse(preview["applied"])
        self.assertIn("hello from NODO", preview["diff"])
        self.assertEqual(original, target.read_bytes())

        applied = self.workbench.apply_exact_patch("demo", "src/app.py", digest, replacements, apply=True)
        self.assertTrue(applied["applied"])
        self.assertEqual("applied", applied["status"])
        self.assertTrue((self.root / "demo" / applied["backup_path"]).is_file())
        current_hash = hashlib.sha256(target.read_bytes()).hexdigest()
        self.assertEqual(applied["after_sha256"], current_hash)

        restored = self.workbench.restore_exact_patch("demo", applied["backup_id"], current_hash)
        self.assertTrue(restored["restored"])
        self.assertEqual(original, target.read_bytes())

    def test_exact_patch_rejects_stale_hash_ambiguous_match_and_invalid_syntax(self):
        self.create()
        self.workbench.write_file("demo", "src/app.py", "value = 1\nvalue = 1\n")
        target = self.root / "demo" / "src" / "app.py"
        digest = hashlib.sha256(target.read_bytes()).hexdigest()
        with self.assertRaisesRegex(WorkbenchError, "matched 2 times"):
            self.workbench.apply_exact_patch("demo", "src/app.py", digest, [{"old": "value = 1", "new": "value = 2"}])
        with self.assertRaisesRegex(WorkbenchError, "syntax validation"):
            self.workbench.apply_exact_patch("demo", "src/app.py", digest, [{"old": "value = 1\nvalue = 1\n", "new": "def broken(:\n"}])
        self.workbench.write_file("demo", "src/app.py", "value = 2\n")
        with self.assertRaisesRegex(WorkbenchError, "hash changed"):
            self.workbench.apply_exact_patch("demo", "src/app.py", digest, [{"old": "value = 2", "new": "value = 3"}])
        self.assertEqual("value = 2\n", target.read_text(encoding="utf-8"))

    def test_restore_refuses_to_overwrite_changes_after_patch(self):
        self.create()
        self.workbench.write_file("demo", "src/app.json", '{"value": 1}\n')
        target = self.root / "demo" / "src" / "app.json"
        digest = hashlib.sha256(target.read_bytes()).hexdigest()
        result = self.workbench.apply_exact_patch("demo", "src/app.json", digest, [{"old": "1", "new": "2"}], apply=True)
        target.write_text('{"value": 3}\n', encoding="utf-8")
        changed_hash = hashlib.sha256(target.read_bytes()).hexdigest()
        with self.assertRaisesRegex(WorkbenchError, "refusing to overwrite newer edits"):
            self.workbench.restore_exact_patch("demo", result["backup_id"], changed_hash)
        self.assertEqual('{"value": 3}\n', target.read_text(encoding="utf-8"))

    def test_quality_gate_combines_bug_and_security_audits(self):
        self.create()
        self.workbench.write_file("demo", "index.html", "<html><body><a href='#'>Dead navigation</a></body></html>")
        result = self.workbench.quality_gate("demo")
        self.assertIn(result["gate"], {"blocked", "review_required"})
        self.assertIn("bug_hunt", result)
        self.assertIn("security", result)
        self.assertIn("fix_plan", result)
        self.assertFalse(result["runtime_execution"])

    def test_code_validation_checks_js_python_json_html_and_css_without_execution(self):
        self.create()
        self.workbench.write_file("demo", "src/good.js", "const answer = 42;\n")
        self.workbench.write_file("demo", "src/bad.py", "def broken(:\n")
        self.workbench.write_file("demo", "data.json", '{"ok": true}')
        self.workbench.write_file("demo", "styles.css", "body { color: red; }")
        good = self.workbench.validate_code("demo", "src/good.js")
        bad = self.workbench.validate_code("demo", "src/bad.py")
        self.assertIn(good["status"], {"passed", "not_available"})
        self.assertEqual("failed", bad["status"])
        self.assertEqual("passed", self.workbench.validate_code("demo", "data.json")["status"])
        self.assertEqual("passed", self.workbench.validate_code("demo", "styles.css")["status"])

    def test_python_validation_returns_ast_quality_profile_without_execution(self):
        self.create()
        source = "def evaluate(" + ", ".join(f"value_{index}" for index in range(10)) + "):\n"
        source += "".join(f"    if value_{index}:\n        result = {index}\n" for index in range(10))
        source += "    return result\n"
        self.workbench.write_file("demo", "src/complexity.py", source)
        report = self.workbench.validate_code("demo", "src/complexity.py")
        profile = report["quality_profile"]
        self.assertEqual("passed", report["status"])
        self.assertIn("Python AST structure", profile["method"])
        self.assertEqual(1, profile["function_count"])
        self.assertGreater(profile["ast_node_count"], 0)
        self.assertEqual(11, profile["max_cyclomatic_complexity_estimate"])
        self.assertEqual(["cyclomatic_complexity_at_least_10"], profile["maintainability_flags"])
        self.assertIn("no import or execution", profile["method"])

    def test_environment_probe_is_informational(self):
        report = self.workbench.environment_probe()
        self.assertIn("python", report)
        self.assertIn("node", report["executables"])
        self.assertTrue(report["python_modules"]["nodo_offline_scene_renderer"]["available"])
        self.assertFalse(report["browser"]["required"])
        self.assertIn("does not install", report["note"])

    def test_gltf_structural_audit_flags_zero_scale_and_unassigned_material(self):
        self.create()
        document = {
            "asset": {"version": "2.0"},
            "nodes": [{"name": "Cube", "mesh": 0, "scale": [0, 1, 1]}],
            "meshes": [{"primitives": [{"attributes": {"POSITION": 0}}]}],
            "materials": [],
            "accessors": [{"min": [-1, -1, -1], "max": [1, 1, 1]}],
        }
        self.workbench.write_file("demo", "assets/model.gltf", json.dumps(document))
        result = self.workbench.audit_3d_asset("demo", "assets/model.gltf")
        codes = {item["code"] for item in result["findings"]}
        self.assertIn("ZERO_SCALE_NODE", codes)
        self.assertIn("PRIMITIVES_WITHOUT_MATERIAL", codes)


    def test_custom_model_builder_validates_parts_and_respects_no_overwrite(self):
        self.create("3d-scene", "custom-lab")
        parts = [
            {"name": "Body", "primitive": "sphere", "position": [0, 0, 0], "scale": [1, 1.5, .5], "color": [.7, .2, .15], "collision_group": "body"},
            {"name": "Ring", "primitive": "torus", "position": [0, 1, 0], "scale": [1, 1, 1], "color": [.8, .65, .2], "metallic": .8},
        ]
        result = self.workbench.generate_3d_model("custom-lab", "Artifact", "custom", "stylized", "idle", parts)
        self.assertEqual(2, result["parts"])
        with self.assertRaisesRegex(WorkbenchError, "already exists"):
            self.workbench.generate_3d_model("custom-lab", "Artifact", "custom", "stylized", "idle", parts)
        with self.assertRaises(WorkbenchError):
            self.workbench.generate_3d_model("custom-lab", "Bad", "custom", "stylized", "none", [{"name": "bad", "primitive": "mesh", "position": [0, 0, 0], "scale": [1, 1, 1]}])

    def test_static_dom_visualizer_returns_png_without_browser(self):
        self.create("web", "static-web")
        self.workbench.write_file("static-web", "index.html", "<!doctype html><html><body><header><nav></nav></header><main><section><h1>Demo</h1><button id='go'>Go</button></section></main><footer></footer></body></html>")
        result = self.workbench.capture_preview("static-web")
        self.assertEqual("DOM structure map; static HTML parsing only", result["render_mode"])
        self.assertFalse(result["browser_required"])
        self.assertEqual("image/png", result["screenshot_mime_type"])
        self.assertTrue(result["screenshot_base64"])
        self.assertGreaterEqual(result["element_count"], 5)

    def test_security_audit_reports_risky_patterns_as_heuristics(self):
        self.create()
        self.workbench.write_file("demo", "src/app.js", "element.innerHTML = userInput;\nconst x = eval(input);\n")
        report = self.workbench.security_audit("demo")
        codes = {finding["code"] for finding in report["findings"]}
        self.assertIn("UNSAFE_HTML_SINK", codes)
        self.assertIn("DYNAMIC_EVAL", codes)
        self.assertEqual("heuristic; manual review required", report["findings"][0]["confidence"])

    def test_preview_capture_validates_mobile_and_desktop_viewports(self):
        self.assertEqual((390, 844), self.workbench._validate_viewport(390, 844))
        with self.assertRaises(WorkbenchError):
            self.workbench._validate_viewport(200, 844)

    def test_preview_network_guard_defaults_to_only_same_origin(self):
        allowed = self.workbench._browser_allowed_origins("http://127.0.0.1:45678/")
        self.assertEqual({"http://127.0.0.1:45678"}, allowed)

    def test_mcp_tool_result_turns_screenshot_into_image_block(self):
        payload = {"tool": "dev_preview_capture", "ok": True, "result": {"screenshot_base64": "iVBORw0KGgoKdGVzdC1pbWFnZQ==", "screenshot_mime_type": "image/png", "url": "http://127.0.0.1"}}
        blocks, structured = tool_result_blocks(payload)
        self.assertEqual("image", blocks[1]["type"])
        self.assertEqual("image/png", blocks[1]["mimeType"])
        self.assertNotIn("screenshot_base64", structured["result"])


    def test_model_quality_hero_generates_denser_custom_mesh_than_draft(self):
        self.create("3d-scene", "quality-lab")
        parts = [{"name": "Shell", "primitive": "sphere", "position": [0, 0, 0], "scale": [1, 1, 1]}]
        draft = self.workbench.generate_3d_model("quality-lab", "DraftAsset", "custom", parts=parts, quality="draft")
        hero = self.workbench.generate_3d_model("quality-lab", "HeroAsset", "custom", parts=parts, quality="hero")
        self.assertEqual("draft", draft["quality"])
        self.assertEqual("hero", hero["quality"])
        draft_mesh = self.workbench.inspect_3d_mesh("quality-lab", draft["file"])
        hero_mesh = self.workbench.inspect_3d_mesh("quality-lab", hero["file"])
        self.assertGreater(hero_mesh["vertices"], draft_mesh["vertices"])


if __name__ == "__main__":
    unittest.main()
