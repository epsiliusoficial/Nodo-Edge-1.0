from __future__ import annotations

import ast
import tomllib
import unittest
from pathlib import Path
from release_files import api_source, app_script

ROOT = Path(__file__).resolve().parents[1]


class MobileBootstrapV114Tests(unittest.TestCase):
    def test_bootstrap_parses_with_python_37_grammar(self):
        source = (ROOT / "nodo_bootstrap.py").read_text(encoding="utf-8")
        ast.parse(source, feature_version=(3, 7))
        self.assertIn("MINIMUM = (3, 11)", source)
        self.assertIn("PREFERRED = ((3, 14), (3, 13), (3, 12), (3, 11))", source)
        self.assertIn(".venv-nodo311", source)

    def test_old_python_is_only_a_launcher_not_the_runtime(self):
        project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(">=3.11", project["project"]["requires-python"])
        source = (ROOT / "nodo_bootstrap.py").read_text(encoding="utf-8")
        self.assertIn("does NOT make the NODO application itself compatible", source)
        self.assertNotIn("rmtree", source)

    def test_windows_launcher_uses_bootstrap_and_preserves_existing_envs(self):
        launcher = (ROOT / "run_windows.bat").read_text(encoding="utf-8")
        self.assertIn("py nodo_bootstrap.py", launcher)
        self.assertIn("python nodo_bootstrap.py", launcher)
        self.assertIn("Python 3.7+", launcher)

    def test_mobile_launcher_is_explicit_and_warns_against_public_exposure(self):
        launcher = (ROOT / "run_mobile.bat").read_text(encoding="utf-8")
        self.assertIn("choice /C SN", launcher)
        self.assertIn("--host 0.0.0.0", launcher)
        self.assertIn("ni configures reenvio de puertos hacia Internet", launcher)
        self.assertTrue((ROOT / "run_mobile.sh").is_file())

    def test_mobile_dashboard_and_json_paste_controls_are_present(self):
        html = (ROOT / "src/nodo_edge/static/index.html").read_text(encoding="utf-8")
        css = (ROOT / "src/nodo_edge/static/mobile-relay.css").read_text(encoding="utf-8")
        js = app_script(ROOT / "src/nodo_edge/static")
        for element_id in ("webFreeRelayPlatform", "webFreeRelayAccess", "webFreeRelayPasteJson", "webFreeRelayPasteImportBtn"):
            self.assertIn(f'id="{element_id}"', html)
        self.assertIn("@media(max-width:760px)", css)
        self.assertIn("importWebFreeRelayText", js)
        self.assertIn("claude.ai/new", js)
        self.assertIn("gemini.google.com/app", js)
        self.assertIn('id="webFreeRelayCopyCatalogBtn"', html)
        self.assertIn('id="webFreeRelayCopyPackageBtn"', html)
        self.assertIn('id="webFreeRelayCopyFallback"', html)
        self.assertIn("Copiar paquete completo", html)
        self.assertIn("clipboard_unavailable", js)

    def test_installable_mobile_shell_does_not_cache_api_or_auth_responses(self):
        static = ROOT / "src/nodo_edge/static"
        manifest = (static / "app.webmanifest").read_text(encoding="utf-8")
        worker = (static / "sw.js").read_text(encoding="utf-8")
        html = (static / "index.html").read_text(encoding="utf-8")
        api = api_source(ROOT)
        self.assertIn('"display": "standalone"', manifest)
        self.assertIn('"sizes": "192x192"', manifest)
        self.assertIn('"sizes": "512x512"', manifest)
        self.assertIn('link rel="manifest"', html)
        self.assertIn("/api/", worker)
        self.assertIn("/auth/", worker)
        self.assertIn('headers={"Service-Worker-Allowed": "/", "Cache-Control": "no-cache"}', api)
        self.assertTrue((static / "app-icon-180.png").is_file())
        self.assertTrue((static / "app-icon-192.png").is_file())
        self.assertTrue((static / "app-icon-512.png").is_file())


if __name__ == "__main__":
    unittest.main()
