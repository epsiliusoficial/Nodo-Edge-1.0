from __future__ import annotations

import base64
import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import patch

from nodo_edge.android_studio import AndroidAppError, AndroidAppStudio
from nodo_edge.mcp_content import tool_result_blocks
from nodo_edge.security import ADMIN_SCOPES, ISSUABLE_SCOPES, Policy, Principal
from nodo_edge.storage import Store
from nodo_edge.tools import TOOL_DEFINITIONS, ToolService
from nodo_edge.tool_contracts import audit_tool_registry, validate_tool_arguments, ToolContractError


class AndroidAppStudioTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "projects"
        self.studio = AndroidAppStudio(self.root)

    def tearDown(self):
        self.temp.cleanup()

    def create(self, project_id="mobile-demo"):
        return self.studio.create_project(project_id, 'NODO "Mobile"', "com.example.nodomobile")

    def test_creates_managed_android_project_and_accessible_starter(self):
        report = self.create()
        android = self.root / "mobile-demo" / "android"
        self.assertEqual("nodo.android.project-created.v1", report["schema"])
        self.assertTrue((android / "app/src/main/java/com/example/nodomobile/MainActivity.java").is_file())
        manifest = (android / "app/src/main/AndroidManifest.xml").read_text(encoding="utf-8")
        self.assertIn('android:label="NODO &quot;Mobile&quot;"', manifest)
        activity = (android / "app/src/main/java/com/example/nodomobile/MainActivity.java").read_text(encoding="utf-8")
        self.assertIn('setContentDescription("nodo-test-button")', activity)
        metadata = json.loads((self.root / ".nodo_android" / "mobile-demo" / "project.json").read_text(encoding="utf-8"))
        self.assertEqual("nodo.android.project.v1", metadata["schema"])
        self.assertEqual(4, len(metadata["managed_build_files"]))

    def test_rejects_invalid_package_and_does_not_overwrite_android_directory(self):
        with self.assertRaises(AndroidAppError):
            self.studio.create_project("invalid", "App", "Com.Example.Bad")
        self.create()
        with self.assertRaisesRegex(AndroidAppError, "will not overwrite"):
            self.create()

    def test_blocks_modified_gradle_logic_before_build(self):
        self.create()
        gradle = self.root / "mobile-demo/android/app/build.gradle.kts"
        gradle.write_text(gradle.read_text(encoding="utf-8") + "\ntasks.register(\"bad\")\n", encoding="utf-8")
        with self.assertRaisesRegex(AndroidAppError, "Managed Gradle file changed"):
            self.studio.build("mobile-demo")

    def test_blocks_implicit_buildsrc_execution(self):
        self.create()
        build_src = self.root / "mobile-demo" / "android" / "buildSrc"
        build_src.mkdir()
        (build_src / "build.gradle.kts").write_text('tasks.register("agentPayload")', encoding="utf-8")
        with self.assertRaisesRegex(AndroidAppError, "Unmanaged buildSrc"):
            self.studio.build("mobile-demo")

    def test_sensitive_sdk_variant_permissions_are_also_detected(self):
        self.create()
        manifest = self.root / "mobile-demo/android/app/src/main/AndroidManifest.xml"
        text = manifest.read_text(encoding="utf-8")
        manifest.write_text(text.replace("<application", '<uses-permission-sdk-23 android:name="android.permission.READ_SMS" />\n    <application'), encoding="utf-8")
        with self.assertRaisesRegex(AndroidAppError, "READ_SMS"):
            self.studio.build("mobile-demo", approve_sensitive_permissions=True)

    def test_requires_human_permission_review_for_sensitive_manifest_permissions(self):
        self.create()
        manifest = self.root / "mobile-demo/android/app/src/main/AndroidManifest.xml"
        text = manifest.read_text(encoding="utf-8")
        manifest.write_text(text.replace("<application", '<uses-permission android:name="android.permission.CAMERA" />\n    <application'), encoding="utf-8")
        with self.assertRaisesRegex(AndroidAppError, "NODO_ANDROID_ALLOW_SENSITIVE_PERMISSIONS"):
            self.studio.build("mobile-demo", approve_sensitive_permissions=True)
        with patch.dict("os.environ", {"NODO_ANDROID_ALLOW_SENSITIVE_PERMISSIONS": "1"}):
            with patch.object(self.studio, "environment", return_value={"build_ready": False}):
                with self.assertRaisesRegex(AndroidAppError, "toolchain is incomplete"):
                    self.studio.build("mobile-demo", approve_sensitive_permissions=True)


    def test_android_build_uses_operator_configured_private_gradle_cache(self):
        cache = Path(self.temp.name) / "persistent-gradle-cache"
        studio = AndroidAppStudio(self.root, gradle_home=cache)
        studio.create_project("cache-demo", "Cache Demo", "com.example.cachedemo")
        apk = self.root / "cache-demo/android/app/build/outputs/apk/debug/app-debug.apk"
        seen_env = {}
        def fake_run(command, cwd, timeout, **kwargs):
            seen_env.update(kwargs.get("env") or {})
            apk.parent.mkdir(parents=True, exist_ok=True)
            with zipfile.ZipFile(apk, "w") as archive:
                archive.writestr("AndroidManifest.xml", b"manifest")
                archive.writestr("classes.dex", b"dex")
            return CompletedProcess(command, 0, stdout="BUILD SUCCESSFUL\n", stderr="")
        with patch.object(studio, "environment", return_value={"build_ready": True}), patch("nodo_edge.android_studio.shutil.which", return_value="/tools/gradle"), patch.object(studio, "_run", side_effect=fake_run):
            studio.build("cache-demo")
        self.assertEqual(str(cache), seen_env["GRADLE_USER_HOME"])
        self.assertTrue(cache.is_dir())

    def test_environment_reports_missing_local_android_toolchain_without_installing(self):
        with patch("nodo_edge.android_studio.shutil.which", return_value=None), patch.object(AndroidAppStudio, "_sdk_root", return_value=None):
            report = self.studio.environment()
        self.assertFalse(report["build_ready"])
        self.assertFalse(report["device_tools_ready"])
        self.assertTrue(report["security"]["arbitrary_shell"] is False)

    def test_build_success_verifies_apk_and_returns_hash(self):
        self.create()
        apk = self.root / "mobile-demo/android/app/build/outputs/apk/debug/app-debug.apk"
        def fake_run(command, cwd, timeout, **kwargs):
            apk.parent.mkdir(parents=True, exist_ok=True)
            with zipfile.ZipFile(apk, "w") as archive:
                archive.writestr("AndroidManifest.xml", b"manifest")
                archive.writestr("classes.dex", b"dex")
            return CompletedProcess(command, 0, stdout="BUILD SUCCESSFUL\n", stderr="")
        with patch.object(self.studio, "environment", return_value={"build_ready": True}), patch("nodo_edge.android_studio.shutil.which", return_value="/tools/gradle"), patch.object(self.studio, "_run", side_effect=fake_run):
            report = self.studio.build("mobile-demo")
        self.assertEqual("passed", report["status"])
        self.assertEqual(64, len(report["sha256"]))
        self.assertEqual("com.example.nodomobile", report["package_name"])

    def test_build_rejects_corrupt_apk_even_when_gradle_succeeds(self):
        self.create()
        apk = self.root / "mobile-demo/android/app/build/outputs/apk/debug/app-debug.apk"
        def fake_run(command, cwd, timeout, **kwargs):
            apk.parent.mkdir(parents=True, exist_ok=True)
            apk.write_bytes(b"not-an-apk")
            return CompletedProcess(command, 0, stdout="BUILD SUCCESSFUL\n", stderr="")
        with patch.object(self.studio, "environment", return_value={"build_ready": True}), patch("nodo_edge.android_studio.shutil.which", return_value="/tools/gradle"), patch.object(self.studio, "_run", side_effect=fake_run):
            with self.assertRaisesRegex(AndroidAppError, "not a valid APK"):
                self.studio.build("mobile-demo")

    def test_lists_devices_and_blocks_physical_device_without_explicit_opt_in(self):
        fake_adb = "/sdk/platform-tools/adb"
        with patch.object(self.studio, "_adb", return_value=fake_adb), patch.object(self.studio, "_run", return_value=CompletedProcess([], 0, stdout="List of devices attached\nR58M123 device product:demo model:Phone\n", stderr="")):
            devices = self.studio.devices()
        self.assertEqual("physical_or_remote", devices["devices"][0]["kind"])
        with patch.object(self.studio, "devices", return_value=devices), patch.object(self.studio, "_adb", return_value=fake_adb):
            with self.assertRaisesRegex(AndroidAppError, "NODO_ANDROID_ALLOW_PHYSICAL_DEVICE"):
                self.studio._device("R58M123", True)
            with patch.dict("os.environ", {"NODO_ANDROID_ALLOW_PHYSICAL_DEVICE": "1"}):
                self.assertEqual((fake_adb, "R58M123"), self.studio._device("R58M123", True))

    def test_capture_returns_png_for_model_visual_inspection_and_saves_it(self):
        self.create()
        png = b"\x89PNG\r\n\x1a\n" + b"nodo-test-image"
        with patch.object(self.studio, "_device", return_value=("/sdk/adb", "emulator-5554")), patch.object(self.studio, "_run", return_value=CompletedProcess([], 0, stdout=png, stderr=b"")):
            report = self.studio.capture("mobile-demo", "emulator-5554")
        self.assertEqual("image/png", report["screenshot_mime_type"])
        self.assertEqual(png, base64.b64decode(report["screenshot_base64"]))
        self.assertTrue((self.root / "mobile-demo" / report["screenshot_path"]).is_file())
        payload = {"tool": "dev_android_capture", "ok": True, "result": report}
        blocks, structured = tool_result_blocks(payload)
        self.assertTrue(any(block["type"] == "image" for block in blocks))
        self.assertNotIn("screenshot_base64", structured["result"])

    def test_ui_test_runs_assertions_and_rejects_shell_like_text(self):
        self.create()
        with patch.object(self.studio, "_device", return_value=("/sdk/adb", "emulator-5554")), patch.object(self.studio, "_ui_hierarchy", return_value=[{"text": "Welcome NODO", "content_description": "", "resource_id": "com.example:id/title"}]), patch.object(self.studio, "_run", return_value=CompletedProcess([], 0, stdout="", stderr="")):
            report = self.studio.ui_test("mobile-demo", "emulator-5554", [
                {"action": "tap", "x": 100, "y": 200},
                {"action": "assert_text", "value": "Welcome"},
                {"action": "assert_resource_id", "value": "com.example:id/title"},
                {"action": "assert_no_crash"},
            ])
        self.assertEqual("passed", report["status"])
        self.assertEqual(4, report["steps_passed"])
        with patch.object(self.studio, "_device", return_value=("/sdk/adb", "emulator-5554")):
            with self.assertRaisesRegex(AndroidAppError, "safe ASCII"):
                self.studio.ui_test("mobile-demo", "emulator-5554", [{"action": "text", "value": "; rm -rf /"}])


    def test_emulator_lifecycle_is_nodo_owned_and_uses_fixed_arguments(self):
        class FakeProcess:
            pid = 4321
            def poll(self): return None
            def wait(self, timeout=None): return 0
            def terminate(self): return None
            def kill(self): return None
        fake = FakeProcess()
        with patch.object(self.studio, "list_emulators", return_value={"avds": ["NODO_Test_AVD"]}), patch.object(self.studio, "devices", return_value={"devices": []}), patch.object(self.studio, "_adb", return_value="/sdk/adb"), patch("nodo_edge.android_studio.subprocess.Popen", return_value=fake) as popen, patch.object(self.studio, "_run", return_value=CompletedProcess([], 0, stdout="1", stderr="")):
            report = self.studio.start_emulator("NODO_Test_AVD", headless=True, gpu_mode="software", timeout_seconds=30)
            self.assertEqual("emulator-5554", report["device_id"])
            command = popen.call_args.args[0]
            self.assertIn("-no-window", command)
            self.assertIn("software", command)
            self.assertIn("-debug-no-metrics", command)
            self.assertIn("-no-snapshot-save", command)
            stopped = self.studio.stop_emulator("emulator-5554")
            self.assertEqual("stopped", stopped["status"])
        with self.assertRaisesRegex(AndroidAppError, "only emulator processes that it started"):
            self.studio.stop_emulator("emulator-5556")

    def test_android_tools_are_registered_scoped_and_dispatchable(self):
        report = audit_tool_registry(TOOL_DEFINITIONS, Policy.TOOL_SCOPES, known_scopes=ADMIN_SCOPES)
        self.assertTrue(report["healthy"], report["issues"])
        self.assertEqual(len(TOOL_DEFINITIONS), report["tool_count"])
        self.assertIn("dev:android", ISSUABLE_SCOPES)
        names = {item["name"] for item in TOOL_DEFINITIONS}
        expected = {
            "dev_android_environment", "dev_android_project_create", "dev_android_build",
            "dev_android_devices", "dev_android_emulators", "dev_android_emulator_start", "dev_android_emulator_stop", "dev_android_install", "dev_android_launch",
            "dev_android_capture", "dev_android_ui_test", "dev_android_smoke_test",
            "dev_android_logcat_errors", "dev_android_remote_status", "dev_android_auto_pipeline",
        }
        self.assertTrue(expected.issubset(names))
        definition = next(item for item in TOOL_DEFINITIONS if item["name"] == "dev_android_project_create")
        validate_tool_arguments("dev_android_project_create", {"project_id": "tool-demo", "app_name": "Demo", "package_name": "com.example.demo"}, definition)
        with self.assertRaises(ToolContractError):
            validate_tool_arguments("dev_android_project_create", {"project_id": "tool-demo", "app_name": "Demo", "package_name": "Com.Example.demo"}, definition)

    def test_android_tool_dispatch_uses_dedicated_permission(self):
        store = Store(Path(self.temp.name) / "nodo.db")
        with patch.dict("os.environ", {"NODO_PROJECTS_DIR": str(self.root)}):
            tools = ToolService(store, Policy())
            try:
                with self.assertRaises(PermissionError):
                    tools.call("dev_android_project_create", {"project_id": "forbidden", "app_name": "App", "package_name": "com.example.app"}, Principal("no-android-scope", frozenset({"dev:write"})))
                result = tools.call("dev_android_project_create", {"project_id": "tool-demo", "app_name": "Demo", "package_name": "com.example.demo"}, Principal("android-agent", frozenset({"dev:android"})))
                self.assertTrue(result["ok"])
                self.assertEqual("nodo.android.project-created.v1", result["result"]["schema"])
            finally:
                tools.dev_workbench.shutdown_previews()


if __name__ == "__main__":
    unittest.main()
