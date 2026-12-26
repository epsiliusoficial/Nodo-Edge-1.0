"""Governed Android APK build and device testing for NODO.

NODO creates a minimal Java/Android project and can build it with a locally
installed Android toolchain. It never invokes a shell, never accepts arbitrary
build tasks, and verifies NODO-managed Gradle files before executing Gradle.
Device operations require an explicit serial; physical devices additionally
require an explicit allow_physical_device=True opt-in.
"""
from __future__ import annotations

import base64
import hashlib
import html
import json
import os
import re
import shutil
import subprocess
import time
import threading
import xml.etree.ElementTree as ET
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import secure_private_directory, secure_private_file
from .resource_ownership import ResourceOwnership

PROJECT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$")
PACKAGE_RE = re.compile(r"^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+$")
DEVICE_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
GRADLE_VERSION = "9.8.2"
AGP_VERSION = "9.6.0"
COMPILE_SDK = 37
BUILD_TOOLS = "37.0.0"
MAX_APK_BYTES = 300 * 1024 * 1024
MAX_SCREENSHOT_BYTES = 20 * 1024 * 1024
SAFE_PERMISSIONS = {
    "android.permission.INTERNET",
    "android.permission.ACCESS_NETWORK_STATE",
    "android.permission.VIBRATE",
    "android.permission.POST_NOTIFICATIONS",
}
ANDROID_NS = "{http://schemas.android.com/apk/res/android}"


class AndroidAppError(ValueError):
    """A safe, actionable Android project/build/device error."""


class AndroidAppStudio:
    def __init__(self, projects_root: Path | str, gradle_home: Path | str | None = None, data_dir: Path | None = None) -> None:
        self._data_dir = data_dir
        self.root = Path(projects_root).expanduser().resolve()
        self.gradle_home_override = Path(gradle_home).expanduser() if gradle_home is not None else None
        if self.root.is_symlink():
            raise RuntimeError("NODO project root cannot be a symbolic link.")
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        secure_private_directory(self.root)
        self._emulator_lock = threading.RLock()
        self._emulator_processes: dict[str, tuple[subprocess.Popen, Any]] = {}

    @staticmethod
    def _project_id(value: Any) -> str:
        if not isinstance(value, str) or not PROJECT_ID_RE.fullmatch(value):
            raise AndroidAppError("project_id must be 1-48 letters, digits, underscores or hyphens.")
        return value

    def _project(self, project_id: Any, *, create: bool = False) -> Path:
        safe_id = self._project_id(project_id)
        project = self.root / safe_id
        if project.is_symlink():
            raise AndroidAppError("Project directories cannot be symbolic links.")
        if create and not project.exists():
            project.mkdir(mode=0o700, parents=False, exist_ok=False)
            secure_private_directory(project)
            ResourceOwnership(self.root, self._data_dir).register(safe_id)
        if not project.exists() or not project.is_dir():
            raise AndroidAppError("Project was not found. Create a NODO project first or use dev_android_project_create.")
        resolved = project.resolve(strict=True)
        try:
            resolved.relative_to(self.root)
        except ValueError as exc:
            raise AndroidAppError("Project path escapes the NODO projects directory.") from exc
        return resolved

    def _android_dir(self, project_id: Any, *, create_parent: bool = False) -> Path:
        project = self._project(project_id, create=create_parent)
        android = project / "android"
        if android.is_symlink():
            raise AndroidAppError("Android project directory cannot be a symbolic link.")
        if not android.exists() or not android.is_dir():
            raise AndroidAppError("Android project not found. Run dev_android_project_create first.")
        resolved = android.resolve(strict=True)
        try:
            resolved.relative_to(project)
        except ValueError as exc:
            raise AndroidAppError("Android project path escapes its NODO project.") from exc
        return resolved

    @staticmethod
    def _write_private(path: Path, content: str) -> None:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if path.is_symlink() or path.parent.is_symlink():
            raise AndroidAppError("NODO refuses symbolic links in generated Android paths.")
        path.write_text(content, encoding="utf-8", newline="\n")
        secure_private_file(path)

    @staticmethod
    def _sha(path: Path) -> str:
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def create_project(
        self,
        project_id: Any,
        app_name: Any,
        package_name: Any,
        min_sdk: Any = 23,
        target_sdk: Any = 36,
    ) -> dict[str, Any]:
        safe_id = self._project_id(project_id)
        if not isinstance(app_name, str) or not app_name.strip() or len(app_name.strip()) > 60:
            raise AndroidAppError("app_name must contain 1-60 visible characters.")
        app_name = app_name.strip()
        if not isinstance(package_name, str) or not PACKAGE_RE.fullmatch(package_name) or len(package_name) > 180:
            raise AndroidAppError("package_name must look like com.example.myapp and use lowercase Java identifiers.")
        if isinstance(min_sdk, bool) or not isinstance(min_sdk, int) or not 23 <= min_sdk <= 35:
            raise AndroidAppError("min_sdk must be an integer between 23 and 35.")
        if isinstance(target_sdk, bool) or not isinstance(target_sdk, int) or not 35 <= target_sdk <= COMPILE_SDK:
            raise AndroidAppError(f"target_sdk must be between 35 and {COMPILE_SDK}.")
        project = self._project(safe_id, create=True)
        android = project / "android"
        if android.exists():
            raise AndroidAppError("This project already has an android/ directory; NODO will not overwrite it.")
        android.mkdir(mode=0o700)
        secure_private_directory(android)
        metadata_root = self.root / ".nodo_android"
        if metadata_root.is_symlink():
            raise AndroidAppError("NODO Android metadata root cannot be a symbolic link.")
        if (metadata_root / safe_id).exists() or (metadata_root / safe_id).is_symlink():
            raise AndroidAppError("Protected NODO Android metadata already exists for this project ID.")
        java_package_path = Path(*package_name.split("."))
        app_name_json = json.dumps(app_name, ensure_ascii=False)
        manifest = f'''<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <application
        android:allowBackup="false"
        android:label="{html.escape(app_name, quote=True)}"
        android:supportsRtl="true"
        android:theme="@android:style/Theme.Material.Light.NoActionBar">
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
    </application>
</manifest>
'''
        main_activity = f'''package {package_name};

import android.app.Activity;
import android.os.Bundle;
import android.graphics.Typeface;
import android.view.Gravity;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

/** Minimal NODO starter screen; edit this class to build the app UI. */
public final class MainActivity extends Activity {{
    private int taps = 0;
    @Override public void onCreate(Bundle state) {{
        super.onCreate(state);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setGravity(Gravity.CENTER);
        root.setPadding(28, 28, 28, 28);
        root.setContentDescription("nodo-main-screen");
        TextView title = new TextView(this);
        title.setText({app_name_json});
        title.setTextSize(28);
        title.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        title.setGravity(Gravity.CENTER);
        title.setContentDescription("nodo-app-title");
        TextView status = new TextView(this);
        status.setText("Tu app Android está funcionando.");
        status.setTextSize(16);
        status.setGravity(Gravity.CENTER);
        status.setContentDescription("nodo-app-status");
        Button button = new Button(this);
        button.setText("Probar interacción");
        button.setContentDescription("nodo-test-button");
        button.setOnClickListener(view -> {{
            taps++;
            status.setText("Interacciones registradas: " + taps);
        }});
        root.addView(title, new LinearLayout.LayoutParams(-1, -2));
        root.addView(status, new LinearLayout.LayoutParams(-1, -2));
        root.addView(button, new LinearLayout.LayoutParams(-1, -2));
        setContentView(root);
    }}
}}
'''
        files = {
            "settings.gradle.kts": '''pluginManagement { repositories { google(); mavenCentral(); gradlePluginPortal() } }
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories { google(); mavenCentral() }
}
rootProject.name = "NODOAndroidApp"
include(":app")
''',
            "build.gradle.kts": f'''plugins {{
    id("com.android.application") version "{AGP_VERSION}" apply false
}}
''',
            "gradle.properties": "org.gradle.jvmargs=-Xmx2g -Dfile.encoding=UTF-8\norg.gradle.parallel=false\norg.gradle.caching=true\nandroid.useAndroidX=true\n",
            "app/build.gradle.kts": f'''plugins {{ id("com.android.application") }}

android {{
    namespace = "{package_name}"
    compileSdk = {COMPILE_SDK}
    defaultConfig {{
        applicationId = "{package_name}"
        minSdk = {min_sdk}
        targetSdk = {target_sdk}
        versionCode = 1
        versionName = "1.0"
    }}
    compileOptions {{
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }}
    buildTypes {{
        debug {{ versionNameSuffix = "-debug" }}
        release {{ isMinifyEnabled = false }}
    }}
}}
''',
            "app/src/main/AndroidManifest.xml": manifest,
            f"app/src/main/java/{java_package_path.as_posix()}/MainActivity.java": main_activity,
            "app/src/main/res/values/strings.xml": f'''<?xml version="1.0" encoding="utf-8"?>
<resources><string name="app_name">{html.escape(app_name, quote=False)}</string></resources>
''',
            "README.md": f'''# {app_name}

Proyecto Android nativo generado por NODO.

- Paquete: `{package_name}`
- Android Gradle Plugin: `{AGP_VERSION}`
- Gradle requerido: `{GRADLE_VERSION}`
- JDK: 17
- Android SDK Platform: {COMPILE_SDK}
- Build Tools: {BUILD_TOOLS}

## Flujo NODO

1. `dev_android_environment` comprueba JDK, Gradle, SDK, ADB y emulador.
2. `dev_android_build` crea el APK debug o release unsigned.
3. `dev_android_devices` descubre emuladores/dispositivos autorizados.
4. `dev_android_smoke_test` instala, abre, captura pantalla, inspecciona la jerarquía y busca cierres fatales.
5. `dev_android_ui_test` permite asserts y acciones de UI explícitas.

NODO bloquea builds cuando se alteran los archivos Gradle gestionados por NODO. Edita Java y recursos libremente; cambios a la configuración de build requieren una revisión deliberada.
''',
        }
        for relative, content in files.items():
            self._write_private(android / relative, content)
        managed_paths = ["settings.gradle.kts", "build.gradle.kts", "app/build.gradle.kts", "gradle.properties"]
        managed = {relative: self._sha(android / relative) for relative in managed_paths}
        metadata_root = self.root / ".nodo_android"
        if metadata_root.is_symlink():
            raise AndroidAppError("NODO Android metadata root cannot be a symbolic link.")
        metadata_root.mkdir(parents=True, exist_ok=True, mode=0o700)
        metadata_dir = metadata_root / safe_id
        if metadata_dir.is_symlink():
            raise AndroidAppError("NODO Android metadata directory cannot be a symbolic link.")
        metadata_dir.mkdir(mode=0o700, exist_ok=False)
        secure_private_directory(metadata_root)
        secure_private_directory(metadata_dir)
        metadata = {
            "schema": "nodo.android.project.v1",
            "project_id": safe_id,
            "app_name": app_name,
            "package_name": package_name,
            "min_sdk": min_sdk,
            "target_sdk": target_sdk,
            "compile_sdk": COMPILE_SDK,
            "agp_version": AGP_VERSION,
            "gradle_version": GRADLE_VERSION,
            "managed_build_files": managed,
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
        self._write_private(metadata_dir / "project.json", json.dumps(metadata, ensure_ascii=False, indent=2) + "\n")
        return {
            "schema": "nodo.android.project-created.v1", "project_id": safe_id,
            "android_path": "android", "app_name": app_name, "package_name": package_name,
            "min_sdk": min_sdk, "target_sdk": target_sdk, "compile_sdk": COMPILE_SDK,
            "agp_version": AGP_VERSION, "gradle_version": GRADLE_VERSION,
            "files_created": len(files), "managed_build_files_locked": managed_paths,
            "next_tools": ["dev_android_environment", "dev_android_build", "dev_android_devices", "dev_android_smoke_test", "dev_android_ui_test"],
        }

    def _metadata(self, project_id: Any) -> tuple[Path, dict[str, Any]]:
        project = self._project(project_id)
        android = self._android_dir(project_id)
        metadata_root = self.root / ".nodo_android"
        metadata_dir = metadata_root / project.name
        metadata_path = metadata_dir / "project.json"
        if metadata_root.is_symlink() or metadata_dir.is_symlink() or metadata_path.is_symlink() or not metadata_path.is_file():
            raise AndroidAppError("NODO Android project metadata is missing or unsafe.")
        try:
            metadata_path.resolve(strict=True).relative_to(metadata_root.resolve(strict=True))
        except (OSError, ValueError) as exc:
            raise AndroidAppError("NODO Android project metadata escapes the protected NODO metadata directory.") from exc
        try:
            metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise AndroidAppError("NODO Android project metadata is invalid.") from exc
        if not isinstance(metadata, dict) or metadata.get("schema") != "nodo.android.project.v1" or metadata.get("project_id") != project.name:
            raise AndroidAppError("NODO Android project metadata does not match this project.")
        return android, metadata

    def _verify_managed_build_files(self, android: Path, metadata: dict[str, Any]) -> None:
        managed = metadata.get("managed_build_files")
        if not isinstance(managed, dict) or set(managed) != {"settings.gradle.kts", "build.gradle.kts", "app/build.gradle.kts", "gradle.properties"}:
            raise AndroidAppError("Managed Gradle file manifest is invalid; recreate or audit the Android project.")
        # Gradle automatically compiles and executes a root buildSrc project even
        # when settings.gradle.kts does not explicitly include it. AI-authored
        # code must never become implicit build logic.
        build_src = android / "buildSrc"
        if build_src.exists() or build_src.is_symlink():
            raise AndroidAppError("Unmanaged buildSrc directory is not allowed; NODO refuses to execute agent-supplied Gradle build logic.")
        for relative, expected in managed.items():
            path = android / relative
            try:
                resolved = path.resolve(strict=True)
                resolved.relative_to(android)
            except (OSError, ValueError) as exc:
                raise AndroidAppError(f"Managed Gradle file is missing or escapes the project: {relative}.") from exc
            if path.is_symlink() or not path.is_file() or not isinstance(expected, str) or self._sha(path) != expected:
                raise AndroidAppError(f"Managed Gradle file changed: {relative}. NODO refuses to execute modified build logic.")

    @staticmethod
    def _sdk_root() -> Path | None:
        raw = os.environ.get("ANDROID_SDK_ROOT") or os.environ.get("ANDROID_HOME")
        if not raw:
            return None
        candidate = Path(raw).expanduser()
        return candidate.resolve() if candidate.exists() else candidate

    @staticmethod
    def _which(name: str, sdk: Path | None = None) -> str | None:
        found = shutil.which(name)
        if found:
            return found
        if sdk is None:
            return None
        suffix = ".exe" if os.name == "nt" else ""
        candidates = {
            "adb": [sdk / "platform-tools" / f"adb{suffix}"],
            "emulator": [sdk / "emulator" / f"emulator{suffix}"],
            "sdkmanager": [sdk / "cmdline-tools" / "latest" / "bin" / f"sdkmanager{suffix}"],
        }.get(name, [])
        return str(next((path for path in candidates if path.is_file()), "")) or None

    @staticmethod
    def _process_env() -> dict[str, str]:
        allowed = {
            "PATH", "HOME", "USERPROFILE", "JAVA_HOME", "ANDROID_HOME", "ANDROID_SDK_ROOT",
            "ANDROID_USER_HOME", "ANDROID_AVD_HOME", "ANDROID_EMULATOR_HOME", "GRADLE_USER_HOME", "TEMP", "TMP", "TMPDIR", "SystemRoot",
            "WINDIR", "LOCALAPPDATA", "APPDATA", "USER", "USERNAME", "LANG", "LC_ALL",
        }
        return {key: value for key, value in os.environ.items() if key in allowed}

    @staticmethod
    def _run(command: list[str], cwd: Path | None, timeout: int, *, binary: bool = False, env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
        try:
            return subprocess.run(
                command, cwd=str(cwd) if cwd else None, capture_output=True,
                text=not binary, timeout=timeout, check=False, shell=False,
                env=env if env is not None else AndroidAppStudio._process_env(),
            )
        except FileNotFoundError as exc:
            raise AndroidAppError(f"Required executable was not found: {Path(command[0]).name}.") from exc
        except subprocess.TimeoutExpired as exc:
            raise AndroidAppError(f"Command timed out after {timeout} seconds: {Path(command[0]).name}.") from exc
        except OSError as exc:
            raise AndroidAppError(f"Could not start {Path(command[0]).name}: {type(exc).__name__}.") from exc

    def environment(self) -> dict[str, Any]:
        sdk = self._sdk_root()
        java = shutil.which("java")
        gradle = shutil.which("gradle")
        adb = self._which("adb", sdk)
        emulator = self._which("emulator", sdk)
        java_version = None
        gradle_version = None
        java_error = None
        if java:
            try:
                proc = self._run([java, "-version"], None, 12)
                text = (proc.stderr or proc.stdout or "").strip()
                match = re.search(r'version "([^\"]+)"', text)
                java_version = match.group(1) if match else None
            except AndroidAppError as exc:
                java_error = str(exc)
        gradle_error = None
        if gradle:
            try:
                proc = self._run([gradle, "--version"], None, 20)
                match = re.search(r"Gradle\s+([0-9.]+)", proc.stdout or "")
                gradle_version = match.group(1) if match else None
                if proc.returncode:
                    gradle_error = (proc.stderr or proc.stdout)[-1000:]
            except AndroidAppError as exc:
                gradle_error = str(exc)
        required = {
            "platform": bool(sdk and (sdk / f"platforms/android-{COMPILE_SDK}/android.jar").is_file()),
            "build_tools": bool(sdk and (sdk / f"build-tools/{BUILD_TOOLS}").is_dir()),
            "platform_tools": bool(adb),
        }
        java_major = None
        if java_version:
            try:
                java_major = int(java_version.split(".")[0])
                if java_major == 1:
                    java_major = int(java_version.split(".")[1])
            except (ValueError, IndexError):
                pass
        build_ready = bool(java_major and java_major >= 17 and gradle_version == GRADLE_VERSION and not gradle_error and required["platform"] and required["build_tools"])
        device_ready = bool(adb)
        return {
            "schema": "nodo.android.environment.v1",
            "status": "ready" if build_ready else "missing_requirements",
            "build_ready": build_ready,
            "device_tools_ready": device_ready,
            "toolchain": {
                "java": {"available": bool(java), "version": java_version, "required_major": 17, "error": java_error},
                "gradle": {"available": bool(gradle), "version": gradle_version, "required_version": GRADLE_VERSION, "error": gradle_error},
                "android_sdk": {"root_configured": bool(sdk), "root": str(sdk) if sdk else None, "required": required, "compile_sdk": COMPILE_SDK, "build_tools": BUILD_TOOLS},
                "adb": {"available": bool(adb), "path": adb},
                "emulator": {"available": bool(emulator), "path": emulator},
            },
            "requirements": [
                "JDK 17 or newer", f"Gradle {GRADLE_VERSION}", f"Android SDK Platform {COMPILE_SDK}",
                f"Android SDK Build Tools {BUILD_TOOLS}", "Android Platform Tools (adb) for device testing",
                "Android Emulator or an explicitly approved physical device for live testing",
            ],
            "security": {"arbitrary_shell": False, "gradle_build_scripts_locked": True, "device_serial_required": True, "physical_device_requires_opt_in": True},
            "note": "NODO orchestrates the Android toolchain. JDK, Gradle, Android SDK and (for live testing) an emulator/device must be installed locally; NODO does not silently download or install system software.",
        }

    def build(self, project_id: Any, variant: Any = "debug", timeout_seconds: Any = 900, approve_sensitive_permissions: Any = False) -> dict[str, Any]:
        if variant not in {"debug", "release"}:
            raise AndroidAppError("variant must be debug or release.")
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int) or not 30 <= timeout_seconds <= 1800:
            raise AndroidAppError("timeout_seconds must be an integer between 30 and 1800.")
        if not isinstance(approve_sensitive_permissions, bool):
            raise AndroidAppError("approve_sensitive_permissions must be boolean.")
        android, metadata = self._metadata(project_id)
        self._verify_managed_build_files(android, metadata)
        manifest_path = android / "app/src/main/AndroidManifest.xml"
        if manifest_path.is_symlink() or not manifest_path.is_file():
            raise AndroidAppError("AndroidManifest.xml is missing or unsafe.")
        try:
            manifest = ET.parse(manifest_path).getroot()
        except (ET.ParseError, OSError) as exc:
            raise AndroidAppError("AndroidManifest.xml is invalid XML.") from exc
        permissions = sorted({node.attrib.get(ANDROID_NS + "name", "") for node in list(manifest) if node.tag.split("}")[-1].startswith("uses-permission") and node.attrib.get(ANDROID_NS + "name")})
        sensitive = [permission for permission in permissions if permission not in SAFE_PERMISSIONS]
        if sensitive:
            if not approve_sensitive_permissions or os.environ.get("NODO_ANDROID_ALLOW_SENSITIVE_PERMISSIONS") != "1":
                raise AndroidAppError("Build blocked by sensitive manifest permissions. A human operator must review the permissions, set NODO_ANDROID_ALLOW_SENSITIVE_PERMISSIONS=1, and call with approve_sensitive_permissions=true: " + ", ".join(sensitive))
        doctor = self.environment()
        if not doctor["build_ready"]:
            raise AndroidAppError("Android build toolchain is incomplete. Run dev_android_environment and install the listed JDK/Gradle/SDK requirements.")
        gradle = shutil.which("gradle")
        if not gradle:
            raise AndroidAppError("Gradle executable is not available on PATH.")
        task = ":app:assembleDebug" if variant == "debug" else ":app:assembleRelease"
        command = [gradle, "--no-daemon", "--console=plain", "--stacktrace", "--no-configuration-cache", "--max-workers=2", "--no-scan", task]
        started = time.monotonic()
        # Avoid inheriting credentials or init scripts from the operator's global ~/.gradle.
        gradle_home = self.gradle_home_override or (self.root / ".nodo_android_gradle_home")
        if gradle_home.is_symlink():
            raise AndroidAppError("NODO-managed Gradle cache cannot be a symbolic link.")
        gradle_home.mkdir(parents=True, exist_ok=True, mode=0o700)
        secure_private_directory(gradle_home)
        build_env = self._process_env()
        build_env["GRADLE_USER_HOME"] = str(gradle_home)
        result = self._run(command, android, timeout_seconds, env=build_env)
        elapsed = round(time.monotonic() - started, 2)
        if result.returncode != 0:
            output = ((result.stdout or "") + "\n" + (result.stderr or "")).strip()
            raise AndroidAppError("Android Gradle build failed. Last output:\n" + output[-6000:])
        apk_name = "app-debug.apk" if variant == "debug" else "app-release-unsigned.apk"
        apk = android / "app/build/outputs/apk" / variant / apk_name
        if not apk.is_file() or apk.is_symlink():
            raise AndroidAppError("Gradle reported success but the expected APK output is missing.")
        size = apk.stat().st_size
        if size <= 0 or size > MAX_APK_BYTES:
            raise AndroidAppError("APK size is zero or exceeds the 300 MiB inspection limit.")
        try:
            with zipfile.ZipFile(apk) as archive:
                bad = archive.testzip()
                names = set(archive.namelist())
                if bad or "AndroidManifest.xml" not in names or "classes.dex" not in names:
                    raise AndroidAppError("Generated APK failed ZIP/required-entry integrity checks.")
        except zipfile.BadZipFile as exc:
            raise AndroidAppError("Gradle output is not a valid APK archive.") from exc
        relative = apk.relative_to(self._project(project_id)).as_posix()
        return {
            "schema": "nodo.android.build.v1", "status": "passed", "project_id": self._project_id(project_id),
            "variant": variant, "apk_path": relative, "apk_size_bytes": size, "sha256": self._sha(apk),
            "package_name": metadata["package_name"],
            "duration_seconds": elapsed, "gradle_task": task, "sensitive_permissions": sensitive,
            "build_output_tail": (result.stdout or "")[-2500:],
            "signing": "debug keystore (debug)" if variant == "debug" else "unsigned; configure a reviewed signing workflow before release distribution",
        }

    def list_emulators(self) -> dict[str, Any]:
        emulator = self._which("emulator", self._sdk_root())
        if not emulator:
            raise AndroidAppError("Android Emulator executable is unavailable. Install the emulator SDK component and rerun dev_android_environment.")
        result = self._run([emulator, "-list-avds"], None, 20)
        if result.returncode:
            raise AndroidAppError("Could not list Android Virtual Devices: " + (result.stderr or result.stdout)[-1000:])
        avds = [line.strip() for line in (result.stdout or "").splitlines() if line.strip()]
        return {"schema": "nodo.android.avds.v1", "avds": avds, "count": len(avds), "emulator_path": emulator}

    def start_emulator(self, avd_name: Any, headless: Any = True, gpu_mode: Any = "auto", timeout_seconds: Any = 180) -> dict[str, Any]:
        if not isinstance(avd_name, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", avd_name):
            raise AndroidAppError("avd_name must be a valid 1-64 character Android Virtual Device name.")
        if not isinstance(headless, bool):
            raise AndroidAppError("headless must be boolean.")
        if gpu_mode not in {"auto", "software", "host"}:
            raise AndroidAppError("gpu_mode must be auto, software or host.")
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int) or not 30 <= timeout_seconds <= 300:
            raise AndroidAppError("timeout_seconds must be an integer between 30 and 300.")
        avds = self.list_emulators()["avds"]
        if avd_name not in avds:
            raise AndroidAppError("Requested AVD was not returned by dev_android_emulators.")
        emulator = self._which("emulator", self._sdk_root())
        adb = self._adb()
        with self._emulator_lock:
            running = self.devices()["devices"]
            used_ports = {int(match.group(1)) for item in running if (match := re.fullmatch(r"emulator-(\d+)", item["serial"]))}
            port = next((candidate for candidate in range(5554, 5684, 2) if candidate not in used_ports), None)
            if port is None:
                raise AndroidAppError("No free Android Emulator port is available in NODO's supported range.")
            serial = f"emulator-{port}"
            if serial in self._emulator_processes:
                raise AndroidAppError("NODO already manages a process for this emulator serial.")
            log_dir = self.root / ".nodo_android" / "emulator_logs"
            if log_dir.is_symlink() or log_dir.parent.is_symlink():
                raise AndroidAppError("NODO emulator log directory cannot contain symbolic links.")
            log_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            log_path = log_dir / f"{avd_name}-{port}.log"
            if log_path.is_symlink():
                raise AndroidAppError("NODO emulator log file cannot be a symbolic link.")
            command = [emulator, "-avd", avd_name, "-port", str(port), "-no-snapshot-load", "-no-snapshot-save", "-no-boot-anim", "-no-audio", "-debug-no-metrics"]
            if gpu_mode == "software":
                command.extend(["-gpu", "software"])
            elif gpu_mode == "host":
                command.extend(["-gpu", "host"])
            if headless:
                command.append("-no-window")
            log_handle = log_path.open("ab")
            try:
                kwargs: dict[str, Any] = {"stdin": subprocess.DEVNULL, "stdout": log_handle, "stderr": subprocess.STDOUT, "shell": False, "env": self._process_env(), "cwd": str(self.root)}
                if os.name == "nt":
                    kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
                process = subprocess.Popen(command, **kwargs)
            except OSError as exc:
                log_handle.close()
                raise AndroidAppError(f"Could not start Android Emulator: {type(exc).__name__}.") from exc
            self._emulator_processes[serial] = (process, log_handle)
        deadline = time.monotonic() + timeout_seconds
        booted = False
        while time.monotonic() < deadline:
            if process.poll() is not None:
                self._forget_emulator(serial)
                raise AndroidAppError("Android Emulator exited before completing boot. Inspect the returned emulator log path on the next diagnostic run.")
            try:
                state = self._run([adb, "-s", serial, "shell", "getprop", "sys.boot_completed"], None, 5)
                if state.returncode == 0 and (state.stdout or "").strip() == "1":
                    booted = True
                    break
            except AndroidAppError:
                pass
            time.sleep(2)
        if not booted:
            self.stop_emulator(serial, force=True)
            raise AndroidAppError(f"Android Emulator did not finish booting within {timeout_seconds} seconds. Log: {log_path}")
        return {"schema": "nodo.android.emulator-start.v1", "status": "booted", "avd_name": avd_name, "device_id": serial, "pid": process.pid, "headless": headless, "gpu_mode": gpu_mode, "log_path": str(log_path.relative_to(self.root)), "boot_seconds": round(timeout_seconds - max(0, deadline - time.monotonic()), 2)}

    def _forget_emulator(self, device_id: str) -> None:
        with self._emulator_lock:
            item = self._emulator_processes.pop(device_id, None)
        if item:
            try:
                item[1].close()
            except OSError:
                pass

    def stop_emulator(self, device_id: Any, force: Any = False) -> dict[str, Any]:
        if not isinstance(device_id, str) or not re.fullmatch(r"emulator-\d+", device_id):
            raise AndroidAppError("device_id must be an Android Emulator serial.")
        if not isinstance(force, bool):
            raise AndroidAppError("force must be boolean.")
        with self._emulator_lock:
            managed = self._emulator_processes.get(device_id)
        if not managed:
            raise AndroidAppError("NODO can stop only emulator processes that it started in this running session.")
        adb = self._adb()
        try:
            self._run([adb, "-s", device_id, "emu", "kill"], None, 10)
        except AndroidAppError:
            if not force:
                raise
        process, _log_handle = managed
        try:
            process.wait(timeout=15)
        except Exception:
            if not force:
                raise AndroidAppError("Emulator did not stop within 15 seconds; retry with force=true.")
            process.terminate()
            try:
                process.wait(timeout=5)
            except Exception:
                process.kill()
        self._forget_emulator(device_id)
        return {"schema": "nodo.android.emulator-stop.v1", "status": "stopped", "device_id": device_id}

    def _adb(self) -> str:
        path = self._which("adb", self._sdk_root())
        if not path:
            raise AndroidAppError("adb is unavailable. Install Android SDK Platform Tools and rerun dev_android_environment.")
        return path

    def devices(self) -> dict[str, Any]:
        adb = self._adb()
        result = self._run([adb, "devices", "-l"], None, 15)
        if result.returncode:
            raise AndroidAppError("adb devices failed: " + (result.stderr or result.stdout)[-1200:])
        items = []
        for line in (result.stdout or "").splitlines()[1:]:
            parts = line.strip().split()
            if len(parts) < 2:
                continue
            serial, state = parts[:2]
            details = {}
            for token in parts[2:]:
                if ":" in token:
                    key, value = token.split(":", 1)
                    details[key] = value
            items.append({"serial": serial, "state": state, "kind": "emulator" if serial.startswith("emulator-") else "physical_or_remote", "details": details})
        return {"schema": "nodo.android.devices.v1", "devices": items, "online_count": sum(item["state"] == "device" for item in items), "note": "NODO does not select a device implicitly; pass an explicit device_id to every operation."}

    def _device(self, device_id: Any, allow_physical_device: Any = False) -> tuple[str, str]:
        if not isinstance(device_id, str) or not DEVICE_RE.fullmatch(device_id):
            raise AndroidAppError("device_id must be an explicit adb serial from dev_android_devices.")
        if not isinstance(allow_physical_device, bool):
            raise AndroidAppError("allow_physical_device must be boolean.")
        report = self.devices()
        entry = next((item for item in report["devices"] if item["serial"] == device_id), None)
        if not entry:
            raise AndroidAppError("Requested device_id was not returned by adb devices.")
        if entry["state"] != "device":
            raise AndroidAppError(f"Device {device_id} is not ready (state={entry['state']}).")
        if entry["kind"] != "emulator":
            if not allow_physical_device or os.environ.get("NODO_ANDROID_ALLOW_PHYSICAL_DEVICE") != "1":
                raise AndroidAppError("Physical/remote device operation blocked. A human operator must set NODO_ANDROID_ALLOW_PHYSICAL_DEVICE=1 and call with allow_physical_device=true.")
        return self._adb(), device_id

    def _apk(self, project_id: Any, variant: str = "debug") -> tuple[Path, dict[str, Any]]:
        android, metadata = self._metadata(project_id)
        apk_name = "app-debug.apk" if variant == "debug" else "app-release-unsigned.apk"
        apk = android / "app/build/outputs/apk" / variant / apk_name
        resolved = apk.resolve(strict=True)
        try:
            resolved.relative_to(android)
        except ValueError as exc:
            raise AndroidAppError("APK output path escapes the Android project.") from exc
        if apk.is_symlink() or not apk.is_file() or apk.stat().st_size > MAX_APK_BYTES:
            raise AndroidAppError("Requested APK does not exist or exceeds the size limit.")
        return apk, metadata

    def install(self, project_id: Any, device_id: Any, variant: Any = "debug", allow_physical_device: Any = False) -> dict[str, Any]:
        if variant not in {"debug", "release"}:
            raise AndroidAppError("variant must be debug or release.")
        apk, metadata = self._apk(project_id, variant)
        adb, serial = self._device(device_id, allow_physical_device)
        result = self._run([adb, "-s", serial, "install", "-r", str(apk)], None, 180)
        if result.returncode or "success" not in (result.stdout or "").casefold():
            raise AndroidAppError("APK installation failed: " + ((result.stderr or result.stdout)[-2000:]))
        return {"schema": "nodo.android.install.v1", "status": "installed", "project_id": self._project_id(project_id), "device_id": serial, "package_name": metadata["package_name"], "variant": variant, "apk_sha256": self._sha(apk), "output": (result.stdout or "").strip()[-1000:]}

    def launch(self, project_id: Any, device_id: Any, variant: Any = "debug", allow_physical_device: Any = False) -> dict[str, Any]:
        if variant not in {"debug", "release"}:
            raise AndroidAppError("variant must be debug or release.")
        _, metadata = self._metadata(project_id)
        adb, serial = self._device(device_id, allow_physical_device)
        package = metadata["package_name"]
        result = self._run([adb, "-s", serial, "shell", "am", "start", "-W", "-n", f"{package}/.MainActivity"], None, 45)
        output = (result.stdout or "") + "\n" + (result.stderr or "")
        if result.returncode or "Error:" in output or "Status: ok" not in output:
            raise AndroidAppError("Could not launch app: " + output.strip()[-2000:])
        return {"schema": "nodo.android.launch.v1", "status": "launched", "device_id": serial, "package_name": package, "activity": ".MainActivity", "output": output.strip()[-1000:]}

    def capture(self, project_id: Any, device_id: Any, allow_physical_device: Any = False) -> dict[str, Any]:
        adb, serial = self._device(device_id, allow_physical_device)
        result = self._run([adb, "-s", serial, "exec-out", "screencap", "-p"], None, 30, binary=True)
        raw = result.stdout or b""
        if result.returncode or not raw.startswith(b"\x89PNG\r\n\x1a\n") or len(raw) > MAX_SCREENSHOT_BYTES:
            raise AndroidAppError("Device screenshot failed, was not PNG, or exceeded 20 MiB.")
        project = self._project(project_id)
        output_dir = project / "android" / ".nodo-captures"
        if output_dir.is_symlink() or output_dir.parent.is_symlink():
            raise AndroidAppError("NODO screenshot output directory cannot contain symbolic links.")
        output_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        output = output_dir / f"screen_{stamp}.png"
        output.write_bytes(raw)
        secure_private_file(output)
        payload = {
            "schema": "nodo.android.capture.v1", "status": "captured", "device_id": serial,
            "screenshot_path": output.relative_to(project).as_posix(), "screenshot_mime_type": "image/png",
            "screenshot_bytes": len(raw), "captured_at": datetime.now(timezone.utc).isoformat(),
        }
        encoded = base64.b64encode(raw).decode("ascii")
        if len(encoded) <= 2_800_000:
            payload["screenshot_base64"] = encoded
        else:
            payload["screenshot_note"] = "Saved to project; omitted from MCP image response because it exceeds the image transport limit."
        return payload

    def _ui_hierarchy(self, adb: str, serial: str) -> list[dict[str, Any]]:
        dump = self._run([adb, "-s", serial, "shell", "uiautomator", "dump", "--compressed", "/sdcard/nodo-window.xml"], None, 30)
        if dump.returncode:
            raise AndroidAppError("UI hierarchy dump failed: " + (dump.stderr or dump.stdout)[-1000:])
        xml = self._run([adb, "-s", serial, "shell", "cat", "/sdcard/nodo-window.xml"], None, 20)
        if xml.returncode:
            raise AndroidAppError("Could not read UI hierarchy from device.")
        try:
            root = ET.fromstring(xml.stdout or "")
        except ET.ParseError as exc:
            raise AndroidAppError("Device returned invalid UI hierarchy XML.") from exc
        nodes = []
        for node in root.iter("node"):
            if len(nodes) >= 400:
                break
            attrs = node.attrib
            item = {
                "class": attrs.get("class", "")[:160],
                "text": attrs.get("text", "")[:300],
                "content_description": attrs.get("content-desc", "")[:300],
                "resource_id": attrs.get("resource-id", "")[:200],
                "clickable": attrs.get("clickable") == "true",
                "enabled": attrs.get("enabled") == "true",
                "bounds": attrs.get("bounds", "")[:80],
            }
            if any(item[key] for key in ("text", "content_description", "resource_id")) or item["clickable"]:
                nodes.append(item)
        return nodes

    def ui_test(self, project_id: Any, device_id: Any, steps: Any, allow_physical_device: Any = False) -> dict[str, Any]:
        if not isinstance(steps, list) or not 1 <= len(steps) <= 40:
            raise AndroidAppError("steps must contain 1-40 UI test operations.")
        adb, serial = self._device(device_id, allow_physical_device)
        outcomes = []
        started = time.monotonic()
        for index, step in enumerate(steps, 1):
            if time.monotonic() - started > 180:
                raise AndroidAppError("UI test exceeded NODO's 180-second total execution budget.")
            if not isinstance(step, dict) or "action" not in step:
                raise AndroidAppError(f"Step {index} must be an object with an action.")
            action = step["action"]
            allowed_fields = {
                "tap": {"action", "x", "y"},
                "swipe": {"action", "x1", "y1", "x2", "y2", "duration_ms"},
                "text": {"action", "value"},
                "key": {"action", "key"},
                "wait": {"action", "seconds"},
                "assert_text": {"action", "value"},
                "assert_resource_id": {"action", "value"},
                "assert_no_crash": {"action"},
            }
            if action not in allowed_fields or set(step) - allowed_fields[action]:
                raise AndroidAppError(f"Step {index} has an unsupported action or unexpected fields.")
            output = ""
            if action == "tap":
                x, y = step.get("x"), step.get("y")
                if any(isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= 10000 for v in (x, y)):
                    raise AndroidAppError(f"Step {index}: tap coordinates must be integers from 0 to 10000.")
                proc = self._run([adb, "-s", serial, "shell", "input", "tap", str(x), str(y)], None, 15)
                output = (proc.stdout or proc.stderr or "").strip()
            elif action == "swipe":
                coords = [step.get(key) for key in ("x1", "y1", "x2", "y2")]
                duration = step.get("duration_ms", 350)
                if any(isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= 10000 for v in coords) or isinstance(duration, bool) or not isinstance(duration, int) or not 1 <= duration <= 5000:
                    raise AndroidAppError(f"Step {index}: swipe coordinates/duration are outside allowed limits.")
                proc = self._run([adb, "-s", serial, "shell", "input", "swipe", *[str(v) for v in coords], str(duration)], None, 15)
                output = (proc.stdout or proc.stderr or "").strip()
            elif action == "text":
                value = step.get("value")
                if not isinstance(value, str) or not 1 <= len(value) <= 200 or not re.fullmatch(r"[A-Za-z0-9 _@.+-]+", value):
                    raise AndroidAppError(f"Step {index}: text is limited to 1-200 safe ASCII characters.")
                proc = self._run([adb, "-s", serial, "shell", "input", "text", value.replace(" ", "%s")], None, 15)
                output = (proc.stdout or proc.stderr or "").strip()
            elif action == "key":
                key = step.get("key")
                keycodes = {"BACK": "4", "HOME": "3", "ENTER": "66", "MENU": "82", "TAB": "61", "DEL": "67"}
                if key not in keycodes:
                    raise AndroidAppError(f"Step {index}: key must be one of {', '.join(keycodes)}.")
                proc = self._run([adb, "-s", serial, "shell", "input", "keyevent", keycodes[key]], None, 15)
                output = (proc.stdout or proc.stderr or "").strip()
            elif action == "wait":
                seconds = step.get("seconds", 1)
                if isinstance(seconds, bool) or not isinstance(seconds, (int, float)) or not 0 <= seconds <= 10:
                    raise AndroidAppError(f"Step {index}: wait seconds must be 0-10.")
                time.sleep(float(seconds))
            elif action in {"assert_text", "assert_resource_id"}:
                expected = step.get("value")
                if not isinstance(expected, str) or not 1 <= len(expected) <= 300:
                    raise AndroidAppError(f"Step {index}: assertion value must contain 1-300 characters.")
                nodes = self._ui_hierarchy(adb, serial)
                keys = ("text", "content_description") if action == "assert_text" else ("resource_id",)
                matched = any(expected.casefold() in node[key].casefold() for node in nodes for key in keys)
                if not matched:
                    raise AndroidAppError(f"UI assertion failed at step {index}: {action} did not find {expected!r}.")
                output = f"Matched {expected!r} in {len(nodes)} visible UI nodes."
            elif action == "assert_no_crash":
                _, metadata = self._metadata(project_id)
                log = self._run([adb, "-s", serial, "logcat", "-d", "-t", "500", "-s", "AndroidRuntime:E"], None, 20)
                log_text = log.stdout or ""
                fatal = "FATAL EXCEPTION" in log_text and metadata["package_name"] in log_text
                if fatal:
                    raise AndroidAppError("Crash assertion failed: AndroidRuntime reports FATAL EXCEPTION.")
                output = "No FATAL EXCEPTION found in the last 500 logcat lines."
            if action not in {"wait", "assert_text", "assert_resource_id", "assert_no_crash"} and proc.returncode != 0:
                raise AndroidAppError(f"UI action {action} failed at step {index}: {(proc.stderr or proc.stdout)[-500:]}")
            outcomes.append({"step": index, "action": action, "status": "passed", "detail": output[:500]})
        return {"schema": "nodo.android.ui-test.v1", "status": "passed", "device_id": serial, "steps_total": len(steps), "steps_passed": len(outcomes), "steps": outcomes, "note": "Coordinate taps are device-specific. Prefer assert_text/assert_resource_id for stable checks; these tests are not a substitute for accessibility and full regression review."}

    def logcat_errors(self, project_id: Any, device_id: Any, allow_physical_device: Any = False) -> dict[str, Any]:
        _, metadata = self._metadata(project_id)
        adb, serial = self._device(device_id, allow_physical_device)
        proc = self._run([adb, "-s", serial, "logcat", "-d", "-t", "800", "-s", "AndroidRuntime:E"], None, 25)
        if proc.returncode:
            raise AndroidAppError("Could not collect Android crash logs.")
        raw = (proc.stdout or "")[-12000:]
        package = metadata["package_name"]
        lines = raw.splitlines()
        filtered = []
        include = False
        for line in lines:
            if "FATAL EXCEPTION" in line and package in raw:
                include = True
            if include:
                filtered.append(line)
                if len(filtered) >= 120:
                    break
        return {"schema": "nodo.android.logcat.v1", "device_id": serial, "package_name": package, "fatal_exception_found": any("FATAL EXCEPTION" in line for line in lines), "crash_excerpt": "\n".join(filtered)[-10000:], "logcat_scope": "AndroidRuntime errors only; last 800 lines; not a complete device log"}

    def smoke_test(self, project_id: Any, device_id: Any, variant: Any = "debug", build_first: Any = True, allow_physical_device: Any = False, approve_sensitive_permissions: Any = False) -> dict[str, Any]:
        if not isinstance(build_first, bool):
            raise AndroidAppError("build_first must be boolean.")
        build_report = self.build(project_id, variant, approve_sensitive_permissions=approve_sensitive_permissions) if build_first else None
        install_report = self.install(project_id, device_id, variant, allow_physical_device)
        launch_report = self.launch(project_id, device_id, variant, allow_physical_device)
        time.sleep(1.0)
        capture_report = self.capture(project_id, device_id, allow_physical_device)
        adb, serial = self._device(device_id, allow_physical_device)
        nodes = self._ui_hierarchy(adb, serial)
        logs = self.logcat_errors(project_id, device_id, allow_physical_device)
        accessibility = {"title_visible": any("nodo-app-title" in n["content_description"] for n in nodes), "test_button_visible": any("nodo-test-button" in n["content_description"] for n in nodes)}
        status = "passed" if not logs["fatal_exception_found"] and accessibility["title_visible"] and accessibility["test_button_visible"] else "needs_attention"
        screenshot_base64 = capture_report.pop("screenshot_base64", None)
        return {
            "schema": "nodo.android.smoke-test.v1", "status": status, "project_id": self._project_id(project_id),
            "device_id": serial, "build": build_report, "install": install_report, "launch": launch_report,
            "capture": capture_report, "screenshot_mime_type": "image/png", "screenshot_base64": screenshot_base64,
            "visible_ui_nodes": nodes[:120], "accessibility_checks": accessibility,
            "crash_check": {"fatal_exception_found": logs["fatal_exception_found"], "excerpt": logs["crash_excerpt"]},
            "checks": ["APK build/integrity" if build_first else "existing APK selected", "install", "launch", "screenshot", "UI hierarchy", "starter accessibility labels", "AndroidRuntime fatal exception"],
            "note": "Smoke test is not a complete functional, security, compatibility or Play Store release test.",
        }
