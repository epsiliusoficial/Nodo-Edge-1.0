from __future__ import annotations

import io
import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from nodo_edge.marketplace import ConnectorMarketplace, MarketplaceError
from nodo_edge.signing import generate_keypair, sign_connector_package, trust_public_key
from nodo_edge.plugins import ConnectorPackageInspector


def _make_package(root: Path, *, version: str = "1.2.3", sdk_min: str = "0.7.0", sdk_max: str = "10.0.0") -> Path:
    package = root / "sensor-bridge"
    package.mkdir(parents=True)
    manifest = {
        "id": "sensor-bridge", "name": "Sensor Bridge", "version": version,
        "description": "Read-only example connector", "protocol": "http",
        "entrypoint": "connector.py:Connector", "capabilities": ["telemetry.read"],
        "permissions": ["telemetry:read"], "publisher": "NODO Test Publisher",
        "license": "MIT", "nodo_sdk_min": sdk_min, "nodo_sdk_max": sdk_max,
    }
    (package / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    (package / "connector.py").write_text(
        "class Connector:\n    def health(self):\n        return {'status': 'ok'}\n", encoding="utf-8"
    )
    (package / "requirements.txt").write_text("requests==2.31.0\nhttpx>=0.25\n", encoding="utf-8")
    return package


def _zip_dir(package: Path) -> bytes:
    target = io.BytesIO()
    with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(package.rglob("*")):
            if path.is_file():
                archive.write(path, path.relative_to(package).as_posix())
    return target.getvalue()


class MarketplaceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.data = self.root / "data"
        self.data.mkdir()
        self.trusted = self.data / "trusted_publishers"
        self.market = ConnectorMarketplace(self.data, self.trusted)
        self.source = self.root / "source"
        self.source.mkdir()
        self.package = _make_package(self.source)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_unsigned_package_is_quarantined_and_never_executed(self) -> None:
        result = self.market.import_archive(_zip_dir(self.package))
        self.assertEqual("sensor-bridge@1.2.3", result["package_key"])
        self.assertEqual("quarantined_untrusted", result["lifecycle"])
        self.assertFalse(result["execution_enabled"])
        catalog = self.market.list_packages()
        self.assertEqual(1, len(catalog["quarantine"]))
        self.assertEqual([], catalog["catalog"])
        with self.assertRaises(MarketplaceError):
            self.market.promote("sensor-bridge@1.2.3")

    def test_signed_trusted_package_can_be_promoted_without_execution(self) -> None:
        private = self.root / "publisher-private.pem"
        public = self.root / "publisher-public.pem"
        generate_keypair(private, public, b"long-test-publisher-password")
        trust_public_key(public, self.trusted)
        sign_connector_package(self.package, private, public, b"long-test-publisher-password")
        result = self.market.import_archive(_zip_dir(self.package))
        self.assertEqual("quarantined_verified", result["lifecycle"])
        promoted = self.market.promote("sensor-bridge@1.2.3")
        self.assertEqual("catalog", promoted["lifecycle"])
        self.assertFalse(promoted["execution_enabled"])
        self.assertEqual([], self.market.list_packages()["quarantine"])
        self.assertEqual(1, len(self.market.list_packages()["catalog"]))

    def test_archive_traversal_is_rejected(self) -> None:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("manifest.json", json.dumps({"id": "sensor-bridge"}))
            archive.writestr("../escape.txt", "bad")
        with self.assertRaisesRegex(MarketplaceError, "traversal"):
            self.market.import_archive(buffer.getvalue())
        self.assertFalse((self.data / "escape.txt").exists())

    def test_archive_symlink_is_rejected(self) -> None:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("manifest.json", "{}")
            info = zipfile.ZipInfo("evil.py")
            info.create_system = 3
            info.external_attr = (0o120777 << 16)
            archive.writestr(info, "../../outside")
        with self.assertRaisesRegex(MarketplaceError, "Symbolic links"):
            self.market.import_archive(buffer.getvalue())

    def test_compression_bomb_ratio_is_rejected(self) -> None:
        buffer = io.BytesIO()
        manifest = json.dumps({
            "id": "sensor-bridge", "name": "A", "version": "1.2.3", "description": "",
            "protocol": "http", "capabilities": ["telemetry.read"], "permissions": [],
        })
        with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
            archive.writestr("manifest.json", manifest)
            archive.writestr("huge.txt", "0" * 100_000)
        with self.assertRaisesRegex(MarketplaceError, "compression ratio"):
            self.market.import_archive(buffer.getvalue())

    def test_duplicate_archive_paths_are_rejected(self) -> None:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("manifest.json", "{}")
            archive.writestr("MANIFEST.JSON", "{}")
        with self.assertRaisesRegex(MarketplaceError, "duplicate"):
            self.market.import_archive(buffer.getvalue())

    def test_sdk_incompatible_package_is_quarantined(self) -> None:
        incompatible_root = self.root / "older"
        incompatible_root.mkdir()
        package = _make_package(incompatible_root, sdk_min="9.0.0", sdk_max="10.0.0")
        market = ConnectorMarketplace(self.root / "data-old", self.root / "data-old" / "trusted")
        result = market.import_archive(_zip_dir(package))
        self.assertEqual("incompatible", result["compatibility"]["status"])
        self.assertEqual("quarantined_incompatible", result["lifecycle"])

    def test_sbom_lists_exact_and_unresolved_dependency_constraints(self) -> None:
        result = self.market.import_archive(_zip_dir(self.package))
        sbom = self.market.sbom(result["package_key"])
        self.assertEqual("CycloneDX", sbom["bomFormat"])
        components = {item["name"]: item for item in sbom["components"]}
        self.assertEqual("2.31.0", components["requests"]["version"])
        self.assertNotIn("version", components["httpx"])
        self.assertEqual("false", next(p["value"] for p in sbom["metadata"]["properties"] if p["name"] == "nodo:plugins-executed"))

    def test_advisory_audit_matches_only_exact_pinned_dependencies(self) -> None:
        result = self.market.import_archive(_zip_dir(self.package))
        update = self.market.set_advisory_feed({
            "schema_version": "1.0",
            "advisories": [{
                "id": "CVE-2099-0001", "package": "Requests", "affected_versions": ["2.31.0"],
                "severity": "high", "summary": "Test advisory", "url": "https://example.invalid/advisory",
            }],
        })
        self.assertEqual(1, update["advisories"])
        audit = self.market.audit(result["package_key"])
        self.assertEqual("matches_found", audit["status"])
        self.assertEqual("2.31.0", audit["matches"][0]["version"])
        self.assertIn("httpx", audit["unresolved"])
        self.assertIn("exact-pinned", audit["coverage"])

    def test_invalid_advisory_feed_is_rejected(self) -> None:
        with self.assertRaises(MarketplaceError):
            self.market.set_advisory_feed({"schema_version": "1.0", "advisories": [{"id": "bad", "package": "x", "affected_versions": [], "severity": "critical"}]})
        self.assertFalse(self.market.auditor.feed_path.exists())

    def test_listing_tolerates_malformed_sdk_range_in_local_quarantine(self) -> None:
        folder = self.market.quarantine / "broken-package"
        folder.mkdir()
        (folder / "manifest.json").write_text(json.dumps({"id": "broken-package", "nodo_sdk_min": "9" * 1000}), encoding="utf-8")
        result = self.market.list_packages()
        self.assertEqual("invalid_manifest", result["quarantine"][0]["status"])

    def test_missing_feed_is_not_misreported_as_clean(self) -> None:
        result = self.market.import_archive(_zip_dir(self.package))
        audit = self.market.audit(result["package_key"])
        self.assertEqual("not_checked", audit["status"])
        self.assertEqual("not_configured", audit["feed_status"])
        self.assertIn("no significa que no existan vulnerabilidades", audit["note"])

    def test_conflicting_dependency_constraints_are_unresolved(self) -> None:
        (self.package / "pyproject.toml").write_text(
            "[project]\nname='sensor-bridge'\nversion='1.2.3'\ndependencies=['requests>=2.0']\n",
            encoding="utf-8",
        )
        result = self.market.import_archive(_zip_dir(self.package))
        self.market.set_advisory_feed({"schema_version": "1.0", "advisories": [{
            "id": "CVE-CONFLICT", "package": "requests", "affected_versions": ["2.31.0"], "severity": "high",
        }]})
        audit = self.market.audit(result["package_key"])
        self.assertEqual([], audit["matches"])
        self.assertIn("requests", audit["unresolved"])

    def test_signature_covers_sdk_compatibility_fields(self) -> None:
        private = self.root / "publisher-private.pem"
        public = self.root / "publisher-public.pem"
        generate_keypair(private, public, b"long-test-publisher-password")
        trust_public_key(public, self.trusted)
        sign_connector_package(self.package, private, public, b"long-test-publisher-password")
        manifest_path = self.package / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["nodo_sdk_min"] = "0.9.0"
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        inspection = ConnectorPackageInspector(self.source, self.trusted).inspect("sensor-bridge")
        self.assertEqual("signature_invalid", inspection["publisher_signature"]["status"])

    def test_archive_with_overlong_path_is_rejected(self) -> None:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("manifest.json", "{}")
            archive.writestr("a" * 181 + "/file.txt", "data")
        with self.assertRaisesRegex(MarketplaceError, "path safety limits"):
            self.market.import_archive(buffer.getvalue())

    def test_entrypoint_must_exist_inside_the_package(self) -> None:
        manifest_path = self.package / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["entrypoint"] = "missing.py:Connector"
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        with self.assertRaisesRegex(MarketplaceError, "entrypoint"):
            self.market.import_archive(_zip_dir(self.package))

    def test_manifest_rejects_unbounded_semver_parts(self) -> None:
        manifest_path = self.package / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["version"] = "9" * 100 + ".1.0"
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        with self.assertRaisesRegex(MarketplaceError, "version must use"):
            self.market.import_archive(_zip_dir(self.package))

    def test_archive_file_directory_collision_is_rejected(self) -> None:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("manifest.json", "{}")
            archive.writestr("connector.py", "not a directory")
            archive.writestr("connector.py/payload.txt", "collision")
        with self.assertRaisesRegex(MarketplaceError, "file/directory path collision"):
            self.market.import_archive(buffer.getvalue())

    def test_oversized_archive_is_rejected(self) -> None:
        with self.assertRaisesRegex(MarketplaceError, "12 MiB"):
            self.market.import_archive(b"0" * (12 * 1024 * 1024 + 1))


if __name__ == "__main__":
    unittest.main()
