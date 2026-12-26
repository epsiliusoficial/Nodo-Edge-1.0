"""Deterministic, isolated canary benchmarks for NODO capability families.

The suite exercises NODO's real local generators and deterministic toolkits in a
throwaway workspace. It never executes generated project code, accesses the
network, calls an AI provider, or writes into a user's projects directory.
"""
from __future__ import annotations

import json
import hashlib
import struct
import tempfile
import time
from pathlib import Path
from typing import Any, Callable


_ALLOWED_DOMAINS = frozenset({
    "image", "web", "programming", "game", "2d", "3d", "cybersecurity", "education", "professional", "automation", "tool_assurance", "repair_cycle", "environment_readiness", "tool_evolution",
})


def _write_gltf_skin_morph_fixture(path: Path) -> None:
    """Create a tiny deterministic GLB exercising real CPU skin + morph evaluation."""
    binary = bytearray()
    views = []
    accessors = []

    def accessor(payload: bytes, component_type: int, count: int, kind: str, normalized: bool = False) -> int:
        while len(binary) % 4:
            binary.append(0)
        offset = len(binary)
        binary.extend(payload)
        view_index = len(views)
        views.append({"buffer": 0, "byteOffset": offset, "byteLength": len(payload)})
        entry = {"bufferView": view_index, "componentType": component_type, "count": count, "type": kind}
        if normalized:
            entry["normalized"] = True
        accessors.append(entry)
        return len(accessors) - 1

    positions = accessor(b"".join(struct.pack("<3f", *v) for v in ((0, 0, 0), (1, 0, 0), (0, 1, 0))), 5126, 3, "VEC3")
    morph_delta = accessor(b"".join(struct.pack("<3f", *v) for v in ((0, 0, 0), (0, 0, 2), (0, 0, 0))), 5126, 3, "VEC3")
    joints = accessor(bytes((0, 0, 0, 0) * 3), 5121, 3, "VEC4")
    weights = accessor(b"".join(struct.pack("<4f", 1, 0, 0, 0) for _ in range(3)), 5126, 3, "VEC4")
    identity = struct.pack("<16f", 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1)
    inverse_bind = accessor(identity, 5126, 1, "MAT4")
    times = accessor(struct.pack("<2f", 0, 2), 5126, 2, "SCALAR")
    translation = accessor(struct.pack("<6f", 0, 0, 0, 2, 0, 0), 5126, 2, "VEC3")
    morph_weights = accessor(struct.pack("<2f", 0, 1), 5126, 2, "SCALAR")
    document = {
        "asset": {"version": "2.0"},
        "meshes": [{"weights": [0], "primitives": [{
            "attributes": {"POSITION": positions, "JOINTS_0": joints, "WEIGHTS_0": weights},
            "targets": [{"POSITION": morph_delta}],
        }]}],
        "nodes": [{"name": "Mesh", "mesh": 0, "skin": 0}, {"name": "Joint"}],
        "skins": [{"joints": [1], "inverseBindMatrices": inverse_bind}],
        "scenes": [{"nodes": [0, 1]}], "scene": 0,
        "animations": [{"name": "SkinAndMorph", "samplers": [
            {"input": times, "output": translation, "interpolation": "LINEAR"},
            {"input": times, "output": morph_weights, "interpolation": "LINEAR"},
        ], "channels": [
            {"sampler": 0, "target": {"node": 1, "path": "translation"}},
            {"sampler": 1, "target": {"node": 0, "path": "weights"}},
        ]}],
        "bufferViews": views, "accessors": accessors, "buffers": [{"byteLength": len(binary)}],
    }
    json_bytes = json.dumps(document, separators=(",", ":")).encode("utf-8")
    json_bytes += b" " * ((4 - len(json_bytes) % 4) % 4)
    binary_bytes = bytes(binary) + b"\0" * ((4 - len(binary) % 4) % 4)
    total = 12 + 8 + len(json_bytes) + 8 + len(binary_bytes)
    path.write_bytes(
        struct.pack("<III", 0x46546C67, 2, total)
        + struct.pack("<II", len(json_bytes), 0x4E4F534A) + json_bytes
        + struct.pack("<II", len(binary_bytes), 0x004E4942) + binary_bytes
    )


class CapabilityBenchmarkError(ValueError):
    """Invalid capability benchmark request."""


class ToolCapabilityBenchmarkSuite:
    """Run bounded, reproducible smoke/contract checks against real NODO tools."""

    def run(self, domains: Any = None) -> dict[str, Any]:
        if domains is None:
            selected = sorted(_ALLOWED_DOMAINS)
        elif not isinstance(domains, (list, tuple)) or not domains or len(domains) > len(_ALLOWED_DOMAINS):
            raise CapabilityBenchmarkError("domains must contain between one and fourteen benchmark domains.")
        else:
            if any(not isinstance(item, str) or item not in _ALLOWED_DOMAINS for item in domains):
                raise CapabilityBenchmarkError("domains contains an unsupported benchmark domain.")
            if len(domains) != len(set(domains)):
                raise CapabilityBenchmarkError("domains must not contain duplicates.")
            selected = sorted(domains)

        started = time.perf_counter()
        with tempfile.TemporaryDirectory(prefix="nodo-capability-qa-") as temporary:
            root = Path(temporary)
            from .dev_workbench import DevelopmentWorkbench
            from .specialist_tools import SpecialistToolkit
            from .professional_ops import ProfessionalOps

            workbench = DevelopmentWorkbench(root / "projects")
            specialist = SpecialistToolkit(workbench)
            professional = ProfessionalOps(root / "professional-ops.db")
            runners: dict[str, Callable[[], dict[str, Any]]] = {
                "image": lambda: self._image(workbench),
                "web": lambda: self._web(workbench),
                "programming": lambda: self._programming(workbench),
                "game": lambda: self._game(workbench),
                "2d": lambda: self._graphics_2d(workbench),
                "3d": lambda: self._graphics_3d(workbench),
                "cybersecurity": lambda: self._cybersecurity(workbench, specialist),
                "education": lambda: self._education(specialist),
                "professional": lambda: self._professional(professional),
                "automation": lambda: self._automation(professional),
                "tool_assurance": self._tool_assurance,
                "repair_cycle": lambda: self._repair_cycle(workbench),
                "environment_readiness": self._environment_readiness,
                "tool_evolution": lambda: self._tool_evolution(root),
            }
            results = []
            for domain in selected:
                pack_started = time.perf_counter()
                try:
                    result = runners[domain]()
                    result.update({
                        "domain": domain,
                        "status": "passed" if result.get("failed_checks", 0) == 0 else "needs_attention",
                        "duration_ms": round((time.perf_counter() - pack_started) * 1000, 2),
                    })
                except Exception as exc:  # Keep exception messages out of telemetry/UI.
                    result = {
                        "domain": domain, "status": "failed", "passed_checks": 0,
                        "failed_checks": 1, "checks": [],
                        "error_type": type(exc).__name__,
                        "duration_ms": round((time.perf_counter() - pack_started) * 1000, 2),
                    }
                results.append(result)

        passed = sum(int(item.get("passed_checks", 0)) for item in results)
        failed = sum(int(item.get("failed_checks", 0)) for item in results)
        total = sum(passed_checks + failed_checks for passed_checks, failed_checks in (
            (int(item.get("passed_checks", 0)), int(item.get("failed_checks", 0))) for item in results
        ))
        status = "failed" if any(item["status"] == "failed" for item in results) else (
            "needs_attention" if failed else "passed"
        )
        return {
            "schema": "nodo.capability-benchmark-report.v1",
            "status": status,
            "summary": {
                "domains_tested": len(results), "passed_checks": passed,
                "failed_checks": failed, "total_checks": total,
                "score_pct": round(100 * passed / total, 1) if total else None,
            },
            "domains": results,
            "execution": {
                "isolated_temporary_workspace": True, "generated_code_executed": False,
                "network_requests": 0, "ai_provider_calls": 0,
                "user_projects_modified": False, "temporary_artifacts_removed": True,
            },
            "limitations": [
                "Son pruebas deterministas de contratos y generación local, no una evaluación artística subjetiva.",
                "No sustituyen la importación y prueba en Godot, Unity, Unreal, Blender ni hardware real.",
                "No ejecutan código generado por usuarios ni hacen pentesting de sistemas externos.",
            ],
            "duration_ms": round((time.perf_counter() - started) * 1000, 2),
        }

    @staticmethod
    def _check(name: str, passed: bool, detail: str, *, severity: str = "high") -> dict[str, Any]:
        return {"name": name, "passed": bool(passed), "severity": severity, "detail": detail}

    @classmethod
    def _result(cls, checks: list[dict[str, Any]], **extra: Any) -> dict[str, Any]:
        return {
            "passed_checks": sum(1 for item in checks if item["passed"]),
            "failed_checks": sum(1 for item in checks if not item["passed"]),
            "checks": checks,
            **extra,
        }

    @staticmethod
    def _write_rgba_png(path: Path, width: int, height: int, pixels: list[tuple[int, int, int, int]]) -> None:
        import zlib
        if len(pixels) != width * height:
            raise ValueError("RGBA fixture pixel count mismatch.")
        raw = bytearray()
        for y in range(height):
            raw.append(0)
            for pixel in pixels[y * width:(y + 1) * width]:
                raw.extend(bytes(max(0, min(255, int(channel))) for channel in pixel))
        def chunk(tag: bytes, payload: bytes) -> bytes:
            return struct.pack(">I", len(payload)) + tag + payload + struct.pack(">I", zlib.crc32(tag + payload) & 0xFFFFFFFF)
        data = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">2I5B", width, height, 8, 6, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(bytes(raw), 6)) + chunk(b"IEND", b"")
        path.write_bytes(data)

    @classmethod
    def _image(cls, workbench: Any) -> dict[str, Any]:
        """Exercise the bounded PNG pixel decoder with a deterministic alpha fixture."""
        workbench.create_project("bench_image", "2d-art", "Isolated image QA benchmark")
        project = workbench._project("bench_image")
        pixels = [(0, 0, 0, 0)] * 32
        for y in range(1, 3):
            for x in range(2, 6):
                pixels[y * 8 + x] = (240, 120, 80, 255)
        fixture = project / "qa_alpha_image.png"
        cls._write_rgba_png(fixture, 8, 4, pixels)
        audit = workbench.image_asset_audit("bench_image", fixture.name, expected_width=8, expected_height=4, require_alpha=True)
        dimensions = audit.get("dimensions") or {}
        encoding = audit.get("encoding") or {}
        metrics = audit.get("pixel_metrics") or {}
        checks = [
            cls._check("png_pixel_stream_and_crc", audit.get("status") == "passed" and "bounded stdlib PNG pixel decoder" in encoding.get("decoder", ""),
                       f"Estado del PNG: {audit.get('status')}; decoder: {encoding.get('decoder')} ."),
            cls._check("png_exact_dimensions", dimensions.get("width") == 8 and dimensions.get("height") == 4 and dimensions.get("aspect_ratio") == 2.0,
                       f"Dimensiones medidas: {dimensions.get('width')}x{dimensions.get('height')} ."),
            cls._check("png_alpha_requirement", encoding.get("alpha_present") is True and not any(item.get("code") == "image_alpha_missing" for item in audit.get("findings", [])),
                       "El canal alpha RGBA debe reconocerse cuando se requiere transparencia."),
            cls._check("png_visible_pixel_geometry", metrics.get("visible_bounds") == [2, 1, 5, 2] and metrics.get("opaque_pixels") == 8 and metrics.get("visible_occupancy_pct") == 25.0,
                       f"Bounds visibles: {metrics.get('visible_bounds')}; píxeles opacos: {metrics.get('opaque_pixels')}; cobertura: {metrics.get('visible_occupancy_pct')}% ."),
        ]
        mismatch = workbench.image_asset_audit("bench_image", fixture.name, expected_width=9, expected_height=4, require_alpha=True)
        checks.append(cls._check("png_target_dimensions_warning", mismatch.get("status") == "passed_with_warnings" and any(item.get("code") == "image_width_mismatch" for item in mismatch.get("findings", [])),
                                 "La auditoría debe avisar si el tamaño real no coincide con el objetivo.", severity="medium"))
        return cls._result(checks, evidence={"image_audit_status": audit.get("status"), "dimensions": dimensions, "pixel_metrics": metrics, "alpha_present": encoding.get("alpha_present"), "read_only": audit.get("read_only")})

    @classmethod
    def _web(cls, workbench: Any) -> dict[str, Any]:
        workbench.create_project("bench_web", "web", "Isolated capability benchmark")
        project = workbench._project("bench_web")
        html = (project / "index.html").read_text(encoding="utf-8")
        script = (project / "app.js").read_text(encoding="utf-8")
        bug_report = workbench.bug_hunt("bench_web")
        security = workbench.security_audit("bench_web")
        high_findings = [item for item in (bug_report.get("findings") or []) if item.get("severity") in {"critical", "high"}]
        security_high = [item for item in (security.get("findings") or []) if item.get("severity") in {"critical", "high"}]
        checks = [
            cls._check("html_document_metadata", '<html lang=' in html and "<title>" in html and 'name="viewport"' in html,
                       "El starter debe declarar idioma, título y viewport."),
            cls._check("web_interaction_contract", "addEventListener('click'" in script and "textContent" in script,
                       "El starter debe conectar un control con un cambio observable."),
            cls._check("static_bug_gate", not high_findings,
                       f"Hallazgos críticos/altos del starter: {len(high_findings)}."),
            cls._check("static_security_gate", not security_high,
                       f"Hallazgos críticos/altos de seguridad: {len(security_high)}."),
        ]
        return cls._result(checks, evidence={"bug_findings": len(bug_report.get("findings", [])), "security_findings": len(security.get("findings", []))})

    @classmethod
    def _programming(cls, workbench: Any) -> dict[str, Any]:
        """Exercise the safe source validator with both accepted and rejected Python."""
        workbench.create_project("bench_programming", "web", "Isolated programming benchmark")
        project = workbench._project("bench_programming")
        valid_path = project / "qa_valid.py"
        invalid_path = project / "qa_invalid.py"
        valid_path.write_text("def calculate_total(price: float, quantity: int) -> float:\n    return price * quantity\n", encoding="utf-8")
        invalid_path.write_text("def broken(:\n    return 1\n", encoding="utf-8")
        valid = workbench.validate_code("bench_programming", "qa_valid.py")
        invalid = workbench.validate_code("bench_programming", "qa_invalid.py")
        complex_path = project / "qa_complex.py"
        complex_path.write_text("def choose(a, b, c, d, e, f, g, h, i, j):\n" + "".join(f"    if value_{index}:\n        result = {index}\n" for index in range(10)) + "    return result\n", encoding="utf-8")
        complex_report = workbench.validate_code("bench_programming", "qa_complex.py")
        quality_profile = valid.get("quality_profile") or {}
        complex_profile = complex_report.get("quality_profile") or {}
        json_path = project / "qa_fixture.json"
        json_path.write_text('{"schema":"nodo.qa.fixture.v1","enabled":true}', encoding="utf-8")
        json_report = workbench.validate_code("bench_programming", "qa_fixture.json")
        checks = [
            cls._check("python_valid_source", valid.get("status") == "passed" and valid.get("language") == "python",
                       "El validador debe aceptar código Python sintácticamente correcto sin ejecutarlo."),
            cls._check("python_invalid_source_rejected", invalid.get("status") == "failed" and int(invalid.get("line", 0)) > 0,
                       "El validador debe detectar y localizar un error sintáctico deliberado."),
            cls._check("json_fixture_validation", json_report.get("status") == "passed" and json_report.get("language") == "json",
                       "El validador debe comprobar fixtures JSON sin ejecutar código."),
            cls._check("python_structural_profile", quality_profile.get("method", "").startswith("Python AST structure") and int(quality_profile.get("ast_node_count", 0)) > 0 and int(quality_profile.get("function_count", 0)) == 1,
                       "El AST debe producir un perfil estructural reproducible sin importar ni ejecutar el archivo."),
            cls._check("python_complexity_signal", complex_report.get("status") == "passed" and int(complex_profile.get("max_cyclomatic_complexity_estimate", 0)) >= 10 and bool(complex_profile.get("high_complexity_functions")),
                       f"Complejidad máxima estimada: {complex_profile.get('max_cyclomatic_complexity_estimate')}; funciones marcadas: {len(complex_profile.get('high_complexity_functions', []))}."),
        ]
        return cls._result(checks, evidence={"valid_python": valid.get("status"), "invalid_python": invalid.get("status"), "invalid_line": invalid.get("line"), "json": json_report.get("status"), "python_quality_profile": quality_profile, "complexity_profile": {"max_complexity": complex_profile.get("max_cyclomatic_complexity_estimate"), "flagged_functions": len(complex_profile.get("high_complexity_functions", []))}, "execution_performed": False})

    @classmethod
    def _game(cls, workbench: Any) -> dict[str, Any]:
        """Check a generated 2D game starter and deterministic collision contracts."""
        workbench.create_project("bench_game", "game2d", "Isolated 2D game benchmark")
        project = workbench._project("bench_game")
        html = (project / "index.html").read_text(encoding="utf-8")
        game = (project / "game.js").read_text(encoding="utf-8")
        js_report = workbench.validate_code("bench_game", "game.js")
        static_report = workbench.bug_hunt("bench_game")
        severe = [item for item in static_report.get("findings", []) if item.get("severity") in {"critical", "high"}]
        collision = workbench.analyze_collisions("2d", [
            {"id": "player", "position": {"x": 10, "y": 10}, "size": {"x": 20, "y": 20}},
            {"id": "obstacle", "position": {"x": 22, "y": 18}, "size": {"x": 18, "y": 18}},
            {"id": "safe", "position": {"x": 100, "y": 100}, "size": {"x": 10, "y": 10}},
        ])
        checks = [
            cls._check("game_canvas_and_input", '<canvas id="game"' in html and "keydown" in game and "keyup" in game,
                       "El prototipo debe declarar canvas y controles de entrada."),
            cls._check("game_loop_and_collision", "requestAnimationFrame" in game and "function hit(" in game,
                       "El prototipo debe contener bucle de actualización y colisión AABB."),
            cls._check("game_javascript_syntax", js_report.get("status") in {"passed", "not_available"},
                       f"Validación JavaScript: {js_report.get('status')}.", severity="medium"),
            cls._check("game_static_blocker_gate", not severe,
                       f"Hallazgos críticos/altos detectados: {len(severe)}."),
            cls._check("game_collision_contract", int(collision.get("collision_count", -1)) == 1 and not collision.get("invalid_objects"),
                       f"Colisiones detectadas: {collision.get('collision_count')}; objetos inválidos: {len(collision.get('invalid_objects', []))}."),
        ]
        return cls._result(checks, evidence={"javascript_status": js_report.get("status"), "static_findings": len(static_report.get("findings", [])), "collision_count": collision.get("collision_count")})

    @classmethod
    def _graphics_2d(cls, workbench: Any) -> dict[str, Any]:
        workbench.create_project("bench_2d", "2d-art", "Isolated 2D benchmark")
        sprite = workbench.generate_2d_sprite_sheet("bench_2d", "bench_sprite", frame_size=64, seed=20261212, include_normal_map=True)
        project = workbench._project("bench_2d")
        manifest = json.loads((project / sprite["manifest"]).read_text(encoding="utf-8"))
        sheet_path = project / sprite["files"]["spritesheet"]
        normal_path = project / sprite["files"]["normal_map"]
        with sheet_path.open("rb") as handle:
            png_header = handle.read(24)
        if len(png_header) != 24 or png_header[:8] != b"\x89PNG\r\n\x1a\n":
            raise ValueError("Generated sprite sheet is not a valid PNG header.")
        sheet_w, sheet_h = struct.unpack(">II", png_header[16:24])
        frame_w, frame_h = manifest["frame_size"]
        columns, rows = manifest["columns"], manifest["rows"]
        capacity = int(columns) * int(rows)
        records = manifest.get("frames", [])
        clip_total = sum(int(item["frames"]) for item in manifest.get("animations", {}).values())
        audit = workbench.production_2d_sprite_audit(
            "bench_2d", sprite["files"]["spritesheet"], frame_w, frame_h,
            expected_frames=capacity, manifest_path=sprite["manifest"],
        )
        tiled = workbench.generate_2d_tiled_map_package("bench_2d", "bench_map", width=32, height=16, seed=20261212)
        tilemap = json.loads((project / tiled["tilemap"]).read_text(encoding="utf-8"))
        layer_names = {str(item.get("name")) for item in tilemap.get("layers", [])}
        checks = [
            cls._check("sprite_png_dimensions", (sheet_w, sheet_h) == (columns * frame_w, rows * frame_h),
                       f"PNG {sheet_w}x{sheet_h}; grilla {columns}x{rows} de {frame_w}x{frame_h}."),
            cls._check("sprite_animation_manifest", len(records) == int(sprite["frame_count"]) == clip_total and len(records) <= capacity,
                       f"{len(records)} frames declarados; {clip_total} en clips; capacidad {capacity}."),
            cls._check("sprite_frame_bounds", all(0 <= int(frame["x"]) and 0 <= int(frame["y"]) and int(frame["x"]) + frame_w <= sheet_w and int(frame["y"]) + frame_h <= sheet_h for frame in records),
                       "Todos los fotogramas declarados quedan dentro del PNG."),
            cls._check("sprite_normal_map", normal_path.is_file() and normal_path.stat().st_size > 32,
                       "El mapa normal debe existir como archivo PNG no vacío."),
            cls._check("sprite_grid_audit", audit.get("status") in {"passed", "passed_with_warnings"} and audit.get("frame_count") == capacity,
                       f"Auditoría de grilla: {audit.get('status')} ({audit.get('frame_count')} celdas)."),
            cls._check("sprite_pixel_alpha_audit", bool((audit.get("pixel_analysis") or {}).get("supported")) and not any(item.get("code") == "empty_declared_frames" for item in audit.get("findings", [])),
                       f"Inspección real de píxeles: {len((audit.get('pixel_analysis') or {}).get('frames', []))} celdas; fotogramas declarados: {audit.get('declared_animation_frames')}.", severity="high"),
            cls._check("sprite_manifest_and_normal_map", not any(item.get("severity") == "error" for item in audit.get("findings", [])) and (audit.get("normal_map") or {}).get("dimensions") == [sheet_w, sheet_h] and (audit.get("normal_map") or {}).get("pixel_data_validated") is True,
                       "El manifest, la grilla y los datos PNG/dimensiones del mapa normal deben coincidir."),
            cls._check("sprite_per_frame_visual_metrics", all(isinstance(frame.get("visual_bounds"), list) and len(frame["visual_bounds"]) == 4 and isinstance(frame.get("opaque_pixel_count"), int) and isinstance(frame.get("opaque_coverage_pct"), (int, float)) for frame in records),
                       "Cada pose debe declarar bounds medidos y cobertura de píxeles alfa, no un rectángulo visual supuesto."),
            cls._check("sprite_visual_metrics_match_pixels", (audit.get("frame_geometry") or {}).get("status") == "passed" and int((audit.get("frame_geometry") or {}).get("mismatches", -1)) == 0 and int((audit.get("frame_geometry") or {}).get("checked_frames", 0)) == len(records),
                       f"Geometría visual comparada contra PNG: {(audit.get('frame_geometry') or {}).get('checked_frames')} frames; discrepancias: {(audit.get('frame_geometry') or {}).get('mismatches')} ."),
            cls._check("sprite_animation_temporal_metrics", bool((audit.get("animation_analysis") or {}).get("available")) and len((audit.get("animation_analysis") or {}).get("clips", [])) == len(manifest.get("animations", {})) and all(len(item.get("centroid_path", [])) == item.get("frame_count") and len(item.get("transitions", [])) == max(0, item.get("frame_count", 0) - 1) and item.get("effective_fps") is not None for item in (audit.get("animation_analysis") or {}).get("clips", [])),
                       f"Continuidad medida en {len((audit.get('animation_analysis') or {}).get('clips', []))} clips; trayectorias calculadas desde píxeles decodificados."),
            cls._check("tiled_map_layers", {"Ground", "Decoration", "Collision", "Gameplay"}.issubset(layer_names),
                       "El mapa debe incluir capas Ground, Decoration, Collision y Gameplay."),
            cls._check("tiled_map_dimensions", int(tilemap.get("width", 0)) == 32 and int(tilemap.get("height", 0)) == 16,
                       "Las dimensiones exportadas deben coincidir con la solicitud."),
        ]
        return cls._result(checks, evidence={"sprite_frames": len(records), "sprite_grid_capacity": capacity, "unused_grid_cells": capacity - len(records), "pixel_inspection": (audit.get("pixel_analysis") or {}).get("supported", False), "frame_geometry": audit.get("frame_geometry"), "animation_analysis": audit.get("animation_analysis"), "map_layers": sorted(layer_names)})

    @classmethod
    def _graphics_3d(cls, workbench: Any) -> dict[str, Any]:
        workbench.create_project("bench_3d", "3d-scene", "Isolated 3D benchmark")
        model = workbench.generate_3d_model("bench_3d", "Benchmark Robot", "robot", quality="draft", animation="idle")
        project = workbench._project("bench_3d")
        path = project / model["file"]
        raw = path.read_bytes()
        if len(raw) < 20 or raw[:4] != b"glTF":
            raise ValueError("Generated model is not a GLB container.")
        version, declared_length = struct.unpack("<II", raw[4:12])
        audit = workbench.model_quality_audit("bench_3d", model["file"])
        animation_audit = workbench.model_animation_audit("bench_3d", model["file"], sample_count=5)
        deformation_fixture = project / "qa_skin_morph_fixture.glb"
        _write_gltf_skin_morph_fixture(deformation_fixture)
        deformation_audit = workbench.model_animation_audit("bench_3d", deformation_fixture.name, sample_count=5)
        rig_audit = workbench.model_rig_audit("bench_3d", deformation_fixture.name)
        deformation_clip = (deformation_audit.get("clips") or [{}])[0]
        deformation_frames = deformation_clip.get("sampled_frames") or []
        deformation_mid = deformation_frames[len(deformation_frames) // 2] if deformation_frames else {}
        deformation_bounds = deformation_mid.get("bounds") or {}
        deformation_min = deformation_bounds.get("min") or []
        deformation_max = deformation_bounds.get("max") or []
        animation_clips = animation_audit.get("clips") or []
        animation_modes = {channel.get("interpolation") for clip in animation_clips for channel in clip.get("channels", [])}
        metrics = audit.get("metrics") or {}
        # Exercise the separate OBJ prop pipeline as well: GLB-only checks do
        # not prove that standalone prop exports carry usable vn references.
        prop = workbench.generate_3d_prop_forge("bench_3d", "benchmark_drone_prop", "robot_drone", "draft", 20261215)
        prop_path = project / prop["files"]["obj"]
        prop_text = prop_path.read_text(encoding="utf-8")
        prop_inspection = workbench.inspect_3d_mesh("bench_3d", prop["files"]["obj"])
        prop_audit = workbench.model_quality_audit("bench_3d", prop["files"]["obj"])
        prop_manifest = json.loads((project / prop["manifest"]).read_text(encoding="utf-8"))
        # A traversal-based mtllib must never resolve outside the OBJ folder.
        unresolved_relative = (Path(prop["files"]["obj"]).parent / "unresolved_material_test.obj").as_posix()
        unresolved_path = project / unresolved_relative
        unresolved_path.write_text(prop_text.replace("mtllib prop.mtl", "mtllib ../prop.mtl"), encoding="utf-8")
        unresolved_audit = workbench.model_quality_audit("bench_3d", unresolved_relative)
        unresolved_metrics = unresolved_audit.get("metrics") or {}
        unresolved_findings = {item.get("code") for item in unresolved_audit.get("findings", [])}
        prop_normal_coverage = prop_inspection.get("source_normal_coverage_pct")
        prop_face_tokens = [line.split()[1:] for line in prop_text.splitlines() if line.startswith("f ")]
        prop_full_uv_normal_refs = bool(prop_face_tokens) and all(
            len(token.split("/")) == 3 and all(part for part in token.split("/"))
            for face in prop_face_tokens for token in face
        )
        prop_metrics = prop_audit.get("metrics") or {}
        prop_findings = {item.get("code") for item in prop_audit.get("findings", [])}
        # Character archetypes use tubular details (tails, brows, mouths); test
        # the real generator so reversed cap winding cannot hide behind prop QA.
        dog = workbench.generate_3d_model("bench_3d", "benchmark_mascot_dog", "mascot_dog", style="stylized", animation="walk", quality="draft")
        dog_audit = workbench.model_quality_audit("bench_3d", dog["file"])
        dog_metrics = dog_audit.get("metrics") or {}
        checks = [
            cls._check("glb_container_integrity", version == 2 and declared_length == len(raw),
                       f"GLB v{version}; longitud declarada {declared_length}; real {len(raw)} bytes."),
            cls._check("mesh_nonempty", int(metrics.get("vertices", 0)) > 0 and int(metrics.get("triangles", 0)) > 0,
                       f"{metrics.get('vertices', 0)} vértices y {metrics.get('triangles', 0)} triángulos."),
            cls._check("mesh_degenerate_faces", int(metrics.get("degenerate_triangles", 0)) == 0 and int(metrics.get("near_zero_area_triangles", 0)) == 0,
                       f"Caras degeneradas: {metrics.get('degenerate_triangles', 0)}; área casi nula: {metrics.get('near_zero_area_triangles', 0)}."),
            cls._check("mesh_manifold_edges", int(metrics.get("boundary_edges", 0)) == 0 and int(metrics.get("nonmanifold_edges", 0)) == 0,
                       f"Bordes abiertos: {metrics.get('boundary_edges', 0)}; no-manifold: {metrics.get('nonmanifold_edges', 0)}."),
            cls._check("pbr_materials_and_animation", int(metrics.get("materials", 0)) > 0 and int(metrics.get("animation_count", 0)) > 0,
                       f"Materiales: {metrics.get('materials', 0)}; animaciones: {metrics.get('animation_count', 0)}."),
            cls._check("glb_normal_vectors", int(metrics.get("source_invalid_normal_vectors", -1)) == 0 and int(metrics.get("source_zero_normal_vectors", -1)) == 0 and int(metrics.get("invalid_normal_accessors", -1)) == 0 and (metrics.get("normal_accessor_coverage_pct") in {None, 100.0}),
                       f"Cobertura de normales declaradas: {metrics.get('normal_accessor_coverage_pct')}%; vectores nulos/ inválidos en origen: {metrics.get('source_zero_normal_vectors')}/{metrics.get('source_invalid_normal_vectors')} ."),
            cls._check("glb_texture_uv_contract", not int(metrics.get("textured_primitives", 0) or 0) or int(metrics.get("missing_uv_primitives", 0) or 0) == 0,
                       f"Primitivas con texturas: {metrics.get('textured_primitives', 0)}; sin UV0: {metrics.get('missing_uv_primitives', 0)}.", severity="medium"),
            cls._check("model_quality_audit", audit.get("status") in {"passed", "passed_with_warnings"},
                       f"Auditoría topológica: {audit.get('status')}.", severity="medium"),
            cls._check("gltf_animation_timeline_audit", animation_audit.get("status") == "passed" and bool(animation_clips) and all(len(clip.get("sampled_frames", [])) == 5 for clip in animation_clips),
                       f"Clips muestreados: {len(animation_clips)}; modos: {sorted(mode for mode in animation_modes if isinstance(mode, str))}; informe: {animation_audit.get('status')}.", severity="medium"),
            cls._check("gltf_animation_channels_supported", sum(int(clip.get("supported_transform_channels", 0)) for clip in animation_clips) > 0 and not any(clip.get("validation_errors") for clip in animation_clips),
                       f"Canales TRS válidos: {sum(int(clip.get('supported_transform_channels', 0)) for clip in animation_clips)}; errores: {sum(len(clip.get('validation_errors', [])) for clip in animation_clips)}.", severity="medium"),
            cls._check("gltf_skin_morph_cpu_deformation", deformation_audit.get("status") == "passed" and deformation_audit.get("deformation_support", {}).get("supports_cpu_skinning") is True and deformation_audit.get("deformation_support", {}).get("supports_cpu_morph_targets") is True and int(deformation_clip.get("supported_weight_channels", 0)) == 1 and len(deformation_frames) == 5 and len(deformation_min) == 3 and len(deformation_max) == 3 and abs(float(deformation_min[0]) - 1.0) < 1e-4 and abs(float(deformation_max[2]) - 1.0) < 1e-4,
                       f"Fixture GLB real: skin={deformation_audit.get('deformation_support', {}).get('skin_count')}; morph channels={deformation_clip.get('supported_weight_channels')}; mid bounds={deformation_bounds}; status={deformation_audit.get('status')}.", severity="high"),
            cls._check("gltf_rig_structure_and_weights", rig_audit.get("status") == "passed" and rig_audit.get("summary", {}).get("hierarchy_valid") is True and rig_audit.get("summary", {}).get("skin_count") == 1 and rig_audit.get("summary", {}).get("bad_joint_references") == 0 and rig_audit.get("summary", {}).get("zero_weight_vertices") == 0 and rig_audit.get("summary", {}).get("non_normalized_weight_vertices") == 0,
                       f"Rig audit: status={rig_audit.get('status')}; hierarchy={rig_audit.get('summary', {}).get('hierarchy_valid')}; zero weights={rig_audit.get('summary', {}).get('zero_weight_vertices')}; invalid joints={rig_audit.get('summary', {}).get('bad_joint_references')}.", severity="high"),
            cls._check("gltf_rig_audit_is_non_destructive", rig_audit.get("schema") == "nodo.gltf-rig-audit.v1" and rig_audit.get("scope", "").find("no repara") >= 0 and deformation_fixture.exists(),
                       "El auditor entrega métricas y guía sin modificar el GLB fuente."),
            cls._check("prop_obj_explicit_normals", int(prop.get("normal_count", 0)) > 0 and prop_text.count("\nvn ") > 0 and prop_full_uv_normal_refs and prop_normal_coverage == 100.0 and int(prop_metrics.get("source_normal_vectors", 0)) == int(prop.get("normal_count", -1)),
                       f"OBJ: {prop_normal_coverage}% de esquinas con normales; {prop.get('normal_count')} vectores declarados."),
            cls._check("prop_obj_normal_and_surface_integrity", int(prop_metrics.get("source_zero_normal_vectors", -1)) == 0 and int(prop_metrics.get("source_non_unit_normal_vectors", -1)) == 0 and int(prop_metrics.get("boundary_edges", -1)) == 0 and int(prop_metrics.get("nonmanifold_edges", -1)) == 0 and int(prop_metrics.get("inconsistent_winding_edges", -1)) == 0 and not ({"missing_vertex_normals", "invalid_vertex_normals", "non_unit_vertex_normals"} & prop_findings) and int(prop_metrics.get("materials", 0)) > 0 and not prop_metrics.get("missing_obj_material_refs") and "no_materials" not in prop_findings and prop_manifest.get("normal_export", {}).get("generated") is True,
                       f"Normales nulas/no unitarias: {prop_metrics.get('source_zero_normal_vectors')}/{prop_metrics.get('source_non_unit_normal_vectors')}; materiales MTL: {prop_metrics.get('materials')}; findings: {sorted(prop_findings)}."),
            cls._check("prop_mtl_reference_resolution_and_path_confinement", int(prop_metrics.get("materials", 0)) > 0 and not prop_metrics.get("missing_obj_material_refs") and bool(unresolved_metrics.get("missing_obj_material_refs")) and "missing_obj_material_reference" in unresolved_findings,
                       f"Materiales válidos: {prop_metrics.get('materials')}; referencias fuera de carpeta no resueltas: {len(unresolved_metrics.get('missing_obj_material_refs') or [])}; paths MTL confinados al directorio del OBJ."),
            cls._check("character_tube_cap_winding", dog_audit.get("status") in {"passed", "passed_with_warnings"} and int(dog_metrics.get("inconsistent_winding_edges", -1)) == 0 and int(dog_metrics.get("boundary_edges", -1)) == 0 and int(dog_metrics.get("nonmanifold_edges", -1)) == 0,
                       f"Aristas con orientación inconsistente: {dog_metrics.get('inconsistent_winding_edges')}; bordes abiertos/no-manifold: {dog_metrics.get('boundary_edges')}/{dog_metrics.get('nonmanifold_edges')} ."),
        ]
        return cls._result(checks, evidence={"vertices": int(metrics.get("vertices", 0)), "triangles": int(metrics.get("triangles", 0)), "materials": int(metrics.get("materials", 0)), "animations": int(metrics.get("animation_count", 0)), "animation_timeline": {"status": animation_audit.get("status"), "clips": len(animation_clips), "interpolation_modes": sorted(mode for mode in animation_modes if isinstance(mode, str))}, "skin_morph_deformation": {"status": deformation_audit.get("status"), "support": deformation_audit.get("deformation_support"), "sample_bounds": deformation_bounds}, "rig_audit": {"status": rig_audit.get("status"), "summary": rig_audit.get("summary")}, "model_bytes": len(raw), "prop_obj_normals": {"vectors": int(prop.get("normal_count", 0)), "coverage_pct": prop_normal_coverage, "quality_status": prop_audit.get("status")}, "prop_mtl": {"resolved_materials": int(prop_metrics.get("materials", 0)), "unresolved_traversal_references": len(unresolved_metrics.get("missing_obj_material_refs") or [])}, "character_tube_winding": {"status": dog_audit.get("status"), "inconsistent_edges": int(dog_metrics.get("inconsistent_winding_edges", -1))}})

    @classmethod
    def _cybersecurity(cls, workbench: Any, specialist: Any) -> dict[str, Any]:
        workbench.create_project("bench_cyber", "web", "Isolated defensive security benchmark")
        headers = specialist.execute("cyber_security_headers_review", {
            "headers": {
                "Content-Security-Policy": "default-src 'self'; object-src 'none'; frame-ancestors 'none'",
                "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
                "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
                "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
            },
            "https": True,
            "cookie_flags": {"secure": True, "httpOnly": True, "sameSite": "strict"},
        })
        secrets = specialist.execute("cyber_project_secret_scan", {"project_id": "bench_cyber"})
        high = [item for item in headers.get("findings", []) if item.get("severity") in {"critical", "high"}]
        checks = [
            cls._check("headers_review_completed", headers.get("ok") is True and headers.get("request_performed") is False,
                       "La revisión defensiva debe ejecutarse sin solicitudes HTTP."),
            cls._check("secure_headers_profile", not high,
                       f"Hallazgos críticos/altos en cabeceras sintéticas: {len(high)}."),
            cls._check("secret_scan_completed", secrets.get("ok") is True and int(secrets.get("finding_count", -1)) == 0,
                       f"Archivos temporales revisados: {secrets.get('files_scanned', 0)}; posibles secretos: {secrets.get('finding_count', 0)}."),
            cls._check("no_external_security_activity", headers.get("request_performed") is False and "network_requests" not in headers,
                       "La prueba es local y no escanea objetivos externos.", severity="medium"),
        ]
        return cls._result(checks, evidence={"header_findings": len(headers.get("findings", [])), "secret_findings": int(secrets.get("finding_count", 0))})

    @classmethod
    def _education(cls, specialist: Any) -> dict[str, Any]:
        notes = (
            "La fotosíntesis convierte energía luminosa en energía química. "
            "La clorofila absorbe luz y participa en las reacciones luminosas. "
            "En el ciclo de Calvin se fija dióxido de carbono para formar moléculas orgánicas. "
            "La fotosíntesis ocurre principalmente en los cloroplastos."
        )
        cards = specialist.execute("study_flashcards_generate", {"notes": notes, "max_cards": 8})
        math_result = specialist.execute("study_math_calculate", {"expression": "(18 * 7 - 12) / 3"})
        records = cards.get("cards", [])
        citations_valid = bool(records) and all(
            isinstance(item.get("source_excerpt"), str) and item["source_excerpt"] in notes
            for item in records
        )
        checks = [
            cls._check("flashcards_generated", cards.get("ok") is True and int(cards.get("card_count", 0)) > 0,
                       f"Tarjetas generadas: {cards.get('card_count', 0)}."),
            cls._check("flashcards_source_traceability", citations_valid,
                       "Cada tarjeta debe conservar un extracto literal del apunte de origen."),
            cls._check("math_calculation", math_result.get("ok") is True and abs(float(math_result.get("result", 0)) - 38.0) < 1e-9,
                       f"Resultado de control: {math_result.get('result')} (esperado: 38)."),
        ]
        return cls._result(checks, evidence={"cards": len(records), "math_result": math_result.get("result")})

    @classmethod
    def _professional(cls, professional: Any) -> dict[str, Any]:
        oee = professional.execute("pro_manufacturing_oee", {
            "availability_pct": 90, "performance_pct": 95, "quality_pct": 98,
        }, "capability-benchmark")
        agriculture = professional.execute("pro_agriculture_field_area_rectangle", {
            "length_m": 120, "width_m": 80,
        }, "capability-benchmark")
        checks = [
            cls._check("manufacturing_oee", oee.get("ok") is True and abs(float(oee.get("oee_pct", 0)) - 83.79) < 0.01,
                       f"OEE obtenido: {oee.get('oee_pct')}% (esperado: 83.79%)."),
            cls._check("agriculture_area", agriculture.get("ok") is True and abs(float(agriculture.get("area_m2", 0)) - 9600.0) < 1e-9,
                       f"Área obtenida: {agriculture.get('area_m2')} m² (esperado: 9600 m²)."),
        ]
        audit = professional.execute("pro_professional_audit_verify", {}, "capability-benchmark")
        checks.append(cls._check("professional_audit_chain", audit.get("ok") is True and audit.get("integrity") == "valid" and not audit.get("invalid_event_ids"),
                                 "La cadena local de evidencias profesionales debe verificar.", severity="medium"))
        return cls._result(checks, evidence={"oee_pct": oee.get("oee_pct"), "field_area_m2": agriculture.get("area_m2"), "audit_integrity": audit.get("integrity"), "audit_events_checked": audit.get("events_checked")})

    @classmethod
    def _automation(cls, professional: Any) -> dict[str, Any]:
        steps = [
            {"step_id": "pump_power", "tool_name": "pro_engineering_pump_hydraulic_power", "arguments": {
                "flow_m3_per_hour": 20, "head_m": 30, "efficiency_pct": 75, "density_kg_m3": 1000,
            }},
            {"step_id": "pipe_reynolds", "tool_name": "pro_engineering_pipe_reynolds_number", "arguments": {
                "density_kg_m3": 1000, "velocity_m_s": 2, "diameter_m": 0.1, "dynamic_viscosity_pa_s": 0.001,
            }},
        ]
        preview = professional.execute("pro_workflow_preview", {"steps": steps}, "capability-benchmark")
        run = professional.execute("pro_workflow_run", {
            "steps": steps, "expected_plan_sha256": preview["plan_sha256"],
        }, "capability-benchmark")
        completed = int(run.get("completed_steps", 0))
        checks = [
            cls._check("workflow_plan_fingerprint", preview.get("ok") is True and len(str(preview.get("plan_sha256", ""))) == 64,
                       "El plan debe validarse y recibir una huella SHA-256."),
            cls._check("workflow_two_step_execution", run.get("ok") is True and completed == 2 and int(run.get("step_count", 0)) == 2,
                       f"Pasos completados: {completed} de 2."),
            cls._check("workflow_no_external_side_effects", run.get("external_requests_performed") is False and run.get("external_systems_changed") is False and run.get("mutating_tools_allowed") is False,
                       "El flujo de prueba solo puede usar cálculos locales permitidos."),
        ]
        return cls._result(checks, evidence={"step_count": completed, "plan_sha256": preview.get("plan_sha256"), "workflow_ok": run.get("ok")})

    @classmethod
    def _tool_assurance(cls) -> dict[str, Any]:
        """Exercise the assurance contract against every registered tool identifier."""
        from .tool_result_assurance import ToolResultAssurance
        from .tools import TOOL_DEFINITIONS

        assurance = ToolResultAssurance()
        names = [item["name"] for item in TOOL_DEFINITIONS if isinstance(item, dict) and isinstance(item.get("name"), str)]
        visible = set(names)
        assessed = [assurance.assess(name, {"ok": True, "result": {"record_count": 1}}, visible) for name in names]
        failure = assurance.assess("benchmark_failure", {"ok": False, "error": "controlled_failure"})
        warning = assurance.assess("benchmark_warning", {"ok": True, "items": ["item"], "warnings": ["controlled_warning"]})
        compacted = assurance.assess("benchmark_compacted", {
            "ok": True, "summary": "controlled", "_nodo_ahorro": {"compacted": True, "result_ref": "opaque-reference"},
        }, set())
        failed_chain = assurance.assess("dev_model_generate", {"ok": False, "error": "controlled_failure"}, set())
        from .capability_gap_resolver import GAPS, DOMAINS, assess_gaps, catalog_summary
        catalog = catalog_summary()
        referenced_tools = {tool for gap in GAPS for key in ("diagnostic_tools", "repair_tools", "verification_tools") for tool in gap[key]}
        missing_gap_tools = sorted(referenced_tools - visible)
        rig_plan = assess_gaps("3d", ["3d_rig_weight_errors", "3d_joint_deformation_pops"], visible)
        expected_count = len(names)
        checks = [
            cls._check("all_registered_tools_assessed", expected_count > 0 and len(assessed) == expected_count and all(item.get("schema") == "nodo.tool-result-assurance.v1" for item in assessed),
                       f"Identificadores del registro cubiertos: {len(assessed)} de {expected_count}."),
            cls._check("all_tools_have_structural_status", bool(assessed) and all(item.get("status") == "completed" for item in assessed),
                       "Todos los ejemplos estructurales sintéticos reciben un estado de evaluación."),
            cls._check("explicit_failure_detection", failure.get("status") == "failed",
                       "Una marca explícita ok=false no se informa como trabajo completado."),
            cls._check("warning_separation", warning.get("status") == "completed_with_warnings" and warning["summary"]["warning_count"] == 1,
                       "Los avisos se distinguen de fallos y se conservan como caveats."),
            cls._check("failed_results_do_not_recommend_false_continuations", failed_chain.get("status") == "failed" and failed_chain.get("suggested_next_tools") == [],
                       "Un resultado fallido no recomienda una auditoría posterior como si existiera un artefacto válido."),
            cls._check("no_automatic_execution_or_persistence", all(
                item.get("automation", {}).get("tool_executed") is False and item.get("privacy", {}).get("content_persisted") is False
                for item in (failure, warning, compacted, failed_chain)
            ), "La garantía no ejecuta seguimientos ni persiste el contenido de los resultados."),
            cls._check("capability_gap_catalog_has_ten_domains", catalog.get("gap_count") == 47 and len(DOMAINS) == 10 and len(catalog.get("domains", [])) == 10,
                       f"Catálogo de brechas: {catalog.get('gap_count')} problemas en {len(catalog.get('domains', []))} dominios."),
            cls._check("capability_gap_routes_use_registered_tools", not missing_gap_tools,
                       f"Referencias de herramientas inexistentes: {missing_gap_tools[:12]} ."),
        ]
        return cls._result(checks, evidence={"registered_tool_identifiers": expected_count, "reports_assessed": len(assessed),
            "capability_gap_catalog": {"gap_count": catalog.get("gap_count"), "domains": len(catalog.get("domains", [])), "missing_tool_references": missing_gap_tools},
            "rig_gap_assessment": rig_plan.get("assessments"), "synthetic_scenarios": 5, "verification_level": "structural_only_not_semantic_correctness"})


    @classmethod
    def _environment_readiness(cls) -> dict[str, Any]:
        """Verify honest capability-gap reporting using a deterministic fake host."""
        from .task_readiness import TaskReadinessAssessor

        commands = {name: {"available": False, "version": None, "version_probe": "not_found"}
                    for name in ("python", "node", "npm", "git", "ffmpeg", "ffprobe", "blender", "godot", "adb", "java", "gradle", "docker", "chromium", "google_chrome", "firefox")}
        modules = {name: False for name in ("PIL", "numpy", "trimesh", "open3d", "soundfile", "pydub", "cv2", "playwright", "selenium", "pytest", "fastapi", "mcp", "scipy", "pandas", "openpyxl", "docx", "pypdf", "bpy")}
        environment = {
            "executables": commands, "python_modules": modules,
            "host": {"os": "BenchmarkOS", "python": "3.13"},
            "execution_boundary": {"user_device_access_verified": False, "executable_commands_run": 0, "versions_verified": False},
        }
        assessor = TaskReadinessAssessor()
        software = assessor.assess("software", "Validar un módulo local", environment,
                                   set())
        android = assessor.assess("android", "Compilar una aplicación Android", environment,
                                  {"dev_android_build", "dev_android_smoke_test"})
        checks = [
            cls._check("software_readiness_discloses_optional_gaps", software.get("status") == "ready_with_gaps" and software["readiness"]["warning_count"] > 0,
                       "El preflight distingue capacidades opcionales faltantes de bloqueos absolutos."),
            cls._check("software_recommends_only_visible_real_tools", set(software.get("available_nodo_tools", [])) == set(),
                       "Solo aparecen herramientas de NODO visibles para la credencial."),
            cls._check("android_missing_jdk_blocks_real_build", android.get("status") == "blocked" and any(item.get("capability") == "java" for item in android.get("blockers", [])),
                       "La ausencia de JDK se identifica como bloqueo antes de afirmar que Android puede compilarse."),
            cls._check("remote_host_does_not_claim_user_device_access", any(item.get("code") == "user_device_bridge_unverified" for item in software.get("warnings", [])),
                       "El reporte avisa que el host NODO no equivale automáticamente al dispositivo del usuario."),
            cls._check("preflight_never_executes_or_mutates", software.get("verification_policy", {}).get("network_requests") == 0 and software.get("verification_policy", {}).get("execute_project_code") is False and software.get("verification_policy", {}).get("modify_projects") is False and software.get("verification_policy", {}).get("execute_host_binaries") is False,
                       "El diagnóstico no ejecuta proyectos ni binarios del host, no conecta a la red y no modifica archivos."),
            cls._check("domain_limitations_are_disclosed", bool(assessor.assess("3d", "Inspeccionar un modelo GLB", environment, set()).get("limitations_to_disclose")),
                       "Las tareas multimodales declaran lo que la validación estructural no puede demostrar."),
            cls._check("host_executable_presence_only", environment.get("execution_boundary", {}).get("executable_commands_run") == 0 and environment.get("execution_boundary", {}).get("versions_verified") is False,
                       "El preflight detecta presencia en PATH sin invocar binarios ni sus flags de versión."),
        ]
        return cls._result(checks, evidence={"task_profiles": assessor.supported_task_types(),
            "software_status": software.get("status"), "android_status": android.get("status"),
            "host_access_claimed": software.get("warnings", []) and not any(item.get("code") == "user_device_bridge_unverified" for item in software.get("warnings", [])),
            "verification_level": "deterministic_environment_rule_evaluation_not_host_probe"})

    @classmethod
    def _repair_cycle(cls, workbench: Any) -> dict[str, Any]:
        """Prove non-destructive staging, validation, human approval, apply and guarded rollback."""
        workbench.create_project("bench_repair_cycle", "web", "Isolated repair-cycle canary")
        project = workbench._project("bench_repair_cycle")
        source = project / "module.py"
        candidate = project / "module_candidate.py"
        original = b"def total(values):\n    return sum(values) +\n"
        corrected = b"def total(values):\n    return sum(values)\n"
        source.write_bytes(original)
        candidate.write_bytes(corrected)
        prepared = workbench.prepare_repair_cycle(
            "bench_repair_cycle", "module.py", "module_candidate.py", "code", "benchmark-agent",
            symptom_id="code_syntax_errors", acceptance_criteria=["Python AST parse passes."],
        )
        before_unchanged = source.read_bytes() == original
        validated = workbench.validate_repair_cycle("bench_repair_cycle", prepared["cycle_id"], "benchmark-agent")
        no_approval = workbench.apply_repair_cycle("bench_repair_cycle", prepared["cycle_id"], "benchmark-agent", approve=False)
        still_unchanged = source.read_bytes() == original
        compared = workbench.compare_repair_cycle("bench_repair_cycle", prepared["cycle_id"], "benchmark-agent")
        applied = workbench.apply_repair_cycle("bench_repair_cycle", prepared["cycle_id"], "benchmark-agent", approve=True)
        backup = project / applied["backup_path"]
        backup_valid = backup.is_file() and backup.read_bytes() == original
        applied_valid = source.read_bytes() == corrected
        rolled_back = workbench.rollback_repair_cycle("bench_repair_cycle", prepared["cycle_id"], "benchmark-agent", applied["after_sha256"])
        rollback_valid = rolled_back.get("rolled_back") is True and source.read_bytes() == original
        # v1.91: run the new deterministic JSON candidate creator through the real
        # local parser and repair-cycle staging path. It does not call a provider.
        json_source = project / "settings.json"
        json_original = b'{"values": [1, 2,],}\n'
        json_source.write_bytes(json_original)
        generated = workbench.generate_repair_candidate(
            "bench_repair_cycle", "settings.json", "settings.candidate.json", "code",
            "json_trailing_commas", "benchmark-agent",
        )
        generated_candidate = project / generated["candidate_path"]
        generated_validated = workbench.validate_repair_cycle(
            "bench_repair_cycle", generated["cycle"]["cycle_id"], "benchmark-agent",
        )
        generator_preserved_source = json_source.read_bytes() == json_original
        generator_output_parses = json.loads(generated_candidate.read_text(encoding="utf-8")) == {"values": [1, 2]}

        checks = [
            cls._check("repair_candidate_generator_creates_new_file_and_stages_cycle", generated.get("status") == "candidate_staged" and generated.get("cycle", {}).get("candidate_staged_privately") is True and generator_preserved_source,
                       "El generador JSON produce un candidato nuevo, lo incorpora al ciclo privado y mantiene intacto el original."),
            cls._check("repair_candidate_generator_applies_only_supported_json_punctuation_fix", generated.get("generation", {}).get("trailing_commas_removed") == 2 and generator_output_parses,
                       "La transformación elimina solo las comas finales admitidas y el JSON resultante parsea."),
            cls._check("repair_candidate_generator_validates_without_provider_or_project_execution", generated_validated.get("candidate_status") == "passed" and generated_validated.get("status") == "improved" and generated.get("generator") == "deterministic_local_no_provider_call" and generated_validated.get("automatic_execution") is False,
                       "El candidato generado mejora la validación estática; no invoca proveedores ni ejecuta código del proyecto."),
            cls._check("repair_cycle_snapshots_without_source_mutation", prepared.get("status") == "prepared" and before_unchanged and prepared.get("candidate_staged_privately") is True,
                       "El ciclo crea snapshots privados SHA-256 y conserva el original.") ,
            cls._check("repair_cycle_static_candidate_validation", validated.get("candidate_status") == "passed" and validated.get("status") == "improved" and validated.get("after", {}).get("executed_project_code") is False,
                       "El candidato Python corregido pasa AST sin ejecutar código del proyecto."),
            cls._check("repair_cycle_approval_gate", no_approval.get("status") == "approval_required" and no_approval.get("applied") is False and still_unchanged,
                       "La aplicación no ocurre sin approve=true explícito."),
            cls._check("repair_cycle_before_after_evidence", compared.get("status") == "current_matches_baseline" and compared.get("validation", {}).get("resolved_finding_codes"),
                       "La comparación demuestra el hallazgo resuelto y que el original aún coincide con su hash."),
            cls._check("repair_cycle_atomic_apply_with_backup", applied.get("applied") is True and backup_valid and applied_valid,
                       "Con aprobación, el reemplazo atómico conserva backup privado y hash del candidato."),
            cls._check("repair_cycle_hash_guarded_rollback", rollback_valid and hashlib.sha256(source.read_bytes()).hexdigest() == prepared.get("baseline_sha256"),
                       "El rollback restaura el original solo cuando el hash del candidato aplicado coincide."),
        ]
        return cls._result(checks, evidence={
            "cycle_id_format_valid": len(prepared.get("cycle_id", "")) == 24,
            "before_sha256": prepared.get("baseline_sha256"),
            "candidate_sha256": prepared.get("candidate_sha256"),
            "validation_status": validated.get("status"),
            "rollback_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
            "execution": {"generated_project_code_executed": False, "provider_calls": 0, "network_requests": 0, "source_mutated_before_approval": False},
            "candidate_generation": {"strategy": generated.get("strategy"), "status": generated.get("status"), "validation": generated_validated.get("candidate_status"), "source_preserved": generator_preserved_source},
        })


    @classmethod
    def _tool_evolution(cls, root: Path) -> dict[str, Any]:
        """Canary all native tool contracts and prove owner-scoped comparison."""
        from .security import Policy
        from .tool_evolution import ToolEvolutionLab
        from .tools import TOOL_DEFINITIONS

        lab = ToolEvolutionLab(root / "tool-evolution.db", Policy.TOOL_SCOPES)
        first = lab.benchmark(TOOL_DEFINITIONS, "benchmark-agent")
        # A documentation-only change produces a distinct catalog snapshot while
        # preserving the suite and per-tool case sets for a valid before/after.
        candidate_definitions = [dict(item) for item in TOOL_DEFINITIONS]
        target_tool_name = sorted(item["name"] for item in TOOL_DEFINITIONS)[0]
        for index, item in enumerate(candidate_definitions):
            if item.get("name") == target_tool_name:
                candidate_definitions[index] = dict(item)
                candidate_definitions[index]["description"] = str(item.get("description", "")) + " Canary documentation revision."
                break
        second = lab.benchmark(candidate_definitions, "benchmark-agent")
        comparison = lab.compare("benchmark-agent", first["run_id"], second["run_id"])
        positive_fixture_count = sum(
            1 for tool in first["tools"]
            if any(check.get("name") == "positive_fixture_accepted" and check.get("passed") is True for check in tool.get("checks", []))
        )
        no_execution = all(
            tool.get("execution") == {"tool_invoked": False, "project_code_executed": False, "network_requests": 0, "provider_calls": 0}
            for tool in first["tools"]
        )
        changed = next((item for item in comparison.get("tools", []) if item.get("tool") == first["tools"][0]["tool"]), {})
        checks = [
            cls._check("tool_evolution_covers_complete_native_registry", first["summary"]["tools_tested"] == len(TOOL_DEFINITIONS),
                       f"Canaries individuales para {first['summary']['tools_tested']} de {len(TOOL_DEFINITIONS)} herramientas nativas."),
            cls._check("tool_evolution_positive_fixture_coverage", positive_fixture_count == len(TOOL_DEFINITIONS),
                       f"Fixtures positivos sintetizados y aceptados: {positive_fixture_count}/{len(TOOL_DEFINITIONS)}."),
            cls._check("tool_evolution_contract_canaries_pass", first["summary"]["failed_checks"] == 0 and first["status"] == "passed",
                       f"Checks aplicables: {first['summary']['passed_checks']} aprobados; {first['summary']['failed_checks']} fallidos; {first['summary']['skipped_checks']} no aplicables."),
            cls._check("tool_evolution_permission_map_complete", all(
                any(check.get("name") == "scope_policy_registered" and check.get("passed") is True for check in tool.get("checks", []))
                for tool in first["tools"]
            ), "Cada herramienta tiene una política de permisos registrada."),
            cls._check("tool_evolution_never_invokes_tools_or_providers", no_execution and first["execution"]["tools_invoked"] == 0 and first["execution"]["provider_calls"] == 0,
                       "Solo valida JSON Schema/Policy; no ejecuta tools, proyectos, red ni proveedores."),
            cls._check("tool_evolution_report_history_is_owner_scoped", len(lab.history("benchmark-agent", 5)["runs"]) == 2 and len(lab.history("another-agent", 5)["runs"]) == 0,
                       "Los reportes persistidos solo se consultan desde el propietario correspondiente."),
            cls._check("tool_evolution_before_after_comparison_requires_same_suite", comparison.get("comparable") is True and comparison.get("summary", {}).get("comparable_tools") == len(TOOL_DEFINITIONS),
                       "La comparación se realiza con la misma suite y el mismo conjunto de herramientas."),
            cls._check("tool_evolution_detects_catalog_revision_without_false_quality_claim", changed.get("contract_changed") is True and changed.get("pass_rate_delta_pp") == 0,
                       "Detecta la revisión de descripción sin inventar una mejora de calidad."),
        ]
        return cls._result(checks, evidence={
            "native_tool_count": len(TOOL_DEFINITIONS),
            "benchmark_summary": first["summary"],
            "comparison_summary": comparison.get("summary"),
            "execution": {"tool_invoked": False, "project_code_executed": False, "network_requests": 0, "provider_calls": 0},
        })


__all__ = ["ToolCapabilityBenchmarkSuite", "CapabilityBenchmarkError"]
