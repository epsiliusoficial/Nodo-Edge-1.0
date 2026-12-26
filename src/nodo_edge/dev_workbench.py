"""Bounded local development workbench for AI agents.

The workbench deliberately writes only inside a configured projects directory,
serves previews on loopback, never executes project build scripts, and treats
AABB collision results as broad-phase hints rather than a physics certification.
"""
from __future__ import annotations

import ast
import base64
import difflib
import hashlib
import functools
import html
import json
import math
import os
import platform
import subprocess
import importlib.util
import importlib.metadata
import re
import shutil
import struct
import threading
import time
import wave
from datetime import datetime, timezone
from html.parser import HTMLParser
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path, PurePosixPath
from urllib.parse import unquote, urlsplit
from typing import Any

from .config import default_projects_dir, secure_private_directory, secure_private_file, tool_environment
from .resource_ownership import ResourceOwnership
from .graphics_lab import (
    audit_graphics_assets as _audit_graphics_assets,
    build_lod_plan as _build_lod_plan,
    generate_2d_atlas as _generate_2d_atlas,
    generate_2d_background as _generate_2d_background,
    generate_graphics_profile as _generate_graphics_profile,
    generate_material_pack as _generate_material_pack,
    generate_2d_terrain_autotile as _generate_2d_terrain_autotile,
    generate_graphics_pipeline_plan as _generate_graphics_pipeline_plan,
    generate_2d_level_layout as _generate_2d_level_layout,
    generate_3d_scene_blockout as _generate_3d_scene_blockout,
    generate_2d_sprite_sheet as _generate_2d_sprite_sheet,
    audit_2d_level_playability as _audit_2d_level_playability,
    generate_3d_prop_forge as _generate_3d_prop_forge,
    generate_3d_rig_blueprint as _generate_3d_rig_blueprint,
    generate_3d_world_partition_plan as _generate_3d_world_partition_plan,
    generate_graphics_budget_plan as _generate_graphics_budget_plan,
    generate_2d_blob_autotile as _generate_2d_blob_autotile,
    generate_graphics_style_bible as _generate_graphics_style_bible,
    repair_3d_obj_mesh as _repair_3d_obj_mesh,
    generate_2d_tiled_map_package as _generate_2d_tiled_map_package,
    generate_3d_uv_projection as _generate_3d_uv_projection,
    graphics_release_gate as _graphics_release_gate,
    generate_shader_recipe as _generate_shader_recipe,
    generate_terrain as _generate_terrain,
)


from . import studio as _studio
from . import mod_studio as _mod_studio
from . import production_studio as _production_studio

PROJECT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$")
MAX_TEXT_FILE = 1_000_000
MAX_AUDIO_BYTES = 32 * 1024 * 1024
MAX_SCENE_OBJECTS = 256


def _strict_json_loads(value: str) -> Any:
    """Parse JSON while rejecting duplicate keys and non-standard numeric constants."""
    def _object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, item in pairs:
            if key in result:
                raise ValueError(f"Duplicate JSON object key: {key[:80]}")
            result[key] = item
        return result

    def _constant(value: str) -> Any:
        raise ValueError(f"Non-standard JSON numeric constant is not allowed: {value}")

    return json.loads(value, object_pairs_hook=_object, parse_constant=_constant)


def _remove_json_trailing_commas(value: str) -> tuple[str, int]:
    """Remove commas directly before a closing JSON delimiter, never inside strings."""
    output: list[str] = []
    in_string = False
    escaped = False
    removed = 0
    index = 0
    while index < len(value):
        char = value[index]
        if in_string:
            output.append(char)
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            index += 1
            continue
        if char == '"':
            in_string = True
            output.append(char)
            index += 1
            continue
        if char == ",":
            lookahead = index + 1
            while lookahead < len(value) and value[lookahead] in " \t\r\n":
                lookahead += 1
            if lookahead < len(value) and value[lookahead] in "}]":
                removed += 1
                index += 1
                continue
        output.append(char)
        index += 1
    return "".join(output), removed


class WorkbenchError(ValueError):
    """A safe, user-correctable workbench operation error."""


class _QuietHandler(SimpleHTTPRequestHandler):
    def translate_path(self, path: str) -> str:
        decoded = unquote(urlsplit(path).path)
        if "\\" in decoded or "\x00" in decoded or any(ord(char) < 32 for char in decoded):
            return str(Path(self.directory or ".") / "__nodo_preview_blocked__")
        parts = PurePosixPath(decoded).parts
        blocked = {".git", ".nodo", ".venv", "node_modules", "__pycache__", "secrets", "credentials", "private", "id_rsa", "id_ed25519", "authorized_keys"}
        base = Path(self.directory or ".").resolve()
        target = base
        for part in parts:
            if part in {"/", "", "."}:
                continue
            if part == ".." or part.startswith(".") or part.casefold() in blocked or part.lower().endswith((".pem", ".key", ".p12", ".pfx", ".p7b", ".p7c")):
                return str(base / "__nodo_preview_blocked__")
            target = target / part
            if target.is_symlink():
                return str(base / "__nodo_preview_blocked__")
        try:
            target.resolve(strict=False).relative_to(base)
        except ValueError:
            return str(base / "__nodo_preview_blocked__")
        return str(target)

    def log_message(self, _format: str, *_args: Any) -> None:
        return

    def list_directory(self, _path: str):
        self.send_error(403, "Directory listing is disabled for NODO previews.")
        return None

    def end_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        try:
            port = self.server.server_address[1]
            allowed = DevelopmentWorkbench._browser_allowed_origins(f"http://127.0.0.1:{port}/")
            origins = " ".join(sorted(origin for origin in allowed if origin.startswith("https://")))
        except Exception:
            origins = ""
        csp = (
            "default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'; form-action 'self'; "
            f"script-src 'self' 'unsafe-inline' {origins}; style-src 'self' 'unsafe-inline' {origins}; "
            f"img-src 'self' data: blob: {origins}; font-src 'self' data: {origins}; "
            f"connect-src 'self' {origins}; media-src 'self' data: blob:;"
        )
        self.send_header("Content-Security-Policy", " ".join(csp.split()))
        super().end_headers()


class _PageInspector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title = False
        self.has_title = False
        self.lang = False
        self.viewport = False
        self.images_without_alt = 0
        self.buttons_without_name = 0
        self.inputs_without_label = 0
        self.external_links = 0
        self.references: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        data = dict(attrs)
        if tag == "html":
            self.lang = bool(data.get("lang"))
        elif tag == "title":
            self.title = True
        elif tag == "meta" and data.get("name", "").casefold() == "viewport":
            self.viewport = True
        elif tag == "img":
            if "alt" not in data:
                self.images_without_alt += 1
            if data.get("src"):
                self.references.append(data["src"])
        elif tag == "script" and data.get("src"):
            self.references.append(data["src"])
            if str(data["src"]).startswith(("http://", "https://")):
                self.external_links += 1
        elif tag == "link" and data.get("href"):
            self.references.append(data["href"])
            if str(data["href"]).startswith(("http://", "https://")):
                self.external_links += 1
        elif tag == "button":
            if not (data.get("aria-label") or data.get("title")):
                self.buttons_without_name += 1
        elif tag == "input" and data.get("type", "text") not in {"hidden", "submit", "button"}:
            if not (data.get("aria-label") or data.get("aria-labelledby") or data.get("id")):
                self.inputs_without_label += 1

    def handle_endtag(self, tag: str) -> None:
        if tag == "title" and self.title:
            self.has_title = True
            self.title = False


class DevelopmentWorkbench:
    def __init__(self, root: Path | str | None = None, data_dir: Path | None = None) -> None:
        self._data_dir = data_dir  # enables the ownership registry of project folders
        configured = root or os.getenv("NODO_PROJECTS_DIR") or default_projects_dir()
        self.root = Path(configured).expanduser()
        if not self.root.is_absolute():
            self.root = (Path.cwd() / self.root).resolve()
        if self.root.exists() and self.root.is_symlink():
            raise RuntimeError("NODO_PROJECTS_DIR cannot be a symbolic link.")
        secure_private_directory(self.root)
        self._previews: dict[str, tuple[ThreadingHTTPServer, threading.Thread, int]] = {}
        self._preview_lock = threading.RLock()

    def _project_id(self, value: Any) -> str:
        if not isinstance(value, str) or not PROJECT_ID_RE.fullmatch(value):
            raise WorkbenchError("project_id must be 1-48 letters, digits, underscores or hyphens.")
        return value

    def _project(self, project_id: Any, must_exist: bool = True) -> Path:
        safe_id = self._project_id(project_id)
        path = self.root / safe_id
        if path.is_symlink():
            raise WorkbenchError("Project directories cannot be symbolic links.")
        resolved = path.resolve(strict=must_exist)
        try:
            resolved.relative_to(self.root.resolve())
        except ValueError as exc:
            raise WorkbenchError("Project path escapes the NODO projects directory.") from exc
        if must_exist and not resolved.is_dir():
            raise WorkbenchError("Project was not found.")
        return resolved

    def _file(self, project_id: Any, relative_path: Any, *, must_exist: bool = True) -> Path:
        project = self._project(project_id, must_exist=True)
        if not isinstance(relative_path, str) or not relative_path.strip() or len(relative_path) > 240:
            raise WorkbenchError("path must contain 1-240 characters.")
        if "\\" in relative_path or "\x00" in relative_path or any(ord(c) < 32 for c in relative_path):
            raise WorkbenchError("path contains invalid characters; use relative POSIX paths.")
        rel = Path(relative_path)
        if rel.is_absolute() or any(part in {"", ".", ".."} for part in rel.parts):
            raise WorkbenchError("Only normalized relative paths inside the project are allowed.")
        candidate = project / rel
        current = project
        for part in rel.parts:
            current = current / part
            if current.is_symlink():
                raise WorkbenchError("Symbolic links are not allowed in project paths.")
        resolved = candidate.resolve(strict=must_exist)
        try:
            resolved.relative_to(project)
        except ValueError as exc:
            raise WorkbenchError("File path escapes the project directory.") from exc
        if must_exist and not resolved.is_file():
            raise WorkbenchError("Requested path is not a regular file.")
        return resolved

    def list_projects(self) -> dict[str, Any]:
        items = []
        for path in sorted(self.root.iterdir(), key=lambda p: p.name.casefold()):
            if path.is_symlink() or not path.is_dir() or not PROJECT_ID_RE.fullmatch(path.name):
                continue
            files = sum(1 for item in path.rglob("*") if item.is_file() and not item.is_symlink())
            items.append({"project_id": path.name, "file_count": files, "modified_at": datetime.fromtimestamp(path.stat().st_mtime, timezone.utc).isoformat()})
        return {"root": str(self.root), "projects": items, "count": len(items)}

    def create_project(self, project_id: Any, project_type: Any, description: Any = "") -> dict[str, Any]:
        safe_id = self._project_id(project_id)
        if project_type not in {"web", "game2d", "game3d", "2d-art", "3d-scene"}:
            raise WorkbenchError("project_type must be web, game2d, game3d, 2d-art or 3d-scene.")
        if not isinstance(description, str) or len(description) > 500:
            raise WorkbenchError("description must be a string up to 500 characters.")
        target = self._project(safe_id, must_exist=False)
        try:
            target.mkdir(mode=0o700, parents=False, exist_ok=False)
        except FileExistsError as exc:
            raise WorkbenchError("Project already exists; choose another ID rather than overwriting files.") from exc
        secure_private_directory(target)
        ResourceOwnership(self.root, self._data_dir).register(safe_id)
        title = html.escape(safe_id.replace("-", " ").replace("_", " ").title())
        description_html = html.escape(description)
        if project_type == "web":
            files = self._web_template(title, description_html)
        elif project_type == "game2d":
            files = self._game2d_template(title)
        elif project_type == "game3d":
            files = self._game3d_template(title)
        elif project_type == "2d-art":
            files = self._art2d_template(title)
        else:
            files = self._scene3d_template(title)
        for rel, content in files.items():
            path = target / rel
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            path.write_text(content, encoding="utf-8", newline="\n")
            secure_private_file(path)
        return {"project_id": safe_id, "project_type": project_type, "created": True, "files": sorted(files), "preview_tool": "dev_preview_start", "audit_tool": "dev_audit_project"}

    @staticmethod
    def _web_template(title: str, description: str) -> dict[str, str]:
        return {
            "index.html": f'''<!doctype html>\n<html lang="es">\n<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{title}</title><link rel="stylesheet" href="styles.css"></head>\n<body><main class="shell"><p class="eyebrow">NODO WEB STARTER</p><h1>{title}</h1><p>{description or 'Tu proyecto web comienza aquí.'}</p><button id="action" type="button">Probar interacción</button><output id="status" aria-live="polite">Listo</output></main><script src="app.js" defer></script></body></html>\n''',
            "styles.css": "*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:#101827;color:#edf4ff;font:16px system-ui}.shell{width:min(760px,92vw);padding:clamp(24px,5vw,56px);border:1px solid #34445c;border-radius:24px;background:#172438}h1{font-size:clamp(2rem,6vw,4rem);margin:.3em 0}p{color:#b8c8dc;line-height:1.6}.eyebrow{letter-spacing:.18em;color:#7ed6ba;font-size:.75rem}button{padding:12px 18px;border:0;border-radius:12px;background:#76dfbe;color:#102018;font-weight:700;cursor:pointer}output{display:block;margin-top:16px}\n",
            "app.js": "document.querySelector('#action').addEventListener('click',()=>{document.querySelector('#status').textContent='La interacción funciona.';});\n",
        }

    @staticmethod
    def _game2d_template(title: str) -> dict[str, str]:
        return {
            "index.html": f'''<!doctype html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{title}</title><link rel="stylesheet" href="styles.css"></head><body><header><h1>{title}</h1><p>WASD / flechas para mover · Evitá el bloque rojo</p></header><canvas id="game" width="960" height="540" aria-label="Área de juego 2D"></canvas><output id="status" aria-live="polite">Listo</output><script src="game.js" defer></script></body></html>''',
            "styles.css": "body{margin:0;background:#101827;color:#edf4ff;font:16px system-ui;display:grid;justify-items:center;gap:12px;padding:24px}canvas{width:min(960px,94vw);height:auto;border:1px solid #526784;border-radius:14px;background:#182a41}header{text-align:center}output{color:#a8e5d1}\n",
            "game.js": """const canvas=document.querySelector('#game'),ctx=canvas.getContext('2d'),status=document.querySelector('#status');\nconst player={x:70,y:70,w:34,h:34,speed:4},wall={x:420,y:210,w:120,h:120};const keys=new Set();addEventListener('keydown',e=>keys.add(e.key.toLowerCase()));addEventListener('keyup',e=>keys.delete(e.key.toLowerCase()));\nfunction hit(a,b){return a.x<b.x+b.w&&a.x+a.w>b.x&&a.y<b.y+b.h&&a.y+a.h>b.y;}function loop(){let nx=player.x,ny=player.y;if(keys.has('arrowleft')||keys.has('a'))nx-=player.speed;if(keys.has('arrowright')||keys.has('d'))nx+=player.speed;if(keys.has('arrowup')||keys.has('w'))ny-=player.speed;if(keys.has('arrowdown')||keys.has('s'))ny+=player.speed;const next={...player,x:Math.max(0,Math.min(canvas.width-player.w,nx)),y:Math.max(0,Math.min(canvas.height-player.h,ny))};if(!hit(next,wall)){player.x=next.x;player.y=next.y;}ctx.clearRect(0,0,canvas.width,canvas.height);ctx.fillStyle='#7ed6ba';ctx.fillRect(player.x,player.y,player.w,player.h);ctx.fillStyle='#ff6b76';ctx.fillRect(wall.x,wall.y,wall.w,wall.h);ctx.fillStyle='#dce9ff';ctx.font='18px system-ui';ctx.fillText('Prototipo 2D · colisión AABB',20,32);status.textContent='Colisión bloqueada: '+hit(player,wall);requestAnimationFrame(loop);}loop();\n""",
        }

    @staticmethod
    def _game3d_template(title: str) -> dict[str, str]:
        return {
            "index.html": f'''<!doctype html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{title}</title><link rel="stylesheet" href="styles.css"></head><body><header><h1>{title}</h1><p>Escena 3D inicial · Three.js CDN requiere conexión a Internet</p></header><div id="viewport" aria-label="Vista 3D"></div><output id="status" aria-live="polite">Inicializando escena…</output><script type="module" src="scene.js"></script></body></html>''',
            "styles.css": "body{margin:0;background:#101827;color:#edf4ff;font:16px system-ui;display:grid;justify-items:center;padding:20px}#viewport{width:min(1100px,96vw);height:min(68vh,680px);min-height:360px;border:1px solid #526784;border-radius:14px;overflow:hidden}canvas{display:block}header,output{text-align:center}\n",
            "scene.js": """import * as THREE from 'https://cdn.jsdelivr.net/npm/three@0.180.0/build/three.module.js';\nconst root=document.querySelector('#viewport'),status=document.querySelector('#status');const scene=new THREE.Scene();scene.background=new THREE.Color('#182a41');const camera=new THREE.PerspectiveCamera(55,root.clientWidth/root.clientHeight,.1,100);camera.position.set(4,3,6);camera.lookAt(0,0,0);const renderer=new THREE.WebGLRenderer({antialias:true});renderer.setPixelRatio(Math.min(devicePixelRatio,2));renderer.setSize(root.clientWidth,root.clientHeight);root.appendChild(renderer.domElement);scene.add(new THREE.HemisphereLight(0xffffff,0x526784,2));const light=new THREE.DirectionalLight(0xffffff,2);light.position.set(3,5,4);scene.add(light);const geometry=new THREE.BoxGeometry(1,1,1),material=new THREE.MeshStandardMaterial({color:0x7ed6ba,roughness:.35,metalness:.15});const cube=new THREE.Mesh(geometry,material);scene.add(cube);const floor=new THREE.Mesh(new THREE.PlaneGeometry(12,12),new THREE.MeshStandardMaterial({color:0x263a53,roughness:.9}));floor.rotation.x=-Math.PI/2;floor.position.y=-1;scene.add(floor);function resize(){camera.aspect=root.clientWidth/root.clientHeight;camera.updateProjectionMatrix();renderer.setSize(root.clientWidth,root.clientHeight);}new ResizeObserver(resize).observe(root);function animate(){cube.rotation.x+=.004;cube.rotation.y+=.008;renderer.render(scene,camera);requestAnimationFrame(animate);}status.textContent='Escena 3D activa';animate();\n""",
        }

    @staticmethod
    def _art2d_template(title: str) -> dict[str, str]:
        return {
            "index.html": f'''<!doctype html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{title}</title><link rel="stylesheet" href="styles.css"></head><body><h1>{title}</h1><p>Canvas 2D para dibujo procedural</p><canvas id="art" width="900" height="600"></canvas><script src="art.js" defer></script></body></html>''',
            "styles.css": "body{margin:0;padding:24px;background:#0e1624;color:#eef5ff;font:16px system-ui;display:grid;justify-items:center}canvas{width:min(900px,95vw);height:auto;border:1px solid #445d79;border-radius:16px;background:#17263b}\n",
            "art.js": """const c=document.querySelector('#art'),x=c.getContext('2d');const g=x.createLinearGradient(0,0,900,600);g.addColorStop(0,'#193852');g.addColorStop(1,'#472b64');x.fillStyle=g;x.fillRect(0,0,900,600);for(let i=0;i<55;i++){x.beginPath();x.arc(Math.random()*900,Math.random()*600,3+Math.random()*16,0,Math.PI*2);x.fillStyle=`hsla(${150+Math.random()*100},75%,70%,.45)`;x.fill();}\n""",
        }

    @staticmethod
    def _scene3d_template(title: str) -> dict[str, str]:
        scene = {"dimension": "3d", "world_bounds": {"min": {"x": -10, "y": -10, "z": -10}, "max": {"x": 10, "y": 10, "z": 10}}, "objects": [{"id": "box-a", "position": {"x": 0, "y": 0, "z": 0}, "size": {"x": 2, "y": 2, "z": 2}}, {"id": "box-b", "position": {"x": 1.4, "y": 0, "z": 0}, "size": {"x": 2, "y": 2, "z": 2}}]}
        return {"scene.json": json.dumps(scene, ensure_ascii=False, indent=2) + "\n", "README.md": f"# {title}\n\nEscena declarativa inicial para `dev_collision_analyze`. Las colisiones son broad-phase AABB; validar la geometría exacta en el motor destino.\n"}

    def list_files(self, project_id: Any, limit: Any = 200) -> dict[str, Any]:
        project = self._project(project_id)
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 500:
            raise WorkbenchError("limit must be an integer between 1 and 500.")
        found = []
        for item in sorted(project.rglob("*")):
            if item.is_symlink() or not item.is_file():
                continue
            rel = item.relative_to(project).as_posix()
            if any(part in {".git", ".nodo", "node_modules", ".venv", "__pycache__", "secrets", "credentials"} for part in Path(rel).parts):
                continue
            found.append({"path": rel, "size_bytes": item.stat().st_size, "extension": item.suffix.lower()})
            if len(found) >= limit:
                break
        return {"project_id": project.name, "files": found, "truncated": len(found) >= limit}

    def search_files(self, project_id: Any, query: Any, limit: Any = 100) -> dict[str, Any]:
        """Literal UTF-8 search over bounded project files; excludes private/vendor trees."""
        project = self._project(project_id)
        if not isinstance(query, str) or not 1 <= len(query.strip()) <= 200 or "\x00" in query:
            raise WorkbenchError("query must contain 1-200 printable characters.")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 200:
            raise WorkbenchError("limit must be an integer between 1 and 200.")
        needle = query.casefold()
        blocked = {".git", ".nodo", "node_modules", ".venv", "venv", "__pycache__", "secrets", "credentials", "private", "dist", "build", "target"}
        matches: list[dict[str, Any]] = []
        scanned = 0
        skipped_large = 0
        truncated = False
        for item in sorted(project.rglob("*")):
            if item.is_symlink() or not item.is_file():
                continue
            relative = item.relative_to(project).as_posix()
            if any(part.casefold() in blocked for part in Path(relative).parts):
                continue
            scanned += 1
            if scanned > 1500:
                truncated = True
                break
            try:
                size = item.stat().st_size
                if size > 512 * 1024:
                    skipped_large += 1
                    continue
                raw = item.read_bytes()
                if b"\x00" in raw[:4096]:
                    continue
                text = raw.decode("utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            for line_no, line in enumerate(text.splitlines(), 1):
                if needle in line.casefold():
                    matches.append({"path": relative, "line": line_no,
                                    "snippet": line.strip()[:320]})
                    if len(matches) >= limit:
                        truncated = True
                        break
            if len(matches) >= limit:
                break
        return {"project_id": project.name, "query": query, "matches": matches,
                "match_count": len(matches), "files_scanned": min(scanned, 1500),
                "skipped_large_files": skipped_large, "truncated": truncated,
                "mode": "literal_case_insensitive_utf8", "executed_project_code": False}

    def validate_content(self, relative_path: Any, content: Any) -> dict[str, Any]:
        """Run non-executing syntax/format checks for selected text formats."""
        if not isinstance(relative_path, str) or not relative_path or len(relative_path) > 240 or "\x00" in relative_path:
            raise WorkbenchError("path must be a valid relative project file path.")
        if not isinstance(content, str) or len(content.encode("utf-8")) > MAX_TEXT_FILE:
            raise WorkbenchError(f"content must be UTF-8 text up to {MAX_TEXT_FILE} bytes.")
        suffix = Path(relative_path).suffix.casefold()
        try:
            if suffix == ".py":
                ast.parse(content, filename=Path(relative_path).name)
                return {"valid": True, "supported": True, "validator": "python-ast", "diagnostics": [], "executed": False}
            if suffix == ".json":
                json.loads(content)
                return {"valid": True, "supported": True, "validator": "json-parser", "diagnostics": [], "executed": False}
            if suffix == ".toml":
                import tomllib
                tomllib.loads(content)
                return {"valid": True, "supported": True, "validator": "tomllib", "diagnostics": [], "executed": False}
            if suffix in {".js", ".mjs", ".cjs"}:
                node = shutil.which("node")
                if not node:
                    return {"valid": None, "supported": False, "validator": "none", "diagnostics": [],
                            "message": "Node.js no está disponible; no se realizó una validación sintáctica JS.", "executed": False}
                import tempfile
                with tempfile.TemporaryDirectory(prefix="nodo-ide-validate-") as folder:
                    temporary = Path(folder) / ("candidate" + suffix)
                    temporary.write_text(content, encoding="utf-8", newline="\n")
                    checked = subprocess.run([node, "--check", str(temporary)], shell=False,
                                             stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                             stderr=subprocess.PIPE, timeout=10, check=False,
                                             close_fds=(os.name != "nt"))
                    output = (checked.stderr or checked.stdout)[:12_000].decode("utf-8", errors="replace")
                    return {"valid": checked.returncode == 0, "supported": True, "validator": "node-check",
                            "diagnostics": [output] if output else [], "executed": False,
                            "note": "Node --check analiza sintaxis; no ejecuta el archivo."}
            return {"valid": None, "supported": False, "validator": "none", "diagnostics": [],
                    "message": f"No hay validador sintáctico integrado para {suffix or 'archivos sin extensión'}.", "executed": False}
        except (SyntaxError, json.JSONDecodeError, ValueError) as exc:
            location = {}
            if isinstance(exc, SyntaxError):
                location = {"line": exc.lineno, "column": exc.offset}
            return {"valid": False, "supported": True, "validator": {".py": "python-ast", ".json": "json-parser", ".toml": "tomllib"}.get(suffix, "parser"),
                    "diagnostics": [str(exc)[:1200]], "location": location, "executed": False}
        except subprocess.TimeoutExpired:
            return {"valid": None, "supported": True, "validator": "node-check", "diagnostics": [],
                    "message": "La revisión sintáctica agotó su límite de 10 segundos.", "executed": False}

    def diff_file(self, project_id: Any, relative_path: Any, proposed_content: Any,
                  expected_sha256: Any = "") -> dict[str, Any]:
        """Produce a bounded unified diff without writing or executing the proposal."""
        if not isinstance(proposed_content, str) or len(proposed_content.encode("utf-8")) > MAX_TEXT_FILE:
            raise WorkbenchError(f"proposed_content must be UTF-8 text up to {MAX_TEXT_FILE} bytes.")
        current = self.read_file(project_id, relative_path)
        current_hash = hashlib.sha256(current["content"].encode("utf-8")).hexdigest()
        if expected_sha256 and (not isinstance(expected_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_sha256)):
            raise WorkbenchError("expected_sha256 must be empty or a valid SHA-256 hex digest.")
        import difflib
        before = current["content"].splitlines(keepends=True)
        after = proposed_content.splitlines(keepends=True)
        diff_lines = list(difflib.unified_diff(before, after, fromfile=f"a/{relative_path}",
                                               tofile=f"b/{relative_path}", n=3))
        diff = "".join(diff_lines)
        if len(diff) > 80_000:
            diff = diff[:80_000] + "\n… diff truncado a 80 KiB …\n"
        additions = sum(1 for line in diff_lines if line.startswith("+") and not line.startswith("+++"))
        deletions = sum(1 for line in diff_lines if line.startswith("-") and not line.startswith("---"))
        return {"project_id": self._project_id(project_id), "path": relative_path,
                "current_sha256": current_hash, "expected_sha256_matches": (not expected_sha256 or current_hash == expected_sha256),
                "additions": additions, "deletions": deletions, "diff": diff,
                "unchanged": not bool(diff), "written": False, "executed": False}

    def read_file(self, project_id: Any, relative_path: Any) -> dict[str, Any]:
        path = self._file(project_id, relative_path)
        size = path.stat().st_size
        if size > MAX_TEXT_FILE:
            raise WorkbenchError(f"File exceeds the {MAX_TEXT_FILE} byte text-read limit.")
        raw = path.read_bytes()
        try:
            content = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise WorkbenchError("File is not UTF-8 text; binary assets are not returned as source text.") from exc
        return {"project_id": self._project_id(project_id), "path": relative_path, "content": content, "size_bytes": size}

    def write_file(self, project_id: Any, relative_path: Any, content: Any, overwrite: Any = True) -> dict[str, Any]:
        if not isinstance(content, str) or len(content.encode("utf-8")) > MAX_TEXT_FILE:
            raise WorkbenchError(f"content must be UTF-8 text up to {MAX_TEXT_FILE} bytes.")
        if not isinstance(overwrite, bool):
            raise WorkbenchError("overwrite must be boolean.")
        project = self._project(project_id)
        path = self._file(project_id, relative_path, must_exist=False)
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        # Recheck path components after creating parents to reject symlink races visible at this point.
        checked = self._file(project_id, relative_path, must_exist=False)
        if checked.exists() and not overwrite:
            raise WorkbenchError("File already exists and overwrite=false.")
        flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if overwrite else os.O_EXCL) | getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(checked, flags, 0o600)
        except FileExistsError as exc:
            raise WorkbenchError("File already exists and overwrite=false.") from exc
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="") as handle:
            handle.write(content)
        secure_private_file(checked)
        return {"project_id": project.name, "path": checked.relative_to(project).as_posix(), "written": True, "size_bytes": checked.stat().st_size}

    @staticmethod
    def _atomic_private_write(path: Path, content: bytes) -> None:
        """Replace a file atomically with a private temporary sibling."""
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if path.parent.is_symlink() or path.is_symlink():
            raise WorkbenchError("Atomic patch writes refuse symbolic links.")
        temp = path.with_name(path.name + ".nodo-tmp-" + hashlib.sha256(os.urandom(32)).hexdigest()[:12])
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(temp, flags, 0o600)
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp, path)
            secure_private_file(path)
        finally:
            try:
                temp.unlink(missing_ok=True)
            except OSError:
                pass

    @staticmethod
    def _validate_patch_content(relative_path: str, content: str) -> dict[str, Any]:
        suffix = Path(relative_path).suffix.casefold()
        if suffix == ".py":
            try:
                ast.parse(content, filename=relative_path)
                return {"status": "passed", "method": "Python AST parse; project code was not executed"}
            except SyntaxError as exc:
                return {"status": "failed", "method": "Python AST parse", "line": exc.lineno, "message": (exc.msg or "Syntax error")[:300]}
        if suffix == ".json":
            try:
                json.loads(content)
                return {"status": "passed", "method": "JSON parse"}
            except json.JSONDecodeError as exc:
                return {"status": "failed", "method": "JSON parse", "line": exc.lineno, "message": exc.msg[:300]}
        if suffix in {".js", ".mjs", ".cjs"}:
            node = shutil.which("node")
            if not node:
                return {"status": "not_available", "method": "node --check", "message": "Node.js is not installed; JavaScript syntax validation was skipped."}
            import tempfile
            try:
                with tempfile.TemporaryDirectory(prefix="nodo-patch-check-") as directory:
                    candidate = Path(directory) / ("candidate" + suffix)
                    candidate.write_text(content, encoding="utf-8", newline="\n")
                    completed = subprocess.run([node, "--check", str(candidate)], capture_output=True, text=True, timeout=8, check=False, env=tool_environment(NODE_NO_WARNINGS="1"))
                return {"status": "passed" if completed.returncode == 0 else "failed", "method": "node --check; file was not executed", "message": (completed.stderr or completed.stdout).strip()[:500]}
            except subprocess.TimeoutExpired:
                return {"status": "timeout", "method": "node --check", "message": "JavaScript syntax validation exceeded 8 seconds."}
        return {"status": "not_run", "method": "no safe built-in syntax validator for this file type"}

    def apply_exact_patch(self, project_id: Any, relative_path: Any, expected_sha256: Any, replacements: Any, apply: Any = False) -> dict[str, Any]:
        """Preview or apply exact, hash-guarded replacements with a private backup."""
        if not isinstance(expected_sha256, str) or not re.fullmatch(r"[a-f0-9]{64}", expected_sha256):
            raise WorkbenchError("expected_sha256 must be a lowercase SHA-256 hex digest of the current file.")
        if not isinstance(apply, bool):
            raise WorkbenchError("apply must be boolean; default is preview-only.")
        if not isinstance(replacements, list) or not 1 <= len(replacements) <= 20:
            raise WorkbenchError("replacements must contain 1-20 exact old/new pairs.")
        path = self._file(project_id, relative_path)
        if path.stat().st_size > MAX_TEXT_FILE:
            raise WorkbenchError("Patch target exceeds the 1 MB text-file limit.")
        try:
            original_bytes = path.read_bytes()
            original = original_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise WorkbenchError("Patch target must be UTF-8 text; binary assets are never patched.") from exc
        before_hash = hashlib.sha256(original_bytes).hexdigest()
        if before_hash != expected_sha256:
            raise WorkbenchError("File hash changed since it was inspected; reread the file and regenerate the patch.")
        updated = original
        seen_old: set[str] = set()
        for index, item in enumerate(replacements, 1):
            if not isinstance(item, dict) or set(item) != {"old", "new"}:
                raise WorkbenchError(f"Replacement {index} must contain exactly old and new strings.")
            old, new = item["old"], item["new"]
            if not isinstance(old, str) or not old or len(old) > 10_000 or not isinstance(new, str) or len(new) > 10_000:
                raise WorkbenchError(f"Replacement {index} old/new text must be strings up to 10000 characters; old cannot be empty.")
            if old == new or old in seen_old:
                raise WorkbenchError("Replacement source strings must be unique and must change the file.")
            seen_old.add(old)
            occurrences = updated.count(old)
            if occurrences != 1:
                raise WorkbenchError(f"Replacement {index} matched {occurrences} times; every old fragment must match exactly once.")
            updated = updated.replace(old, new, 1)
        updated_bytes = updated.encode("utf-8")
        if len(updated_bytes) > MAX_TEXT_FILE:
            raise WorkbenchError("Patched content exceeds the 1 MB text-file limit.")
        after_hash = hashlib.sha256(updated_bytes).hexdigest()
        if after_hash == before_hash:
            raise WorkbenchError("Patch does not change the file.")
        diff = "".join(difflib.unified_diff(original.splitlines(keepends=True), updated.splitlines(keepends=True), fromfile=str(relative_path), tofile=str(relative_path) + " (patched)", n=3))
        if len(diff.encode("utf-8")) > 40_000:
            raise WorkbenchError("Patch diff exceeds the 40 KB review limit; split it into smaller patches.")
        validation = self._validate_patch_content(str(relative_path), updated)
        if validation["status"] in {"failed", "timeout"}:
            raise WorkbenchError("Patch rejected before writing because syntax validation did not pass: " + str(validation.get("message", validation.get("line", "validation failed"))))
        result: dict[str, Any] = {"schema": "nodo.dev-exact-patch.v1", "project_id": self._project_id(project_id), "path": str(relative_path), "status": "preview_only", "applied": False, "before_sha256": before_hash, "after_sha256": after_hash, "replacement_count": len(replacements), "diff": diff, "validation": validation, "safety": ["Exact text matches only; no fuzzy replacement.", "Expected SHA-256 prevents applying against a file that changed after inspection.", "Patch content is syntax-checked where a safe validator exists; project code is never executed.", "No patch is applied unless apply=true is explicitly supplied."]}
        if not apply:
            return result

        project = self._project(project_id)
        nodo_dir = project / ".nodo"
        backup_dir = nodo_dir / "patch_backups"
        if nodo_dir.is_symlink() or backup_dir.is_symlink():
            raise WorkbenchError("Patch backup directory cannot be a symbolic link.")
        secure_private_directory(nodo_dir)
        secure_private_directory(backup_dir)
        backup_id = hashlib.sha256((str(relative_path) + before_hash + str(time.time_ns()) + hashlib.sha256(os.urandom(24)).hexdigest()).encode()).hexdigest()[:20]
        backup_file = backup_dir / (backup_id + ".bak")
        metadata_file = backup_dir / (backup_id + ".json")
        backup_file.write_bytes(original_bytes)
        secure_private_file(backup_file)
        metadata = {"backup_id": backup_id, "path": str(relative_path), "original_sha256": before_hash, "patched_sha256": after_hash, "created_at": datetime.now(timezone.utc).isoformat()}
        metadata_file.write_text(json.dumps(metadata, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        secure_private_file(metadata_file)
        try:
            # Recheck immediately before replace to avoid clobbering concurrent edits.
            if hashlib.sha256(path.read_bytes()).hexdigest() != before_hash:
                raise WorkbenchError("File changed during patch preparation; no changes were applied.")
            self._atomic_private_write(path, updated_bytes)
        except Exception:
            backup_file.unlink(missing_ok=True)
            metadata_file.unlink(missing_ok=True)
            raise
        result.update({"status": "applied", "applied": True, "backup_id": backup_id, "backup_path": f".nodo/patch_backups/{backup_id}.bak", "note": "Patch applied atomically after explicit approval; use dev_patch_restore with the current file hash to roll back."})
        return result

    @staticmethod
    def _repair_cycle_id(value: Any) -> str:
        if not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{24}", value):
            raise WorkbenchError("cycle_id must be a 24-character lowercase hex identifier.")
        return value

    def _repair_cycle_storage(self, project_id: Any, cycle_id: Any, *, must_exist: bool = True) -> tuple[Path, Path, dict[str, Any]]:
        safe_id = self._repair_cycle_id(cycle_id)
        project = self._project(project_id)
        nodo_dir = project / ".nodo"
        root = nodo_dir / "repair_cycles"
        cycle_dir = root / safe_id
        for item in (nodo_dir, root, cycle_dir):
            if item.is_symlink():
                raise WorkbenchError("Repair-cycle storage refuses symbolic links.")
        if not must_exist:
            secure_private_directory(nodo_dir)
            secure_private_directory(root)
            secure_private_directory(cycle_dir)
            return project, cycle_dir, {}
        metadata_path = cycle_dir / "cycle.json"
        if metadata_path.is_symlink() or not metadata_path.is_file():
            raise WorkbenchError("Repair cycle was not found.")
        try:
            metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise WorkbenchError("Repair-cycle metadata is unreadable or invalid.") from exc
        if not isinstance(metadata, dict) or metadata.get("cycle_id") != safe_id or metadata.get("project_id") != self._project_id(project_id):
            raise WorkbenchError("Repair-cycle metadata does not match this project.")
        return project, cycle_dir, metadata

    def _repair_cycle_authorize(self, metadata: dict[str, Any], owner: Any) -> None:
        if not isinstance(owner, str) or not owner or len(owner) > 160:
            raise WorkbenchError("A valid authenticated owner is required for this repair cycle.")
        if metadata.get("owner") != owner:
            raise WorkbenchError("This repair cycle belongs to another principal.")

    @staticmethod
    def _repair_cycle_collect_findings(reports: list[dict[str, Any]]) -> list[dict[str, Any]]:
        collected: list[dict[str, Any]] = []
        for report in reports:
            findings = report.get("findings") if isinstance(report, dict) else None
            if isinstance(findings, list):
                for finding in findings[:200]:
                    if isinstance(finding, dict):
                        collected.append({key: finding.get(key) for key in ("code", "severity", "status", "message", "title", "recommendation", "count") if key in finding})
            status = report.get("status") if isinstance(report, dict) else None
            if status in {"failed", "needs_attention", "clipping_detected", "error"}:
                collected.append({"code": "validator_status", "severity": "high", "status": status, "message": "Un validador indicó que el candidato requiere atención."})
        return collected[:500]

    def _repair_cycle_audit_file(self, project_id: str, relative_path: str, domain: str) -> dict[str, Any]:
        """Run bounded, read-only format checks. Unsupported semantics stay explicitly external."""
        path = self._file(project_id, relative_path)
        suffix = path.suffix.casefold()
        reports: list[dict[str, Any]] = []
        methods: list[str] = []
        external: list[str] = []
        try:
            if domain in {"code", "web_app", "data_docs", "workflow", "security"}:
                if suffix in {".py", ".js", ".mjs", ".cjs", ".json", ".html", ".htm", ".css"}:
                    reports.append(self.validate_code(project_id, relative_path))
                    methods.append("safe_static_validation")
                elif domain == "data_docs" and suffix in {".md", ".txt", ".csv"}:
                    raw = path.read_bytes()
                    if len(raw) > MAX_TEXT_FILE:
                        raise WorkbenchError("Document exceeds the 1 MB bounded validation limit.")
                    text_value = raw.decode("utf-8")
                    if not text_value.strip():
                        reports.append({"status": "failed", "findings": [{"code": "empty_document", "severity": "high", "message": "El documento está vacío."}]})
                    elif suffix == ".csv":
                        rows = [line for line in text_value.splitlines() if line.strip()]
                        widths = [len(line.split(",")) for line in rows]
                        mismatches = sum(1 for width in widths if width != widths[0]) if widths else 0
                        reports.append({"status": "passed" if rows and mismatches == 0 else "passed_with_warnings", "rows": len(rows), "column_counts": sorted(set(widths)), "findings": ([{"code": "csv_column_count_mismatch", "severity": "warning", "count": mismatches, "message": "Las filas CSV no tienen el mismo número de campos (comprobación simple; campos entrecomillados requieren parser CSV completo)."}] if mismatches else [])})
                        external.append("La consistencia CSV se evaluó con un chequeo delimitado por comas; no sustituye un parser CSV completo ni un contrato de esquema.")
                    else:
                        reports.append({"status": "passed", "encoding": "UTF-8", "characters": len(text_value), "findings": []})
                    methods.append("bounded_text_validation")
                else:
                    external.append("No hay validador local seguro para esta extensión.")
            elif domain == "image":
                if suffix == ".png":
                    reports.append(self.image_asset_audit(project_id, relative_path))
                    methods.append("png_pixel_audit")
                else:
                    external.append("La auditoría de imagen local admite PNG en esta versión.")
            elif domain == "2d":
                if suffix == ".png":
                    reports.append(self.image_asset_audit(project_id, relative_path))
                    methods.append("png_pixel_audit")
                elif suffix in {".json", ".tmj", ".tsj", ".js", ".mjs", ".css", ".html"}:
                    reports.append(self.validate_code(project_id, relative_path))
                    methods.append("2d_manifest_or_source_validation")
                else:
                    external.append("Se requiere el validador del motor o formato 2D correspondiente.")
            elif domain == "3d":
                if suffix == ".obj":
                    # OBJ has a native CPU topology parser/auditor; do not route it
                    # through the glTF container inspector, which only accepts GLB/GLTF.
                    reports.append(self.model_quality_audit(project_id, relative_path))
                    methods.append("obj_topology_audit")
                elif suffix in {".glb", ".gltf"}:
                    reports.append(self.audit_3d_asset(project_id, relative_path))
                    reports.append(self.model_quality_audit(project_id, relative_path))
                    methods.append("gltf_asset_and_topology_audit")
                    if suffix == ".glb":
                        reports.append(self.model_rig_audit(project_id, relative_path))
                        reports.append(self.model_animation_audit(project_id, relative_path, 5))
                        methods.append("gltf_rig_and_animation_audit")
                else:
                    external.append("Se requiere Blender o el motor de destino para este formato 3D.")
            elif domain == "audio":
                if suffix == ".wav":
                    reports.append(self.analyze_audio(project_id, relative_path))
                    methods.append("pcm_wav_signal_audit")
                    external.append("Las métricas PCM no evalúan calidad perceptual, timbre, inteligibilidad ni mastering.")
                else:
                    external.append("La auditoría local de audio admite WAV PCM.")
            elif domain == "video":
                ffprobe = shutil.which("ffprobe")
                if ffprobe and suffix in {".mp4", ".mov", ".mkv", ".webm", ".avi", ".m4v"}:
                    try:
                        completed = subprocess.run([ffprobe, "-v", "error", "-show_entries", "format=duration:stream=codec_type,codec_name,width,height,r_frame_rate", "-of", "json", str(path)], capture_output=True, text=True, timeout=8, check=False, env=tool_environment())
                    except subprocess.TimeoutExpired:
                        reports.append({"status": "timeout", "findings": [{"code": "ffprobe_timeout", "severity": "warning", "message": "ffprobe superó el límite de 8 segundos."}]})
                    else:
                        if completed.returncode == 0:
                            probe = json.loads(completed.stdout or "{}")
                            reports.append({"status": "passed", "probe": probe, "findings": []})
                            methods.append("ffprobe_metadata_only")
                        else:
                            reports.append({"status": "failed", "findings": [{"code": "video_container_probe_failed", "severity": "high", "message": (completed.stderr or "No se pudo analizar el contenedor.")[:300]}]})
                else:
                    external.append("Se necesita ffprobe para metadatos de contenedor; la continuidad visual y edición requieren evaluación de frames/motor externo.")
            else:
                external.append("No se definió una ruta de validación local para este dominio.")
        except (WorkbenchError, OSError, ValueError, json.JSONDecodeError) as exc:
            reports.append({"status": "failed", "findings": [{"code": "candidate_validation_error", "severity": "high", "message": str(exc)[:300]}]})
        findings = self._repair_cycle_collect_findings(reports)
        statuses = [str(item.get("status", "")) for item in reports]
        failed = any(status in {"failed", "needs_attention", "error", "timeout", "clipping_detected"} for status in statuses)
        warnings = any(status == "passed_with_warnings" for status in statuses) or any(item.get("severity") in {"warning", "high", "critical"} for item in findings)
        if failed:
            status = "failed"
        elif not reports:
            status = "requires_external_validation"
        elif external:
            status = "passed_with_external_checks"
        elif warnings:
            status = "passed_with_warnings"
        else:
            status = "passed"
        return {"path": relative_path, "domain": domain, "status": status, "methods": methods,
                "reports": reports[:8], "findings": findings, "external_checks_required": external,
                "executed_project_code": False, "network_requests": 0}

    def _repair_candidate_output(self, project_id: Any, output_path: Any, expected_suffix: str) -> Path:
        """Resolve a new public candidate path; never create directories or follow symlinks."""
        if not isinstance(output_path, str) or not output_path.strip() or len(output_path) > 240:
            raise WorkbenchError("candidate_path must contain 1-240 characters.")
        blocked = {".nodo", ".git", "node_modules", ".venv", "secrets", "credentials", "private"}
        parts = Path(output_path).parts
        if any(part.casefold() in blocked for part in parts):
            raise WorkbenchError("Generated candidates cannot be written to private, dependency or credential paths.")
        target = self._file(project_id, output_path, must_exist=False)
        project = self._project(project_id)
        if target.suffix.casefold() != expected_suffix.casefold():
            raise WorkbenchError(f"candidate_path must use the {expected_suffix} extension.")
        if target.exists() or target.is_symlink():
            raise WorkbenchError("candidate_path already exists; generated candidates never overwrite files.")
        if not target.parent.is_dir() or target.parent.is_symlink():
            raise WorkbenchError("candidate_path parent must be an existing, non-symbolic-link directory.")
        try:
            target.parent.resolve(strict=True).relative_to(project.resolve(strict=True))
        except (OSError, ValueError) as exc:
            raise WorkbenchError("candidate_path parent escapes the project directory.") from exc
        return target

    @staticmethod
    def _write_candidate_exclusive(target: Path, payload: bytes) -> None:
        """Create candidate bytes with O_EXCL/O_NOFOLLOW; no existing file is replaced."""
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(target, flags, 0o600)
        except FileExistsError as exc:
            raise WorkbenchError("candidate_path appeared concurrently; refusing to overwrite it.") from exc
        try:
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
        except Exception:
            target.unlink(missing_ok=True)
            raise

    def generate_repair_candidate(self, project_id: Any, source_path: Any, candidate_path: Any, domain: Any,
                                  strategy: Any, owner: Any, weld_epsilon: Any = 0.0001,
                                  symptom_id: Any = None, acceptance_criteria: Any = None) -> dict[str, Any]:
        """Create a narrowly scoped deterministic candidate and immediately stage its repair cycle.

        This is intentionally not an LLM call or a general-purpose code fixer. Every
        strategy is deterministic, bounded and limited to a documented file format.
        """
        allowed_domains = {"image", "code", "2d", "3d", "web_app", "audio", "video", "data_docs", "security", "workflow"}
        if domain not in allowed_domains:
            raise WorkbenchError("domain must be one of: " + ", ".join(sorted(allowed_domains)))
        source = self._file(project_id, source_path)
        if any(part.casefold() in {".nodo", ".git", "node_modules", ".venv", "secrets", "credentials", "private"} for part in Path(source_path).parts):
            raise WorkbenchError("Repair candidate generation cannot read private, dependency or credential paths.")
        if source.stat().st_size <= 0 or source.stat().st_size > MAX_AUDIO_BYTES:
            raise WorkbenchError("Source must be non-empty and no larger than 32 MB.")
        source_bytes = source.read_bytes()
        if not source_bytes or len(source_bytes) > MAX_AUDIO_BYTES:
            raise WorkbenchError("Source changed size during reading; refusing candidate generation.")
        candidate: Path | None = None
        generated_report: Path | None = None
        details: dict[str, Any] = {}
        try:
            if strategy == "json_trailing_commas":
                if source.suffix.casefold() != ".json" or domain not in {"code", "2d", "web_app", "data_docs", "security", "workflow"}:
                    raise WorkbenchError("json_trailing_commas only supports .json files in code/2d/web_app/data_docs/security/workflow domains.")
                if len(source_bytes) > MAX_TEXT_FILE:
                    raise WorkbenchError("JSON repair is limited to 1 MB.")
                try:
                    original_text = source_bytes.decode("utf-8-sig")
                except UnicodeError as exc:
                    raise WorkbenchError("JSON candidate generation requires UTF-8 input.") from exc
                without_commas, removed = _remove_json_trailing_commas(original_text)
                bom_removed = source_bytes.startswith(b"\xef\xbb\xbf")
                if not removed and not bom_removed:
                    raise WorkbenchError("No supported deterministic JSON repair was found; no candidate was created.")
                try:
                    parsed = _strict_json_loads(without_commas)
                except (json.JSONDecodeError, ValueError) as exc:
                    raise WorkbenchError(f"JSON remains invalid after the permitted punctuation repair: {str(exc)[:240]}") from exc
                # Re-serialize only for a parse check; the actual candidate retains all
                # original whitespace, ordering and number lexemes except removed commas/BOM.
                if _strict_json_loads(without_commas) != parsed:
                    raise WorkbenchError("JSON semantic round-trip check failed.")
                candidate = self._repair_candidate_output(project_id, candidate_path, ".json")
                candidate_bytes = without_commas.encode("utf-8")
                details = {"strategy": strategy, "trailing_commas_removed": removed, "utf8_bom_removed": bom_removed,
                           "json_parse_after_repair": True, "duplicate_keys_rejected": True,
                           "change_scope": "Only UTF-8 BOM and commas immediately before } or ] outside JSON strings were removed."}
                self._write_candidate_exclusive(candidate, candidate_bytes)
            elif strategy == "text_bom_newlines":
                supported = {".py", ".js", ".mjs", ".cjs", ".html", ".htm", ".css", ".md", ".txt", ".csv"}
                if source.suffix.casefold() not in supported or domain not in {"code", "web_app", "2d", "data_docs", "security", "workflow"}:
                    raise WorkbenchError("text_bom_newlines supports UTF-8 source/code/document files only; choose a matching domain.")
                if len(source_bytes) > MAX_TEXT_FILE:
                    raise WorkbenchError("Text normalization is limited to 1 MB.")
                try:
                    original_text = source_bytes.decode("utf-8-sig")
                except UnicodeError as exc:
                    raise WorkbenchError("Text normalization requires valid UTF-8 input.") from exc
                normalized = original_text.replace("\r\n", "\n").replace("\r", "\n")
                bom_removed = source_bytes.startswith(b"\xef\xbb\xbf")
                newline_changes = original_text.count("\r")
                if normalized == source_bytes.decode("utf-8", errors="replace"):
                    raise WorkbenchError("Source has no supported BOM or newline normalization issue; no candidate was created.")
                candidate = self._repair_candidate_output(project_id, candidate_path, source.suffix)
                candidate_bytes = normalized.encode("utf-8")
                details = {"strategy": strategy, "utf8_bom_removed": bom_removed, "newline_sequences_normalized": newline_changes,
                           "change_scope": "UTF-8 BOM removed and CRLF/CR line endings normalized to LF; content tokens unchanged."}
                self._write_candidate_exclusive(candidate, candidate_bytes)
            elif strategy == "obj_conservative_mesh":
                if source.suffix.casefold() != ".obj" or domain != "3d":
                    raise WorkbenchError("obj_conservative_mesh only supports OBJ files in the 3d domain.")
                candidate = self._repair_candidate_output(project_id, candidate_path, ".obj")
                try:
                    result = _repair_3d_obj_mesh(self._project(project_id), source_path, weld_epsilon, candidate.relative_to(self._project(project_id)).as_posix())
                except (ValueError, OSError) as exc:
                    raise WorkbenchError(str(exc)) from exc
                generated_report = self._file(project_id, result["report"])
                details = {"strategy": strategy, **result, "change_scope": "Conservative position welding and degenerate/duplicate face removal; UV/normals/material/group metadata preserved by the OBJ repairer."}
                if result.get("output") != candidate.relative_to(self._project(project_id)).as_posix():
                    raise WorkbenchError("OBJ repairer output path did not match the reserved candidate path.")
            else:
                raise WorkbenchError("strategy must be json_trailing_commas, text_bom_newlines or obj_conservative_mesh.")

            assert candidate is not None
            candidate_bytes = candidate.read_bytes()
            if not candidate_bytes or len(candidate_bytes) > MAX_AUDIO_BYTES:
                raise WorkbenchError("Generated candidate is empty or exceeds 32 MB.")
            candidate_hash = hashlib.sha256(candidate_bytes).hexdigest()
            if candidate_hash == hashlib.sha256(source_bytes).hexdigest():
                raise WorkbenchError("Generated candidate is byte-identical to the source; no cycle was created.")
            # Local static checks are executed before staging, but not as a substitute
            # for human acceptance criteria or external DCC/engine/perceptual checks.
            preflight = self._repair_cycle_audit_file(self._project_id(project_id), candidate.relative_to(self._project(project_id)).as_posix(), domain)
            if preflight.get("status") == "failed":
                raise WorkbenchError("Generated candidate failed local validation; candidate was discarded. Review the preflight report.")
            cycle = self.prepare_repair_cycle(project_id, source_path, candidate.relative_to(self._project(project_id)).as_posix(),
                                              domain, owner, symptom_id, acceptance_criteria)
            return {"schema": "nodo.repair-candidate.generate.v1", "status": "candidate_staged",
                    "project_id": self._project_id(project_id), "source_path": source.relative_to(self._project(project_id)).as_posix(),
                    "candidate_path": candidate.relative_to(self._project(project_id)).as_posix(),
                    "candidate_sha256": candidate_hash, "candidate_size_bytes": len(candidate_bytes),
                    "strategy": strategy, "generator": "deterministic_local_no_provider_call",
                    "preflight": preflight, "generation": details, "cycle": cycle,
                    "source_modified": False, "candidate_overwritten": False,
                    "next": "Ejecutar nodo_repair_cycle_validate y nodo_repair_cycle_compare; revisar diff y criterios; usar apply solo con aprobación explícita."}
        except Exception:
            if candidate is not None:
                try:
                    candidate.unlink(missing_ok=True)
                except OSError:
                    pass
            if generated_report is not None:
                try:
                    generated_report.unlink(missing_ok=True)
                except OSError:
                    pass
            raise

    def prepare_repair_cycle(self, project_id: Any, source_path: Any, candidate_path: Any, domain: Any,
                             owner: Any, symptom_id: Any = None, acceptance_criteria: Any = None) -> dict[str, Any]:
        """Snapshot a proposed replacement into private staging; never change the source file."""
        from .capability_gap_resolver import DOMAINS, GAPS
        if domain not in DOMAINS:
            raise WorkbenchError("domain must be one of: " + ", ".join(DOMAINS))
        if symptom_id is not None and (not isinstance(symptom_id, str) or not any(item["id"] == symptom_id and item["domain"] == domain for item in GAPS)):
            raise WorkbenchError("symptom_id is not present in the selected domain's capability-gap catalog.")
        if acceptance_criteria is None:
            acceptance_criteria = []
        if not isinstance(acceptance_criteria, list) or len(acceptance_criteria) > 8 or any(not isinstance(item, str) or not 3 <= len(item.strip()) <= 300 for item in acceptance_criteria):
            raise WorkbenchError("acceptance_criteria must contain up to 8 strings of 3-300 characters.")
        if not isinstance(owner, str) or not owner or len(owner) > 160:
            raise WorkbenchError("A valid authenticated owner is required.")
        source = self._file(project_id, source_path)
        candidate = self._file(project_id, candidate_path)
        project = self._project(project_id)
        for raw in (source_path, candidate_path):
            if any(part.casefold() in {".nodo", ".git", "node_modules", ".venv", "secrets", "credentials"} for part in Path(raw).parts):
                raise WorkbenchError("Repair cycles cannot use private, dependency or credential paths as source/candidate inputs.")
        if source == candidate or source.suffix.casefold() != candidate.suffix.casefold():
            raise WorkbenchError("Source and candidate must be different project files with the same extension.")
        if source.stat().st_size <= 0 or candidate.stat().st_size <= 0 or max(source.stat().st_size, candidate.stat().st_size) > MAX_AUDIO_BYTES:
            raise WorkbenchError("Source and candidate must be non-empty and no larger than 32 MB each.")
        source_bytes, candidate_bytes = source.read_bytes(), candidate.read_bytes()
        # Recheck after reading to guard against concurrent file growth between stat and read.
        if not source_bytes or not candidate_bytes or max(len(source_bytes), len(candidate_bytes)) > MAX_AUDIO_BYTES:
            raise WorkbenchError("Source or candidate changed size during staging; refusing to snapshot it.")
        before_hash = hashlib.sha256(source_bytes).hexdigest()
        candidate_hash = hashlib.sha256(candidate_bytes).hexdigest()
        if before_hash == candidate_hash:
            raise WorkbenchError("Candidate is byte-identical to the source; there is no proposed repair to review.")
        cycle_id = hashlib.sha256(os.urandom(48) + before_hash.encode() + candidate_hash.encode()).hexdigest()[:24]
        _, cycle_dir, _ = self._repair_cycle_storage(project_id, cycle_id, must_exist=False)
        baseline_name = "baseline" + source.suffix.casefold()
        candidate_name = "candidate" + candidate.suffix.casefold()
        baseline_file, candidate_file = cycle_dir / baseline_name, cycle_dir / candidate_name
        baseline_file.write_bytes(source_bytes); secure_private_file(baseline_file)
        candidate_file.write_bytes(candidate_bytes); secure_private_file(candidate_file)
        metadata = {
            "schema": "nodo.repair-cycle.v1", "cycle_id": cycle_id, "project_id": self._project_id(project_id),
            "owner": owner, "domain": domain, "symptom_id": symptom_id,
            "source_path": source.relative_to(project).as_posix(), "candidate_origin_path": candidate.relative_to(project).as_posix(),
            "baseline_file": baseline_name, "candidate_file": candidate_name,
            "baseline_sha256": before_hash, "candidate_sha256": candidate_hash,
            "baseline_size_bytes": len(source_bytes), "candidate_size_bytes": len(candidate_bytes),
            "acceptance_criteria": [item.strip() for item in acceptance_criteria],
            "status": "prepared", "created_at": datetime.now(timezone.utc).isoformat(),
            "validation": None, "backup_file": None,
        }
        metadata_path = cycle_dir / "cycle.json"
        metadata_path.write_text(json.dumps(metadata, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        secure_private_file(metadata_path)
        return {"schema": "nodo.repair-cycle.prepare.v1", "cycle_id": cycle_id, "project_id": metadata["project_id"],
                "status": "prepared", "source_path": metadata["source_path"], "candidate_origin_path": metadata["candidate_origin_path"],
                "baseline_sha256": before_hash, "candidate_sha256": candidate_hash, "domain": domain,
                "symptom_id": symptom_id, "acceptance_criteria": metadata["acceptance_criteria"],
                "source_modified": False, "candidate_staged_privately": True,
                "next": "Ejecutar nodo_repair_cycle_validate; revisar hallazgos y comparativa; aplicar solo con approve=true explícito."}

    def validate_repair_cycle(self, project_id: Any, cycle_id: Any, owner: Any) -> dict[str, Any]:
        project, cycle_dir, metadata = self._repair_cycle_storage(project_id, cycle_id)
        self._repair_cycle_authorize(metadata, owner)
        if metadata.get("status") not in {"prepared", "validated", "applied", "rolled_back"}:
            raise WorkbenchError("Repair-cycle state is not valid for validation.")
        baseline_path, candidate_path = cycle_dir / metadata["baseline_file"], cycle_dir / metadata["candidate_file"]
        if baseline_path.is_symlink() or candidate_path.is_symlink() or not baseline_path.is_file() or not candidate_path.is_file():
            raise WorkbenchError("Repair-cycle staged snapshots are missing or unsafe.")
        baseline_hash = hashlib.sha256(baseline_path.read_bytes()).hexdigest()
        candidate_hash = hashlib.sha256(candidate_path.read_bytes()).hexdigest()
        if baseline_hash != metadata["baseline_sha256"] or candidate_hash != metadata["candidate_sha256"]:
            raise WorkbenchError("Staged snapshots changed after preparation; refusing to validate altered evidence.")
        source = self._file(project_id, metadata["source_path"])
        source_hash = hashlib.sha256(source.read_bytes()).hexdigest()
        source_fresh = source_hash == metadata["baseline_sha256"] if metadata.get("status") != "applied" else source_hash == metadata["candidate_sha256"]
        if not source_fresh and metadata.get("status") != "rolled_back":
            metadata["status"] = "stale_source"
            (cycle_dir / "cycle.json").write_text(json.dumps(metadata, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            raise WorkbenchError("Source changed since repair-cycle preparation; create a new cycle from the latest version.")
        hidden_candidate_rel = (Path(".nodo") / "repair_cycles" / metadata["cycle_id"] / metadata["candidate_file"]).as_posix()
        hidden_baseline_rel = (Path(".nodo") / "repair_cycles" / metadata["cycle_id"] / metadata["baseline_file"]).as_posix()
        before_report = self._repair_cycle_audit_file(str(project_id), hidden_baseline_rel, metadata["domain"])
        after_report = self._repair_cycle_audit_file(str(project_id), hidden_candidate_rel, metadata["domain"])
        before_codes = {str(item.get("code")) for item in before_report.get("findings", []) if item.get("code")}
        after_codes = {str(item.get("code")) for item in after_report.get("findings", []) if item.get("code")}
        resolved = sorted(before_codes - after_codes)
        introduced = sorted(after_codes - before_codes)
        candidate_status = after_report["status"]
        if candidate_status == "failed":
            status = "validation_failed"
        elif candidate_status == "requires_external_validation":
            status = "requires_external_validation"
        elif introduced:
            status = "regression_detected"
        elif resolved:
            status = "improved"
        elif candidate_status in {"passed", "passed_with_warnings", "passed_with_external_checks"}:
            status = "validated_no_regression"
        else:
            status = "needs_review"
        validation = {
            "status": status, "candidate_status": candidate_status,
            "before": before_report, "after": after_report,
            "resolved_finding_codes": resolved, "introduced_finding_codes": introduced,
            "before_finding_count": len(before_report.get("findings", [])),
            "after_finding_count": len(after_report.get("findings", [])),
            "source_sha256_at_validation": source_hash,
            "validated_at": datetime.now(timezone.utc).isoformat(),
            "automatic_execution": False, "acceptance_criteria_verified": False,
            "warnings_present": (candidate_status == "passed_with_warnings" or any(
                item.get("severity") in {"warning", "high", "critical"}
                for item in after_report.get("findings", [])
            )),
            "external_validation_required": bool(after_report.get("external_checks_required")) or candidate_status == "requires_external_validation",
            "note": "La mejora técnica observada no demuestra corrección semántica/estética ni satisface criterios que requieren revisión humana o motor externo.",
        }
        metadata["validation"] = validation
        if metadata.get("status") not in {"applied", "rolled_back"}:
            metadata["status"] = "validated"
        cycle_meta = cycle_dir / "cycle.json"
        cycle_meta.write_text(json.dumps(metadata, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        secure_private_file(cycle_meta)
        return {"schema": "nodo.repair-cycle.validation.v1", "cycle_id": metadata["cycle_id"], **validation,
                "source_modified": False, "next": "Revisar before/after, criterios y dependencias externas; aplicar solo tras aprobación explícita."}

    def apply_repair_cycle(self, project_id: Any, cycle_id: Any, owner: Any, approve: Any = False,
                           acknowledge_warnings: Any = False, acknowledge_external: Any = False) -> dict[str, Any]:
        if not isinstance(approve, bool) or not isinstance(acknowledge_warnings, bool) or not isinstance(acknowledge_external, bool):
            raise WorkbenchError("Approval and acknowledgement flags must be booleans.")
        project, cycle_dir, metadata = self._repair_cycle_storage(project_id, cycle_id)
        self._repair_cycle_authorize(metadata, owner)
        if not approve:
            return {"schema": "nodo.repair-cycle.apply.v1", "cycle_id": metadata["cycle_id"], "status": "approval_required", "applied": False, "source_modified": False,
                    "required": "Set approve=true only after reviewing the validation report and the source/candidate diff."}
        if metadata.get("status") != "validated" or not isinstance(metadata.get("validation"), dict):
            raise WorkbenchError("Cycle must be validated and not stale/applied before approval can apply it.")
        validation = metadata["validation"]
        candidate_status = validation.get("candidate_status")
        if candidate_status == "failed" or validation.get("status") in {"validation_failed", "regression_detected", "needs_review"}:
            raise WorkbenchError("Candidate validation failed or introduced findings; resolve them before applying.")
        if validation.get("warnings_present") and not acknowledge_warnings:
            return {"schema": "nodo.repair-cycle.apply.v1", "cycle_id": metadata["cycle_id"], "status": "warning_acknowledgement_required", "applied": False, "source_modified": False}
        if validation.get("external_validation_required") and not acknowledge_external:
            return {"schema": "nodo.repair-cycle.apply.v1", "cycle_id": metadata["cycle_id"], "status": "external_validation_required", "applied": False, "source_modified": False}
        source = self._file(project_id, metadata["source_path"])
        current_bytes = source.read_bytes()
        current_hash = hashlib.sha256(current_bytes).hexdigest()
        if current_hash != metadata["baseline_sha256"]:
            metadata["status"] = "stale_source"
            cycle_meta = cycle_dir / "cycle.json"
            cycle_meta.write_text(json.dumps(metadata, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"); secure_private_file(cycle_meta)
            raise WorkbenchError("Source hash changed after validation; no repair was applied.")
        candidate_file = cycle_dir / metadata["candidate_file"]
        candidate_bytes = candidate_file.read_bytes()
        candidate_hash = hashlib.sha256(candidate_bytes).hexdigest()
        if candidate_hash != metadata["candidate_sha256"]:
            raise WorkbenchError("Candidate snapshot hash changed; no repair was applied.")
        backup_dir = project / ".nodo" / "repair_backups"
        if backup_dir.is_symlink():
            raise WorkbenchError("Repair backup directory cannot be a symbolic link.")
        secure_private_directory(backup_dir)
        backup_file = backup_dir / (metadata["cycle_id"] + ".bak")
        if backup_file.exists() or backup_file.is_symlink():
            raise WorkbenchError("A backup already exists for this repair cycle; refusing to overwrite it.")
        backup_file.write_bytes(current_bytes); secure_private_file(backup_file)
        try:
            if hashlib.sha256(source.read_bytes()).hexdigest() != metadata["baseline_sha256"]:
                raise WorkbenchError("Source changed during approval; no repair was applied.")
            self._atomic_private_write(source, candidate_bytes)
        except Exception:
            backup_file.unlink(missing_ok=True)
            raise
        metadata.update({"status": "applied", "backup_file": backup_file.relative_to(project).as_posix(),
                         "applied_at": datetime.now(timezone.utc).isoformat(), "applied_sha256": candidate_hash,
                         "approved_by": owner})
        cycle_meta = cycle_dir / "cycle.json"
        cycle_meta.write_text(json.dumps(metadata, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"); secure_private_file(cycle_meta)
        return {"schema": "nodo.repair-cycle.apply.v1", "cycle_id": metadata["cycle_id"], "status": "applied", "applied": True,
                "project_id": metadata["project_id"], "path": metadata["source_path"],
                "before_sha256": metadata["baseline_sha256"], "after_sha256": candidate_hash,
                "backup_path": metadata["backup_file"], "approval": {"approved": True, "approved_by": owner},
                "safety": ["Source/candidate hashes rechecked immediately before write.", "Original file backed up in private .nodo storage.", "Atomic replace; no project code executed."]}

    def compare_repair_cycle(self, project_id: Any, cycle_id: Any, owner: Any) -> dict[str, Any]:
        project, cycle_dir, metadata = self._repair_cycle_storage(project_id, cycle_id)
        self._repair_cycle_authorize(metadata, owner)
        validation = metadata.get("validation")
        if not isinstance(validation, dict):
            return self.validate_repair_cycle(project_id, cycle_id, owner)
        current = self._file(project_id, metadata["source_path"])
        current_hash = hashlib.sha256(current.read_bytes()).hexdigest()
        expected = metadata.get("candidate_sha256") if metadata.get("status") == "applied" else metadata.get("baseline_sha256")
        return {"schema": "nodo.repair-cycle.compare.v1", "cycle_id": metadata["cycle_id"],
                "status": "current_matches_applied_candidate" if metadata.get("status") == "applied" and current_hash == expected else ("current_matches_baseline" if current_hash == expected else "source_changed_since_cycle"),
                "cycle_status": metadata.get("status"), "before_sha256": metadata.get("baseline_sha256"),
                "candidate_sha256": metadata.get("candidate_sha256"), "current_sha256": current_hash,
                "validation": validation, "backup_path": metadata.get("backup_file"),
                "acceptance_criteria": metadata.get("acceptance_criteria", []),
                "acceptance_criteria_verified": False,
                "note": "La comparativa prueba integridad y métricas de los validadores locales; la aceptación semántica y visual continúa requiriendo criterios y revisión adecuados."}

    def rollback_repair_cycle(self, project_id: Any, cycle_id: Any, owner: Any, expected_current_sha256: Any) -> dict[str, Any]:
        if not isinstance(expected_current_sha256, str) or not re.fullmatch(r"[a-f0-9]{64}", expected_current_sha256):
            raise WorkbenchError("expected_current_sha256 must be a lowercase SHA-256 digest.")
        project, cycle_dir, metadata = self._repair_cycle_storage(project_id, cycle_id)
        self._repair_cycle_authorize(metadata, owner)
        if metadata.get("status") != "applied" or not metadata.get("backup_file"):
            raise WorkbenchError("Only an applied repair cycle can be rolled back.")
        source = self._file(project_id, metadata["source_path"])
        current_bytes = source.read_bytes()
        current_hash = hashlib.sha256(current_bytes).hexdigest()
        if current_hash != expected_current_sha256 or current_hash != metadata.get("candidate_sha256"):
            raise WorkbenchError("Current file no longer matches the applied candidate; refusing to overwrite newer edits.")
        backup = self._file(project_id, metadata["backup_file"])
        original_bytes = backup.read_bytes()
        original_hash = hashlib.sha256(original_bytes).hexdigest()
        if original_hash != metadata.get("baseline_sha256"):
            raise WorkbenchError("Repair backup integrity check failed; rollback was refused.")
        self._atomic_private_write(source, original_bytes)
        metadata.update({"status": "rolled_back", "rolled_back_at": datetime.now(timezone.utc).isoformat(), "rolled_back_by": owner})
        cycle_meta = cycle_dir / "cycle.json"
        cycle_meta.write_text(json.dumps(metadata, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"); secure_private_file(cycle_meta)
        return {"schema": "nodo.repair-cycle.rollback.v1", "cycle_id": metadata["cycle_id"], "rolled_back": True,
                "path": metadata["source_path"], "restored_sha256": original_hash, "previous_sha256": current_hash,
                "backup_integrity": "passed", "atomic_restore": True}

    def restore_exact_patch(self, project_id: Any, backup_id: Any, expected_current_sha256: Any) -> dict[str, Any]:
        if not isinstance(backup_id, str) or not re.fullmatch(r"[a-f0-9]{20}", backup_id):
            raise WorkbenchError("backup_id is invalid.")
        if not isinstance(expected_current_sha256, str) or not re.fullmatch(r"[a-f0-9]{64}", expected_current_sha256):
            raise WorkbenchError("expected_current_sha256 must be a lowercase SHA-256 digest.")
        project = self._project(project_id)
        backup_dir = project / ".nodo" / "patch_backups"
        if backup_dir.is_symlink() or (project / ".nodo").is_symlink():
            raise WorkbenchError("Patch backup directory cannot be a symbolic link.")
        metadata_file = backup_dir / (backup_id + ".json")
        backup_file = backup_dir / (backup_id + ".bak")
        if metadata_file.is_symlink() or backup_file.is_symlink() or not metadata_file.is_file() or not backup_file.is_file():
            raise WorkbenchError("Patch backup was not found or is not a regular file.")
        try:
            metadata = json.loads(metadata_file.read_text(encoding="utf-8"))
            relative_path = metadata["path"]
            original_hash = metadata["original_sha256"]
            patched_hash = metadata["patched_sha256"]
            original_bytes = backup_file.read_bytes()
        except (OSError, UnicodeError, ValueError, KeyError, TypeError) as exc:
            raise WorkbenchError("Patch backup metadata is invalid or unreadable.") from exc
        if hashlib.sha256(original_bytes).hexdigest() != original_hash:
            raise WorkbenchError("Backup integrity check failed; refusing to restore corrupted data.")
        target = self._file(project_id, relative_path)
        current_bytes = target.read_bytes()
        current_hash = hashlib.sha256(current_bytes).hexdigest()
        if current_hash != expected_current_sha256 or current_hash != patched_hash:
            raise WorkbenchError("Current file no longer matches the exact patched version; refusing to overwrite newer edits.")
        self._atomic_private_write(target, original_bytes)
        return {"schema": "nodo.dev-patch-restore.v1", "project_id": self._project_id(project_id), "path": relative_path, "restored": True, "restored_sha256": original_hash, "previous_sha256": current_hash, "backup_id": backup_id}

    def build_prompt(self, project_type: Any, brief: Any, constraints: Any = None) -> dict[str, Any]:
        supported = {"web", "landing_page", "dashboard", "game2d", "game3d", "2d_art", "3d_scene", "3d_model", "audio", "fullstack", "modding", "cinematic"}
        if project_type not in supported:
            raise WorkbenchError(f"project_type must be one of: {', '.join(sorted(supported))}.")
        if not isinstance(brief, str) or not 10 <= len(brief.strip()) <= 4000:
            raise WorkbenchError("brief must contain 10-4000 characters.")
        if constraints is None:
            constraints = []
        if not isinstance(constraints, list) or len(constraints) > 20 or any(not isinstance(x, str) or len(x) > 240 for x in constraints):
            raise WorkbenchError("constraints must be a list of up to 20 short strings.")
        stack = {
            "web": "semantic HTML5, modern CSS, modular JavaScript; responsive and accessible",
            "landing_page": "semantic HTML5, CSS Grid/Flexbox, progressive enhancement, responsive breakpoints",
            "dashboard": "componentized UI, accessible data visualizations, clear loading/error/empty states",
            "game2d": "Canvas 2D or a documented 2D engine, deterministic update loop, input abstraction, spatial partitioning when useful",
            "game3d": "Three.js or the chosen 3D engine, scene graph, material/lighting discipline, frustum and asset budgets",
            "2d_art": "Canvas/SVG vector or raster pipeline, deterministic layers, reusable palettes and exportable assets",
            "3d_scene": "glTF/GLB-friendly scene organization, explicit units, origins, transforms, PBR materials, LOD and collision proxies",
            "3d_model": "high-quality mesh pipeline: silhouette blockout, fused organic forms or clean authored topology, UVs, PBR maps, named parts, pivots, collision proxies, rig/animation and GLB validation",
            "audio": "Web Audio API or offline WAV assets, gain staging, envelope design, clipping checks and graceful fallbacks",
            "fullstack": "documented frontend/backend separation, validated API contracts, secure configuration, tests and migrations",
            "modding": "versioned mod workspace, documented game format, original assets, isolated data/resource/behavior packs, dependency graph, hashes and reversible packaging",
            "cinematic": "story bible, shot grammar, continuity anchors, dialogue graph, camera/lighting blocking, subtitles, voice cues, EDL and engine/DCC delivery manifests",
        }
        quality = [
            "Produce a file tree and design plan first; keep modules cohesive and document assumptions.",
            "Define a consistent visual system (type scale, spacing tokens, color palette, radii, grid and states) before styling individual screens.",
            "Do not invent dependencies or APIs; pin and document real dependencies and avoid unnecessary remote assets.",
            "Check all positions, dimensions, transforms, units, object pivots and asset bounds; detect unintended overlaps, clipping and z-fighting.",
            "Use intentional collision proxies rather than blindly matching every visual mesh; keep physics colliders and render meshes documented separately.",
            "Include responsive desktop/mobile layouts, keyboard/accessibility support, loading/empty/error states and performance budgets.",
            "Add focused automated tests and a reproducible local preview; keep code deterministic where practical.",
            "After each meaningful 3D change, use the NODO offline CPU viewport with wireframe, normals, bounds, vertices, axes and collision markers; inspect topology and run collision analysis. This requires no browser, Chromium, Playwright or GPU.",
            "Do not assume that a static DOM outline is a rendered browser screenshot; separate source-level evidence from runtime evidence.",
            "Report only tests actually executed, visual evidence, unresolved findings, external assets and runtime requirements.",
            "Use NODO Ahorro for the initial task plan when available. Read only relevant files, reuse prior evidence, avoid repeating tool calls, batch independent inspections, and expand compacted results only when a decision depends on omitted details. Never discard requirements or exact source text to save context.",
        ]
        if project_type in {"game2d", "game3d", "2d_art", "3d_scene", "3d_model"}:
            quality.extend([
                "Use Game Graphics Lab to generate art bibles and phased production plans, Tiled-compatible .tmj maps with Ground/Decoration/Collision/Gameplay layers, 2D reachability audits, animated sprite sheets with pivots/hitboxes/normal maps, 16-mask and blob autotiles, 32-tile starter atlases, layered parallax backgrounds, OBJ/MTL environment greyboxes and composed props, procedural PBR starter maps, heightfield terrain, automatic box/planar UV projections, rig blueprints, world-partition plans, frame budgets, engine graphics profiles and shader recipes. Run the graphics release gate and preserve each finding.",
                "Run the graphics asset audit, build an explicit texture/triangle/memory budget, and document the target engine import settings. Distinguish on-disk file size from runtime VRAM and CPU/GPU frame time.",
                "Create a tiered art pipeline: hero assets, mid-distance assets and background assets; use LOD plans, instancing, occlusion/frustum culling, texture streaming and platform-appropriate compression. Verify actual engine LOD/mesh reduction instead of treating a plan as generated LOD meshes.",
                "Use Game Graphics Lab prompts as production checklists, not as a guarantee of AAA fidelity. Never claim GTA V/VI parity or professional photorealism without target-engine screenshots, authored assets, animation and hardware profiling.",
            ])
        if project_type in {"game3d", "3d_scene", "3d_model"}:
            quality.extend([
                "Do not build a hero character by stacking primitive spheres/cubes. Design the silhouette first in front/side/top views; use fused organic surfaces or authored continuous meshes for torso, skull, muzzle and joints.",
                "Use dev_model_generate only for quick blockouts and concept placeholders. For detailed production characters, use the local Blender bridge with custom mesh topology, PBR texture maps, UVs, armature/weights, multi-view review and export; do not label a blockout as a production asset.",
                "Give characters readable anatomy, deliberate head/body proportions, clean facial landmarks, shaped ears/wings/tail, secondary forms and purposeful material roughness/metalness. Avoid featureless balls, floating facial parts, detached limbs and random bevels.",
                "Inspect front, side, top and perspective. Use a beauty view before diagnostic overlays; then compare wireframe, bounds and red collision markers. Fix every unintended overlap and record intentional interpenetrations.",
                "Check each animation at start, midpoint and end. The current native generator exports glTF node-transform clips, not a full skin-weighted skeleton; disclose when a production rig is needed.",
                "Treat 'realistic' as procedural silhouette/detail density only. Do not claim photorealism without authored UVs, texture maps, groom/surface detail, proper lighting and target-engine validation.",
                "For arbitrary hero assets beyond NODO's built-in archetypes, create a detailed mesh plan and a Blender/Godot/other DCC script or native project; do not pretend the built-in parametric generator can synthesize arbitrary sculpted anatomy from a text prompt.",
                "For 2D animation, create a validated spritesheet timeline with frame bounds, state names, loop/easing metadata and a Godot SpriteFrames starter when requested; test animation transitions and hitboxes in the target engine.",
                "For 3D characters, export a rig-construction starter from the rig blueprint, then bind the mesh, create vertex weights and test deformations in Blender/engine. A skeleton script is not evidence that skinning is complete.",
                "Build a coherent lighting plan and material suite; validate color space, normal-map convention, texel density, reflection response and memory in the target renderer.",
                "For cinematic work, create a dialogue graph, subtitles, voice cues, edit decision list and delivery manifest. Do not claim final video, voice acting, lip-sync or mastering unless actual rendered media is attached.",
                "For mods, run a version matrix, compatibility audit and safe project-local staging first. Never install or execute untrusted mod code automatically; keep Crafting & Building marked unverified without an in-game test.",
            ])
        if project_type == "modding":
            quality.extend([
                "Create an original mod design brief, feature matrix, exact target-game/version matrix and dependency map before creating files.",
                "Keep source assets, staged assets, generated assets, manifests, package exports and test evidence in separate folders; record hashes, declared source and license metadata.",
                "Run manifest validation, archive compatibility audit, version matrix and mod release manifest before packaging. Reject path traversal, symlinks, duplicate IDs/UUIDs and oversized archives.",
                "Never install, execute or overwrite an installed game's files. Safe staging is project-local only; ask for approval before any external installation and require a backed-up test world.",
                "For Crafting & Building, use best-effort format scaffolds only; no official SDK or full compatibility proof is assumed. Only claim compatibility after an import/play test in the exact game version.",
            ])
        if project_type == "cinematic":
            quality.extend([
                "Create a story bible, character/prop registry, scene-by-scene dramatic purpose, dialogue graph and visual continuity anchors before generating shots.",
                "Plan every shot with screen direction, focal length, camera path, lighting intent, duration, transition, sound cue, subtitle and delivery settings.",
                "Run story continuity and cinematic audits; reject missing anchors, broken dialogue targets, unreachable nodes and timeline gaps. Review actual rendered frames for aesthetic quality.",
                "Generate editable scenes, animation blocking, SRT, voice cues and EDL. Do not claim final voice acting, lip-sync, mocap, color grading or video rendering unless those artifacts exist and were validated.",
            ])
        prompt = "\n".join([
            f"# Build specification: {project_type}",
            f"## Goal\n{brief.strip()}",
            f"## Recommended stack\n{stack[project_type]}",
            "## Constraints\n" + ("\n".join(f"- {x}" for x in constraints) if constraints else "- No additional constraints supplied."),
            "## Mandatory quality gates\n" + "\n".join(f"{i+1}. {item}" for i, item in enumerate(quality)),
            "## NODO workflow\nUse NODO development tools and Game Graphics Lab to create/read/write files, generate editable animated GLB starters, Tiled .tmj maps with collision/gameplay layers, animated 2D sprite sheets, playability reports, autotile atlases, parallax backgrounds, composed OBJ/MTL props and environments, procedural PBR textures, heightfield terrains, box/planar UV projections, rig blueprints, world partition plans and heuristic frame budgets. Inspect topology and UV charts, render offline scene views with wireframe/normals/bounds/collision markers, run the read-only graphics release gate, audit gameplay and collisions, and generate/analyze audio. A release-gate pass means ready for engine review only; import and profile in the actual engine. Never claim AAA fidelity from procedural starters, and never expose secrets or write outside the assigned project directory.",
            "## Final response\nList changed files, design decisions, tests run with results, screenshot/preview evidence, unresolved risks and exact local run instructions.",
        ])
        recommended = ["dev_project_create", "dev_file_write", "dev_preview_capture", "dev_blender_bridge_status", "dev_blender_scene_apply", "dev_blender_asset_review", "dev_blender_asset_export", "dev_model_generate", ]
        if project_type in {"game2d", "2d_art"}:
            recommended += ["dev_graphics_style_bible_generate", "dev_graphics_pipeline_plan", "dev_2d_tiled_map_package_generate", "dev_2d_level_layout_generate", "dev_2d_sprite_sheet_generate", "dev_2d_blob_autotile_generate", "dev_2d_atlas_generate", "dev_2d_autotile_generate", "dev_2d_background_generate", "dev_graphics_budget_plan", ]
        if project_type in {"game3d", "3d_scene", "3d_model"}:
            recommended += ["dev_graphics_style_bible_generate", "dev_graphics_pipeline_plan", "dev_3d_scene_blockout_generate", "dev_3d_prop_forge_generate", "dev_3d_rig_blueprint_generate", "dev_3d_uv_projection_generate", "dev_3d_mesh_repair", "dev_3d_world_partition_plan", "dev_graphics_budget_plan", "dev_graphics_profile_generate", "dev_material_texture_generate", "dev_terrain_generate", "dev_shader_recipe_generate", "dev_model_lod_plan", "dev_3d_lod_manifest_generate"]
        if project_type == "modding":
            recommended += ["dev_mod_workspace_create", "dev_mod_asset_stage", "dev_mod_bedrock_pack_build", "dev_mod_safe_install_stage", "dev_mod_release_manifest_generate", "dev_mod_package_build", "dev_2d_atlas_layout_generate", ]
        if project_type == "cinematic":
            recommended += ["dev_storyboard_generate", "dev_story_dialogue_graph_generate", "dev_story_animation_plan", "dev_2d_animation_pipeline_generate", "dev_3d_rig_pipeline_export", "dev_scene_lighting_plan_generate", "dev_material_suite_generate", "dev_cinematic_delivery_package_generate", "dev_story_package_export"]
        if project_type in {"game2d", "2d_art"}:
            recommended += ["dev_2d_atlas_layout_generate"]
        return {"project_type": project_type, "prompt": prompt, "quality_gates": quality, "recommended_tools": list(dict.fromkeys(recommended))}

    @staticmethod
    def analyze_collisions(dimension: Any, objects: Any, world_bounds: Any = None, gap: Any = 0.0) -> dict[str, Any]:
        if dimension not in {"2d", "3d"}:
            raise WorkbenchError("dimension must be 2d or 3d.")
        if not isinstance(objects, list) or len(objects) > MAX_SCENE_OBJECTS:
            raise WorkbenchError(f"objects must be a list of at most {MAX_SCENE_OBJECTS} objects.")
        if isinstance(gap, bool) or not isinstance(gap, (int, float)) or not math.isfinite(gap) or not 0 <= gap <= 100:
            raise WorkbenchError("gap must be a finite number from 0 to 100.")
        axes = ["x", "y"] if dimension == "2d" else ["x", "y", "z"]
        seen: set[str] = set()
        prepared = []
        invalid = []
        for index, item in enumerate(objects):
            if not isinstance(item, dict):
                invalid.append({"index": index, "reason": "object must be an object"}); continue
            identifier = item.get("id")
            if not isinstance(identifier, str) or not identifier or len(identifier) > 80 or identifier in seen:
                invalid.append({"index": index, "reason": "id must be unique and contain 1-80 characters"}); continue
            seen.add(identifier)
            position, size = item.get("position"), item.get("size")
            rotation = item.get("rotation_degrees", {})
            if not isinstance(position, dict) or not isinstance(size, dict) or not isinstance(rotation, dict):
                invalid.append({"id": identifier, "reason": "position, size and rotation_degrees must be objects"}); continue
            try:
                p = {axis: float(position.get(axis, 0.0)) for axis in axes}
                s = {axis: float(size[axis]) for axis in axes}
                rotation_axes = axes if dimension == "3d" else ["z"]
                rot = {axis: float(rotation.get(axis, 0.0)) for axis in rotation_axes}
                if any(not math.isfinite(v) for v in [*p.values(), *s.values(), *rot.values()]) or any(v <= 0 for v in s.values()):
                    raise ValueError
            except (TypeError, ValueError, KeyError):
                invalid.append({"id": identifier, "reason": f"position/rotation must be finite and size needs positive axes {axes}"}); continue
            ext = DevelopmentWorkbench._rotated_aabb_extents(s, rot, axes)
            prepared.append({"id": identifier, "minimum": {a: p[a]-ext[a] for a in axes}, "maximum": {a: p[a]+ext[a] for a in axes}, "center": p, "size": s})
        collisions = []
        outside = []
        bounds_min = bounds_max = None
        if world_bounds is not None:
            if not isinstance(world_bounds, dict) or not isinstance(world_bounds.get("min"), dict) or not isinstance(world_bounds.get("max"), dict):
                raise WorkbenchError("world_bounds must contain min and max coordinate objects.")
            try:
                bounds_min = {a: float(world_bounds["min"][a]) for a in axes}
                bounds_max = {a: float(world_bounds["max"][a]) for a in axes}
                if any(not math.isfinite(bounds_min[a]) or not math.isfinite(bounds_max[a]) or bounds_min[a] >= bounds_max[a] for a in axes):
                    raise ValueError
            except (TypeError, ValueError, KeyError) as exc:
                raise WorkbenchError("world_bounds coordinates must be finite with min < max.") from exc
        for obj in prepared:
            if bounds_min and any(obj["minimum"][a] < bounds_min[a] or obj["maximum"][a] > bounds_max[a] for a in axes):
                outside.append({"id": obj["id"], "minimum": obj["minimum"], "maximum": obj["maximum"]})
        for i, left in enumerate(prepared):
            for right in prepared[i+1:]:
                penetration = {a: min(left["maximum"][a], right["maximum"][a]) - max(left["minimum"][a], right["minimum"][a]) for a in axes}
                if all(value > 0 for value in penetration.values()):
                    axis = min(axes, key=lambda a: penetration[a])
                    collisions.append({
                        "a": left["id"], "b": right["id"], "penetration": penetration,
                        "suggested_separation": {"axis": axis, "move_object": right["id"], "distance": round(penetration[axis] + float(gap), 6), "direction": 1 if right["center"][axis] >= left["center"][axis] else -1},
                    })
        return {"dimension": dimension, "method": "rotated world-AABB broad-phase", "object_count": len(prepared), "invalid_objects": invalid, "collisions": collisions, "outside_world_bounds": outside, "collision_count": len(collisions), "warning": "AABB is a conservative broad-phase test. Rotated/non-box meshes can produce false positives; run narrow-phase collision tests in the target game/3D engine before shipping."}

    @staticmethod
    def _rotated_aabb_extents(size: dict[str, float], rotation: dict[str, float], axes: list[str]) -> dict[str, float]:
        half = [size[a] / 2 for a in axes]
        if len(axes) == 2:
            angle = math.radians(rotation.get("z", 0.0))
            c, s = abs(math.cos(angle)), abs(math.sin(angle))
            return {"x": c*half[0]+s*half[1], "y": s*half[0]+c*half[1]}
        rx, ry, rz = (math.radians(rotation[a]) for a in ("x", "y", "z"))
        cx, sx, cy, sy, cz, sz = math.cos(rx), math.sin(rx), math.cos(ry), math.sin(ry), math.cos(rz), math.sin(rz)
        matrix = [
            [cz*cy, cz*sy*sx - sz*cx, cz*sy*cx + sz*sx],
            [sz*cy, sz*sy*sx + cz*cx, sz*sy*cx - cz*sx],
            [-sy, cy*sx, cy*cx],
        ]
        return {axes[i]: sum(abs(matrix[i][j]) * half[j] for j in range(3)) for i in range(3)}

    def audit_project(self, project_id: Any) -> dict[str, Any]:
        project = self._project(project_id)
        inventory = self.list_files(project_id, 500)["files"]
        names = {item["path"] for item in inventory}
        findings = []
        if "index.html" not in names:
            findings.append({"severity": "high", "code": "WEB_NO_INDEX", "message": "No index.html at the project root."})
        html_files = [name for name in names if name.lower().endswith((".html", ".htm"))]
        missing_refs = []
        aggregate = {"missing_alt": 0, "missing_title": 0, "missing_lang": 0, "missing_viewport": 0, "unnamed_buttons": 0, "unlabelled_inputs": 0, "external_assets": 0}
        for rel in html_files[:100]:
            source_path = self._file(project_id, rel)
            if source_path.stat().st_size > MAX_TEXT_FILE:
                findings.append({"severity": "medium", "code": "HTML_TOO_LARGE", "path": rel, "message": "Skipped HTML over the static audit size limit."}); continue
            parser = _PageInspector()
            try:
                parser.feed(source_path.read_text(encoding="utf-8"))
            except (UnicodeError, OSError):
                findings.append({"severity": "high", "code": "HTML_UNREADABLE", "path": rel, "message": "HTML is not readable UTF-8."}); continue
            aggregate["missing_alt"] += parser.images_without_alt
            aggregate["missing_title"] += int(not parser.has_title)
            aggregate["missing_lang"] += int(not parser.lang)
            aggregate["missing_viewport"] += int(not parser.viewport)
            aggregate["unnamed_buttons"] += parser.buttons_without_name
            aggregate["unlabelled_inputs"] += parser.inputs_without_label
            aggregate["external_assets"] += parser.external_links
            for ref in parser.references:
                if not ref or ref.startswith(("http://", "https://", "data:", "blob:", "//", "#")):
                    continue
                clean = ref.split("?", 1)[0].split("#", 1)[0]
                if not clean:
                    continue
                candidate = (project / clean.lstrip("/")) if clean.startswith("/") else (source_path.parent / clean)
                candidate = candidate.resolve()
                try:
                    candidate.relative_to(project)
                except ValueError:
                    missing_refs.append({"path": rel, "reference": ref, "reason": "reference escapes project"}); continue
                if not candidate.is_file():
                    missing_refs.append({"path": rel, "reference": ref, "reason": "local asset not found"})
        for key, count in aggregate.items():
            if count:
                severity = "high" if key in {"missing_alt", "unlabelled_inputs"} else "medium"
                findings.append({"severity": severity, "code": key.upper(), "count": count, "message": f"{count} occurrence(s) found for {key.replace('_', ' ')}."})
        if missing_refs:
            findings.append({"severity": "high", "code": "BROKEN_LOCAL_ASSETS", "count": len(missing_refs), "examples": missing_refs[:20], "message": "Some local HTML asset references are missing or escape the project."})
        code_reports = []
        for rel in names:
            suffix = Path(rel).suffix.casefold()
            if suffix in {".js", ".mjs", ".cjs", ".py", ".json", ".css"}:
                try:
                    checked = self.validate_code(project_id, rel)
                    code_reports.append(checked)
                    if checked.get("status") == "failed":
                        findings.append({"severity": "high", "code": "SOURCE_SYNTAX_ERROR", "path": rel, "message": str(checked.get("message", "Syntax validation failed"))[:300]})
                except (WorkbenchError, OSError):
                    continue
        scene_reports = []
        for rel in names:
            if rel.lower().endswith((".gltf", ".glb")):
                try:
                    report_3d = self.audit_3d_asset(project_id, rel)
                    scene_reports.append(report_3d)
                    if report_3d["findings"]:
                        findings.append({"severity": "high", "code": "GLTF_ASSET_FINDINGS", "path": rel, "count": len(report_3d["findings"]), "message": "The 3D asset structural audit reported findings."})
                except Exception as exc:
                    findings.append({"severity": "medium", "code": "GLTF_ASSET_INVALID", "path": rel, "message": f"3D asset could not be inspected: {type(exc).__name__}."})
                continue
            if not rel.lower().endswith(("scene.json", ".scene.json")):
                continue
            try:
                scene = json.loads(self._file(project_id, rel).read_text(encoding="utf-8"))
                report = self.analyze_collisions(scene.get("dimension"), scene.get("objects"), scene.get("world_bounds"))
                report["path"] = rel
                scene_reports.append(report)
                if report["collision_count"] or report["invalid_objects"] or report["outside_world_bounds"]:
                    findings.append({"severity": "high", "code": "SCENE_COLLISION_OR_BOUNDS", "path": rel, "collision_count": report["collision_count"], "invalid_objects": len(report["invalid_objects"]), "outside_bounds": len(report["outside_world_bounds"]), "message": "Scene contains overlap, invalid transforms or objects outside bounds."})
            except Exception as exc:
                findings.append({"severity": "medium", "code": "SCENE_JSON_INVALID", "path": rel, "message": f"Scene could not be inspected: {type(exc).__name__}."})
        security_report = self.security_audit(project_id)
        for item in security_report["findings"]:
            findings.append({"severity": item["severity"], "code": item["code"], "path": item["path"], "line": item["line"], "message": item["message"], "confidence": item["confidence"]})
        graphics_report = _audit_graphics_assets(project)
        for item in graphics_report.get("findings", []):
            findings.append({"severity": item.get("severity", "info"), "code": "GRAPHICS_" + str(item.get("code", "FINDING")).upper(), "path": item.get("path"), "message": item.get("recommendation", "Graphics asset review recommended."), "evidence": item})
        return {"project_id": project.name, "file_count": len(inventory), "html_files_checked": len(html_files[:100]), "findings": findings, "scene_reports": scene_reports, "code_reports": code_reports[:100], "security_report": security_report, "graphics_report": graphics_report, "accessibility_counters": aggregate, "missing_references": missing_refs[:50], "status": "needs_attention" if any(x["severity"] in {"critical", "high", "medium"} for x in findings) else "passed", "scope": "static local heuristic audit; it does not prove runtime correctness, security, art quality, engine runtime correctness, penetration-test coverage or WCAG conformance"}

    def bug_hunt(self, project_id: Any) -> dict[str, Any]:
        """Find likely small UI/game bugs using static evidence; never executes project code."""
        project = self._project(project_id)
        inventory = self.list_files(project_id, 500)["files"]
        names = {item["path"] for item in inventory}
        findings: list[dict[str, Any]] = []
        html_ids: set[str] = set()
        id_counts: dict[str, int] = {}
        labels_for: set[str] = set()
        controls: list[dict[str, Any]] = []
        images: list[dict[str, Any]] = []
        buttons: list[dict[str, Any]] = []
        anchors: list[dict[str, Any]] = []

        class InteractionParser(HTMLParser):
            def __init__(self) -> None:
                super().__init__(convert_charrefs=True)
                self.form_depth = 0
                self.current_button: dict[str, Any] | None = None
                self.current_anchor: dict[str, Any] | None = None
            def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
                data = dict(attrs)
                identifier = data.get("id")
                if identifier:
                    html_ids.add(identifier)
                    id_counts[identifier] = id_counts.get(identifier, 0) + 1
                if tag == "label" and data.get("for"):
                    labels_for.add(data["for"])
                if tag in {"input", "select", "textarea"} and str(data.get("type") or "text").casefold() != "hidden":
                    controls.append({"id": identifier, "type": data.get("type", "text"), "aria_label": data.get("aria-label"), "aria_labelledby": data.get("aria-labelledby"), "path": current_path})
                if tag == "img":
                    images.append({"id": identifier, "alt": data.get("alt"), "src": data.get("src"), "path": current_path})
                if tag == "form":
                    self.form_depth += 1
                if tag == "button" or (tag == "div" and data.get("role") == "button"):
                    self.current_button = {"id": identifier, "type": data.get("type"), "disabled": "disabled" in data, "onclick": data.get("onclick"), "aria_label": data.get("aria-label"), "form_depth": self.form_depth, "text": "", "path": current_path}
                    buttons.append(self.current_button)
                if tag == "a":
                    self.current_anchor = {"href": data.get("href"), "text": "", "path": current_path}
                    anchors.append(self.current_anchor)
            def handle_data(self, data: str) -> None:
                if self.current_button is not None:
                    self.current_button["text"] += data.strip()
                if self.current_anchor is not None:
                    self.current_anchor["text"] += data.strip()
            def handle_endtag(self, tag: str) -> None:
                if tag == "button" or tag == "div" and self.current_button is not None:
                    self.current_button = None
                if tag == "a":
                    self.current_anchor = None
                if tag == "form" and self.form_depth:
                    self.form_depth -= 1

        for rel in sorted(x for x in names if x.lower().endswith((".html", ".htm")))[:100]:
            try:
                path = self._file(project_id, rel)
                if path.stat().st_size > MAX_TEXT_FILE:
                    continue
                source = path.read_text(encoding="utf-8")
                current_path = rel
                parser = InteractionParser()
                parser.feed(source)
            except (OSError, UnicodeError, WorkbenchError, ValueError):
                findings.append({"severity": "medium", "confidence": 0.9, "code": "HTML_PARSE_FAILED", "path": rel, "message": "HTML could not be parsed as UTF-8."})

        script_sources: dict[str, str] = {}
        css_sources: dict[str, str] = {}
        for rel in sorted(names):
            suffix = Path(rel).suffix.casefold()
            if suffix in {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}:
                try:
                    path = self._file(project_id, rel)
                    if path.stat().st_size <= MAX_TEXT_FILE:
                        script_sources[rel] = path.read_text(encoding="utf-8")
                except (OSError, UnicodeError, WorkbenchError):
                    continue
            elif suffix == ".css":
                try:
                    path = self._file(project_id, rel)
                    if path.stat().st_size <= MAX_TEXT_FILE:
                        css_sources[rel] = path.read_text(encoding="utf-8")
                except (OSError, UnicodeError, WorkbenchError):
                    continue

        all_js = "\n".join(script_sources.values())
        # Static matching is deliberately heuristic: frameworks may create DOM nodes dynamically.
        id_refs = set(re.findall(r"getElementById\s*\(\s*['\"]([^'\"]+)['\"]", all_js))
        id_refs.update(re.findall(r"querySelector(?:All)?\s*\(\s*['\"]#([A-Za-z][\w:-]*)", all_js))
        id_refs.update(re.findall(r"(?:\$|jQuery)\s*\(\s*['\"]#([A-Za-z][\w:-]*)", all_js))
        for identifier in sorted(id_refs - html_ids):
            findings.append({"severity": "medium", "confidence": 0.68, "code": "JS_DOM_ID_NOT_FOUND", "id": identifier, "message": f"JavaScript references DOM id '{identifier}', but it was not found in the inspected HTML. It may be created dynamically."})
        for identifier, count in sorted(id_counts.items()):
            if count > 1:
                findings.append({"severity": "high", "confidence": 0.98, "code": "HTML_DUPLICATE_ID", "id": identifier, "occurrences": count, "message": "The same HTML id appears more than once; DOM lookup and label targeting may resolve the wrong element."})
        for control in controls:
            if not control.get("aria_label") and not control.get("aria_labelledby") and (not control.get("id") or control.get("id") not in labels_for):
                findings.append({"severity": "medium", "confidence": 0.9, "code": "FORM_CONTROL_UNLABELLED", "path": control["path"], "id": control.get("id"), "control_type": control.get("type"), "message": "Form control has no associated label, aria-label or aria-labelledby."})
        for image in images:
            if image.get("alt") is None:
                findings.append({"severity": "low", "confidence": 0.95, "code": "IMAGE_ALT_MISSING", "path": image["path"], "id": image.get("id"), "src": image.get("src"), "message": "Image is missing an alt attribute; use alt="" for decorative imagery or a concise text alternative."})

        for button in buttons:
            label = (button.get("aria_label") or button.get("text") or "").strip()
            if button.get("disabled") and not button.get("onclick"):
                continue
            if button.get("onclick") is not None and not str(button.get("onclick")).strip():
                findings.append({"severity": "high", "confidence": 0.96, "code": "BUTTON_EMPTY_ONCLICK", "path": button["path"], "id": button.get("id"), "message": "Button declares an empty onclick handler; it cannot perform its intended action."})
            elif button.get("form_depth", 0) > 0 and not button.get("type"):
                findings.append({"severity": "low", "confidence": 0.76, "code": "BUTTON_IMPLICIT_SUBMIT", "path": button["path"], "id": button.get("id"), "message": "Button inside a form omits type; browsers treat it as submit by default, which may cause accidental form submissions."})
            elif button.get("id") and button["id"] not in id_refs and not button.get("onclick") and not (button.get("type") == "submit" and button.get("form_depth", 0) > 0):
                findings.append({"severity": "low", "confidence": 0.42, "code": "BUTTON_HANDLER_NOT_OBVIOUS", "path": button["path"], "id": button["id"], "message": "No direct JavaScript binding was found for this button id. Event delegation or framework bindings may still handle it; verify the click path."})
            if not label:
                findings.append({"severity": "medium", "confidence": 0.92, "code": "BUTTON_NO_ACCESSIBLE_NAME", "path": button["path"], "id": button.get("id"), "message": "Interactive button has no visible text or aria-label."})
        for anchor in anchors:
            href = (anchor.get("href") or "").strip().casefold()
            if href in {"#", "javascript:void(0)", "javascript:;"}:
                findings.append({"severity": "medium", "confidence": 0.9, "code": "PLACEHOLDER_LINK", "path": anchor["path"], "label": anchor.get("text", "")[:80], "message": "Link uses a placeholder destination and may look clickable without navigating anywhere."})

        for rel, source in script_sources.items():
            clean = re.sub(r"/\*.*?\*/|(^|\s)//[^\n]*", " ", source, flags=re.S | re.M)
            for match in re.finditer(r"addEventListener\s*\(\s*['\"][^'\"]+['\"]\s*,\s*(?:\(\s*\)\s*=>\s*\{\s*\}|function\s*\([^)]*\)\s*\{\s*\})", clean):
                findings.append({"severity": "high", "confidence": 0.95, "code": "EMPTY_EVENT_HANDLER", "path": rel, "line": clean.count("\n", 0, match.start()) + 1, "message": "An event listener has an empty callback body."})
            for match in re.finditer(r"catch\s*\([^)]*\)\s*\{\s*\}", clean):
                findings.append({"severity": "medium", "confidence": 0.88, "code": "EMPTY_CATCH_BLOCK", "path": rel, "line": clean.count("\n", 0, match.start()) + 1, "message": "An empty catch block hides failures instead of reporting or handling them."})
            for match in re.finditer(r"TODO|FIXME|NOT_IMPLEMENTED|not implemented", clean, re.I):
                findings.append({"severity": "low", "confidence": 0.55, "code": "INCOMPLETE_IMPLEMENTATION_MARKER", "path": rel, "line": clean.count("\n", 0, match.start()) + 1, "message": "A TODO/FIXME or not-implemented marker remains in runtime code."})

        hidden_root_patterns = re.compile(r"(?:html|body|#root|#app|#game|main|canvas)\s*\{([^}]+)\}", re.I | re.S)
        for rel, source in css_sources.items():
            for match in hidden_root_patterns.finditer(source):
                block = match.group(1).casefold()
                selector = match.group(0).split("{", 1)[0].strip()
                if re.search(r"display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?|(?:width|height)\s*:\s*0(?:px|rem|%)?\b", block):
                    findings.append({"severity": "high", "confidence": 0.86, "code": "UI_ROOT_HIDDEN_OR_ZERO_SIZE", "path": rel, "selector": selector, "message": "A root, main, body or canvas selector is hidden or has zero dimensions; this can produce a blank/black screen."})
            if re.search(r"(?:button|a|\.btn|\[role=['\"]button['\"]\])\s*\{[^}]*pointer-events\s*:\s*none", source, re.I | re.S):
                findings.append({"severity": "high", "confidence": 0.84, "code": "INTERACTIVE_ELEMENTS_BLOCKED", "path": rel, "message": "A broad interactive selector disables pointer events; buttons/links may not respond to clicks."})
            if re.search(r"(?:#root|#app|#game|canvas)\s*\{[^}]*height\s*:\s*0(?:px|rem|%)?\b", source, re.I | re.S):
                findings.append({"severity": "high", "confidence": 0.84, "code": "RENDER_SURFACE_ZERO_HEIGHT", "path": rel, "message": "The application root or canvas has zero height, a common cause of an apparently black/empty game screen."})

        game_files = [p for p in names if Path(p).name.casefold() in {"game.js", "main.js", "game.ts", "main.ts"}]
        if game_files:
            game_code = "\n".join(script_sources.get(p, "") for p in game_files)
            if not re.search(r"requestAnimationFrame|setAnimationLoop|setInterval|setTimeout", game_code):
                findings.append({"severity": "medium", "confidence": 0.64, "code": "GAME_LOOP_NOT_FOUND", "message": "No common game/render loop was detected in game.js/main.js. Event-driven games may be valid, but verify that the scene updates."})
            if not re.search(r"addEventListener\s*\(\s*['\"](?:keydown|keyup|pointerdown|pointerup|touchstart)", game_code):
                findings.append({"severity": "low", "confidence": 0.48, "code": "GAME_INPUT_BINDINGS_NOT_FOUND", "message": "No common keyboard/pointer/touch input binding was found in the main game files."})

        base = self.audit_project(project_id)
        base_codes = {x.get("code") for x in findings}
        for item in base.get("findings", []):
            code = item.get("code", "BASE_AUDIT_FINDING")
            if code not in base_codes:
                findings.append({"severity": item.get("severity", "medium"), "confidence": 0.9, "code": code, "path": item.get("path"), "message": item.get("message", "Finding from the static project audit.")})
                base_codes.add(code)

        counts = {level: sum(1 for item in findings if item["severity"] == level) for level in ("critical", "high", "medium", "low")}
        score = max(0, 100 - counts["critical"] * 30 - counts["high"] * 15 - counts["medium"] * 6 - counts["low"] * 2)
        findings.sort(key=lambda x: ({"critical": 0, "high": 1, "medium": 2, "low": 3}.get(x["severity"], 4), -float(x.get("confidence", 0))))
        return {"project_id": project.name, "status": "needs_attention" if counts["critical"] or counts["high"] or counts["medium"] else "passed_with_advisories" if counts["low"] else "passed", "quality_score_heuristic": score, "counts": counts, "finding_count": len(findings), "findings": findings[:200], "button_count": len(buttons), "placeholder_link_count": sum(1 for a in anchors if (a.get("href") or "").strip().casefold() in {"#", "javascript:void(0)", "javascript:;"}), "html_ids_inspected": len(html_ids), "javascript_files_inspected": len(script_sources), "css_files_inspected": len(css_sources), "base_audit_status": base.get("status"), "security_report": base.get("security_report"), "method": "static source heuristics; framework delegation and dynamic DOM may cause false positives/negatives", "runtime_execution": False}

    def _bug_fix_plan_from_report(self, report: dict[str, Any]) -> dict[str, Any]:
        """Turn existing Bug Hunt evidence into a repair plan without rescanning or editing files."""
        recipes = {
            "BUTTON_EMPTY_ONCLICK": ("Implement the intended action or remove the empty handler; add a click regression test.", "high"),
            "BUTTON_HANDLER_NOT_OBVIOUS": ("Trace framework bindings/delegation; bind the control explicitly and test keyboard and pointer activation.", "medium"),
            "BUTTON_IMPLICIT_SUBMIT": ("Set type=button for non-submit actions; keep type=submit only for the actual form submission control.", "low"),
            "BUTTON_NO_ACCESSIBLE_NAME": ("Add visible text or a concise aria-label and verify focus/keyboard operation.", "medium"),
            "HTML_DUPLICATE_ID": ("Make every id unique and update selectors, labels and tests that reference it.", "high"),
            "FORM_CONTROL_UNLABELLED": ("Associate a label using for/id or add aria-label/aria-labelledby.", "medium"),
            "IMAGE_ALT_MISSING": ("Add meaningful alt text, or alt=\"\" when the image is decorative.", "low"),
            "PLACEHOLDER_LINK": ("Replace the placeholder href with a real route/action or use a button for an action.", "medium"),
            "JS_DOM_ID_NOT_FOUND": ("Verify the selector and element lifecycle; correct the id or guard intentional dynamic creation.", "medium"),
            "EMPTY_EVENT_HANDLER": ("Implement the event callback and add a test for the observable result.", "high"),
            "EMPTY_CATCH_BLOCK": ("Handle or report the failure with context; do not silently swallow unexpected exceptions.", "medium"),
            "UI_ROOT_HIDDEN_OR_ZERO_SIZE": ("Inspect root/canvas visibility and sizing, initialization order and responsive CSS; assert nonzero render bounds.", "high"),
            "INTERACTIVE_ELEMENTS_BLOCKED": ("Remove unintended pointer-events blocking or correct the overlay/z-index ownership.", "high"),
            "RUNTIME_JS_ERROR": ("Reproduce from the captured stack, fix the first failing frame and add a regression case.", "high"),
            "RUNTIME_RESOURCE_FAILED": ("Correct the URL/base path, deployment asset mapping or network policy; verify HTTP success.", "medium"),
            "RUNTIME_POSSIBLE_BLANK_SCREEN": ("Check root visibility, app bootstrap, renderer initialization and first-frame output on the target device.", "high"),
            "RUNTIME_CANVAS_ZERO_OR_HIDDEN": ("Set nonzero backing and CSS sizes after layout; recheck resize handling and DPR scaling.", "high"),
            "RUNTIME_WEBGL_CONTEXT_LOST": ("Handle webglcontextlost/restored, release GPU resources and rebuild renderer state after restoration.", "high"),
            "RUNTIME_CLICK_NO_OBSERVABLE_CHANGE": ("Inspect the handler and expected result; add explicit success/error feedback and an interaction test.", "low"),
        }
        plan = []
        for index, finding in enumerate(report.get("findings", []), 1):
            code = str(finding.get("code", "UNKNOWN"))
            action, risk = recipes.get(code, ("Inspect the evidence, reproduce the condition, make the smallest safe fix and add a regression test.", "medium"))
            plan.append({"step": index, "priority": finding.get("severity", risk), "code": code, "path": finding.get("path"), "evidence": {k: finding[k] for k in ("line", "id", "selector", "message") if k in finding}, "recommended_action": action, "acceptance": ["Bug is reproduced or finding is explained as a false positive.", "Fix is covered by a focused regression test.", "Bug Hunt and Quality Gate are rerun; target-browser/device evidence is attached when runtime behavior is involved."]})
        plan.sort(key=lambda item: ({"critical": 0, "high": 1, "medium": 2, "low": 3}.get(str(item["priority"]), 4), item["step"]))
        return {"schema": "nodo.dev-fix-plan.v1", "project_id": report["project_id"], "finding_count": len(report["findings"]), "steps": plan[:200], "automatic_edits": False, "source_report": {"status": report["status"], "quality_score_heuristic": report["quality_score_heuristic"]}, "note": "This is a prioritized repair plan, not proof that a runtime bug exists and not an automatic patch. Confirm heuristic findings before editing."}


    def _graphics_preview(self, project_id: Any, relative_path: str) -> str:
        path = self._file(project_id, relative_path)
        if path.stat().st_size > 8 * 1024 * 1024:
            raise WorkbenchError("Preview image exceeds 8 MiB.")
        return base64.b64encode(path.read_bytes()).decode("ascii")

    def generate_material_pack(self, project_id: Any, asset_id: Any, material_type: Any, resolution: Any = 512, seed: Any = 1337) -> dict[str, Any]:
        try:
            result = _generate_material_pack(self._project(project_id), asset_id, material_type, resolution, seed)
            result["screenshot_base64"] = self._graphics_preview(project_id, f"assets/materials/{asset_id}/base_color.png")
            result["screenshot_mime_type"] = "image/png"
            return result
        except (ValueError, OSError) as exc:
            raise WorkbenchError(str(exc)) from exc

    def generate_2d_atlas(self, project_id: Any, asset_id: Any, theme: Any = "nature", tile_size: Any = 32, seed: Any = 1337) -> dict[str, Any]:
        try:
            result = _generate_2d_atlas(self._project(project_id), asset_id, theme, tile_size, seed)
            result["screenshot_base64"] = self._graphics_preview(project_id, result["texture"])
            result["screenshot_mime_type"] = "image/png"
            return result
        except (ValueError, OSError) as exc:
            raise WorkbenchError(str(exc)) from exc

    def generate_2d_autotile(self, project_id: Any, asset_id: Any, theme: Any = "nature", tile_size: Any = 32, seed: Any = 1337) -> dict[str, Any]:
        try:
            result = _generate_2d_terrain_autotile(self._project(project_id), asset_id, theme, tile_size, seed)
            result["screenshot_base64"] = self._graphics_preview(project_id, result["texture"])
            result["screenshot_mime_type"] = "image/png"
            return result
        except (ValueError, OSError) as exc:
            raise WorkbenchError(str(exc)) from exc

    def generate_graphics_pipeline_plan(self, project_id: Any, asset_id: Any, project_type: Any, brief: Any, engine: Any = "unreal5", quality: Any = "high", platform: Any = "desktop", visual_style: Any = "cinematic-realism") -> dict[str, Any]:
        try:
            return _generate_graphics_pipeline_plan(self._project(project_id), asset_id, project_type, brief, engine, quality, platform, visual_style)
        except (ValueError, OSError) as exc:
            raise WorkbenchError(str(exc)) from exc

    def generate_2d_level_layout(self, project_id: Any, asset_id: Any, width: Any = 64, height: Any = 28, theme: Any = "forest", tile_size: Any = 24, seed: Any = 1337) -> dict[str, Any]:
        try:
            result = _generate_2d_level_layout(self._project(project_id), asset_id, width, height, theme, tile_size, seed)
            preview_path = self._file(project_id, result["files"]["preview"])
            if preview_path.stat().st_size <= 8 * 1024 * 1024:
                result["screenshot_base64"] = base64.b64encode(preview_path.read_bytes()).decode("ascii")
                result["screenshot_mime_type"] = "image/png"
            else:
                result["preview_embedded"] = False
                result["preview_note"] = "Preview saved in project; omitted from tool response because it exceeds the 8 MiB image payload limit."
            return result
        except (ValueError, OSError) as exc:
            raise WorkbenchError(str(exc)) from exc

    def generate_3d_scene_blockout(self, project_id: Any, asset_id: Any, biome: Any = "urban", world_size: Any = 256, density: Any = "medium", seed: Any = 1337) -> dict[str, Any]:
        try:
            return _generate_3d_scene_blockout(self._project(project_id), asset_id, biome, world_size, density, seed)
        except (ValueError, OSError) as exc:
            raise WorkbenchError(str(exc)) from exc

    def generate_2d_background(self, project_id: Any, asset_id: Any, style: Any = "coastal", width: Any = 1920, height: Any = 1080, seed: Any = 1337) -> dict[str, Any]:
        try:
            return _generate_2d_background(self._project(project_id), asset_id, style, width, height, seed)
        except (ValueError, OSError) as exc:
            raise WorkbenchError(str(exc)) from exc

    def generate_terrain(self, project_id: Any, asset_id: Any, terrain_type: Any = "mountains", resolution: Any = 129, world_size: Any = 512, seed: Any = 1337) -> dict[str, Any]:
        try:
            result = _generate_terrain(self._project(project_id), asset_id, terrain_type, resolution, world_size, seed)
            result["screenshot_base64"] = self._graphics_preview(project_id, result["files"]["elevation_preview"])
            result["screenshot_mime_type"] = "image/png"
            return result
        except (ValueError, OSError) as exc:
            raise WorkbenchError(str(exc)) from exc

    def generate_2d_sprite_sheet(self, project_id: Any, asset_id: Any, character_type: Any = "hero", frame_size: Any = 96, style: Any = "stylized", seed: Any = 1337, include_normal_map: Any = True) -> dict[str, Any]:
        try:
            result = _generate_2d_sprite_sheet(self._project(project_id), asset_id, character_type, frame_size, style, seed, include_normal_map)
            result["screenshot_base64"] = self._graphics_preview(project_id, result["files"]["spritesheet"])
            result["screenshot_mime_type"] = "image/png"
            return result
        except (ValueError, OSError) as exc:
            raise WorkbenchError(str(exc)) from exc

    def audit_2d_level_playability(self, project_id: Any, relative_path: Any, max_jump_tiles: Any = 8.0, max_horizontal_tiles: Any = 10.0, max_drop_tiles: Any = 12.0) -> dict[str, Any]:
        try:
            return _audit_2d_level_playability(self._project(project_id), relative_path, max_jump_tiles, max_horizontal_tiles, max_drop_tiles)
        except (ValueError, OSError) as exc:
            raise WorkbenchError(str(exc)) from exc

    def generate_3d_prop_forge(self, project_id: Any, asset_id: Any, prop_type: Any = "sci_fi_crate", quality: Any = "standard", seed: Any = 1337) -> dict[str, Any]:
        try:
            return _generate_3d_prop_forge(self._project(project_id), asset_id, prop_type, quality, seed)
        except (ValueError, OSError) as exc:
            raise WorkbenchError(str(exc)) from exc

    def generate_3d_rig_blueprint(self, project_id: Any, asset_id: Any, rig_type: Any = "humanoid", detail: Any = "advanced") -> dict[str, Any]:
        try:
            return _generate_3d_rig_blueprint(self._project(project_id), asset_id, rig_type, detail)
        except (ValueError, OSError) as exc:
            raise WorkbenchError(str(exc)) from exc

    def generate_3d_world_partition_plan(self, project_id: Any, asset_id: Any, world_size: Any = 4096, cell_size: Any = 256, platform: Any = "desktop", density: Any = "high") -> dict[str, Any]:
        try:
            return _generate_3d_world_partition_plan(self._project(project_id), asset_id, world_size, cell_size, platform, density)
        except (ValueError, OSError) as exc:
            raise WorkbenchError(str(exc)) from exc

    def generate_graphics_budget_plan(self, project_id: Any, asset_id: Any, project_type: Any = "game3d", platform: Any = "desktop", quality: Any = "high", target_fps: Any = 60) -> dict[str, Any]:
        try:
            return _generate_graphics_budget_plan(self._project(project_id), asset_id, project_type, platform, quality, target_fps)
        except (ValueError, OSError) as exc:
            raise WorkbenchError(str(exc)) from exc

    def generate_2d_blob_autotile(self, project_id: Any, asset_id: Any, theme: Any = "nature", tile_size: Any = 32, seed: Any = 1337) -> dict[str, Any]:
        try:
            return _generate_2d_blob_autotile(self._project(project_id), asset_id, theme, tile_size, seed)
        except (ValueError, OSError) as exc:
            raise WorkbenchError(str(exc)) from exc

    def generate_graphics_style_bible(self, project_id: Any, asset_id: Any, project_type: Any = "game3d", visual_style: Any = "stylized_realism", genre: Any = "adventure", engine: Any = "generic", target_platform: Any = "desktop") -> dict[str, Any]:
        try:
            return _generate_graphics_style_bible(self._project(project_id), asset_id, project_type, visual_style, genre, engine, target_platform)
        except (ValueError, OSError) as exc:
            raise WorkbenchError(str(exc)) from exc

    def repair_3d_obj_mesh(self, project_id: Any, relative_path: Any, weld_epsilon: Any = 0.0001) -> dict[str, Any]:
        try:
            return _repair_3d_obj_mesh(self._project(project_id), relative_path, weld_epsilon)
        except (ValueError, OSError) as exc:
            raise WorkbenchError(str(exc)) from exc

    def generate_2d_tiled_map_package(self, project_id: Any, asset_id: Any, width: Any = 64, height: Any = 28, theme: Any = "forest", tile_size: Any = 24, seed: Any = 1337, difficulty: Any = "normal") -> dict[str, Any]:
        try:
            return _generate_2d_tiled_map_package(self._project(project_id), asset_id, width, height, theme, tile_size, seed, difficulty)
        except (ValueError, OSError) as exc:
            raise WorkbenchError(str(exc)) from exc

    def generate_3d_uv_projection(self, project_id: Any, asset_id: Any, relative_path: Any, projection: Any = "box", texture_scale: Any = 1.0, preview_size: Any = 512) -> dict[str, Any]:
        try:
            result = _generate_3d_uv_projection(self._project(project_id), asset_id, relative_path, projection, texture_scale, preview_size)
            result["screenshot_base64"] = self._graphics_preview(project_id, result["uv_preview"])
            result["screenshot_mime_type"] = "image/png"
            return result
        except (ValueError, OSError) as exc:
            raise WorkbenchError(str(exc)) from exc

    def graphics_release_gate(self, project_id: Any, project_type: Any = "hybrid", target_engine: Any = "generic", target_platform: Any = "desktop") -> dict[str, Any]:
        try:
            return _graphics_release_gate(self._project(project_id), project_type, target_engine, target_platform)
        except (ValueError, OSError) as exc:
            raise WorkbenchError(str(exc)) from exc

    def generate_graphics_profile(self, project_id: Any, asset_id: Any, engine: Any = "godot4", quality: Any = "high", platform: Any = "desktop") -> dict[str, Any]:
        try:
            return _generate_graphics_profile(self._project(project_id), asset_id, engine, quality, platform)
        except (ValueError, OSError) as exc:
            raise WorkbenchError(str(exc)) from exc

    def audit_graphics_assets(self, project_id: Any) -> dict[str, Any]:
        return _audit_graphics_assets(self._project(project_id))


    def generate_shader_recipe(self, project_id: Any, asset_id: Any, recipe: Any, engine: Any = "godot4") -> dict[str, Any]:
        try:
            return _generate_shader_recipe(self._project(project_id), asset_id, recipe, engine)
        except (ValueError, OSError) as exc:
            raise WorkbenchError(str(exc)) from exc

    def model_lod_plan(self, project_id: Any, relative_path: Any, target: Any = "desktop") -> dict[str, Any]:
        report = self.inspect_3d_mesh(project_id, relative_path)
        try:
            plan = _build_lod_plan(report, str(relative_path), target)
        except ValueError as exc:
            raise WorkbenchError(str(exc)) from exc
        rel = f"docs/lod/{Path(str(relative_path)).stem}_{target}.lod-plan.json"
        target_path = self._file(project_id, rel, must_exist=False)
        target_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        target_path.write_text(json.dumps(plan, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        secure_private_file(target_path)
        plan["file"] = rel
        return plan

    def generate_graphics_prompt(self, project_type: Any, brief: Any, engine: Any = "generic", quality: Any = "high", platform: Any = "desktop", target_visual: Any = "cinematic") -> dict[str, Any]:
        allowed_types = {"game2d", "game3d", "character3d", "environment3d", "materials", "2d_art"}
        if project_type not in allowed_types:
            raise WorkbenchError("project_type must be one of: " + ", ".join(sorted(allowed_types)))
        if not isinstance(brief, str) or not 10 <= len(brief.strip()) <= 4000:
            raise WorkbenchError("brief must contain 10-4000 characters.")
        if engine not in {"godot4", "unity_urp", "unreal5", "threejs", "generic"}:
            raise WorkbenchError("Unsupported graphics engine.")
        if quality not in {"low", "medium", "high", "ultra", "cinematic"} or platform not in {"desktop", "mobile", "console"}:
            raise WorkbenchError("Unsupported quality or platform profile.")
        visual_target = str(target_visual)[:80]
        prompt = "\n".join([
            f"# NODO Studio + Game Graphics Lab — {project_type}", f"## Brief\n{brief.strip()}", f"## Target\nEngine: {engine}; quality profile: {quality}; platform: {platform}; visual direction: {visual_target}.",
            "## NODO Studio scene source of truth",
            "Create a versioned scene graph manifest. Read before editing; use studio_scene_edit with expected_version; validate parent references, cycles, finite transforms and asset paths; retain automatic history snapshots. Keep scene graph, asset manifests and engine-side scene changes synchronized through reviewed exchange files.",
            "Generate a target-engine bridge with studio_engine_bridge_generate. The bridge scripts must be reviewed and run inside the target editor; NODO does not claim that a generated script was executed. Use studio_engine_scan to inventory project files and studio_visual_compare for before/after screenshots where pixel metrics are available.",
            "Use studio_asset_variant_generate to record non-destructive material/colorway/LOD/platform/lighting/FX variants with source SHA-256; do not misrepresent a variant manifest as a baked texture or altered mesh.",
            "## Art direction and production requirements",
            "Define a coherent art bible before creating assets: references, silhouette language, scale, palette, value hierarchy, material response, lighting, atmosphere, composition and camera language.",
            "Build in passes: blockout; silhouette; primary forms; secondary forms; tertiary detail; materials; lighting; post-processing; optimization; QA. Do not add decorative noise to hide weak composition.",
            "For 2D: define pixel/vector/painted pipeline, consistent sprite pivot, frame timing, atlas padding, alpha bleed, palette, normal maps only when useful, parallax depth and UI readability at target resolution.",
            "For 2D production: create an engine-importable Tiled .tmj package with explicit Ground/Decoration/Collision/Gameplay layers, spawn/exit/checkpoints/hazards, atlas manifest and preview. Generate sprite sheets with per-frame pivots, hitboxes and timings; audit jump reachability and then test the actual controller in-engine.",
            "For 3D: define real-world scale, topology budget, clean normals, UV layout, PBR base-color/normal/roughness/metallic/AO/height workflow, texel density, trim sheets, decals, instancing, LODs, impostors, collision proxies and animation skeleton requirements.",
            "For 3D assets: build composed props and modular kits; inspect topology and bounds; generate conservative box/planar UV projections only as a first pass; preview UV charts, check stretching/overlap, then author seams and texture sets in a DCC. Keep render meshes, simplified colliders and sockets separate.",
            "For environments: build modular kits, terrain layers, roads/paths, vegetation scatter rules, skyline/landmarks, occlusion zones, lighting volumes and streaming/chunking plan. Avoid repeated obvious copies and intersecting props.",
            "Choose an achievable target profile and record expected GPU/CPU/memory budgets. Use high quality assets selectively: hero assets near camera, mid-tier assets at medium distance, impostors/dense clusters far away.",
            "Use NODO tools to generate starter atlases, layered SVGs, PBR map sets, heightfield terrain, shader recipes, quality profiles and LOD plans. Treat procedural maps as starting points, not scanned photoreal textures.",
            "Run visual inspections from multiple angles, collision and topology audits, asset inventory, graphics release gate, and target-engine import/build tests. Record actual screenshots and profiler measurements; never claim runtime validation that was not performed.",
            "Do not claim GTA V/VI or other AAA parity from procedural tools or prompts alone. Match an explicitly scoped visual target only after professionally authored assets, animation, lighting, engine features, optimization, hardware profiling and iterative art direction are verified.",
            "Deliver source assets, editable project files, manifests, material maps, atlas metadata, technical art notes, import settings, budget tables, test evidence and a list of gaps."
        ])
        recommended = ["dev_blender_bridge_status", "dev_blender_scene_apply", "dev_blender_asset_review", "dev_blender_asset_export", "dev_graphics_style_bible_generate", "dev_graphics_pipeline_plan", "dev_2d_tiled_map_package_generate", "dev_2d_level_layout_generate", "dev_2d_sprite_sheet_generate", "dev_2d_blob_autotile_generate", "dev_3d_scene_blockout_generate", "dev_3d_prop_forge_generate", "dev_3d_rig_blueprint_generate", "dev_3d_uv_projection_generate", "dev_3d_mesh_repair", "dev_3d_world_partition_plan", "dev_graphics_budget_plan", "dev_graphics_profile_generate", "dev_material_texture_generate", "dev_2d_atlas_generate", "dev_2d_autotile_generate", "dev_2d_background_generate", "dev_terrain_generate", "dev_shader_recipe_generate", "dev_model_generate", "dev_model_lod_plan", ]
        recommended += ["studio_scene_create", "studio_scene_read", "studio_scene_edit", "studio_asset_variant_generate", "studio_engine_scan", "studio_project_snapshot"]
        if project_type in {"game2d", "2d_art"}:
            recommended += ["dev_project_create", "dev_file_write"]
        return {"schema": "nodo.graphics.prompt.v1", "project_type": project_type, "engine": engine, "quality": quality, "platform": platform, "visual_target": visual_target, "prompt": prompt, "recommended_tools": list(dict.fromkeys(recommended)), "quality_gates": ["art direction approved", "assets editable and versioned", "no unintended overlap/z-fighting", "texture and triangle budgets reviewed", "target-engine import/build tested", "screenshots and profiling evidence attached"], "reality_check": "A graphics brief and procedural starters cannot guarantee AAA fidelity. Hardware, engine, authored assets, rigging, animation, lighting, art direction and production time remain necessary."}

    def quality_gate(self, project_id: Any) -> dict[str, Any]:
        """Combined release gate for common UI, code, security and 3D-asset regressions."""
        bug_report = self.bug_hunt(project_id)
        security = bug_report.get("security_report") or self.security_audit(project_id)
        model_paths = [x["path"] for x in self.list_files(project_id, 500)["files"] if x["path"].lower().endswith((".glb", ".gltf", ".obj"))]
        model_reports = []
        for rel in model_paths[:30]:
            try:
                report = self.model_quality_audit(project_id, rel)
                model_reports.append({"path": rel, "status": report.get("status"), "finding_count": len(report.get("findings", [])), "metrics": report.get("metrics", {})})
            except Exception as exc:
                model_reports.append({"path": rel, "status": "error", "error_type": type(exc).__name__})
        blockers = [x for x in bug_report["findings"] if x["severity"] in {"critical", "high"}]
        security_blockers = [x for x in security.get("findings", []) if x.get("severity") in {"critical", "high"}]
        model_attention = [x for x in model_reports if x["status"] in {"needs_attention", "error"}]
        graphics_report = _audit_graphics_assets(self._project(project_id))
        graphics_blockers = [x for x in graphics_report.get("findings", []) if x.get("severity") in {"critical", "high"}]
        gate = "blocked" if blockers or security_blockers or model_attention or graphics_blockers else "review_required" if bug_report["finding_count"] or graphics_report.get("findings") else "passed"
        fix_plan = self._bug_fix_plan_from_report(bug_report)
        return {"project_id": bug_report["project_id"], "gate": gate, "quality_score_heuristic": bug_report["quality_score_heuristic"], "bug_hunt": bug_report, "fix_plan": fix_plan["steps"], "security": security, "model_assets": model_reports, "graphics_assets": graphics_report, "blocker_count": len(blockers) + len(security_blockers) + len(model_attention) + len(graphics_blockers), "recommended_next": "Fix critical/high findings, rerun the gate, and attach runtime evidence from the target engine and hardware before release." if gate != "passed" else "Static gates passed; still run target-engine runtime, visual and regression tests before release.", "runtime_execution": False}

    @staticmethod
    def runtime_probe_script() -> dict[str, Any]:
        """Return an optional browser-console probe; it runs only when a developer pastes it in their own preview."""
        script = """(() => {\n  const state = window.__NODO_QA__ = window.__NODO_QA__ || { errors: [], resources: [], interactions: [], canvas: [], startedAt: new Date().toISOString() };\n  state.interactions = Array.isArray(state.interactions) ? state.interactions : [];\n  state.canvas = Array.isArray(state.canvas) ? state.canvas : [];\n  const push = (kind, data) => { if (Array.isArray(state[kind]) && state[kind].length < 200) state[kind].push({ at: new Date().toISOString(), ...data }); };\n  window.addEventListener('error', e => push('errors', { kind: 'window.error', message: String(e.message || 'resource error'), file: e.filename || '', line: e.lineno || 0 }), true);\n  window.addEventListener('unhandledrejection', e => push('errors', { kind: 'unhandledrejection', message: String(e.reason?.stack || e.reason || 'Promise rejected').slice(0, 1000) }));\n  window.addEventListener('error', e => { const t=e.target; if (t && (t.src || t.href)) push('resources', { tag: t.tagName, url: t.src || t.href, message: 'resource failed to load' }); }, true);\n  window.addEventListener('webglcontextlost', e => push('canvas', { kind: 'webglcontextlost', id: e.target?.id || '', message: 'WebGL context was lost' }), true);\n  document.addEventListener('click', e => {\n    const target=e.target?.closest?.('button,[role=\\\"button\\\"],a,input[type=\\\"button\\\"],input[type=\\\"submit\\\"]'); if(!target) return;\n    const item={tag:target.tagName,id:target.id||'',text:(target.innerText||target.value||target.getAttribute('aria-label')||'').trim().slice(0,100),disabled:!!target.disabled,href:target.getAttribute('href')||'',defaultPrevented:!!e.defaultPrevented,mutationCount:0,locationBefore:location.href};\n    const observer=new MutationObserver(records=>{item.mutationCount+=records.length;});\n    try { observer.observe(document.documentElement,{subtree:true,childList:true,attributes:true,characterData:true}); } catch {}\n    setTimeout(()=>{observer.disconnect();item.locationChanged=location.href!==item.locationBefore;item.noObservableChange=!item.mutationCount&&!item.locationChanged;push('interactions',item);},800);\n  }, true);\n  window.__NODO_QA__.snapshot = () => {\n    const q = window.__NODO_QA__;\n    const buttons = [...document.querySelectorAll('button,[role=\\\"button\\\"],input[type=\\\"button\\\"],input[type=\\\"submit\\\"]')].slice(0,300).map((e,i)=>({index:i,id:e.id||'',text:(e.innerText||e.value||e.getAttribute('aria-label')||'').trim().slice(0,120),disabled:!!e.disabled,visible:!!(e.getClientRects().length && getComputedStyle(e).visibility!=='hidden' && getComputedStyle(e).display!=='none'),pointerEvents:getComputedStyle(e).pointerEvents,rect:(()=>{const r=e.getBoundingClientRect();return{x:Math.round(r.x),y:Math.round(r.y),width:Math.round(r.width),height:Math.round(r.height)}})()}));\n    const roots=[...document.querySelectorAll('body,#root,#app,#game,main,canvas')].slice(0,30).map(e=>{const c=getComputedStyle(e),r=e.getBoundingClientRect();return{tag:e.tagName,id:e.id,display:c.display,visibility:c.visibility,opacity:c.opacity,width:Math.round(r.width),height:Math.round(r.height),background:c.backgroundColor}});\n    const links=[...document.querySelectorAll('a[href=\\\"#\\\"],a[href=\\\"javascript:void(0)\\\"]')].slice(0,100).map(e=>({text:(e.innerText||'').trim().slice(0,100),href:e.getAttribute('href')}));\n    const layoutIssues=[]; for (const b of buttons) { if (!b.visible) continue; const r=b.rect; if (r.x < -2 || r.y < -2 || r.x+r.width > innerWidth+2 || r.y+r.height > innerHeight+2) layoutIssues.push({kind:'control_outside_viewport',index:b.index,id:b.id,text:b.text,rect:r,viewport:{width:innerWidth,height:innerHeight}}); if (!b.text) layoutIssues.push({kind:'control_without_accessible_name',index:b.index,id:b.id,rect:r}); }\n    const seenIds=new Set(), duplicateIds=[]; for(const e of [...document.querySelectorAll('[id]')].slice(0,1000)){if(seenIds.has(e.id)) duplicateIds.push({id:e.id,tag:e.tagName}); else seenIds.add(e.id);}\n    const unlabeledInputs=[...document.querySelectorAll('input:not([type=\"hidden\"]),select,textarea')].slice(0,100).filter(e=>!(e.labels&&e.labels.length)&&!e.getAttribute('aria-label')&&!e.getAttribute('aria-labelledby')).map(e=>({tag:e.tagName,type:e.type||'',id:e.id||'',name:e.name||''}));\n    const images=[...document.images].filter(e=>!e.complete||e.naturalWidth===0).slice(0,100).map(e=>({src:e.currentSrc||e.src,alt:e.alt}));\n    const canvases=[...document.querySelectorAll('canvas')].slice(0,40).map(e=>{const c=getComputedStyle(e),r=e.getBoundingClientRect();return{id:e.id,width:e.width,height:e.height,cssWidth:Math.round(r.width),cssHeight:Math.round(r.height),display:c.display,visibility:c.visibility,opacity:c.opacity}});\n    const rootVisible=roots.some(r=>r.display!=='none'&&r.visibility!=='hidden'&&Number(r.opacity)!==0&&r.width>1&&r.height>1);\n    const visibleText=(document.body?.innerText||'').trim().length;\n    const canvasProblems=canvases.filter(c=>!c.width||!c.height||!c.cssWidth||!c.cssHeight||c.display==='none'||c.visibility==='hidden'||Number(c.opacity)===0);\n    return {schema:'nodo.runtime-probe.v1',url:location.href,title:document.title,viewport:{width:innerWidth,height:innerHeight},errors:q.errors,failedResources:q.resources,interactions:q.interactions.slice(-100),buttons,roots,canvases,blackScreen:{rootVisible,visibleTextLength:visibleText,possibleBlank:!rootVisible||(!visibleText&&canvases.length>0&&canvases.every(c=>canvasProblems.includes(c)))},canvasProblems,canvasEvents:q.canvas,placeholderLinks:links,brokenImages:images,layoutIssues,duplicateIds,unlabeledInputs,capturedAt:new Date().toISOString()};\n  };\n  window.__NODO_QA__.report = () => { const data=window.__NODO_QA__.snapshot(); console.log('NODO QA REPORT', JSON.stringify(data,null,2)); return data; };\n  console.info('[NODO QA] Probe ready. Run window.__NODO_QA__.report() and send the JSON to NODO dev_runtime_report_analyze.');\n  return window.__NODO_QA__;\n})()"""
        return {"schema": "nodo.runtime-probe-script.v1", "script": script, "usage": "Paste into your own local preview browser console. Run window.__NODO_QA__.report(), then pass the returned JSON to dev_runtime_report_analyze. The probe does not click or mutate controls.", "privacy": "Report includes the current page URL and resource paths. Remove private query strings before sharing."}

    def generate_ui_e2e_suite(self, project_id: Any, base_url: Any = "http://127.0.0.1:8000", routes: Any = None) -> dict[str, Any]:
        """Write a Playwright smoke/accessibility suite; only explicitly safe controls are clicked."""
        self._project(project_id)
        if not isinstance(base_url, str) or len(base_url) > 500:
            raise WorkbenchError("base_url must be a URL up to 500 characters.")
        parsed = urlsplit(base_url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc or parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise WorkbenchError("base_url must be an http(s) URL without credentials, query or fragment.")
        host = (parsed.hostname or "").casefold()
        if parsed.scheme == "http" and host not in {"127.0.0.1", "localhost", "::1"}:
            raise WorkbenchError("Non-local targets must use HTTPS.")
        if routes is None:
            routes = ["/"]
        if not isinstance(routes, list) or not 1 <= len(routes) <= 20:
            raise WorkbenchError("routes must be an array with 1-20 relative paths.")
        safe_routes = []
        for route in routes:
            if not isinstance(route, str) or not route.startswith("/") or route.startswith("//") or len(route) > 180 or ".." in route.split("/") or "\\" in route or any(ord(ch) < 32 for ch in route):
                raise WorkbenchError("Each route must be a normalized same-origin path beginning with '/'.")
            safe_routes.append(route)
        route_json = json.dumps(safe_routes, ensure_ascii=False)
        config = """import { defineConfig, devices } from '@playwright/test';

export default defineConfig({
  testDir: './tests', fullyParallel: true, forbidOnly: Boolean(process.env.CI),
  retries: process.env.CI ? 1 : 0,
  reporter: [['list'], ['html', { outputFolder: 'playwright-report', open: 'never' }]],
  use: { baseURL: process.env.NODO_BASE_URL || __NODO_BASE_URL__, trace: 'retain-on-failure', screenshot: 'only-on-failure', video: 'retain-on-failure' },
  projects: [
    { name: 'chromium-desktop', use: { ...devices['Desktop Chrome'] } },
    { name: 'chromium-mobile', use: { ...devices['Pixel 7'] } },
    { name: 'firefox-desktop', use: { ...devices['Desktop Firefox'] } },
    { name: 'webkit-mobile', use: { ...devices['iPhone 13'] } },
  ],
});
""".replace("__NODO_BASE_URL__", json.dumps(base_url))
        package = {"name": "nodo-generated-ui-qa", "private": True, "type": "module", "scripts": {"test": "playwright test", "test:headed": "playwright test --headed", "report": "playwright show-report playwright-report"}, "devDependencies": {"@playwright/test": "^1.56.0", "@axe-core/playwright": "^4.10.2"}}
        spec = """import { test, expect } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
const routes = ROUTES;
for (const route of routes) {
  test(`smoke, runtime and accessibility: ${route}`, async ({ page }, testInfo) => {
    const jsErrors = [], failedRequests = [];
    page.on('pageerror', error => jsErrors.push(String(error).slice(0, 500)));
    page.on('console', message => { if (message.type() === 'error') jsErrors.push(message.text().slice(0, 500)); });
    page.on('requestfailed', request => failedRequests.push({ url: request.url(), error: request.failure()?.errorText || 'request failed' }));
    const response = await page.goto(route, { waitUntil: 'domcontentloaded' });
    expect(response, 'navigation should return a response').not.toBeNull();
    expect(response.status(), `HTTP status for ${route}`).toBeLessThan(400);
    await expect(page.locator('body')).toBeVisible();
    await expect.poll(async () => (await page.locator('body').innerText()).trim().length, { timeout: 10000 }).toBeGreaterThan(0);
    const inventory = await page.locator('button,[role="button"],a,input[type="button"],input[type="submit"]').evaluateAll(nodes => nodes.slice(0, 400).map(node => ({
      tag: node.tagName, text: (node.innerText || node.value || node.getAttribute('aria-label') || '').trim().slice(0, 100),
      disabled: Boolean(node.disabled), visible: Boolean(node.getClientRects().length), href: node.getAttribute('href') || ''
    })));
    expect(inventory.filter(item => !item.text && !item.disabled), 'enabled controls need accessible names').toEqual([]);
    expect(inventory.filter(item => item.tag === 'A' && (!item.href || item.href === '#' || item.href.startsWith('javascript:'))), 'links need real destinations').toEqual([]);
    // Unknown and destructive controls are never clicked. Only opt-in safe controls are exercised.
    const safe = page.locator('[data-nodo-test-safe="true"]');
    for (let i = 0, count = Math.min(await safe.count(), 20); i < count; i++) {
      const control = safe.nth(i);
      if (await control.isVisible() && await control.isEnabled()) await control.click({ timeout: 3000 });
    }
    const axe = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
    await testInfo.attach('nodo-ui-evidence.json', { body: JSON.stringify({ route, inventory, jsErrors, failedRequests, axeViolations: axe.violations }, null, 2), contentType: 'application/json' });
    expect(jsErrors, 'uncaught browser errors').toEqual([]);
    expect(failedRequests, 'failed network requests').toEqual([]);
    expect(axe.violations, 'automatically detectable WCAG violations').toEqual([]);
  });
}
""".replace("ROUTES", route_json)
        readme = """# NODO UI E2E & Accessibility Suite

Generated for project `PROJECT_ID`.

## Run
1. Install Node.js 20+ and run `npm install` in this directory.
2. Install browsers: `npx playwright install chromium firefox webkit`.
3. Start the target application yourself.
4. Run `NODO_BASE_URL=__NODO_BASE_URL__ npm test` (PowerShell: `$env:NODO_BASE_URL=\"__NODO_BASE_URL__\"; npm test`).
5. Inspect `playwright-report/` and the attached JSON evidence.

## Safe interaction contract
Only controls explicitly marked `data-nodo-test-safe=\"true\"` are clicked. Never mark delete, purchase, publish, send, payment, account, destructive or irreversible actions as safe. Unmarked controls are inventoried but never clicked. Tests do not bypass login or authorization.

## Scope
This generator writes tests; it does not run them or claim success. The suite checks route availability, browser errors, failed requests, control names, placeholder links, opt-in safe interactions and automated axe rules. It cannot prove visual correctness, gameplay quality, business logic, security or full WCAG conformance. Manual keyboard, screen-reader and real-device checks remain necessary.
""".replace("PROJECT_ID", self._project_id(project_id)).replace("__NODO_BASE_URL__", base_url)
        files = {"qa/playwright.config.mjs": config, "qa/package.json": json.dumps(package, indent=2) + "\n", "qa/tests/ui-smoke.spec.mjs": spec, "qa/README.md": readme}
        written = [self.write_file(project_id, path, content, overwrite=True) for path, content in files.items()]
        return {"schema": "nodo.ui-e2e-suite.v1", "project_id": self._project_id(project_id), "files": written, "routes": safe_routes, "projects": ["chromium-desktop", "chromium-mobile", "firefox-desktop", "webkit-mobile"], "safe_click_policy": "only data-nodo-test-safe=true controls are clicked", "executed": False, "next_steps": ["Start the app", "Install QA dependencies and browsers", "Run npm test", "Review the report"]}


    def security_audit(self, project_id: Any) -> dict[str, Any]:
        """Conservative, explainable source-code pattern checks; never executes files."""
        patterns = [
            ("DYNAMIC_EVAL", re.compile(r"\beval\s*\("), "medium", "Dynamic eval can execute strings as code."),
            ("DYNAMIC_FUNCTION", re.compile(r"\bnew\s+Function\s*\("), "medium", "Function constructor dynamically creates executable code."),
            ("SHELL_EXECUTION", re.compile(r"(?:os\.system\s*\(|subprocess\.(?:run|Popen|call)\s*\([^\n]{0,300}shell\s*=\s*True|child_process\.(?:exec|execSync)\s*\()"), "high", "Shell execution can be dangerous when arguments contain untrusted input."),
            ("UNSAFE_HTML_SINK", re.compile(r"\.innerHTML\s*=|document\.write\s*\("), "medium", "Direct HTML injection sink; verify that untrusted content is escaped."),
            ("TLS_VERIFY_DISABLED", re.compile(r"(?:verify\s*=\s*False|rejectUnauthorized\s*:\s*false)"), "high", "TLS certificate verification appears disabled."),
            ("HARDCODED_CREDENTIAL_CANDIDATE", re.compile(r'''(?i)(?:api[_-]?key|secret|password|token)\s*[:=]\s*['"](?!your_|example|changeme|placeholder)[A-Za-z0-9_./+=-]{12,}['"]'''), "high", "A hard-coded credential-like value was detected; rotate and move secrets to protected configuration if real."),
        ]
        files = self.list_files(project_id, 500)["files"]
        findings = []
        scanned = 0
        for item in files:
            rel = item["path"]
            if Path(rel).suffix.casefold() not in {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".html", ".json", ".yaml", ".yml", ".sh", ".ps1"}:
                continue
            path = self._file(project_id, rel)
            if path.stat().st_size > MAX_TEXT_FILE:
                continue
            try:
                lines = path.read_text(encoding="utf-8").splitlines()
            except (UnicodeError, OSError):
                continue
            scanned += 1
            for number, line in enumerate(lines, start=1):
                if len(findings) >= 200:
                    break
                for code, pattern, severity, message in patterns:
                    if pattern.search(line):
                        findings.append({"code": code, "severity": severity, "path": rel, "line": number, "message": message, "confidence": "heuristic; manual review required"})
            if len(findings) >= 200:
                break
        return {"project_id": self._project_id(project_id), "files_scanned": scanned, "finding_count": len(findings), "findings": findings, "status": "needs_attention" if findings else "no_patterns_found", "scope": "bounded static pattern scan only; false positives and false negatives are possible; not a vulnerability scanner or penetration test"}

    @staticmethod
    def _python_quality_profile(source: str, tree: ast.AST) -> dict[str, Any]:
        """Return bounded AST structure metrics; never imports or executes source."""
        nodes = list(ast.walk(tree))
        functions = [node for node in nodes if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]
        classes = [node for node in nodes if isinstance(node, ast.ClassDef)]
        imports = [node for node in nodes if isinstance(node, (ast.Import, ast.ImportFrom))]

        class ComplexityVisitor(ast.NodeVisitor):
            def __init__(self, root: ast.AST) -> None:
                self.root = root
                self.decisions = 0

            def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
                if node is not self.root:
                    return  # Nested functions have their own complexity budget.
                for child in node.body:
                    self.visit(child)

            def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
                if node is not self.root:
                    return
                for child in node.body:
                    self.visit(child)

            def visit_Lambda(self, node: ast.Lambda) -> None:
                return

            def visit_If(self, node: ast.If) -> None:
                self.decisions += 1
                self.generic_visit(node)

            def visit_For(self, node: ast.For) -> None:
                self.decisions += 1
                self.generic_visit(node)

            def visit_AsyncFor(self, node: ast.AsyncFor) -> None:
                self.decisions += 1
                self.generic_visit(node)

            def visit_While(self, node: ast.While) -> None:
                self.decisions += 1
                self.generic_visit(node)

            def visit_IfExp(self, node: ast.IfExp) -> None:
                self.decisions += 1
                self.generic_visit(node)

            def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
                self.decisions += 1
                self.generic_visit(node)

            def visit_BoolOp(self, node: ast.BoolOp) -> None:
                self.decisions += max(0, len(node.values) - 1)
                self.generic_visit(node)

            def visit_Match(self, node: ast.Match) -> None:
                self.decisions += max(0, len(node.cases) - 1)
                self.generic_visit(node)

        function_metrics = []
        for function in functions:
            end_line = getattr(function, "end_lineno", None) or function.lineno
            line_count = max(1, int(end_line) - int(function.lineno) + 1)
            visitor = ComplexityVisitor(function)
            visitor.visit(function)
            function_metrics.append({
                "name": function.name[:120],
                "line": int(function.lineno),
                "line_count": line_count,
                "cyclomatic_complexity_estimate": 1 + visitor.decisions,
            })
        long_functions = [item for item in function_metrics if item["line_count"] > 60]
        complex_functions = [item for item in function_metrics if item["cyclomatic_complexity_estimate"] >= 10]
        return {
            "method": "Python AST structure only; no import or execution",
            "source_lines": len(source.splitlines()),
            "ast_node_count": len(nodes),
            "function_count": len(functions),
            "class_count": len(classes),
            "import_statement_count": len(imports),
            "max_function_lines": max((item["line_count"] for item in function_metrics), default=0),
            "max_cyclomatic_complexity_estimate": max((item["cyclomatic_complexity_estimate"] for item in function_metrics), default=0),
            "functions": function_metrics[:200],
            "long_functions": long_functions[:100],
            "high_complexity_functions": complex_functions[:100],
            "maintainability_flags": (["long_function_over_60_lines"] if long_functions else []) + (["cyclomatic_complexity_at_least_10"] if complex_functions else []),
            "limitations": "Metrics are heuristics, not proof of correctness, security, performance or maintainability. Review context and tests before refactoring.",
        }

    def validate_code(self, project_id: Any, relative_path: Any) -> dict[str, Any]:
        path = self._file(project_id, relative_path)
        suffix = path.suffix.casefold()
        if path.stat().st_size > MAX_TEXT_FILE:
            raise WorkbenchError("Source file exceeds the 1 MB validation limit.")
        try:
            source = path.read_text(encoding="utf-8")
        except UnicodeError as exc:
            raise WorkbenchError("Source file must be UTF-8 text.") from exc
        if suffix == ".py":
            try:
                tree = ast.parse(source, filename=path.name)
                return {"path": relative_path, "language": "python", "status": "passed", "method": "AST parse only; code was not executed", "quality_profile": self._python_quality_profile(source, tree)}
            except SyntaxError as exc:
                return {"path": relative_path, "language": "python", "status": "failed", "line": exc.lineno, "column": exc.offset, "message": (exc.msg or "Syntax error")[:300]}
        if suffix in {".js", ".mjs", ".cjs"}:
            node = shutil.which("node")
            if not node:
                return {"path": relative_path, "language": "javascript", "status": "not_available", "message": "Node.js is not installed; JavaScript syntax check skipped."}
            try:
                completed = subprocess.run([node, "--check", str(path)], cwd=str(self._project(project_id)), capture_output=True, text=True, timeout=8, check=False, env=tool_environment(NODE_NO_WARNINGS="1"))
            except subprocess.TimeoutExpired:
                return {"path": relative_path, "language": "javascript", "status": "timeout", "message": "Node.js syntax check exceeded 8 seconds."}
            return {"path": relative_path, "language": "javascript", "status": "passed" if completed.returncode == 0 else "failed", "message": (completed.stderr or completed.stdout).strip()[:500]}
        if suffix == ".json":
            try:
                json.loads(source)
                return {"path": relative_path, "language": "json", "status": "passed", "method": "JSON parse"}
            except json.JSONDecodeError as exc:
                return {"path": relative_path, "language": "json", "status": "failed", "line": exc.lineno, "column": exc.colno, "message": exc.msg[:300]}
        if suffix in {".html", ".htm"}:
            parser = _PageInspector()
            try:
                parser.feed(source); parser.close()
                return {"path": relative_path, "language": "html", "status": "passed", "method": "HTMLParser parse; semantic/accessibility checks are in dev_audit_project"}
            except Exception as exc:
                return {"path": relative_path, "language": "html", "status": "failed", "message": type(exc).__name__}
        if suffix == ".css":
            depth = 0; in_string = None; escaped = False
            for char in source:
                if in_string:
                    if escaped: escaped = False
                    elif char == "\\": escaped = True
                    elif char == in_string: in_string = None
                    continue
                if char in {"'", '"'}: in_string = char
                elif char == "{": depth += 1
                elif char == "}":
                    depth -= 1
                    if depth < 0: break
            ok = depth == 0 and in_string is None
            return {"path": relative_path, "language": "css", "status": "passed" if ok else "failed", "method": "brace/string balance heuristic, not a standards-complete CSS parser"}
        return {"path": relative_path, "language": suffix.lstrip(".") or "unknown", "status": "not_supported", "message": "No safe static parser is configured for this file type."}

    def environment_probe(self) -> dict[str, Any]:
        commands = ["node", "npm", "npx", "git", "ffmpeg", "ffprobe", "blender", "godot", "dotnet", "cargo", "rustc", "python"]
        found = {name: shutil.which(name) for name in commands}
        modules = {}
        for module, distribution in (("numpy", "numpy"), ("soundfile", "soundfile")):
            present = importlib.util.find_spec(module) is not None
            try:
                version = importlib.metadata.version(distribution) if present else None
            except importlib.metadata.PackageNotFoundError:
                version = "installed-version-unknown" if present else None
            modules[module] = {"available": present, "version": version}
        modules["nodo_offline_scene_renderer"] = {"available": True, "version": "stdlib-1", "dependencies": []}
        return {"python": platform.python_version(), "platform": platform.platform(), "executables": found, "python_modules": modules, "browser": {"required": False, "note": "El viewport 3D y los mapas HTML estáticos se renderizan en CPU con la biblioteca estándar; no requieren Chromium ni Playwright."}, "workspace": str(self.root), "note": "NODO reports presence only. It does not install or execute project dependencies or engines."}

    def audit_3d_asset(self, project_id: Any, relative_path: Any) -> dict[str, Any]:
        path = self._file(project_id, relative_path)
        if path.suffix.casefold() not in {".gltf", ".glb"}:
            raise WorkbenchError("3D asset audit currently accepts .gltf and .glb files.")
        if path.stat().st_size > MAX_AUDIO_BYTES:
            raise WorkbenchError("3D asset exceeds the 32 MB inspection limit.")
        raw = path.read_bytes()
        if path.suffix.casefold() == ".glb":
            if len(raw) < 20 or raw[:4] != b"glTF":
                raise WorkbenchError("Invalid GLB magic/header.")
            version, declared_length = struct.unpack_from("<II", raw, 4)
            if version != 2 or declared_length != len(raw):
                raise WorkbenchError("Only valid GLB version 2 files are supported.")
            chunk_length, chunk_type = struct.unpack_from("<II", raw, 12)
            if chunk_type != 0x4E4F534A or chunk_length > len(raw)-20:
                raise WorkbenchError("GLB first JSON chunk is missing or invalid.")
            document = json.loads(raw[20:20+chunk_length].decode("utf-8").rstrip(" \t\r\n\0"))
        else:
            document = json.loads(raw.decode("utf-8"))
        asset = document.get("asset") if isinstance(document, dict) else None
        if not isinstance(asset, dict) or asset.get("version") != "2.0":
            raise WorkbenchError("glTF asset.version must be 2.0.")
        nodes = document.get("nodes", []); meshes = document.get("meshes", []); materials = document.get("materials", []); accessors = document.get("accessors", [])
        if not all(isinstance(items, list) for items in (nodes, meshes, materials, accessors)):
            raise WorkbenchError("glTF nodes/meshes/materials/accessors must be arrays.")
        findings = []; names = set(); node_mesh_refs = 0
        for index, node in enumerate(nodes):
            if not isinstance(node, dict):
                findings.append({"code": "INVALID_NODE", "index": index}); continue
            name = node.get("name")
            if isinstance(name, str) and name:
                if name in names: findings.append({"code": "DUPLICATE_NODE_NAME", "name": name})
                names.add(name)
            scale = node.get("scale", [1, 1, 1])
            if not isinstance(scale, list) or len(scale) != 3 or any(not isinstance(v, (int, float)) or not math.isfinite(v) for v in scale):
                findings.append({"code": "INVALID_NODE_SCALE", "index": index})
            elif any(abs(float(v)) < 1e-8 for v in scale):
                findings.append({"code": "ZERO_SCALE_NODE", "index": index})
            if "mesh" in node:
                node_mesh_refs += 1
                if isinstance(node["mesh"], bool) or not isinstance(node["mesh"], int) or not 0 <= node["mesh"] < len(meshes):
                    findings.append({"code": "INVALID_MESH_REFERENCE", "index": index})
        primitive_count = 0; primitives_without_material = 0; accessors_without_bounds = 0
        for mesh_index, mesh in enumerate(meshes):
            for primitive in mesh.get("primitives", []) if isinstance(mesh, dict) else []:
                primitive_count += 1
                if not isinstance(primitive, dict):
                    findings.append({"code": "INVALID_PRIMITIVE", "mesh_index": mesh_index}); continue
                if "material" not in primitive: primitives_without_material += 1
                attributes = primitive.get("attributes", {})
                position_accessor = attributes.get("POSITION") if isinstance(attributes, dict) else None
                if isinstance(position_accessor, bool) or not isinstance(position_accessor, int) or not 0 <= position_accessor < len(accessors):
                    findings.append({"code": "MISSING_POSITION_ATTRIBUTE", "mesh_index": mesh_index})
                else:
                    accessor = accessors[position_accessor]
                    if not isinstance(accessor, dict) or not isinstance(accessor.get("min"), list) or not isinstance(accessor.get("max"), list):
                        accessors_without_bounds += 1
        if primitives_without_material:
            findings.append({"code": "PRIMITIVES_WITHOUT_MATERIAL", "count": primitives_without_material})
        if accessors_without_bounds:
            findings.append({"code": "POSITION_ACCESSOR_WITHOUT_BOUNDS", "count": accessors_without_bounds})
        return {"path": relative_path, "format": path.suffix.lower(), "gltf_version": "2.0", "nodes": len(nodes), "meshes": len(meshes), "materials": len(materials), "accessors": len(accessors), "mesh_primitives": primitive_count, "nodes_with_mesh": node_mesh_refs, "findings": findings, "status": "needs_attention" if findings else "passed", "scope": "structural glTF audit; does not decode every buffer, render materials, inspect triangle self-intersection or certify mesh quality"}

    def start_preview(self, project_id: Any, port: Any = 0) -> dict[str, Any]:
        safe_id = self._project_id(project_id)
        project = self._project(safe_id)
        if isinstance(port, bool) or not isinstance(port, int) or not 0 <= port <= 65535:
            raise WorkbenchError("port must be 0 (automatic) or a TCP port from 1024 to 65535.")
        if port and port < 1024:
            raise WorkbenchError("Preview ports below 1024 are not accepted.")
        with self._preview_lock:
            existing = self._previews.get(safe_id)
            if existing and existing[0].fileno() >= 0:
                return {"project_id": safe_id, "url": f"http://127.0.0.1:{existing[2]}/", "port": existing[2], "already_running": True, "bind": "127.0.0.1"}
            handler = functools.partial(_QuietHandler, directory=str(project))
            try:
                server = ThreadingHTTPServer(("127.0.0.1", port), handler)
            except OSError as exc:
                raise WorkbenchError(f"Could not start local preview server: {type(exc).__name__}.") from exc
            server.daemon_threads = True
            thread = threading.Thread(target=server.serve_forever, name=f"nodo-preview-{safe_id}", daemon=True)
            thread.start()
            self._previews[safe_id] = (server, thread, int(server.server_address[1]))
            return {"project_id": safe_id, "url": f"http://127.0.0.1:{server.server_address[1]}/", "port": int(server.server_address[1]), "already_running": False, "bind": "127.0.0.1", "public_exposure": False, "note": "Loopback-only static preview; no project scripts or package commands are executed by NODO."}

    @staticmethod
    def _validate_viewport(width: Any, height: Any) -> tuple[int, int]:
        if isinstance(width, bool) or not isinstance(width, int) or not 320 <= width <= 2560:
            raise WorkbenchError("viewport_width must be an integer from 320 to 2560.")
        if isinstance(height, bool) or not isinstance(height, int) or not 240 <= height <= 1600:
            raise WorkbenchError("viewport_height must be an integer from 240 to 1600.")
        return width, height

    @staticmethod
    def _browser_allowed_origins(preview_url: str) -> set[str]:
        from urllib.parse import urlsplit
        parsed = urlsplit(preview_url)
        allowed = {f"{parsed.scheme}://{parsed.netloc}"}
        # Preview pages are untrusted project code. External network access is
        # denied by default; an operator may explicitly allow exact HTTPS origins.
        configured = os.getenv("NODO_PREVIEW_ALLOWED_ORIGINS", "")
        for raw in configured.split(","):
            value = raw.strip().rstrip("/")
            if not value:
                continue
            candidate = urlsplit(value)
            if candidate.scheme == "https" and candidate.netloc and not candidate.username and not candidate.password and not candidate.path and not candidate.query and not candidate.fragment:
                allowed.add(f"https://{candidate.netloc}")
        return allowed

    def capture_preview(self, project_id: Any, full_page: Any = False, viewport_width: Any = 960, viewport_height: Any = 640) -> dict[str, Any]:
        """Create a static DOM structure map without a browser or JS execution."""
        from .scene_studio import SceneStudioError, render_web_structure
        if not isinstance(full_page, bool):
            raise WorkbenchError("full_page is retained for API compatibility and must be boolean; static DOM maps include up to 80 elements.")
        width, height = self._validate_viewport(viewport_width, viewport_height)
        project = self._project(project_id)
        candidates = [project / "index.html", project / "index.htm"]
        html_path = next((p for p in candidates if p.is_file() and not p.is_symlink()), None)
        if html_path is None:
            for item in sorted(project.rglob("*.html")):
                if item.is_file() and not item.is_symlink() and ".nodo" not in item.parts and "node_modules" not in item.parts:
                    html_path = item; break
        if html_path is None:
            raise WorkbenchError("No HTML file found. Create index.html before requesting a DOM structure map.")
        if html_path.stat().st_size > MAX_TEXT_FILE:
            raise WorkbenchError("HTML source exceeds the 1 MB static visualization limit.")
        try:
            source = html_path.read_text(encoding="utf-8")
            result = render_web_structure(source, width, height)
        except (OSError, UnicodeError, SceneStudioError) as exc:
            raise WorkbenchError(str(exc)) from exc
        output_dir = project / ".nodo" / "inspections"
        output_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        output = output_dir / f"dom_{stamp}.png"
        image = base64.b64decode(result.pop("image_base64")); output.write_bytes(image); secure_private_file(output)
        return {"project_id": self._project_id(project_id), "source_path": html_path.relative_to(project).as_posix(), **result,
                "inspection_image_path": output.relative_to(project).as_posix(), "screenshot_mime_type": "image/png",
                "screenshot_base64": base64.b64encode(image).decode("ascii"),
                "runtime_status": "not_tested", "browser_required": False}

    def stop_preview(self, project_id: Any) -> dict[str, Any]:
        safe_id = self._project_id(project_id)
        with self._preview_lock:
            current = self._previews.pop(safe_id, None)
        if current is None:
            return {"project_id": safe_id, "stopped": False, "reason": "not_running"}
        server, thread, port = current
        server.shutdown(); server.server_close(); thread.join(timeout=2)
        return {"project_id": safe_id, "stopped": True, "port": port}

    def shutdown_previews(self) -> None:
        with self._preview_lock:
            current = list(self._previews.items())
            self._previews.clear()
        for _, (server, thread, _port) in current:
            server.shutdown(); server.server_close(); thread.join(timeout=2)

    def generate_3d_model(self, project_id: Any, name: Any, archetype: Any, style: Any = "stylized", animation: Any = "idle", parts: Any = None, quality: Any = "balanced") -> dict[str, Any]:
        from .scene_studio import SceneStudioError, generate_model
        project = self._project(project_id)
        try:
            return generate_model(project, self._project_id(project_id), name, archetype, style, animation, parts, quality)
        except SceneStudioError as exc:
            raise WorkbenchError(str(exc)) from exc

    def configure_blender_bridge(self, port: Any = 8765, rotate_token: Any = False) -> dict[str, Any]:
        """Create a private loopback-only config shared by NODO and Blender."""
        from .blender_bridge import BlenderBridgeError, configure_bridge
        try:
            return configure_bridge(port, rotate_token, self.root.resolve())
        except BlenderBridgeError as exc:
            raise WorkbenchError(str(exc)) from exc

    def blender_bridge_status(self) -> dict[str, Any]:
        from .blender_bridge import bridge_status
        return bridge_status()

    def blender_scene_apply(self, project_id: Any, asset_name: Any, commands: Any) -> dict[str, Any]:
        from .blender_bridge import BlenderBridgeError, run_commands
        project = self._project(project_id)
        try:
            return {"project_id": self._project_id(project_id), **run_commands(project, asset_name, commands)}
        except BlenderBridgeError as exc:
            raise WorkbenchError(str(exc)) from exc

    def blender_asset_review(self, project_id: Any, asset_name: Any, views: Any = None, resolution: Any = 1024, samples: Any = 64) -> dict[str, Any]:
        command = {"op": "render_review", "views": views or ["front", "side", "back", "three_quarter"], "resolution": resolution, "samples": samples}
        result = self.blender_scene_apply(project_id, asset_name, [command])
        self._project(project_id)
        rendered = next((item for item in result.get("outputs", []) if isinstance(item, dict) and str(item.get("path", "")).lower().endswith(".png")), None)
        if rendered:
            image_path = self._file(project_id, rendered["path"])
            result["review_image_path"] = rendered["path"]
            result["screenshot_mime_type"] = "image/png"
            if image_path.stat().st_size <= 8 * 1024 * 1024:
                result["screenshot_base64"] = base64.b64encode(image_path.read_bytes()).decode("ascii")
                result["preview_embedded"] = True
            else:
                result["preview_embedded"] = False
                result["preview_note"] = "La imagen excede el límite de 8 MiB; quedó guardada en el proyecto."
        else:
            result["preview_embedded"] = False
            result["preview_note"] = "Blender no devolvió una imagen de revisión verificable."
        result["artistic_quality_status"] = "requires_human_or_model_visual_review"
        return result


    def blender_asset_export(self, project_id: Any, asset_name: Any, filename: Any = "character.glb", animations: Any = True) -> dict[str, Any]:
        return self.blender_scene_apply(project_id, asset_name, [{"op": "export_glb", "filename": filename, "animations": animations}])

    def inspect_3d_mesh(self, project_id: Any, relative_path: Any) -> dict[str, Any]:
        from .scene_studio import SceneStudioError, inspect_asset
        path = self._file(project_id, relative_path)
        if path.stat().st_size > 32 * 1024 * 1024:
            raise WorkbenchError("3D asset exceeds the 32 MB inspection limit.")
        try:
            return {"project_id": self._project_id(project_id), "path": str(relative_path), **inspect_asset(path)}
        except SceneStudioError as exc:
            raise WorkbenchError(str(exc)) from exc

    def image_asset_audit(self, project_id: Any, relative_path: Any, expected_width: Any = None, expected_height: Any = None, require_alpha: Any = False) -> dict[str, Any]:
        """Audit PNG integrity, alpha coverage and visible-content bounds without editing it."""
        path = self._file(project_id, relative_path)
        if path.suffix.lower() != ".png":
            raise WorkbenchError("Image pixel audit currently supports PNG files only.")
        if path.stat().st_size > 32 * 1024 * 1024:
            raise WorkbenchError("Image exceeds the 32 MB image audit limit.")
        if not isinstance(require_alpha, bool):
            raise WorkbenchError("require_alpha must be a boolean.")
        for label, value in (("expected_width", expected_width), ("expected_height", expected_height)):
            if value is not None and (isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 8192):
                raise WorkbenchError(f"{label} must be an integer between 1 and 8192.")
        try:
            with path.open("rb") as handle:
                header = handle.read(26)
            if len(header) < 26 or header[:8] != b"\x89PNG\r\n\x1a\n" or header[12:16] != b"IHDR":
                raise WorkbenchError("PNG signature or IHDR header is invalid.")
            width, height = struct.unpack(">II", header[16:24])
            bit_depth, color_type = header[24], header[25]
            if width < 1 or height < 1 or width > 16384 or height > 16384:
                raise WorkbenchError("PNG dimensions are outside the 1..16384 range.")
            if width * height > 16_000_000:
                return {"project_id": self._project_id(project_id), "path": str(relative_path), "status": "partial",
                        "dimensions": {"width": width, "height": height}, "reason": "Pixel inspection is bounded to 16 million pixels.",
                        "scope": "Header-only dimensions were read; pixels and CRCs were not fully audited."}
            from .production_studio import _decode_png_frame_metrics, ProductionStudioError
            measured = _decode_png_frame_metrics(path, width, height, width, height, max_pixels=16_000_000)
            if measured is None or not measured.get("supported"):
                return {"project_id": self._project_id(project_id), "path": str(relative_path), "status": "partial",
                        "dimensions": {"width": width, "height": height}, "bit_depth": bit_depth,
                        "color_type": color_type, "reason": (measured or {}).get("reason", "PNG pixel format is not supported by the bounded decoder."),
                        "scope": "PNG dimensions and metadata are available; semantic image quality was not evaluated."}
        except ProductionStudioError as exc:
            raise WorkbenchError(str(exc)) from exc
        except (OSError, struct.error) as exc:
            raise WorkbenchError("PNG could not be read safely.") from exc
        frame = (measured.get("frames") or [{}])[0]
        opaque = int(frame.get("opaque_pixels", 0) or 0)
        pixel_count = width * height
        occupancy = float(frame.get("occupancy_pct", 0.0) or 0.0)
        alpha_present = color_type in {4, 6}
        if not alpha_present:
            try:
                raw_png = path.read_bytes()
                offset = 8
                while offset + 12 <= len(raw_png):
                    chunk_length = struct.unpack_from(">I", raw_png, offset)[0]
                    chunk_type = raw_png[offset + 4:offset + 8]
                    if chunk_type == b"tRNS":
                        alpha_present = True
                        break
                    offset += 12 + chunk_length
                    if chunk_type == b"IEND":
                        break
            except (OSError, struct.error):
                alpha_present = False
        findings: list[dict[str, Any]] = []
        if opaque == 0:
            findings.append({"severity": "warning", "code": "image_fully_transparent", "message": "La imagen no contiene píxeles visibles."})
        elif occupancy < 0.25:
            findings.append({"severity": "info", "code": "image_low_occupancy", "message": "El contenido visible ocupa menos del 0,25 % del lienzo; verificar escala y recorte."})
        if require_alpha and not alpha_present:
            findings.append({"severity": "warning", "code": "image_alpha_missing", "message": "Se solicitó transparencia, pero el PNG no declara canal alfa ni tRNS."})
        if expected_width is not None and width != expected_width:
            findings.append({"severity": "warning", "code": "image_width_mismatch", "expected": expected_width, "actual": width, "message": "El ancho no coincide con el objetivo declarado."})
        if expected_height is not None and height != expected_height:
            findings.append({"severity": "warning", "code": "image_height_mismatch", "expected": expected_height, "actual": height, "message": "El alto no coincide con el objetivo declarado."})
        if int(frame.get("border_alpha_pixels", 0) or 0) > 0:
            findings.append({"severity": "info", "code": "image_content_touches_border", "pixel_count": int(frame.get("border_alpha_pixels", 0)), "message": "Hay contenido visible tocando el borde; confirmar que no sea un recorte accidental."})
        status = "needs_attention" if any(item["severity"] in {"critical", "high"} for item in findings) else "passed_with_warnings" if any(item["severity"] == "warning" for item in findings) else "passed"
        return {
            "schema": "nodo.image-asset-audit.v1", "project_id": self._project_id(project_id), "path": str(relative_path), "status": status,
            "dimensions": {"width": width, "height": height, "pixels": pixel_count, "aspect_ratio": round(width / height, 5)},
            "encoding": {"format": "PNG", "bit_depth": measured.get("bit_depth", bit_depth), "color_type": measured.get("color_type", color_type), "alpha_present": alpha_present,
                         "decoder": "bounded stdlib PNG pixel decoder; chunk CRC and pixel stream validated"},
            "pixel_metrics": {"opaque_pixels": opaque, "visible_occupancy_pct": occupancy, "visible_bounds": frame.get("bbox"),
                              "visible_bounds_size": frame.get("bbox_size"), "bounds_fill_pct": frame.get("bbox_fill_pct"),
                              "alpha_centroid": frame.get("alpha_centroid"), "border_alpha_pixels": frame.get("border_alpha_pixels"),
                              "pixel_sha256": frame.get("sha256")},
            "findings": findings,
            "limitations": ["No semantic vision model is used: this cannot verify anatomy, object identity/count, text spelling, style fidelity or artistic quality.",
                            "Only non-interlaced 8-bit PNG color types supported by the bounded decoder receive pixel inspection.",
                            "A border touch or low occupancy can be intentional; findings require context."],
            "read_only": True,
        }

    def model_rig_audit(self, project_id: Any, relative_path: Any) -> dict[str, Any]:
        """Audit glTF skin topology and weight quality without modifying the asset."""
        from .scene_studio import SceneStudioError, audit_asset_rig
        path = self._file(project_id, relative_path)
        try:
            result = audit_asset_rig(path)
            return {"project_id": self._project_id(project_id), "path": str(relative_path), **result}
        except SceneStudioError as exc:
            raise WorkbenchError(str(exc)) from exc

    def model_animation_audit(self, project_id: Any, relative_path: Any, sample_count: Any = 7) -> dict[str, Any]:
        """Sample GLB TRS, morph-weight and CPU skin deformations; compare measured mesh bounds."""
        from .scene_studio import SceneStudioError, audit_asset_animations
        path = self._file(project_id, relative_path)
        if path.suffix.lower() != ".glb":
            raise WorkbenchError("Animation timeline audit supports .glb assets only.")
        if path.stat().st_size > 32 * 1024 * 1024:
            raise WorkbenchError("3D asset exceeds the 32 MB animation audit limit.")
        if isinstance(sample_count, bool) or not isinstance(sample_count, int) or not 3 <= sample_count <= 17:
            raise WorkbenchError("sample_count must be an integer between 3 and 17.")
        try:
            result = audit_asset_animations(path, sample_count)
            return {"project_id": self._project_id(project_id), "path": str(relative_path), **result}
        except SceneStudioError as exc:
            raise WorkbenchError(str(exc)) from exc

    def model_quality_audit(self, project_id: Any, relative_path: Any) -> dict[str, Any]:
        """Turn raw GLB/OBJ topology metrics into an explainable QA checklist."""
        report = self.inspect_3d_mesh(project_id, relative_path)
        findings: list[dict[str, Any]] = []
        checks = (
            ("degenerate_triangles", "critical", "Triángulos degenerados", "Hay caras con índices/posiciones degeneradas; revisar weld, triangulación y exportación."),
            ("boundary_edges", "high", "Malla abierta", "Hay aristas de borde. Confirmar si la superficie debe ser cerrada; tapar huecos o documentar aberturas intencionales."),
            ("nonmanifold_edges", "high", "Topología no-manifold", "Hay aristas compartidas por más de dos caras. Separar shells, eliminar caras internas o rehacer la topología."),
        )
        for metric, severity, title, advice in checks:
            count = int(report.get(metric, 0) or 0)
            if count:
                findings.append({"severity": severity, "code": metric, "count": count, "title": title, "recommendation": advice})
        aspect = float(report.get("max_triangle_aspect_ratio", 0) or 0)
        if aspect > 2500:
            findings.append({"severity": "warning", "code": "skinny_triangles", "value": aspect, "title": "Triángulos muy alargados", "recommendation": "Abrir wireframe y revisar las zonas con slivers; retopologizar localmente si causan shading, skinning o colisión inestable."})
        if int(report.get("materials", 0) or 0) == 0:
            findings.append({"severity": "warning", "code": "no_materials", "title": "Sin materiales declarados", "recommendation": "Definir materiales PBR y validar sus mapas en el motor de destino."})
        missing_obj_material_refs = report.get("missing_obj_material_refs", [])
        if isinstance(missing_obj_material_refs, list) and missing_obj_material_refs:
            findings.append({"severity": "high", "code": "missing_obj_material_reference", "count": len(missing_obj_material_refs), "materials": missing_obj_material_refs[:30], "title": "Referencias a materiales OBJ no resueltas", "recommendation": "Comprobá mtllib, las rutas relativas y que cada usemtl tenga una declaración newmtl disponible. No se sustituyen materiales automáticamente."})
        if int(report.get("near_zero_area_triangles", 0) or 0) > 0:
            findings.append({"severity": "warning", "code": "near_zero_area_triangles", "count": int(report.get("near_zero_area_triangles", 0)), "title": "Caras con área casi nula", "recommendation": "Revisar vértices superpuestos, escala extrema y triangulación. No se eliminan automáticamente porque podrían pertenecer a una costura intencional."})
        if int(report.get("duplicated_triangles", 0) or 0) > 0:
            findings.append({"severity": "warning", "code": "duplicated_triangles", "count": int(report.get("duplicated_triangles", 0)), "title": "Triángulos duplicados", "recommendation": "Comprobar si son caras superpuestas accidentales o capas/materiales intencionales antes de eliminarlas."})
        if int(report.get("inconsistent_winding_edges", 0) or 0) > 0:
            findings.append({"severity": "high", "code": "inconsistent_winding_edges", "count": int(report.get("inconsistent_winding_edges", 0)), "title": "Orientación inconsistente de caras", "recommendation": "Revisar normales y winding de las caras conectadas. Recalcular orientación por componente antes de exportar; no invertir toda la malla a ciegas."})
        if int(report.get("isolated_vertices", 0) or 0) > 0:
            findings.append({"severity": "info", "code": "isolated_vertices", "count": int(report.get("isolated_vertices", 0)), "title": "Vértices sin caras", "recommendation": "Eliminar vértices sueltos si no son datos auxiliares previstos por el flujo de trabajo."})
        if int(report.get("boundary_closed_loops", 0) or 0) > 0:
            findings.append({"severity": "warning", "code": "boundary_closed_loops", "count": int(report.get("boundary_closed_loops", 0)), "title": "Bucles de borde abiertos", "recommendation": "Cada bucle representa un contorno de hueco candidato. Revisar tamaño y propósito antes de hacer un fill."})
        if int(report.get("boundary_branch_components", 0) or 0) > 0:
            findings.append({"severity": "high", "code": "boundary_branch_components", "count": int(report.get("boundary_branch_components", 0)), "title": "Bordes abiertos con ramificaciones", "recommendation": "La frontera no forma bucles simples; inspeccionar la topología en wireframe antes de intentar cerrar huecos."})
        if int(report.get("connected_components", 0) or 0) > 1:
            findings.append({"severity": "info", "code": "multiple_mesh_components", "count": int(report.get("connected_components", 0)), "title": "Múltiples componentes de superficie", "recommendation": "Puede ser normal en assets modulares. Comprobar que las piezas estén conectadas o separadas según el diseño previsto."})
        missing_obj_normal_corners = 0
        if str(report.get("path", "")).lower().endswith(".obj"):
            coverage = report.get("source_normal_coverage_pct")
            if coverage is None:
                missing_obj_normal_corners = 1
            else:
                missing_obj_normal_corners = max(0, int(report.get("source_face_corner_count", 0)) - int(report.get("source_normal_corner_count", 0)))
        missing_normal_count = int(report.get("missing_normal_primitives", 0) or 0) + missing_obj_normal_corners
        if missing_normal_count > 0:
            findings.append({"severity": "warning", "code": "missing_vertex_normals", "count": missing_normal_count, "title": "El archivo no declara normales para algunas mallas", "recommendation": "El visor reconstruye normales geométricas donde faltan, pero exportá normales suaves y hard edges explícitos; comprobá el sombreado en Blender o el motor destino."})
        invalid_source_normals = int(report.get("source_invalid_normal_vectors", 0) or 0) + int(report.get("source_zero_normal_vectors", 0) or 0) + int(report.get("invalid_normal_accessors", 0) or 0)
        if invalid_source_normals:
            findings.append({"severity": "critical", "code": "invalid_vertex_normals", "count": invalid_source_normals, "title": "El archivo contiene normales inválidas o nulas", "recommendation": "Recalcular normales, verificar escala y transformaciones, y volver a exportar la malla."})
        non_unit_source_normals = int(report.get("source_non_unit_normal_vectors", 0) or 0)
        if non_unit_source_normals:
            findings.append({"severity": "warning", "code": "non_unit_vertex_normals", "count": non_unit_source_normals, "title": "El archivo contiene normales fuera de longitud unitaria", "recommendation": "Normalizar los vectores y revisar el tratamiento de escalas no uniformes durante la exportación."})
        if int(report.get("textured_primitives", 0) or 0) and int(report.get("missing_uv_primitives", 0) or 0):
            findings.append({"severity": "warning", "code": "textured_mesh_missing_uv", "count": int(report.get("missing_uv_primitives", 0)), "title": "Hay primitivas texturizadas sin UV0", "recommendation": "Crear o desplegar UVs y revisar que cada textura use el canal correcto antes de exportar."})
        if int(report.get("animations_count", report.get("animation_count", 0)) or 0) > 0:
            findings.append({"severity": "info", "code": "animation_present", "title": "Clips de animación encontrados", "recommendation": "Ejecutar dev_model_animation_audit para validar interpolación, morph targets y skinning CPU (hasta ocho influencias), comparar bounds por pose y después abrir muestras con dev_scene_visualize seleccionando animation_index y animation_time_seconds."})
        critical = any(item["severity"] in {"critical", "high"} for item in findings)
        warnings = any(item["severity"] == "warning" for item in findings)
        return {
            "project_id": report.get("project_id"), "path": report.get("path"),
            "status": "needs_attention" if critical else ("passed_with_warnings" if warnings else "passed"),
            "metrics": {key: report.get(key) for key in ("vertices", "welded_vertices", "triangles", "degenerate_triangles", "near_zero_area_triangles", "boundary_edges", "nonmanifold_edges", "duplicated_triangles", "inconsistent_winding_edges", "connected_components", "isolated_vertices", "boundary_component_count", "boundary_closed_loops", "boundary_open_chains", "boundary_branch_components", "euler_characteristic", "genus_estimate", "max_triangle_aspect_ratio", "surface_area", "signed_volume", "materials", "missing_obj_material_refs", "nodes", "meshes", "animation_count", "bounds", "primitive_count", "triangle_strip_primitives", "triangle_fan_primitives", "non_surface_primitives", "missing_normal_primitives", "normal_accessor_coverage_pct", "normal_vectors_checked", "invalid_normal_vectors", "zero_normal_vectors", "non_unit_normal_vectors", "source_invalid_normal_vectors", "source_zero_normal_vectors", "source_non_unit_normal_vectors", "invalid_normal_accessors", "source_normal_vectors", "source_normal_coverage_pct", "source_normal_corner_count", "source_face_corner_count", "missing_uv_primitives", "textured_primitives", "normals_reconstructed_for_preview")},
            "findings": findings,
            "recommendations": [
                "Inspeccionar la silueta en frontal, lateral, superior y perspectiva; las métricas no miden belleza/anatomía.",
                "Separar malla visual de colliders simples; verificar candidatos rojos con el motor de físicas destino.",
                "Validar UVs, texturas, shading, deformación y rendimiento en el motor donde se publicará el asset.",
            ],
            "scope": "Auditoría heurística de estructura/topología: componentes edge-connected, duplicados, winding, fronteras, Euler/genus cuando el supuesto topológico es válido, normales y cobertura UV. No certifica autointersecciones, anatomía, calidad artística, UV distortion, texturas, rigging ni física exacta.",
        }




    # NODO Studio: file-backed scene editing and guarded engine exchange.
    def studio_scene_create(self, project_id: Any, scene_id: Any, title: Any, dimension: Any = "3d", engine: Any = "generic") -> dict[str, Any]:
        try:
            return _studio.create_scene(self.root, project_id, scene_id, title, dimension, engine)
        except (ValueError, OSError) as exc:
            raise WorkbenchError(str(exc)) from exc

    def studio_scene_read(self, project_id: Any, scene_path: Any) -> dict[str, Any]:
        try:
            return _studio.read_scene(self.root, project_id, scene_path)
        except (ValueError, OSError) as exc:
            raise WorkbenchError(str(exc)) from exc

    def studio_scene_edit(self, project_id: Any, scene_path: Any, expected_version: Any, operations: Any) -> dict[str, Any]:
        try:
            return _studio.edit_scene(self.root, project_id, scene_path, expected_version, operations)
        except (ValueError, OSError) as exc:
            raise WorkbenchError(str(exc)) from exc

    def studio_scene_validate(self, project_id: Any, scene_path: Any) -> dict[str, Any]:
        try:
            return _studio.validate_scene(self.root, project_id, scene_path)
        except (ValueError, OSError) as exc:
            raise WorkbenchError(str(exc)) from exc


    def studio_asset_variant_generate(self, project_id: Any, asset_id: Any, source_path: Any, variant_type: Any = "material", variant_name: Any = "default", overrides: Any = None) -> dict[str, Any]:
        try:
            return _studio.create_asset_variant(self.root, project_id, asset_id, source_path, variant_type, variant_name, overrides)
        except (ValueError, OSError) as exc:
            raise WorkbenchError(str(exc)) from exc

    def studio_engine_scan(self, project_id: Any, engine: Any = "auto") -> dict[str, Any]:
        try:
            return _studio.scan_engine_project(self.root, project_id, engine)
        except (ValueError, OSError) as exc:
            raise WorkbenchError(str(exc)) from exc




    def studio_project_snapshot(self, project_id: Any, max_files: Any = 2000) -> dict[str, Any]:
        try:
            if isinstance(max_files, bool) or not isinstance(max_files, int) or not 1 <= max_files <= 5000:
                raise WorkbenchError("max_files must be between 1 and 5000.")
            return _studio.project_snapshot(self.root, project_id, max_files)
        except (ValueError, OSError) as exc:
            raise WorkbenchError(str(exc)) from exc


    # NODO Mod Studio + Story/Cinematic Lab. All outputs remain inside project root.
    def mod_workspace_create(self, project_id: Any, mod_id: Any, title: Any, target_profile: Any = "generic", mod_kind: Any = "complete", description: Any = "") -> dict[str, Any]:
        try:
            return _mod_studio.create_mod_workspace(self.root, project_id, mod_id, title, target_profile, mod_kind, description)
        except (ValueError, OSError) as exc:
            raise WorkbenchError(str(exc)) from exc

    def mod_bedrock_pack_build(self, project_id: Any, mod_id: Any, title: Any, pack_kind: Any = "addon", target_profile: Any = "minecraft_bedrock", feature_set: Any = None, asset_mappings: Any = None) -> dict[str, Any]:
        try:
            return _mod_studio.build_bedrock_pack(self.root, project_id, mod_id, title, pack_kind, target_profile, feature_set, asset_mappings)
        except (ValueError, OSError) as exc:
            raise WorkbenchError(str(exc)) from exc

    def mod_asset_stage(self, project_id: Any, mod_id: Any, assets: Any) -> dict[str, Any]:
        try:
            return _mod_studio.stage_mod_assets(self.root, project_id, mod_id, assets)
        except (ValueError, OSError) as exc:
            raise WorkbenchError(str(exc)) from exc

    def mod_package_build(self, project_id: Any, mod_id: Any, file_paths: Any = None, package_format: Any = "zip") -> dict[str, Any]:
        try:
            return _mod_studio.build_generic_mod_package(self.root, project_id, mod_id, file_paths, package_format)
        except (ValueError, OSError) as exc:
            raise WorkbenchError(str(exc)) from exc


    def storyboard_generate(self, project_id: Any, story_id: Any, title: Any, synopsis: Any, visual_mode: Any = "3d", visual_style: Any = "cinematic_realism", genre: Any = "adventure", duration_seconds: Any = 90, shot_count: Any = 8, generate_starter_assets: Any = True) -> dict[str, Any]:
        try:
            if not isinstance(generate_starter_assets, bool):
                raise WorkbenchError("generate_starter_assets must be boolean.")
            result = _mod_studio.generate_storyboard(self.root, project_id, story_id, title, synopsis, visual_mode, visual_style, genre, duration_seconds, shot_count)
            starter_assets: dict[str, Any] = {}
            safe_story = re.sub(r"[^A-Za-z0-9_-]", "_", str(story_id))[:34]
            self._project(project_id)
            if generate_starter_assets and visual_mode in {"2d", "hybrid"}:
                character_type = "wizard" if genre == "fantasy" else ("robot" if genre == "sci_fi" else "hero")
                sprite_id = f"{safe_story}_hero2d"
                sprite = self.generate_2d_sprite_sheet(project_id, sprite_id, character_type, 96, "pixel_art" if visual_style == "pixel_art" else "stylized", 1337, True)
                background_style = {"horror": "urban_night", "fantasy": "fantasy", "sci_fi": "sci_fi", "adventure": "forest", "action": "urban_night", "drama": "coastal", "mystery": "urban_night", "documentary": "coastal"}.get(genre, "forest")
                background = self.generate_2d_background(project_id, f"{safe_story}_bg2d", background_style, 1280, 720, 7331)
                starter_assets["2d"] = {"spritesheet": sprite["files"]["spritesheet"], "normal_map": sprite["files"].get("normal_map"), "animation_manifest": sprite["files"].get("manifest"), "background": background["svg"], "background_manifest": background["manifest"]}
            if generate_starter_assets and visual_mode in {"3d", "hybrid"}:
                archetype = {"horror": "fantasy_creature", "fantasy": "humanoid", "sci_fi": "robot", "adventure": "humanoid", "action": "humanoid", "drama": "humanoid", "mystery": "humanoid", "documentary": "product"}.get(genre, "humanoid")
                model = self.generate_3d_model(project_id, f"{safe_story}_hero3d", archetype, "semi_realistic", "idle", None, "balanced")
                biome = {"horror": "fantasy", "fantasy": "fantasy", "sci_fi": "sci_fi", "adventure": "forest", "action": "urban", "drama": "urban", "mystery": "urban", "documentary": "urban"}.get(genre, "forest")
                world = self.generate_3d_scene_blockout(project_id, f"{safe_story}_world3d", biome, 128, "low", 911)
                rig = self.generate_3d_rig_blueprint(project_id, f"{safe_story}_rig3d", "humanoid" if archetype in {"humanoid", "fantasy_creature"} else "mechanical", "standard")
                starter_assets["3d"] = {"hero_model": model["file"], "world_obj": world["files"]["obj"], "world_mtl": world["files"]["mtl"], "world_manifest": world["manifest"], "rig_blueprint": rig["file"], "model_quality_note": model.get("quality_note"), "world_limitations": world.get("limitations")}
            # Bind generated starter assets into each shot's editable NODO Studio scene.
            if starter_assets:
                for rel in result["scene_manifests"]:
                    scene_path = self._file(project_id, rel)
                    scene = json.loads(scene_path.read_text(encoding="utf-8"))
                    scene_dimension = scene.get("dimension", "3d")
                    scene_assets = starter_assets.get(scene_dimension, {})
                    hero_asset = scene_assets.get("hero_model") if scene_dimension == "3d" else scene_assets.get("spritesheet")
                    environment_asset = scene_assets.get("world_obj") if scene_dimension == "3d" else scene_assets.get("background")
                    for node in scene.get("nodes", []):
                        if node.get("id") == "hero" and hero_asset:
                            node["asset_ref"] = hero_asset
                            node["type"] = "mesh3d" if scene_dimension == "3d" else "sprite2d"
                        elif node.get("id") == "set" and environment_asset:
                            node["asset_ref"] = environment_asset
                            node["type"] = "mesh3d" if scene_dimension == "3d" else "node2d"
                        if node.get("id") == "hero":
                            node.setdefault("metadata", {})["generated_asset_binding"] = True
                    scene_path.write_text(json.dumps(scene, ensure_ascii=False, indent=2, allow_nan=False) + "\n", encoding="utf-8")
                    self.studio_scene_validate(project_id, rel)
            result["starter_assets"] = starter_assets
            result["starter_assets_generated"] = bool(starter_assets)
            result["asset_generation_scope"] = "procedural editable starters; not final art, photogrammetry, mocap or cinematic renders"
            return result
        except (ValueError, OSError, KeyError) as exc:
            raise WorkbenchError(str(exc)) from exc

    def story_visual_prompt_generate(self, project_id: Any, story_id: Any, shot_id: Any, output_aspect: Any = "16:9", engine: Any = "generic") -> dict[str, Any]:
        try:
            return _mod_studio.generate_story_visual_prompt(self.root, project_id, story_id, shot_id, output_aspect, engine)
        except (ValueError, OSError, KeyError) as exc:
            raise WorkbenchError(str(exc)) from exc

    def story_package_export(self, project_id: Any, story_id: Any, include_asset_paths: Any = None) -> dict[str, Any]:
        try:
            return _mod_studio.export_story_package(self.root, project_id, story_id, include_asset_paths)
        except (ValueError, OSError, KeyError) as exc:
            raise WorkbenchError(str(exc)) from exc

    def story_animation_plan(self, project_id: Any, story_id: Any, fps: Any = 24, engine: Any = "generic", animation_style: Any = "cinematic") -> dict[str, Any]:
        try:
            return _mod_studio.generate_story_animation_plan(self.root, project_id, story_id, fps, engine, animation_style)
        except (ValueError, OSError) as exc:
            raise WorkbenchError(str(exc)) from exc


    # NODO Production Studio: editable pipelines, safe staging and delivery manifests.
    def production_2d_animation_generate(self, project_id: Any, asset_id: Any, sprite_path: Any, frame_width: Any, frame_height: Any, animations: Any, engine: Any = "godot4", default_fps: Any = 12) -> dict[str, Any]:
        try:
            return _production_studio.generate_2d_animation_pipeline(self.root, project_id, asset_id, sprite_path, frame_width, frame_height, animations, engine, default_fps)
        except (ValueError, OSError, KeyError) as exc:
            raise WorkbenchError(str(exc)) from exc

    def production_3d_rig_export(self, project_id: Any, asset_id: Any, rig_blueprint_path: Any, targets: Any = None) -> dict[str, Any]:
        try:
            return _production_studio.generate_3d_rig_pipeline_export(self.root, project_id, asset_id, rig_blueprint_path, targets)
        except (ValueError, OSError, KeyError) as exc:
            raise WorkbenchError(str(exc)) from exc

    def production_lighting_plan(self, project_id: Any, asset_id: Any, environment: Any = "daylight", engine: Any = "godot4", quality: Any = "high") -> dict[str, Any]:
        try:
            return _production_studio.generate_scene_lighting_plan(self.root, project_id, asset_id, environment, engine, quality)
        except (ValueError, OSError, KeyError) as exc:
            raise WorkbenchError(str(exc)) from exc

    def production_material_suite(self, project_id: Any, suite_id: Any, material_types: Any, resolution: Any = 512, seed: Any = 1337) -> dict[str, Any]:
        try:
            return _production_studio.generate_material_suite(self.root, project_id, suite_id, material_types, resolution, seed)
        except (ValueError, OSError, KeyError) as exc:
            raise WorkbenchError(str(exc)) from exc

    def story_dialogue_graph_generate(self, project_id: Any, story_id: Any, root_node_id: Any, nodes: Any, language: Any = "es-AR") -> dict[str, Any]:
        try:
            return _production_studio.generate_story_dialogue_graph(self.root, project_id, story_id, root_node_id, nodes, language)
        except (ValueError, OSError, KeyError) as exc:
            raise WorkbenchError(str(exc)) from exc

    def cinematic_delivery_generate(self, project_id: Any, story_id: Any, engine: Any = "blender", resolution: Any = "1920x1080", fps: Any = 24, audio_sample_rate: Any = 48000) -> dict[str, Any]:
        try:
            return _production_studio.generate_cinematic_delivery_package(self.root, project_id, story_id, engine, resolution, fps, audio_sample_rate)
        except (ValueError, OSError, KeyError) as exc:
            raise WorkbenchError(str(exc)) from exc

    def mod_safe_install_stage(self, project_id: Any, archive_path: Any, target_profile: Any = "generic") -> dict[str, Any]:
        try:
            return _production_studio.safe_mod_install_stage(self.root, project_id, archive_path, target_profile)
        except (ValueError, OSError, KeyError) as exc:
            raise WorkbenchError(str(exc)) from exc


    def production_3d_blueprint(self, project_id: Any, blueprint_id: Any, brief: Any, engine: Any = "unreal5", platform: Any = "desktop", quality: Any = "high") -> dict[str, Any]:
        try:
            return _production_studio.generate_3d_production_blueprint(self.root, project_id, blueprint_id, brief, engine, platform, quality)
        except (ValueError, OSError, KeyError) as exc:
            raise WorkbenchError(str(exc)) from exc

    def production_2d_atlas_layout(self, project_id: Any, atlas_id: Any, items: Any, page_size: Any = 2048, padding: Any = 2) -> dict[str, Any]:
        try:
            return _production_studio.generate_2d_atlas_layout(self.root, project_id, atlas_id, items, page_size, padding)
        except (ValueError, OSError, KeyError) as exc:
            raise WorkbenchError(str(exc)) from exc

    def production_2d_sprite_audit(self, project_id: Any, sprite_path: Any, frame_width: Any, frame_height: Any, expected_frames: Any = None, target_max_dimension: Any = 4096, manifest_path: Any = None) -> dict[str, Any]:
        try:
            return _production_studio.audit_2d_sprite_sheet(self.root, project_id, sprite_path, frame_width, frame_height, expected_frames, target_max_dimension, manifest_path)
        except (ValueError, OSError, KeyError) as exc:
            raise WorkbenchError(str(exc)) from exc


    def production_3d_lod_manifest(self, project_id: Any, lod_id: Any, source_path: Any, target_platform: Any = "desktop", ratios: Any = None) -> dict[str, Any]:
        try:
            return _production_studio.generate_3d_lod_manifest(self.root, project_id, lod_id, source_path, target_platform, ratios)
        except (ValueError, OSError, KeyError) as exc:
            raise WorkbenchError(str(exc)) from exc


    def production_mod_release_manifest(self, project_id: Any, mod_id: Any, target_profile: Any = "generic") -> dict[str, Any]:
        try:
            return _production_studio.generate_mod_release_manifest(self.root, project_id, mod_id, target_profile)
        except (ValueError, OSError, KeyError) as exc:
            raise WorkbenchError(str(exc)) from exc



    def analyze_audio(self, project_id: Any, relative_path: Any) -> dict[str, Any]:
        path = self._file(project_id, relative_path)
        if path.stat().st_size > MAX_AUDIO_BYTES:
            raise WorkbenchError("Audio file exceeds the 32 MB analysis limit.")
        try:
            with wave.open(str(path), "rb") as wav:
                channels, width, rate, frames = wav.getnchannels(), wav.getsampwidth(), wav.getframerate(), wav.getnframes()
                if width not in {1, 2, 3, 4} or channels not in {1, 2} or rate < 8000 or rate > 192000 or frames > rate * 120:
                    raise WorkbenchError("Unsupported WAV characteristics; max duration is 120 seconds and 1-2 channels.")
                raw = wav.readframes(frames)
        except (wave.Error, EOFError) as exc:
            raise WorkbenchError("Audio analysis currently accepts valid PCM WAV files.") from exc
        sample_count = len(raw) // width
        if not sample_count:
            raise WorkbenchError("WAV has no samples.")
        peak = 0.0; squares = 0.0; clipped = 0
        if width == 1:
            vals = (byte - 128 for byte in raw)
            denominator = 128.0
        elif width == 2:
            vals = (v[0] for v in struct.iter_unpack("<h", raw[:sample_count*2]))
            denominator = 32768.0
        elif width == 3:
            def iter24():
                for i in range(0, sample_count*3, 3):
                    b = raw[i:i+3]
                    value = int.from_bytes(b, "little", signed=False)
                    yield value - (1 << 24) if value & (1 << 23) else value
            vals = iter24(); denominator = 8388608.0
        else:
            vals = (v[0] for v in struct.iter_unpack("<i", raw[:sample_count*4]))
            denominator = 2147483648.0
        for value in vals:
            normalized = value / denominator
            absolute = abs(normalized); peak = max(peak, absolute); squares += normalized * normalized
            if absolute >= .999:
                clipped += 1
        rms = math.sqrt(squares / sample_count)
        return {"project_id": self._project_id(project_id), "path": relative_path, "duration_seconds": round(frames/rate, 4), "sample_rate": rate, "channels": channels, "sample_width_bits": width*8, "peak": round(peak, 6), "rms": round(rms, 6), "clipped_samples": clipped, "clipping_ratio": round(clipped/sample_count, 6), "status": "clipping_detected" if clipped else "ok", "scope": "basic PCM metrics; not perceptual mixing/mastering certification"}
