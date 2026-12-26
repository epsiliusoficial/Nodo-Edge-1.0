"""Offline procedural 2D/3D game graphics helpers.

Produces deterministic, editable starter assets (PNG/SVG/OBJ/JSON) without a
browser, Chromium, Playwright, Blender, GPU or third-party image package. These
are authored procedural assets and production-pipeline aids, not AAA renders.
"""
from __future__ import annotations

import json
import math
import os
import random
import re
import struct
import zlib
from pathlib import Path
from collections import deque
from typing import Any


class GraphicsLabError(ValueError):
    pass


def _slug(value: Any, label: str = "asset_id") -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,47}", value):
        raise GraphicsLabError(f"{label} must use 1-48 letters, numbers, underscore or hyphen.")
    return value


def _png_chunk(kind: bytes, data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)


def write_png_rgb(path: Path, width: int, height: int, pixels: bytes | bytearray) -> None:
    if len(pixels) != width * height * 3:
        raise GraphicsLabError("RGB pixel buffer has an invalid length.")
    raw = b"".join(b"\0" + pixels[y * width * 3:(y + 1) * width * 3] for y in range(height))
    data = b"\x89PNG\r\n\x1a\n" + _png_chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)) + _png_chunk(b"IDAT", zlib.compress(raw, 7)) + _png_chunk(b"IEND", b"")
    path.write_bytes(data)


def write_png_gray16(path: Path, width: int, height: int, values: list[int]) -> None:
    if len(values) != width * height:
        raise GraphicsLabError("16-bit grayscale pixel buffer has an invalid length.")
    rows = []
    for y in range(height):
        row = values[y * width:(y + 1) * width]
        rows.append(b"\0" + b"".join(struct.pack(">H", max(0, min(65535, int(v)))) for v in row))
    raw = b"".join(rows)
    data = b"\x89PNG\r\n\x1a\n" + _png_chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 16, 0, 0, 0, 0)) + _png_chunk(b"IDAT", zlib.compress(raw, 7)) + _png_chunk(b"IEND", b"")
    path.write_bytes(data)


def _grid(seed: int, cols: int, rows: int, tileable: bool) -> list[list[float]]:
    rng = random.Random(seed)
    return [[rng.random() for _ in range(cols if tileable else cols + 1)] for _ in range(rows if tileable else rows + 1)]


def _smooth(t: float) -> float:
    return t * t * (3.0 - 2.0 * t)


def _value_noise(x: float, y: float, grid: list[list[float]], tileable: bool = False) -> float:
    rows, cols = len(grid), len(grid[0])
    if tileable:
        gx = x * cols
        gy = y * rows
        ix, iy = math.floor(gx), math.floor(gy)
        fx, fy = _smooth(gx - ix), _smooth(gy - iy)
        x0, x1 = ix % cols, (ix + 1) % cols
        y0, y1 = iy % rows, (iy + 1) % rows
    else:
        gx = max(0.0, min(1.0, x)) * (cols - 1)
        gy = max(0.0, min(1.0, y)) * (rows - 1)
        ix, iy = math.floor(gx), math.floor(gy)
        fx, fy = _smooth(gx - ix), _smooth(gy - iy)
        x0, x1 = min(ix, cols - 1), min(ix + 1, cols - 1)
        y0, y1 = min(iy, rows - 1), min(iy + 1, rows - 1)
    a = grid[y0][x0] * (1 - fx) + grid[y0][x1] * fx
    b = grid[y1][x0] * (1 - fx) + grid[y1][x1] * fx
    return a * (1 - fy) + b * fy


def _fbm(x: float, y: float, grids: list[list[list[float]]], weights: list[float], tileable: bool) -> float:
    total = weight_sum = 0.0
    for grid, weight in zip(grids, weights):
        total += _value_noise(x, y, grid, tileable) * weight
        weight_sum += weight
    return total / max(weight_sum, 1e-9)


MATERIALS: dict[str, dict[str, Any]] = {
    "asphalt": {"base": (63, 67, 70), "roughness": .92, "metallic": .02, "relief": .24, "pattern": "aggregate"},
    "concrete": {"base": (139, 137, 130), "roughness": .88, "metallic": .01, "relief": .20, "pattern": "stone"},
    "grass": {"base": (75, 116, 55), "roughness": .96, "metallic": 0, "relief": .34, "pattern": "organic"},
    "soil": {"base": (112, 77, 48), "roughness": .98, "metallic": 0, "relief": .42, "pattern": "organic"},
    "rock": {"base": (104, 108, 111), "roughness": .91, "metallic": .01, "relief": .55, "pattern": "ridged"},
    "sand": {"base": (194, 164, 111), "roughness": .95, "metallic": 0, "relief": .13, "pattern": "fine"},
    "snow": {"base": (220, 229, 236), "roughness": .72, "metallic": .02, "relief": .18, "pattern": "fine"},
    "wood": {"base": (133, 86, 51), "roughness": .68, "metallic": 0, "relief": .19, "pattern": "grain"},
    "metal": {"base": (112, 128, 142), "roughness": .34, "metallic": .88, "relief": .04, "pattern": "brushed"},
    "fabric": {"base": (92, 108, 126), "roughness": .94, "metallic": 0, "relief": .09, "pattern": "woven"},
    "brick": {"base": (151, 74, 55), "roughness": .86, "metallic": 0, "relief": .24, "pattern": "brick"},
}


def generate_material_pack(project: Path, asset_id: Any, material_type: Any, resolution: Any = 512, seed: Any = 1337) -> dict[str, Any]:
    safe_id = _slug(asset_id)
    if material_type not in MATERIALS:
        raise GraphicsLabError("Unsupported material_type. Choose: " + ", ".join(sorted(MATERIALS)))
    if isinstance(resolution, bool) or resolution not in {128, 256, 512, 1024}:
        raise GraphicsLabError("resolution must be 128, 256, 512 or 1024.")
    if isinstance(seed, bool) or not isinstance(seed, int) or not 0 <= seed <= 2**31 - 1:
        raise GraphicsLabError("seed must be an integer from 0 to 2147483647.")
    out = project / "assets" / "materials" / safe_id
    if out.exists():
        raise GraphicsLabError(f"Material folder already exists: assets/materials/{safe_id}; choose another asset_id.")
    out.mkdir(parents=True, exist_ok=False)
    cfg = MATERIALS[material_type]
    base = cfg["base"]
    n = resolution
    # Frequencies are integer grid counts, giving periodic seamless maps.
    grids = [_grid(seed + i * 7919, f, f, True) for i, f in enumerate((4, 8, 16, 32, 64))]
    weights = [1.0, .5, .25, .13, .07]
    height = [0.0] * (n * n)
    color = bytearray(n * n * 3)
    rough = bytearray(n * n * 3)
    ao = bytearray(n * n * 3)
    for y in range(n):
        v = y / n
        for x in range(n):
            u = x / n
            noise = _fbm(u, v, grids, weights, True)
            fine = _value_noise(u, v, grids[-1], True)
            if cfg["pattern"] == "grain":
                band = .5 + .5 * math.sin((v * 38 + (noise - .5) * 3.5) * math.tau)
                raw = .58 * noise + .42 * band
            elif cfg["pattern"] == "brushed":
                raw = .7 * _fbm(u, (v * .12) % 1, grids[:3], weights[:3], True) + .3 * fine
            elif cfg["pattern"] == "woven":
                weave = .5 + .5 * math.sin(u * n * math.pi / 3) * math.sin(v * n * math.pi / 3)
                raw = .72 * noise + .28 * weave
            elif cfg["pattern"] == "aggregate":
                raw = .68 * noise + .32 * (1.0 if fine > .68 else .25)
            elif cfg["pattern"] == "brick":
                row = int(v * 10)
                bx = (u + (0.05 if row % 2 else 0)) * 8
                mortar = (bx % 1 < .045) or ((v * 10) % 1 < .055)
                raw = .72 * noise + (.08 if mortar else .32)
            elif cfg["pattern"] == "ridged":
                raw = 1.0 - abs(noise * 2 - 1)
            else:
                raw = noise
            h = max(0.0, min(1.0, .5 + (raw - .5) * cfg["relief"] * 2.8))
            idx = y * n + x
            height[idx] = h
            variation = (raw - .5) * (0.32 if material_type in {"rock", "soil", "concrete"} else .22)
            grain = (fine - .5) * .09
            if material_type == "grass":
                tint = max(0.0, min(1.0, noise * .8 + fine * .2))
                rgb = (base[0] + tint * 20 + variation * 35, base[1] + tint * 36 + variation * 42, base[2] + tint * 11 + variation * 24)
            elif material_type == "snow":
                rgb = (base[0] + variation * 28, base[1] + variation * 24, base[2] + variation * 22)
            else:
                rgb = tuple(base[c] * (1 + variation + grain) for c in range(3))
            for c in range(3):
                color[idx * 3 + c] = max(0, min(255, int(rgb[c])))
                rr = cfg["roughness"] + (noise - .5) * .18
                rough[idx * 3 + c] = max(0, min(255, int(rr * 255)))
                ao_factor = .84 + max(-.12, min(.12, (h - .5) * .35))
                ao[idx * 3 + c] = max(0, min(255, int(ao_factor * 255)))
    # Tangent-space normal from wrapped central height differences.
    normal = bytearray(n * n * 3)
    height_bytes = [int(v * 65535) for v in height]
    for y in range(n):
        for x in range(n):
            i = y * n + x
            left, right = height[y * n + (x - 1) % n], height[y * n + (x + 1) % n]
            up, down = height[((y - 1) % n) * n + x], height[((y + 1) % n) * n + x]
            nx = (left - right) * cfg["relief"] * 3.0
            ny = (up - down) * cfg["relief"] * 3.0
            nz = 1.0
            length = math.sqrt(nx * nx + ny * ny + nz * nz)
            normal[i * 3] = int((nx / length * .5 + .5) * 255)
            normal[i * 3 + 1] = int((ny / length * .5 + .5) * 255)
            normal[i * 3 + 2] = int((nz / length * .5 + .5) * 255)
    maps = {
        "base_color": ("base_color.png", color),
        "normal": ("normal.png", normal),
        "roughness": ("roughness.png", rough),
        "ambient_occlusion": ("ao.png", ao),
    }
    for _key, (filename, data) in maps.items():
        write_png_rgb(out / filename, n, n, data)
    write_png_gray16(out / "height_16.png", n, n, height_bytes)
    manifest = {
        "schema": "nodo.graphics.material-pack.v1", "asset_id": safe_id, "material_type": material_type,
        "resolution": [n, n], "tileable": True, "seed": seed,
        "maps": {key: f"assets/materials/{safe_id}/{filename}" for key, (filename, _data) in maps.items()},
        "height": f"assets/materials/{safe_id}/height_16.png",
        "pbr": {"metallic": cfg["metallic"], "roughness_average": cfg["roughness"], "uv_tiling": [1, 1]},
        "engine_notes": ["Use sRGB for base_color only; keep normal/roughness/AO/height in linear data space.", "Use mipmaps and anisotropic filtering in the target engine.", "Validate normal-map Y convention in the target engine before final import."],
        "limitations": "Procedural tileable starter maps, not scanned or photogrammetric materials; inspect scale and lighting in the target engine.",
    }
    (out / "material.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return {"created": True, "asset_id": safe_id, "material_type": material_type, "resolution": n, "tileable": True,
            "files": {**{key: path for key, (path, _data) in maps.items()}, "height": "height_16.png", "manifest": "material.json"},
            "absolute_project_paths": {key: f"assets/materials/{safe_id}/{path}" for key, (path, _data) in maps.items()},
            "preview_base64": None, "scope": "Procedural PBR starter texture set; verify scale, color space and tangent convention in target engine."}


ATLAS_THEMES: dict[str, dict[str, tuple[int, int, int]]] = {
    "nature": {"grass": (69, 123, 57), "dirt": (119, 82, 53), "stone": (112, 119, 119), "water": (45, 112, 157), "sand": (202, 174, 116), "wood": (133, 89, 54)},
    "fantasy": {"grass": (74, 117, 66), "dirt": (101, 69, 53), "stone": (112, 107, 120), "water": (53, 108, 161), "sand": (177, 148, 102), "wood": (108, 67, 48)},
    "sci_fi": {"grass": (58, 111, 96), "dirt": (72, 78, 88), "stone": (83, 99, 119), "water": (31, 142, 168), "sand": (122, 133, 136), "wood": (90, 100, 112)},
    "urban": {"grass": (66, 97, 60), "dirt": (100, 83, 75), "stone": (104, 110, 116), "water": (48, 96, 135), "sand": (155, 143, 126), "wood": (109, 82, 63)},
    "pixel": {"grass": (67, 144, 61), "dirt": (153, 93, 54), "stone": (130, 137, 142), "water": (41, 110, 190), "sand": (229, 193, 111), "wood": (140, 89, 45)},
}
ATLAS_TILES = ["grass", "grass_edge", "dirt", "stone", "stone_cracked", "water", "water_deep", "sand", "sand_edge", "wood", "wood_planks", "brick", "metal", "snow", "ice", "lava", "leaves", "bush", "tree_trunk", "roof", "wall", "floor", "platform", "ladder", "glass", "crystal", "moss", "mud", "path", "cliff", "shallow_water", "decoration"]


def generate_2d_atlas(project: Path, asset_id: Any, theme: Any = "nature", tile_size: Any = 32, seed: Any = 1337) -> dict[str, Any]:
    safe_id = _slug(asset_id)
    if theme not in ATLAS_THEMES:
        raise GraphicsLabError("theme must be one of: " + ", ".join(sorted(ATLAS_THEMES)))
    if isinstance(tile_size, bool) or tile_size not in {16, 24, 32, 48, 64}:
        raise GraphicsLabError("tile_size must be 16, 24, 32, 48 or 64.")
    if isinstance(seed, bool) or not isinstance(seed, int) or not 0 <= seed <= 2**31 - 1:
        raise GraphicsLabError("seed must be an integer from 0 to 2147483647.")
    out = project / "assets" / "2d" / safe_id
    if out.exists():
        raise GraphicsLabError(f"Atlas folder already exists: assets/2d/{safe_id}; choose another asset_id.")
    out.mkdir(parents=True, exist_ok=False)
    palette = ATLAS_THEMES[theme]
    columns, rows = 8, 4
    size = tile_size
    width, height = columns * size, rows * size
    pixels = bytearray(width * height * 3)
    random.Random(seed)
    for idx, tile in enumerate(ATLAS_TILES):
        tx, ty = (idx % columns) * size, (idx // columns) * size
        base_key = "grass" if tile in {"grass", "grass_edge", "leaves", "bush", "moss"} else "dirt" if tile in {"dirt", "mud", "path"} else "water" if "water" in tile or tile == "ice" else "sand" if "sand" in tile else "wood" if "wood" in tile or tile in {"tree_trunk", "ladder"} else "stone"
        if tile in {"metal", "glass", "crystal"}:
            base = (90, 120, 145) if tile == "metal" else (99, 174, 193)
        elif tile == "lava":
            base = (207, 82, 30)
        elif tile == "snow":
            base = (213, 228, 237)
        elif tile == "roof":
            base = (134, 65, 56)
        elif tile == "brick":
            base = (155, 78, 58)
        elif tile in {"platform", "floor", "wall", "cliff"}:
            base = palette["stone"]
        else:
            base = palette[base_key]
        tile_seed = seed + idx * 97
        grid = _grid(tile_seed, 5, 5, True)
        for py in range(size):
            for px in range(size):
                u, v = px / size, py / size
                n = _value_noise(u, v, grid, True)
                shade = (n - .5) * (40 if theme == "pixel" else 34)
                edge = 0
                if tile.endswith("_edge") and py < size * .25:
                    edge = -28
                if tile == "brick" and ((py % max(4, size // 4)) < 2 or ((px + (size // 2 if (py // max(4, size // 4)) % 2 else 0)) % max(4, size // 2)) < 2):
                    edge = -35
                if tile == "water" or tile == "water_deep" or tile == "shallow_water":
                    shade += 12 * math.sin((px / size * 2 + py / size) * math.tau)
                if tile == "lava":
                    shade += 28 * math.sin((px / size * 3 - py / size * 2) * math.tau)
                if tile == "ice" or tile == "glass":
                    shade += 18 * math.sin((px + py) / max(1, size) * math.pi * 4)
                color = [max(0, min(255, int(channel + shade + edge))) for channel in base]
                off = ((ty + py) * width + tx + px) * 3
                pixels[off:off + 3] = bytes(color)
        # Add a very restrained tile highlight/edge for readability at game scale.
        if tile in {"stone", "stone_cracked", "platform", "wall", "metal", "roof"}:
            for px in range(1, size - 1):
                off = ((ty + 1) * width + tx + px) * 3
                pixels[off:off + 3] = bytes(min(255, c + 13) for c in pixels[off:off + 3])
    write_png_rgb(out / "tileset.png", width, height, pixels)
    tiles = []
    for idx, name in enumerate(ATLAS_TILES):
        tiles.append({"id": idx, "name": name, "x": (idx % columns) * size, "y": (idx // columns) * size, "width": size, "height": size, "collision": "solid" if name in {"stone", "stone_cracked", "brick", "wall", "platform", "cliff", "tree_trunk"} else "none"})
    manifest = {"schema": "nodo.graphics.2d-atlas.v1", "asset_id": safe_id, "theme": theme, "seed": seed, "tile_size": size, "atlas_size": [width, height], "columns": columns, "rows": rows, "texture": f"assets/2d/{safe_id}/tileset.png", "tiles": tiles, "limitations": "Procedural starter tileset; refine silhouettes, animation, palette and authored art for a shipped game."}
    (out / "atlas.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return {"created": True, "asset_id": safe_id, "theme": theme, "texture": f"assets/2d/{safe_id}/tileset.png", "manifest": f"assets/2d/{safe_id}/atlas.json", "atlas_size": [width, height], "tile_count": len(tiles), "tile_size": size, "tiles": tiles, "format": "PNG + JSON atlas", "scope": "Procedural pixel/starter tiles; art direction and engine integration still require validation."}


def generate_2d_background(project: Path, asset_id: Any, style: Any = "coastal", width: Any = 1920, height: Any = 1080, seed: Any = 1337) -> dict[str, Any]:
    safe_id = _slug(asset_id)
    styles = {"coastal", "urban_night", "forest", "desert", "fantasy", "sci_fi"}
    if style not in styles:
        raise GraphicsLabError("style must be one of: " + ", ".join(sorted(styles)))
    if isinstance(width, bool) or not isinstance(width, int) or not 640 <= width <= 4096 or isinstance(height, bool) or not isinstance(height, int) or not 360 <= height <= 2304:
        raise GraphicsLabError("width must be 640-4096 and height 360-2304.")
    if isinstance(seed, bool) or not isinstance(seed, int) or not 0 <= seed <= 2**31 - 1:
        raise GraphicsLabError("seed must be an integer from 0 to 2147483647.")
    out = project / "assets" / "2d" / safe_id
    if out.exists():
        raise GraphicsLabError(f"Background folder already exists: assets/2d/{safe_id}; choose another asset_id.")
    out.mkdir(parents=True, exist_ok=False)
    rng = random.Random(seed)
    palettes = {
        "coastal": ("#76b8d6", "#d9eddf", "#3d7c75", "#24545a", "#d0b27b"),
        "urban_night": ("#101b36", "#35476d", "#27344f", "#151e32", "#f1b95c"),
        "forest": ("#8db9a1", "#c8d6ad", "#55795b", "#294b3b", "#b1a078"),
        "desert": ("#e8b982", "#f3d7a7", "#bf8c59", "#7e5841", "#f4dcaa"),
        "fantasy": ("#373b70", "#a58bba", "#565c88", "#252c55", "#e7c77c"),
        "sci_fi": ("#101f40", "#3d7198", "#246177", "#102e48", "#65e4de"),
    }
    sky, haze, far, mid, accent = palettes[style]
    # SVG uses semantic groups so engines/artists can split layers into parallax planes.
    hills_far = []
    hills_mid = []
    for layer, color, base_y, amp, destination in (("far", far, .55, .12, hills_far), ("mid", mid, .72, .10, hills_mid)):
        pts = []
        steps = 16
        for i in range(steps + 1):
            x = i / steps * width
            y = (base_y + rng.uniform(-amp, amp)) * height
            pts.append(f"{x:.1f},{y:.1f}")
        destination.append(f'<path d="M 0 {height} L ' + " L ".join(pts) + f' L {width} {height} Z" fill="{color}"/>')
    clouds = []
    for _ in range(12):
        cx, cy = rng.uniform(0, width), rng.uniform(.08, .4) * height
        rx, ry = rng.uniform(25, 85), rng.uniform(8, 22)
        clouds.append(f'<ellipse cx="{cx:.1f}" cy="{cy:.1f}" rx="{rx:.1f}" ry="{ry:.1f}" fill="{haze}" opacity=".22"/>')
    stars = []
    if style in {"urban_night", "fantasy", "sci_fi"}:
        for _ in range(100):
            x, y, rad = rng.uniform(0, width), rng.uniform(0, height * .52), rng.uniform(.5, 2.2)
            stars.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="{rad:.1f}" fill="{accent}" opacity="{rng.uniform(.3,.9):.2f}"/>')
    structures = []
    if style == "urban_night":
        for _ in range(32):
            x = rng.uniform(0, width); bw = rng.uniform(24, 100); bh = rng.uniform(.12, .44) * height
            structures.append(f'<rect x="{x:.1f}" y="{height-bh:.1f}" width="{bw:.1f}" height="{bh:.1f}" fill="{far}"/><path d="M{x+8:.1f} {height-bh+12:.1f} v{bh-18:.1f}" stroke="{accent}" stroke-width="2" opacity=".65"/>')
    elif style in {"forest", "coastal", "fantasy"}:
        tree_color = mid
        for i in range(26):
            x = i * width / 25 + rng.uniform(-width / 60, width / 60)
            y = height * rng.uniform(.66, .88); h = rng.uniform(.10, .25) * height
            structures.append(f'<path d="M{x:.1f} {y:.1f} l{-h*.34:.1f} {h*.44:.1f} h{h*.68:.1f} Z" fill="{tree_color}"/>')
    accent_shape = f'<circle cx="{width*.78:.1f}" cy="{height*.2:.1f}" r="{min(width,height)*.07:.1f}" fill="{accent}" opacity=".9"/>'
    svg = f'''<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">
<title>{style.replace('_',' ').title()} parallax background</title>
<defs><linearGradient id="sky" x2="0" y2="1"><stop stop-color="{sky}"/><stop offset="1" stop-color="{haze}"/></linearGradient></defs>
<g id="layer-sky"><rect width="100%" height="100%" fill="url(#sky)"/>{''.join(stars)}{accent_shape}{''.join(clouds)}</g>
<g id="layer-far" data-parallax="0.25">{''.join(hills_far)}</g>
<g id="layer-mid" data-parallax="0.55">{''.join(hills_mid)}{''.join(structures)}</g>
<g id="layer-near" data-parallax="0.9"><path d="M0 {height*.9:.1f} Q{width*.25:.1f} {height*.83:.1f} {width*.5:.1f} {height*.91:.1f} T{width} {height*.89:.1f} V{height} H0Z" fill="{mid}"/></g>
</svg>'''
    (out / "background.svg").write_text(svg, encoding="utf-8")
    manifest = {"schema": "nodo.graphics.parallax-background.v1", "asset_id": safe_id, "style": style, "dimensions": [width, height], "layers": [{"id": "layer-sky", "parallax": 0.0}, {"id": "layer-far", "parallax": .25}, {"id": "layer-mid", "parallax": .55}, {"id": "layer-near", "parallax": .9}], "svg": f"assets/2d/{safe_id}/background.svg", "seed": seed, "limitation": "Layered procedural vector backdrop; not a painted or photorealistic environment."}
    (out / "background.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return {"created": True, "asset_id": safe_id, "style": style, "svg": f"assets/2d/{safe_id}/background.svg", "manifest": f"assets/2d/{safe_id}/background.json", "dimensions": [width, height], "layers": manifest["layers"], "scope": "Editable layered SVG background with parallax groups."}


def generate_terrain(project: Path, asset_id: Any, terrain_type: Any = "mountains", resolution: Any = 129, world_size: Any = 512, seed: Any = 1337) -> dict[str, Any]:
    safe_id = _slug(asset_id)
    terrain_types = {"mountains", "hills", "plains", "desert", "island", "snow"}
    if terrain_type not in terrain_types:
        raise GraphicsLabError("terrain_type must be one of: " + ", ".join(sorted(terrain_types)))
    if isinstance(resolution, bool) or resolution not in {33, 65, 129, 257}:
        raise GraphicsLabError("resolution must be 33, 65, 129 or 257.")
    if isinstance(world_size, bool) or not isinstance(world_size, (int, float)) or not 32 <= world_size <= 8192:
        raise GraphicsLabError("world_size must be between 32 and 8192.")
    if isinstance(seed, bool) or not isinstance(seed, int) or not 0 <= seed <= 2**31 - 1:
        raise GraphicsLabError("seed must be an integer from 0 to 2147483647.")
    out = project / "assets" / "terrain" / safe_id
    if out.exists():
        raise GraphicsLabError(f"Terrain folder already exists: assets/terrain/{safe_id}; choose another asset_id.")
    out.mkdir(parents=True, exist_ok=False)
    n = resolution
    grids = [_grid(seed + i * 1009, f, f, False) for i, f in enumerate((3, 6, 12, 24, 48))]
    weights = [1.0, .52, .25, .12, .06]
    heights: list[float] = []
    for y in range(n):
        v = y / (n - 1)
        for x in range(n):
            u = x / (n - 1)
            noise = _fbm(u, v, grids, weights, False)
            ridge = 1 - abs(noise * 2 - 1)
            nx, ny = u * 2 - 1, v * 2 - 1
            radial = max(0.0, 1.0 - math.sqrt(nx * nx + ny * ny))
            if terrain_type == "mountains": h = .12 + .72 * (ridge ** 1.35) * (.45 + noise * .55)
            elif terrain_type == "hills": h = .16 + .38 * noise + .12 * math.sin(u * math.tau * 2) * math.cos(v * math.tau)
            elif terrain_type == "plains": h = .18 + .16 * noise + .025 * math.sin(u * math.tau * 3) * math.sin(v * math.tau * 2)
            elif terrain_type == "desert": h = .20 + .20 * noise + .16 * (0.5 + .5 * math.sin((u * 5 + v * 1.7) * math.tau + noise * 2))
            elif terrain_type == "island": h = .035 + .78 * (radial ** 1.45) * (.55 + .45 * noise)
            else: h = .16 + .64 * (ridge ** 1.1) * (.35 + .65 * noise)
            heights.append(max(0.0, min(1.0, h)))
    h16 = [int(h * 65535) for h in heights]
    write_png_gray16(out / "heightmap_16.png", n, n, h16)
    # Build an engine-neutral OBJ heightfield with UVs and analytic vertex normals.
    world = float(world_size)
    vertical = world * .18
    obj_lines = [f"# NODO procedural {terrain_type} terrain", "o " + safe_id]
    for y in range(n):
        for x in range(n):
            h = heights[y * n + x]
            obj_lines.append(f"v {((x/(n-1))-.5)*world:.5f} {h*vertical:.5f} {((y/(n-1))-.5)*world:.5f}")
    for y in range(n):
        for x in range(n): obj_lines.append(f"vt {x/(n-1):.6f} {1-y/(n-1):.6f}")
    for y in range(n):
        for x in range(n):
            left, right = heights[y*n+max(0,x-1)], heights[y*n+min(n-1,x+1)]
            up, down = heights[max(0,y-1)*n+x], heights[min(n-1,y+1)*n+x]
            nx, ny, nz = -(right-left)*vertical, 2*world/(n-1), -(down-up)*vertical
            length = math.sqrt(nx*nx+ny*ny+nz*nz) or 1
            obj_lines.append(f"vn {nx/length:.6f} {ny/length:.6f} {nz/length:.6f}")
    for y in range(n-1):
        for x in range(n-1):
            a = y*n+x+1; b=a+1; c=(y+1)*n+x+1; d=c+1
            obj_lines.append(f"f {a}/{a}/{a} {c}/{c}/{c} {b}/{b}/{b}")
            obj_lines.append(f"f {b}/{b}/{b} {c}/{c}/{c} {d}/{d}/{d}")
    (out / "terrain.obj").write_text("\n".join(obj_lines) + "\n", encoding="utf-8")
    # A low-cost color elevation map helps artists inspect terrain strata.
    color = bytearray(n*n*3)
    for i, h in enumerate(heights):
        if h < .28: rgb = (38, 91, 119) if terrain_type == "island" else (103, 128, 81)
        elif h < .48: rgb = (103, 145, 82) if terrain_type not in {"desert", "snow"} else ((190, 158, 105) if terrain_type == "desert" else (186, 207, 221))
        elif h < .72: rgb = (125, 126, 106) if terrain_type in {"mountains", "hills"} else (157, 133, 93)
        else: rgb = (218, 222, 225) if terrain_type == "snow" or terrain_type == "mountains" else (188, 164, 122)
        color[i*3:i*3+3] = bytes(rgb)
    write_png_rgb(out / "elevation_color.png", n, n, color)
    manifest = {"schema": "nodo.graphics.terrain.v1", "asset_id": safe_id, "terrain_type": terrain_type, "grid_resolution": n, "world_size": world, "vertical_scale": vertical, "seed": seed, "mesh": f"assets/terrain/{safe_id}/terrain.obj", "heightmap": f"assets/terrain/{safe_id}/heightmap_16.png", "elevation_preview": f"assets/terrain/{safe_id}/elevation_color.png", "vertex_count": n*n, "triangle_count": (n-1)*(n-1)*2, "engine_notes": ["Use heightmap_16.png for terrain import when supported; it preserves 16-bit height data.", "Use terrain.obj as an engine-neutral mesh prototype.", "Generate collision/navmesh in the target engine and use distance-based terrain chunks for large worlds."], "limitations": "Procedural heightfield prototype; not erosion simulation, scanned terrain or an optimized open-world terrain streaming system."}
    (out / "terrain.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return {"created": True, "asset_id": safe_id, "terrain_type": terrain_type, "files": {"mesh": manifest["mesh"], "heightmap": manifest["heightmap"], "elevation_preview": manifest["elevation_preview"], "manifest": f"assets/terrain/{safe_id}/terrain.json"}, "vertex_count": n*n, "triangle_count": manifest["triangle_count"], "world_size": world, "height_range": [min(heights), max(heights)], "scope": manifest["limitations"]}


GRAPHICS_PROFILES: dict[str, dict[str, Any]] = {
    "low": {"visible_triangles": 250000, "texture_memory_mb": 768, "shadow_map": 1024, "shadow_cascades": 1, "target_fps": 60, "lod": "aggressive", "effects": ["bloom_low", "fog_distance"], "anti_aliasing": "FXAA or engine equivalent"},
    "medium": {"visible_triangles": 650000, "texture_memory_mb": 1536, "shadow_map": 2048, "shadow_cascades": 2, "target_fps": 60, "lod": "balanced", "effects": ["bloom", "ambient_occlusion_low", "fog"], "anti_aliasing": "TAA/FXAA"},
    "high": {"visible_triangles": 1500000, "texture_memory_mb": 4096, "shadow_map": 4096, "shadow_cascades": 3, "target_fps": 60, "lod": "balanced", "effects": ["bloom", "ssao", "ssr", "volumetric_fog_optional"], "anti_aliasing": "TAA or temporal upscaling"},
    "ultra": {"visible_triangles": 3000000, "texture_memory_mb": 8192, "shadow_map": 4096, "shadow_cascades": 4, "target_fps": 60, "lod": "high_detail_with_streaming", "effects": ["bloom", "ssao", "ssr", "volumetrics", "depth_of_field_optional"], "anti_aliasing": "TAA + vendor upscaler when available"},
    "cinematic": {"visible_triangles": 5000000, "texture_memory_mb": 12288, "shadow_map": 8192, "shadow_cascades": 4, "target_fps": 30, "lod": "cinematic_with_streaming", "effects": ["bloom", "ssao", "ssr", "volumetrics", "ray_tracing_if_supported", "depth_of_field"], "anti_aliasing": "Temporal AA + supported upscaler"},
}


def generate_graphics_profile(project: Path, asset_id: Any, engine: Any = "godot4", quality: Any = "high", platform: Any = "desktop") -> dict[str, Any]:
    safe_id = _slug(asset_id)
    engines = {"godot4", "unity_urp", "unreal5", "threejs", "generic"}
    if engine not in engines: raise GraphicsLabError("engine must be godot4, unity_urp, unreal5, threejs or generic.")
    if quality not in GRAPHICS_PROFILES: raise GraphicsLabError("quality must be low, medium, high, ultra or cinematic.")
    if platform not in {"desktop", "mobile", "console"}: raise GraphicsLabError("platform must be desktop, mobile or console.")
    out = project / "docs" / "graphics" / safe_id
    if out.exists(): raise GraphicsLabError(f"Graphics profile folder already exists: docs/graphics/{safe_id}; choose another asset_id.")
    out.mkdir(parents=True, exist_ok=False)
    p = dict(GRAPHICS_PROFILES[quality])
    if platform == "mobile":
        p["visible_triangles"] = min(p["visible_triangles"], 450000)
        p["texture_memory_mb"] = min(p["texture_memory_mb"], 1024)
        p["shadow_map"] = min(p["shadow_map"], 2048)
        p["shadow_cascades"] = min(p["shadow_cascades"], 1)
        p["effects"] = [x for x in p["effects"] if x not in {"ssr", "volumetrics", "ray_tracing_if_supported", "depth_of_field"}]
    config = {"schema": "nodo.graphics-profile.v1", "engine": engine, "quality": quality, "platform": platform, "budget": p,
        "pipeline": {"texture_compression": "BC/ASTC/ETC2 according to target hardware", "texture_streaming": True, "mipmaps": True, "anisotropy": 8 if quality in {"high", "ultra", "cinematic"} else 4, "occlusion_culling": True, "frustum_culling": True, "gpu_instancing": True, "static_batching": True, "dynamic_resolution": quality in {"ultra", "cinematic"}, "world_partitioning": platform != "mobile", "shadow_distance": "scale by scene bounds; avoid full-world shadows"},
        "pipeline_notes": ["These are starting budgets, not hardware guarantees or engine defaults.", "Profile on the slowest supported target; track GPU frame time, CPU frame time, VRAM, draw calls and shader compile stutter.", "Use LODs, impostors, occlusion culling, texture streaming and instancing before increasing visible asset density.", "Avoid unbounded dynamic lights and shadow-casting lights; bake static lighting where the target engine/workflow supports it.", "Use a consistent exposure, color-management and tone-mapping pipeline across the project."],
        "reality_check": "A high/ultra/cinematic profile cannot create AAA graphics by itself. GTA-scale fidelity also requires professionally authored assets, advanced materials, animation, lighting, performance engineering, large teams and extensive target hardware validation."}
    (out / "graphics_profile.json").write_text(json.dumps(config, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    md = [f"# Graphics profile: {safe_id}", "", f"- Engine: `{engine}`", f"- Quality: `{quality}`", f"- Platform: `{platform}`", "", "## Working budgets", "", f"- Visible triangle target: {p['visible_triangles']:,}", f"- Texture memory target: {p['texture_memory_mb']} MiB", f"- Shadow map: {p['shadow_map']}", f"- Cascades: {p['shadow_cascades']}", f"- Target FPS: {p['target_fps']}", f"- LOD: {p['lod']}", "", "## Pipeline", ""]
    md.extend(f"- {key.replace('_',' ')}: {value}" for key, value in config["pipeline"].items())
    md += ["", "## Quality requirements", ""] + [f"- {note}" for note in config["pipeline_notes"]] + ["", "## Scope", config["reality_check"], ""]
    (out / "GRAPHICS_PROFILE.md").write_text("\n".join(md), encoding="utf-8")
    return {"created": True, "profile": config, "files": {"json": f"docs/graphics/{safe_id}/graphics_profile.json", "markdown": f"docs/graphics/{safe_id}/GRAPHICS_PROFILE.md"}}


def audit_graphics_assets(project: Path) -> dict[str, Any]:
    allowed = {".png", ".jpg", ".jpeg", ".webp", ".tga", ".bmp", ".glb", ".gltf", ".obj", ".svg", ".ktx", ".dds"}
    files = []
    total_bytes = 0
    findings = []
    for path in sorted(project.rglob("*")):
        if not path.is_file() or path.is_symlink() or any(part in {".git", "node_modules", ".venv", "__pycache__", ".nodo"} for part in path.parts):
            continue
        if path.suffix.lower() not in allowed:
            continue
        size = path.stat().st_size
        total_bytes += size
        rel = path.relative_to(project).as_posix()
        item: dict[str, Any] = {"path": rel, "format": path.suffix.lower().lstrip("."), "bytes": size}
        if path.suffix.lower() == ".png":
            try:
                header = path.read_bytes()[:26]
                if len(header) == 26 and header[:8] == b"\x89PNG\r\n\x1a\n":
                    w, h, depth, color = struct.unpack(">IIBB", header[16:26])
                    item.update({"width": w, "height": h, "bit_depth": depth, "color_type": color})
                    if w > 4096 or h > 4096: findings.append({"severity": "warning", "code": "oversized_texture_dimensions", "path": rel, "recommendation": "Use tiled/streamed textures and platform-specific mip/compression settings."})
                    if size > 16 * 1024 * 1024: findings.append({"severity": "warning", "code": "large_texture_file", "path": rel, "recommendation": "Compress/transcode to a GPU texture format and generate mipmaps."})
            except OSError:
                pass
        elif path.suffix.lower() in {".glb", ".gltf", ".obj"}:
            if size > 64 * 1024 * 1024: findings.append({"severity": "warning", "code": "large_mesh_asset", "path": rel, "recommendation": "Review LODs, mesh partitioning, compression and streaming."})
            if "/lod" not in rel.casefold() and "_lod" not in path.stem.casefold():
                item["lod_hint"] = "No LOD naming detected; verify if this asset needs distance levels."
        files.append(item)
    if not files:
        findings.append({"severity": "info", "code": "no_graphics_assets", "recommendation": "Generate a starter atlas, material pack or terrain with NODO Game Graphics Lab."})
    formats = {}
    for item in files: formats[item["format"]] = formats.get(item["format"], 0) + 1
    texture_bytes = sum(item["bytes"] for item in files if item["format"] in {"png", "jpg", "jpeg", "webp", "tga", "bmp", "ktx", "dds"})
    mesh_bytes = sum(item["bytes"] for item in files if item["format"] in {"glb", "gltf", "obj"})
    return {"schema": "nodo.graphics.asset-audit.v1", "status": "needs_attention" if any(f["severity"] in {"critical", "high"} for f in findings) else ("passed_with_warnings" if findings else "passed"),
            "asset_count": len(files), "total_bytes": total_bytes, "texture_bytes": texture_bytes, "mesh_bytes": mesh_bytes, "formats": formats, "assets": files[:500], "findings": findings,
            "budgets": {"texture_memory_mb_runtime_estimate": round(texture_bytes / (1024 * 1024), 2), "warning": "On-disk compressed bytes are not runtime VRAM usage; estimate GPU memory from dimensions, mipmaps, formats and residency in the target engine."},
            "recommended_pipeline": ["Create multiple texture resolutions and platform compression variants.", "Generate LODs and impostors for large scenes and hero/background separation.", "Use authored collision proxies rather than rendering meshes as physics colliders.", "Validate light/shadow cost and shader compilation in the target engine.", "Profile draw calls, overdraw, memory, CPU/GPU frame times on actual target hardware."],
            "scope": "Static asset inventory and file-size heuristic. Does not render, decode every image, evaluate art quality or estimate exact GPU residency."}

SHADER_RECIPES: dict[str, str] = {
    "stylized_water": '''shader_type spatial;
render_mode blend_mix, depth_draw_opaque, cull_back;
uniform vec4 water_color : source_color = vec4(0.08, 0.38, 0.58, 0.88);
uniform float wave_strength : hint_range(0.0, 0.25) = 0.035;
uniform float wave_speed : hint_range(0.0, 4.0) = 0.8;
uniform float wave_scale : hint_range(0.1, 12.0) = 2.0;
void vertex() {
    float w = sin((VERTEX.x + TIME * wave_speed) * wave_scale) * cos((VERTEX.z - TIME * wave_speed * 0.7) * wave_scale);
    VERTEX.y += w * wave_strength;
}
void fragment() {
    float bands = 0.5 + 0.5 * sin((UV.x + UV.y * 0.4 + TIME * 0.04) * 32.0);
    ALBEDO = water_color.rgb * mix(0.78, 1.12, bands);
    ROUGHNESS = 0.18;
    METALLIC = 0.05;
    ALPHA = water_color.a;
}
''',
    "foliage_wind": '''shader_type spatial;
render_mode cull_disabled;
uniform vec4 leaf_color : source_color = vec4(0.18, 0.42, 0.17, 1.0);
uniform float wind_strength : hint_range(0.0, 0.5) = 0.08;
uniform float wind_speed : hint_range(0.0, 6.0) = 1.2;
void vertex() {
    float weight = clamp(UV.y, 0.0, 1.0);
    float sway = sin(TIME * wind_speed + VERTEX.x * 1.7 + VERTEX.z * 0.8) * wind_strength * weight;
    VERTEX.x += sway;
    VERTEX.z += sway * 0.35;
}
void fragment() {
    ALBEDO = leaf_color.rgb * (0.88 + UV.y * 0.18);
    ROUGHNESS = 0.86;
}
''',
    "toon_lighting": '''shader_type spatial;
render_mode cull_back;
uniform vec4 base_color : source_color = vec4(0.72, 0.28, 0.18, 1.0);
uniform int bands : hint_range(2, 6) = 3;
uniform float rim_strength : hint_range(0.0, 1.0) = 0.22;
void fragment() { ALBEDO = base_color.rgb; ROUGHNESS = 0.72; }
void light() {
    float steps = float(max(2, bands));
    float diffuse = max(dot(NORMAL, LIGHT), 0.0);
    float quantized = floor(diffuse * steps) / (steps - 1.0);
    DIFFUSE_LIGHT += ALBEDO * LIGHT_COLOR * quantized * ATTENUATION;
    float rim = pow(1.0 - max(dot(NORMAL, VIEW), 0.0), 3.0) * rim_strength;
    SPECULAR_LIGHT += LIGHT_COLOR * rim * ATTENUATION;
}
''',
    "hologram": '''shader_type spatial;
render_mode blend_add, depth_draw_never, cull_disabled, unshaded;
uniform vec4 hologram_color : source_color = vec4(0.1, 0.85, 1.0, 0.72);
uniform float scanline_scale : hint_range(1.0, 240.0) = 90.0;
uniform float pulse_speed : hint_range(0.0, 8.0) = 1.8;
void fragment() {
    float scan = 0.72 + 0.28 * sin(UV.y * scanline_scale + TIME * pulse_speed);
    float fresnel = pow(1.0 - max(dot(NORMAL, VIEW), 0.0), 1.8);
    ALBEDO = hologram_color.rgb * scan;
    EMISSION = hologram_color.rgb * (0.25 + fresnel);
    ALPHA = hologram_color.a * scan;
}
''',
    "emissive_neon": '''shader_type spatial;
render_mode unshaded;
uniform vec4 neon_color : source_color = vec4(0.12, 0.82, 1.0, 1.0);
uniform float pulse_speed : hint_range(0.0, 8.0) = 1.4;
uniform float intensity : hint_range(0.0, 12.0) = 2.5;
void fragment() {
    float pulse = 0.88 + 0.12 * sin(TIME * pulse_speed);
    ALBEDO = neon_color.rgb;
    EMISSION = neon_color.rgb * intensity * pulse;
}
''',
}


def generate_shader_recipe(project: Path, asset_id: Any, recipe: Any, engine: Any = "godot4") -> dict[str, Any]:
    safe_id = _slug(asset_id)
    if engine != "godot4":
        raise GraphicsLabError("This shader recipe generator currently targets Godot 4 spatial shaders.")
    if recipe not in SHADER_RECIPES:
        raise GraphicsLabError("recipe must be one of: " + ", ".join(sorted(SHADER_RECIPES)))
    out = project / "assets" / "shaders"
    out.mkdir(parents=True, exist_ok=True)
    target = out / f"{safe_id}.gdshader"
    if target.exists():
        raise GraphicsLabError(f"Shader already exists: assets/shaders/{safe_id}.gdshader; choose another asset_id.")
    target.write_text(SHADER_RECIPES[recipe], encoding="utf-8")
    return {"created": True, "engine": engine, "recipe": recipe, "file": target.relative_to(project).as_posix(), "language": "Godot Shader Language", "limitations": "Starter shader recipe. Compile and profile in the selected Godot renderer; visual quality varies with lighting, meshes and project settings."}


def build_lod_plan(metrics: dict[str, Any], asset_name: str, target: Any = "desktop") -> dict[str, Any]:
    if target not in {"mobile", "desktop", "console"}:
        raise GraphicsLabError("target must be mobile, desktop or console.")
    triangles = metrics.get("triangles")
    if isinstance(triangles, bool) or not isinstance(triangles, int) or triangles < 0:
        raise GraphicsLabError("Asset metrics did not include a valid triangle count.")
    ratios = [1.0, 0.5, 0.22, 0.08] if target != "mobile" else [1.0, 0.35, 0.12, 0.04]
    distances = [0, 20, 60, 140] if target == "desktop" else ([0, 12, 35, 80] if target == "mobile" else [0, 24, 72, 160])
    levels = []
    for index, ratio in enumerate(ratios):
        levels.append({"lod": index, "target_triangle_count": max(12, int(triangles * ratio)) if triangles else 0, "ratio_of_lod0": ratio, "switch_distance": distances[index], "preserve": ["silhouette", "UV seams", "material boundaries", "hard-normal edges", "facial landmarks"], "method_recommendation": "quadric-error edge collapse with boundary/material constraints; manual cleanup for hero assets" if index else "original source mesh"})
    return {"schema": "nodo.graphics.lod-plan.v1", "asset": asset_name, "target": target, "source_triangles": triangles, "levels": levels, "collision_proxy": {"recommendation": "Create separate simple convex hulls/capsules/boxes; never use all visual triangles as the default dynamic collider.", "not_generated": True}, "important": "This is a numeric LOD plan only. It does not generate decimated mesh files; use the target DCC/engine reduction tools and validate silhouette, deformation and shadows."}


def generate_2d_terrain_autotile(project: Path, asset_id: Any, theme: Any = "nature", tile_size: Any = 32, seed: Any = 1337) -> dict[str, Any]:
    """Generate a deterministic 16-mask cardinal autotile atlas and manifest."""
    safe_id = _slug(asset_id)
    themes = {
        "nature": ((76, 126, 65), (49, 91, 48), (112, 149, 77)),
        "fantasy": ((105, 88, 142), (63, 55, 99), (154, 126, 171)),
        "sci_fi": ((54, 119, 135), (26, 58, 83), (83, 195, 190)),
        "urban": ((123, 126, 128), (69, 73, 79), (173, 157, 130)),
        "pixel": ((93, 147, 76), (49, 91, 54), (137, 170, 91)),
    }
    if theme not in themes:
        raise GraphicsLabError("theme must be nature, fantasy, sci_fi, urban or pixel.")
    if isinstance(tile_size, bool) or tile_size not in {16, 24, 32, 48, 64}:
        raise GraphicsLabError("tile_size must be 16, 24, 32, 48 or 64.")
    if isinstance(seed, bool) or not isinstance(seed, int) or not 0 <= seed <= 2**31 - 1:
        raise GraphicsLabError("seed must be an integer from 0 to 2147483647.")
    out = project / "assets" / "2d" / safe_id
    if out.exists():
        raise GraphicsLabError(f"Autotile folder already exists: assets/2d/{safe_id}; choose another asset_id.")
    out.mkdir(parents=True, exist_ok=False)
    size = tile_size
    atlas_width = atlas_height = size * 4
    pixels = bytearray(atlas_width * atlas_height * 3)
    base, edge_dark, highlight = themes[theme]
    tiles = []
    for mask in range(16):
        rng = random.Random(seed + mask * 104729)
        noise_grid = _grid(seed + mask * 104729, 5, 5, True)
        tile_x, tile_y = (mask % 4) * size, (mask // 4) * size
        connected = {"north": bool(mask & 1), "east": bool(mask & 2), "south": bool(mask & 4), "west": bool(mask & 8)}
        band = max(2, size // 7)
        for y in range(size):
            for x in range(size):
                n = _value_noise(x / size, y / size, noise_grid, True)
                variation = (n - 0.5) * (18 if theme != "pixel" else 26)
                color = [max(0, min(255, int(channel + variation))) for channel in base]
                edges = []
                if not connected["north"]: edges.append(("north", y))
                if not connected["east"]: edges.append(("east", size - 1 - x))
                if not connected["south"]: edges.append(("south", size - 1 - y))
                if not connected["west"]: edges.append(("west", x))
                if edges:
                    nearest_side, distance = min(edges, key=lambda item: item[1])
                    if distance < band:
                        factor = 1.0 - distance / max(1, band)
                        for channel in range(3):
                            color[channel] = int(color[channel] * (1 - 0.24 * factor) + edge_dark[channel] * 0.24 * factor)
                    if distance == 0 and nearest_side in {"north", "west"}:
                        color = [min(255, int(color[c] * .78 + highlight[c] * .22)) for c in range(3)]
                # Restrained speckles create visual breakup without changing collision geometry.
                if rng.random() < (0.035 if theme == "pixel" else 0.018):
                    color = [max(0, min(255, c + (12 if rng.random() > .5 else -12))) for c in color]
                index = ((tile_y + y) * atlas_width + tile_x + x) * 3
                pixels[index:index + 3] = bytes(color)
        tiles.append({"id": mask, "mask": mask, "x": tile_x, "y": tile_y, "width": size, "height": size, "connected_neighbors": connected, "collision": "terrain"})
    write_png_rgb(out / "autotile.png", atlas_width, atlas_height, pixels)
    manifest = {
        "schema": "nodo.graphics.2d-autotile.v1", "asset_id": safe_id, "theme": theme, "seed": seed,
        "tile_size": size, "atlas_size": [atlas_width, atlas_height], "grid": [4, 4],
        "mask_bits": {"north": 1, "east": 2, "south": 4, "west": 8},
        "tiles": tiles,
        "integration": "Map the four cardinal neighbors to the mask bits in your engine's autotile/terrain system. Diagonal corner variants are not included; add engine-specific corner rules where needed.",
        "limitations": "Procedural terrain transition starter atlas, not hand-painted production art or a complete engine TileSet resource. Review edge continuity and corners in the target engine."
    }
    (out / "autotile.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return {"created": True, "asset_id": safe_id, "theme": theme, "tile_count": 16, "tile_size": size,
            "atlas_size": [atlas_width, atlas_height], "texture": f"assets/2d/{safe_id}/autotile.png",
            "manifest": f"assets/2d/{safe_id}/autotile.json", "mask_bits": manifest["mask_bits"],
            "integration": manifest["integration"], "limitations": manifest["limitations"]}


def generate_graphics_pipeline_plan(
    project: Path, asset_id: Any, project_type: Any, brief: Any,
    engine: Any = "unreal5", quality: Any = "high", platform: Any = "desktop",
    visual_style: Any = "cinematic-realism",
) -> dict[str, Any]:
    """Create an evidence-driven game-art production plan; it does not create AAA assets."""
    safe_id = _slug(asset_id)
    allowed_types = {"game2d", "game3d", "character3d", "environment3d", "2d_art"}
    engines = {"godot4", "unity_urp", "unreal5", "threejs", "generic"}
    if project_type not in allowed_types:
        raise GraphicsLabError("project_type must be game2d, game3d, character3d, environment3d or 2d_art.")
    if not isinstance(brief, str) or not 10 <= len(brief.strip()) <= 4000:
        raise GraphicsLabError("brief must contain 10-4000 characters.")
    if engine not in engines or quality not in GRAPHICS_PROFILES or platform not in {"desktop", "mobile", "console"}:
        raise GraphicsLabError("Invalid engine, quality or platform profile.")
    if not isinstance(visual_style, str) or not 2 <= len(visual_style.strip()) <= 80:
        raise GraphicsLabError("visual_style must contain 2-80 characters.")
    out = project / "docs" / "graphics" / safe_id
    if out.exists():
        raise GraphicsLabError(f"Graphics pipeline folder already exists: docs/graphics/{safe_id}; choose another asset_id.")
    out.mkdir(parents=True, exist_ok=False)
    budget = dict(GRAPHICS_PROFILES[quality])
    if platform == "mobile":
        budget["visible_triangles"] = min(budget["visible_triangles"], 450000)
        budget["texture_memory_mb"] = min(budget["texture_memory_mb"], 1024)
        budget["shadow_map"] = min(budget["shadow_map"], 2048)
        budget["shadow_cascades"] = min(budget["shadow_cascades"], 1)
    if project_type in {"game2d", "2d_art"}:
        asset_tracks = [
            {"track": "visual identity", "deliverables": ["art bible", "palette ramps", "shape language", "UI style guide"]},
            {"track": "environment", "deliverables": ["tile atlas", "autotile masks", "parallax layers", "foreground/background variants"]},
            {"track": "characters", "deliverables": ["silhouette sheets", "sprite pivots", "animation timing sheet", "hitbox/hurtbox map"]},
            {"track": "effects", "deliverables": ["impact frames", "particles", "screen transitions", "color grading reference"]},
        ]
        tool_list = ["dev_graphics_style_bible_generate", "dev_2d_tiled_map_package_generate", "dev_2d_level_layout_generate", "dev_2d_sprite_sheet_generate", "dev_2d_blob_autotile_generate", "dev_2d_atlas_generate", "dev_2d_autotile_generate", "dev_2d_background_generate", "dev_graphics_budget_plan", ]
    else:
        asset_tracks = [
            {"track": "visual identity", "deliverables": ["art bible", "reference board", "palette/material language", "camera and composition rules"]},
            {"track": "hero assets", "deliverables": ["silhouette blockouts", "clean hero meshes", "UVs", "PBR maps", "rig/animation plan", "collision proxies"]},
            {"track": "environment", "deliverables": ["modular kit", "terrain/road layout", "vegetation rules", "decals", "lighting zones", "streaming cells"]},
            {"track": "world systems", "deliverables": ["LOD tiers", "impostors", "instancing", "occlusion/culling", "texture streaming", "world partition plan"]},
            {"track": "effects and post", "deliverables": ["water/fog/foliage shader recipes", "particle/VFX brief", "exposure/tone mapping", "color grading reference"]},
        ]
        tool_list = ["dev_graphics_style_bible_generate", "dev_graphics_profile_generate", "dev_material_texture_generate", "dev_terrain_generate", "dev_shader_recipe_generate", "dev_model_generate", "dev_3d_prop_forge_generate", "dev_3d_uv_projection_generate", "dev_3d_mesh_repair", "dev_3d_rig_blueprint_generate", "dev_3d_world_partition_plan", "dev_model_lod_plan", "dev_graphics_budget_plan", ]
    phases = [
        {"phase": 1, "name": "Art direction", "outputs": ["reference board", "visual pillars", "palette", "silhouette rules", "camera rules"], "gate": "reviewed art bible and approved target hardware"},
        {"phase": 2, "name": "Blockout", "outputs": ["playable greybox", "scale guide", "camera tests", "composition pass"], "gate": "readability and traversal verified before detail"},
        {"phase": 3, "name": "Primary forms", "outputs": ["hero shapes", "modular environment kit", "tile/terrain structure"], "gate": "silhouette and proportions approved from multiple views"},
        {"phase": 4, "name": "Surface and lighting", "outputs": ["PBR materials", "decals", "shader recipes", "light rig specification"], "gate": "materials read correctly under neutral and target lighting"},
        {"phase": 5, "name": "Animation and effects", "outputs": ["rig/clip plan", "VFX brief", "audio hooks", "collision proxies"], "gate": "timing, deformation and hitboxes reviewed"},
        {"phase": 6, "name": "Optimization", "outputs": ["LOD/streaming plan", "texture budgets", "draw-call budget", "culling plan"], "gate": "profiler evidence on slowest supported hardware"},
        {"phase": 7, "name": "Validation", "outputs": ["multi-view captures", "topology/collision report", "engine build", "regression report"], "gate": "no untriaged high-severity findings and import/build verified"},
    ]
    payload = {
        "schema": "nodo.graphics.production-plan.v1", "asset_id": safe_id, "project_type": project_type,
        "brief": brief.strip(), "engine": engine, "quality": quality, "platform": platform,
        "visual_style": visual_style.strip(), "working_budget": budget,
        "asset_tracks": asset_tracks, "phases": phases, "recommended_tools": tool_list,
        "technical_requirements": ["consistent world scale and unit system", "reference-backed materials and exposure", "separate render meshes from collision proxies", "LOD/streaming and compression by target platform", "capture frame-time, memory, draw calls and shader compile stutter", "validate imports and builds in the actual target engine"],
        "limitations": "This is a production plan and heuristic budget, not generated game assets, measured runtime performance or a guarantee of AAA fidelity. Visual parity with large commercial open-world games requires a full engine pipeline, original high-quality assets, animation, lighting, VFX, hardware profiling and substantial production effort."
    }
    (out / "graphics_pipeline_plan.json").write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    lines = [f"# Graphics production plan: {safe_id}", "", f"- Project: `{project_type}`", f"- Engine: `{engine}`", f"- Quality target: `{quality}`", f"- Platform: `{platform}`", f"- Visual style: `{visual_style.strip()}`", "", "## Brief", "", brief.strip(), "", "## Working budgets (heuristics, validate on target hardware)", "", f"- Visible triangles: {budget['visible_triangles']:,}", f"- Texture memory target: {budget['texture_memory_mb']} MiB", f"- Shadow map: {budget['shadow_map']}", f"- Cascades: {budget['shadow_cascades']}", f"- Target FPS: {budget['target_fps']}", f"- LOD: {budget['lod']}", "", "## Asset tracks"]
    for track in asset_tracks:
        lines += ["", f"### {track['track']}"] + [f"- {item}" for item in track["deliverables"]]
    lines += ["", "## Production phases"]
    for phase in phases:
        lines += ["", f"### {phase['phase']}. {phase['name']}"] + [f"- Deliverable: {item}" for item in phase["outputs"]] + [f"- Gate: {phase['gate']}"]
    lines += ["", "## Mandatory technical requirements"] + [f"- {item}" for item in payload["technical_requirements"]] + ["", "## Limitations", payload["limitations"], ""]
    (out / "GRAPHICS_PIPELINE_PLAN.md").write_text("\n".join(lines), encoding="utf-8")
    return {"created": True, "plan": payload, "files": {"json": f"docs/graphics/{safe_id}/graphics_pipeline_plan.json", "markdown": f"docs/graphics/{safe_id}/GRAPHICS_PIPELINE_PLAN.md"}}


def generate_2d_level_layout(
    project: Path, asset_id: Any, width: Any = 64, height: Any = 28,
    theme: Any = "forest", tile_size: Any = 24, seed: Any = 1337,
) -> dict[str, Any]:
    """Create a deterministic 2D platformer layout, collision runs and PNG preview."""
    safe_id = _slug(asset_id)
    if isinstance(width, bool) or not isinstance(width, int) or not 32 <= width <= 80:
        raise GraphicsLabError("width must be an integer from 32 to 80 tiles.")
    if isinstance(height, bool) or not isinstance(height, int) or not 16 <= height <= 40:
        raise GraphicsLabError("height must be an integer from 16 to 40 tiles.")
    if theme not in {"forest", "dungeon", "desert", "sci_fi", "ice"}:
        raise GraphicsLabError("theme must be forest, dungeon, desert, sci_fi or ice.")
    if isinstance(tile_size, bool) or tile_size not in {16, 24, 32}:
        raise GraphicsLabError("tile_size must be 16, 24 or 32.")
    if isinstance(seed, bool) or not isinstance(seed, int) or not 0 <= seed <= 2**31 - 1:
        raise GraphicsLabError("seed must be an integer from 0 to 2147483647.")
    out = project / "assets" / "2d" / safe_id
    if out.exists():
        raise GraphicsLabError(f"2D level folder already exists: assets/2d/{safe_id}; choose another asset_id.")
    out.mkdir(parents=True, exist_ok=False)
    rng = random.Random(seed)
    grid = [[0 for _ in range(width)] for _ in range(height)]
    solid = 1
    hazard = 2
    checkpoint = 3
    # Main ground and safe start/end pads.
    ground_y = height - 2
    for x in range(width):
        grid[ground_y][x] = solid
    # Platforms rise in readable bands with controlled gaps.
    band_rows = sorted({max(3, ground_y - step) for step in (4, 8, 12, 16) if ground_y - step >= 3}, reverse=True)
    platforms: list[dict[str, int]] = []
    for band_index, y in enumerate(band_rows):
        x = 4 + (band_index % 2) * 2
        while x < width - 8:
            length = rng.randint(4, 8)
            length = min(length, width - 3 - x)
            for px in range(x, x + length):
                grid[y][px] = solid
            platforms.append({"x": x, "y": y, "width": length, "height": 1})
            x += length + rng.randint(4, 7)
    # A single checkpoint in the middle and sparse hazards on ground; start/end remain safe.
    cp_x = width // 2
    grid[ground_y - 1][cp_x] = checkpoint
    hazard_cells: list[list[int]] = []
    for _ in range(max(2, width // 24)):
        hx = rng.randint(10, width - 11)
        if abs(hx - 1) > 5 and abs(hx - (width - 2)) > 5 and grid[ground_y][hx] == solid:
            grid[ground_y][hx] = hazard
            hazard_cells.append([hx, ground_y])
    grid[ground_y - 1][1] = 4  # player spawn marker
    grid[ground_y - 1][width - 2] = 5  # level exit marker
    # Collisions are horizontal rectangles for solid ground/platform runs.
    collision_rects: list[dict[str, Any]] = []
    for y, row in enumerate(grid):
        x = 0
        while x < width:
            if row[x] != solid:
                x += 1
                continue
            start = x
            while x < width and row[x] == solid:
                x += 1
            collision_rects.append({"x": start, "y": y, "width": x - start, "height": 1, "shape": "rectangle"})
    palette = {
        "forest": ((17, 31, 43), (73, 122, 77), (35, 66, 47), (218, 112, 73)),
        "dungeon": ((23, 23, 34), (108, 101, 122), (63, 61, 78), (221, 86, 94)),
        "desert": ((50, 38, 27), (202, 157, 91), (137, 92, 52), (220, 82, 66)),
        "sci_fi": ((10, 23, 39), (62, 148, 169), (34, 73, 104), (244, 76, 131)),
        "ice": ((18, 34, 52), (160, 209, 224), (81, 135, 164), (229, 94, 90)),
    }
    bg, tile_color, dark_color, hazard_color = palette[theme]
    checkpoint_color = (91, 205, 156)
    spawn_color = (76, 175, 235)
    exit_color = (247, 197, 83)
    pixel_w, pixel_h = width * tile_size, height * tile_size
    pixels = bytearray(pixel_w * pixel_h * 3)
    for py in range(pixel_h):
        for px in range(pixel_w):
            idx = (py * pixel_w + px) * 3
            shade = 1.0 - (py / max(1, pixel_h)) * 0.18
            pixels[idx:idx + 3] = bytes(max(0, min(255, int(v * shade))) for v in bg)
    for gy, row in enumerate(grid):
        for gx, cell in enumerate(row):
            if cell == 0:
                continue
            color = {solid: tile_color, hazard: hazard_color, checkpoint: checkpoint_color, 4: spawn_color, 5: exit_color}.get(cell, tile_color)
            if cell == solid and gy > height - 5:
                color = dark_color
            for py in range(gy * tile_size, (gy + 1) * tile_size):
                for px in range(gx * tile_size, (gx + 1) * tile_size):
                    # Simple bevel/edge lighting for a legible blockout preview.
                    edge = (py == gy * tile_size or px == gx * tile_size)
                    scale = 1.18 if edge else 0.86 if (py == (gy + 1) * tile_size - 1 or px == (gx + 1) * tile_size - 1) else 1.0
                    idx = (py * pixel_w + px) * 3
                    pixels[idx:idx + 3] = bytes(max(0, min(255, int(c * scale))) for c in color)
    preview = out / "level_preview.png"
    write_png_rgb(preview, pixel_w, pixel_h, pixels)
    manifest = {
        "schema": "nodo.graphics.2d-level-layout.v1", "asset_id": safe_id, "theme": theme,
        "seed": seed, "grid_size_tiles": [width, height], "tile_size_px": tile_size,
        "legend": {"0": "empty", "1": "solid_collision", "2": "hazard", "3": "checkpoint", "4": "player_spawn", "5": "exit"},
        "grid": grid, "platforms": platforms, "collision_rectangles": collision_rects,
        "hazards": hazard_cells, "hazard_rectangles": [{"x": x, "y": y, "width": 1, "height": 1, "shape": "rectangle", "trigger": "damage"} for x, y in hazard_cells],
        "player_spawn": [1, ground_y - 1],
        "exit": [width - 2, ground_y - 1], "checkpoint": [cp_x, ground_y - 1],
        "preview": f"assets/2d/{safe_id}/level_preview.png",
        "integration": "Import the JSON grid in your engine and map solid_collision/hazard/checkpoint/spawn/exit tile IDs to engine-native resources. Add diagonal autotile rules and test jump reachability in the actual controller.",
        "limitations": "Deterministic platformer blockout and collision starter. It does not include authored sprites, character animation, combat/gameplay code or a native engine scene. Validate movement, jump arcs and fairness in the target engine."
    }
    (out / "level_layout.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return {"created": True, "asset_id": safe_id, "theme": theme, "grid_size_tiles": [width, height],
            "tile_size_px": tile_size, "platform_count": len(platforms), "collision_rectangle_count": len(collision_rects),
            "hazard_count": len(hazard_cells), "player_spawn": manifest["player_spawn"], "exit": manifest["exit"],
            "files": {"manifest": f"assets/2d/{safe_id}/level_layout.json", "preview": f"assets/2d/{safe_id}/level_preview.png"},
            "limitations": manifest["limitations"]}


def generate_3d_scene_blockout(
    project: Path, asset_id: Any, biome: Any = "urban", world_size: Any = 256,
    density: Any = "medium", seed: Any = 1337,
) -> dict[str, Any]:
    """Generate an editable OBJ/MTL greybox scene with deterministic placement and bounds."""
    safe_id = _slug(asset_id)
    if biome not in {"urban", "forest", "desert", "fantasy", "sci_fi"}:
        raise GraphicsLabError("biome must be urban, forest, desert, fantasy or sci_fi.")
    if isinstance(world_size, bool) or not isinstance(world_size, int) or world_size not in {128, 256, 512}:
        raise GraphicsLabError("world_size must be 128, 256 or 512.")
    if density not in {"low", "medium", "high"}:
        raise GraphicsLabError("density must be low, medium or high.")
    if isinstance(seed, bool) or not isinstance(seed, int) or not 0 <= seed <= 2**31 - 1:
        raise GraphicsLabError("seed must be an integer from 0 to 2147483647.")
    out = project / "assets" / "3d" / safe_id
    if out.exists():
        raise GraphicsLabError(f"3D blockout folder already exists: assets/3d/{safe_id}; choose another asset_id.")
    out.mkdir(parents=True, exist_ok=False)
    rng = random.Random(seed)
    mats = {
        "ground": (0.20, 0.25, 0.20), "road": (0.12, 0.14, 0.17), "building": (0.43, 0.47, 0.52),
        "tower": (0.31, 0.39, 0.47), "trunk": (0.30, 0.19, 0.10), "foliage": (0.13, 0.34, 0.18),
        "rock": (0.40, 0.39, 0.35), "ruin": (0.47, 0.40, 0.29), "tech": (0.12, 0.56, 0.70),
        "accent": (0.83, 0.48, 0.18),
    }
    density_count = {"low": 18, "medium": 42, "high": 84}[density]
    half = world_size / 2
    objects: list[dict[str, Any]] = []
    vertices: list[tuple[float, float, float]] = []
    faces: list[tuple[str, tuple[int, ...]]] = []

    def add_box(name: str, material: str, x: float, y: float, z: float, sx: float, sy: float, sz: float, kind: str) -> None:
        base = len(vertices) + 1
        vertices.extend([(x - sx/2, y, z - sz/2), (x + sx/2, y, z - sz/2), (x + sx/2, y + sy, z - sz/2), (x - sx/2, y + sy, z - sz/2),
                         (x - sx/2, y, z + sz/2), (x + sx/2, y, z + sz/2), (x + sx/2, y + sy, z + sz/2), (x - sx/2, y + sy, z + sz/2)])
        for quad in ((0, 3, 2, 1), (4, 5, 6, 7), (0, 1, 5, 4), (3, 7, 6, 2), (0, 4, 7, 3), (1, 2, 6, 5)):
            faces.append((material, tuple(base + i for i in quad)))
        objects.append({"name": name, "kind": kind, "material": material, "position": [round(x, 3), round(y, 3), round(z, 3)],
                        "dimensions": [round(sx, 3), round(sy, 3), round(sz, 3)],
                        "bounds": {"min": [round(x-sx/2, 3), round(y, 3), round(z-sz/2, 3)], "max": [round(x+sx/2, 3), round(y+sy, 3), round(z+sz/2, 3)]}})

    def add_tree(index: int, x: float, z: float) -> None:
        trunk_h = rng.uniform(3.0, 5.5)
        crown_h = rng.uniform(4.0, 7.0)
        add_box(f"tree_{index:03d}_trunk", "trunk", x, 0, z, 0.8, trunk_h, 0.8, "tree_trunk_blockout")
        add_box(f"tree_{index:03d}_crown", "foliage", x, trunk_h, z, rng.uniform(3.0, 5.0), crown_h, rng.uniform(3.0, 5.0), "foliage_proxy")

    add_box("ground_plane", "ground", 0, -0.25, 0, world_size, 0.5, world_size, "ground")
    if biome in {"urban", "sci_fi"}:
        road_w = max(8, world_size * 0.055)
        add_box("road_x", "road", 0, 0.01, 0, world_size, 0.08, road_w, "road")
        add_box("road_z", "road", 0, 0.02, 0, road_w, 0.08, world_size, "road")
    for index in range(density_count):
        x = rng.uniform(-half * 0.88, half * 0.88)
        z = rng.uniform(-half * 0.88, half * 0.88)
        if biome in {"urban", "sci_fi"}:
            if abs(x) < world_size * 0.10 or abs(z) < world_size * 0.10:
                continue
            sx, sz = rng.uniform(10, 23), rng.uniform(10, 23)
            sy = rng.uniform(10, 42) if biome == "urban" else rng.uniform(16, 60)
            material = "building" if biome == "urban" else ("tech" if index % 4 == 0 else "tower")
            add_box(f"structure_{index:03d}", material, x, 0, z, sx, sy, sz, "modular_building_blockout")
        elif biome == "forest":
            add_tree(index, x, z)
        elif biome == "desert":
            add_box(f"rock_form_{index:03d}", "rock", x, 0, z, rng.uniform(4, 13), rng.uniform(2, 9), rng.uniform(4, 13), "rock_blockout")
        else:
            if index % 5 == 0:
                add_box(f"ruined_tower_{index:03d}", "ruin", x, 0, z, rng.uniform(8, 14), rng.uniform(12, 30), rng.uniform(8, 14), "ruin_blockout")
            else:
                add_box(f"fantasy_keep_{index:03d}", "tower", x, 0, z, rng.uniform(5, 12), rng.uniform(8, 24), rng.uniform(5, 12), "keep_blockout")
    obj_path = out / "scene_blockout.obj"
    mtl_path = out / "scene_blockout.mtl"
    lines = [f"mtllib {mtl_path.name}", "o NODO_Scene_Blockout"]
    for vx, vy, vz in vertices:
        lines.append(f"v {vx:.5f} {vy:.5f} {vz:.5f}")
    current_material = None
    for material, face in faces:
        if material != current_material:
            lines.append(f"usemtl {material}")
            current_material = material
        lines.append("f " + " ".join(str(i) for i in face))
    obj_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    mtl_lines = []
    for name, rgb in mats.items():
        mtl_lines.extend([f"newmtl {name}", f"Kd {rgb[0]:.4f} {rgb[1]:.4f} {rgb[2]:.4f}", "Ka 0.08 0.08 0.08", "Ks 0.12 0.12 0.12", "Ns 24", ""])
    mtl_path.write_text("\n".join(mtl_lines), encoding="utf-8")
    manifest = {
        "schema": "nodo.graphics.3d-scene-blockout.v1", "asset_id": safe_id, "biome": biome,
        "world_size": world_size, "density": density, "seed": seed, "up_axis": "Y",
        "files": {"obj": f"assets/3d/{safe_id}/scene_blockout.obj", "mtl": f"assets/3d/{safe_id}/scene_blockout.mtl"},
        "camera_suggestion": {"position": [world_size * 0.72, world_size * 0.58, world_size * 0.82], "look_at": [0, 0, 0], "fov_degrees": 55},
        "lighting_suggestion": {"key": "large warm directional light", "fill": "cool skylight", "fog": "distance-based, tune in target engine"},
        "objects": objects, "object_count": len(objects), "vertex_count": len(vertices), "face_count": len(faces),
        "collision_guidance": "Use manifest bounds to author separate simple static collision proxies; do not assign the render/blockout meshes as high-detail dynamic colliders by default.",
        "limitations": "This is an editable greybox/blockout, not final production art. Replace proxies with authored meshes, UVs, PBR textures, decals, foliage cards, collision hulls and engine materials. Verify scale, road access, navigation and visibility in the target engine."
    }
    (out / "scene_blockout.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return {"created": True, "asset_id": safe_id, "biome": biome, "density": density,
            "object_count": len(objects), "vertex_count": len(vertices), "face_count": len(faces),
            "files": manifest["files"], "manifest": f"assets/3d/{safe_id}/scene_blockout.json",
            "limitations": manifest["limitations"]}

# ---------------------------------------------------------------------------
# Advanced 2D/3D production helpers (v0.40.0)
# These produce deterministic, editable source assets and validation manifests.
# They are production aids, not substitutes for authored AAA art or engine tests.
# ---------------------------------------------------------------------------

def write_png_rgba(path: Path, width: int, height: int, pixels: bytes | bytearray) -> None:
    if len(pixels) != width * height * 4:
        raise GraphicsLabError("RGBA pixel buffer has an invalid length.")
    raw = b"".join(b"\0" + pixels[y * width * 4:(y + 1) * width * 4] for y in range(height))
    data = b"\x89PNG\r\n\x1a\n" + _png_chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)) + _png_chunk(b"IDAT", zlib.compress(raw, 7)) + _png_chunk(b"IEND", b"")
    path.write_bytes(data)


def _rgba_pixel(buf: bytearray, width: int, height: int, x: int, y: int, color: tuple[int, ...]) -> None:
    """Write one pixel without ever changing the RGBA buffer's byte length.

    Drawing helpers historically accepted RGB values at some call sites while
    the backing canvas is always RGBA. Assigning three bytes to a four-byte
    slice silently shrinks a bytearray, corrupting every following pixel and
    potentially producing malformed sprites. Normalize both forms here.
    """
    if not (0 <= x < width and 0 <= y < height):
        return
    if len(color) == 3:
        rgba = (*color, 255)
    elif len(color) == 4:
        rgba = color
    else:
        raise GraphicsLabError("Pixel color must contain 3 (RGB) or 4 (RGBA) channels.")
    i = (y * width + x) * 4
    buf[i:i + 4] = bytes(max(0, min(255, int(channel))) for channel in rgba)


def _rgba_ellipse(buf: bytearray, width: int, height: int, cx: float, cy: float, rx: float, ry: float, color: tuple[int, int, int, int], outline: tuple[int, int, int, int] | None = None, outline_px: float = 2.0) -> None:
    if rx <= 0 or ry <= 0:
        return
    x0, x1 = max(0, int(cx-rx-1)), min(width-1, int(cx+rx+1))
    y0, y1 = max(0, int(cy-ry-1)), min(height-1, int(cy+ry+1))
    threshold = max(0.0, 1.0 - outline_px / max(1.0, min(rx, ry)))
    for y in range(y0, y1+1):
        for x in range(x0, x1+1):
            d = ((x-cx)/rx)**2 + ((y-cy)/ry)**2
            if d <= 1.0:
                _rgba_pixel(buf, width, height, x, y, outline if outline and d >= threshold*threshold else color)


def _rgba_line(buf: bytearray, width: int, height: int, x0: int, y0: int, x1: int, y1: int, color: tuple[int, int, int, int], thickness: int = 3) -> None:
    dx, dy = abs(x1-x0), -abs(y1-y0)
    sx, sy = (1 if x0 < x1 else -1), (1 if y0 < y1 else -1)
    err = dx + dy
    while True:
        radius = max(0, thickness // 2)
        for oy in range(-radius, radius+1):
            for ox in range(-radius, radius+1):
                if ox*ox + oy*oy <= (radius+0.75)**2:
                    _rgba_pixel(buf, width, height, x0+ox, y0+oy, color)
        if x0 == x1 and y0 == y1:
            break
        e2 = 2 * err
        if e2 >= dy:
            err += dy; x0 += sx
        if e2 <= dx:
            err += dx; y0 += sy


def _rgba_rect(buf: bytearray, width: int, height: int, x: int, y: int, w: int, h: int, color: tuple[int, int, int, int]) -> None:
    for py in range(max(0, y), min(height, y+h)):
        start = (py * width + max(0, x)) * 4
        end = (py * width + min(width, x+w)) * 4
        if end > start:
            buf[start:end] = bytes(color) * ((end-start)//4)


def _rgba_polygon(buf: bytearray, width: int, height: int, points: list[tuple[float, float]], color: tuple[int, int, int, int]) -> None:
    if len(points) < 3:
        return
    min_x = max(0, int(min(p[0] for p in points)))
    max_x = min(width-1, int(max(p[0] for p in points))+1)
    min_y = max(0, int(min(p[1] for p in points)))
    max_y = min(height-1, int(max(p[1] for p in points))+1)
    for y in range(min_y, max_y+1):
        scan_y = y + 0.5
        intersections = []
        for i, a in enumerate(points):
            b = points[(i+1) % len(points)]
            if (a[1] <= scan_y < b[1]) or (b[1] <= scan_y < a[1]):
                intersections.append(a[0] + (scan_y-a[1]) * (b[0]-a[0]) / (b[1]-a[1]))
        intersections.sort()
        for i in range(0, len(intersections)-1, 2):
            xa = max(min_x, int(math.ceil(intersections[i]-0.5)))
            xb = min(max_x, int(math.floor(intersections[i+1]-0.5)))
            for x in range(xa, xb+1):
                _rgba_pixel(buf, width, height, x, y, color)


def generate_2d_sprite_sheet(project: Path, asset_id: Any, character_type: Any = "hero", frame_size: Any = 96, style: Any = "stylized", seed: Any = 1337, include_normal_map: Any = True) -> dict[str, Any]:
    """Generate an editable procedural character spritesheet and animation atlas."""
    safe_id = _slug(asset_id)
    palettes = {
        "hero": ((54, 91, 145), (220, 133, 65), (234, 190, 145), (31, 39, 54)),
        "robot": ((69, 150, 166), (232, 174, 66), (176, 212, 213), (27, 45, 57)),
        "slime": ((72, 181, 123), (195, 235, 143), (220, 255, 217), (23, 67, 54)),
        "fox": ((198, 103, 53), (244, 197, 111), (250, 228, 190), (66, 43, 39)),
        "wizard": ((91, 74, 145), (228, 190, 92), (226, 205, 174), (39, 31, 62)),
        "skeleton": ((211, 208, 183), (110, 135, 154), (238, 226, 190), (44, 51, 62)),
    }
    if character_type not in palettes:
        raise GraphicsLabError("character_type must be hero, robot, slime, fox, wizard or skeleton.")
    if isinstance(frame_size, bool) or frame_size not in {48, 64, 96, 128}:
        raise GraphicsLabError("frame_size must be 48, 64, 96 or 128.")
    if style not in {"stylized", "pixel_art"}:
        raise GraphicsLabError("style must be stylized or pixel_art.")
    if isinstance(seed, bool) or not isinstance(seed, int) or not 0 <= seed <= 2**31-1:
        raise GraphicsLabError("seed must be an integer from 0 to 2147483647.")
    if not isinstance(include_normal_map, bool):
        raise GraphicsLabError("include_normal_map must be boolean.")
    out = project / "assets" / "2d" / safe_id
    if out.exists():
        raise GraphicsLabError(f"Sprite folder already exists: assets/2d/{safe_id}; choose another asset_id.")
    out.mkdir(parents=True, exist_ok=False)
    size = int(frame_size)
    # Smooth sprites are rendered at 2x resolution and downsampled locally.
    # Pixel art remains native-resolution to preserve hard pixel clusters.
    supersample = 2 if style == "stylized" else 1
    render_size = size * supersample
    clips = {"idle": 4, "run": 6, "jump": 3, "attack": 4}
    rows, columns = len(clips), max(clips.values())
    sheet_w, sheet_h = columns*size, rows*size
    sheet = bytearray(sheet_w*sheet_h*4)
    normal = bytearray(sheet_w*sheet_h*4) if include_normal_map else None
    base, accent, skin, ink = palettes[character_type]
    rng = random.Random(seed)
    # Seeded palette and trim variation gives the seed a visible, reproducible
    # effect without changing the character archetype or breaking frame continuity.
    def channel_variation(color: tuple[int, int, int], spread: int) -> tuple[int, int, int]:
        return tuple(max(0, min(255, channel + rng.randint(-spread, spread))) for channel in color)
    base = channel_variation(base, 7)
    accent = channel_variation(accent, 11)
    skin = channel_variation(skin, 5)
    ink = channel_variation(ink, 2)
    accessory_marks = [(rng.randint(38, 58), rng.randint(45, 69), rng.choice((1, 2, 3))) for _ in range(3)]
    frame_records = []
    def tint(color: tuple[int, int, int], amount: float) -> tuple[int, int, int]:
        target = 255 if amount >= 0 else 0
        strength = min(0.55, abs(amount))
        return tuple(max(0, min(255, int(channel + (target-channel)*strength))) for channel in color)
    for row, (clip, count) in enumerate(clips.items()):
        for frame in range(count):
            canvas = bytearray(render_size*render_size*4)
            phase = frame / max(1, count)
            pose_phase = frame / max(1, count - 1)
            bob = int(round(math.sin(phase*math.tau) * (2.0 if clip == "idle" else 1.6 if clip == "run" else 0.8)))
            run_swing = math.sin(phase*math.tau) if clip == "run" else 0.0
            jump_lift = int(round(math.sin(pose_phase*math.pi) * size*.19)) if clip == "jump" else 0
            attack_poses = (0.12, 0.48, 1.0, 0.18)
            attack_reach = attack_poses[min(frame, len(attack_poses)-1)] if clip == "attack" else 0.0
            size*.5
            size*.88
            scale = render_size/96.0
            def pt(x: float, y: float) -> tuple[int, int]:
                return int(round(x*scale)), int(round(y*scale))
            def ellipse(x: float, y: float, rx: float, ry: float, color: tuple[int,int,int], outline: bool = True) -> None:
                px, py = pt(x,y); prx, pry = max(1, int(rx*scale)), max(1, int(ry*scale))
                _rgba_ellipse(canvas, render_size, render_size, px, py, prx, pry, (*color,255), (*ink,255) if outline else None, max(1, 2*scale))
            def line(a: tuple[float,float], b: tuple[float,float], color: tuple[int,int,int], thick: float=5) -> None:
                ax, ay = pt(*a); bx, by = pt(*b)
                _rgba_line(canvas, render_size, render_size, ax, ay, bx, by, (*ink,255), max(2,int(thick*scale)+2))
                _rgba_line(canvas, render_size, render_size, ax, ay, bx, by, (*color,255), max(1,int(thick*scale)))
            # Ground shadow and readable character-specific back silhouettes.
            ellipse(48, 84, 20 if clip != "jump" else 15, 4, (18, 24, 32), False)
            if character_type == "fox":
                _rgba_polygon(canvas, render_size, render_size,
                    [pt(54,65),pt(67,59),pt(81,61),pt(86,72),pt(79,78),pt(70,70),pt(58,73)], (*tint(base,-.12),255))
                _rgba_polygon(canvas, render_size, render_size,
                    [pt(79,65),pt(86,72),pt(79,77),pt(74,71)], (246,225,194,255))
            elif character_type == "wizard":
                _rgba_polygon(canvas, render_size, render_size,
                    [pt(37,65),pt(59,65),pt(70,84),pt(26,84)], (*tint(base,-.12),255))
                _rgba_line(canvas, render_size, render_size, *pt(34,78), *pt(62,78), (*accent,255), max(1,int(2*scale)))
            elif character_type == "robot":
                ellipse(35, 72, 7, 8, tint(base,-.15), True)
                ellipse(61, 72, 7, 8, tint(base,-.15), True)
            leg_y = 72 - bob - jump_lift
            stride = run_swing * 13
            left_lift = max(0.0, run_swing) * 5.0 if clip == "run" else 0.0
            right_lift = max(0.0, -run_swing) * 5.0 if clip == "run" else 0.0
            if clip == "jump":
                left_foot, right_foot = (37, 78-jump_lift*.20), (58, 75-jump_lift*.28)
            else:
                left_foot, right_foot = (35 + stride, 84-jump_lift-left_lift), (61 - stride, 84-jump_lift-right_lift)
            line((43, leg_y), left_foot, accent, 7); line((53, leg_y), right_foot, base, 7)
            ellipse(*left_foot, 8, 4, ink, False); ellipse(*right_foot, 8, 4, ink, False)
            # torso, belt and chest insignia
            torso_y = 57 - bob - jump_lift
            _rgba_ellipse(canvas, render_size, render_size, *pt(48, torso_y), int(14*scale), int(19*scale), (*ink,255))
            _rgba_ellipse(canvas, render_size, render_size, *pt(48, torso_y), int(12*scale), int(17*scale), (*base,255))
            _rgba_rect(canvas, render_size, render_size, *pt(36, torso_y+4), max(1,int(24*scale)), max(1,int(4*scale)), (*accent,255))
            # Layered armor/fabric panels make the torso read as a designed asset.
            _rgba_polygon(canvas, render_size, render_size, [pt(38,torso_y-9),pt(46,torso_y-14),pt(46,torso_y+1),pt(40,torso_y+7)], (*tint(base,.24),255))
            _rgba_line(canvas, render_size, render_size, *pt(56,torso_y-8), *pt(59,torso_y+5), (*tint(ink,.12),255), max(1,int(1.5*scale)))
            if character_type == "hero":
                _rgba_polygon(canvas, render_size, render_size,
                    [pt(40,torso_y-9),pt(48,torso_y-13),pt(56,torso_y-9),pt(54,torso_y+1),pt(48,torso_y+5),pt(42,torso_y+1)], (*tint(base,.32),255))
                _rgba_polygon(canvas, render_size, render_size,
                    [pt(48,torso_y-8),pt(52,torso_y-2),pt(48,torso_y+3),pt(44,torso_y-2)], (*accent,255))
                ellipse(48,torso_y+12,3.2,3.2,(239,194,77),True)
            elif character_type == "robot":
                _rgba_rect(canvas, render_size, render_size, *pt(41,torso_y-5), max(1,int(14*scale)), max(1,int(13*scale)), (*tint(ink,.22),255))
                ellipse(48,torso_y+1,4.3,4.3,(56,219,225),True)
                ellipse(48,torso_y+1,1.8,1.8,(227,255,255),False)
                for bolt_x in (38,58): ellipse(bolt_x,torso_y-11,1.3,1.3,(210,225,228),False)
            elif character_type == "wizard":
                _rgba_line(canvas, render_size, render_size, *pt(38,torso_y+2), *pt(44,torso_y+13), (*accent,255), max(1,int(1.5*scale)))
                _rgba_line(canvas, render_size, render_size, *pt(58,torso_y+2), *pt(52,torso_y+13), (*accent,255), max(1,int(1.5*scale)))
                ellipse(48,torso_y+1,3.3,3.3,(100,215,238),True)
            elif character_type == "skeleton":
                for rib_y in (torso_y-3,torso_y+2,torso_y+7):
                    _rgba_line(canvas, render_size, render_size, *pt(40,rib_y), *pt(56,rib_y), (*tint(skin,-.06),255), max(1,int(1.5*scale)))
                _rgba_line(canvas, render_size, render_size, *pt(48,torso_y-9), *pt(48,torso_y+12), (*tint(skin,-.08),255), max(1,int(1.5*scale)))
            elif character_type == "slime":
                # Rounded gel silhouette with a bright wet highlight.
                ellipse(48,torso_y+1,16,19,tint(base,.08),True)
                ellipse(42,torso_y-7,4.2,6.5,(215,255,227),False)
                ellipse(56,torso_y+9,3.2,2.2,tint(accent,.24),False)
            # Seed-stable trim marks add small authored-looking variations while
            # keeping every animation frame of the same character consistent.
            for mark_index, (mark_x, mark_y, mark_radius) in enumerate(accessory_marks):
                if character_type in {"hero", "wizard", "skeleton"}:
                    _rgba_ellipse(canvas, render_size, render_size, *pt(mark_x, mark_y + torso_y - 57),
                                  max(1, int(mark_radius*scale)), max(1, int(mark_radius*scale)),
                                  (*tint(accent, .25 if mark_index % 2 == 0 else -.12), 255))
            if character_type == "fox":
                # Tail stripes move with the run cycle instead of staying frozen.
                tail_sway = run_swing * 3.5
                _rgba_line(canvas, render_size, render_size, *pt(69+tail_sway, 66), *pt(77+tail_sway, 71), (*tint(ink, .28),255), max(1,int(2*scale)))
                _rgba_line(canvas, render_size, render_size, *pt(75+tail_sway, 62), *pt(83+tail_sway, 68), (*tint(ink, .28),255), max(1,int(2*scale)))
            # arms use different poses in attack and run
            shoulder_y = torso_y - 8
            arm_swing = run_swing * 15 if clip == "run" else 0.0
            left_hand = (26 - arm_swing, shoulder_y + 13 + abs(run_swing)*3)
            right_hand = (70 + arm_swing, shoulder_y + 8 - abs(run_swing)*2)
            if clip == "attack":
                left_hand, right_hand = (29, shoulder_y+12), (78+attack_reach*7, shoulder_y-7-attack_reach*2)
            elif clip == "jump":
                left_hand, right_hand = (27, shoulder_y-8), (69, shoulder_y-8)
            line((39, shoulder_y), left_hand, skin, 6)
            line((57, shoulder_y), right_hand, skin, 6)
            ellipse(*left_hand, 4, 4, skin); ellipse(*right_hand, 4, 4, skin)
            # head and hair/helmet silhouette
            head_y = 29 - bob - jump_lift
            ellipse(48, head_y, 14, 15, skin)
            if character_type == "fox":
                _rgba_polygon(canvas, render_size, render_size, [pt(37,22),pt(35,7),pt(45,17)], (*accent,255))
                _rgba_polygon(canvas, render_size, render_size, [pt(50,17),pt(62,7),pt(59,25)], (*accent,255))
                ellipse(48, head_y+5, 8, 5, (245, 224, 189), False)
            elif character_type == "robot":
                _rgba_rect(canvas, render_size, render_size, *pt(35, head_y-10), int(26*scale), int(20*scale), (*base,255))
                _rgba_rect(canvas, render_size, render_size, *pt(39, head_y-3), int(18*scale), int(5*scale), (*accent,255))
            elif character_type == "wizard":
                _rgba_polygon(canvas, render_size, render_size, [pt(31,head_y-8),pt(48,head_y-31),pt(65,head_y-8)], (*accent,255))
                _rgba_ellipse(canvas, render_size, render_size, *pt(48,head_y-7), int(17*scale), int(5*scale), (*ink,255))
            elif character_type == "slime":
                ellipse(48, head_y+4, 15, 12, base)
            elif character_type == "skeleton":
                ellipse(48, head_y, 14, 15, (221, 215, 186))
                _rgba_ellipse(canvas, render_size, render_size, *pt(42,head_y), int(3*scale), int(4*scale), (*ink,255))
                _rgba_ellipse(canvas, render_size, render_size, *pt(54,head_y), int(3*scale), int(4*scale), (*ink,255))
            else:
                _rgba_ellipse(canvas, render_size, render_size, *pt(48,head_y-8), int(14*scale), int(7*scale), (*base,255))
            if character_type not in {"robot", "skeleton"}:
                if clip == "idle" and frame == count-1:
                    _rgba_line(canvas, render_size, render_size, *pt(41,head_y), *pt(45,head_y), (*ink,255), max(1,int(scale)))
                    _rgba_line(canvas, render_size, render_size, *pt(51,head_y), *pt(55,head_y), (*ink,255), max(1,int(scale)))
                else:
                    ellipse(43, head_y, 1.7, 2.2, ink, False); ellipse(53, head_y, 1.7, 2.2, ink, False)
                    ellipse(42.4, head_y-0.8, .65, .8, (255,255,255), False); ellipse(52.4, head_y-0.8, .65, .8, (255,255,255), False)
            if character_type in {"hero", "wizard"}:
                # Soft cheek accents and a small nose keep the face readable at game scale.
                ellipse(37, head_y+7, 2.3, 1.3, (225,139,130), False)
                ellipse(59, head_y+7, 2.3, 1.3, (225,139,130), False)
            if character_type == "robot":
                _rgba_line(canvas, render_size, render_size, *pt(39,head_y-1), *pt(57,head_y-1), (*tint(accent,.34),255), max(1,int(scale)))
                ellipse(43, head_y-1, 1.4, 1.4, (230,255,255), False)
                ellipse(53, head_y-1, 1.4, 1.4, (230,255,255), False)
            # Character-specific prop/silhouette, plus a small highlight.
            if character_type == "hero":
                _rgba_polygon(canvas, render_size, render_size, [pt(59,torso_y-13),pt(76,torso_y-23),pt(72,torso_y+1),pt(61,torso_y+8)], (*accent,255))
            elif character_type == "wizard":
                _rgba_line(canvas, render_size, render_size, *pt(72, 45), *pt(78, 78), (*ink,255), max(2,int(4*scale)))
                _rgba_ellipse(canvas, render_size, render_size, *pt(72, 43), max(2,int(4*scale)), max(2,int(4*scale)), (*accent,255))
            elif character_type == "robot":
                _rgba_rect(canvas, render_size, render_size, *pt(34, 45), int(28*scale), int(5*scale), (*accent,255))
            elif character_type == "slime":
                ellipse(42, 25, 2, 2, (229,255,231), False)
                ellipse(40, 34, 4, 2, tint(accent,.35), False)
                ellipse(57, 31, 2, 1.5, (240,255,239), False)
            if character_type == "fox":
                ellipse(48,head_y+7,4.8,3.5,(249,225,190),False)
                ellipse(48,head_y+8,1.5,1.2,ink,False)
                _rgba_line(canvas, render_size, render_size, *pt(42,head_y+9), *pt(48,head_y+12), (*ink,255), max(1,int(scale)))
                _rgba_line(canvas, render_size, render_size, *pt(48,head_y+12), *pt(54,head_y+9), (*ink,255), max(1,int(scale)))
                for whisker_y in (head_y+8,head_y+11):
                    _rgba_line(canvas, render_size, render_size, *pt(36,whisker_y), *pt(41,whisker_y+1), (*tint(ink,.25),255), max(1,int(scale)))
                    _rgba_line(canvas, render_size, render_size, *pt(55,whisker_y+1), *pt(60,whisker_y), (*tint(ink,.25),255), max(1,int(scale)))
            if character_type == "wizard":
                # Hat band and tiny rune-like jewel are crisp, deterministic details.
                _rgba_line(canvas, render_size, render_size, *pt(33,head_y-10), *pt(63,head_y-10), (*tint(ink,.2),255), max(2,int(2*scale)))
                ellipse(48,head_y-10,2.2,2.2,(100,215,238),False)
            if clip == "attack":
                sweep = 0.35 + attack_reach*0.65
                ax, ay = 69 + sweep*8, torso_y-13
                bx, by = 83 + sweep*7, torso_y+3
                _rgba_line(canvas, render_size, render_size, *pt(ax,ay), *pt(bx,by), (255,235,166,255), max(1,int(2*scale)))
                _rgba_line(canvas, render_size, render_size, *pt(ax-3,ay-5), *pt(bx+1,by-2), (255,155,92,255), max(1,int(scale)))
                # Character-specific impact/weapon silhouettes make the attack
                # clip readable as an action, not just a hand moving by a pixel.
                if character_type == "hero":
                    _rgba_line(canvas, render_size, render_size, *pt(74, shoulder_y-5), *pt(86+attack_reach*5, shoulder_y-26), (*ink,255), max(3,int(4*scale)))
                    _rgba_line(canvas, render_size, render_size, *pt(75, shoulder_y-6), *pt(87+attack_reach*5, shoulder_y-27), (229,242,255,255), max(1,int(2*scale)))
                    _rgba_line(canvas, render_size, render_size, *pt(72, shoulder_y-7), *pt(78, shoulder_y-3), (*accent,255), max(2,int(3*scale)))
                elif character_type == "wizard":
                    orb_x, orb_y = 82 + attack_reach*6, shoulder_y-19
                    _rgba_ellipse(canvas, render_size, render_size, *pt(orb_x,orb_y), max(4,int(7*scale)), max(4,int(7*scale)), (100,215,255,210), (235,250,255,255), max(1,int(scale)))
                    for particle in range(3):
                        px = orb_x + (particle-1)*7
                        py = orb_y + (particle%2)*8 - 4
                        _rgba_ellipse(canvas, render_size, render_size, *pt(px,py), max(1,int(1.8*scale)), max(1,int(1.8*scale)), (228,245,255,255))
                elif character_type == "robot":
                    _rgba_line(canvas, render_size, render_size, *pt(76, shoulder_y-3), *pt(91+attack_reach*4, shoulder_y-12), (67,235,255,255), max(2,int(4*scale)))
                    _rgba_ellipse(canvas, render_size, render_size, *pt(91+attack_reach*4, shoulder_y-12), max(2,int(3*scale)), max(2,int(3*scale)), (235,255,255,255))
                elif character_type == "skeleton":
                    _rgba_line(canvas, render_size, render_size, *pt(75, shoulder_y-2), *pt(89+attack_reach*4, shoulder_y-19), (232,225,198,255), max(2,int(3*scale)))
                    _rgba_ellipse(canvas, render_size, render_size, *pt(89+attack_reach*4, shoulder_y-19), max(2,int(3*scale)), max(2,int(3*scale)), (255,248,222,255))
                elif character_type == "fox":
                    _rgba_line(canvas, render_size, render_size, *pt(73, shoulder_y-8), *pt(88+attack_reach*3, shoulder_y-23), (255,225,164,255), max(2,int(2*scale)))
                    _rgba_line(canvas, render_size, render_size, *pt(77, shoulder_y-3), *pt(91+attack_reach*3, shoulder_y-18), (255,170,107,220), max(1,int(scale)))
                elif character_type == "slime":
                    _rgba_ellipse(canvas, render_size, render_size, *pt(87+attack_reach*4, shoulder_y-12), max(3,int(6*scale)), max(3,int(6*scale)), (123,232,165,220), (225,255,230,255), max(1,int(scale)))
            # Downsample the antialiased render without requiring Pillow or a GPU.
            if supersample == 2:
                frame_pixels = bytearray(size*size*4)
                for sy in range(size):
                    for sx in range(size):
                        dst_px = (sy*size+sx)*4
                        samples = ((sy*2)*render_size+sx*2, (sy*2)*render_size+sx*2+1,
                                   (sy*2+1)*render_size+sx*2, (sy*2+1)*render_size+sx*2+1)
                        for channel in range(4):
                            frame_pixels[dst_px+channel] = sum(canvas[source*4+channel] for source in samples)//4
            else:
                frame_pixels = canvas
            # Copy final-resolution frame to the atlas and derive its normal map
            # from the exact exported alpha silhouette, not the supersample buffer.
            ox, oy = frame*size, row*size
            for y in range(size):
                src = y*size*4; dst = ((oy+y)*sheet_w+ox)*4
                sheet[dst:dst+size*4] = frame_pixels[src:src+size*4]
            if normal is not None:
                for y in range(size):
                    for x in range(size):
                        ci = (y*size+x)*4
                        if not frame_pixels[ci+3]:
                            continue
                        def aat(ax: int, ay: int) -> float:
                            if ax < 0 or ay < 0 or ax >= size or ay >= size: return 0.0
                            return frame_pixels[(ay*size+ax)*4+3] / 255.0
                        dx = aat(x-1,y)-aat(x+1,y); dy = aat(x,y-1)-aat(x,y+1)
                        nx, ny, nz = dx*.45, dy*.45, 1.0
                        length = math.sqrt(nx*nx+ny*ny+nz*nz)
                        normal[dst+x*4:dst+x*4+4] = bytes((int((nx/length*.5+.5)*255), int((ny/length*.5+.5)*255), int((nz/length*.5+.5)*255), 255))
            # Record measured visual geometry from the exact exported RGBA frame.
            # This gives engines and downstream QA a truthful per-pose visual bound
            # instead of assuming every animation frame occupies the same rectangle.
            min_x = min_y = size
            max_x = max_y = -1
            opaque_pixels = 0
            for py in range(size):
                for px in range(size):
                    if frame_pixels[(py*size+px)*4+3] > 0:
                        opaque_pixels += 1
                        min_x = min(min_x, px); min_y = min(min_y, py)
                        max_x = max(max_x, px); max_y = max(max_y, py)
            visual_bounds = [min_x, min_y, max_x, max_y] if opaque_pixels else None
            frame_records.append({
                "clip": clip, "frame": frame, "x": ox, "y": oy, "width": size, "height": size,
                "duration_ms": 100 if clip == "run" else 140 if clip == "attack" else 180,
                "pivot": [size//2, int(size*.86)],
                "hitbox": {"x": int(size*.28), "y": int(size*.12), "width": int(size*.44), "height": int(size*.72)},
                "visual_bounds": visual_bounds,
                "opaque_pixel_count": opaque_pixels,
                "opaque_coverage_pct": round(100 * opaque_pixels / (size * size), 4),
            })
    sheet_path = out / "character_spritesheet.png"
    write_png_rgba(sheet_path, sheet_w, sheet_h, sheet)
    normal_path = None
    if normal is not None:
        normal_path = out / "character_normal.png"
        write_png_rgba(normal_path, sheet_w, sheet_h, normal)
    manifest = {"schema": "nodo.graphics.2d-sprite-animation.v1", "asset_id": safe_id, "character_type": character_type, "style": style, "seed": seed,
        "frame_size": [size,size], "sheet_size": [sheet_w,sheet_h], "columns": columns, "rows": rows,
        "rendering": {"supersampling": supersample, "antialiasing": style == "stylized", "normal_map_matches_exported_alpha": bool(include_normal_map), "seeded_palette_variation": True, "per_frame_visual_metrics": True},
        "motion_profile": {"idle": "looped breathing and blink", "run": "opposed arm/leg swing with alternating foot lift and tail sway", "jump": "takeoff-apex-landing pose sequence", "attack": "windup-impact-recovery with character-specific weapon/effect silhouette"},
        "animations": {name: {"frames": count, "loop": name != "attack", "fps": 10 if name == "run" else 7} for name,count in clips.items()},
        "frames": frame_records, "files": {"spritesheet": f"assets/2d/{safe_id}/character_spritesheet.png", "normal_map": f"assets/2d/{safe_id}/character_normal.png" if normal_path else None},
        "import_guidance": {"filter": "nearest for pixel_art, linear for stylized", "mipmaps": False, "premultiplied_alpha": False, "pivot_origin": "bottom_center", "engine_animation": "Create one animation per clip from frame records; use the recorded pivot and hitbox metadata."},
        "limitations": "Procedural starter sprite, not hand-authored production character art. Review silhouettes, animation arcs, palette and per-frame hitboxes in the target engine."}
    (out / "sprite_animation.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False)+"\n", encoding="utf-8")
    return {"created": True, "asset_id": safe_id, "character_type": character_type, "style": style,
        "frame_count": len(frame_records), "animation_count": len(clips), "sheet_size": [sheet_w,sheet_h],
        "files": manifest["files"], "manifest": f"assets/2d/{safe_id}/sprite_animation.json",
        "rendering": manifest["rendering"], "scope": manifest["limitations"]}


def audit_2d_level_playability(project: Path, relative_path: Any, max_jump_tiles: Any = 8.0, max_horizontal_tiles: Any = 10.0, max_drop_tiles: Any = 12.0) -> dict[str, Any]:
    """Heuristic platform reachability audit; actual controller physics remain authoritative."""
    if not isinstance(relative_path, str) or not relative_path or "\\" in relative_path or ".." in Path(relative_path).parts or Path(relative_path).is_absolute():
        raise GraphicsLabError("relative_path must be a safe project-relative JSON path.")
    limits = (max_jump_tiles, max_horizontal_tiles, max_drop_tiles)
    if any(isinstance(v, bool) or not isinstance(v, (int,float)) or not math.isfinite(v) or v <= 0 or v > 64 for v in limits):
        raise GraphicsLabError("jump, horizontal and drop limits must be finite positive numbers up to 64 tiles.")
    path = project / relative_path
    if not path.is_file() or path.is_symlink() or path.stat().st_size > 2*1024*1024:
        raise GraphicsLabError("Level manifest is missing, symlinked or larger than 2 MiB.")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise GraphicsLabError("Could not read a valid level layout JSON.") from exc
    schema = data.get("schema")
    if schema not in {"nodo.graphics.2d-level-layout.v1", "nodo.graphics.2d-tiled-map.v1"}:
        raise GraphicsLabError("The file is not a supported NODO 2D level/Tiled manifest.")
    size = data.get("grid_size_tiles")
    grid = data.get("grid")
    if not isinstance(size,list) or len(size)!=2 or not isinstance(grid,list) or len(grid)!=size[1] or any(not isinstance(row,list) or len(row)!=size[0] for row in grid):
        raise GraphicsLabError("Level grid dimensions do not match its manifest.")
    width,height = size
    platforms = data.get("platforms", [])
    ground_surfaces = data.get("ground_surface_segments", []) if schema == "nodo.graphics.2d-tiled-map.v1" else []
    surfaces = []
    for index, item in enumerate(ground_surfaces):
        if isinstance(item, dict):
            try:
                x, y, w = int(item["x"]), int(item["y"]), int(item["width"])
            except (KeyError, TypeError, ValueError):
                continue
            if w > 0 and 0 <= x < width and 0 <= y < height and x + w <= width:
                surfaces.append({"id": f"ground_{index}", "x": x, "y": y, "width": w})
    if not surfaces:
        surfaces = [{"id":"ground","x":0,"y":height-2,"width":width}]
    for index, item in enumerate(platforms):
        if not isinstance(item,dict): continue
        try:
            x,y,w = int(item["x"]),int(item["y"]),int(item["width"])
        except (KeyError,TypeError,ValueError): continue
        if w > 0 and 0 <= x < width and 0 <= y < height and x+w <= width:
            surfaces.append({"id":f"platform_{index}","x":x,"y":y,"width":w})
    spawn = data.get("player_spawn"); exit_pos = data.get("exit")
    if not isinstance(spawn,list) or len(spawn)!=2 or not isinstance(exit_pos,list) or len(exit_pos)!=2:
        raise GraphicsLabError("Level is missing player_spawn or exit coordinates.")
    def support_for(x: int, y_above: int) -> int | None:
        candidates = [i for i,s in enumerate(surfaces) if s["x"] <= x < s["x"]+s["width"] and s["y"] == y_above+1]
        return candidates[0] if candidates else None
    start = support_for(int(spawn[0]), int(spawn[1]))
    goal = support_for(int(exit_pos[0]), int(exit_pos[1]))
    adjacency: dict[int,list[dict[str,Any]]] = {i:[] for i in range(len(surfaces))}
    for i,a in enumerate(surfaces):
        for j,b in enumerate(surfaces):
            if i == j: continue
            gap = max(0, b["x"]-(a["x"]+a["width"]), a["x"]-(b["x"]+b["width"]))
            rise = a["y"]-b["y"]
            drop = b["y"]-a["y"]
            if gap <= float(max_horizontal_tiles) and rise <= float(max_jump_tiles) and drop <= float(max_drop_tiles):
                adjacency[i].append({"to":j,"gap_tiles":gap,"rise_tiles":max(0,rise),"drop_tiles":max(0,drop)})
    visited: set[int] = set(); queue = deque([start] if start is not None else [])
    while queue:
        current = queue.popleft()
        if current in visited: continue
        visited.add(current)
        for edge in adjacency[current]:
            if edge["to"] not in visited: queue.append(edge["to"])
    reachable = goal is not None and goal in visited
    hazards = data.get("hazards", [])
    hazard_count = len(hazards) if isinstance(hazards,list) else 0
    disconnected = [surfaces[i]["id"] for i in range(len(surfaces)) if i not in visited]
    findings = []
    if start is None: findings.append({"severity":"critical","code":"spawn_without_support","message":"The player spawn does not sit immediately above a solid support surface."})
    if goal is None: findings.append({"severity":"critical","code":"exit_without_support","message":"The exit does not sit immediately above a solid support surface."})
    if start is not None and goal is not None and not reachable: findings.append({"severity":"high","code":"exit_unreachable_heuristic","message":"No platform route connects spawn to exit within the configured jump envelope."})
    if len(disconnected)>1: findings.append({"severity":"info","code":"disconnected_platforms","count":len(disconnected),"message":"Some surfaces are unreachable from the spawn under the current movement envelope."})
    report = {"schema":"nodo.graphics.2d-playability-audit.v1","status":"needs_review" if any(x["severity"] in {"critical","high"} for x in findings) else ("passed_with_notes" if findings else "passed"),
        "project_file":relative_path,"surface_count":len(surfaces),"reachable_surface_count":len(visited),"unreachable_surfaces":disconnected,
        "spawn_surface":surfaces[start]["id"] if start is not None else None,"exit_surface":surfaces[goal]["id"] if goal is not None else None,
        "exit_reachable_heuristic":bool(reachable),"hazard_count":hazard_count,"movement_envelope":{"max_jump_tiles":float(max_jump_tiles),"max_horizontal_tiles":float(max_horizontal_tiles),"max_drop_tiles":float(max_drop_tiles)},
        "findings":findings,"method":"platform-graph reachability heuristic; no controller physics simulation",
        "limitations":"Does not model velocity, gravity, collision shapes, player size, moving platforms or input timing. Test the actual game controller before shipping."}
    report_dir = project / "docs" / "graphics" / Path(relative_path).stem
    report_dir.mkdir(parents=True, exist_ok=True)
    (report_dir / "playability_audit.json").write_text(json.dumps(report,indent=2,ensure_ascii=False)+"\n",encoding="utf-8")
    return report


class _ObjBuilder:
    def __init__(self) -> None:
        self.vertices: list[tuple[float,float,float]] = []
        self.faces: list[tuple[str,tuple[int,...]]] = []
        self.objects: list[dict[str,Any]] = []
    def add_mesh(self, name: str, material: str, vertices: list[tuple[float,float,float]], faces: list[tuple[int,...]], kind: str, normal_mode: str = "flat") -> None:
        base = len(self.vertices)+1
        vertex_start = len(self.vertices)
        face_start = len(self.faces)
        # Closed primitive meshes use signed volume to normalize winding.
        # Positive signed volume corresponds to outward-facing triangles under
        # the OBJ right-hand convention. Degenerate/open meshes are left intact.
        signed_volume = 0.0
        valid_closed_candidate = bool(vertices and faces) and all(len(face) >= 3 for face in faces)
        if valid_closed_candidate:
            for face in faces:
                if any(index < 0 or index >= len(vertices) for index in face):
                    raise GraphicsLabError("OBJ mesh face references an invalid vertex.")
                p0 = vertices[face[0]]
                for offset in range(1, len(face) - 1):
                    p1, p2 = vertices[face[offset]], vertices[face[offset + 1]]
                    cross = (p1[1]*p2[2]-p1[2]*p2[1], p1[2]*p2[0]-p1[0]*p2[2], p1[0]*p2[1]-p1[1]*p2[0])
                    signed_volume += (p0[0]*cross[0] + p0[1]*cross[1] + p0[2]*cross[2]) / 6.0
        oriented_faces = [tuple(reversed(face)) for face in faces] if signed_volume < -1e-10 else [tuple(face) for face in faces]
        self.vertices.extend(vertices)
        self.faces.extend((material,tuple(base+i for i in face)) for face in oriented_faces)
        if vertices:
            minimum=[min(v[a] for v in vertices) for a in range(3)]; maximum=[max(v[a] for v in vertices) for a in range(3)]
            if normal_mode not in {"flat", "smooth", "cylinder"}:
                raise GraphicsLabError("Unsupported OBJ normal mode.")
            self.objects.append({"name":name,"kind":kind,"material":material,"normal_mode":normal_mode,"vertex_start":vertex_start,"vertex_count":len(vertices),"face_start":face_start,"face_count":len(faces),"bounds":{"min":[round(v,4) for v in minimum],"max":[round(v,4) for v in maximum]}})
    def box(self, name: str, material: str, x: float,y: float,z: float,sx: float,sy: float,sz: float, kind: str="detail") -> None:
        vertices=[(x-sx/2,y,z-sz/2),(x+sx/2,y,z-sz/2),(x+sx/2,y+sy,z-sz/2),(x-sx/2,y+sy,z-sz/2),(x-sx/2,y,z+sz/2),(x+sx/2,y,z+sz/2),(x+sx/2,y+sy,z+sz/2),(x-sx/2,y+sy,z+sz/2)]
        self.add_mesh(name,material,vertices,[(0,3,2,1),(4,5,6,7),(0,1,5,4),(3,7,6,2),(0,4,7,3),(1,2,6,5)],kind)
    def cylinder(self,name: str,material: str,x:float,y:float,z:float,r0:float,r1:float,height:float,segments:int=12,kind:str="cylinder") -> None:
        vertices=[]
        for yy,rr in ((y,r0),(y+height,r1)):
            for i in range(segments):
                angle=math.tau*i/segments
                vertices.append((x+math.cos(angle)*rr,yy,z+math.sin(angle)*rr))
        faces=[]
        for i in range(segments):
            j=(i+1)%segments
            faces.append((i,j,segments+j,segments+i))
        faces.append(tuple(reversed(range(segments)))); faces.append(tuple(range(segments,segments*2)))
        self.add_mesh(name,material,vertices,faces,kind,"cylinder")
    def sphere(self,name:str,material:str,x:float,y:float,z:float,rx:float,ry:float,rz:float,segments:int=12,rings:int=8,kind:str="organic_detail",roughness_seed:float=0.0) -> None:
        segments=max(6,int(segments)); rings=max(4,int(rings))
        vertices=[(x,y+ry,z)]
        for ring in range(1,rings):
            phi=math.pi*ring/rings
            for seg in range(segments):
                theta=math.tau*seg/segments
                jitter=1.0+roughness_seed*math.sin(theta*3+phi*4)*math.sin(phi*5)
                vertices.append((x+math.sin(phi)*math.cos(theta)*rx*jitter,y+math.cos(phi)*ry*jitter,z+math.sin(phi)*math.sin(theta)*rz*jitter))
        bottom_index=len(vertices)
        vertices.append((x,y-ry,z))
        faces=[]
        first_ring=1
        for seg in range(segments):
            faces.append((0,first_ring+seg,first_ring+(seg+1)%segments))
        for ring in range(rings-2):
            a0=1+ring*segments; b0=a0+segments
            for seg in range(segments):
                nxt=(seg+1)%segments
                faces.append((a0+seg,b0+seg,b0+nxt,a0+nxt))
        last_ring=1+(rings-2)*segments
        for seg in range(segments):
            faces.append((last_ring+seg,bottom_index,last_ring+(seg+1)%segments))
        self.add_mesh(name,material,vertices,faces,kind,"smooth")
    def torus(self,name:str,material:str,x:float,y:float,z:float,major:float,minor:float,segments:int=20,tube_segments:int=6,kind:str="trim") -> None:
        vertices=[]
        for i in range(segments):
            a=math.tau*i/segments
            for j in range(tube_segments):
                b=math.tau*j/tube_segments
                rr=major+minor*math.cos(b)
                vertices.append((x+rr*math.cos(a),y+minor*math.sin(b),z+rr*math.sin(a)))
        faces=[]
        for i in range(segments):
            for j in range(tube_segments):
                a=i*tube_segments+j;b=i*tube_segments+(j+1)%tube_segments;c=((i+1)%segments)*tube_segments+(j+1)%tube_segments;d=((i+1)%segments)*tube_segments+j
                faces.append((a,b,c,d))
        self.add_mesh(name,material,vertices,faces,kind,"smooth")


def _export_obj_with_normals(builder: _ObjBuilder, material_library: str) -> tuple[str, int, int]:
    """Export normals and deterministic non-overlapping planar-per-face UV charts.

    Closed primitive winding is normalized by _ObjBuilder.add_mesh. Curved
    surfaces use area-weighted vertex normals; hard faces retain flat normals.
    Each polygon receives its own atlas cell: this is robust and overlap-free,
    but intentionally not a semantic/game-ready unwrap or texture bake.
    """
    def unit(vector: tuple[float, float, float]) -> tuple[float, float, float]:
        length = math.sqrt(sum(component * component for component in vector))
        if length <= 1e-12:
            return (0.0, 1.0, 0.0)
        return tuple(component / length for component in vector)

    def face_vector(face: tuple[int, ...]) -> tuple[float, float, float]:
        points = [builder.vertices[index - 1] for index in face]
        nx = ny = nz = 0.0
        for current, following in zip(points, points[1:] + points[:1]):
            nx += (current[1] - following[1]) * (current[2] + following[2])
            ny += (current[2] - following[2]) * (current[0] + following[0])
            nz += (current[0] - following[0]) * (current[1] + following[1])
        return (nx, ny, nz)

    normal_values: list[tuple[float, float, float]] = []
    face_normal_indices: dict[int, int] = {}
    smooth_vertex_indices: dict[tuple[int, int], int] = {}
    for object_index, item in enumerate(builder.objects):
        start = int(item["face_start"]); stop = start + int(item["face_count"])
        mode = str(item.get("normal_mode", "flat"))
        eligible: dict[int, tuple[float, float, float]] = {}
        accumulated: dict[int, tuple[float, float, float]] = {}
        for face_index in range(start, stop):
            _material, face = builder.faces[face_index]
            raw = face_vector(face)
            normal = unit(raw)
            is_smooth = mode == "smooth" or (mode == "cylinder" and abs(normal[1]) < 0.92)
            if is_smooth:
                eligible[face_index] = raw
                for vertex_index in face:
                    previous = accumulated.get(vertex_index, (0.0, 0.0, 0.0))
                    accumulated[vertex_index] = (previous[0] + raw[0], previous[1] + raw[1], previous[2] + raw[2])
        for vertex_index, raw in accumulated.items():
            smooth_vertex_indices[(object_index, vertex_index)] = len(normal_values) + 1
            normal_values.append(unit(raw))
        for face_index in range(start, stop):
            if face_index not in eligible:
                _material, face = builder.faces[face_index]
                face_normal_indices[face_index] = len(normal_values) + 1
                normal_values.append(unit(face_vector(face)))

    # One atlas cell per polygon, with a 6% inset on every side. UVs are
    # deliberately split at every face boundary to avoid accidental overlap.
    face_total = len(builder.faces)
    columns = max(1, math.ceil(math.sqrt(face_total)))
    rows = max(1, math.ceil(face_total / columns))
    uv_values: list[tuple[float, float]] = []
    face_uv_indices: dict[int, list[int]] = {}
    inset = 0.06
    for face_index, (_material, face) in enumerate(builder.faces):
        points = [builder.vertices[index - 1] for index in face]
        normal = unit(face_vector(face))
        dominant = max(range(3), key=lambda axis: abs(normal[axis]))
        if dominant == 0:
            projected = [(point[1], point[2]) for point in points]
        elif dominant == 1:
            projected = [(point[0], point[2]) for point in points]
        else:
            projected = [(point[0], point[1]) for point in points]
        min_u = min(point[0] for point in projected); max_u = max(point[0] for point in projected)
        min_v = min(point[1] for point in projected); max_v = max(point[1] for point in projected)
        span_u = max(max_u - min_u, 1e-9); span_v = max(max_v - min_v, 1e-9)
        col = face_index % columns; row = face_index // columns
        cell_u = 1.0 / columns; cell_v = 1.0 / rows
        chart_u0 = col * cell_u + inset * cell_u
        chart_v0 = row * cell_v + inset * cell_v
        chart_u_span = cell_u * (1.0 - 2.0 * inset)
        chart_v_span = cell_v * (1.0 - 2.0 * inset)
        corner_indices: list[int] = []
        for pu, pv in projected:
            u = chart_u0 + ((pu - min_u) / span_u) * chart_u_span
            # OBJ UV origin is bottom-left; atlas row 0 is the top row.
            v = 1.0 - (chart_v0 + ((pv - min_v) / span_v) * chart_v_span)
            uv_values.append((u, v))
            corner_indices.append(len(uv_values))
        face_uv_indices[face_index] = corner_indices

    lines = [f"mtllib {material_library}", "o NODO_Prop_Forge"]
    for vertex in builder.vertices:
        lines.append(f"v {vertex[0]:.6f} {vertex[1]:.6f} {vertex[2]:.6f}")
    for u, v in uv_values:
        lines.append(f"vt {u:.7f} {v:.7f}")
    for normal in normal_values:
        lines.append(f"vn {normal[0]:.7f} {normal[1]:.7f} {normal[2]:.7f}")

    active_material = None
    active_smoothing = None
    object_face_ranges = sorted(
        ((int(item["face_start"]), int(item["face_start"]) + int(item["face_count"]), index, item)
         for index, item in enumerate(builder.objects)), key=lambda entry: entry[0]
    )
    for start, stop, object_index, item in object_face_ranges:
        mode = str(item.get("normal_mode", "flat"))
        smoothing = "1" if mode in {"smooth", "cylinder"} else "off"
        if smoothing != active_smoothing:
            lines.append("s " + smoothing)
            active_smoothing = smoothing
        for face_index in range(start, stop):
            material, face = builder.faces[face_index]
            if material != active_material:
                lines.append("usemtl " + material)
                active_material = material
            tokens = []
            smooth_face = face_index not in face_normal_indices
            for corner, vertex_index in enumerate(face):
                normal_index = smooth_vertex_indices.get((object_index, vertex_index)) if smooth_face else None
                if normal_index is None:
                    normal_index = face_normal_indices[face_index]
                uv_index = face_uv_indices[face_index][corner]
                tokens.append(f"{vertex_index}/{uv_index}/{normal_index}")
            lines.append("f " + " ".join(tokens))
    return "\n".join(lines) + "\n", len(normal_values), len(uv_values)


def generate_3d_prop_forge(project: Path, asset_id: Any, prop_type: Any = "sci_fi_crate", quality: Any = "standard", seed: Any = 1337) -> dict[str, Any]:
    safe_id = _slug(asset_id)
    allowed = {"sci_fi_crate", "barrel", "street_lamp", "pine_tree", "broadleaf_tree", "rock_cluster", "fantasy_arch", "energy_crystal", "robot_drone"}
    if prop_type not in allowed:
        raise GraphicsLabError("Unsupported prop_type: " + ", ".join(sorted(allowed)))
    if quality not in {"draft", "standard", "hero"}:
        raise GraphicsLabError("quality must be draft, standard or hero.")
    if isinstance(seed, bool) or not isinstance(seed, int) or not 0 <= seed <= 2**31-1:
        raise GraphicsLabError("seed must be an integer from 0 to 2147483647.")
    out = project / "assets" / "3d" / safe_id
    if out.exists():
        raise GraphicsLabError(f"Prop folder already exists: assets/3d/{safe_id}; choose another asset_id.")
    out.mkdir(parents=True, exist_ok=False)
    rng = random.Random(seed)
    segments = {"draft": 8, "standard": 16, "hero": 24}[quality]
    b = _ObjBuilder()
    # MTL carries diffuse/specular appearance; the manifest also records PBR intent.
    mats = {
        "paint": (0.16, 0.32, 0.48, 0.62, 0.78), "metal": (0.48, 0.54, 0.60, 0.32, 0.88),
        "trim": (0.82, 0.48, 0.16, 0.40, 0.70), "wood": (0.34, 0.19, 0.09, 0.86, 0.0),
        "bark": (0.22, 0.12, 0.06, 0.94, 0.0), "leaf": (0.12, 0.32, 0.14, 0.90, 0.0),
        "leaf_light": (0.22, 0.44, 0.19, 0.84, 0.0), "stone": (0.39, 0.40, 0.41, 0.92, 0.02),
        "glow": (0.08, 0.65, 0.88, 0.28, 0.22), "glass": (0.08, 0.38, 0.52, 0.18, 0.08),
    }
    collisions: list[dict[str, Any]] = []
    if prop_type == "sci_fi_crate":
        b.box("crate_core", "paint", 0, 0, 0, 2.4, 2.2, 2.0, "hard_surface_core")
        for x in (-1.12, 1.12):
            for z in (-0.92, 0.92):
                b.box(f"corner_post_{x}_{z}", "metal", x, 0.04, z, 0.22, 2.28, 0.22, "reinforced_corner")
                b.sphere(f"bolt_{x}_{z}", "trim", x, 1.82, z, 0.09, 0.09, 0.09, segments, 6, "fastener")
        for index, y in enumerate((0.42, 1.10, 1.78)):
            b.box(f"front_rib_{index}", "metal", 0, y, 1.02, 2.05, 0.12, 0.12, "panel_rib")
        b.box("energy_label", "glow", 0, 1.48, 1.035, 0.72, 0.22, 0.035, "emissive_label")
        collisions = [{"shape": "box", "center": [0, 1.1, 0], "size": [2.5, 2.3, 2.1]}]
    elif prop_type == "barrel":
        for index in range(9):
            y = index * 0.24
            radius = 0.54 + 0.14 * math.sin((index / 8) * math.pi)
            b.cylinder(f"barrel_body_band_{index}", "wood", 0, y, 0, radius, radius + 0.012, 0.245, segments, "barrel_stave_band")
        for index, y in enumerate((0.22, 0.58, 1.34, 1.70)):
            b.torus(f"iron_hoop_{index}", "metal", 0, y, 0, 0.61, 0.045, segments, 6, "iron_hoop")
        b.cylinder("top_lid", "wood", 0, 1.90, 0, 0.57, 0.57, 0.09, segments, "lid")
        b.box("lid_cross_brace", "trim", 0, 1.99, 0, 0.9, 0.045, 0.12, "lid_brace")
        collisions = [{"shape": "cylinder", "center": [0, 0.98, 0], "radius": 0.72, "height": 2.05}]
    elif prop_type == "street_lamp":
        b.box("base_plinth", "metal", 0, 0, 0, 1.1, 0.24, 1.1)
        b.cylinder("pole", "metal", 0, 0.22, 0, 0.11, 0.085, 4.2, segments * 2)
        b.torus("base_ring", "trim", 0, 0.35, 0, 0.18, 0.035, segments, 6)
        b.box("lamp_housing", "metal", 0, 4.33, 0, 0.92, 0.48, 0.72)
        b.box("lamp_glass_front", "glow", 0, 4.34, 0.371, 0.72, 0.3, 0.025, "emissive_light")
        b.box("lamp_roof", "trim", 0, 4.62, 0, 1.08, 0.12, 0.88)
        collisions = [{"shape": "capsule", "center": [0, 2.2, 0], "radius": 0.14, "height": 4.2}, {"shape": "box", "center": [0, 4.4, 0], "size": [1.1, 0.6, 0.9]}]
    elif prop_type in {"pine_tree", "broadleaf_tree"}:
        trunk_height = 6.0 if prop_type == "pine_tree" else 4.5
        b.cylinder("main_trunk", "bark", 0, 0, 0, 0.52, 0.22, trunk_height, segments * 2, "tapered_trunk")
        if prop_type == "pine_tree":
            for index in range(5):
                y = 1.6 + index * 0.85
                radius = 2.0 - index * 0.27
                b.cylinder(f"pine_tier_{index}", "leaf" if index % 2 else "leaf_light", 0, y, 0, radius, 0.02, 2.0, segments * 2, "layered_conifer_crown")
        else:
            for index in range(9):
                angle = index * math.tau / 9
                x, z = math.cos(angle) * 1.15, math.sin(angle) * 1.15
                b.cylinder(f"branch_{index}", "bark", x * 0.4, 2.2, z * 0.4, 0.14, 0.06, 1.9, 8, "branch")
                b.sphere(f"foliage_cluster_{index}", "leaf" if index % 3 else "leaf_light", x, 3.4 + rng.uniform(-0.35, 0.35), z, 1.15, 1.05, 1.1, segments, 10, "organic_foliage", 0.055)
            b.sphere("upper_crown", "leaf_light", 0, 5.0, 0, 1.25, 1.15, 1.25, segments, 10, "organic_foliage", 0.04)
        collisions = [{"shape": "capsule", "center": [0, trunk_height / 2, 0], "radius": 0.42, "height": trunk_height}]
    elif prop_type == "rock_cluster":
        for index in range(7):
            x, z, y = rng.uniform(-1.2, 1.2), rng.uniform(-1.0, 1.0), rng.uniform(0.1, 0.55)
            sx, sy, sz = rng.uniform(0.45, 1.0), rng.uniform(0.4, 1.1), rng.uniform(0.45, 1.0)
            b.sphere(f"rock_{index}", "stone", x, y, z, sx, sy, sz, segments, max(6, segments // 2), "displaced_rock", 0.12)
            collisions.append({"shape": "sphere", "center": [round(x, 3), round(y, 3), round(z, 3)], "radius": round(max(sx, sy, sz), 3)})
    elif prop_type == "fantasy_arch":
        b.box("left_pier", "stone", -1.35, 0, 0, 0.68, 3.4, 0.9, "stone_pier")
        b.box("right_pier", "stone", 1.35, 0, 0, 0.68, 3.4, 0.9, "stone_pier")
        for index in range(13):
            angle = math.pi * index / 12
            x, y = math.cos(angle) * 1.35, 3.0 + math.sin(angle) * 1.35
            b.box(f"arch_stone_{index}", "stone", x, y, 0, 0.48, 0.52, 0.96, "arch_voussoir")
        b.box("keystone", "trim", 0, 4.42, 0, 0.62, 0.65, 1.02, "keystone")
        collisions = [{"shape": "box", "center": [-1.35, 1.7, 0], "size": [0.72, 3.5, 1.0]}, {"shape": "box", "center": [1.35, 1.7, 0], "size": [0.72, 3.5, 1.0]}]
    elif prop_type == "energy_crystal":
        for index in range(5):
            angle = index * math.tau / 5
            x, z = math.cos(angle) * 0.5, math.sin(angle) * 0.5
            b.cylinder(f"crystal_shard_{index}", "glow", x, 0.35, z, 0.34, 0.015, rng.uniform(2.2, 3.8), 6, "faceted_crystal")
        b.cylinder("crystal_base", "metal", 0, 0, 0, 1.1, 0.75, 0.35, segments, "pedestal")
        collisions = [{"shape": "capsule", "center": [0, 1.7, 0], "radius": 0.8, "height": 3.5}]
    else:  # robot drone
        b.sphere("drone_body", "metal", 0, 1.35, 0, 1.0, 0.52, 0.78, segments, 12, "hard_surface_ellipsoid")
        b.sphere("front_sensor", "glow", 0, 1.38, 0.72, 0.34, 0.22, 0.16, segments, 8, "sensor")
        for index in range(4):
            angle = math.pi / 4 + index * math.pi / 2
            x, z = math.cos(angle) * 1.15, math.sin(angle) * 1.15
            b.cylinder(f"rotor_arm_{index}", "metal", x * 0.35, 1.32, z * 0.35, 0.12, 0.09, 1.15, 10, "arm")
            b.torus(f"rotor_ring_{index}", "trim", x, 1.55, z, 0.42, 0.045, segments, 6, "rotor_guard")
            b.sphere(f"rotor_hub_{index}", "glow", x, 1.55, z, 0.13, 0.09, 0.13, 10, 6, "hub")
        collisions = [{"shape": "sphere", "center": [0, 1.35, 0], "radius": 1.35}]

    obj_path, mtl_path = out / "prop.obj", out / "prop.mtl"
    # Keep one OBJ object so parsers that scope vertex indices per object do
    # not misread the global indices emitted below. Semantic sub-objects remain
    # available in prop_manifest.json with their own ranges and bounds.
    obj_text, normal_count, uv_count = _export_obj_with_normals(b, mtl_path.name)
    obj_path.write_text(obj_text, encoding="utf-8")
    mtl_lines = []
    for name, (red, green, blue, roughness, metallic) in mats.items():
        specular = max(0.02, 1 - roughness) * 0.25
        mtl_lines.extend([f"newmtl {name}", f"Kd {red:.4f} {green:.4f} {blue:.4f}", f"Ks {specular:.4f} {specular:.4f} {specular:.4f}", f"Ns {max(2, (1-roughness)*96):.2f}", f"# metallic={metallic:.3f} roughness={roughness:.3f}", ""])
    mtl_path.write_text("\n".join(mtl_lines), encoding="utf-8")
    manifest = {
        "schema": "nodo.graphics.3d-prop-forge.v1", "asset_id": safe_id, "prop_type": prop_type, "quality": quality, "seed": seed, "up_axis": "Y",
        "files": {"obj": f"assets/3d/{safe_id}/prop.obj", "mtl": f"assets/3d/{safe_id}/prop.mtl", "collisions": f"assets/3d/{safe_id}/collision_proxies.json"},
        "objects": b.objects, "object_count": len(b.objects), "vertex_count": len(b.vertices), "face_count": len(b.faces),
        "normal_export": {"generated": True, "normal_vectors": normal_count, "face_corner_reference": "position/uv/normal", "smoothing_policy": "area-weighted curved surfaces; cylinder sidewalls smooth with planar caps; hard surfaces flat"},
        "uv_export": {"generated": True, "uv_coordinates": uv_count, "face_corner_references": sum(len(face) for _material, face in b.faces), "chart_count": len(b.faces), "strategy": "deterministic planar projection, one inset atlas cell per polygon", "overlap_policy": "distinct non-overlapping atlas cell per polygon", "limitations": "Conservative per-face atlas; UV seams are extensive and texel density is not optimized. Re-unwrap for hero assets or baked textures."},
        "collision_proxies": collisions, "material_library": {name: {"base_color": values[:3], "roughness": values[3], "metallic": values[4]} for name, values in mats.items()},
        "lod_guidance": "Create LODs preserving silhouette, material boundaries, hard edges and interaction points; collision proxies remain independent of visual geometry.",
        "limitations": "Procedural editable source mesh with provisional MTL materials and conservative per-face UV charts. No texture baking, production rig, exact physics hull or cinematic render is generated. Re-unwrap hero assets and validate normals, materials, scale and collisions in the target DCC/engine."
    }
    (out / "collision_proxies.json").write_text(json.dumps({"schema": "nodo.graphics.collision-proxies.v1", "asset_id": safe_id, "proxies": collisions}, indent=2) + "\n", encoding="utf-8")
    (out / "prop_manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return {"created": True, "asset_id": safe_id, "prop_type": prop_type, "quality": quality, "object_count": len(b.objects), "vertex_count": len(b.vertices), "face_count": len(b.faces), "normal_count": normal_count, "uv_count": uv_count, "uv_status": "generated_per_face_atlas", "files": manifest["files"], "manifest": f"assets/3d/{safe_id}/prop_manifest.json", "limitations": manifest["limitations"]}


def generate_3d_rig_blueprint(project: Path, asset_id: Any, rig_type: Any = "humanoid", detail: Any = "advanced") -> dict[str, Any]:
    safe_id = _slug(asset_id)
    if rig_type not in {"humanoid", "quadruped", "bird", "mechanical"}:
        raise GraphicsLabError("rig_type must be humanoid, quadruped, bird or mechanical.")
    if detail not in {"standard", "advanced"}:
        raise GraphicsLabError("detail must be standard or advanced.")
    out = project / "docs" / "rigging" / safe_id
    if out.exists():
        raise GraphicsLabError(f"Rig blueprint already exists: docs/rigging/{safe_id}.")
    out.mkdir(parents=True, exist_ok=False)
    skeletons = {
        "humanoid": [("root", None), ("pelvis", "root"), ("spine_01", "pelvis"), ("spine_02", "spine_01"), ("chest", "spine_02"), ("neck", "chest"), ("head", "neck"), ("clavicle_l", "chest"), ("upper_arm_l", "clavicle_l"), ("forearm_l", "upper_arm_l"), ("hand_l", "forearm_l"), ("clavicle_r", "chest"), ("upper_arm_r", "clavicle_r"), ("forearm_r", "upper_arm_r"), ("hand_r", "forearm_r"), ("thigh_l", "pelvis"), ("shin_l", "thigh_l"), ("foot_l", "shin_l"), ("thigh_r", "pelvis"), ("shin_r", "thigh_r"), ("foot_r", "shin_r")],
        "quadruped": [("root", None), ("pelvis", "root"), ("spine_01", "pelvis"), ("spine_02", "spine_01"), ("chest", "spine_02"), ("neck", "chest"), ("head", "neck"), ("tail_01", "pelvis"), ("tail_02", "tail_01"), ("tail_03", "tail_02"), ("front_leg_l_upper", "chest"), ("front_leg_l_lower", "front_leg_l_upper"), ("front_leg_l_paw", "front_leg_l_lower"), ("front_leg_r_upper", "chest"), ("front_leg_r_lower", "front_leg_r_upper"), ("front_leg_r_paw", "front_leg_r_lower"), ("hind_leg_l_upper", "pelvis"), ("hind_leg_l_lower", "hind_leg_l_upper"), ("hind_leg_l_paw", "hind_leg_l_lower"), ("hind_leg_r_upper", "pelvis"), ("hind_leg_r_lower", "hind_leg_r_upper"), ("hind_leg_r_paw", "hind_leg_r_lower")],
        "bird": [("root", None), ("body", "root"), ("neck", "body"), ("head", "neck"), ("beak", "head"), ("wing_l_root", "body"), ("wing_l_mid", "wing_l_root"), ("wing_l_tip", "wing_l_mid"), ("wing_r_root", "body"), ("wing_r_mid", "wing_r_root"), ("wing_r_tip", "wing_r_mid"), ("tail_root", "body"), ("tail_tip", "tail_root"), ("leg_l", "body"), ("foot_l", "leg_l"), ("leg_r", "body"), ("foot_r", "leg_r")],
        "mechanical": [("root", None), ("chassis", "root"), ("sensor_head", "chassis"), ("arm_l_base", "chassis"), ("arm_l_upper", "arm_l_base"), ("arm_l_forearm", "arm_l_upper"), ("arm_l_tool", "arm_l_forearm"), ("arm_r_base", "chassis"), ("arm_r_upper", "arm_r_base"), ("arm_r_forearm", "arm_r_upper"), ("arm_r_tool", "arm_r_forearm"), ("leg_l_hip", "chassis"), ("leg_l_knee", "leg_l_hip"), ("leg_l_foot", "leg_l_knee"), ("leg_r_hip", "chassis"), ("leg_r_knee", "leg_r_hip"), ("leg_r_foot", "leg_r_knee")],
    }
    bones = [{"name": name, "parent": parent, "rest_transform": {"translation": [0, 0, 0], "rotation_euler_degrees": [0, 0, 0], "scale": [1, 1, 1]}, "deform": name != "root" and not name.endswith("_tool")} for name, parent in skeletons[rig_type]]
    clips = {"idle": {"duration_seconds": 2.0, "loop": True, "tracks": ["breathing", "subtle body sway", "micro-look"]}, "walk": {"duration_seconds": 1.0, "loop": True, "tracks": ["alternating limbs", "pelvis counter-rotation", "foot plant markers"]}, "run": {"duration_seconds": 0.72, "loop": True, "tracks": ["larger stride", "forward lean", "arm counter-swing"]}, "jump": {"duration_seconds": 0.9, "loop": False, "tracks": ["anticipation", "air pose", "landing compression"]}, "action": {"duration_seconds": 1.1, "loop": False, "tracks": ["anticipation", "primary action", "follow-through", "recovery"]}}
    if rig_type == "bird":
        clips["fly"] = {"duration_seconds": 0.8, "loop": True, "tracks": ["symmetric wing flap", "tail stabilization", "body bob"]}
    if rig_type == "quadruped":
        clips["gallop"] = {"duration_seconds": 0.65, "loop": True, "tracks": ["diagonal gait", "spine flex", "tail counterbalance"]}
    constraints = [{"name": "elbow_limit", "type": "hinge", "axis": "local_x", "range_degrees": [-5, 145]}, {"name": "knee_limit", "type": "hinge", "axis": "local_x", "range_degrees": [-5, 155]}, {"name": "neck_limit", "type": "cone", "swing_degrees": 55}]
    if rig_type == "bird":
        constraints.append({"name": "wing_flap", "type": "hinge", "axis": "local_x", "range_degrees": [-75, 70]})
    manifest = {"schema": "nodo.graphics.rig-blueprint.v1", "asset_id": safe_id, "rig_type": rig_type, "detail": detail, "skeleton": {"root": "root", "bone_count": len(bones), "bones": bones}, "animation_clips": clips, "constraints": constraints, "attachments": ["weapon_socket_r", "hand_socket_l", "back_socket", "head_socket"], "collision_proxy_recommendations": ["capsules for limbs", "ellipsoids for torso/head", "separate trigger volumes for interaction"], "export_targets": ["Godot Skeleton3D", "Unity Humanoid/Generic rig", "Unreal Skeleton + Control Rig planning"], "limitations": "Skeleton/animation blueprint only. No skin weights, vertex groups, mesh-fitted bind pose, IK solver data or finished animation curves are generated. Fit bones and weights in a DCC or target engine."}
    (out / "rig_blueprint.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return {"created": True, "asset_id": safe_id, "rig_type": rig_type, "bone_count": len(bones), "animation_clips": list(clips), "file": f"docs/rigging/{safe_id}/rig_blueprint.json", "limitations": manifest["limitations"]}


def generate_3d_world_partition_plan(project: Path, asset_id: Any, world_size: Any = 4096, cell_size: Any = 256, platform: Any = "desktop", density: Any = "high") -> dict[str, Any]:
    safe_id = _slug(asset_id)
    if isinstance(world_size, bool) or not isinstance(world_size, int) or not 128 <= world_size <= 16384:
        raise GraphicsLabError("world_size must be an integer from 128 to 16384.")
    if isinstance(cell_size, bool) or not isinstance(cell_size, int) or cell_size not in {64, 128, 256, 512, 1024}:
        raise GraphicsLabError("cell_size must be 64, 128, 256, 512 or 1024.")
    if platform not in {"mobile", "desktop", "console"} or density not in {"low", "medium", "high", "ultra"}:
        raise GraphicsLabError("Invalid platform or density.")
    if world_size % cell_size:
        raise GraphicsLabError("world_size must be divisible by cell_size.")
    out = project / "docs" / "graphics" / safe_id
    if out.exists():
        raise GraphicsLabError(f"World partition plan already exists: docs/graphics/{safe_id}.")
    out.mkdir(parents=True, exist_ok=False)
    cells = world_size // cell_size
    target = {"mobile": {"visible_cells": 9, "draw_calls": 70, "triangles": 65000, "texture_mb": 40}, "desktop": {"visible_cells": 25, "draw_calls": 180, "triangles": 350000, "texture_mb": 128}, "console": {"visible_cells": 25, "draw_calls": 160, "triangles": 300000, "texture_mb": 112}}[platform]
    multiplier = {"low": 0.45, "medium": 0.75, "high": 1.0, "ultra": 1.25}[density]
    center = cells // 2
    records = []
    for z in range(cells):
        for x in range(cells):
            ring = max(abs(x - center), abs(z - center))
            records.append({"cell_id": f"cell_{x:03d}_{z:03d}", "grid": [x, z], "origin": [x * cell_size, 0, z * cell_size], "size": [cell_size, cell_size], "streaming_priority": "near" if ring <= 1 else "mid" if ring <= 3 else "far", "representation": "full" if ring <= 1 else "HLOD_or_LOD" if ring <= 3 else "impostor_or_coarse_HLOD", "unload_candidate": ring > 4})
    estimate = {"max_visible_cells": target["visible_cells"], "draw_calls_total_estimate": int(target["visible_cells"] * target["draw_calls"] * multiplier), "triangles_total_estimate": int(target["visible_cells"] * target["triangles"] * multiplier), "texture_memory_mb_estimate": round(target["visible_cells"] * target["texture_mb"] * multiplier, 1), "warning": "Planning estimates only; profile target engine and hardware."}
    manifest = {"schema": "nodo.graphics.world-partition.v1", "asset_id": safe_id, "world_size": world_size, "cell_size": cell_size, "grid_cells": [cells, cells], "cell_count": cells * cells, "platform": platform, "density": density, "heuristic_budget": estimate, "cells": records, "streaming_rules": ["Load near cells asynchronously with bounded concurrency.", "Keep gameplay collision/navigation data available beyond the visual camera frustum.", "Use HLOD for distant building clusters.", "Use impostors only after silhouette and shadow validation.", "Keep persistent actors separate from streamed visual cells."], "limitations": "World partition manifest only; no runtime streaming system, HLOD mesh, impostor bake, occlusion bake or hardware benchmark is generated."}
    (out / "world_partition.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return {"created": True, "asset_id": safe_id, "cell_count": cells * cells, "grid_cells": [cells, cells], "heuristic_budget": estimate, "file": f"docs/graphics/{safe_id}/world_partition.json", "limitations": manifest["limitations"]}


def generate_graphics_budget_plan(project: Path, asset_id: Any, project_type: Any = "game3d", platform: Any = "desktop", quality: Any = "high", target_fps: Any = 60) -> dict[str, Any]:
    safe_id = _slug(asset_id)
    if project_type not in {"game2d", "game3d"}:
        raise GraphicsLabError("project_type must be game2d or game3d.")
    if platform not in {"mobile", "desktop", "console"} or quality not in {"low", "medium", "high", "ultra", "cinematic"}:
        raise GraphicsLabError("Invalid platform or quality.")
    if isinstance(target_fps, bool) or not isinstance(target_fps, int) or not 30 <= target_fps <= 240:
        raise GraphicsLabError("target_fps must be from 30 to 240.")
    out = project / "docs" / "graphics" / safe_id
    if out.exists():
        raise GraphicsLabError(f"Graphics budget plan already exists: docs/graphics/{safe_id}.")
    out.mkdir(parents=True, exist_ok=False)
    frame_ms = 1000.0 / target_fps
    platform_factor = {"mobile": 0.55, "desktop": 1.0, "console": 0.9}[platform]
    quality_factor = {"low": 0.55, "medium": 0.75, "high": 1.0, "ultra": 1.2, "cinematic": 1.35}[quality]
    cpu_share, gpu_share = (0.48, 0.52) if project_type == "game2d" else (0.42, 0.58)
    subsystems = [("gameplay_physics", 0.22, "CPU"), ("animation_skeleton", 0.13, "CPU"), ("AI_navigation", 0.10, "CPU"), ("streaming_draw_submission", 0.12, "CPU"), ("geometry_materials", 0.28, "GPU"), ("shadows_lighting", 0.24, "GPU"), ("post_processing", 0.12, "GPU"), ("transparency_vfx", 0.10, "GPU"), ("ui_composition", 0.04, "GPU")]
    entries = []
    for name, share, processor in subsystems:
        lane = cpu_share if processor == "CPU" else gpu_share
        entries.append({"system": name, "processor": processor, "planning_share": share, "planning_budget_ms": round(frame_ms * lane * share * platform_factor * quality_factor, 3)})
    budgets = {"frame_time_ms": round(frame_ms, 3), "cpu_lane_ms": round(frame_ms * cpu_share, 3), "gpu_lane_ms": round(frame_ms * gpu_share, 3), "platform_quality_scale": round(platform_factor * quality_factor, 3), "recommended_active_lights": {"mobile": 2, "desktop": 8, "console": 6}[platform] if quality in {"low", "medium", "high"} else {"mobile": 3, "desktop": 16, "console": 10}[platform], "recommended_shadow_cascades": 1 if platform == "mobile" else 4 if quality in {"ultra", "cinematic"} else 2}
    manifest = {"schema": "nodo.graphics.frame-budget.v1", "asset_id": safe_id, "project_type": project_type, "platform": platform, "quality": quality, "target_fps": target_fps, "budgets": budgets, "subsystem_guidance": entries, "optimization_order": ["Measure CPU and GPU frame times separately.", "Fix shader/material overdraw and shadow cost.", "Batch static geometry and reduce state changes.", "Stream distant cells and use HLOD/LOD.", "Profile animation, physics and navigation concurrency.", "Validate worst-case combat and camera scenes."], "limitations": "Heuristic starting budget only. Not measured or additive frame-time guarantees. Profile target hardware before shipping."}
    (out / "frame_budget.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return {"created": True, "asset_id": safe_id, "target_fps": target_fps, "frame_time_ms": budgets["frame_time_ms"], "budgets": budgets, "file": f"docs/graphics/{safe_id}/frame_budget.json", "limitations": manifest["limitations"]}


def generate_2d_blob_autotile(project: Path, asset_id: Any, theme: Any = "nature", tile_size: Any = 32, seed: Any = 1337) -> dict[str, Any]:
    """Generate the canonical 47-variant 8-neighbour blob autotile atlas."""
    safe_id = _slug(asset_id)
    themes = {
        "nature": ((72, 128, 65), (104, 162, 83), (43, 83, 48)),
        "dungeon": ((105, 108, 119), (146, 149, 158), (57, 60, 70)),
        "desert": ((190, 143, 78), (223, 181, 105), (124, 82, 42)),
        "sci_fi": ((46, 126, 151), (78, 194, 211), (20, 55, 78)),
        "urban": ((108, 111, 116), (155, 158, 163), (52, 55, 60)),
        "ice": ((108, 164, 194), (187, 225, 238), (46, 91, 128)),
    }
    if theme not in themes:
        raise GraphicsLabError("theme must be nature, dungeon, desert, sci_fi, urban or ice.")
    if isinstance(tile_size, bool) or not isinstance(tile_size, int) or tile_size not in {16, 24, 32, 48, 64}:
        raise GraphicsLabError("tile_size must be 16, 24, 32, 48 or 64.")
    if isinstance(seed, bool) or not isinstance(seed, int) or not 0 <= seed <= 2**31-1:
        raise GraphicsLabError("seed must be an integer from 0 to 2147483647.")
    out = project / "assets" / "2d" / safe_id
    if out.exists():
        raise GraphicsLabError(f"Asset folder already exists: assets/2d/{safe_id}; choose another asset_id.")
    out.mkdir(parents=True, exist_ok=False)
    # Cardinal bits: N,E,S,W; diagonal bits: NE,SE,SW,NW.
    bit = {"north": 0, "east": 1, "south": 2, "west": 3, "north_east": 4, "south_east": 5, "south_west": 6, "north_west": 7}
    diagonal_rules = [(4, 0, 1), (5, 1, 2), (6, 2, 3), (7, 3, 0)]
    masks = [mask for mask in range(256) if all(not (mask & (1 << diag)) or ((mask & (1 << a)) and (mask & (1 << b))) for diag, a, b in diagonal_rules)]
    if len(masks) != 47:
        raise GraphicsLabError("Internal blob-autotile mask generation did not produce 47 variants.")
    base, light, dark = themes[theme]
    columns, rows = 8, 6
    width, height = columns * tile_size, rows * tile_size
    pixels = bytearray(width * height * 4)
    random.Random(seed)
    records = []
    cell = max(2, tile_size // 4)
    for index, mask in enumerate(masks):
        ox, oy = (index % columns) * tile_size, (index // columns) * tile_size
        canvas = bytearray(tile_size * tile_size * 4)
        # Center core and four cardinals.
        _rgba_rect(canvas, tile_size, tile_size, cell, cell, tile_size - 2*cell, tile_size - 2*cell, (*base,255))
        for direction, rect in {
            "north": (cell, 0, tile_size-2*cell, cell+1),
            "east": (tile_size-cell-1, cell, cell+1, tile_size-2*cell),
            "south": (cell, tile_size-cell-1, tile_size-2*cell, cell+1),
            "west": (0, cell, cell+1, tile_size-2*cell),
        }.items():
            if mask & (1 << bit[direction]): _rgba_rect(canvas,tile_size,tile_size,*rect,(*base,255))
        # Diagonal extensions only exist when both adjacent cardinals are connected.
        corners = {
            "north_east": (tile_size-cell,0,cell,cell),
            "south_east": (tile_size-cell,tile_size-cell,cell,cell),
            "south_west": (0,tile_size-cell,cell,cell),
            "north_west": (0,0,cell,cell),
        }
        for name, rect in corners.items():
            if mask & (1 << bit[name]): _rgba_rect(canvas,tile_size,tile_size,*rect,(*base,255))
        # Small deterministic edge highlight gives the swatches readable relief.
        _rgba_line(canvas,tile_size,tile_size,cell,cell,tile_size-cell-1,cell,(*light,255),max(1,tile_size//32))
        _rgba_line(canvas,tile_size,tile_size,cell,cell,cell,tile_size-cell-1,(*light,255),max(1,tile_size//32))
        _rgba_line(canvas,tile_size,tile_size,cell,tile_size-cell-1,tile_size-cell-1,tile_size-cell-1,(*dark,255),max(1,tile_size//32))
        for y in range(tile_size):
            src=y*tile_size*4;dst=((oy+y)*width+ox)*4
            pixels[dst:dst+tile_size*4]=canvas[src:src+tile_size*4]
        records.append({"index":index,"mask":mask,"x":ox,"y":oy,"width":tile_size,"height":tile_size,
            "neighbors":[name for name,idx in bit.items() if mask & (1<<idx)]})
    texture = out / "blob_autotile_47.png"
    write_png_rgba(texture,width,height,pixels)
    manifest = {"schema":"nodo.graphics.2d-blob-autotile.v1","asset_id":safe_id,"theme":theme,"tile_size":tile_size,
        "atlas_size":[width,height],"columns":columns,"rows":rows,"variant_count":len(records),"mask_encoding":bit,
        "diagonal_rule":"A diagonal is valid only when both adjacent cardinal neighbours exist.","tiles":records,
        "engine_import":{"texture_filter":"nearest for pixel art; linear for painted styles","atlas_regions":"Use tile x/y/width/height records; map neighbor mask to the matching tile index.","empty_mask":0},
        "limitations":"Procedural terrain swatches for prototyping; not a hand-painted tileset. Engine-specific RuleTile/TileSet terrain painting and diagonal blending need target-engine integration."}
    (out/"blob_autotile.json").write_text(json.dumps(manifest,indent=2,ensure_ascii=False)+"\n",encoding="utf-8")
    return {"created":True,"asset_id":safe_id,"variant_count":len(records),"tile_size":tile_size,"atlas_size":[width,height],
        "texture":f"assets/2d/{safe_id}/blob_autotile_47.png","manifest":f"assets/2d/{safe_id}/blob_autotile.json",
        "screenshot_base64":__import__("base64").b64encode(texture.read_bytes()).decode("ascii"),"screenshot_mime_type":"image/png",
        "limitations":manifest["limitations"]}


def generate_graphics_style_bible(project: Path, asset_id: Any, project_type: Any = "game3d", visual_style: Any = "stylized_realism", genre: Any = "adventure", engine: Any = "generic", target_platform: Any = "desktop") -> dict[str, Any]:
    """Create a deterministic style bible to keep all generated assets visually coherent."""
    safe_id = _slug(asset_id)
    if project_type not in {"game2d","game3d","hybrid"}:
        raise GraphicsLabError("project_type must be game2d, game3d or hybrid.")
    if visual_style not in {"stylized_realism","grounded_realism","pixel_art","hand_painted","low_poly","anime","retro_futurism","dark_fantasy"}:
        raise GraphicsLabError("Unsupported visual_style.")
    if genre not in {"adventure","action","platformer","horror","rpg","simulation","sci_fi","fantasy"}:
        raise GraphicsLabError("Unsupported genre.")
    if engine not in {"generic","godot4","unity_urp","unreal5","threejs"} or target_platform not in {"desktop","mobile","console"}:
        raise GraphicsLabError("Unsupported engine or target_platform.")
    out=project/"docs"/"art_direction"/safe_id
    if out.exists():raise GraphicsLabError(f"Style bible already exists: docs/art_direction/{safe_id}.")
    out.mkdir(parents=True,exist_ok=False)
    palettes={
        "stylized_realism":{"primary":[45,91,99],"secondary":[195,131,79],"accent":[230,190,104],"shadow":[22,31,39],"highlight":[223,224,207]},
        "grounded_realism":{"primary":[74,91,86],"secondary":[131,119,99],"accent":[184,147,91],"shadow":[25,30,31],"highlight":[211,205,183]},
        "pixel_art":{"primary":[56,106,80],"secondary":[171,107,66],"accent":[241,194,83],"shadow":[25,32,52],"highlight":[232,230,188]},
        "hand_painted":{"primary":[65,115,105],"secondary":[189,124,92],"accent":[236,193,115],"shadow":[43,42,58],"highlight":[231,218,190]},
        "low_poly":{"primary":[64,122,105],"secondary":[185,135,89],"accent":[236,191,95],"shadow":[36,54,63],"highlight":[214,219,190]},
        "anime":{"primary":[61,107,155],"secondary":[203,114,132],"accent":[244,203,111],"shadow":[39,45,77],"highlight":[239,236,225]},
        "retro_futurism":{"primary":[36,111,136],"secondary":[204,92,76],"accent":[238,184,78],"shadow":[19,31,51],"highlight":[197,224,217]},
        "dark_fantasy":{"primary":[72,86,76],"secondary":[126,84,79],"accent":[190,145,82],"shadow":[22,23,29],"highlight":[190,183,160]},
    }
    palette=palettes[visual_style]
    spec={"schema":"nodo.graphics.art-direction-bible.v1","asset_id":safe_id,"project_type":project_type,"visual_style":visual_style,"genre":genre,"engine":engine,"target_platform":target_platform,
      "palette":palette,"shape_language":{"hero":"silhouette readable at gameplay camera distance; strong primary mass and controlled secondary forms","environment":"repeatable modular kit with clear landmark hierarchy; avoid accidental tangencies and z-fighting","props":"consistent bevel width, edge wear and interaction scale","ui":"shared spacing, typography hierarchy, icon stroke and state colors"},
      "material_language":{"metallic_range":[0.0,1.0],"dielectric_metallic":0.0,"roughness_range":[0.18,0.95],"hero_surface_variation":"layer broad material response, medium breakup and small detail; avoid random noise as a substitute for design","normal_strength":"validate at target camera scale"},
      "lighting_language":{"key":"motivated key light with readable focal subject","fill":"retain shadow detail without flattening form","rim":"use selectively to separate silhouettes","exposure":"lock exposure for comparison captures","post":"avoid bloom/DOF that hides defects"},
      "2d_rules":{"pixel_snap":visual_style=="pixel_art","sprite_pivot":"bottom-center unless animation requires authored per-frame pivot","animation":"consistent silhouette, timing, arcs and anticipations","tile_rules":"tile edges and 47-variant blob rules must be tested in a real TileSet"},
      "3d_rules":{"units":"meters unless engine project specifies otherwise","up_axis":"Y in source manifests; convert explicitly for Z-up DCC workflows","texel_density":"choose one project-wide target and validate hero/prop/environment ratios","lod":"preserve silhouette and material boundaries; validate screen-space error","collisions":"separate simplified physics proxies from render meshes","rig":"fit skeleton and weights to the final mesh; validate extreme poses"},
      "quality_gates":["front/side/top silhouette review","palette and material consistency","scale/pivot/origin verification","UV and texture channel validation where applicable","LOD and memory budget","collision and navigation checks","animation poses and intersection review","target-engine screenshot and frame profiling"],
      "asset_naming":{"characters":"CHR_*","environment":"ENV_*","props":"PRP_*","materials":"MAT_*","textures":"T_*","animations":"AN_*","ui":"UI_*"},
      "limitations":"A style bible and deterministic art-direction constraints, not generated final artwork. It improves consistency and review criteria but cannot create AAA fidelity or replace art direction, sculpting, UVs, textures, rigging or engine lighting."}
    (out/"style_bible.json").write_text(json.dumps(spec,indent=2,ensure_ascii=False)+"\n",encoding="utf-8")
    md=[f"# Art direction bible: {safe_id}","",f"- Project: `{project_type}`",f"- Style: `{visual_style}`",f"- Genre: `{genre}`",f"- Engine: `{engine}`",f"- Target: `{target_platform}`","","## Palette"]
    md += [f"- **{name}:** `#{r:02X}{g:02X}{b:02X}`" for name,(r,g,b) in palette.items()]
    md += ["","## Quality gates"]+[f"- {item}" for item in spec["quality_gates"]]+["","## Limitations",spec["limitations"]]
    (out/"style_bible.md").write_text("\n".join(md)+"\n",encoding="utf-8")
    return {"created":True,"asset_id":safe_id,"project_type":project_type,"visual_style":visual_style,"palette":palette,
      "files":{"json":f"docs/art_direction/{safe_id}/style_bible.json","markdown":f"docs/art_direction/{safe_id}/style_bible.md"},"quality_gate_count":len(spec["quality_gates"]),"limitations":spec["limitations"]}


def repair_3d_obj_mesh(project: Path, relative_path: Any, weld_epsilon: Any = 0.0001, output_path: Any = None) -> dict[str, Any]:
    """Repair OBJ positions/faces while retaining UVs, normals and material/group directives.

    The source is never modified. This intentionally avoids guessing at material
    libraries or re-authoring UV coordinates: their original records and face
    references are retained, while only position indices are welded.
    """
    if not isinstance(relative_path, str) or not relative_path or "\\" in relative_path or "\x00" in relative_path or ":" in relative_path:
        raise GraphicsLabError("relative_path must be a normalized project-relative OBJ path.")
    rel = Path(relative_path)
    if rel.is_absolute() or any(part in {"", ".", ".."} for part in rel.parts):
        raise GraphicsLabError("relative_path must not contain traversal or absolute components.")
    candidate = project / rel
    current = project
    for part in rel.parts:
        current = current / part
        if current.is_symlink():
            raise GraphicsLabError("Symbolic links are not allowed in OBJ repair paths.")
    try:
        candidate.resolve(strict=True).relative_to(project.resolve(strict=True))
    except (OSError, ValueError) as exc:
        raise GraphicsLabError("OBJ path escapes the project directory or does not exist.") from exc
    source = candidate
    if not source.is_file() or source.suffix.lower() != ".obj" or source.stat().st_size > 32 * 1024 * 1024:
        raise GraphicsLabError("Source must be a regular OBJ file no larger than 32 MiB.")
    if not isinstance(weld_epsilon, (int, float)) or isinstance(weld_epsilon, bool) or not math.isfinite(weld_epsilon) or not 1e-7 <= weld_epsilon <= 0.01:
        raise GraphicsLabError("weld_epsilon must be finite and between 0.0000001 and 0.01.")
    try:
        text = source.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise GraphicsLabError("OBJ must be valid UTF-8 text.") from exc

    positions: list[tuple[float, float, float]] = []
    vertex_extras: list[tuple[float, ...]] = []
    texcoord_count = 0
    normal_count = 0
    face_records: dict[int, list[tuple[int, int | None, int | None]]] = {}
    face_position_counts: dict[int, tuple[int, int]] = {}
    lines = text.splitlines()
    if len(lines) > 1_000_000:
        raise GraphicsLabError("OBJ contains too many text records for safe repair.")

    def _resolve_index(raw: str, current_count: int, final_count: int, field: str) -> int:
        try:
            index = int(raw)
        except (TypeError, ValueError) as exc:
            raise GraphicsLabError(f"Invalid {field} index in OBJ face.") from exc
        if index == 0:
            raise GraphicsLabError(f"OBJ {field} indices cannot be zero.")
        resolved = index - 1 if index > 0 else current_count + index
        if resolved < 0 or resolved >= final_count or (index < 0 and resolved >= current_count):
            raise GraphicsLabError(f"OBJ {field} index is out of range.")
        return resolved

    # First pass validates scalar records and captures face tokens with the
    # counts in force at that line (needed to resolve negative OBJ indices).
    raw_faces: dict[int, list[str]] = {}
    scope_at_face: dict[int, tuple[str, ...]] = {}
    active_scope: dict[str, str] = {"o": "", "g": "", "usemtl": "", "s": ""}
    for line_no, raw_line in enumerate(lines):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split("#", 1)[0].split()
        if not parts:
            continue
        kind = parts[0]
        if kind == "v":
            if len(parts) < 4:
                raise GraphicsLabError(f"Malformed vertex record on line {line_no + 1}.")
            try:
                numeric = tuple(float(value) for value in parts[1:])
            except ValueError as exc:
                raise GraphicsLabError(f"Invalid vertex coordinate on line {line_no + 1}.") from exc
            if not all(math.isfinite(value) for value in numeric):
                raise GraphicsLabError(f"Non-finite vertex coordinate on line {line_no + 1}.")
            positions.append(numeric[:3])
            # Preserve optional homogeneous/color components and do not weld
            # vertices whose per-vertex attributes differ.
            vertex_extras.append(numeric[3:])
        elif kind == "vt":
            if len(parts) < 2:
                raise GraphicsLabError(f"Malformed texture-coordinate record on line {line_no + 1}.")
            texcoord_count += 1
        elif kind == "vn":
            if len(parts) < 4:
                raise GraphicsLabError(f"Malformed normal record on line {line_no + 1}.")
            normal_count += 1
        elif kind in {"o", "g", "usemtl", "s"}:
            active_scope[kind] = " ".join(parts)
        elif kind == "f":
            if len(parts) < 4:
                raise GraphicsLabError(f"Face on line {line_no + 1} has fewer than three vertices.")
            raw_faces[line_no] = parts[1:]
            face_position_counts[line_no] = (len(positions), texcoord_count)
            scope_at_face[line_no] = tuple(active_scope[key] for key in ("o", "g", "usemtl", "s") if active_scope[key])

    if not positions or not raw_faces:
        raise GraphicsLabError("OBJ must contain at least three vertices and one face.")
    if len(positions) > 1_000_000 or len(raw_faces) > 1_000_000:
        raise GraphicsLabError("OBJ exceeds the supported vertex/face count.")

    # Resolve face records after parsing so positive absolute indices work even
    # when the file declares attributes in an unusual but valid order.
    current_normal_count = 0
    for line_no, raw_line in enumerate(lines):
        parts = raw_line.strip().split("#", 1)[0].split()
        if not parts:
            continue
        if parts[0] == "vn":
            current_normal_count += 1
        if line_no not in raw_faces:
            continue
        position_at_face, texcoord_at_face = face_position_counts[line_no]
        corners = []
        for token in raw_faces[line_no]:
            fields = token.split("/")
            if len(fields) > 3 or not fields[0]:
                raise GraphicsLabError(f"Unsupported face token on line {line_no + 1}.")
            v_index = _resolve_index(fields[0], position_at_face, len(positions), "vertex")
            vt_index = None
            vn_index = None
            if len(fields) >= 2 and fields[1]:
                vt_index = _resolve_index(fields[1], texcoord_at_face, texcoord_count, "texture-coordinate")
            if len(fields) == 3 and fields[2]:
                vn_index = _resolve_index(fields[2], current_normal_count, normal_count, "normal")
            corners.append((v_index, vt_index, vn_index))
        face_records[line_no] = corners

    eps = float(weld_epsilon)
    # Spatial hashing compares neighbouring cells, avoiding the old rounding
    # bucket bug where two points within epsilon could fall on opposite sides.
    grid: dict[tuple[int, int, int], list[int]] = {}
    welded: list[tuple[float, float, float]] = []
    welded_extras: list[tuple[float, ...]] = []
    remap: list[int] = []
    offsets = [(x, y, z) for x in (-1, 0, 1) for y in (-1, 0, 1) for z in (-1, 0, 1)]
    for vertex in positions:
        cell = tuple(math.floor(value / eps) for value in vertex)
        match = None
        for offset in offsets:
            neighbour = (cell[0] + offset[0], cell[1] + offset[1], cell[2] + offset[2])
            for candidate_index in grid.get(neighbour, ()):
                candidate = welded[candidate_index]
                if (vertex_extras[len(remap)] == welded_extras[candidate_index]
                        and sum((vertex[i] - candidate[i]) ** 2 for i in range(3)) <= eps * eps):
                    match = candidate_index
                    break
            if match is not None:
                break
        if match is None:
            match = len(welded)
            welded.append(vertex)
            welded_extras.append(vertex_extras[len(remap)])
            grid.setdefault(cell, []).append(match)
        remap.append(match)

    repaired_faces: dict[int, list[tuple[tuple[int, int | None, int | None], ...]]] = {}
    seen: set[tuple[tuple[str, ...], tuple[tuple[int, int | None, int | None], ...]]] = set()
    removed_degenerate = 0
    removed_duplicate = 0
    material_groups: list[str] = []
    for line_no, corners in face_records.items():
        # Group/material state avoids deleting coincident faces from distinct
        # submeshes/material slots.
        active_scope = scope_at_face.get(line_no, ())
        mapped = [(remap[v], vt, vn) for v, vt, vn in corners]
        # Remove explicit repeated closing corners and consecutive collapsed
        # edges introduced by welding; OBJ polygons close implicitly.
        compacted = []
        for corner in mapped:
            if compacted and compacted[-1][0] == corner[0]:
                continue
            compacted.append(corner)
        if len(compacted) > 1 and compacted[0][0] == compacted[-1][0]:
            compacted.pop()
        mapped = compacted
        pos_ids = [item[0] for item in mapped]
        if len(set(pos_ids)) < 3:
            removed_degenerate += 1
            continue
        origin = welded[pos_ids[0]]
        area_twice = 0.0
        for index in range(1, len(pos_ids) - 1):
            b = welded[pos_ids[index]]
            c = welded[pos_ids[index + 1]]
            ab = (b[0] - origin[0], b[1] - origin[1], b[2] - origin[2])
            ac = (c[0] - origin[0], c[1] - origin[1], c[2] - origin[2])
            cross = (ab[1]*ac[2]-ab[2]*ac[1], ab[2]*ac[0]-ab[0]*ac[2], ab[0]*ac[1]-ab[1]*ac[0])
            area_twice += math.sqrt(sum(value * value for value in cross))
        if area_twice <= eps * eps:
            removed_degenerate += 1
            continue
        # Include UV/normal corner assignments in the signature: coincident
        # geometry with distinct UV seam references is not a duplicate face.
        corner_ids = tuple(mapped)
        rotations = [corner_ids[i:] + corner_ids[:i] for i in range(len(corner_ids))]
        canonical = min(rotations)
        signature = (tuple(active_scope), canonical)
        if signature in seen:
            removed_duplicate += 1
            continue
        seen.add(signature)
        repaired_faces[line_no] = [tuple(mapped)]
        material_groups.extend([value for value in active_scope if value.startswith("usemtl ")])

    if not welded or not repaired_faces:
        raise GraphicsLabError("Repair would leave no usable geometry; original OBJ was not modified.")
    if output_path is None:
        out = source.with_name(source.stem + "_nodo_repaired.obj")
    else:
        if not isinstance(output_path, str) or not output_path.strip() or len(output_path) > 240 or "\\" in output_path or "\x00" in output_path or ":" in output_path:
            raise GraphicsLabError("output_path must be a normalized project-relative OBJ path.")
        output_rel = Path(output_path)
        if output_rel.is_absolute() or any(part in {"", ".", ".."} for part in output_rel.parts) or output_rel.suffix.casefold() != ".obj":
            raise GraphicsLabError("output_path must be a normalized relative .obj path.")
        out = project / output_rel
        current_output = project
        for part in output_rel.parts:
            current_output = current_output / part
            if current_output.is_symlink():
                raise GraphicsLabError("Symbolic links are not allowed in OBJ repair output paths.")
        try:
            out.parent.resolve(strict=True).relative_to(project.resolve(strict=True))
        except (OSError, ValueError) as exc:
            raise GraphicsLabError("OBJ output path escapes the project or its parent directory is missing.") from exc
        if out == source:
            raise GraphicsLabError("OBJ repair output must differ from its source.")
    if out.exists() or out.is_symlink():
        raise GraphicsLabError("Repaired OBJ output already exists; candidates are never overwritten.")

    output_lines = ["# NODO conservative OBJ repair v2; source kept unchanged."]
    output_lines.extend(
        "v " + " ".join(format(value, ".17g") for value in (vertex + welded_extras[index]))
        for index, vertex in enumerate(welded)
    )
    # Preserve every non-position/non-face record verbatim, including mtllib,
    # object/group boundaries, smoothing groups, UVs and normals.
    for line_no, raw_line in enumerate(lines):
        stripped = raw_line.strip()
        if not stripped:
            output_lines.append(raw_line)
            continue
        head = stripped.split(None, 1)[0]
        if head == "v":
            continue
        if head == "f":
            for corners in repaired_faces.get(line_no, []):
                tokens = []
                for v_index, vt_index, vn_index in corners:
                    v_ref = str(v_index + 1)
                    if vt_index is None and vn_index is None:
                        tokens.append(v_ref)
                    elif vn_index is None:
                        tokens.append(f"{v_ref}/{vt_index + 1}")
                    elif vt_index is None:
                        tokens.append(f"{v_ref}//{vn_index + 1}")
                    else:
                        tokens.append(f"{v_ref}/{vt_index + 1}/{vn_index + 1}")
                output_lines.append("f " + " ".join(tokens))
            continue
        output_lines.append(raw_line)

    try:
        from .scene_studio import inspect_asset, SceneStudioError
        pre_metrics = inspect_asset(source)
    except (ImportError, SceneStudioError, OSError, ValueError) as exc:
        raise GraphicsLabError("Source OBJ could not be reopened for baseline quality metrics; original was not modified.") from exc
    output_payload = ("\n".join(output_lines) + "\n").encode("utf-8")
    output_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        output_fd = os.open(out, output_flags, 0o600)
        with os.fdopen(output_fd, "wb") as output_handle:
            output_handle.write(output_payload)
            output_handle.flush()
            os.fsync(output_handle.fileno())
    except FileExistsError as exc:
        raise GraphicsLabError("OBJ candidate appeared concurrently; refusing to overwrite it.") from exc
    try:
        post_metrics = inspect_asset(out)
        if post_metrics.get("status") == "needs_attention" and post_metrics.get("degenerate_triangles", 0):
            raise GraphicsLabError("Repaired OBJ failed its post-write topology check; source remains untouched.")
    except (ImportError, SceneStudioError, OSError, ValueError) as exc:
        try:
            out.unlink(missing_ok=True)
        except OSError:
            pass
        if isinstance(exc, GraphicsLabError):
            raise
        raise GraphicsLabError("Repaired OBJ could not be re-opened for post-write verification; source remains untouched.") from exc

    triangle_count = int(post_metrics.get("triangles", 0) or 0)
    uv_reference_count = sum(1 for face in repaired_faces.values() for corner in face[0] if corner[1] is not None)
    normal_reference_count = sum(1 for face in repaired_faces.values() for corner in face[0] if corner[2] is not None)
    report = {
        "schema": "nodo.graphics.obj-repair-report.v2", "source": relative_path,
        "output": out.relative_to(project).as_posix(), "weld_epsilon": eps,
        "vertices_before": len(positions), "vertices_after": len(welded),
        "faces_before": len(raw_faces), "faces_after": len(repaired_faces),
        "triangles_after_inspection": triangle_count,
        "welded_vertices": len(positions) - len(welded),
        "removed_degenerate_faces": removed_degenerate, "removed_duplicate_faces": removed_duplicate,
        "texture_coordinates_preserved": texcoord_count, "normals_preserved": normal_count,
        "face_uv_references_preserved": uv_reference_count,
        "face_normal_references_preserved": normal_reference_count,
        "material_directives_preserved": sorted(set(material_groups)),
        "pre_write_verification": {key: pre_metrics.get(key) for key in ("status", "degenerate_triangles", "boundary_edges", "nonmanifold_edges", "duplicated_triangles", "inconsistent_winding_edges", "connected_components", "isolated_vertices", "boundary_closed_loops", "euler_characteristic", "genus_estimate", "materials", "vertices", "triangles")},
        "post_write_verification": {key: post_metrics.get(key) for key in ("status", "degenerate_triangles", "boundary_edges", "nonmanifold_edges", "duplicated_triangles", "inconsistent_winding_edges", "connected_components", "isolated_vertices", "boundary_closed_loops", "euler_characteristic", "genus_estimate", "materials", "vertices", "triangles")},
        "quality_delta": {
            "degenerate_triangles_removed": int(pre_metrics.get("degenerate_triangles", 0) or 0) - int(post_metrics.get("degenerate_triangles", 0) or 0),
            "boundary_edges_delta": int(post_metrics.get("boundary_edges", 0) or 0) - int(pre_metrics.get("boundary_edges", 0) or 0),
            "nonmanifold_edges_delta": int(post_metrics.get("nonmanifold_edges", 0) or 0) - int(pre_metrics.get("nonmanifold_edges", 0) or 0),
            "duplicated_triangles_delta": int(post_metrics.get("duplicated_triangles", 0) or 0) - int(pre_metrics.get("duplicated_triangles", 0) or 0),
            "inconsistent_winding_edges_delta": int(post_metrics.get("inconsistent_winding_edges", 0) or 0) - int(pre_metrics.get("inconsistent_winding_edges", 0) or 0),
        },
        "original_preserved": True,
        "limitations": "Preserves OBJ vt/vn records and material/group directives while welding position indices and removing degenerate/duplicate faces. It does not fix self-intersections, non-manifold holes, UV distortion, bad normals, anatomy, skinning or artistic topology; verify the result in the target DCC/engine.",
    }
    report_dir = project / "docs" / "graphics" / "obj_repairs"
    current_report_dir = project
    for part in ("docs", "graphics", "obj_repairs"):
        current_report_dir = current_report_dir / part
        if current_report_dir.is_symlink():
            out.unlink(missing_ok=True)
            raise GraphicsLabError("OBJ repair report path refuses symbolic-link directories.")
    report_dir.mkdir(parents=True, exist_ok=True)
    try:
        report_dir.resolve(strict=True).relative_to(project.resolve(strict=True))
    except (OSError, ValueError) as exc:
        out.unlink(missing_ok=True)
        raise GraphicsLabError("OBJ repair report path escapes the project directory.") from exc
    report_path = report_dir / (out.stem + "_repair_v2.json")
    if report_path.is_symlink():
        out.unlink(missing_ok=True)
        raise GraphicsLabError("OBJ repair report path refuses symbolic links.")
    report_payload = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    report_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        report_fd = os.open(report_path, report_flags, 0o600)
        with os.fdopen(report_fd, "w", encoding="utf-8") as report_handle:
            report_handle.write(report_payload)
    except FileExistsError as exc:
        out.unlink(missing_ok=True)
        raise GraphicsLabError("OBJ repair report already exists; choose a distinct candidate filename.") from exc
    except OSError as exc:
        out.unlink(missing_ok=True)
        raise GraphicsLabError("OBJ repair report could not be written; candidate was discarded.") from exc
    return {
        "created": True, "output": report["output"], "report": report_path.relative_to(project).as_posix(),
        "vertices_before": len(positions), "vertices_after": len(welded),
        "faces_before": len(raw_faces), "faces_after": len(repaired_faces),
        "triangles_after_inspection": triangle_count,
        "welded_vertices": report["welded_vertices"],
        "removed_degenerate_triangles": removed_degenerate,
        "removed_duplicate_triangles": removed_duplicate,
        "preserved_uv_records": texcoord_count, "preserved_normal_records": normal_count,
        "preserved_material_directives": report["material_directives_preserved"],
        "pre_write_verification": report["pre_write_verification"],
        "post_write_verification": report["post_write_verification"],
        "quality_delta": report["quality_delta"],
        "original_preserved": True, "limitations": report["limitations"],
    }


def generate_2d_tiled_map_package(
    project: Path, asset_id: Any, width: Any = 64, height: Any = 28,
    theme: Any = "forest", tile_size: Any = 24, seed: Any = 1337,
    difficulty: Any = "normal",
) -> dict[str, Any]:
    """Create a deterministic, layered Tiled-compatible platform map starter."""
    safe_id = _slug(asset_id)
    if isinstance(width, bool) or not isinstance(width, int) or not 32 <= width <= 160:
        raise GraphicsLabError("width must be an integer from 32 to 160 tiles.")
    if isinstance(height, bool) or not isinstance(height, int) or not 16 <= height <= 64:
        raise GraphicsLabError("height must be an integer from 16 to 64 tiles.")
    if tile_size not in {16, 24, 32, 48}:
        raise GraphicsLabError("tile_size must be 16, 24, 32 or 48.")
    if theme not in {"forest", "dungeon", "desert", "sci_fi", "ice", "urban"}:
        raise GraphicsLabError("Unsupported 2D theme.")
    if difficulty not in {"easy", "normal", "hard"}:
        raise GraphicsLabError("difficulty must be easy, normal or hard.")
    if isinstance(seed, bool) or not isinstance(seed, int) or not 0 <= seed <= 2**31 - 1:
        raise GraphicsLabError("seed must be an integer from 0 to 2147483647.")
    if width * height * tile_size * tile_size > 8_000_000:
        raise GraphicsLabError("Requested preview exceeds the 8-megapixel safety limit; reduce map dimensions or tile_size.")
    out = project / "assets" / "2d" / safe_id
    if out.exists():
        raise GraphicsLabError(f"Tilemap folder already exists: assets/2d/{safe_id}.")
    out.mkdir(parents=True, exist_ok=False)
    rng = random.Random(seed)
    palettes = {
        "forest": [(39, 65, 48), (72, 112, 65), (112, 148, 81), (163, 126, 81), (199, 213, 174), (40, 34, 28)],
        "dungeon": [(34, 39, 48), (75, 82, 96), (119, 127, 139), (157, 120, 83), (197, 181, 151), (22, 24, 31)],
        "desert": [(92, 65, 42), (171, 119, 66), (218, 169, 104), (238, 207, 145), (248, 228, 185), (59, 43, 32)],
        "sci_fi": [(20, 42, 59), (36, 91, 119), (56, 149, 167), (93, 188, 194), (169, 223, 214), (13, 24, 37)],
        "ice": [(31, 61, 81), (71, 119, 150), (119, 174, 197), (176, 216, 228), (225, 243, 246), (23, 38, 56)],
        "urban": [(39, 43, 49), (83, 91, 101), (127, 135, 143), (181, 153, 120), (215, 207, 186), (25, 28, 34)],
    }
    colors = palettes[theme]
    ground = [[0 for _ in range(width)] for _ in range(height)]
    decoration = [[0 for _ in range(width)] for _ in range(height)]
    collision = [[0 for _ in range(width)] for _ in range(height)]
    # Keep a traversable base floor, then add low-risk platforms with controlled gaps.
    floor_y = height - 3
    ground_y = [floor_y] * width
    step = 0
    for x in range(4, width - 5):
        if x % 9 == 0:
            step = max(-2, min(2, step + rng.choice([-1, 0, 1])))
        ground_y[x] = max(height - 7, min(height - 2, floor_y + step))
    for x, y in enumerate(ground_y):
        for yy in range(y, height):
            ground[yy][x] = 1 if yy == y else 2
            collision[yy][x] = 1
    platforms = []
    platform_x = 7
    gap_range = {"easy": (6, 10), "normal": (5, 8), "hard": (4, 7)}[difficulty]
    while platform_x < width - 12:
        platform_w = rng.randint(4, 8)
        surface_y = max(5, min(height - 9, ground_y[min(platform_x, width - 1)] - rng.randint(3, 7)))
        if platform_x + platform_w < width - 4:
            platforms.append({"x": platform_x, "y": surface_y, "width": platform_w, "height": 1})
            for px in range(platform_x, platform_x + platform_w):
                ground[surface_y][px] = 3
                collision[surface_y][px] = 1
            if rng.random() < 0.55:
                decoration[surface_y - 1][platform_x + platform_w // 2] = 4
        platform_x += platform_w + rng.randint(*gap_range)
    # Guarantee clear spawn and goal supports; avoid random geometry at both ends.
    spawn_x = 2
    exit_x = width - 3
    for x in range(0, 5):
        for y in range(ground_y[x], height):
            ground[y][x] = 1 if y == ground_y[x] else 2
            collision[y][x] = 1
    for x in range(width - 6, width):
        for y in range(ground_y[x], height):
            ground[y][x] = 1 if y == ground_y[x] else 2
            collision[y][x] = 1
    hazards = []
    for x in range(11, width - 8, 13):
        if rng.random() < (0.18 if difficulty == "easy" else 0.36 if difficulty == "normal" else 0.55):
            hazards.append({"x": x, "y": ground_y[x] - 1, "width": 2, "height": 1})
    objects = [
        {"id": 1, "name": "player_spawn", "type": "spawn", "x": spawn_x * tile_size, "y": (ground_y[spawn_x] - 1) * tile_size, "width": tile_size, "height": tile_size},
        {"id": 2, "name": "level_exit", "type": "exit", "x": exit_x * tile_size, "y": (ground_y[exit_x] - 2) * tile_size, "width": tile_size, "height": tile_size * 2},
    ]
    for idx, hazard in enumerate(hazards, start=3):
        objects.append({"id": idx, "name": f"hazard_{idx-3}", "type": "hazard", "x": hazard["x"] * tile_size, "y": hazard["y"] * tile_size, "width": hazard["width"] * tile_size, "height": hazard["height"] * tile_size})
    # Decoration is deliberately sparse; the AI can art-direct it using the style bible.
    for x in range(5, width - 5):
        if rng.random() < 0.07:
            y = max(2, ground_y[x] - rng.randint(2, 5))
            decoration[y][x] = 5
    # Build a tiny importable palette atlas (4 columns x 2 rows).
    atlas_w, atlas_h = tile_size * 4, tile_size * 2
    atlas = bytearray(atlas_w * atlas_h * 4)
    atlas_colors = [colors[0], colors[1], colors[2], colors[3], colors[4], colors[5], tuple(min(255, c + 24) for c in colors[1]), tuple(max(0, c - 18) for c in colors[2])]
    for index, color in enumerate(atlas_colors):
        tx, ty = (index % 4) * tile_size, (index // 4) * tile_size
        _rgba_rect(atlas, atlas_w, atlas_h, tx, ty, tile_size, tile_size, (*color, 255))
        _rgba_line(atlas, atlas_w, atlas_h, tx + 2, ty + 2, tx + tile_size - 3, ty + 2, (255, 255, 255, 55), 1)
        _rgba_line(atlas, atlas_w, atlas_h, tx + 2, ty + tile_size - 3, tx + tile_size - 3, ty + tile_size - 3, (0, 0, 0, 55), 1)
    atlas_path = out / "tileset_palette.png"
    write_png_rgba(atlas_path, atlas_w, atlas_h, atlas)
    # Layered art-directed preview: gradient sky, distant silhouettes, material
    # breakup, tile bevels and clear gameplay markers. This is a CPU inspection
    # image; the editable Tiled map/manifest remain the source of gameplay data.
    preview_w, preview_h = width * tile_size, height * tile_size
    preview = bytearray(preview_w * preview_h * 4)
    sky_palettes = {
        "forest": ((24, 48, 62), (103, 151, 135)),
        "dungeon": ((19, 24, 37), (77, 88, 105)),
        "desert": ((81, 91, 126), (226, 172, 104)),
        "sci_fi": ((8, 24, 51), (35, 112, 145)),
        "ice": ((22, 50, 83), (129, 183, 204)),
        "urban": ((39, 48, 66), (143, 126, 111)),
    }
    sky_top, sky_bottom = sky_palettes[theme]
    for py in range(preview_h):
        t = py / max(1, preview_h - 1)
        mix = t * t * (3 - 2 * t)
        sky = tuple(int(sky_top[c] * (1 - mix) + sky_bottom[c] * mix) for c in range(3))
        _rgba_rect(preview, preview_w, preview_h, 0, py, preview_w, 1, (*sky, 255))
    backdrop_rng = random.Random(seed ^ 0x5A17)
    horizon = int(preview_h * .62)
    # A few layered silhouettes create depth without introducing external assets.
    far_points = [(0, preview_h)]
    x = 0
    while x < preview_w:
        x += backdrop_rng.randint(max(12, tile_size * 2), max(24, tile_size * 5))
        peak_y = horizon - backdrop_rng.randint(tile_size * 2, tile_size * 6)
        far_points.append((min(preview_w, x), max(tile_size, peak_y)))
    far_points.extend([(preview_w, preview_h)])
    mid_points = [(0, preview_h), (0, horizon + tile_size * 2)]
    for x in range(0, preview_w + tile_size, tile_size * 3):
        mid_points.append((min(preview_w, x), horizon + backdrop_rng.randint(-tile_size, tile_size * 3)))
    mid_points.append((preview_w, preview_h))
    back_colors = {
        "forest": ((39, 78, 83, 255), (27, 62, 62, 255)),
        "dungeon": ((45, 54, 72, 255), (29, 36, 51, 255)),
        "desert": ((165, 116, 74, 255), (125, 86, 62, 255)),
        "sci_fi": ((22, 70, 103, 255), (17, 48, 76, 255)),
        "ice": ((77, 130, 160, 255), (46, 91, 126, 255)),
        "urban": ((75, 83, 95, 255), (44, 53, 67, 255)),
    }
    _rgba_polygon(preview, preview_w, preview_h, far_points, back_colors[theme][0])
    _rgba_polygon(preview, preview_w, preview_h, mid_points, back_colors[theme][1])
    # Distant light source / moon, with small atmosphere details.
    orb_color = (248, 221, 159, 255) if theme in {"forest", "desert", "urban"} else (164, 226, 245, 255)
    _rgba_ellipse(preview, preview_w, preview_h, preview_w * .78, preview_h * .22, tile_size * .72, tile_size * .72, orb_color)
    for idx in range(max(8, width // 4)):
        sx = backdrop_rng.randrange(preview_w)
        sy = backdrop_rng.randrange(max(1, horizon - tile_size * 2))
        if theme in {"sci_fi", "ice", "dungeon"}:
            _rgba_pixel(preview, preview_w, preview_h, sx, sy, (205, 225, 236, 190))
        elif idx % 3 == 0:
            _rgba_ellipse(preview, preview_w, preview_h, sx, sy, max(1, tile_size // 4), max(1, tile_size // 7), (175, 209, 200, 95))
    for yy in range(height):
        for xx in range(width):
            gid = ground[yy][xx]
            px, py = xx * tile_size, yy * tile_size
            if gid:
                color = colors[min(5, gid - 1)]
                _rgba_rect(preview, preview_w, preview_h, px, py, tile_size, tile_size, (*color, 255))
                if gid == 1:
                    top = tuple(min(255, c + 28) for c in color)
                    _rgba_rect(preview, preview_w, preview_h, px, py, tile_size, max(2, tile_size // 7), (*top, 255))
                    _rgba_line(preview, preview_w, preview_h, px + 2, py + tile_size - 3, px + tile_size - 3, py + tile_size - 3, tuple(max(0, c - 15) for c in color) + (255,), 1)
                    for blade in range(max(1, tile_size // 14)):
                        bx = px + 3 + blade * max(4, tile_size // 4)
                        _rgba_line(preview, preview_w, preview_h, bx, py + 2, bx + 1, py - max(2, tile_size // 8), (*top, 255), 1)
                elif gid == 2:
                    for band in range(1, 3):
                        by = py + band * tile_size // 3
                        shade = tuple(max(0, c - 12 * band) for c in color) + (255,)
                        _rgba_line(preview, preview_w, preview_h, px + 2, by, px + tile_size - 3, by, shade, 1)
                    if (xx + yy + seed) % 3 == 0:
                        _rgba_rect(preview, preview_w, preview_h, px + tile_size // 3, py + tile_size // 2, 2, 2, (*tuple(min(255, c + 20) for c in color), 255))
                elif gid == 3:
                    _rgba_rect(preview, preview_w, preview_h, px, py, tile_size, max(2, tile_size // 6), (*tuple(min(255, c + 42) for c in color), 255))
                    _rgba_rect(preview, preview_w, preview_h, px + 2, py + tile_size - 4, tile_size - 4, 2, (*tuple(max(0, c - 25) for c in color), 255))
            if decoration[yy][xx]:
                # Small readable tree/plant silhouettes rather than flat dots.
                trunk_w = max(2, tile_size // 7)
                _rgba_rect(preview, preview_w, preview_h, px + tile_size // 2 - trunk_w // 2, py + tile_size // 2, trunk_w, tile_size // 2, (88, 61, 43, 255))
                leaf = colors[4]
                _rgba_ellipse(preview, preview_w, preview_h, px + tile_size // 2, py + tile_size // 2, tile_size * .33, tile_size * .30, (*leaf, 255), tuple(max(0, c - 28) for c in leaf) + (255,), max(1, tile_size // 18))
                _rgba_ellipse(preview, preview_w, preview_h, px + tile_size * .36, py + tile_size * .48, tile_size * .18, tile_size * .20, (*tuple(min(255, c + 18) for c in leaf), 255), None)
    for hazard in hazards:
        hx, hy = hazard["x"] * tile_size, hazard["y"] * tile_size
        hw = hazard["width"] * tile_size
        _rgba_rect(preview, preview_w, preview_h, hx, hy + tile_size * 2 // 3, hw, tile_size // 3, (94, 39, 43, 255))
        for spike in range(hazard["width"]):
            x0 = hx + spike * tile_size
            _rgba_polygon(preview, preview_w, preview_h, [(x0, hy + tile_size), (x0 + tile_size * .5, hy + 2), (x0 + tile_size, hy + tile_size)], (226, 80, 68, 255))
            _rgba_line(preview, preview_w, preview_h, int(x0 + tile_size * .5), hy + 5, int(x0 + tile_size * .5), hy + tile_size - 3, (255, 173, 126, 255), 1)
    # Distinct spawn character marker and exit gate flag.
    sx, sy = spawn_x * tile_size + tile_size // 2, (ground_y[spawn_x] - 1) * tile_size + tile_size // 2
    _rgba_ellipse(preview, preview_w, preview_h, sx, sy - tile_size * .22, tile_size * .20, tile_size * .20, (247, 213, 164, 255), (37, 55, 65, 255), 1)
    _rgba_rect(preview, preview_w, preview_h, sx - tile_size // 5, sy - tile_size // 5, tile_size * 2 // 5, tile_size // 2, (59, 191, 143, 255))
    _rgba_line(preview, preview_w, preview_h, sx, sy - tile_size // 2, sx, sy + tile_size // 3, (25, 42, 45, 255), 2)
    ex, ey = exit_x * tile_size + tile_size // 2, (ground_y[exit_x] - 2) * tile_size
    _rgba_line(preview, preview_w, preview_h, ex, ey, ex, ey + tile_size * 2, (65, 56, 49, 255), 3)
    _rgba_polygon(preview, preview_w, preview_h, [(ex + 2, ey + 3), (ex + tile_size * .95, ey + tile_size * .25), (ex + 2, ey + tile_size * .65)], (245, 206, 93, 255))
    _rgba_ellipse(preview, preview_w, preview_h, ex, ey + tile_size * 2, max(3, tile_size // 5), max(2, tile_size // 10), (22, 29, 29, 130))
    preview_path = out / "level_preview.png"
    write_png_rgba(preview_path, preview_w, preview_h, preview)
    def flatten(grid: list[list[int]]) -> list[int]:
        return [value for row in grid for value in row]
    collision_objects = []
    object_id = 100
    for y, row in enumerate(collision):
        x = 0
        while x < width:
            if not row[x]:
                x += 1
                continue
            start = x
            while x < width and row[x]:
                x += 1
            collision_objects.append({"id": object_id, "name": f"solid_row_{y}_{start}", "type": "solid", "x": start * tile_size, "y": y * tile_size, "width": (x - start) * tile_size, "height": tile_size})
            object_id += 1
    map_data = {
        "type": "map", "version": "1.10", "tiledversion": "1.10.2", "orientation": "orthogonal", "renderorder": "right-down",
        "width": width, "height": height, "tilewidth": tile_size, "tileheight": tile_size, "infinite": False, "nextlayerid": 5, "nextobjectid": object_id + len(objects),
        "tilesets": [{"firstgid": 1, "name": f"nodo_{theme}", "tilewidth": tile_size, "tileheight": tile_size, "tilecount": 8, "columns": 4, "image": "tileset_palette.png", "imagewidth": atlas_w, "imageheight": atlas_h}],
        "layers": [
            {"id": 1, "name": "Ground", "type": "tilelayer", "width": width, "height": height, "visible": True, "opacity": 1, "data": flatten(ground)},
            {"id": 2, "name": "Decoration", "type": "tilelayer", "width": width, "height": height, "visible": True, "opacity": 1, "data": flatten(decoration)},
            {"id": 3, "name": "Collision", "type": "objectgroup", "visible": True, "opacity": 0.45, "draworder": "topdown", "objects": collision_objects},
            {"id": 4, "name": "Gameplay", "type": "objectgroup", "visible": True, "opacity": 1, "draworder": "topdown", "objects": objects},
        ],
        "properties": [{"name": "nodo_theme", "type": "string", "value": theme}, {"name": "nodo_difficulty", "type": "string", "value": difficulty}, {"name": "nodo_seed", "type": "int", "value": seed}],
    }
    map_path = out / "level.tmj"
    map_path.write_text(json.dumps(map_data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    ground_surface_segments = []
    x = 0
    while x < width:
        y = ground_y[x]
        start = x
        while x < width and ground_y[x] == y:
            x += 1
        ground_surface_segments.append({"x": start, "y": y, "width": x - start})
    manifest = {
        "schema": "nodo.graphics.2d-tiled-map.v1", "asset_id": safe_id, "theme": theme, "difficulty": difficulty,
        "grid_size_tiles": [width, height], "tile_size": tile_size, "seed": seed,
        "files": {"map": f"assets/2d/{safe_id}/level.tmj", "tileset": f"assets/2d/{safe_id}/tileset_palette.png", "preview": f"assets/2d/{safe_id}/level_preview.png"},
        "counts": {"platform_surfaces": len(platforms), "hazards": len(hazards), "collision_rectangles": len(collision_objects), "gameplay_objects": len(objects)},
        "player_spawn": [spawn_x, ground_y[spawn_x] - 1], "exit": [exit_x, ground_y[exit_x] - 1],
        "grid": ground, "ground_surface_segments": ground_surface_segments, "platforms": platforms, "hazards": hazards,
        "import_notes": ["Open level.tmj in Tiled 1.10 or newer.", "Tile layer IDs are 0 for empty and 1..8 for the palette tileset.", "Collision and Gameplay are object layers with pixel-space rectangles."],
        "limitations": "Procedural level starter only. The reachability estimate does not model your final controller physics, enemy AI, camera constraints or art composition. Validate in the target engine.",
    }
    manifest_path = out / "nodo_level_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return {"created": True, "asset_id": safe_id, "tilemap": f"assets/2d/{safe_id}/level.tmj", "manifest": f"assets/2d/{safe_id}/nodo_level_manifest.json", "tileset": f"assets/2d/{safe_id}/tileset_palette.png", "preview": f"assets/2d/{safe_id}/level_preview.png", "dimensions": [width, height], "platform_count": len(platforms), "hazard_count": len(hazards), "collision_rectangle_count": len(collision_objects), "gameplay_objects": len(objects), "preview_base64": __import__("base64").b64encode(preview_path.read_bytes()).decode("ascii"), "screenshot_mime_type": "image/png", "limitations": manifest["limitations"]}


def generate_3d_uv_projection(project: Path, asset_id: Any, relative_path: Any, projection: Any = "box", texture_scale: Any = 1.0, preview_size: Any = 512) -> dict[str, Any]:
    """Write a new OBJ with deterministic box/axis UV projection and an inspectable UV chart."""
    safe_id = _slug(asset_id)
    if not isinstance(relative_path, str) or not relative_path or "\\" in relative_path or ".." in Path(relative_path).parts or Path(relative_path).is_absolute():
        raise GraphicsLabError("relative_path must be a safe project-relative OBJ or GLB path.")
    if projection not in {"box", "top", "front", "side"}:
        raise GraphicsLabError("projection must be box, top, front or side.")
    if isinstance(texture_scale, bool) or not isinstance(texture_scale, (int, float)) or not math.isfinite(texture_scale) or not 0.05 <= float(texture_scale) <= 32:
        raise GraphicsLabError("texture_scale must be finite and between 0.05 and 32.")
    if isinstance(preview_size, bool) or not isinstance(preview_size, int) or preview_size not in {256, 512, 768}:
        raise GraphicsLabError("preview_size must be 256, 512 or 768.")
    source = project / relative_path
    if not source.is_file() or source.is_symlink() or source.suffix.lower() not in {".obj", ".glb"} or source.stat().st_size > 32 * 1024 * 1024:
        raise GraphicsLabError("Source must be a regular OBJ/GLB file no larger than 32 MiB.")
    try:
        from .scene_studio import load_asset_mesh, SceneStudioError
        vertices, faces, _ = load_asset_mesh(source)
    except (ImportError, SceneStudioError) as exc:
        raise GraphicsLabError("Could not parse source mesh for UV projection.") from exc
    if not vertices or not faces:
        raise GraphicsLabError("Source mesh contains no supported triangles.")
    mins = [min(float(v[i]) for v in vertices) for i in range(3)]
    maxs = [max(float(v[i]) for v in vertices) for i in range(3)]
    extents = [maxs[i] - mins[i] for i in range(3)]
    axes = {"x": (2, 1), "y": (0, 2), "z": (0, 1)}
    fixed = {"top": "y", "front": "z", "side": "x"}
    lines = ["# NODO generated box/planar UV projection; source mesh is not modified.", "mtllib " + source.stem + "_nodo_uv.mtl", "o " + safe_id]
    lines.extend(f"v {v[0]:.8f} {v[1]:.8f} {v[2]:.8f}" for v in vertices)
    lines.append("usemtl NODO_Neutral")
    uv_index = 1
    axis_counts = {"x": 0, "y": 0, "z": 0}
    colors = {"x": (75, 188, 240, 255), "y": (117, 218, 145, 255), "z": (247, 170, 83, 255)}
    img = bytearray(preview_size * preview_size * 4)
    _rgba_rect(img, preview_size, preview_size, 0, 0, preview_size, preview_size, (18, 25, 38, 255))
    for grid in range(0, preview_size, preview_size // 8):
        _rgba_line(img, preview_size, preview_size, grid, 0, grid, preview_size - 1, (48, 61, 79, 255), 1)
        _rgba_line(img, preview_size, preview_size, 0, grid, preview_size - 1, grid, (48, 61, 79, 255), 1)
    for face in faces:
        tri = tuple(int(i) for i in face[:3])
        if any(i < 0 or i >= len(vertices) for i in tri):
            raise GraphicsLabError("Source OBJ contains an invalid face index.")
        a, b, c = (vertices[i] for i in tri)
        ab = (b[0]-a[0], b[1]-a[1], b[2]-a[2]); ac = (c[0]-a[0], c[1]-a[1], c[2]-a[2])
        normal = (ab[1]*ac[2]-ab[2]*ac[1], ab[2]*ac[0]-ab[0]*ac[2], ab[0]*ac[1]-ab[1]*ac[0])
        if projection == "box":
            axis = max(range(3), key=lambda i: abs(normal[i]))
            axis_name = ("x", "y", "z")[axis]
        else:
            axis_name = fixed[projection]
        u_axis, v_axis = axes[axis_name]
        axis_counts[axis_name] += 1
        coords = []
        for vertex in (a, b, c):
            u = (vertex[u_axis] - mins[u_axis]) / (extents[u_axis] or 1.0)
            v = (vertex[v_axis] - mins[v_axis]) / (extents[v_axis] or 1.0)
            coords.append((u * float(texture_scale), v * float(texture_scale)))
        uv_tokens = []
        pts = []
        for u, v in coords:
            lines.append(f"vt {u:.8f} {v:.8f}")
            uv_tokens.append(str(uv_index)); uv_index += 1
            u_view = u % 1.0
            v_view = v % 1.0
            if u > 0 and math.isclose(u_view, 0.0):
                u_view = 1.0
            if v > 0 and math.isclose(v_view, 0.0):
                v_view = 1.0
            px = max(0, min(preview_size - 1, int(u_view * (preview_size - 1))))
            py = max(0, min(preview_size - 1, int((1.0 - v_view) * (preview_size - 1))))
            pts.append((px, py))
        lines.append("f " + " ".join(f"{vertex+1}/{uv}" for vertex, uv in zip(tri, uv_tokens)))
        col = colors[axis_name]
        _rgba_line(img, preview_size, preview_size, *pts[0], *pts[1], col, 1)
        _rgba_line(img, preview_size, preview_size, *pts[1], *pts[2], col, 1)
        _rgba_line(img, preview_size, preview_size, *pts[2], *pts[0], col, 1)
    out = source.with_name(source.stem + "_nodo_uv.obj")
    mtl = source.with_name(source.stem + "_nodo_uv.mtl")
    preview = source.with_name(source.stem + "_nodo_uv_preview.png")
    report_path = project / "docs" / "graphics" / "uv" / (safe_id + "_uv_report.json")
    if out.exists() or mtl.exists() or preview.exists() or report_path.exists():
        raise GraphicsLabError("UV projection output already exists; choose another asset_id or clear the previous output.")
    lines.append("")
    out.write_text("\n".join(lines), encoding="utf-8")
    mtl.write_text("newmtl NODO_Neutral\nKd 0.72 0.74 0.78\nKs 0.04 0.04 0.04\nNs 24\n", encoding="utf-8")
    write_png_rgba(preview, preview_size, preview_size, img)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report = {"schema": "nodo.graphics.uv-projection-report.v1", "asset_id": safe_id, "source": relative_path, "output": out.relative_to(project).as_posix(), "projection": projection, "texture_scale": float(texture_scale), "vertex_count": len(vertices), "triangle_count": len(faces), "uv_coordinate_count": uv_index - 1, "projected_face_counts": axis_counts, "bounds": {"min": mins, "max": maxs}, "preview": preview.relative_to(project).as_posix(), "limitations": "Automatic box/planar projection only. It is not artist-authored seam layout or distortion-minimizing UV unwrap. Charts may overlap or stretch; inspect the UV preview, validate texel density, and author/adjust seams before final texturing."}
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return {"created": True, "asset_id": safe_id, "output": out.relative_to(project).as_posix(), "material_library": mtl.relative_to(project).as_posix(), "uv_preview": preview.relative_to(project).as_posix(), "report": report_path.relative_to(project).as_posix(), "vertex_count": len(vertices), "triangle_count": len(faces), "uv_coordinate_count": uv_index - 1, "projected_face_counts": axis_counts, "limitations": report["limitations"]}


def graphics_release_gate(project: Path, project_type: Any = "hybrid", target_engine: Any = "generic", target_platform: Any = "desktop") -> dict[str, Any]:
    """Read-only graphics gate: validates evidence and core file/manifest structure, not aesthetics."""
    if project_type not in {"game2d", "game3d", "hybrid"}:
        raise GraphicsLabError("project_type must be game2d, game3d or hybrid.")
    if target_engine not in {"generic", "godot4", "unity_urp", "unreal5", "threejs"}:
        raise GraphicsLabError("Unsupported target_engine.")
    if target_platform not in {"desktop", "mobile", "console"}:
        raise GraphicsLabError("Unsupported target_platform.")
    files = []
    for index, path in enumerate(project.rglob("*")):
        if index >= 20000:
            raise GraphicsLabError("Project contains more than 20,000 filesystem entries; narrow or split the graphics audit.")
        if path.is_symlink() or not path.is_file():
            continue
        try:
            rel = path.relative_to(project).as_posix()
            if any(part.startswith(".") or part in {"node_modules", ".venv", "__pycache__", "secrets"} for part in Path(rel).parts):
                continue
            files.append((rel, path.stat().st_size))
        except OSError:
            continue
    names = [name.casefold() for name, _ in files]
    def found(*suffixes: str) -> list[str]:
        return [name for name, _ in files if name.casefold().endswith(suffixes)]
    style_bibles = [name for name in names if name.endswith("style_bible.json")]
    pipelines = [name for name in names if name.endswith("pipeline_plan.json") or name.endswith("graphics_pipeline.json")]
    has_style = bool(style_bibles)
    has_pipeline = bool(pipelines)
    findings = []
    checks = []
    def add_check(code: str, label: str, passed: bool, severity: str, detail: str) -> None:
        checks.append({"code": code, "label": label, "passed": bool(passed), "severity_if_failed": severity, "detail": detail})
        if not passed:
            findings.append({"code": code, "severity": severity, "message": detail})
    add_check("art_direction", "Art direction bible", has_style, "high", "Generate a style bible to keep palette, silhouettes, materials and lighting coherent." if not has_style else "Style bible evidence found.")
    add_check("production_plan", "Graphics production plan", has_pipeline, "medium", "Generate a phased graphics pipeline plan with asset and QA gates." if not has_pipeline else "Graphics pipeline plan found.")
    [name for name in names if name.endswith(".tmj") or name.endswith("nodo_level_manifest.json")]
    sprites = [name for name in names if "spritesheet" in name and name.endswith(".png")]
    tilemaps = [name for name in names if name.endswith(".tmj")]
    models_3d = [name for name in names if name.endswith((".glb", ".gltf", ".obj"))]
    materials = [name for name in names if name.endswith("base_color.png") or name.endswith("material.json")]
    rigs = [name for name in names if name.endswith("rig_blueprint.json")]
    world_plans = [name for name in names if name.endswith("world_partition.json")]
    uv_files = [name for name in names if name.endswith("_nodo_uv.obj")]
    # Structural validation: a filename is not proof that an asset is usable.
    def safe_file(relative: Any) -> Path | None:
        if not isinstance(relative, str) or not relative or "\\" in relative:
            return None
        candidate = Path(relative)
        if candidate.is_absolute() or ".." in candidate.parts:
            return None
        try:
            resolved = (project / candidate).resolve()
            base = project.resolve()
            if not resolved.is_relative_to(base) or not resolved.is_file() or resolved.is_symlink():
                return None
            return resolved
        except (OSError, RuntimeError):
            return None
    def png_dimensions(path: Path) -> tuple[int, int] | None:
        try:
            with path.open("rb") as stream:
                header = stream.read(24)
            if len(header) != 24 or header[:8] != b"\x89PNG\r\n\x1a\n" or header[12:16] != b"IHDR":
                return None
            width, height = struct.unpack(">II", header[16:24])
            return (width, height) if 0 < width <= 16384 and 0 < height <= 16384 else None
        except (OSError, struct.error):
            return None
    def load_json(relative: str) -> dict[str, Any] | None:
        path = safe_file(relative)
        if path is None:
            return None
        try:
            if path.stat().st_size > 4 * 1024 * 1024:
                return None
            value = json.loads(path.read_text(encoding="utf-8"))
            return value if isinstance(value, dict) else None
        except (OSError, UnicodeError, json.JSONDecodeError):
            return None
    sprite_manifests = [rel for rel, _size in files if rel.casefold().endswith("sprite_animation.json")]
    valid_sprites = 0
    sprite_issues = []
    for manifest_rel in sprite_manifests:
        manifest = load_json(manifest_rel)
        sprite_path_rel = (manifest.get("files") or {}).get("spritesheet") if manifest else None
        sprite_path = safe_file(sprite_path_rel)
        dims = png_dimensions(sprite_path) if sprite_path else None
        frames = manifest.get("frames") if manifest else None
        declared_size = manifest.get("sheet_size") if manifest else None
        okay = bool(dims and isinstance(declared_size, list) and len(declared_size) == 2 and dims == tuple(declared_size) and isinstance(frames, list) and frames)
        if okay:
            for frame in frames:
                if not isinstance(frame, dict): okay = False; break
                try:
                    x, y, w, h = (int(frame[k]) for k in ("x", "y", "width", "height"))
                    duration = int(frame.get("duration_ms", 0))
                    if x < 0 or y < 0 or w <= 0 or h <= 0 or x+w > dims[0] or y+h > dims[1] or not 1 <= duration <= 10000:
                        okay = False; break
                except (KeyError, TypeError, ValueError):
                    okay = False; break
        if okay:
            valid_sprites += 1
        else:
            sprite_issues.append(manifest_rel)
    tilemap_files = [rel for rel, _size in files if rel.casefold().endswith(".tmj")]
    valid_tilemaps = 0
    for rel in tilemap_files:
        data = load_json(rel)
        if not data: continue
        try:
            width, height = int(data.get("width", 0)), int(data.get("height", 0))
            layers = data.get("layers")
            if width <= 0 or height <= 0 or not isinstance(layers, list) or not layers: continue
            valid = True
            for layer in layers:
                if not isinstance(layer, dict): valid = False; break
                if layer.get("type") == "tilelayer":
                    cells = layer.get("data")
                    if not isinstance(cells, list) or len(cells) != width*height: valid = False; break
            if valid: valid_tilemaps += 1
        except (TypeError, ValueError):
            continue
    valid_meshes = 0
    mesh_issues = []
    for rel, _size in files:
        lower = rel.casefold()
        if not lower.endswith((".glb", ".gltf", ".obj")): continue
        path = safe_file(rel)
        okay = False
        try:
            if path and lower.endswith(".glb"):
                with path.open("rb") as stream: header = stream.read(12)
                if len(header) == 12:
                    magic, version, declared = struct.unpack("<III", header)
                    okay = magic == 0x46546C67 and version == 2 and declared == path.stat().st_size and declared >= 20
            elif path and lower.endswith(".gltf"):
                doc = load_json(rel)
                okay = bool(doc and doc.get("asset", {}).get("version") == "2.0" and isinstance(doc.get("meshes"), list))
            elif path and lower.endswith(".obj"):
                vertex_count = face_count = 0; malformed = False
                for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                    stripped = line.strip()
                    if stripped.startswith("v "):
                        vertex_count += 1
                    elif stripped.startswith("f "):
                        fields = stripped.split()[1:]
                        if len(fields) < 3: malformed = True; break
                        indices = []
                        for token in fields:
                            try: indices.append(int(token.split("/", 1)[0]))
                            except ValueError: malformed = True; break
                        if malformed or len(set(indices)) < 3: malformed = True; break
                        if any(index == 0 or abs(index) > vertex_count for index in indices): malformed = True; break
                        face_count += 1
                okay = not malformed and vertex_count >= 3 and face_count >= 1
        except (OSError, ValueError, struct.error):
            okay = False
        if okay: valid_meshes += 1
        else: mesh_issues.append(rel)
    material_manifests = [rel for rel, _size in files if rel.casefold().endswith("material.json")]
    valid_materials = 0
    for rel in material_manifests:
        manifest = load_json(rel)
        maps = manifest.get("maps") if manifest else None
        if not isinstance(maps, dict) or not {"base_color", "normal", "roughness", "ambient_occlusion"}.issubset(maps):
            continue
        resolved_maps = [safe_file(value) for value in maps.values()]
        dims = [png_dimensions(path) if path else None for path in resolved_maps]
        if all(dim is not None for dim in dims) and len(set(dims)) == 1 and manifest.get("tileable") is True:
            valid_materials += 1
    if project_type in {"game2d", "hybrid"}:
        add_check("2d_tilemap", "2D tilemap", bool(tilemaps), "high", "Generate a Tiled-compatible .tmj map with collision and gameplay object layers." if not tilemaps else f"Found {len(tilemaps)} Tiled map(s).")
        add_check("2d_tilemap_integrity", "2D tilemap structure", valid_tilemaps == len(tilemap_files) and valid_tilemaps > 0, "high", f"Validated {valid_tilemaps}/{len(tilemap_files)} Tiled map(s); check dimensions and tile-layer data lengths." if tilemap_files else "No Tiled map is available to validate.")
        add_check("2d_sprite_sheet", "Animated 2D spritesheet", bool(sprites), "medium", "Generate an animation sheet with pivots, hitboxes and frame timings." if not sprites else f"Found {len(sprites)} sprite sheet(s).")
        add_check("2d_sprite_integrity", "2D sprite atlas integrity", valid_sprites == len(sprite_manifests) and valid_sprites > 0, "medium", f"Validated {valid_sprites}/{len(sprite_manifests)} sprite manifests, atlas dimensions and frame bounds." if sprite_manifests else "No animation manifest is available to validate.")
        playability_reports = [name for name in names if name.endswith("playability_audit.json")]
        add_check("2d_playability", "2D playability evidence", bool(playability_reports), "medium", "Run the platform-graph reachability audit and test the controller in the target engine." if not playability_reports else f"Found {len(playability_reports)} heuristic playability report(s).")
    if project_type in {"game3d", "hybrid"}:
        add_check("3d_mesh", "3D mesh", bool(models_3d), "high", "Generate or import a GLB/GLTF/OBJ asset." if not models_3d else f"Found {len(models_3d)} 3D mesh file(s).")
        add_check("3d_mesh_integrity", "3D mesh file integrity", valid_meshes == len(models_3d) and valid_meshes > 0, "high", f"Validated {valid_meshes}/{len(models_3d)} GLB/GLTF/OBJ files; inspect malformed headers, indices or geometry files." if models_3d else "No 3D mesh is available to validate.")
        add_check("pbr_materials", "PBR material pack", bool(materials), "medium", "Generate PBR texture maps/material manifests; simple MTL files are not counted as PBR packs." if not materials else f"Found {len(materials)} PBR texture/manifest file(s).")
        add_check("pbr_integrity", "PBR map-set integrity", valid_materials == len(material_manifests) and valid_materials > 0, "medium", f"Validated {valid_materials}/{len(material_manifests)} PBR manifests; all four required maps must exist with matching dimensions." if material_manifests else "No complete PBR material manifest is available to validate.")
        add_check("rig", "Rigging blueprint", bool(rigs), "medium", "Generate a skeleton blueprint and then fit bones/weights in the engine or DCC." if not rigs else f"Found {len(rigs)} rig blueprint(s).")
        add_check("world_partition", "World partition plan", bool(world_plans), "low", "Generate a world cell/LOD/streaming plan for large scenes." if not world_plans else f"Found {len(world_plans)} world plan(s).")
        add_check("uv_projection", "UV projection evidence", bool(uv_files), "low", "Create a UV projection preview or author UVs in a DCC." if not uv_files else f"Found {len(uv_files)} UV-projected OBJ(s).")
        model_quality_reports = [name for name in names if "quality_audit" in name and name.endswith(".json")]
        add_check("model_quality", "Model quality evidence", bool(model_quality_reports), "medium", "Run topology, bounds, normals and collision audits on imported hero meshes." if not model_quality_reports else f"Found {len(model_quality_reports)} model quality report(s).")
    engine_markers = {
        "generic": True,
        "godot4": any(name.endswith("project.godot") for name in names),
        "unity_urp": any(name.endswith("projectversion.txt") for name in names) or any(name.endswith(".unity") for name in names),
        "unreal5": any(name.endswith(".uproject") for name in names),
        "threejs": any(name.endswith("package.json") for name in names),
    }
    add_check("engine_project", "Target engine project marker", engine_markers[target_engine], "medium", f"No {target_engine} project marker found; export/import generated assets into a real engine project before delivery." if not engine_markers[target_engine] else f"Target engine marker present for {target_engine}.")
    total = len(checks)
    score = round(sum(1 for item in checks if item["passed"]) * 100 / max(1, total))
    blockers = [item for item in findings if item["severity"] == "high"]
    status = "ready_for_engine_review" if not blockers else "needs_work"
    report = {"schema": "nodo.graphics.release-gate.v1", "status": status, "project_type": project_type, "target_engine": target_engine, "target_platform": target_platform, "score": score, "passed_checks": sum(1 for item in checks if item["passed"]), "total_checks": total, "blocker_count": len(blockers), "checks": checks, "findings": findings, "inventory": {"file_count": len(files), "tilemaps": len(tilemaps), "spritesheets": len(sprites), "meshes_3d": len(models_3d), "material_files": len(materials), "rig_blueprints": len(rigs), "world_plans": len(world_plans), "uv_meshes": len(uv_files), "valid_tilemaps": valid_tilemaps, "valid_sprite_manifests": valid_sprites, "valid_mesh_files": valid_meshes, "valid_pbr_manifests": valid_materials}, "limitations": "Read-only structural/evidence gate. It validates PNG dimensions, sprite-frame bounds, Tiled layer dimensions, GLB/GLTF/OBJ file structure and PBR map completeness, but does not inspect visual aesthetics, compile the project, test gameplay in the engine, measure FPS, validate shader compilation or replace human art direction and platform QA. A pass means ready for engine review, not shipping approval."}
    out = project / "docs" / "quality" / "graphics_release_gate.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return report
