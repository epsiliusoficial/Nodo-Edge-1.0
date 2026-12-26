"""Offline 3D asset studio: procedural GLB generation and software inspection.

No browser, Chromium, Playwright, GPU, Blender or third-party renderer is required.
The generated assets are editable glTF 2.0 binary files with PBR materials and
small transform animations. The software viewport is an inspection renderer,
not a physically based path tracer or a replacement for a target engine.
"""
from __future__ import annotations

import base64
from bisect import bisect_right
from array import array
import json
import math
import struct
import zlib
from collections import defaultdict
from pathlib import Path
from typing import Any

MAX_PARTS = 160
MAX_VERTICES = 120_000
MAX_FACES = 180_000
# A bounded higher ceiling is used only when the software viewport loads a
# dense model for display decimation. Inspection/audit callers keep the stricter
# defaults above and do not silently accept oversized source assets.
MAX_PREVIEW_VERTICES = 500_000
MAX_PREVIEW_FACES = 350_000
MAX_RENDER_SIZE = 1024


class SceneStudioError(ValueError):
    pass


def _finite(value: Any, label: str, minimum: float = -1_000_000, maximum: float = 1_000_000) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or not minimum <= float(value) <= maximum:
        raise SceneStudioError(f"{label} must be finite and between {minimum} and {maximum}.")
    return float(value)


def _vec3(value: Any, label: str, default: tuple[float, float, float] | None = None) -> tuple[float, float, float]:
    if value is None and default is not None:
        return default
    if isinstance(value, dict):
        vals = [value.get("x"), value.get("y"), value.get("z")]
    elif isinstance(value, (list, tuple)) and len(value) == 3:
        vals = list(value)
    else:
        raise SceneStudioError(f"{label} must be a 3-number array or x/y/z object.")
    return tuple(_finite(x, f"{label}[{i}]", -100_000, 100_000) for i, x in enumerate(vals))  # type: ignore[return-value]


def _rgb(value: Any, default: tuple[float, float, float]) -> tuple[float, float, float]:
    if value is None:
        return default
    if not isinstance(value, (list, tuple)) or len(value) not in (3, 4):
        raise SceneStudioError("color must be a 3- or 4-number RGB(A) array with channels from 0 to 1.")
    vals = tuple(_finite(x, "color channel", 0, 1) for x in value[:3])
    return vals  # type: ignore[return-value]


def _unit(v: tuple[float, float, float]) -> tuple[float, float, float]:
    n = math.sqrt(sum(x*x for x in v)) or 1.0
    return (v[0]/n, v[1]/n, v[2]/n)


def _cross(a: tuple[float, float, float], b: tuple[float, float, float]) -> tuple[float, float, float]:
    return (a[1]*b[2]-a[2]*b[1], a[2]*b[0]-a[0]*b[2], a[0]*b[1]-a[1]*b[0])


def _add(a: tuple[float, float, float], b: tuple[float, float, float]) -> tuple[float, float, float]:
    return (a[0]+b[0], a[1]+b[1], a[2]+b[2])


def _sub(a: tuple[float, float, float], b: tuple[float, float, float]) -> tuple[float, float, float]:
    return (a[0]-b[0], a[1]-b[1], a[2]-b[2])


def _mul(a: tuple[float, float, float], s: float) -> tuple[float, float, float]:
    return (a[0]*s, a[1]*s, a[2]*s)


def _dot(a: tuple[float, float, float], b: tuple[float, float, float]) -> float:
    return a[0]*b[0]+a[1]*b[1]+a[2]*b[2]


# ----------------------------- primitive meshes -----------------------------

def _uv_sphere(segments: int = 32, rings: int = 20):
    vertices, normals, uvs, indices = [], [], [], []
    for iy in range(rings + 1):
        v = iy / rings
        theta = math.pi * v
        for ix in range(segments + 1):
            u = ix / segments
            phi = 2 * math.pi * u
            n = (math.sin(theta)*math.cos(phi), math.cos(theta), math.sin(theta)*math.sin(phi))
            vertices.append(n); normals.append(n); uvs.append((u, 1-v))
    for iy in range(rings):
        for ix in range(segments):
            a = iy*(segments+1)+ix; b = a+segments+1
            # Avoid zero-area pole triangles: one triangle per cap sector.
            if iy == 0:
                indices.extend((a, b, b+1))
            elif iy == rings-1:
                indices.extend((a, b, a+1))
            else:
                indices.extend((a, b, a+1, b, b+1, a+1))
    return vertices, normals, uvs, indices


def _box_mesh():
    # Separate face vertices give clean hard normals and proper PBR shading.
    vertices=[]; normals=[]; uvs=[]; indices=[]
    faces=[((1,0,0),[(.5,-.5,-.5),(.5,.5,-.5),(.5,.5,.5),(.5,-.5,.5)]),
           ((-1,0,0),[(-.5,-.5,.5),(-.5,.5,.5),(-.5,.5,-.5),(-.5,-.5,-.5)]),
           ((0,1,0),[(-.5,.5,.5),(.5,.5,.5),(.5,.5,-.5),(-.5,.5,-.5)]),
           ((0,-1,0),[(-.5,-.5,-.5),(.5,-.5,-.5),(.5,-.5,.5),(-.5,-.5,.5)]),
           ((0,0,1),[(.5,-.5,.5),(.5,.5,.5),(-.5,.5,.5),(-.5,-.5,.5)]),
           ((0,0,-1),[(-.5,-.5,-.5),(-.5,.5,-.5),(.5,.5,-.5),(.5,-.5,-.5)])]
    for normal, corners in faces:
        base=len(vertices); vertices.extend(corners); normals.extend([normal]*4); uvs.extend([(0,0),(0,1),(1,1),(1,0)]); indices.extend([base,base+1,base+2,base,base+2,base+3])
    return vertices,normals,uvs,indices


def _capsule_mesh(segments: int = 32, rings: int = 20, scale: tuple[float, float, float] = (1, 1, 1)):
    """Create a real closed capsule with hemispherical ends and a cylindrical body.

    The source model's scale tuple is baked into the mesh so non-uniform limb
    proportions remain predictable while the node itself stays unit-scaled.
    """
    rx, half_height, rz = (max(0.001, float(value)) for value in scale)
    cap_radius = min(half_height, (rx + rz) * 0.5)
    cylinder_half = max(0.0, half_height - cap_radius)
    segments = max(12, int(segments))
    cap_steps = max(4, int(rings) // 4)
    profile: list[tuple[float, float, float, float]] = []
    if cylinder_half <= 1e-6:
        # A very short capsule becomes an ellipsoid rather than a pinched shape.
        for step in range(int(rings) + 1):
            angle = -math.pi / 2 + math.pi * step / int(rings)
            profile.append((half_height * math.sin(angle), math.cos(angle),
                            math.sin(angle) / half_height, math.cos(angle)))
    else:
        for step in range(cap_steps + 1):
            angle = -math.pi / 2 + (math.pi / 2) * step / cap_steps
            profile.append((-cylinder_half + cap_radius * math.sin(angle), math.cos(angle),
                            math.sin(angle) / cap_radius, math.cos(angle)))
        cylinder_steps = max(2, int(rings) // 2)
        for step in range(1, cylinder_steps):
            y = -cylinder_half + 2 * cylinder_half * step / cylinder_steps
            profile.append((y, 1.0, 0.0, 1.0))
        for step in range(1, cap_steps + 1):
            angle = (math.pi / 2) * step / cap_steps
            profile.append((cylinder_half + cap_radius * math.sin(angle), math.cos(angle),
                            math.sin(angle) / cap_radius, math.cos(angle)))

    vertices: list[tuple[float, float, float]] = []
    normals: list[tuple[float, float, float]] = []
    uvs: list[tuple[float, float]] = []
    indices: list[int] = []
    for ring_index, (y, radial, normal_y, normal_radial) in enumerate(profile):
        for side in range(segments + 1):
            phi = 2 * math.pi * side / segments
            cp, sp = math.cos(phi), math.sin(phi)
            vertices.append((rx * radial * cp, y, rz * radial * sp))
            normals.append(_unit((normal_radial * cp / rx, normal_y, normal_radial * sp / rz)))
            uvs.append((side / segments, ring_index / max(1, len(profile) - 1)))
    for ring_index in range(len(profile) - 1):
        for side in range(segments):
            a = ring_index * (segments + 1) + side
            b = a + segments + 1
            if ring_index == 0:
                indices.extend((a, b, b + 1))
            elif ring_index == len(profile) - 2:
                indices.extend((a, b, a + 1))
            else:
                indices.extend((a, b, a + 1, b, b + 1, a + 1))
    return vertices, normals, uvs, indices

def _organic_limb_mesh(
    segments: int = 28,
    rings: int = 24,
    scale: tuple[float, float, float] = (0.12, 0.4, 0.12),
    bend: tuple[float, float] = (0.0, 0.0),
):
    """Create a tapered, subtly curved anatomical limb instead of a capsule.

    The profile has a shoulder/thigh muscle belly, a narrower joint transition,
    and an asymmetric centerline. Dimensions are baked into the mesh so its
    existing anatomical pivot remains valid in glTF. Pole vertices and the
    circular seam are shared, keeping the mesh topologically closed.
    """
    rx, half_height, rz = (max(0.001, float(value)) for value in scale)
    bx, bz = (float(value) for value in bend)
    segments = max(12, int(segments))
    rings = max(12, int(rings))

    def shape(u: float):
        cap = max(0.0, math.sin(math.pi * u)) ** 0.72
        upper_belly = 0.22 * math.exp(-((u - 0.72) / 0.19) ** 2)
        lower_belly = 0.08 * math.exp(-((u - 0.28) / 0.17) ** 2)
        radial_x = cap * (0.80 + upper_belly + lower_belly)
        radial_z = cap * (0.86 + upper_belly * 0.62 + lower_belly * 0.45)
        center_x = bx * math.sin(math.pi * u) + 0.035 * rx * math.sin(2 * math.pi * u)
        center_z = bz * math.sin(math.pi * u) + 0.045 * rz * math.sin(2 * math.pi * u)
        return (u, radial_x, radial_z, center_x, center_z)

    vertices: list[tuple[float, float, float]] = [(0.0, -half_height, 0.0)]
    normals: list[tuple[float, float, float]] = [(0.0, -1.0, 0.0)]
    uvs: list[tuple[float, float]] = [(0.5, 0.0)]
    profile = [shape(ring / rings) for ring in range(1, rings)]
    row = segments
    for ring, (u, radial_x, radial_z, center_x, center_z) in enumerate(profile):
        previous_profile = shape(max(0.0, u - 1.0 / rings))
        next_profile = shape(min(1.0, u + 1.0 / rings))
        span = max(1e-12, next_profile[0] - previous_profile[0])
        drx_du = (next_profile[1] - previous_profile[1]) / span
        drz_du = (next_profile[2] - previous_profile[2]) / span
        dcx_du = (next_profile[3] - previous_profile[3]) / span
        dcz_du = (next_profile[4] - previous_profile[4]) / span
        for side in range(segments):
            theta = 2.0 * math.pi * side / segments
            cosine, sine = math.cos(theta), math.sin(theta)
            vertices.append((
                center_x + rx * radial_x * cosine,
                -half_height + 2.0 * half_height * u,
                center_z + rz * radial_z * sine,
            ))
            tangent_u = (
                dcx_du + rx * drx_du * cosine,
                2.0 * half_height,
                dcz_du + rz * drz_du * sine,
            )
            tangent_theta = (-rx * radial_x * sine, 0.0, rz * radial_z * cosine)
            normal = _cross(tangent_u, tangent_theta)
            if _dot(normal, normal) <= 1e-18:
                normal = (cosine, 0.0, sine)
            normals.append(_unit(normal))
            uvs.append((side / segments, 1.0 - u))

    top_index = len(vertices)
    vertices.append((0.0, half_height, 0.0))
    normals.append((0.0, 1.0, 0.0))
    uvs.append((0.5, 1.0))
    indices: list[int] = []
    first_ring = 1
    for side in range(segments):
        nxt = (side + 1) % segments
        indices.extend((0, first_ring + side, first_ring + nxt))
    for ring in range(len(profile) - 1):
        base = 1 + ring * row
        upper = base + row
        for side in range(segments):
            nxt = (side + 1) % segments
            a = base + side
            b = upper + side
            c = base + nxt
            d = upper + nxt
            indices.extend((a, b, c, b, d, c))
    last_ring = 1 + (len(profile) - 1) * row
    for side in range(segments):
        nxt = (side + 1) % segments
        indices.extend((last_ring + side, top_index, last_ring + nxt))
    return vertices, normals, uvs, indices

def _cylinder_mesh(segments: int = 32, cone: bool = False):
    vertices=[]; normals=[]; uvs=[]; indices=[]
    if cone:
        for i in range(segments+1):
            a=2*math.pi*i/segments;n=_unit((math.cos(a),.5,math.sin(a)))
            vertices.append((.5*math.cos(a),-.5,.5*math.sin(a)));normals.append(n);uvs.append((i/segments,0))
        tip=len(vertices);vertices.append((0,.5,0));normals.append((0,1,0));uvs.append((.5,1))
        for i in range(segments):indices.extend((i,tip,i+1))
        center=len(vertices);vertices.append((0,-.5,0));normals.append((0,-1,0));uvs.append((.5,.5))
        for i in range(segments):indices.extend((center,i,i+1))
        return vertices,normals,uvs,indices
    for y in (-.5,.5):
        for i in range(segments+1):
            a=2*math.pi*i/segments;n=(math.cos(a),0,math.sin(a))
            vertices.append((.5*math.cos(a),y,.5*math.sin(a)));normals.append(n);uvs.append((i/segments,0 if y<0 else 1))
    for i in range(segments):
        a=i;b=segments+1+i;indices.extend((a,b,a+1,b,b+1,a+1))
    # The ring parameterization advances from +X toward +Z. Its cap
    # triangles therefore need the opposite ordering from the former code:
    # the bottom faces point -Y and the top faces point +Y.
    for y,normal,reverse in [(-.5,(0,-1,0),False),(.5,(0,1,0),True)]:
        center=len(vertices);vertices.append((0,y,0));normals.append(normal);uvs.append((.5,.5));ring=0 if y<0 else segments+1
        for i in range(segments):
            if reverse:indices.extend((center,ring+i+1,ring+i))
            else:indices.extend((center,ring+i,ring+i+1))
    return vertices,normals,uvs,indices


def _torus_mesh(segments: int = 40, sides: int = 12):
    vertices=[]; normals=[]; uvs=[]; indices=[]; major=.72; minor=.22
    for i in range(segments+1):
        u=i/segments*2*math.pi
        for j in range(sides+1):
            v=j/sides*2*math.pi
            n=(math.cos(u)*math.cos(v), math.sin(v), math.sin(u)*math.cos(v))
            vertices.append(((major+minor*math.cos(v))*math.cos(u), minor*math.sin(v), (major+minor*math.cos(v))*math.sin(u)))
            normals.append(_unit(n)); uvs.append((i/segments,j/sides))
    for i in range(segments):
        for j in range(sides):
            a=i*(sides+1)+j; b=a+sides+1; indices.extend((a,b,a+1,b,b+1,a+1))
    return vertices,normals,uvs,indices


def _tube_mesh(points: list[tuple[float,float,float]], radius: float=.06, sides: int=10):
    if len(points)<2: raise SceneStudioError("A tube needs at least two points.")
    vertices=[]; normals=[]; uvs=[]; indices=[]
    for i,p in enumerate(points):
        tangent=_unit(_sub(points[min(i+1,len(points)-1)],points[max(0,i-1)]))
        ref=(0,1,0) if abs(tangent[1])<.9 else (1,0,0)
        right=_unit(_cross(tangent,ref)); up=_unit(_cross(right,tangent))
        for j in range(sides+1):
            a=2*math.pi*j/sides; n=_add(_mul(right,math.cos(a)),_mul(up,math.sin(a)))
            vertices.append(_add(p,_mul(n,radius))); normals.append(n); uvs.append((j/sides,i/(len(points)-1)))
    for i in range(len(points)-1):
        for j in range(sides):
            a=i*(sides+1)+j;b=a+sides+1;indices.extend((a,b,a+1,b,b+1,a+1))
    # Close both ends with triangle fans for a watertight tube surface.
    # The start cap faces against the path tangent; the end cap faces with it.
    # The previous flags were reversed, leaving every procedural tube with two
    # inward-facing caps despite having a closed, otherwise valid side surface.
    for ring, reverse in ((0, False), (len(points)-1, True)):
        center=len(vertices)
        tangent=_unit(_sub(points[1],points[0]) if ring==0 else _sub(points[-1],points[-2]))
        vertices.append(tuple(points[ring]));normals.append(_mul(tangent,-1 if reverse else 1));uvs.append((.5,.5))
        base=ring*(sides+1)
        for j in range(sides):
            a,b=base+j,base+j+1
            indices.extend((center,b,a) if reverse else (center,a,b))
    return vertices,normals,uvs,indices


class _GLBBuilder:
    def __init__(self):
        self.binary=bytearray(); self.buffer_views=[]; self.accessors=[]; self.meshes=[]; self.nodes=[]; self.materials=[]; self.animations=[]; self.material_cache={}

    def _append(self, data: bytes, target: int | None = None) -> int:
        while len(self.binary)%4: self.binary.append(0)
        offset=len(self.binary); self.binary.extend(data)
        view={"buffer":0,"byteOffset":offset,"byteLength":len(data)}
        if target: view["target"]=target
        self.buffer_views.append(view); return len(self.buffer_views)-1

    def _accessor(self, data: bytes, component: int, count: int, kind: str, view: int, minimum=None, maximum=None):
        item={"bufferView":view,"componentType":component,"count":count,"type":kind}
        if minimum is not None: item["min"]=minimum
        if maximum is not None: item["max"]=maximum
        self.accessors.append(item); return len(self.accessors)-1

    def material(self, color, metallic=0.0, roughness=.58, name="Material"):
        color=tuple(round(float(c),5) for c in color)
        key=(color,round(metallic,4),round(roughness,4),name)
        if key in self.material_cache:return self.material_cache[key]
        self.materials.append({"name":name,"pbrMetallicRoughness":{"baseColorFactor":[*color,1],"metallicFactor":max(0,min(1,float(metallic))),"roughnessFactor":max(.04,min(1,float(roughness)))},"doubleSided":False})
        idx=len(self.materials)-1;self.material_cache[key]=idx;return idx

    def add_part(self, part: dict[str,Any], geometry_cache: dict[str,Any]):
        kind=part["primitive"]; seg=int(part.get("segments",32)); rings=int(part.get("rings",20))
        cache_key=f"{kind}:{seg}:{rings}"
        if kind in {"capsule", "organic_limb"}:
            cache_key += ":" + repr(tuple(float(value) for value in part.get("scale", (1, 1, 1))))
        if kind == "organic_limb":
            cache_key += ":" + repr(tuple(float(value) for value in part.get("bend", (0.0, 0.0))))
        if kind == "tube":
            # A tube's control points and radius define its shape. Omitting them
            # from the cache key aliases unrelated curves (tail, smile, brows)
            # to the first tube and stacks several meshes at the wrong location.
            cache_key += ":" + repr((tuple(tuple(float(c) for c in p) for p in part.get("points", [])), float(part.get("radius", .06))))
        if cache_key not in geometry_cache:
            if kind == "sphere": geometry_cache[cache_key]=_uv_sphere(seg,rings)
            elif kind == "capsule": geometry_cache[cache_key]=_capsule_mesh(seg,rings,tuple(part.get("scale",(1,1,1))))
            elif kind == "organic_limb": geometry_cache[cache_key]=_organic_limb_mesh(seg,rings,tuple(part.get("scale",(1,1,1))),tuple(part.get("bend",(0.0,0.0))))
            elif kind=="box": geometry_cache[cache_key]=_box_mesh()
            elif kind=="cylinder": geometry_cache[cache_key]=_cylinder_mesh(seg,False)
            elif kind=="cone": geometry_cache[cache_key]=_cylinder_mesh(seg,True)
            elif kind=="torus": geometry_cache[cache_key]=_torus_mesh(seg,max(8,rings//2))
            elif kind=="tube": geometry_cache[cache_key]=_tube_mesh(part["points"],float(part.get("radius",.06)),max(6,seg//2))
            else: raise SceneStudioError(f"Unsupported primitive: {kind}")
        vertices,normals,uvs,indices=geometry_cache[cache_key]
        if len(vertices)>MAX_VERTICES: raise SceneStudioError("Generated part exceeds vertex limit.")
        flat=[v for p in vertices for v in p]
        pos_view=self._append(struct.pack("<"+"f"*len(flat),*flat),34962)
        lo=[min(v[i] for v in vertices) for i in range(3)];hi=[max(v[i] for v in vertices) for i in range(3)]
        pos_acc=self._accessor(b"",5126,len(vertices),"VEC3",pos_view,lo,hi)
        flatn=[v for p in normals for v in p];norm_view=self._append(struct.pack("<"+"f"*len(flatn),*flatn),34962);norm_acc=self._accessor(b"",5126,len(normals),"VEC3",norm_view)
        flatu=[v for p in uvs for v in p];uv_view=self._append(struct.pack("<"+"f"*len(flatu),*flatu),34962);uv_acc=self._accessor(b"",5126,len(uvs),"VEC2",uv_view)
        comp=5123 if len(vertices)<65536 else 5125;code="H" if comp==5123 else "I"
        idx_view=self._append(struct.pack("<"+code*len(indices),*indices),34963);idx_acc=self._accessor(b"",comp,len(indices),"SCALAR",idx_view)
        material_idx=self.material(part["color"],part.get("metallic",0),part.get("roughness",.58),part.get("material_name",part["name"]+" material"))
        mesh={"name":part["name"],"primitives":[{"attributes":{"POSITION":pos_acc,"NORMAL":norm_acc,"TEXCOORD_0":uv_acc},"indices":idx_acc,"material":material_idx,"mode":4}]}
        self.meshes.append(mesh); mesh_idx=len(self.meshes)-1
        node_scale = [1, 1, 1] if kind in {"capsule", "organic_limb"} else list(part.get("scale", (1, 1, 1)))
        position = tuple(part.get("position", (0, 0, 0)))
        node={"name":part["name"],"mesh":mesh_idx,"translation":list(position),"scale":node_scale,"rotation":list(part.get("rotation",(0,0,0,1))),"extras":{"collision_group":part.get("collision_group","model"),"part_role":part.get("role","detail")}}
        self.nodes.append(node)
        pivot = part.get("pivot")
        if pivot is None:
            return len(self.nodes)-1
        pivot_position = tuple(float(value) for value in pivot)
        if len(pivot_position) != 3 or not all(math.isfinite(value) for value in pivot_position):
            raise SceneStudioError(f"{part['name']}.pivot must contain three finite coordinates.")
        # Keep the mesh's geometry local and place it relative to a transform-only
        # parent. Animations now rotate around the real joint location rather than
        # spinning a leg around its own midpoint.
        node["translation"] = [position[index] - pivot_position[index] for index in range(3)]
        pivot_node = {
            "name": part["name"] + "_Joint",
            "translation": list(pivot_position),
            "children": [len(self.nodes)-1],
            "extras": {"joint_for": part["name"], "part_role": "animation_pivot"},
        }
        self.nodes.append(pivot_node)
        return len(self.nodes)-1

    def add_raw_mesh(self, name: str, vertices, normals, indices, materials, collision_group="model"):
        """Attach a fused multi-material mesh generated by the SDF mesher."""
        if not vertices or not indices:
            raise SceneStudioError("Fused organic surface is empty.")
        flat=[c for v in vertices for c in v]
        pv=self._append(struct.pack("<"+"f"*len(flat),*flat),34962)
        lo=[min(v[i] for v in vertices) for i in range(3)];hi=[max(v[i] for v in vertices) for i in range(3)]
        pa=self._accessor(b"",5126,len(vertices),"VEC3",pv,lo,hi)
        flatn=[c for v in normals for c in v];nv=self._append(struct.pack("<"+"f"*len(flatn),*flatn),34962);na=self._accessor(b"",5126,len(normals),"VEC3",nv)
        uvs=[((v[0]-lo[0])/(hi[0]-lo[0] or 1),(v[2]-lo[2])/(hi[2]-lo[2] or 1)) for v in vertices]
        flatu=[c for uv in uvs for c in uv];uv=self._append(struct.pack("<"+"f"*len(flatu),*flatu),34962);ua=self._accessor(b"",5126,len(uvs),"VEC2",uv)
        primitives=[]
        for mi,faces in enumerate(indices):
            if not faces:continue
            flatidx=[index for tri in faces for index in tri]
            comp=5123 if len(vertices)<65536 else 5125;code="H" if comp==5123 else "I"
            iv=self._append(struct.pack("<"+code*len(flatidx),*flatidx),34963);ia=self._accessor(b"",comp,len(flatidx),"SCALAR",iv)
            color,metallic,roughness,mat_name=materials[mi]
            mat=self.material(color,metallic,roughness,mat_name)
            primitives.append({"attributes":{"POSITION":pa,"NORMAL":na,"TEXCOORD_0":ua},"indices":ia,"material":mat,"mode":4})
        self.meshes.append({"name":name,"primitives":primitives});mesh_idx=len(self.meshes)-1
        self.nodes.append({"name":name,"mesh":mesh_idx,"translation":[0,0,0],"extras":{"collision_group":collision_group,"part_role":"fused_organic_surface"}})
        return len(self.nodes)-1

    def add_animation(self, name: str, duration: float, tracks: list[dict[str,Any]]):
        if not tracks:return
        default_times=[0.0,duration*.5,duration]
        samplers=[];channels=[]
        for track in tracks:
            path=track["path"];values=track["values"];node=track["node"]
            if path=="rotation": kind="VEC4";flat=[c for value in values for c in value]
            elif path=="translation": kind="VEC3";flat=[c for value in values for c in value]
            else:continue
            times=track.get("times",default_times)
            if len(times)!=len(values) or len(times)<2 or times[0]!=0 or abs(times[-1]-duration)>1e-6:
                raise SceneStudioError(f"Animation track {node} must have matching key times spanning the clip duration.")
            if any(not math.isfinite(float(value)) for value in times) or any(times[i]>=times[i+1] for i in range(len(times)-1)):
                raise SceneStudioError(f"Animation track {node} key times must be finite and strictly increasing.")
            time_view=self._append(struct.pack("<"+"f"*len(times),*times))
            time_acc=self._accessor(b"",5126,len(times),"SCALAR",time_view,[0],[duration])
            view=self._append(struct.pack("<"+"f"*len(flat),*flat),34962);acc=self._accessor(b"",5126,len(values),kind,view)
            samplers.append({"input":time_acc,"output":acc,"interpolation":track.get("interpolation","LINEAR")});channels.append({"sampler":len(samplers)-1,"target":{"node":node,"path":path}})
        if channels:self.animations.append({"name":name,"samplers":samplers,"channels":channels})

    def finish(self, name: str, extras: dict[str,Any]) -> bytes:
        # Nodes referenced as children are not scene roots. This matters for
        # transform-pivot hierarchies used by articulated animation clips.
        child_nodes = {child for node in self.nodes for child in node.get("children", [])}
        scene_roots = [index for index in range(len(self.nodes)) if index not in child_nodes]
        doc={"asset":{"version":"2.0","generator":"NODO Edge Scene Studio 0.33"},"scene":0,"scenes":[{"nodes":scene_roots}],"nodes":self.nodes,"meshes":self.meshes,"materials":self.materials,"accessors":self.accessors,"bufferViews":self.buffer_views,"buffers":[{"byteLength":len(self.binary)}],"extras":{"asset_name":name,**extras}}
        if self.animations:doc["animations"]=self.animations
        json_chunk=json.dumps(doc,separators=(",",":"),ensure_ascii=False).encode("utf-8")
        while len(json_chunk)%4:json_chunk+=b" "
        binary=bytes(self.binary)
        while len(binary)%4:binary+=b"\0"
        total=12+8+len(json_chunk)+8+len(binary)
        return struct.pack("<III",0x46546C67,2,total)+struct.pack("<II",len(json_chunk),0x4E4F534A)+json_chunk+struct.pack("<II",len(binary),0x004E4942)+binary


def _ellipsoid_sdf(point, center, radii, exponent=2.0):
    """Approximate signed distance for ellipsoids and rounded superellipsoids.

    Exponent 2 preserves the established ellipsoid field. Values above 2
    produce fuller, less spherical rounded-box anatomy without adding a mesh
    primitive seam to the fused body surface.
    """
    q=_sub(point,center);r=tuple(max(1e-5,x) for x in radii)
    power=max(2.0,min(3.2,float(exponent)))
    if abs(power-2.0)<1e-9:
        k0=math.sqrt((q[0]/r[0])**2+(q[1]/r[1])**2+(q[2]/r[2])**2)
        k1=math.sqrt((q[0]/(r[0]*r[0]))**2+(q[1]/(r[1]*r[1]))**2+(q[2]/(r[2]*r[2]))**2)
        return k0*(k0-1)/(k1 or 1e-8)
    terms=[(abs(q[i])/r[i])**power for i in range(3)]
    norm_sum=sum(terms)
    if norm_sum<=1e-18:return -min(r)
    return (norm_sum**(1.0/power)-1.0)*min(r)


def _smooth_min(a,b,k):
    h=max(0.0,min(1.0,.5+.5*(b-a)/k))
    return b*(1-h)+a*h-k*h*(1-h)


def _orient_triangles_consistently(
    vertices: list[tuple[float, float, float]],
    triangles: list[tuple[int, int, int]],
    vertex_normals: list[tuple[float, float, float]],
) -> tuple[list[tuple[int, int, int]], dict[str, int]]:
    """Orient each manifold face component consistently, then outward to SDF gradients.

    The parity pass fixes local winding across shared edges. The final gradient
    pass chooses the outward direction per connected component, avoiding the
    unreliable assumption that a tetrahedron's inside-vertex centroid always
    lies on the correct side of every generated surface triangle.
    """
    edge_uses: dict[tuple[int, int], list[tuple[int, int]]] = defaultdict(list)
    for face_index, (a, b, c) in enumerate(triangles):
        for left, right in ((a, b), (b, c), (c, a)):
            key = (left, right) if left < right else (right, left)
            direction = 1 if left < right else -1
            edge_uses[key].append((face_index, direction))

    adjacency: dict[int, list[tuple[int, int]]] = defaultdict(list)
    for uses in edge_uses.values():
        if len(uses) != 2:
            continue
        (left_face, left_direction), (right_face, right_direction) = uses
        parity = 1 if left_direction == right_direction else 0
        adjacency[left_face].append((right_face, parity))
        adjacency[right_face].append((left_face, parity))

    flips: dict[int, int] = {}
    components: list[list[int]] = []
    conflicts = 0
    for seed in range(len(triangles)):
        if seed in flips:
            continue
        flips[seed] = 0
        queue = [seed]
        component: list[int] = []
        while queue:
            current = queue.pop()
            component.append(current)
            for neighbour, parity in adjacency.get(current, ()):
                expected = flips[current] ^ parity
                if neighbour not in flips:
                    flips[neighbour] = expected
                    queue.append(neighbour)
                elif flips[neighbour] != expected:
                    conflicts += 1
        components.append(component)

    oriented: list[tuple[int, int, int]] = []
    for face_index, triangle in enumerate(triangles):
        oriented.append((triangle[0], triangle[2], triangle[1]) if flips.get(face_index, 0) else triangle)

    outward_flipped_components = 0
    for component in components:
        alignment = 0.0
        for face_index in component:
            a, b, c = oriented[face_index]
            face_normal = _cross(_sub(vertices[b], vertices[a]), _sub(vertices[c], vertices[a]))
            target = _unit(_add(_add(vertex_normals[a], vertex_normals[b]), vertex_normals[c]))
            alignment += _dot(face_normal, target)
        if alignment < -1e-12:
            outward_flipped_components += 1
            for face_index in component:
                a, b, c = oriented[face_index]
                oriented[face_index] = (a, c, b)

    return oriented, {
        "face_components": len(components),
        "parity_flipped_faces": sum(flips.values()),
        "outward_flipped_components": outward_flipped_components,
        "orientation_conflicts": conflicts,
    }


def _triangle_shape_quality(
    vertices: list[tuple[float, float, float]], triangle: tuple[int, int, int]
) -> float:
    """Return a scale-independent triangle quality in [0, 1].

    Equilateral triangles score 1; degenerate/sliver triangles approach 0.
    The metric is 4*sqrt(3)*area / sum(edge_length_squared).
    """
    a, b, c = (vertices[index] for index in triangle)
    ab = _sub(b, a)
    ac = _sub(c, a)
    bc = _sub(c, b)
    twice_area = math.sqrt(sum(value * value for value in _cross(ab, ac)))
    edge_sum = _dot(ab, ab) + _dot(ac, ac) + _dot(bc, bc)
    if edge_sum <= 1e-24 or twice_area <= 1e-15:
        return 0.0
    return min(1.0, (2.0 * math.sqrt(3.0) * twice_area) / edge_sum)


def _ellipsoid_sdf_gradient(
    point: tuple[float, float, float],
    center: tuple[float, float, float],
    radii: tuple[float, float, float],
    exponent: float = 2.0,
) -> tuple[float, float, float]:
    """Analytic gradient of the ellipsoid / superellipsoid field."""
    q = _sub(point, center)
    rx, ry, rz = (max(1e-5, value) for value in radii)
    power = max(2.0, min(3.2, float(exponent)))
    if abs(power - 2.0) >= 1e-9:
        radii_safe = (rx, ry, rz)
        terms = [(abs(q[i]) / radii_safe[i]) ** power for i in range(3)]
        norm_sum = sum(terms)
        if norm_sum <= 1e-18:
            return (0.0, 0.0, 0.0)
        factor = norm_sum ** (1.0 / power - 1.0) * min(radii_safe)
        return tuple(
            factor * math.copysign((abs(q[i]) / radii_safe[i]) ** (power - 1.0), q[i]) / radii_safe[i]
            if q[i] else 0.0
            for i in range(3)
        )
    k0 = math.sqrt((q[0] / rx) ** 2 + (q[1] / ry) ** 2 + (q[2] / rz) ** 2)
    if k0 <= 1e-12:
        return (0.0, 0.0, 0.0)
    k1 = math.sqrt((q[0] / (rx * rx)) ** 2 + (q[1] / (ry * ry)) ** 2 + (q[2] / (rz * rz)) ** 2)
    if k1 <= 1e-12:
        return (0.0, 0.0, 0.0)
    numerator = k0 * (k0 - 1.0)
    grad_k0 = (q[0] / (rx * rx * k0), q[1] / (ry * ry * k0), q[2] / (rz * rz * k0))
    grad_k1 = (q[0] / (rx ** 4 * k1), q[1] / (ry ** 4 * k1), q[2] / (rz ** 4 * k1))
    factor = (2.0 * k0 - 1.0) / k1
    correction = numerator / (k1 * k1)
    return tuple(factor * grad_k0[axis] - correction * grad_k1[axis] for axis in range(3))


def _smooth_union_sdf_gradient(
    point: tuple[float, float, float], sources: list[tuple], smooth: float,
) -> tuple[float, tuple[float, float, float]]:
    """Evaluate the same smooth union and its gradient in one pass."""
    center, radii = sources[0][0], sources[0][1]
    exponent = sources[0][6] if len(sources[0]) > 6 else 2.0
    distance = _ellipsoid_sdf(point, center, radii, exponent)
    gradient = _ellipsoid_sdf_gradient(point, center, radii, exponent)
    blend_width = max(1e-8, float(smooth))
    for source in sources[1:]:
        other_exponent = source[6] if len(source) > 6 else 2.0
        other_distance = _ellipsoid_sdf(point, source[0], source[1], other_exponent)
        other_gradient = _ellipsoid_sdf_gradient(point, source[0], source[1], other_exponent)
        h = max(0.0, min(1.0, 0.5 + 0.5 * (other_distance - distance) / blend_width))
        distance = _smooth_min(distance, other_distance, blend_width)
        gradient = tuple(
            gradient[axis] * h + other_gradient[axis] * (1.0 - h)
            for axis in range(3)
        )
    return distance, gradient


def _relax_sliver_vertices_on_sdf(
    vertices: list[tuple[float, float, float]],
    triangles: list[tuple[int, int, int]],
    vertex_normals: list[tuple[float, float, float]],
    sources: list[tuple],
    smooth: float,
    voxel_size: float,
    *,
    iterations: int = 3,
    quality_threshold: float = 0.28,
    max_total_displacement_voxels: float = 0.25,
) -> tuple[list[tuple[float, float, float]], list[tuple[float, float, float]], int]:
    """Reparameterize poor surface triangles while projecting every move to the SDF.

    Only vertices belonging to low-quality faces are relaxed. Displacement is
    tangent to the surface, is capped relative to voxel size, and is projected
    back to the same smooth-union zero set with an analytic Newton correction.
    This improves the sampling of the surface rather than deleting faces or
    smoothing away anatomy.
    """
    if not triangles or not vertices or voxel_size <= 0:
        return vertices, vertex_normals, 0

    adjacency: list[list[int]] = [[] for _ in vertices]
    affected: set[int] = set()
    for face in triangles:
        a, b, c = face
        if _triangle_shape_quality(vertices, face) < quality_threshold:
            affected.update(face)
        adjacency[a].extend((b, c))
        adjacency[b].extend((c, a))
        adjacency[c].extend((a, b))
    if not affected:
        return vertices, vertex_normals, 0

    original = list(vertices)
    working = list(vertices)
    normals = list(vertex_normals)
    max_step = voxel_size * 0.12
    max_total = voxel_size * max_total_displacement_voxels
    moved_vertices: set[int] = set()

    for _ in range(max(1, min(int(iterations), 4))):
        updated = list(working)
        moved_this_pass = 0
        for index in affected:
            neighbours = adjacency[index]
            if len(neighbours) < 3:
                continue
            # Triangle adjacency contains repeated neighbours; de-duplicate
            # before averaging so high-valence vertices are not biased.
            unique_neighbours = set(neighbours)
            if len(unique_neighbours) < 3:
                continue
            center = tuple(
                sum(working[neighbour][axis] for neighbour in unique_neighbours) / len(unique_neighbours)
                for axis in range(3)
            )
            delta = _sub(center, working[index])
            normal = normals[index]
            tangent = _sub(delta, _mul(normal, _dot(delta, normal)))
            tangent_length = math.sqrt(_dot(tangent, tangent))
            if tangent_length <= 1e-12:
                continue
            tangent = _mul(tangent, min(0.25, max_step / tangent_length))
            candidate = _add(working[index], tangent)

            distance, gradient = _smooth_union_sdf_gradient(candidate, sources, smooth)
            gradient_length_sq = _dot(gradient, gradient)
            if gradient_length_sq <= 1e-12:
                continue
            correction = _mul(gradient, distance / gradient_length_sq)
            if math.sqrt(_dot(correction, correction)) > max_step:
                continue
            projected = _sub(candidate, correction)
            if math.dist(projected, original[index]) > max_total:
                continue
            residual, projected_gradient = _smooth_union_sdf_gradient(projected, sources, smooth)
            if abs(residual) > voxel_size * 0.002:
                continue
            if _dot(projected_gradient, projected_gradient) <= 1e-12:
                continue
            updated[index] = projected
            normals[index] = _unit(projected_gradient)
            moved_vertices.add(index)
            moved_this_pass += 1
        working = updated
        if moved_this_pass == 0:
            break

    return working, normals, len(moved_vertices)


def _improve_sliver_triangles(
    vertices: list[tuple[float, float, float]],
    triangles: list[tuple[int, int, int]],
    triangle_materials: list[int],
    vertex_normals: list[tuple[float, float, float]],
    *,
    passes: int = 3,
    max_flips_per_pass: int = 12_000,
) -> tuple[list[tuple[int, int, int]], int]:
    """Conservatively flip poor interior diagonals without changing the surface.

    This is an edge-flip remeshing pass, not face deletion or vertex welding:
    every accepted flip replaces two faces with two faces over the same four
    vertices, keeps the boundary edges and material region, and is checked
    against the SDF-gradient normals. Boundary/non-manifold edges and material
    seams are deliberately left untouched.
    """
    if len(triangles) < 2:
        return triangles, 0

    total_flips = 0
    for _pass in range(max(0, min(int(passes), 5))):
        edge_uses: dict[tuple[int, int], list[tuple[int, int, int, int]]] = defaultdict(list)
        for face_index, (a, b, c) in enumerate(triangles):
            edge_uses[(min(a, b), max(a, b))].append((face_index, a, b, c))
            edge_uses[(min(b, c), max(b, c))].append((face_index, b, c, a))
            edge_uses[(min(c, a), max(c, a))].append((face_index, c, a, b))

        candidates: list[tuple[float, int, int, tuple[int, int, int], tuple[int, int, int]]] = []
        for edge, uses in edge_uses.items():
            if len(uses) != 2:
                continue
            first, second = uses
            fi, u, v, opposite_a = first
            fj, v2, u2, opposite_b = second
            if fi == fj or u != u2 or v != v2:
                # A consistent orientable manifold has opposite directions on
                # each shared edge after the parity-orientation pass.
                continue
            if triangle_materials[fi] != triangle_materials[fj] or opposite_a == opposite_b:
                continue
            new_edge = (min(opposite_a, opposite_b), max(opposite_a, opposite_b))
            if new_edge in edge_uses:
                continue

            old_a = triangles[fi]
            old_b = triangles[fj]
            old_normal_a = _cross(_sub(vertices[old_a[1]], vertices[old_a[0]]), _sub(vertices[old_a[2]], vertices[old_a[0]]))
            old_normal_b = _cross(_sub(vertices[old_b[1]], vertices[old_b[0]]), _sub(vertices[old_b[2]], vertices[old_b[0]]))
            old_a_unit = _unit(old_normal_a)
            old_b_unit = _unit(old_normal_b)
            # Avoid flipping across sharp creases, where the current diagonal
            # may be an intentional feature boundary.
            if _dot(old_a_unit, old_b_unit) < 0.20:
                continue

            # The two old faces are (u,v,a) and (v,u,b). The alternative
            # diagonal a-b gives (v,a,b) and (a,u,b), preserving winding.
            new_a = (v, opposite_a, opposite_b)
            new_b = (opposite_a, u, opposite_b)
            old_quality = min(
                _triangle_shape_quality(vertices, old_a),
                _triangle_shape_quality(vertices, old_b),
            )
            new_quality = min(
                _triangle_shape_quality(vertices, new_a),
                _triangle_shape_quality(vertices, new_b),
            )
            if new_quality <= old_quality + max(0.012, old_quality * 0.07):
                continue

            # Reject inverted candidates using the interpolated SDF normals.
            valid_orientation = True
            for face in (new_a, new_b):
                face_normal = _cross(
                    _sub(vertices[face[1]], vertices[face[0]]),
                    _sub(vertices[face[2]], vertices[face[0]]),
                )
                target = _unit(_add(_add(vertex_normals[face[0]], vertex_normals[face[1]]), vertex_normals[face[2]]))
                if _dot(face_normal, target) <= 1e-12:
                    valid_orientation = False
                    break
            if not valid_orientation:
                continue
            candidates.append((new_quality - old_quality, fi, fj, new_a, new_b))

        if not candidates:
            break
        candidates.sort(key=lambda item: item[0], reverse=True)
        touched_faces: set[int] = set()
        applied = 0
        for _gain, fi, fj, new_a, new_b in candidates:
            if fi in touched_faces or fj in touched_faces:
                continue
            triangles[fi] = new_a
            triangles[fj] = new_b
            touched_faces.add(fi)
            touched_faces.add(fj)
            applied += 1
            if applied >= max(1, int(max_flips_per_pass)):
                break
        total_flips += applied
        if applied == 0:
            break
    return triangles, total_flips


def _mesh_quality_report(
    vertices: list[tuple[float, float, float]],
    triangles: list[tuple[int, int, int]],
) -> dict[str, int | float]:
    """Compact geometry diagnostics for releases and deterministic tests."""
    qualities = sorted(_triangle_shape_quality(vertices, face) for face in triangles)
    edge_counts: dict[tuple[int, int], int] = defaultdict(int)
    for a, b, c in triangles:
        edge_counts[(min(a, b), max(a, b))] += 1
        edge_counts[(min(b, c), max(b, c))] += 1
        edge_counts[(min(c, a), max(c, a))] += 1
    count = len(qualities)
    if not count:
        return {
            "vertex_count": len(vertices), "triangle_count": 0,
            "quality_min": 0.0, "quality_p01": 0.0, "quality_p05": 0.0,
            "quality_median": 0.0, "triangles_below_0_10": 0,
            "triangles_below_0_25": 0, "boundary_edge_count": 0,
            "nonmanifold_edge_count": 0,
        }
    return {
        "vertex_count": len(vertices),
        "triangle_count": count,
        "quality_min": round(qualities[0], 6),
        "quality_p01": round(qualities[min(count - 1, int(count * 0.01))], 6),
        "quality_p05": round(qualities[min(count - 1, int(count * 0.05))], 6),
        "quality_median": round(qualities[count // 2], 6),
        "triangles_below_0_10": sum(value < 0.10 for value in qualities),
        "triangles_below_0_25": sum(value < 0.25 for value in qualities),
        "boundary_edge_count": sum(value == 1 for value in edge_counts.values()),
        "nonmanifold_edge_count": sum(value > 2 for value in edge_counts.values()),
    }


def _fuse_organic_parts(parts, resolution=56, smooth=.16):
    """Build a smooth watertight-ish union using a sampled SDF + marching tetrahedra.

    Surface materials are assigned to the nearest source ellipsoid, retaining
    color regions (skin/clothing/ears) while blending the silhouette at joints.
    """
    sources=[]
    for part in parts:
        if part["primitive"] not in {"sphere","capsule"} or part.get("role") not in {"body","head","limb","ear"}:
            continue
        center=tuple(part.get("position",(0,0,0)));radii=tuple(part.get("scale",(1,1,1)))
        if any(x<=0 for x in radii):continue
        exponent = float(part.get("sdf_exponent", 2.0))
        if not math.isfinite(exponent) or not 2.0 <= exponent <= 3.2:
            raise SceneStudioError(f"{part['name']}.sdf_exponent must be between 2.0 and 3.2.")
        sources.append((center,radii,part["color"],part.get("metallic",0),part.get("roughness",.58),part["name"],exponent))
    if len(sources)<2: return None
    lo=[min(c[i]-r[i] for c,r,*_ in sources)-.10 for i in range(3)]
    hi=[max(c[i]+r[i] for c,r,*_ in sources)+.10 for i in range(3)]
    max_extent=max(hi[i]-lo[i] for i in range(3));step=max_extent/resolution
    dims=[max(4,int(math.ceil((hi[i]-lo[i])/step))) for i in range(3)]
    nx,ny,nz=dims
    if (nx+1)*(ny+1)*(nz+1)>1_100_000:raise SceneStudioError("Organic SDF grid exceeds the 1.1M sample safety limit.")
    sx=(hi[0]-lo[0])/nx;sy=(hi[1]-lo[1])/ny;sz=(hi[2]-lo[2])/nz
    points=[]
    for i in range(nx+1):
        x=lo[0]+i*sx
        for j in range(ny+1):
            y=lo[1]+j*sy
            for k in range(nz+1):points.append((x,y,lo[2]+k*sz))
    values=[];owners=[]
    for p in points:
        ds=[_ellipsoid_sdf(p,source[0],source[1],source[6]) for source in sources]
        best=min(range(len(ds)),key=ds.__getitem__);owners.append(best)
        d=ds[0]
        for other in ds[1:]:d=_smooth_min(d,other,smooth)
        # Keep the zero isosurface away from lattice vertices by a tiny,
        # scale-relative epsilon. Exact/near-exact zero samples make several
        # tetrahedral edges converge on almost the same point; that creates
        # needle triangles even when the mesh is otherwise manifold. The bias
        # is at most 0.01% of a voxel, so it is below meaningful geometric
        # detail while making edge interpolation numerically well-conditioned.
        zero_epsilon = min(sx, sy, sz) * 1e-4
        if abs(d) < zero_epsilon:
            d = math.copysign(zero_epsilon, d if d else 1.0)
        values.append(d)
    stride_y=nz+1;stride_x=(ny+1)*stride_y
    def gid(i,j,k):return i*stride_x+j*stride_y+k
    def interp(ia,ib):
        a=values[ia];b=values[ib];t=a/(a-b) if abs(a-b)>1e-12 else .5
        pa,pb=points[ia],points[ib]
        return _add(pa,_mul(_sub(pb,pa),max(0,min(1,t))))
    vertices=[];edge_cache={};edge_endpoints=[];triangles=[];tri_mats=[]
    def edge_vertex(a,b):
        key=(a,b) if a<b else (b,a)
        found=edge_cache.get(key)
        if found is not None:return found
        va=values[a];vb=values[b]
        t=va/(va-vb) if abs(va-vb)>1e-12 else .5
        t=max(0.0,min(1.0,t))
        p=points[a]
        q=points[b]
        position=_add(p,_mul(_sub(q,p),t))
        idx=len(vertices)
        vertices.append(position)
        edge_endpoints.append((a,b,t))
        edge_cache[key]=idx
        return idx
    # Six tetrahedra along the 0-6 cube diagonal.
    tetra=((0,5,1,6),(0,1,2,6),(0,2,3,6),(0,3,7,6),(0,7,4,6),(0,4,5,6))
    corners=((0,0,0),(1,0,0),(1,1,0),(0,1,0),(0,0,1),(1,0,1),(1,1,1),(0,1,1))
    for i in range(nx):
      for j in range(ny):
       for k in range(nz):
        ids=[gid(i+dx,j+dy,k+dz) for dx,dy,dz in corners]
        vals=[values[x] for x in ids]
        if min(vals)>0 or max(vals)<0:continue
        for tet in tetra:
            inside=[ids[t] for t in tet if values[ids[t]]<=0];outside=[ids[t] for t in tet if values[ids[t]]>0]
            if not inside or not outside:continue
            new=[]
            if len(inside)==1:
                tri=[edge_vertex(inside[0],o) for o in outside]
                if len(tri)==3:new=[tuple(tri)]
            elif len(inside)==3:
                tri=[edge_vertex(outside[0],q) for q in inside]
                if len(tri)==3:new=[tuple(tri)]
            else:
                a=edge_vertex(inside[0],outside[0]);b=edge_vertex(inside[0],outside[1]);c=edge_vertex(inside[1],outside[0]);d=edge_vertex(inside[1],outside[1])
                new=[(a,b,c),(b,d,c)]
            for tri in new:
                pa,pb,pc=(vertices[x] for x in tri);normal=_cross(_sub(pb,pa),_sub(pc,pa));centroid=_mul(_add(_add(pa,pb),pc),1/3)
                inside_center=_mul(tuple(sum(points[q][a] for q in inside) for a in range(3)),1/len(inside))
                if _dot(normal,_sub(centroid,inside_center))<0:tri=(tri[0],tri[2],tri[1])
                triangles.append(tri)
                # Every SDF sample already stores its nearest source primitive.
                # Reuse the tetrahedron corner nearest the triangle centroid
                # instead of recalculating every ellipsoid distance for every
                # emitted triangle (an O(triangles * source_parts) hot path).
                nearest_sample=min(
                    (ids[t] for t in tet),
                    key=lambda sample_id: sum((points[sample_id][axis]-centroid[axis])**2 for axis in range(3)),
                )
                tri_mats.append(owners[nearest_sample])
    if not triangles:raise SceneStudioError("SDF mesher found no surface. Increase source dimensions or check model proportions.")
    # Smooth vertex normals from the already sampled SDF grid. The previous
    # implementation re-evaluated every source primitive six times per mesh
    # vertex; dense characters therefore paid O(vertices * source_parts) after
    # already paying for the full SDF grid. Interpolate central-difference
    # gradients from each marching-tetra edge's endpoints instead. This keeps
    # the normals tied to the same blended field while avoiding repeated SDFs.
    gradient_cache={}
    def grid_gradient(index):
        cached=gradient_cache.get(index)
        if cached is not None:return cached
        i,rem=divmod(index,stride_x)
        j,k=divmod(rem,stride_y)
        center=values[index]
        if i<=0:dx=(values[gid(i+1,j,k)]-center)/sx
        elif i>=nx:dx=(center-values[gid(i-1,j,k)])/sx
        else:dx=(values[gid(i+1,j,k)]-values[gid(i-1,j,k)])/(2*sx)
        if j<=0:dy=(values[gid(i,j+1,k)]-center)/sy
        elif j>=ny:dy=(center-values[gid(i,j-1,k)])/sy
        else:dy=(values[gid(i,j+1,k)]-values[gid(i,j-1,k)])/(2*sy)
        if k<=0:dz=(values[gid(i,j,k+1)]-center)/sz
        elif k>=nz:dz=(center-values[gid(i,j,k-1)])/sz
        else:dz=(values[gid(i,j,k+1)]-values[gid(i,j,k-1)])/(2*sz)
        result=(dx,dy,dz)
        gradient_cache[index]=result
        return result
    normals=[]
    for a,b,t in edge_endpoints:
        ga=grid_gradient(a);gb=grid_gradient(b)
        normals.append(_unit(tuple(ga[axis]*(1.0-t)+gb[axis]*t for axis in range(3))))
    triangles, orientation_report = _orient_triangles_consistently(vertices, triangles, normals)
    triangles, quality_edge_flips = _improve_sliver_triangles(
        vertices, triangles, tri_mats, normals, passes=3,
    )
    vertices, normals, relaxed_vertices = _relax_sliver_vertices_on_sdf(
        vertices, triangles, normals, sources, smooth, min(sx, sy, sz),
        iterations=3, quality_threshold=0.28, max_total_displacement_voxels=0.25,
    )
    # Re-run orientation after surface reparameterization. No face is removed.
    triangles, final_orientation_report = _orient_triangles_consistently(vertices, triangles, normals)
    color_keys=[];mat_lookup={};grouped=[]
    for source in sources:
        key=(tuple(source[2]),source[3],source[4],source[5]+" fused finish")
        if key not in mat_lookup:mat_lookup[key]=len(color_keys);color_keys.append(key);grouped.append([])
    for tri,owner in zip(triangles,tri_mats):
        key=(tuple(sources[owner][2]),sources[owner][3],sources[owner][4],sources[owner][5]+" fused finish")
        grouped[mat_lookup[key]].append(tri)
    # Keep the internal report available to model generation without changing
    # the established four-item return contract of this private API.
    _fuse_organic_parts.last_report = {
        "quality_edge_flips": quality_edge_flips,
        "relaxed_vertices": relaxed_vertices,
        "orientation": final_orientation_report,
        "mesh_quality": _mesh_quality_report(vertices, triangles),
    }
    return vertices,normals,grouped,color_keys


def _part(name, primitive, pos, scale, color, role="detail", **extra):
    return {"name":name,"primitive":primitive,"position":tuple(pos),"scale":tuple(scale),"color":color,"role":role,**extra}


def _character_parts(archetype: str, style: str) -> list[dict[str,Any]]:
    # Carefully proportioned, smooth multi-part models. These are original
    # generic archetypes, not scans or replicas of named commercial characters.
    if style=="realistic": seg,rings=64,40
    elif style=="semi_realistic":seg,rings=48,32
    else:seg,rings=40,28
    out=[]
    if archetype in {"mascot_dog","animal_mascot"}:
        cream=(.88,.77,.57); charcoal=(.38,.22,.13); brown=(.30,.16,.09); black=(.018,.022,.03); red=(.66,.08,.09)
        out += [
            _part("Body", "sphere",(0,.94,-.10),(.50,.315,.78),cream,"body",segments=seg,rings=rings,sdf_exponent=2.30),
            _part("Chest_Bib", "sphere",(0,.91,.535),(.225,.25,.075),(.98,.91,.77),"detail",segments=seg,rings=rings),
            _part("Neck", "sphere",(0,1.17,.39),(.255,.265,.29),cream,"body",segments=seg,rings=rings,sdf_exponent=2.18),
            _part("Shoulder_Mass", "sphere",(0,.84,.43),(.365,.275,.30),cream,"body",segments=seg,rings=rings,sdf_exponent=2.30),
            _part("Head", "sphere",(0,1.50,.50),(.34,.345,.345),cream,"head",segments=seg,rings=rings,sdf_exponent=2.16),
            _part("Muzzle", "sphere",(0,1.365,.825),(.225,.135,.285),(.99,.94,.82),"face",segments=seg,rings=rings),
            _part("Lower_Jaw", "sphere",(0,1.285,.72),(.19,.068,.19),(.72,.57,.39),"face",segments=seg,rings=rings),
            _part("Nose", "sphere",(0,1.445,1.105),(.092,.066,.072),black,"face",segments=seg,rings=rings),
        ]
        for side in (-1,1):
            out += [
                _part(f"Haunch_{side}","sphere",(side*.325,.68,-.405),(.205,.255,.29),cream,"body",segments=seg,rings=rings,sdf_exponent=2.24),
                _part(f"Ear_{side}","organic_limb",(side*.305,1.365,.305),(.102,.255,.084),charcoal,"ear",segments=seg,rings=rings,rotation=_euler_quaternion((0,0,side*17)),bend=(side*.012,.018)),
                _part(f"Ear_Inner_{side}","capsule",(side*.305,1.37,.355),(.043,.175,.024),brown,"detail",segments=24,rings=16,rotation=_euler_quaternion((0,0,side*17))),
                _part(f"Eye_Sclera_{side}","sphere",(side*.132,1.575,.785),(.052,.064,.028),(.99,.97,.91),"face",segments=seg,rings=rings),
                _part(f"Eye_{side}","sphere",(side*.132,1.58,.81),(.027,.042,.018),black,"face",segments=seg,rings=rings),
                _part(f"Eye_glint_{side}","sphere",(side*.143,1.598,.826),(.011,.014,.007),(1,1,1),"detail",segments=24,rings=16),
                _part(f"Brow_{side}","tube",(0,0,0),(1,1,1),brown,"face",points=[(side*.085,1.65,.765),(side*.135,1.665,.77),(side*.185,1.65,.755)],radius=.012,segments=16),
                _part(f"Front_leg_{side}","organic_limb",(side*.335,.405,.405),(.098,.355,.098),cream,"limb",segments=seg,rings=rings,pivot=(side*.335,.70,.405),bend=(side*.025,.055)),
                _part(f"Front_paw_{side}","sphere",(side*.335,.125,.505),(.125,.085,.165),cream,"limb",segments=seg,rings=rings,pivot=(side*.335,.70,.405)),
                _part(f"Rear_leg_{side}","organic_limb",(side*.35,.385,-.465),(.108,.325,.112),cream,"limb",segments=seg,rings=rings,pivot=(side*.35,.66,-.465),bend=(side*.035,-.035)),
                _part(f"Rear_paw_{side}","sphere",(side*.35,.115,-.385),(.135,.085,.17),cream,"limb",segments=seg,rings=rings,pivot=(side*.35,.66,-.465)),
            ]
        for side in (-1,1):
            for tuft in range(3):
                y = 1.405 - tuft * .045
                z = .815 - tuft * .035
                out.append(_part(
                    f"Muzzle_Whisker_{side}_{tuft}", "tube", (0,0,0), (1,1,1),
                    (.38,.31,.23), "face",
                    points=[(side*.15,y,z),(side*.235,y+.018,z+.018),(side*.315,y+.035,z+.012)],
                    radius=.0065, segments=12,
                ))
            out.append(_part(
                f"Cheek_Fur_Ridge_{side}", "tube", (0,0,0), (1,1,1),
                (.78,.67,.49), "detail",
                points=[(side*.22,1.47,.735),(side*.265,1.445,.755),(side*.30,1.415,.75)],
                radius=.012, segments=16,
            ))
        out += [
            _part("Collar","torus",(0,1.205,.405),(.27,.27,.27),red,"accessory",metallic=.12,roughness=.34),
            _part("Collar_Tag","sphere",(0,1.10,.665),(.055,.065,.032),(.92,.70,.12),"accessory",metallic=.6,roughness=.25),
            _part("Tail","tube",(0,0,0),(1,1,1),cream,"tail",points=[(0,.93,-.70),(.02,1.00,-.91),(.10,1.13,-1.08),(.20,1.27,-1.08),(.29,1.31,-.94)],radius=.058,segments=28,collision_group="model"),
            _part("Smile","tube",(0,0,0),(1,1,1),black,"face",points=[(-.11,1.32,.92),(0,1.295,.935),(.11,1.32,.92)],radius=.012,segments=20),
            _part("Nose_Highlight","sphere",(-.032,1.465,1.068),(.019,.012,.01),(.34,.37,.40),"detail",segments=20,rings=12),
        ]
        for side in (-1,1):
            for toe in (-1,0,1):
                out.append(_part(f"Front_Paw_Toe_{side}_{toe}","sphere",(side*.325+toe*.05,.146,.635),(.022,.026,.014),(.76,.68,.55),"detail",segments=20,rings=12))
    elif archetype=="cat":
        coat=(.72,.66,.56);dark=(.16,.14,.13);pink=(.82,.34,.39);black=(.025,.028,.035);gold=(.86,.66,.18)
        out += [_part("Cat_Body","sphere",(0,.98,-.02),(.52,.48,.78),coat,"body",segments=seg,rings=rings,sdf_exponent=2.24),_part("Cat_Chest","sphere",(0,.96,.46),(.34,.36,.34),(.88,.84,.76),"body",segments=seg,rings=rings),_part("Cat_Head","sphere",(0,1.55,.47),(.39,.39,.36),coat,"head",segments=seg,rings=rings,sdf_exponent=2.12),_part("Cat_Muzzle_L","sphere",(-.12,1.38,.76),(.15,.12,.14),(.9,.86,.78),"face",segments=seg,rings=rings),_part("Cat_Muzzle_R","sphere",(.12,1.38,.76),(.15,.12,.14),(.9,.86,.78),"face",segments=seg,rings=rings),_part("Cat_Nose","sphere",(0,1.43,.88),(.055,.045,.04),pink,"face")]
        for side in (-1,1):
            out += [_part(f"Cat_Ear_{side}","cone",(side*.25,1.91,.42),(.18,.38,.15),coat,"detail",segments=32),_part(f"Cat_Ear_In_{side}","cone",(side*.25,1.90,.49),(.095,.25,.045),pink,"detail",segments=24),_part(f"Cat_Eye_{side}","sphere",(side*.145,1.59,.78),(.07,.09,.045),gold,"face"),_part(f"Cat_Pupil_{side}","sphere",(side*.145,1.59,.818),(.018,.07,.018),black,"detail"),_part(f"Cat_Front_Leg_{side}","organic_limb",(side*.30,.49,.38),(.13,.40,.14),coat,"limb",bend=(side*.035,.045)),_part(f"Cat_Front_Paw_{side}","sphere",(side*.30,.13,.46),(.17,.12,.20),coat,"limb"),_part(f"Cat_Rear_Leg_{side}","organic_limb",(side*.32,.48,-.47),(.16,.38,.17),coat,"limb",bend=(side*.035,-.04)),_part(f"Cat_Rear_Paw_{side}","sphere",(side*.32,.13,-.38),(.18,.12,.22),coat,"limb")]
        for side in (-1,1):
            out.append(_part(
                f"Cat_Whiskers_{side}", "tube", (0,0,0), (1,1,1),
                (.88,.84,.78), "face",
                points=[(side*.10,1.36,.80),(side*.26,1.39,.82),(side*.43,1.43,.77)],
                radius=.007, segments=16,
            ))
            out.append(_part(
                f"Cat_Brow_{side}", "tube", (0,0,0), (1,1,1), dark, "face",
                points=[(side*.09,1.69,.755),(side*.16,1.72,.77),(side*.23,1.69,.75)],
                radius=.012, segments=16,
            ))
        out.append(_part("Tail","tube",(0,0,0),(1,1,1),coat,"tail",points=[(0,.82,-.62),(0,1.05,-.88),(.04,1.38,-1.00),(.08,1.70,-.88),(.12,1.78,-.70)],radius=.075,segments=24))
    elif archetype=="bird":
        body=(.16,.43,.70);wing=(.08,.25,.48);beak=(.95,.48,.08);foot=(.82,.42,.12);dark=(.018,.024,.032)
        out += [_part("Bird_Body","sphere",(0,1.05,0),(.48,.57,.59),body,"body",segments=seg,rings=rings),_part("Bird_Head","sphere",(0,1.70,.22),(.38,.38,.36),body,"head",segments=seg,rings=rings),_part("Bird_Belly","sphere",(0,1.02,.39),(.34,.40,.26),(.86,.84,.72),"body",segments=seg,rings=rings),_part("Bird_Beak","cone",(0,1.58,.63),(.16,.28,.16),beak,"detail",segments=28)]
        for side in (-1,1):
            out += [_part(f"Wing_{side}","sphere",(side*.40,1.18,-.02),(.25,.38,.13),wing,"wing",segments=seg,rings=rings),_part(f"Bird_Eye_{side}","sphere",(side*.20,1.78,.51),(.065,.075,.035),dark,"face"),_part(f"Bird_Eye_Glint_{side}","sphere",(side*.21,1.80,.54),(.018,.02,.012),(1,1,1),"detail"),_part(f"Bird_Leg_{side}","cylinder",(side*.16,.30,.08),(.045,.23,.045),foot,"limb",segments=16),_part(f"Bird_Foot_{side}","cylinder",(side*.16,.18,.18),(.14,.04,.045),foot,"limb",segments=16),_part(f"Tail_Feather_{side}","cone",(side*.10,.90,-.62),(.09,.34,.08),wing,"detail",segments=20)]
    elif archetype=="humanoid":
        skin=(.66,.40,.27); shirt=(.08,.24,.49); pants=(.10,.13,.18); shoe=(.035,.04,.05); hair=(.13,.075,.04); eye=(.015,.018,.022)
        out += [_part("Pelvis","sphere",(0,1.04,0),(.34,.25,.23),pants,"body",segments=seg,rings=rings),_part("Torso","capsule",(0,1.62,0),(.43,.64,.28),shirt,"body",segments=seg,rings=rings,sdf_exponent=2.18),_part("Neck","cylinder",(0,2.18,.01),(.15,.18,.15),skin,"body",segments=seg),_part("Head","sphere",(0,2.48,.03),(.29,.39,.27),skin,"head",segments=seg,rings=rings),_part("Hair","sphere",(0,2.73,-.01),(.30,.18,.29),hair,"detail",segments=seg,rings=rings),_part("Nose","sphere",(0,2.43,.30),(.045,.07,.045),skin,"face",segments=20,rings=12)]
        for side in (-1,1):
            out += [_part(f"Eye_{side}","sphere",(side*.105,2.52,.265),(.035,.05,.024),eye,"face",segments=20,rings=12),_part(f"Upper_arm_{side}","organic_limb",(side*.50,1.82,0),(.13,.40,.14),shirt,"limb",segments=seg,rings=rings,bend=(side*.035,.025)),_part(f"Forearm_{side}","organic_limb",(side*.58,1.43,.02),(.105,.34,.11),skin,"limb",segments=seg,rings=rings,bend=(side*.018,.035)),_part(f"Hand_{side}","sphere",(side*.59,1.18,.03),(.12,.12,.10),skin,"limb",segments=seg,rings=rings),_part(f"Thigh_{side}","organic_limb",(side*.18,.74,0),(.16,.48,.18),pants,"limb",segments=seg,rings=rings,bend=(side*.025,.045)),_part(f"Shin_{side}","organic_limb",(side*.18,.33,.01),(.12,.38,.13),pants,"limb",segments=seg,rings=rings,bend=(side*.012,-.018)),_part(f"Shoe_{side}","sphere",(side*.18,.09,.12),(.16,.10,.25),shoe,"detail",segments=seg,rings=rings)]
    elif archetype in {"robot","android"}:
        metal=(.34,.42,.49); dark=(.045,.075,.10); cyan=(.04,.72,.88); accent=(.96,.35,.08); joint=(.20,.25,.30)
        out += [_part("Core","box",(0,1.45,0),(.72,.80,.40),metal,"body",metallic=.72,roughness=.28),_part("Chest_panel","box",(0,1.51,.215),(.52,.38,.04),dark,"detail",metallic=.45,roughness=.2),_part("Reactor","sphere",(0,1.55,.26),(.12,.12,.055),cyan,"emissive_proxy",metallic=.2,roughness=.16),_part("Head","box",(0,2.10,.01),(.52,.42,.43),dark,"head",metallic=.62,roughness=.22),_part("Visor","box",(0,2.12,.24),(.42,.15,.03),cyan,"face",metallic=.2,roughness=.12),_part("Antenna","cylinder",(0,2.48,0),(.045,.23,.045),accent,"detail",metallic=.6,roughness=.25),_part("Antenna_tip","sphere",(0,2.61,0),(.075,.075,.075),accent,"detail",metallic=.5,roughness=.2)]
        for side in (-1,1):
            out += [_part(f"Shoulder_{side}","sphere",(side*.49,1.80,0),(.18,.18,.18),joint,"joint",metallic=.6),_part(f"Arm_{side}","capsule",(side*.57,1.48,0),(.13,.39,.13),metal,"limb",metallic=.72),_part(f"Hand_{side}","sphere",(side*.58,1.20,.03),(.15,.13,.14),joint,"limb",metallic=.6),_part(f"Hip_{side}","sphere",(side*.20,1.03,0),(.13,.14,.14),joint,"joint",metallic=.6),_part(f"Leg_{side}","capsule",(side*.21,.67,0),(.15,.40,.16),metal,"limb",metallic=.72),_part(f"Foot_{side}","box",(side*.21,.15,.10),(.27,.20,.40),dark,"detail",metallic=.5)]
    elif archetype in {"fantasy_creature","dragon"}:
        hide=(.15,.35,.30); under=(.55,.66,.42); horn=(.82,.72,.48); eye=(.96,.18,.04); wing=(.22,.16,.38)
        out += [_part("Torso","sphere",(0,1.05,0),(.62,.45,.86),hide,"body",segments=seg,rings=rings,sdf_exponent=2.32),_part("Neck","capsule",(0,1.44,.52),(.25,.53,.27),hide,"body",segments=seg,rings=rings,sdf_exponent=2.20),_part("Head","sphere",(0,1.90,.84),(.42,.35,.43),hide,"head",segments=seg,rings=rings,sdf_exponent=2.15),_part("Jaw","sphere",(0,1.70,1.12),(.30,.13,.28),under,"face",segments=seg,rings=rings),_part("Tail","tube",(0,0,0),(1,1,1),hide,"tail",points=[(0,0,0),(0,.04,-.35),(.10,.12,-.70),(.28,.26,-.95),(.38,.32,-1.10)],radius=.12,segments=20)]
        for side in (-1,1):
            out += [_part(f"Eye_{side}","sphere",(side*.20,1.98,1.17),(.07,.075,.035),eye,"face",segments=20,rings=12),_part(f"Horn_{side}","cone",(side*.25,2.30,.82),(.16,.45,.16),horn,"detail",segments=24),_part(f"Wing_{side}","box",(side*.62,1.40,-.08),(.66,.08,.52),wing,"wing",metallic=.05,roughness=.72),_part(f"Leg_{side}","organic_limb",(side*.39,.52,.20),(.17,.43,.18),hide,"limb",segments=seg,rings=rings,bend=(side*.025,.045))]
            for claw in range(3):
                out.append(_part(
                    f"Claw_{side}_{claw}", "cone",
                    (side*.39 + (claw-1)*.085, .30, .34), (.035,.12,.035), horn,
                    "detail", segments=16, rotation=_euler_quaternion((18,0,side*12)),
                ))
        for spine in range(6):
            z = .48 - spine*.22
            y = 1.51 - spine*.055
            out.append(_part(
                f"Dorsal_Spine_{spine}", "cone", (0,y,z),
                (.075,.18 - spine*.012,.10), horn, "detail", segments=18,
                rotation=_euler_quaternion((0,0,0)),
            ))
        out.append(_part(
            "Brow_Ridge", "tube", (0,0,0), (1,1,1), horn, "face",
            points=[(-.29,2.12,1.11),(-.15,2.18,1.19),(0,2.16,1.20),(.15,2.18,1.19),(.29,2.12,1.11)],
            radius=.025, segments=20,
        ))
    elif archetype=="product":
        out += [_part("Housing","box",(0,0,0),(1.2,1.7,.34),(.12,.16,.22),"body",metallic=.78,roughness=.24),_part("Faceplate","box",(0,.05,.19),(.98,1.23,.035),(.025,.045,.07),"detail",metallic=.35,roughness=.18),_part("Display","box",(0,.25,.215),(.78,.68,.02),(.025,.48,.70),"display",metallic=.1,roughness=.12),_part("Status_LED","sphere",(.42,-.62,.22),(.06,.06,.04),(.08,.95,.35),"detail",metallic=.3,roughness=.15)]
        for y in (-.38,-.53):out.append(_part(f"Button_{y}","cylinder",(-.22,y,.24),(.12,.045,.12),(.72,.76,.8),"detail",metallic=.5,roughness=.24))
    else:
        raise SceneStudioError("archetype must be mascot_dog, humanoid, robot, fantasy_creature or product.")
    # Add anatomical transform pivots for the predefined character families. These
    # are ordinary glTF parent nodes: exported animation clips rotate around joint
    # coordinates, while mesh geometry remains editable and separate.
    for part in out:
        part_name = part["name"]
        side = -1 if part_name.endswith("_-1") else 1
        if "pivot" not in part:
            if archetype == "cat":
                if part_name.startswith("Cat_Front_Leg_") or part_name.startswith("Cat_Front_Paw_"):
                    part["pivot"] = (side * .30, .79, .38)
                elif part_name.startswith("Cat_Rear_Leg_") or part_name.startswith("Cat_Rear_Paw_"):
                    part["pivot"] = (side * .32, .82, -.47)
            elif archetype == "bird":
                if part_name.startswith("Wing_"):
                    part["pivot"] = (side * .22, 1.43, -.02)
                elif part_name.startswith("Bird_Leg_") or part_name.startswith("Bird_Foot_"):
                    part["pivot"] = (side * .16, .53, .08)
            elif archetype == "humanoid":
                if part_name.startswith("Upper_arm_"):
                    part["pivot"] = (side * .43, 2.00, 0)
                elif part_name.startswith("Forearm_"):
                    part["pivot"] = (side * .50, 1.62, 0)
                elif part_name.startswith("Hand_"):
                    part["pivot"] = (side * .58, 1.22, .03)
                elif part_name.startswith("Thigh_"):
                    part["pivot"] = (side * .18, 1.00, 0)
                elif part_name.startswith("Shin_"):
                    part["pivot"] = (side * .18, .52, .01)
                elif part_name.startswith("Shoe_"):
                    part["pivot"] = (side * .18, .16, .12)
            elif archetype in {"robot", "android"}:
                if part_name.startswith("Arm_"):
                    part["pivot"] = (side * .49, 1.80, 0)
                elif part_name.startswith("Hand_"):
                    part["pivot"] = (side * .57, 1.26, .02)
                elif part_name.startswith("Leg_") or part_name.startswith("Foot_"):
                    part["pivot"] = (side * .20, 1.03, 0)
            elif archetype in {"fantasy_creature", "dragon"}:
                if part_name.startswith("Wing_"):
                    part["pivot"] = (side * .30, 1.48, -.08)
                elif part_name.startswith("Leg_"):
                    part["pivot"] = (side * .39, .94, .20)
        part.setdefault("segments",seg);part.setdefault("rings",rings)
    return out


def _custom_parts(parts: Any) -> list[dict[str,Any]]:
    if not isinstance(parts,list) or not 1<=len(parts)<=MAX_PARTS:raise SceneStudioError(f"custom parts must contain 1-{MAX_PARTS} items.")
    result=[];seen=set()
    for i,item in enumerate(parts):
        if not isinstance(item,dict):raise SceneStudioError(f"parts[{i}] must be an object.")
        name=item.get("name",f"Part_{i+1}")
        if not isinstance(name,str) or not name or len(name)>80 or name in seen:raise SceneStudioError(f"parts[{i}].name must be unique and 1-80 characters.")
        seen.add(name);primitive=item.get("primitive","sphere")
        if primitive not in {"sphere","capsule","organic_limb","box","cylinder","cone","torus","tube"}:raise SceneStudioError(f"Unsupported custom primitive in {name}.")
        position=_vec3(item.get("position",[0,0,0]),f"{name}.position");scale=_vec3(item.get("scale",[1,1,1]),f"{name}.scale")
        if any(x<=0 for x in scale):raise SceneStudioError(f"{name}.scale values must be positive.")
        color=_rgb(item.get("color"),(.5,.58,.68));metallic=_finite(item.get("metallic",0),f"{name}.metallic",0,1);roughness=_finite(item.get("roughness",.58),f"{name}.roughness",.04,1)
        part=_part(name,primitive,position,scale,color,item.get("role","detail"),metallic=metallic,roughness=roughness,collision_group=str(item.get("collision_group",name))[:80],segments=40,rings=28)
        if primitive == "tube":
            raw_points=item.get("points")
            if not isinstance(raw_points,list) or not 2<=len(raw_points)<=64:
                raise SceneStudioError(f"{name}.points must contain 2-64 control points for a tube.")
            part["points"]=[_vec3(point,f"{name}.points[{point_index}]") for point_index,point in enumerate(raw_points)]
            part["radius"]=_finite(item.get("radius",.06),f"{name}.radius",.002,2.0)
        rotation=_vec3(item.get("rotation_degrees",[0,0,0]),f"{name}.rotation_degrees")
        part["rotation"]=_euler_quaternion(rotation)
        result.append(part)
    return result


def _euler_quaternion(degrees: tuple[float,float,float]):
    x,y,z=(math.radians(v)/2 for v in degrees);cx,sx=math.cos(x),math.sin(x);cy,sy=math.cos(y),math.sin(y);cz,sz=math.cos(z),math.sin(z)
    return (sx*cy*cz-cx*sy*sz,cx*sy*cz+sx*cy*sz,cx*cy*sz-sx*sy*cz,cx*cy*cz+sx*sy*sz)


def generate_model(project: Path, project_id: str, name: Any, archetype: Any, style: Any="stylized", animation: Any="idle", parts: Any=None, quality: Any="balanced") -> dict[str,Any]:
    if not isinstance(name,str) or not name.strip() or len(name)>80:raise SceneStudioError("name must contain 1-80 characters.")
    if style not in {"stylized","semi_realistic","realistic"}:raise SceneStudioError("style must be stylized, semi_realistic or realistic.")
    if animation not in {"none","idle","walk","run","wave","fly"}:raise SceneStudioError("animation must be none, idle, walk, run, wave or fly.")
    if quality not in {"draft","balanced","hero"}:raise SceneStudioError("quality must be draft, balanced or hero.")
    if archetype=="custom":built=_custom_parts(parts)
    else:
        if archetype not in {"mascot_dog","animal_mascot","cat","bird","humanoid","robot","android","fantasy_creature","dragon","product"}:raise SceneStudioError("Unsupported archetype.")
        built=_character_parts(archetype,style)
    detail_delta={"draft":-4,"balanced":0,"hero":4}[quality]
    for part in built:
        part["segments"]=max(20,int(part.get("segments",32))+detail_delta)
        part["rings"]=max(14,int(part.get("rings",20))+detail_delta//2)
    builder=_GLBBuilder();cache={};node_by_name={}
    joint_pivot_count = sum(1 for part in built if part.get("pivot") is not None)
    organic = archetype in {"mascot_dog","animal_mascot","cat","bird","humanoid","fantasy_creature","dragon"}
    organic_mesh_report: dict[str, Any] = {}
    fused_names=set()
    if organic:
        # Preserve articulated limb/ear nodes for movement clips; fuse the main
        # torso/head masses into a smooth watertight-style organic silhouette.
        # Fuse the main torso/head masses. Selected limbs and ears use closed
        # tapered organic meshes and remain separate articulated nodes.
        fuse_roles={"body","head"}
        sdf_parts=[part for part in built if part.get("role") in fuse_roles]
        quality_resolution={"draft":-2,"balanced":8,"hero":22}[quality]
        resolution=min(84,{"stylized":46,"semi_realistic":56,"realistic":62}[style]+quality_resolution)
        fused=_fuse_organic_parts(sdf_parts,resolution=resolution,smooth=.095 if style=="realistic" else .12)
        if fused:
            verts,normals,groups,mats=fused
            # All integrated body parts share one intentional collision group.
            # Facial inserts and rig attachments must not light up as accidental hits.
            node_by_name["OrganicBody"]=builder.add_raw_mesh("OrganicBody",verts,normals,groups,mats,"model")
            fused_names={part["name"] for part in sdf_parts if part["primitive"] in {"sphere","capsule"}}
            organic_mesh_report = dict(getattr(_fuse_organic_parts, "last_report", {}))
    for part in built:
        if part["name"] in fused_names:continue
        node_by_name[part["name"]]=builder.add_part(part,cache)
    if animation!="none":
        duration=4.0;tracks=[]
        cycle_times=[duration*index/8 for index in range(9)]
        def quat_axis(axis, degrees):
            return _euler_quaternion(tuple(degrees if current_axis==axis else 0 for current_axis in "xyz"))
        def rot(part_name, axis, angle):
            idx=node_by_name.get(part_name)
            if idx is None:return
            vals=[quat_axis(axis,-angle),quat_axis(axis,angle),quat_axis(axis,-angle)]
            tracks.append({"node":idx,"path":"rotation","values":vals})
        def rot_cycle(part_name, axis, amplitude, phase=0.0, cycles=1.0):
            idx=node_by_name.get(part_name)
            if idx is None:return
            values=[quat_axis(axis,amplitude*math.sin(2.0*math.pi*cycles*index/8+phase)) for index in range(9)]
            tracks.append({"node":idx,"path":"rotation","values":values,"times":cycle_times})
        def bob(part_name, amplitude):
            idx=node_by_name.get(part_name)
            if idx is None:return
            p=tuple(builder.nodes[idx].get("translation",[0,0,0]))
            tracks.append({"node":idx,"path":"translation","values":[[p[0],p[1]-amplitude,p[2]],[p[0],p[1]+amplitude,p[2]],[p[0],p[1]-amplitude,p[2]]]})
        def bob_cycle(part_name, amplitude, cycles=1.0):
            idx=node_by_name.get(part_name)
            if idx is None:return
            p=tuple(builder.nodes[idx].get("translation",[0,0,0]))
            values=[]
            for index in range(9):
                phase=2.0*math.pi*cycles*index/8
                offset=amplitude*(0.5-0.5*math.cos(phase))
                values.append([p[0],p[1]+offset,p[2]])
            tracks.append({"node":idx,"path":"translation","values":values,"times":cycle_times})
        moving_body="OrganicBody" if "OrganicBody" in node_by_name else "Head"
        if animation=="idle":
            rot_cycle("Tail","y",12,cycles=1.0)
            bob_cycle(moving_body,.018,cycles=1.0)
            if archetype in {"mascot_dog","animal_mascot"}:
                rot_cycle("Ear_-1","z",5,phase=0.3);rot_cycle("Ear_1","z",-5,phase=0.3)
        if animation in {"walk","run"}:
            swing=30 if animation=="run" else 22
            paw_swing=swing*.58
            rot_cycle("Tail","y",18,phase=math.pi/2,cycles=1.0)
            bob_cycle(moving_body,.035 if animation=="run" else .022,cycles=2.0)
            # Diagonal gait pairs alternate smoothly; nine samples keep the
            # LINEAR glTF channels close to a sinusoidal cycle rather than a
            # three-key triangular swing.
            gait={
                "Front_leg_-1":0.0,"Front_leg_1":math.pi,
                "Rear_leg_-1":math.pi,"Rear_leg_1":0.0,
                "Front_paw_-1":0.55,"Front_paw_1":math.pi+0.55,
                "Rear_paw_-1":math.pi+0.55,"Rear_paw_1":0.55,
                "Cat_Front_Leg_-1":0.0,"Cat_Front_Leg_1":math.pi,
                "Cat_Front_Paw_-1":0.45,"Cat_Front_Paw_1":math.pi+0.45,
                "Cat_Rear_Leg_-1":math.pi,"Cat_Rear_Leg_1":0.0,
                "Cat_Rear_Paw_-1":math.pi+0.45,"Cat_Rear_Paw_1":0.45,
                "Thigh_-1":math.pi,"Thigh_1":0.0,
                "Shin_-1":0.7,"Shin_1":math.pi+0.7,
                "Leg_-1":0.0,"Leg_1":math.pi,
                "Foot_-1":0.6,"Foot_1":math.pi+0.6,
            }
            # A small cycle offset avoids starting the gait at a symmetric phase
            # that can make distinct inspection timestamps look like identical poses.
            gait_phase_offset = 0.35
            for part_name,phase in gait.items():
                amplitude=paw_swing if "paw" in part_name.lower() or "foot" in part_name.lower() else swing
                if part_name.startswith("Shin_"):amplitude=swing*.48
                rot_cycle(part_name,"x",amplitude,phase=phase + gait_phase_offset)
        if animation=="wave":
            rot("Upper_arm_1","z",65);rot("Forearm_1","z",45);rot("Hand_1","z",35);rot("Arm_1","z",45);bob("OrganicBody",.025)
        if animation=="fly":
            rot_cycle("Wing_-1","z",38,phase=0.0,cycles=1.8)
            rot_cycle("Wing_1","z",-38,phase=0.0,cycles=1.8)
            bob_cycle(moving_body,.035,cycles=1.8)
        builder.add_animation(animation,duration,tracks)
    filename="".join(c if c.isalnum() or c in "-_" else "_" for c in name.strip())[:64]
    assets=project/"assets"/"models";assets.mkdir(parents=True,exist_ok=True)
    output=assets/f"{filename}.glb"
    if output.exists():raise SceneStudioError(f"Model file already exists: {output.relative_to(project).as_posix()}")
    glb=builder.finish(name,{"archetype":archetype,"style":style,"quality":quality,"animation":animation,"part_count":len(built),"geometry_profile":{"organic_surface_resolution":resolution if organic and fused else None,"limb_geometry":"tapered curved organic meshes for animal/humanoid limbs; articulated paws and mechanical attachments remain separate", "organic_mesh_quality":organic_mesh_report.get("mesh_quality"),"organic_quality_edge_flips":organic_mesh_report.get("quality_edge_flips",0),"organic_relaxed_vertices":organic_mesh_report.get("relaxed_vertices",0), "animation_pivots":{"count":joint_pivot_count,"strategy":"glTF transform parents at anatomical joint coordinates"}},"note":"Procedural editable mesh with SDF-fused torso/head surfaces, quality-improved triangulation, SDF-projected surface relaxation, tapered organic limbs, geometry-based accents and sampled joint-pivot animation. This is not photogrammetry, a neural sculpt, groomed fur or a fully skin-weighted character rig."})
    output.write_bytes(glb)
    report={"project_id":project_id,"name":name,"archetype":archetype,"style":style,"quality":quality,"animation":animation,"parts":len(built),"meshes":len(builder.meshes),"materials":len(builder.materials),"animations":len(builder.animations),"duration_seconds":4.0 if animation!="none" else 0,"geometry_profile":{"organic_surface_resolution":resolution if organic and fused else None,"limb_geometry":"tapered curved organic meshes for animal/humanoid limbs; articulated paws and mechanical attachments remain separate", "organic_mesh_quality":organic_mesh_report.get("mesh_quality"),"organic_quality_edge_flips":organic_mesh_report.get("quality_edge_flips",0),"organic_relaxed_vertices":organic_mesh_report.get("relaxed_vertices",0), "animation_pivots":{"count":joint_pivot_count,"strategy":"glTF transform parents at anatomical joint coordinates"}},"format":"glTF 2.0 binary (GLB)","file":output.relative_to(project).as_posix(),"bytes":len(glb),"quality_note":"Fused torso/head surfaces receive conservative edge flips and SDF-projected vertex relaxation. Selected animal/humanoid limbs use tapered curved muscle profiles; face/fur accents are explicit geometry. Animation uses sampled joint-pivot transforms, not a full skin-weighted rig. This remains procedural geometry, not photogrammetry, neural sculpting, groomed fur or a film-ready asset."}
    report_path=assets/f"{filename}.report.json";report_path.write_text(json.dumps(report,indent=2,ensure_ascii=False),encoding="utf-8")
    # A companion visual inspection creates the image without a browser or GPU.
    beauty=render_asset(output, overlays={"wireframe":False,"normals":False,"bounds":False,"vertices":False,"collisions":False,"axes":False}, width=512,height=512)
    analysis=render_asset(output, overlays={"wireframe":True,"normals":True,"bounds":True,"vertices":True,"collisions":True,"axes":True}, width=512,height=512)
    visual_path=assets/f"{filename}.preview.png";visual_path.write_bytes(base64.b64decode(beauty["image_base64"]))
    analysis_path=assets/f"{filename}.analysis.png";analysis_path.write_bytes(base64.b64decode(analysis["image_base64"]))
    report["preview_file"]=visual_path.relative_to(project).as_posix();report["analysis_file"]=analysis_path.relative_to(project).as_posix();report["inspection"]={k:v for k,v in analysis.items() if k not in {"image_base64"}}
    report_path.write_text(json.dumps(report,indent=2,ensure_ascii=False),encoding="utf-8")
    return {**report,"preview_path":visual_path.relative_to(project).as_posix(),"analysis_path":analysis_path.relative_to(project).as_posix(),"screenshot_mime_type":"image/png","screenshot_base64":beauty["image_base64"],"analysis_image_mime_type":"image/png","analysis_image_base64":analysis["image_base64"]}


# --------------------------- image / software viewport -----------------------
class _Canvas:
    def __init__(self,w:int,h:int,bg=(13,18,28)):
        self.w=w;self.h=h;self.p=bytearray(bg*(w*h));self.z=array("f",[-float("inf")])*(w*h)
    def pixel(self,x,y,color,z=None):
        x=int(x);y=int(y)
        if 0<=x<self.w and 0<=y<self.h:
            i=y*self.w+x
            if z is None or z>=self.z[i]:
                self.p[i*3:i*3+3]=bytes(max(0,min(255,int(c))) for c in color)
                if z is not None:self.z[i]=z
    def line(self,a,b,color):
        x0,y0=map(int,a);x1,y1=map(int,b);dx=abs(x1-x0);sx=1 if x0<x1 else -1;dy=-abs(y1-y0);sy=1 if y0<y1 else -1;err=dx+dy
        while True:
            self.pixel(x0,y0,color)
            if x0==x1 and y0==y1:break
            e2=2*err
            if e2>=dy:err+=dy;x0+=sx
            if e2<=dx:err+=dx;y0+=sy
    def circle(self,cx,cy,r,color):
        r=max(1,int(r));cx=int(cx);cy=int(cy)
        for y in range(cy-r,cy+r+1):
            for x in range(cx-r,cx+r+1):
                if (x-cx)**2+(y-cy)**2<=r*r:self.pixel(x,y,color)
    def triangle(self,pts,color):
        (x0,y0,z0),(x1,y1,z1),(x2,y2,z2)=pts
        minx=max(0,int(math.floor(min(x0,x1,x2))));maxx=min(self.w-1,int(math.ceil(max(x0,x1,x2))))
        miny=max(0,int(math.floor(min(y0,y1,y2))));maxy=min(self.h-1,int(math.ceil(max(y0,y1,y2))))
        den=(y1-y2)*(x0-x2)+(x2-x1)*(y0-y2)
        if abs(den)<1e-8:return
        smooth=isinstance(color,(list,tuple)) and len(color)==3 and all(isinstance(c,(list,tuple)) and len(c)==3 for c in color)
        for y in range(miny,maxy+1):
            for x in range(minx,maxx+1):
                px=x+.5;py=y+.5
                a=((y1-y2)*(px-x2)+(x2-x1)*(py-y2))/den
                b=((y2-y0)*(px-x2)+(x0-x2)*(py-y2))/den
                c=1-a-b
                if a>=0 and b>=0 and c>=0:
                    if smooth:
                        shade=tuple(a*color[0][k]+b*color[1][k]+c*color[2][k] for k in range(3))
                    else:shade=color
                    self.pixel(x,y,shade,a*z0+b*z1+c*z2)
    def png(self):
        raw=bytearray()
        stride=self.w*3
        for y in range(self.h):raw.append(0);raw.extend(self.p[y*stride:(y+1)*stride])
        def chunk(tag,data):return struct.pack(">I",len(data))+tag+data+struct.pack(">I",zlib.crc32(tag+data)&0xffffffff)
        return b"\x89PNG\r\n\x1a\n"+chunk(b"IHDR",struct.pack(">2I5B",self.w,self.h,8,2,0,0,0))+chunk(b"IDAT",zlib.compress(bytes(raw),6))+chunk(b"IEND",b"")


def _read_glb(path: Path):
    data=path.read_bytes()
    if len(data)<20:raise SceneStudioError("GLB file is truncated.")
    magic,version,total=struct.unpack_from("<III",data,0)
    if magic!=0x46546C67 or version!=2 or total>len(data):raise SceneStudioError("Not a valid GLB 2.0 file.")
    offset=12;doc=None;binary=b""
    while offset+8<=total:
        length,kind=struct.unpack_from("<II",data,offset);offset+=8;chunk=data[offset:offset+length];offset+=length
        if kind==0x4E4F534A:doc=json.loads(chunk.decode("utf-8"))
        elif kind==0x004E4942:binary=chunk
    if not isinstance(doc,dict):raise SceneStudioError("GLB has no JSON chunk.")
    return doc,binary


def _accessor_values(doc,binary,index,*,allow_unsigned_byte: bool=False, normalized: bool=False):
    accessors=doc.get("accessors",[]);views=doc.get("bufferViews",[])
    if isinstance(index, bool) or not isinstance(index,int) or not 0<=index<len(accessors):raise SceneStudioError("Invalid glTF accessor index.")
    acc=accessors[index];view=views[acc["bufferView"]];ctype=acc["componentType"];typ=acc["type"];count=acc["count"]
    fmt={5126:"f",5123:"H",5125:"I"}.get(ctype)
    if fmt is None and allow_unsigned_byte and ctype==5121:fmt="B"
    n={"SCALAR":1,"VEC2":2,"VEC3":3,"VEC4":4,"MAT4":16}.get(typ)
    if not fmt or not n or count>MAX_VERTICES*4:raise SceneStudioError("Unsupported or oversized glTF accessor.")
    size=struct.calcsize("<"+fmt)*n;stride=view.get("byteStride",size);start=view.get("byteOffset",0)+acc.get("byteOffset",0)
    result=[]
    for i in range(count):
        pos=start+i*stride
        if pos+size>len(binary):raise SceneStudioError("glTF accessor exceeds binary buffer.")
        values=struct.unpack_from("<"+fmt*n,binary,pos)
        if normalized and ctype != 5126:
            denominator = {5121: 255.0, 5123: 65535.0}.get(ctype)
            if denominator is None:
                raise SceneStudioError("Normalized glTF attributes must use UNSIGNED_BYTE, UNSIGNED_SHORT or FLOAT.")
            values = tuple(float(value) / denominator for value in values)
        result.append(values[0] if n==1 else values)
    return result


def _quat_rotate(v,q):
    x,y,z,w=q;u=(x,y,z);uv=_cross(u,v);uuv=_cross(u,uv)
    return _add(v,_add(_mul(uv,2*w),_mul(uuv,2)))


def _normalized_quaternion(value: Any) -> tuple[float, float, float, float]:
    if not isinstance(value, (list, tuple)) or len(value) != 4:
        raise SceneStudioError("glTF rotation animation values must be VEC4 quaternions.")
    q = tuple(_finite(component, "glTF quaternion component", -1e6, 1e6) for component in value)
    length = math.sqrt(sum(component * component for component in q))
    if length < 1e-12:
        raise SceneStudioError("glTF rotation animation contains a zero-length quaternion.")
    return tuple(component / length for component in q)  # type: ignore[return-value]


def _quat_slerp(left: Any, right: Any, alpha: float) -> tuple[float, float, float, float]:
    q0 = _normalized_quaternion(left)
    q1 = _normalized_quaternion(right)
    dot = sum(q0[index] * q1[index] for index in range(4))
    # q and -q encode the same orientation. Choose the shorter arc.
    if dot < 0.0:
        q1 = tuple(-component for component in q1)  # type: ignore[assignment]
        dot = -dot
    dot = max(-1.0, min(1.0, dot))
    if dot > 0.9995:
        blended = tuple(q0[index] + (q1[index] - q0[index]) * alpha for index in range(4))
        return _normalized_quaternion(blended)
    angle = math.acos(dot)
    sin_angle = math.sin(angle)
    if abs(sin_angle) < 1e-12:
        return q0
    left_weight = math.sin((1.0 - alpha) * angle) / sin_angle
    right_weight = math.sin(alpha * angle) / sin_angle
    return _normalized_quaternion(tuple(
        left_weight * q0[index] + right_weight * q1[index] for index in range(4)
    ))


def _sample_gltf_animation_sampler(
    doc: dict[str, Any],
    binary: bytes,
    sampler: dict[str, Any],
    requested_time: float,
    path_name: str,
) -> tuple[float, ...]:
    """Evaluate one glTF TRS sampler using its declared interpolation mode."""
    times_raw = _accessor_values(doc, binary, sampler.get("input"))
    values = _accessor_values(doc, binary, sampler.get("output"))
    if not isinstance(times_raw, list) or not times_raw:
        raise SceneStudioError("glTF animation sampler has no input keyframes.")
    times = [_finite(value, "glTF animation keyframe time", 0.0, 1e7) for value in times_raw]
    if any(times[index] <= times[index - 1] for index in range(1, len(times))):
        raise SceneStudioError("glTF animation keyframe times must be strictly increasing.")
    if not isinstance(values, list):
        raise SceneStudioError("glTF animation sampler output is invalid.")

    interpolation = str(sampler.get("interpolation", "LINEAR")).upper()
    if interpolation not in {"LINEAR", "STEP", "CUBICSPLINE"}:
        raise SceneStudioError(f"Unsupported glTF animation interpolation: {interpolation}.")
    expected_values = len(times) * (3 if interpolation == "CUBICSPLINE" else 1)
    if len(values) != expected_values:
        raise SceneStudioError(
            f"glTF {interpolation} sampler output count mismatch: expected {expected_values}, got {len(values)}."
        )

    start_time = times[0]
    duration = times[-1] - start_time
    requested_time = _finite(requested_time, "animation_time_seconds", 0.0, 3600.0)
    # Preview time is relative to the clip's first keyframe and loops over its
    # actual keyframe span. This also handles clips whose first key is not 0.
    sample_time = start_time + (requested_time % duration) if duration > 0 else start_time

    def components(value: Any) -> tuple[float, ...]:
        source = value if isinstance(value, (list, tuple)) else (value,)
        if not source:
            raise SceneStudioError("glTF animation output contains an empty value.")
        return tuple(_finite(component, "glTF animation output", -1e8, 1e8) for component in source)

    def frame_value(key_index: int) -> tuple[float, ...]:
        value_index = key_index * 3 + 1 if interpolation == "CUBICSPLINE" else key_index
        return components(values[value_index])

    if len(times) == 1 or sample_time <= start_time:
        result = frame_value(0)
    elif sample_time >= times[-1]:
        result = frame_value(len(times) - 1)
    else:
        right_index = bisect_right(times, sample_time)
        left_index = max(0, right_index - 1)
        right_index = min(len(times) - 1, right_index)
        if interpolation == "STEP":
            result = frame_value(left_index)
        else:
            interval = times[right_index] - times[left_index]
            if interval <= 0:
                raise SceneStudioError("glTF animation contains a non-positive keyframe interval.")
            alpha = (sample_time - times[left_index]) / interval
            if interpolation == "LINEAR":
                left_value = frame_value(left_index)
                right_value = frame_value(right_index)
                if len(left_value) != len(right_value):
                    raise SceneStudioError("glTF animation keyframe dimensions do not match.")
                if path_name == "rotation":
                    result = _quat_slerp(left_value, right_value, alpha)
                else:
                    result = tuple(
                        left_value[index] + (right_value[index] - left_value[index]) * alpha
                        for index in range(len(left_value))
                    )
            else:
                # glTF CUBICSPLINE outputs are [in tangent, value, out tangent]
                # per key. Tangents are derivatives and must be scaled by dt.
                left_value_index = left_index * 3 + 1
                left_out_index = left_index * 3 + 2
                right_in_index = right_index * 3
                right_value_index = right_index * 3 + 1
                p0 = components(values[left_value_index])
                m0 = components(values[left_out_index])
                p1 = components(values[right_value_index])
                m1 = components(values[right_in_index])
                if len({len(p0), len(m0), len(p1), len(m1)}) != 1:
                    raise SceneStudioError("glTF CUBICSPLINE tangent/value dimensions do not match.")
                t2 = alpha * alpha
                t3 = t2 * alpha
                h00 = 2 * t3 - 3 * t2 + 1
                h10 = t3 - 2 * t2 + alpha
                h01 = -2 * t3 + 3 * t2
                h11 = t3 - t2
                result = tuple(
                    h00 * p0[index] + h10 * interval * m0[index]
                    + h01 * p1[index] + h11 * interval * m1[index]
                    for index in range(len(p0))
                )
                if path_name == "rotation":
                    result = _normalized_quaternion(result)

    if path_name == "rotation":
        return _normalized_quaternion(result)
    return tuple(_finite(component, "sampled glTF animation value", -1e8, 1e8) for component in result)



def _sample_gltf_weights_sampler(
    doc: dict[str, Any], binary: bytes, sampler: dict[str, Any],
    requested_time: float, target_count: int,
) -> tuple[float, ...]:
    """Evaluate a glTF animation sampler targeting morph weights."""
    if isinstance(target_count, bool) or not isinstance(target_count, int) or not 1 <= target_count <= 256:
        raise SceneStudioError("glTF morph target count must be between 1 and 256.")
    times_raw = _accessor_values(doc, binary, sampler.get("input"))
    values = _accessor_values(doc, binary, sampler.get("output"))
    if not isinstance(times_raw, list) or not times_raw or not isinstance(values, list):
        raise SceneStudioError("glTF morph-weight sampler has empty or invalid accessors.")
    times = [_finite(value, "glTF morph keyframe time", 0.0, 1e7) for value in times_raw]
    if any(times[index] <= times[index - 1] for index in range(1, len(times))):
        raise SceneStudioError("glTF morph keyframe times must be strictly increasing.")
    interpolation = str(sampler.get("interpolation", "LINEAR")).upper()
    if interpolation not in {"LINEAR", "STEP", "CUBICSPLINE"}:
        raise SceneStudioError(f"Unsupported glTF morph interpolation: {interpolation}.")
    multiplier = 3 if interpolation == "CUBICSPLINE" else 1
    expected = len(times) * target_count * multiplier
    if len(values) != expected or any(not isinstance(value, (int, float)) or isinstance(value, bool) for value in values):
        raise SceneStudioError(f"glTF morph-weight output count mismatch: expected {expected}, got {len(values)}.")
    flat = [_finite(value, "glTF morph weight", -1000.0, 1000.0) for value in values]

    def key_values(key_index: int, slot: int = 0) -> tuple[float, ...]:
        base = (key_index * multiplier + slot) * target_count
        return tuple(flat[base:base + target_count])

    start, end = times[0], times[-1]
    duration = end - start
    requested_time = _finite(requested_time, "animation_time_seconds", 0.0, 3600.0)
    sample_time = start + (requested_time % duration) if duration > 0 else start
    if len(times) == 1 or sample_time <= start:
        return key_values(0, 1 if interpolation == "CUBICSPLINE" else 0)
    if sample_time >= end:
        return key_values(len(times) - 1, 1 if interpolation == "CUBICSPLINE" else 0)
    right = bisect_right(times, sample_time)
    left = max(0, right - 1)
    right = min(len(times) - 1, right)
    if interpolation == "STEP":
        return key_values(left)
    dt = times[right] - times[left]
    if dt <= 0:
        raise SceneStudioError("glTF morph animation contains a non-positive keyframe interval.")
    alpha = (sample_time - times[left]) / dt
    left_values = key_values(left, 1 if interpolation == "CUBICSPLINE" else 0)
    right_values = key_values(right, 1 if interpolation == "CUBICSPLINE" else 0)
    if interpolation == "LINEAR":
        return tuple(a + (b - a) * alpha for a, b in zip(left_values, right_values))
    left_out = key_values(left, 2)
    right_in = key_values(right, 0)
    t2 = alpha * alpha
    t3 = t2 * alpha
    h00 = 2 * t3 - 3 * t2 + 1
    h10 = t3 - 2 * t2 + alpha
    h01 = -2 * t3 + 3 * t2
    h11 = t3 - t2
    return tuple(h00 * a + h10 * dt * ma + h01 * b + h11 * dt * mb
                 for a, ma, b, mb in zip(left_values, left_out, right_values, right_in))


def _mat4_identity() -> tuple[tuple[float, ...], ...]:
    return ((1.0, 0.0, 0.0, 0.0), (0.0, 1.0, 0.0, 0.0),
            (0.0, 0.0, 1.0, 0.0), (0.0, 0.0, 0.0, 1.0))


def _mat4_mul(left: tuple[tuple[float, ...], ...], right: tuple[tuple[float, ...], ...]) -> tuple[tuple[float, ...], ...]:
    return tuple(tuple(sum(left[row][k] * right[k][col] for k in range(4)) for col in range(4)) for row in range(4))


def _gltf_node_local_matrix(node: dict[str, Any]) -> tuple[tuple[float, ...], ...]:
    if "matrix" in node:
        values = node["matrix"]
        if not isinstance(values, (list, tuple)) or len(values) != 16:
            raise SceneStudioError("glTF node matrix must contain 16 numbers.")
        flat = [_finite(value, "glTF node matrix", -1e8, 1e8) for value in values]
        return tuple(tuple(flat[col * 4 + row] for col in range(4)) for row in range(4))
    translation = _vec3(node.get("translation", [0, 0, 0]), "glTF node translation")
    scale = _vec3(node.get("scale", [1, 1, 1]), "glTF node scale")
    rotation = _normalized_quaternion(node.get("rotation", [0, 0, 0, 1]))
    x, y, z, w = rotation
    rotation_rows = (
        (1 - 2 * (y*y + z*z), 2 * (x*y - z*w), 2 * (x*z + y*w)),
        (2 * (x*y + z*w), 1 - 2 * (x*x + z*z), 2 * (y*z - x*w)),
        (2 * (x*z - y*w), 2 * (y*z + x*w), 1 - 2 * (x*x + y*y)),
    )
    return tuple(tuple(rotation_rows[row][col] * scale[col] for col in range(3)) + (translation[row],)
                 for row in range(3)) + ((0.0, 0.0, 0.0, 1.0),)


def _gltf_world_matrices(nodes: list[dict[str, Any]]) -> list[tuple[tuple[float, ...], ...]]:
    parents: dict[int, int] = {}
    for parent_index, node in enumerate(nodes):
        for child in node.get("children", []):
            if isinstance(child, bool) or not isinstance(child, int) or not 0 <= child < len(nodes):
                raise SceneStudioError("glTF node hierarchy contains an invalid child reference.")
            if child in parents:
                raise SceneStudioError("glTF node hierarchy assigns a node to more than one parent.")
            parents[child] = parent_index
    cache: dict[int, tuple[tuple[float, ...], ...]] = {}
    active: set[int] = set()

    def resolve(index: int):
        if index in cache:
            return cache[index]
        if index in active:
            raise SceneStudioError("glTF node hierarchy contains a cycle.")
        active.add(index)
        local = _gltf_node_local_matrix(nodes[index])
        result = _mat4_mul(resolve(parents[index]), local) if index in parents else local
        active.remove(index)
        cache[index] = result
        return result

    return [resolve(index) for index in range(len(nodes))]


def _mat4_transform_point(matrix: tuple[tuple[float, ...], ...], point: tuple[float, float, float]) -> tuple[float, float, float]:
    x, y, z = point
    output = tuple(matrix[row][0] * x + matrix[row][1] * y + matrix[row][2] * z + matrix[row][3] for row in range(3))
    return tuple(_finite(component, "deformed glTF vertex", -1e8, 1e8) for component in output)  # type: ignore[return-value]


def _gltf_inverse_bind_matrices(doc: dict[str, Any], binary: bytes, skin: dict[str, Any], joint_count: int):
    accessor = skin.get("inverseBindMatrices")
    if accessor is None:
        return [_mat4_identity() for _ in range(joint_count)]
    accessors = doc.get("accessors", [])
    if isinstance(accessor, bool) or not isinstance(accessor, int) or not 0 <= accessor < len(accessors):
        raise SceneStudioError("glTF inverseBindMatrices references an invalid accessor.")
    accessor_def = accessors[accessor]
    if accessor_def.get("type") != "MAT4" or accessor_def.get("componentType") != 5126:
        raise SceneStudioError("glTF inverseBindMatrices must use a FLOAT MAT4 accessor.")
    values = _accessor_values(doc, binary, accessor)
    if not isinstance(values, list) or len(values) != joint_count:
        raise SceneStudioError("glTF inverseBindMatrices count must match the skin joint count.")
    matrices = []
    for value in values:
        if not isinstance(value, (list, tuple)) or len(value) != 16:
            raise SceneStudioError("glTF inverseBindMatrices must use MAT4 accessors.")
        flat = [_finite(component, "glTF inverse bind matrix", -1e8, 1e8) for component in value]
        matrices.append(tuple(tuple(flat[col * 4 + row] for col in range(4)) for row in range(4)))
    return matrices

def load_asset_mesh(
    path: Path,
    animation_time_seconds: float = 0.0,
    animation_index: int = 0,
    *,
    max_vertices: int = MAX_VERTICES,
    max_faces: int = MAX_FACES,
):
    if isinstance(animation_index, bool) or not isinstance(animation_index, int) or animation_index < 0:
        raise SceneStudioError("animation_index must be a non-negative integer.")
    suffix=path.suffix.lower();all_vertices=[];all_normals=[];all_faces=[];missing_normal_indices=set()
    if suffix != ".glb" and animation_index != 0:
        raise SceneStudioError("animation_index is supported only for animated GLB assets.")
    if suffix==".obj":
        # OBJ position indices are global across object/group declarations. Keep
        # one vertex table and split only face batches; resetting the vertex
        # table on `o`/`g` creates invalid offsets for otherwise valid OBJ files.
        current="object";verts=[];obj_normals=[];faces=[];obj_groups=[]
        raw_lines=path.read_text(encoding="utf-8",errors="replace").splitlines()[:2_000_000]
        for line_number,raw in enumerate(raw_lines, start=1):
            line=raw.split("#",1)[0].strip()
            if not line:continue
            if line.startswith("o ") or line.startswith("g "):
                if faces:obj_groups.append((current,faces));faces=[]
                current=line[2:82].strip() or "object"
            elif line.startswith("v "):
                vals=line.split()[1:4]
                if len(vals)==3:
                    try:verts.append(tuple(_finite(float(x),"OBJ vertex",-1e7,1e7) for x in vals))
                    except (ValueError,TypeError) as exc:raise SceneStudioError(f"Invalid OBJ vertex on line {line_number}.") from exc
            elif line.startswith("vn "):
                vals=line.split()[1:4]
                if len(vals)!=3:raise SceneStudioError(f"Invalid OBJ normal on line {line_number}.")
                try:obj_normals.append(tuple(_finite(float(x),"OBJ normal",-1e7,1e7) for x in vals))
                except (ValueError,TypeError) as exc:raise SceneStudioError(f"Invalid OBJ normal on line {line_number}.") from exc
            elif line.startswith("f "):
                corners=[]
                for token in line.split()[1:]:
                    parts=token.split("/")
                    try:position_index=int(parts[0])
                    except (ValueError,IndexError) as exc:raise SceneStudioError(f"Invalid OBJ face index on line {line_number}.") from exc
                    if position_index==0:raise SceneStudioError(f"OBJ face indices cannot be zero (line {line_number}).")
                    resolved_position=position_index-1 if position_index>0 else len(verts)+position_index
                    if not 0<=resolved_position<len(verts):raise SceneStudioError(f"OBJ face index is out of range on line {line_number}.")
                    normal_index=None
                    if len(parts)>=3 and parts[2]:
                        try:raw_normal_index=int(parts[2])
                        except ValueError as exc:raise SceneStudioError(f"Invalid OBJ normal index on line {line_number}.") from exc
                        if raw_normal_index==0:raise SceneStudioError(f"OBJ normal indices cannot be zero (line {line_number}).")
                        normal_index=raw_normal_index-1 if raw_normal_index>0 else len(obj_normals)+raw_normal_index
                        if not 0<=normal_index<len(obj_normals):raise SceneStudioError(f"OBJ normal index is out of range on line {line_number}.")
                    corners.append((resolved_position,normal_index))
                if len(corners)<3:raise SceneStudioError(f"OBJ face has fewer than three corners on line {line_number}.")
                for j in range(1,len(corners)-1):faces.append((corners[0],corners[j],corners[j+1]))
        if faces:obj_groups.append((current,faces))
        if not obj_groups:raise SceneStudioError("OBJ contains no triangulated geometry.")
        # OBJ permits hard-edge normal seams at one geometric position. Expand
        # only distinct (position, normal) pairs; topology inspection welds equal
        # positions again, while the software preview retains the source shading.
        expanded: dict[tuple[int,int|None],int]={}
        for name,group_faces in obj_groups:
            for triangle in group_faces:
                face_indices=[]
                for position_index,normal_index in triangle:
                    key=(position_index,normal_index)
                    if key not in expanded:
                        vertex_index=len(all_vertices)
                        expanded[key]=vertex_index
                        all_vertices.append(verts[position_index])
                        if normal_index is None:
                            all_normals.append((0.0,0.0,0.0))
                            missing_normal_indices.add(vertex_index)
                        else:
                            all_normals.append(obj_normals[normal_index])
                    face_indices.append(expanded[key])
                all_faces.append((face_indices[0],face_indices[1],face_indices[2],(.67,.73,.82),name,name))
        # Retain source positions that are not referenced by any face. They are
        # meaningful QA evidence (isolated vertices) and must not disappear
        # merely because preview expansion is driven by face corners.
        used_positions={position_index for group_faces in (faces for _name,faces in obj_groups) for triangle in group_faces for position_index,_normal_index in triangle}
        for position_index,vertex in enumerate(verts):
            if position_index not in used_positions:
                all_vertices.append(vertex)
                all_normals.append((0.0,1.0,0.0))
    elif suffix==".glb":
        doc,binary=_read_glb(path);nodes=[dict(n) for n in doc.get("nodes",[])];meshes=doc.get("meshes",[]);doc.get("accessors",[]);mats=doc.get("materials",[])
        # Evaluate the selected glTF animation on the CPU. STEP, LINEAR
        # (including quaternion slerp) and CUBICSPLINE are kept distinct.
        animations = doc.get("animations", [])
        animated_morph_weights: dict[int, tuple[float, ...]] = {}
        if animations:
            if animation_index >= len(animations):
                raise SceneStudioError(f"animation_index {animation_index} is outside the {len(animations)} available clips.")
            anim = animations[animation_index]
            samplers = anim.get("samplers", [])
            for channel in anim.get("channels", []):
                target = channel.get("target", {})
                node_index = target.get("node")
                path_name = target.get("path")
                if isinstance(node_index, bool) or not isinstance(node_index, int) or node_index not in range(len(nodes)):
                    raise SceneStudioError("glTF animation channel targets an invalid node.")
                sampler_index = channel.get("sampler")
                if isinstance(sampler_index, bool) or not isinstance(sampler_index, int) or sampler_index not in range(len(samplers)):
                    raise SceneStudioError("glTF animation channel references an invalid sampler.")
                if path_name == "weights":
                    mesh_index = nodes[node_index].get("mesh")
                    if isinstance(mesh_index, bool) or not isinstance(mesh_index, int) or not 0 <= mesh_index < len(meshes):
                        raise SceneStudioError("glTF morph-weight animation targets a node without a valid mesh.")
                    target_counts = {len(primitive.get("targets", [])) for primitive in meshes[mesh_index].get("primitives", []) if primitive.get("targets")}
                    if not target_counts or len(target_counts) != 1:
                        raise SceneStudioError("glTF morph-weight animation requires a consistent non-empty target count across primitives.")
                    animated_morph_weights[node_index] = _sample_gltf_weights_sampler(
                        doc, binary, samplers[sampler_index], animation_time_seconds, next(iter(target_counts))
                    )
                    continue
                if path_name not in {"translation", "rotation", "scale"}:
                    continue
                interpolated = _sample_gltf_animation_sampler(
                    doc, binary, samplers[sampler_index], animation_time_seconds, path_name
                )
                expected_dimensions = 4 if path_name == "rotation" else 3
                if len(interpolated) != expected_dimensions:
                    raise SceneStudioError(f"glTF {path_name} animation values must contain {expected_dimensions} components.")
                nodes[node_index][path_name] = list(interpolated)
        elif animation_index != 0:
            raise SceneStudioError("The GLB asset does not contain the requested animation clip.")
        parents={}
        for pi,node in enumerate(nodes):
            for child in node.get("children",[]):parents[child]=pi
        def world_transform(index):
            chain=[];cur=index
            while cur in range(len(nodes)):
                chain.append(cur)
                if cur not in parents:break
                cur=parents[cur]
            t=(0.,0.,0.);s=(1.,1.,1.);q=(0.,0.,0.,1.)
            for ni in reversed(chain):
                node=nodes[ni];ns=tuple(node.get("scale",[1,1,1]));nq=tuple(node.get("rotation",[0,0,0,1]));nt=tuple(node.get("translation",[0,0,0]))
                t=_add(t,_quat_rotate((s[0]*nt[0],s[1]*nt[1],s[2]*nt[2]),q))
                s=(s[0]*ns[0],s[1]*ns[1],s[2]*ns[2])
                q=_quat_mul(q,nq)
            return t,s,q
        tri_count=0
        for ni,node in enumerate(nodes):
            mi=node.get("mesh")
            if not isinstance(mi,int) or not 0<=mi<len(meshes):continue
            t,s,q=world_transform(ni)
            group=str(node.get("extras",{}).get("collision_group",node.get("name",f"node_{ni}")))
            position_sets={}
            for prim in meshes[mi].get("primitives",[]):
                attrs=prim.get("attributes",{});posidx=attrs.get("POSITION")
                if posidx is None:continue
                deformation_weights_key = animated_morph_weights.get(ni, node.get("weights", meshes[mi].get("weights", [])))
                deformation_key = (
                    repr(posidx), repr(attrs.get("NORMAL")), repr(node.get("skin")),
                    repr(attrs.get("JOINTS_0")), repr(attrs.get("WEIGHTS_0")),
                    repr(attrs.get("JOINTS_1")), repr(attrs.get("WEIGHTS_1")),
                    json.dumps(prim.get("targets", []), sort_keys=True, separators=(",", ":")),
                    json.dumps(deformation_weights_key, sort_keys=True, separators=(",", ":")),
                )
                if deformation_key not in position_sets:
                    local_verts=_accessor_values(doc,binary,posidx)
                    if not isinstance(local_verts,list):continue
                    morph_targets = prim.get("targets", [])
                    morph_weights = animated_morph_weights.get(ni, node.get("weights", meshes[mi].get("weights", [0.0] * len(morph_targets))))
                    morph_position_changed = False
                    morph_normal_values = None
                    if morph_targets:
                        if len(morph_weights) != len(morph_targets):
                            raise SceneStudioError("glTF morph weight count does not match primitive target count.")
                        local_verts = [tuple(_finite(component, "glTF base position", -1e8, 1e8) for component in vertex[:3]) for vertex in local_verts]
                        for target_index, target in enumerate(morph_targets):
                            if not isinstance(target, dict):
                                raise SceneStudioError("glTF morph target entries must be objects.")
                            weight = _finite(morph_weights[target_index], "glTF morph weight", -1000.0, 1000.0)
                            if abs(weight) <= 1e-12:
                                continue
                            if "POSITION" in target:
                                delta_values = _accessor_values(doc, binary, target["POSITION"])
                                if len(delta_values) != len(local_verts):
                                    raise SceneStudioError("glTF morph POSITION target vertex count does not match base mesh.")
                                local_verts = [tuple(local_verts[index][axis] + _finite(delta_values[index][axis], "glTF morph position delta", -1e8, 1e8) * weight for axis in range(3)) for index in range(len(local_verts))]
                                morph_position_changed = True
                            if "NORMAL" in target:
                                delta_normals = _accessor_values(doc, binary, target["NORMAL"])
                                if len(delta_normals) != len(local_verts):
                                    raise SceneStudioError("glTF morph NORMAL target vertex count does not match base mesh.")
                                if morph_normal_values is None:
                                    normal_index = attrs.get("NORMAL")
                                    if not isinstance(normal_index, int):
                                        morph_normal_values = []
                                    else:
                                        base_normals = _accessor_values(doc, binary, normal_index)
                                        if len(base_normals) != len(local_verts):
                                            raise SceneStudioError("glTF base NORMAL count does not match POSITION.")
                                        morph_normal_values = [list(_finite(component, "glTF base normal", -1e8, 1e8) for component in normal[:3]) for normal in base_normals]
                                if morph_normal_values:
                                    for vertex_index, delta in enumerate(delta_normals):
                                        for axis in range(3):
                                            morph_normal_values[vertex_index][axis] += _finite(delta[axis], "glTF morph normal delta", -1e8, 1e8) * weight
                    offset=len(all_vertices);world_verts=[]
                    skin_index = node.get("skin")
                    if skin_index is not None:
                        if isinstance(skin_index, bool) or not isinstance(skin_index, int) or not 0 <= skin_index < len(doc.get("skins", [])):
                            raise SceneStudioError("glTF mesh node references an invalid skin.")
                        if "JOINTS_0" not in attrs or "WEIGHTS_0" not in attrs:
                            raise SceneStudioError("Skinned glTF primitive requires JOINTS_0 and WEIGHTS_0 attributes.")
                        skin = doc["skins"][skin_index]
                        joints = skin.get("joints", [])
                        if not isinstance(joints, list) or not joints or len(joints) > 256:
                            raise SceneStudioError("glTF skin must declare between 1 and 256 joints.")
                        if any(isinstance(joint, bool) or not isinstance(joint, int) or not 0 <= joint < len(nodes) for joint in joints):
                            raise SceneStudioError("glTF skin contains an invalid joint node reference.")
                        joint_world = _gltf_world_matrices(nodes)
                        inverse_binds = _gltf_inverse_bind_matrices(doc, binary, skin, len(joints))
                        joint_matrices = [_mat4_mul(joint_world[joints[index]], inverse_binds[index]) for index in range(len(joints))]
                        influence_sets = []
                        for joint_key, weight_key in (("JOINTS_0", "WEIGHTS_0"), ("JOINTS_1", "WEIGHTS_1")):
                            has_joint = joint_key in attrs
                            has_weight = weight_key in attrs
                            if has_joint != has_weight:
                                raise SceneStudioError(f"glTF skin attributes {joint_key} and {weight_key} must be present together.")
                            if not has_joint:
                                if joint_key == "JOINTS_0":
                                    raise SceneStudioError("Skinned glTF primitive requires JOINTS_0 and WEIGHTS_0 attributes.")
                                continue
                            joint_accessor = doc.get("accessors", [])[attrs[joint_key]] if isinstance(attrs[joint_key], int) and not isinstance(attrs[joint_key], bool) and 0 <= attrs[joint_key] < len(doc.get("accessors", [])) else None
                            weight_accessor = doc.get("accessors", [])[attrs[weight_key]] if isinstance(attrs[weight_key], int) and not isinstance(attrs[weight_key], bool) and 0 <= attrs[weight_key] < len(doc.get("accessors", [])) else None
                            if not isinstance(joint_accessor, dict) or joint_accessor.get("componentType") not in {5121, 5123} or joint_accessor.get("type") != "VEC4":
                                raise SceneStudioError(f"glTF {joint_key} must be an UNSIGNED_BYTE/UNSIGNED_SHORT VEC4 accessor.")
                            if not isinstance(weight_accessor, dict) or weight_accessor.get("type") != "VEC4" or weight_accessor.get("componentType") not in {5121, 5123, 5126}:
                                raise SceneStudioError(f"glTF {weight_key} must be a FLOAT or normalized UNSIGNED_BYTE/UNSIGNED_SHORT VEC4 accessor.")
                            if weight_accessor.get("componentType") != 5126 and weight_accessor.get("normalized") is not True:
                                raise SceneStudioError(f"Integer glTF {weight_key} accessors must declare normalized=true.")
                            joint_indices = _accessor_values(doc, binary, attrs[joint_key], allow_unsigned_byte=True)
                            joint_weights = _accessor_values(doc, binary, attrs[weight_key], allow_unsigned_byte=True, normalized=True)
                            if len(joint_indices) != len(local_verts) or len(joint_weights) != len(local_verts):
                                raise SceneStudioError("glTF skin joint/weight attribute counts must match POSITION.")
                            influence_sets.append((joint_indices, joint_weights, joint_key))
                        combined_indices = [[] for _ in local_verts]
                        combined_weights = [[] for _ in local_verts]
                        for joint_indices, joint_weights, joint_key in influence_sets:
                            for vertex_index, (indices_value, weights_value) in enumerate(zip(joint_indices, joint_weights)):
                                if not isinstance(indices_value, (list, tuple)) or len(indices_value) != 4 or not isinstance(weights_value, (list, tuple)) or len(weights_value) != 4:
                                    raise SceneStudioError(f"glTF {joint_key} and matching WEIGHTS attribute must be VEC4.")
                                combined_indices[vertex_index].extend(indices_value)
                                combined_weights[vertex_index].extend(weights_value)
                        for vertex, indices_value, weights_value in zip(local_verts, combined_indices, combined_weights):
                            weights = [_finite(value, "glTF skin weight", 0.0, 1.0) for value in weights_value]
                            if any(isinstance(value, bool) or not isinstance(value, int) or not 0 <= value < len(joints) for value in indices_value):
                                raise SceneStudioError("glTF vertex references a joint outside the skin joint array.")
                            total_weight = sum(weights)
                            if total_weight <= 1e-10:
                                raise SceneStudioError("glTF skinned vertex has zero total influence weight.")
                            deformed = [0.0, 0.0, 0.0]
                            for joint_id, weight in zip(indices_value, weights):
                                if weight <= 0:
                                    continue
                                transformed = _mat4_transform_point(joint_matrices[joint_id], tuple(vertex[:3]))
                                for axis in range(3):
                                    deformed[axis] += transformed[axis] * (weight / total_weight)
                            world_verts.append(tuple(deformed))
                    else:
                        for v in local_verts:
                            vv=(v[0]*s[0],v[1]*s[1],v[2]*s[2]);world_verts.append(_add(t,_quat_rotate(vv,q)))
                    all_vertices.extend(world_verts)
                    normidx=attrs.get("NORMAL");world_normals=[]
                    if isinstance(normidx,int) and skin_index is None and not (morph_position_changed and morph_normal_values is None):
                        try:
                            source_normals = morph_normal_values if morph_normal_values is not None else _accessor_values(doc,binary,normidx)
                            if len(source_normals)==len(local_verts):
                                for n in source_normals:
                                    if not isinstance(n,(list,tuple)) or len(n)<3 or not all(math.isfinite(float(c)) for c in n[:3]):
                                        world_normals=[];break
                                    nn=(float(n[0])/(s[0] or 1),float(n[1])/(s[1] or 1),float(n[2])/(s[2] or 1))
                                    if math.sqrt(_dot(nn,nn))<1e-10:
                                        world_normals=[];break
                                    world_normals.append(_unit(_quat_rotate(nn,q)))
                        except (KeyError,IndexError,TypeError,ValueError,SceneStudioError):
                            world_normals=[]
                    if len(world_normals)!=len(local_verts):
                        # A neutral up-vector makes missing normals look artificially
                        # flat. Reconstruct them from the actual faces after all
                        # primitives have been assembled, while keeping source
                        # coverage separately visible to the quality audit.
                        world_normals=[(0.0,0.0,0.0)]*len(local_verts)
                        missing_normal_indices.update(range(offset,offset+len(local_verts)))
                    all_normals.extend(world_normals);position_sets[deformation_key]=(offset,len(local_verts))
                offset,count=position_sets[deformation_key]
                if "indices" in prim:idx=_accessor_values(doc,binary,prim["indices"],allow_unsigned_byte=True)
                else:idx=list(range(count))
                mode=prim.get("mode",4)
                if mode not in (4,5,6):
                    # glTF points/lines are valid scene content, but they are not
                    # surface triangles and must never be misread as fake faces.
                    continue
                if any(isinstance(x,bool) or not isinstance(x,int) or x<0 or x>=count for x in idx):
                    raise SceneStudioError("glTF primitive contains an invalid vertex index.")
                triangle_indices=[]
                if mode==4:
                    if len(idx)%3:
                        raise SceneStudioError("glTF TRIANGLES primitive index count must be divisible by three.")
                    triangle_indices=[tuple(idx[j:j+3]) for j in range(0,len(idx),3)]
                elif mode==5:  # TRIANGLE_STRIP; alternate winding to keep front faces consistent.
                    triangle_indices=[(idx[j],idx[j+1],idx[j+2]) if j%2==0 else (idx[j+1],idx[j],idx[j+2]) for j in range(max(0,len(idx)-2))]
                else:  # TRIANGLE_FAN
                    triangle_indices=[(idx[0],idx[j],idx[j+1]) for j in range(1,len(idx)-1)] if len(idx)>=3 else []
                color=(.68,.74,.83);mat=prim.get("material")
                if isinstance(mat,int) and 0<=mat<len(mats):
                    factor=mats[mat].get("pbrMetallicRoughness",{}).get("baseColorFactor",[.68,.74,.83,1]);color=tuple(max(0,min(1,float(c))) for c in factor[:3])
                name=str(node.get("name",meshes[mi].get("name",f"mesh_{mi}")))[:80]
                for a,b,c in triangle_indices:
                    # Repeated indices are legal in strips/fans as restart-like
                    # degenerates; discard them rather than inventing geometry.
                    if len({a,b,c})<3:continue
                    all_faces.append((offset+a,offset+b,offset+c,color,name,group));tri_count+=1
        if not all_faces:raise SceneStudioError("GLB contains no supported triangle geometry or uses an unsupported compressed buffer.")
    else:raise SceneStudioError("Supported inspection formats are .glb and .obj.")
    if len(all_vertices)>max_vertices or len(all_faces)>max_faces:
        raise SceneStudioError("Asset exceeds the configured bounded mesh-load limits.")
    if len(all_normals)!=len(all_vertices):
        missing_normal_indices=set(range(len(all_vertices)))
        all_normals=[(0.0,0.0,0.0) for _ in all_vertices]
    if missing_normal_indices:
        accum={idx:(0.0,0.0,0.0) for idx in missing_normal_indices}
        for face in all_faces:
            a,b,c=face[:3]
            normal=_cross(_sub(all_vertices[b],all_vertices[a]),_sub(all_vertices[c],all_vertices[a]))
            for idx in (a,b,c):
                if idx in accum:accum[idx]=_add(accum[idx],normal)
        for idx,total in accum.items():
            if math.isfinite(_dot(total,total)) and _dot(total,total)>1e-18:
                all_normals[idx]=_unit(total)
            else:
                all_normals[idx]=(0.0,1.0,0.0)
    return all_vertices,all_faces,all_normals


def _quat_mul(a,b):
    ax,ay,az,aw=a;bx,by,bz,bw=b
    return (aw*bx+ax*bw+ay*bz-az*by,aw*by-ax*bz+ay*bw+az*bx,aw*bz+ax*by-ay*bx+az*bw,aw*bw-ax*bx-ay*by-az*bz)





def render_asset(path: Path, overlays: dict[str,bool] | None=None, width: int=768, height: int=768, animation_time_seconds: float=0.0, camera_view: Any=None, _mesh_data=None, _preview_face_limit: int | None = None, _analysis_data=None, animation_index: int=0):
    width=int(_finite(width,"width",320,MAX_RENDER_SIZE));height=int(_finite(height,"height",320,MAX_RENDER_SIZE));overlays=overlays or {}
    animation_time_seconds=_finite(animation_time_seconds,"animation_time_seconds",0,3600)
    # A multiview render shares one parsed/transformed mesh across all cameras.
    verts,faces,vertex_normals=_mesh_data if _mesh_data is not None else load_asset_mesh(
        path, animation_time_seconds, animation_index,
        max_vertices=MAX_PREVIEW_VERTICES, max_faces=MAX_PREVIEW_FACES,
    )
    if not verts or not faces:raise SceneStudioError("Asset contains no renderable triangles.")
    mn=tuple(min(v[i] for v in verts) for i in range(3));mx=tuple(max(v[i] for v in verts) for i in range(3));center=tuple((mn[i]+mx[i])/2 for i in range(3));extent=max(mx[i]-mn[i] for i in range(3)) or 1
    view=_unit(_vec3(camera_view,"camera_view",(4.8,3.4,6.5)));reference=(0,0,1) if abs(view[1])>.92 else (0,1,0);right=_unit(_cross(reference,view));up=_unit(_cross(view,right));scale=min(width,height)*.78/extent
    def project(v):
        rel=_sub(v,center);return (width/2+_dot(rel,right)*scale,height/2-_dot(rel,up)*scale,_dot(rel,view))
    canvas=_Canvas(width,height)
    tri_normals=[]
    collect_normals = bool(overlays.get("normals", True))
    light=_unit((-.4,.8,.55))
    # CPU previews are intentionally display-decimated. Full geometry remains
    # available to topology/collision analysis; only shaded rasterization is capped.
    # CPU rasterization cost is dominated by triangle screen-space coverage,
    # not only triangle count. Keep beauty previews sufficiently dense to avoid
    # the dotted appearance of very aggressive sampling, but cap the work at a
    # predictable budget. Full mesh data remains available to inspection and
    # topology/collision analysis; only this offline image is decimated.
    # Axis gizmos are cheap and do not turn a beauty render into a diagnostic
    # pass. Only topology/bounds/vertex/collision overlays use the tighter cap.
    diagnostic_overlays = any(bool(overlays.get(key, default)) for key, default in (("wireframe", True), ("normals", True), ("bounds", True), ("vertices", False), ("collisions", True)))
    preview_face_limit = 8_000 if diagnostic_overlays else min(350_000, max(16_000, width * height))
    if _preview_face_limit is not None:
        if isinstance(_preview_face_limit, bool) or not isinstance(_preview_face_limit, int) or not 2_000 <= _preview_face_limit <= 350_000:
            raise SceneStudioError("Internal preview face limit must be between 2000 and 350000.")
        preview_face_limit = min(preview_face_limit, _preview_face_limit)
    preview_stride=max(1,math.ceil(len(faces)/preview_face_limit))
    preview_faces=faces[::preview_stride]
    # z-buffered software rasterizer
    for face in preview_faces:
        a,b,c=face[:3];p0,p1,p2=verts[a],verts[b],verts[c]
        if collect_normals:
            normal=_unit(_cross(_sub(p1,p0),_sub(p2,p0)));tri_normals.append((normal,_mul(_add(_add(p0,p1),p2),1/3)))
        base=face[3];smooth_colors=[]
        for idx in (a,b,c):
            # Keep a readable ambient floor: generated previews are often viewed
            # without an engine lighting rig, and a hard 0.22 floor made dark-side
            # materials look almost black. Preserve directional shading while
            # lifting the fill contribution for inspection and art review.
            lam = 0.52 + 0.48 * max(0.0, min(1.0, _dot(vertex_normals[idx], light)))
            smooth_colors.append(tuple(int(255 * min(1.0, v * lam + 0.025)) for v in base))
        canvas.triangle([project(p0),project(p1),project(p2)],smooth_colors)
    wireframe_topology={"unique_edges":0,"boundary_edges":0,"nonmanifold_edges":0}
    if overlays.get("wireframe",True):
        if isinstance(_analysis_data, dict) and "wireframe_edges" in _analysis_data:
            edge_values = _analysis_data["wireframe_edges"]
            wireframe_topology = _analysis_data["wireframe_topology"]
        else:
            # Weld geometric seams for diagnostic coloring; glTF commonly duplicates
            # vertices at UV/material boundaries, which must not look like open holes.
            welded={};edge_uses={}
            for face in faces:
                ids=[]
                for idx in face[:3]:
                    key=tuple(round(float(c),7) for c in verts[idx])
                    if key not in welded:welded[key]=len(welded)
                    ids.append((welded[key],idx))
                for (wa,a),(wb,b) in ((ids[0],ids[1]),(ids[1],ids[2]),(ids[2],ids[0])):
                    key=(min(wa,wb),max(wa,wb))
                    if key not in edge_uses:edge_uses[key]=[0,a,b]
                    edge_uses[key][0]+=1
            wireframe_topology={"unique_edges":len(edge_uses),"boundary_edges":sum(1 for item in edge_uses.values() if item[0]==1),"nonmanifold_edges":sum(1 for item in edge_uses.values() if item[0]>2)}
            edge_values=list(edge_uses.values())
        # Topology counts above use every face; drawing is sampled to keep the
        # four-camera CPU viewport responsive on dense hero meshes.
        edge_stride=max(1,math.ceil(len(edge_values)/12_000))
        for count,a,b in edge_values[::edge_stride]:
            color=(90,115,145) if count==2 else ((255,115,65) if count==1 else (230,65,225))
            canvas.line(project(verts[a])[:2],project(verts[b])[:2],color)
    if overlays.get("normals",True):
        step=max(1,len(tri_normals)//100)
        for normal,point in tri_normals[::step]:
            end=_add(point,_mul(normal,extent*.035));canvas.line(project(point)[:2],project(end)[:2],(40,220,220))
    if overlays.get("vertices",False):
        step=max(1,len(verts)//800)
        for v in verts[::step]:canvas.circle(*project(v)[:2],2,(235,190,70))
    # Per-node collision groups are bounded by face ownership; same-group pieces
    # of one generated character are intentionally not flagged against each other.
    collisions=[];indices_by_group=defaultdict(set)
    # Track unique vertex indices, not one Python list entry per face corner.
    # Dense character assets can repeat each vertex across many triangles.
    need_group_bounds=bool(overlays.get("bounds",True) or overlays.get("collisions",True))
    if need_group_bounds and isinstance(_analysis_data, dict) and "group_entries" in _analysis_data:
        entries = _analysis_data["group_entries"]
        collisions = _analysis_data["collisions"]
    else:
        if need_group_bounds:
            for face in faces:
                group=face[5] if len(face)>5 else face[4]
                indices_by_group[group].update(face[:3])
        # Aggregate each semantic collision group into one proxy. This prevents a rig
        # with dozens of facial/accessory meshes from becoming an unreadable box cloud.
        entries=[]
        for group,indices in indices_by_group.items():
            points=(verts[idx] for idx in indices)
            lo=[float("inf")]*3;hi=[-float("inf")]*3
            for point in points:
                for axis in range(3):
                    if point[axis]<lo[axis]:lo[axis]=point[axis]
                    if point[axis]>hi[axis]:hi[axis]=point[axis]
            lo=tuple(lo);hi=tuple(hi);entries.append((group,lo,hi))
        # Compare only explicit, distinct groups; character sub-parts sharing a group are intentional.
        for i,left in enumerate(entries):
            for right_item in entries[i+1:]:
                na,lmin,lmax=left;nb,rmin,rmax=right_item
                overlap=[min(lmax[k],rmax[k])-max(lmin[k],rmin[k]) for k in range(3)]
                if all(v>1e-5 for v in overlap):
                    point=tuple((max(lmin[k],rmin[k])+min(lmax[k],rmax[k]))/2 for k in range(3))
                    collisions.append({"a":na,"b":nb,"overlap":overlap,"marker":point})
    for group,lo,hi in entries if need_group_bounds else []:
        if overlays.get("bounds",True):
            corners=[(lo[0],lo[1],lo[2]),(hi[0],lo[1],lo[2]),(hi[0],hi[1],lo[2]),(lo[0],hi[1],lo[2]),(lo[0],lo[1],hi[2]),(hi[0],lo[1],hi[2]),(hi[0],hi[1],hi[2]),(lo[0],hi[1],hi[2])]
            edges=[(0,1),(1,2),(2,3),(3,0),(4,5),(5,6),(6,7),(7,4),(0,4),(1,5),(2,6),(3,7)]
            for a,b in edges:canvas.line(project(corners[a])[:2],project(corners[b])[:2],(160,170,190))
    for collision in collisions:
        if overlays.get("collisions",True):canvas.circle(*project(collision["marker"])[:2],6,(255,35,48))
    if overlays.get("axes",True):
        origin=project(center);length=extent*.42
        for axis,color,vector in [("X",(255,65,65),(length,0,0)),("Y",(65,245,115),(0,length,0)),("Z",(65,140,255),(0,0,length))]:
            canvas.line(origin[:2],project(_add(center,vector))[:2],color)
    png=canvas.png();return {"width":width,"height":height,"format":"image/png","image_base64":base64.b64encode(png).decode("ascii"),"vertex_count":len(verts),"triangle_count":len(faces),"bounds":{"min":mn,"max":mx,"center":center,"max_extent":extent},"collision_candidates":collisions[:500],"collision_candidate_count":len(collisions),"wireframe_topology":wireframe_topology,"overlays":{"wireframe":bool(overlays.get("wireframe",True)),"normals":bool(overlays.get("normals",True)),"bounds":bool(overlays.get("bounds",True)),"vertices":bool(overlays.get("vertices",False)),"collisions":bool(overlays.get("collisions",True)),"axes":bool(overlays.get("axes",True))},"renderer":"NODO offline software rasterizer (stdlib, CPU; no Chromium, Playwright, GPU or Blender)","preview_triangle_stride":preview_stride,"preview_triangle_limit":preview_face_limit,"preview_triangles_rendered":len(preview_faces),"analysis_triangle_count":len(faces),"animation_time_seconds":animation_time_seconds,"animation_index":animation_index,"camera_view":list(view),"limits":"Shaded preview samples dense meshes for CPU responsiveness; topology metrics and collision bounds use the full mesh. AABB object collision candidates are conservative broad-phase hints. Animation preview evaluates one selected glTF clip on the CPU, including morph weights and JOINTS_0/WEIGHTS_0 plus optional JOINTS_1/WEIGHTS_1 skinning; it is a still frame, not realtime playback. Skin normals are reconstructed from the deformed triangles, so the result is diagnostic shading rather than engine-grade skinning."}







def audit_asset_animations(path: Path, sample_count: int = 7) -> dict[str, Any]:
    """Inspect glTF transform clips at deterministic times without modifying assets."""
    if path.suffix.lower() != ".glb":
        raise SceneStudioError("Animation timeline audit supports .glb assets only.")
    if isinstance(sample_count, bool) or not isinstance(sample_count, int) or not 3 <= sample_count <= 17:
        raise SceneStudioError("sample_count must be an integer between 3 and 17.")
    doc, _binary = _read_glb(path)
    animations = doc.get("animations", [])
    if not isinstance(animations, list):
        raise SceneStudioError("glTF animations must be an array.")
    raw_nodes = doc.get("nodes", [])
    raw_meshes = doc.get("meshes", [])
    raw_skins = doc.get("skins", [])
    skinned_node_indices = [index for index, node in enumerate(raw_nodes) if isinstance(node, dict) and node.get("skin") is not None and node.get("mesh") is not None]
    morph_mesh_entries = []
    for mesh_index, mesh in enumerate(raw_meshes if isinstance(raw_meshes, list) else []):
        counts = [len(primitive.get("targets", [])) for primitive in mesh.get("primitives", []) if isinstance(primitive, dict) and primitive.get("targets")]
        if counts:
            morph_mesh_entries.append({"mesh_index": mesh_index, "target_counts": counts, "consistent_target_count": len(set(counts)) == 1})
    deformation_summary = {
        "skin_count": len(raw_skins) if isinstance(raw_skins, list) else 0,
        "skinned_mesh_nodes": len(skinned_node_indices),
        "morph_target_meshes": len(morph_mesh_entries),
        "morph_target_count_total": sum(max(item["target_counts"]) for item in morph_mesh_entries),
        "supports_cpu_skinning": True,
        "supports_cpu_morph_targets": True,
        "supported_skin_attributes": ["JOINTS_0", "WEIGHTS_0", "JOINTS_1", "WEIGHTS_1"],
        "unsupported_skin_attributes": [],
        "supported_morph_target_attributes": ["POSITION", "NORMAL"],
        "ignored_morph_target_attributes": ["TANGENT"],
        "morph_meshes": morph_mesh_entries[:64],
    }
    node_names = [str(node.get("name") or f"node_{index}")[:120] if isinstance(node, dict) else f"node_{index}" for index, node in enumerate(raw_nodes if isinstance(raw_nodes, list) else [])]
    reports = []
    audited_animations = animations[:16]
    clips_truncated = len(animations) > len(audited_animations)
    effective_samples_per_clip = min(sample_count, max(3, 64 // max(1, len(audited_animations))))
    channels_truncated = False
    for animation_index, animation in enumerate(audited_animations):
        if not isinstance(animation, dict):
            reports.append({
                "animation_index": animation_index, "name": f"Animation_{animation_index}",
                "channel_count": 0, "sampler_count": 0, "supported_transform_channels": 0,
                "unsupported_channels": 0, "channels": [], "sampled_frames": [],
                "validation_errors": [{"reason": "animation entry must be an object"}],
                "status": "needs_attention",
            })
            continue
        sampler_defs = animation.get("samplers", [])
        channels = animation.get("channels", [])
        validation_errors = []
        if not isinstance(sampler_defs, list):
            validation_errors.append({"reason": "animation samplers must be an array"})
            sampler_defs = []
        if not isinstance(channels, list):
            channels = []
            validation_errors.append({"reason": "animation channels must be an array"})
        elif not channels:
            validation_errors.append({"reason": "animation has no channels"})
        if len(channels) > 256:
            channels_truncated = True
        channel_reports = []
        clip_start = None
        clip_end = None
        supported_transform_channels = 0
        supported_weight_channels = 0
        unsupported_channels = 0
        for channel_index, channel in enumerate(channels[:256]):
            try:
                if not isinstance(channel, dict):
                    raise SceneStudioError("animation channel must be an object")
                target = channel.get("target", {})
                if not isinstance(target, dict):
                    raise SceneStudioError("animation channel target must be an object")
                if not isinstance(sampler_defs, list):
                    raise SceneStudioError("animation samplers must be an array")
                node_index = target.get("node")
                path_name = str(target.get("path", ""))
                sampler_index = channel.get("sampler")
                if isinstance(sampler_index, bool) or not isinstance(sampler_index, int) or not 0 <= sampler_index < len(sampler_defs):
                    raise SceneStudioError("channel references an invalid sampler")
                sampler = sampler_defs[sampler_index]
                times = _accessor_values(doc, _binary, sampler.get("input"))
                output = _accessor_values(doc, _binary, sampler.get("output"))
                interpolation = str(sampler.get("interpolation", "LINEAR")).upper()
                valid_times = bool(times) and all(
                    isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(float(value))
                    for value in times
                ) and all(float(times[index]) > float(times[index - 1]) for index in range(1, len(times)))
                if not valid_times:
                    raise SceneStudioError("keyframe times are empty, non-finite or not strictly increasing")
                if interpolation not in {"LINEAR", "STEP", "CUBICSPLINE"}:
                    raise SceneStudioError("sampler interpolation is invalid")
                target_count = 0
                if path_name == "weights" and isinstance(node_index, int) and not isinstance(node_index, bool) and 0 <= node_index < len(raw_nodes):
                    mesh_index = raw_nodes[node_index].get("mesh") if isinstance(raw_nodes[node_index], dict) else None
                    if isinstance(mesh_index, int) and not isinstance(mesh_index, bool) and isinstance(raw_meshes, list) and 0 <= mesh_index < len(raw_meshes):
                        target_counts = {len(primitive.get("targets", [])) for primitive in raw_meshes[mesh_index].get("primitives", []) if isinstance(primitive, dict) and primitive.get("targets")}
                        if len(target_counts) == 1:
                            target_count = next(iter(target_counts))
                    expected = len(times) * target_count * (3 if interpolation == "CUBICSPLINE" else 1)
                    if target_count < 1 or len(output) != expected or not all(isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(float(value)) for value in output):
                        raise SceneStudioError("morph-weight sampler output count or target layout is invalid")
                    is_supported = True
                    supported_weight_channels += 1
                else:
                    expected = len(times) * (3 if interpolation == "CUBICSPLINE" else 1)
                    if len(output) != expected:
                        raise SceneStudioError("sampler output count is invalid")
                    is_supported = path_name in {"translation", "rotation", "scale"} and isinstance(node_index, int) and not isinstance(node_index, bool) and 0 <= node_index < len(node_names)
                    if is_supported:
                        supported_transform_channels += 1
                    else:
                        unsupported_channels += 1
                start = float(times[0]); end = float(times[-1])
                clip_start = start if clip_start is None else min(clip_start, start)
                clip_end = end if clip_end is None else max(clip_end, end)
                channel_reports.append({
                    "channel_index": channel_index,
                    "node_index": node_index if isinstance(node_index, int) else None,
                    "node_name": node_names[node_index] if isinstance(node_index, int) and 0 <= node_index < len(node_names) else None,
                    "path": path_name[:32], "interpolation": interpolation,
                    "keyframe_count": len(times), "morph_target_count": target_count if path_name == "weights" else None,
                    "start_time_seconds": round(start, 6),
                    "end_time_seconds": round(end, 6), "supported_by_preview": is_supported,
                })
            except (AttributeError, KeyError, IndexError, TypeError, ValueError, SceneStudioError) as exc:
                validation_errors.append({"channel_index": channel_index, "reason": str(exc)[:200]})
                channel_reports.append({"channel_index": channel_index, "status": "invalid", "reason": str(exc)[:200]})

        sampled_frames = []
        movement_samples = []
        if clip_start is not None and clip_end is not None:
            duration = max(0.0, clip_end - clip_start)
            if duration <= 1e-12:
                sample_times = [clip_start]
            else:
                # Include the opening pose and a point just before the loop seam,
                # avoiding a duplicate first pose at the exact loop boundary.
                epsilon = min(1e-9, duration * 1e-9)
                sample_times = [max(0.0, duration - epsilon) * index / (effective_samples_per_clip - 1) for index in range(effective_samples_per_clip)]
            for time_value in sample_times:
                try:
                    vertices, faces, _normals = load_asset_mesh(path, time_value, animation_index)
                    if not vertices or not faces:
                        raise SceneStudioError("sampled pose contains no renderable triangles")
                    lower = [min(float(vertex[axis]) for vertex in vertices) for axis in range(3)]
                    upper = [max(float(vertex[axis]) for vertex in vertices) for axis in range(3)]
                    center = [(lower[axis] + upper[axis]) / 2 for axis in range(3)]
                    extent = [upper[axis] - lower[axis] for axis in range(3)]
                    sampled_frames.append({
                        "time_seconds": round(time_value, 6),
                        "bounds": {"min": [round(value, 6) for value in lower], "max": [round(value, 6) for value in upper]},
                        "center": [round(value, 6) for value in center],
                        "extent": [round(value, 6) for value in extent],
                        "vertex_count": len(vertices), "triangle_count": len(faces),
                    })
                    movement_samples.append((time_value, center, extent))
                except (AttributeError, IndexError, SceneStudioError, OSError, ValueError, TypeError) as exc:
                    validation_errors.append({"sample_time_seconds": round(time_value, 6), "reason": str(exc)[:200]})
        max_center_displacement = 0.0
        max_extent_delta_pct = 0.0
        pose_transitions = []
        max_pose_step = 0.0
        max_pose_extent_delta_pct = 0.0
        if movement_samples:
            _reference_time, reference_center, reference_extent = movement_samples[0]
            for _time_value, center, extent in movement_samples:
                displacement = math.sqrt(sum((center[axis] - reference_center[axis]) ** 2 for axis in range(3)))
                max_center_displacement = max(max_center_displacement, displacement)
                for axis in range(3):
                    denominator = max(abs(reference_extent[axis]), 1e-9)
                    delta_pct = abs(extent[axis] - reference_extent[axis]) / denominator * 100.0
                    max_extent_delta_pct = max(max_extent_delta_pct, delta_pct)
            for previous, current in zip(movement_samples, movement_samples[1:]):
                previous_time, previous_center, previous_extent = previous
                current_time, current_center, current_extent = current
                center_step = math.sqrt(sum((current_center[axis] - previous_center[axis]) ** 2 for axis in range(3)))
                extent_delta_pct = max(
                    abs(current_extent[axis] - previous_extent[axis]) / max(abs(previous_extent[axis]), abs(reference_extent[axis]), 1e-9) * 100.0
                    for axis in range(3)
                )
                max_pose_step = max(max_pose_step, center_step)
                max_pose_extent_delta_pct = max(max_pose_extent_delta_pct, extent_delta_pct)
                pose_transitions.append({
                    "from_time_seconds": round(previous_time, 6),
                    "to_time_seconds": round(current_time, 6),
                    "center_step_distance": round(center_step, 6),
                    "max_axis_extent_delta_pct": round(extent_delta_pct, 3),
                    "review_candidate": bool(center_step > 0 and extent_delta_pct > 35.0),
                })
        status = "needs_attention" if validation_errors else ("partial" if unsupported_channels else "passed")
        reports.append({
            "animation_index": animation_index,
            "name": str(animation.get("name") or f"Animation_{animation_index}")[:120],
            "channel_count": len(channels), "sampler_count": len(sampler_defs) if isinstance(sampler_defs, list) else 0,
            "channel_details_truncated": len(channels) > 256,
            "start_time_seconds": round(clip_start, 6) if clip_start is not None else None,
            "end_time_seconds": round(clip_end, 6) if clip_end is not None else None,
            "duration_seconds": round(max(0.0, clip_end - clip_start), 6) if clip_start is not None and clip_end is not None else None,
            "supported_transform_channels": supported_transform_channels,
            "supported_weight_channels": supported_weight_channels,
            "supported_deformation_channels": supported_transform_channels + supported_weight_channels,
            "unsupported_channels": unsupported_channels,
            "channels": channel_reports,
            "sampled_frames": sampled_frames,
            "pose_continuity": {
                "sampled_transition_count": len(pose_transitions),
                "max_center_step_distance": round(max_pose_step, 6),
                "max_axis_extent_step_delta_pct": round(max_pose_extent_delta_pct, 3),
                "review_candidate_count": sum(1 for item in pose_transitions if item["review_candidate"]),
                "transitions": pose_transitions[:32],
                "interpretation": "Bounds y centroides entre muestras; movimientos rápidos pueden ser intencionales. No mide desplazamiento por vértice, autointersección, anatomía ni IK.",
            },
            "max_center_displacement": round(max_center_displacement, 6),
            "max_axis_extent_delta_pct": round(max_extent_delta_pct, 3),
            "bounds_changed": bool(max_center_displacement > 1e-8 or max_extent_delta_pct > 1e-4),
            "validation_errors": validation_errors[:80],
            "status": status,
        })
    deformation_probe = {"status": "not_applicable", "vertex_count": 0, "triangle_count": 0, "bounds": None, "error": None}
    if deformation_summary["skin_count"] or deformation_summary["morph_target_meshes"]:
        try:
            vertices, faces, _normals = load_asset_mesh(path, 0.0, 0)
            if vertices and faces:
                lower = [min(float(vertex[axis]) for vertex in vertices) for axis in range(3)]
                upper = [max(float(vertex[axis]) for vertex in vertices) for axis in range(3)]
                deformation_probe = {
                    "status": "passed", "vertex_count": len(vertices), "triangle_count": len(faces),
                    "bounds": {"min": [round(value, 6) for value in lower], "max": [round(value, 6) for value in upper]},
                    "error": None,
                }
            else:
                deformation_probe = {**deformation_probe, "status": "needs_attention", "error": "deformed bind pose has no renderable triangles"}
        except (AttributeError, IndexError, SceneStudioError, OSError, ValueError, TypeError) as exc:
            deformation_probe = {**deformation_probe, "status": "needs_attention", "error": str(exc)[:200]}
    overall_status = "not_applicable" if not animations else (
        "needs_attention" if any(item["status"] == "needs_attention" for item in reports)
        else "partial" if clips_truncated or channels_truncated or any(item["status"] == "partial" for item in reports)
        else "passed"
    )
    if deformation_probe["status"] == "needs_attention" and overall_status == "not_applicable":
        overall_status = "needs_attention"
    return {
        "schema": "nodo.gltf-animation-audit.v2",
        "available": bool(animations), "status": overall_status,
        "animation_count": len(animations), "animations_audited": len(reports),
        "sample_count_requested": sample_count, "sample_count_effective_per_clip": effective_samples_per_clip,
        "clips_truncated": clips_truncated, "channel_details_truncated": channels_truncated,
        "deformation_support": deformation_summary, "bind_pose_deformation_probe": deformation_probe,
        "clips": reports,
        "scope": "CPU audit of glTF TRS channels, morph-weight channels, JOINTS_0/WEIGHTS_0 skin deformation and sampled mesh bounds. It does not certify rig quality, exact collision animation, visual semantics or target-engine compatibility; bounds changes alone cannot prove animation quality.",
    }



def audit_asset_rig(path: Path) -> dict[str, Any]:
    """Audit glTF skin structure and vertex influences without changing the GLB."""
    if path.suffix.lower() != ".glb":
        raise SceneStudioError("Rig audit supports .glb assets only.")
    if path.stat().st_size > 32 * 1024 * 1024:
        raise SceneStudioError("3D asset exceeds the 32 MB rig audit limit.")
    doc, binary = _read_glb(path)
    nodes = doc.get("nodes", [])
    meshes = doc.get("meshes", [])
    skins = doc.get("skins", [])
    if not isinstance(nodes, list) or not isinstance(meshes, list) or not isinstance(skins, list):
        raise SceneStudioError("glTF nodes, meshes and skins must be arrays.")

    findings: list[dict[str, Any]] = []
    checks: dict[str, int] = {"passed": 0, "warning": 0, "failed": 0}
    def finding(severity: str, code: str, message: str, details: dict[str, Any] | None = None):
        findings.append({"severity": severity, "code": code, "message": message, **(details or {})})
        checks["failed" if severity in {"critical", "high"} else "warning" if severity == "warning" else "passed"] += 1

    # Resolve hierarchy once; this rejects cycles, duplicate parents and invalid child indices.
    parents: dict[int, int] = {}
    hierarchy_valid = True
    try:
        _gltf_world_matrices(nodes)
        for parent_index, node in enumerate(nodes):
            if isinstance(node, dict):
                for child in node.get("children", []):
                    if isinstance(child, int) and not isinstance(child, bool):
                        parents[child] = parent_index
        finding("info", "skeleton_hierarchy_valid", "La jerarquía de nodos no contiene ciclos, hijos inválidos ni padres duplicados.")
    except (SceneStudioError, KeyError, TypeError, ValueError) as exc:
        hierarchy_valid = False
        finding("critical", "invalid_node_hierarchy", "La jerarquía glTF no se puede resolver de forma segura.", {"reason": str(exc)[:200]})

    skin_reports: list[dict[str, Any]] = []
    skinned_nodes = 0
    bad_joint_refs = 0
    malformed_attributes = 0
    zero_weight_vertices = 0
    non_normalized_vertices = 0
    maximum_influences = 0
    influence_histogram: dict[str, int] = {}
    non_uniform_joint_scales: list[int] = []
    for skin_index, skin in enumerate(skins[:128]):
        if not isinstance(skin, dict):
            finding("critical", "invalid_skin_entry", "Una entrada de skin no es un objeto.", {"skin_index": skin_index})
            continue
        joints = skin.get("joints", [])
        if not isinstance(joints, list) or not joints:
            finding("critical", "empty_skin_joints", "El skin no contiene una lista de joints válida.", {"skin_index": skin_index})
            continue
        valid_joints = all(isinstance(joint, int) and not isinstance(joint, bool) and 0 <= joint < len(nodes) for joint in joints)
        if not valid_joints:
            finding("critical", "invalid_skin_joint_reference", "El skin referencia nodos de joint inexistentes.", {"skin_index": skin_index})
            continue
        duplicates = len(set(joints)) != len(joints)
        if duplicates:
            finding("high", "duplicate_skin_joints", "El skin contiene índices de joint duplicados.", {"skin_index": skin_index})
        skeleton_root = skin.get("skeleton")
        if skeleton_root is not None:
            if isinstance(skeleton_root, bool) or not isinstance(skeleton_root, int) or not 0 <= skeleton_root < len(nodes):
                finding("high", "invalid_skeleton_root", "El skin declara un nodo skeleton inválido.", {"skin_index": skin_index})
            elif hierarchy_valid:
                outside = []
                for joint in joints:
                    cursor = joint
                    seen: set[int] = set()
                    while cursor not in seen and cursor in parents:
                        if cursor == skeleton_root:
                            break
                        seen.add(cursor)
                        cursor = parents[cursor]
                    if cursor != skeleton_root and joint != skeleton_root:
                        outside.append(joint)
                if outside:
                    finding("warning", "joint_outside_skeleton_root", "Hay joints que no descienden del nodo skeleton declarado.", {"skin_index": skin_index, "joint_indices": outside[:32]})
        try:
            inverse_binds = _gltf_inverse_bind_matrices(doc, binary, skin, len(joints))
            if len(inverse_binds) == len(joints):
                finding("info", "inverse_bind_matrices_valid", "Las inverse-bind matrices son válidas y coinciden con la cantidad de joints.", {"skin_index": skin_index, "joint_count": len(joints)})
        except (SceneStudioError, KeyError, TypeError, ValueError, IndexError) as exc:
            finding("critical", "invalid_inverse_bind_matrices", "Las inverse-bind matrices no son válidas.", {"skin_index": skin_index, "reason": str(exc)[:200]})

        mesh_node_reports = []
        for node_index, node in enumerate(nodes):
            if not isinstance(node, dict) or node.get("skin") != skin_index:
                continue
            skinned_nodes += 1
            mesh_index = node.get("mesh")
            if isinstance(mesh_index, bool) or not isinstance(mesh_index, int) or not 0 <= mesh_index < len(meshes):
                finding("critical", "skinned_node_missing_mesh", "Un nodo con skin no referencia una malla válida.", {"skin_index": skin_index, "node_index": node_index})
                continue
            mesh = meshes[mesh_index]
            primitive_reports = []
            for primitive_index, primitive in enumerate(mesh.get("primitives", []) if isinstance(mesh, dict) else []):
                if not isinstance(primitive, dict):
                    continue
                attrs = primitive.get("attributes", {})
                if not isinstance(attrs, dict) or "POSITION" not in attrs:
                    finding("critical", "skinned_primitive_missing_positions", "Una primitiva skinned no declara POSITION.", {"skin_index": skin_index, "node_index": node_index, "primitive_index": primitive_index})
                    continue
                try:
                    positions = _accessor_values(doc, binary, attrs["POSITION"])
                    joint_sets: list[tuple[list[Any], list[Any], str]] = []
                    if ("JOINTS_0" in attrs) != ("WEIGHTS_0" in attrs):
                        raise SceneStudioError("JOINTS_0 and WEIGHTS_0 must appear together")
                    if "JOINTS_0" not in attrs:
                        raise SceneStudioError("JOINTS_0/WEIGHTS_0 are required for skinned primitives")
                    if ("JOINTS_1" in attrs) != ("WEIGHTS_1" in attrs):
                        raise SceneStudioError("JOINTS_1 and WEIGHTS_1 must appear together")
                    for joint_key, weight_key in (("JOINTS_0", "WEIGHTS_0"), ("JOINTS_1", "WEIGHTS_1")):
                        if joint_key not in attrs:
                            continue
                        accessors = doc.get("accessors", [])
                        ja, wa = accessors[attrs[joint_key]], accessors[attrs[weight_key]]
                        if ja.get("type") != "VEC4" or ja.get("componentType") not in {5121, 5123}:
                            raise SceneStudioError(f"{joint_key} must be an UNSIGNED_BYTE/UNSIGNED_SHORT VEC4")
                        if wa.get("type") != "VEC4" or wa.get("componentType") not in {5121, 5123, 5126}:
                            raise SceneStudioError(f"{weight_key} must be a FLOAT or normalized integer VEC4")
                        if wa.get("componentType") != 5126 and wa.get("normalized") is not True:
                            raise SceneStudioError(f"integer {weight_key} must declare normalized=true")
                        joint_values = _accessor_values(doc, binary, attrs[joint_key], allow_unsigned_byte=True)
                        weight_values = _accessor_values(doc, binary, attrs[weight_key], allow_unsigned_byte=True, normalized=True)
                        if len(joint_values) != len(positions) or len(weight_values) != len(positions):
                            raise SceneStudioError(f"{joint_key}/{weight_key} counts must match POSITION")
                        joint_sets.append((joint_values, weight_values, joint_key))
                    vertex_bad_joint = 0
                    vertex_zero = 0
                    vertex_non_normalized = 0
                    primitive_max_influences = 0
                    for vertex_index in range(len(positions)):
                        indices: list[int] = []
                        weights: list[float] = []
                        for joints_values, weights_values, _key in joint_sets:
                            indices.extend(joints_values[vertex_index])
                            weights.extend(float(value) for value in weights_values[vertex_index])
                        active = [(joint, weight) for joint, weight in zip(indices, weights) if weight > 1e-8]
                        maximum_influences = max(maximum_influences, len(active))
                        primitive_max_influences = max(primitive_max_influences, len(active))
                        influence_histogram[str(len(active))] = influence_histogram.get(str(len(active)), 0) + 1
                        if any(isinstance(joint, bool) or not isinstance(joint, int) or joint < 0 or joint >= len(joints) for joint in indices):
                            vertex_bad_joint += 1
                        total = sum(weights)
                        if total <= 1e-8:
                            vertex_zero += 1
                        elif abs(total - 1.0) > 0.01:
                            vertex_non_normalized += 1
                    bad_joint_refs += vertex_bad_joint
                    zero_weight_vertices += vertex_zero
                    non_normalized_vertices += vertex_non_normalized
                    if vertex_bad_joint:
                        finding("critical", "vertex_joint_index_out_of_range", "Vértices referencian joints fuera del array de skin.", {"skin_index": skin_index, "node_index": node_index, "primitive_index": primitive_index, "vertex_count": vertex_bad_joint})
                    if vertex_zero:
                        finding("critical", "zero_weight_vertices", "Hay vértices skinned sin influencia de huesos.", {"skin_index": skin_index, "node_index": node_index, "primitive_index": primitive_index, "vertex_count": vertex_zero})
                    if vertex_non_normalized:
                        finding("warning", "non_normalized_vertex_weights", "Algunos vértices no suman aproximadamente 1.0; el preview normaliza los pesos, pero el asset debe revisarse en el DCC.", {"skin_index": skin_index, "node_index": node_index, "primitive_index": primitive_index, "vertex_count": vertex_non_normalized})
                    if primitive_max_influences > 8:
                        finding("warning", "influence_limit_exceeded", "Se detectaron vértices con más de ocho influencias positivas; el preview CPU solo evalúa ocho.", {"skin_index": skin_index, "node_index": node_index, "primitive_index": primitive_index, "max_influences": primitive_max_influences})
                    primitive_reports.append({"primitive_index": primitive_index, "vertex_count": len(positions), "joint_sets": [item[2] for item in joint_sets], "bad_joint_indices": vertex_bad_joint, "zero_weight_vertices": vertex_zero, "non_normalized_weight_vertices": vertex_non_normalized})
                except (SceneStudioError, KeyError, IndexError, TypeError, ValueError) as exc:
                    malformed_attributes += 1
                    finding("critical", "invalid_skin_vertex_attributes", "Los atributos de joints/pesos no tienen un formato o tamaño válido.", {"skin_index": skin_index, "node_index": node_index, "primitive_index": primitive_index, "reason": str(exc)[:200]})
            mesh_node_reports.append({"node_index": node_index, "mesh_index": mesh_index, "primitive_reports": primitive_reports})
        skin_reports.append({"skin_index": skin_index, "joint_count": len(joints), "skeleton_root": skeleton_root if isinstance(skeleton_root, int) else None, "mesh_nodes": mesh_node_reports})

    for joint_index, node in enumerate(nodes):
        if not isinstance(node, dict) or not any(joint_index in (skin.get("joints", []) if isinstance(skin, dict) else []) for skin in skins if isinstance(skins, list)):
            continue
        scale = node.get("scale", [1, 1, 1])
        if isinstance(scale, (list, tuple)) and len(scale) == 3:
            try:
                values = [float(value) for value in scale]
                if any(abs(value) < 1e-8 for value in values) or any(value < 0 for value in values):
                    non_uniform_joint_scales.append(joint_index)
                elif max(values) - min(values) > 1e-4:
                    non_uniform_joint_scales.append(joint_index)
            except (TypeError, ValueError):
                pass
    if non_uniform_joint_scales:
        finding("warning", "joint_scale_review", "Algunos joints usan escalas negativas, casi nulas o no uniformes; verificar deformaciones y exportación en el DCC.", {"node_indices": non_uniform_joint_scales[:64]})

    if not skins:
        finding("info", "no_skin_data", "El GLB no declara skins; no hay pesos de huesos para auditar.")
    elif skinned_nodes == 0:
        finding("warning", "unused_skin_data", "El GLB declara skins, pero ningún nodo de malla los utiliza.")
    overall = "needs_attention" if any(item["severity"] in {"critical", "high"} for item in findings) else (
        "passed_with_warnings" if any(item["severity"] == "warning" for item in findings) else "passed")
    return {
        "schema": "nodo.gltf-rig-audit.v1", "status": overall,
        "summary": {"node_count": len(nodes), "skin_count": len(skins), "skinned_mesh_nodes": skinned_nodes,
                    "bad_joint_references": bad_joint_refs, "malformed_primitives": malformed_attributes,
                    "zero_weight_vertices": zero_weight_vertices, "non_normalized_weight_vertices": non_normalized_vertices,
                    "maximum_positive_influences": maximum_influences, "influence_histogram": influence_histogram,
                    "hierarchy_valid": hierarchy_valid},
        "checks": checks, "skins": skin_reports, "findings": findings,
        "repair_guidance": [
            "Normalizar pesos a suma 1.0 y eliminar influencias residuales en Blender u otro DCC; conservar un backup antes de aplicar cambios.",
            "Verificar que los índices JOINTS pertenezcan al array joints del skin y que inverseBindMatrices siga el mismo orden.",
            "Revisar escalas y jerarquía del armature; probar poses extremas y exportar de nuevo.",
            "NODO puede detectar y guiar estas correcciones, pero no reescribe pesos/vertex groups glTF automáticamente en esta versión.",
        ],
        "scope": "Auditoría estática de estructura glTF de rigs, jerarquía, inverse-bind matrices, referencias JOINTS y normalización de WEIGHTS. No evalúa anatomía, IK, límites articulares, autointersecciones ni calidad artística; no repara el rig.",
    }


def inspect_asset(path: Path):
    verts,faces,vertex_normals=load_asset_mesh(path)
    area=0.;vol=0.;degenerate=0;near_zero_area=0;edges=defaultdict(int);aspect_samples=[]
    edge_directions=defaultdict(list);edge_face_indices=defaultdict(list);triangle_keys=defaultdict(int)
    used_welded_vertices=set();valid_face_indices=[]
    welded_lookup={};welded_index=[];welded_vertices=[]
    for vertex in verts:
        key=tuple(round(float(c),7) for c in vertex)
        if key not in welded_lookup:
            welded_lookup[key]=len(welded_vertices);welded_vertices.append(vertex)
        welded_index.append(welded_lookup[key])
    for face_index,(a,b,c,*_) in enumerate(faces):
        wa,wb,wc=(welded_index[i] for i in (a,b,c))
        if len({wa,wb,wc})<3:
            degenerate+=1;continue
        used_welded_vertices.update((wa,wb,wc));valid_face_indices.append(face_index)
        face_group = str(faces[face_index][5] if len(faces[face_index]) > 5 else (faces[face_index][4] if len(faces[face_index]) > 4 else "default"))
        triangle_keys[(face_group, tuple(sorted((wa,wb,wc))))]+=1
        va,vb,vc=verts[a],verts[b],verts[c];ab=_sub(vb,va);ac=_sub(vc,va);cross=_cross(ab,ac);double=math.sqrt(_dot(cross,cross))
        if double<1e-12:near_zero_area+=1
        if double>=1e-12:area+=double/2;vol+=_dot(va,_cross(vb,vc))/6
        lengths=[math.sqrt(_dot(_sub(x,y),_sub(x,y))) for x,y in ((va,vb),(vb,vc),(vc,va))]
        aspect=max(lengths)/(min(lengths) or 1e-12);aspect_samples.append(aspect)
        for x,y in ((wa,wb),(wb,wc),(wc,wa)):
            key=tuple(sorted((x,y)));edges[key]+=1
            edge_directions[(face_group,key)].append(1 if x<y else -1)
            edge_face_indices[key].append(face_index)
    boundary=sum(1 for n in edges.values() if n==1);nonmanifold=sum(1 for n in edges.values() if n>2)
    duplicated_triangles=sum(1 for count in triangle_keys.values() if count>1 for _ in range(count-1))
    inconsistent_winding_edges=sum(1 for directions in edge_directions.values() if len(directions)==2 and directions[0]==directions[1])

    # Edge-connected face components reveal disconnected shells without relying
    # on the OBJ group names or GLB mesh-node layout.
    face_parent={index:index for index in valid_face_indices}
    def _find_face(index):
        while face_parent[index]!=index:
            face_parent[index]=face_parent[face_parent[index]]
            index=face_parent[index]
        return index
    def _union_faces(left,right):
        a_root,b_root=_find_face(left),_find_face(right)
        if a_root!=b_root:face_parent[b_root]=a_root
    for incident in edge_face_indices.values():
        if len(incident)>1:
            first=incident[0]
            for other in incident[1:]:_union_faces(first,other)
    connected_components=len({_find_face(index) for index in valid_face_indices})

    boundary_adjacency=defaultdict(set)
    for (left,right),uses in edges.items():
        if uses==1:
            boundary_adjacency[left].add(right);boundary_adjacency[right].add(left)
    boundary_component_count=0;boundary_closed_loops=0;boundary_open_chains=0;boundary_branch_components=0
    unseen_boundary=set(boundary_adjacency)
    while unseen_boundary:
        boundary_component_count+=1;stack=[unseen_boundary.pop()];component=[]
        while stack:
            vertex=stack.pop();component.append(vertex)
            for neighbour in boundary_adjacency[vertex]:
                if neighbour in unseen_boundary:unseen_boundary.remove(neighbour);stack.append(neighbour)
        degrees=[len(boundary_adjacency[vertex]) for vertex in component]
        if degrees and all(degree==2 for degree in degrees):boundary_closed_loops+=1
        elif degrees and max(degrees)<=2 and sum(1 for degree in degrees if degree==1)==2:boundary_open_chains+=1
        else:boundary_branch_components+=1
    euler_characteristic=len(used_welded_vertices)-len(edges)+len(valid_face_indices)
    genus_estimate=None
    if (connected_components==1 and boundary==0 and nonmanifold==0 and inconsistent_winding_edges==0
            and duplicated_triangles==0 and valid_face_indices and (2-euler_characteristic)>=0
            and (2-euler_characteristic)%2==0):
        genus_estimate=(2-euler_characteristic)//2
    animation_info=[];material_count=0;node_count=0;mesh_count=0
    primitive_count=0;missing_normal_primitives=0;normal_accessor_vertices=0;position_accessor_vertices=0
    triangle_strip_primitives=0;triangle_fan_primitives=0;non_surface_primitives=0
    source_invalid_normal_vectors=0;source_zero_normal_vectors=0;source_non_unit_normal_vectors=0;invalid_normal_accessors=0
    missing_uv_primitives=0;textured_primitives=0;normal_coverage_pct=None
    if path.suffix.lower()==".glb":
        doc,_=_read_glb(path)
        animation_info=[]
        for animation_index, animation in enumerate(doc.get("animations", [])):
            sampler_defs = animation.get("samplers", []) if isinstance(animation, dict) else []
            channel_details = []
            for channel in (animation.get("channels", []) if isinstance(animation, dict) else [])[:256]:
                target = channel.get("target", {}) if isinstance(channel, dict) else {}
                sampler_index = channel.get("sampler") if isinstance(channel, dict) else None
                sampler = sampler_defs[sampler_index] if isinstance(sampler_index, int) and not isinstance(sampler_index, bool) and 0 <= sampler_index < len(sampler_defs) else {}
                node_index = target.get("node") if isinstance(target, dict) else None
                channel_details.append({
                    "node_index": node_index,
                    "path": target.get("path") if isinstance(target, dict) else None,
                    "interpolation": str(sampler.get("interpolation", "LINEAR")).upper() if isinstance(sampler, dict) else "UNKNOWN",
                })
            animation_info.append({
                "name": animation.get("name", f"Animation_{animation_index}"),
                "channels": len(animation.get("channels", [])),
                "samplers": len(sampler_defs),
                "channel_details": channel_details,
                "channel_details_truncated": len(animation.get("channels", [])) > 256,
            })
        material_count=len(doc.get("materials",[]));node_count=len(doc.get("nodes",[]));mesh_count=len(doc.get("meshes",[]))
        accessors=doc.get("accessors",[])
        materials=doc.get("materials",[])
        for mesh in doc.get("meshes",[]):
            for primitive in mesh.get("primitives",[]):
                mode=primitive.get("mode",4)
                if mode==5:triangle_strip_primitives+=1
                elif mode==6:triangle_fan_primitives+=1
                elif mode not in (4,5,6):non_surface_primitives+=1
                attrs=primitive.get("attributes",{})
                position_index=attrs.get("POSITION") if isinstance(attrs,dict) else None
                if not isinstance(position_index,int) or not 0<=position_index<len(accessors):continue
                primitive_count+=1
                position_count=int(accessors[position_index].get("count",0) or 0)
                position_accessor_vertices+=position_count
                normal_index=attrs.get("NORMAL")
                if isinstance(normal_index,int) and 0<=normal_index<len(accessors):
                    normal_count=int(accessors[normal_index].get("count",0) or 0)
                    normal_accessor_vertices+=min(position_count,normal_count)
                    if normal_count!=position_count:missing_normal_primitives+=1
                    try:
                        source_values=_accessor_values(doc,_,normal_index)
                        if len(source_values)!=normal_count:raise SceneStudioError("normal accessor count mismatch")
                        for normal in source_values:
                            if not isinstance(normal,(list,tuple)) or len(normal)<3 or not all(math.isfinite(float(value)) for value in normal[:3]):
                                source_invalid_normal_vectors+=1
                                continue
                            length=math.sqrt(sum(float(value)*float(value) for value in normal[:3]))
                            if length<1e-8:source_zero_normal_vectors+=1
                            elif abs(length-1.0)>.02:source_non_unit_normal_vectors+=1
                    except (KeyError,IndexError,TypeError,ValueError,SceneStudioError):
                        invalid_normal_accessors+=1
                        missing_normal_primitives+=1
                else:
                    missing_normal_primitives+=1
                if not isinstance(attrs.get("TEXCOORD_0"),int):missing_uv_primitives+=1
                material_index=primitive.get("material")
                if isinstance(material_index,int) and 0<=material_index<len(materials):
                    pbr=materials[material_index].get("pbrMetallicRoughness",{})
                    if any((isinstance(pbr,dict) and pbr.get(key)) or materials[material_index].get(key) for key in ("baseColorTexture","metallicRoughnessTexture","normalTexture","occlusionTexture","emissiveTexture")):
                        textured_primitives+=1
        if position_accessor_vertices:
            normal_coverage_pct=round(100*normal_accessor_vertices/position_accessor_vertices,2)
    source_normal_vectors=0;source_normal_coverage_pct=None;source_normal_corner_count=0;source_face_corner_count=0
    source_obj_material_count=0;missing_obj_material_refs=[]
    if path.suffix.lower()==".obj":
        source_normals=[];obj_material_libraries=[];obj_used_materials=set()
        with path.open("r",encoding="utf-8",errors="replace") as handle:
            for raw in handle:
                line=raw.split("#",1)[0].strip()
                if line.startswith("vn "):
                    values=line.split()[1:4]
                    if len(values)==3:
                        try:
                            normal=tuple(float(value) for value in values)
                            if all(math.isfinite(value) for value in normal):source_normals.append(normal)
                        except (TypeError,ValueError):
                            continue
                elif line.startswith("f "):
                    for corner in line.split()[1:]:
                        source_face_corner_count+=1
                        parts=corner.split("/")
                        if len(parts)>=3 and parts[2]:source_normal_corner_count+=1
                elif line.startswith("mtllib "):
                    obj_material_libraries.extend(line.split()[1:])
                elif line.startswith("usemtl "):
                    material_name=line[7:].strip()
                    if material_name:obj_used_materials.add(material_name)
        declared_materials=set()
        base_dir=path.parent.resolve()
        for library_name in obj_material_libraries[:32]:
            try:
                relative_library=Path(library_name)
                if relative_library.is_absolute() or any(part in {"..", ""} for part in relative_library.parts):
                    continue
                unresolved_library_path=path.parent/relative_library
                if unresolved_library_path.is_symlink():
                    continue
                library_path=unresolved_library_path.resolve()
                if not library_path.is_relative_to(base_dir) or not library_path.is_file() or library_path.stat().st_size>(2*1024*1024):
                    continue
                for mtl_line in library_path.read_text(encoding="utf-8",errors="replace").splitlines()[:100_000]:
                    stripped=mtl_line.split("#",1)[0].strip()
                    if stripped.startswith("newmtl "):
                        name=stripped[7:].strip()
                        if name:declared_materials.add(name)
            except (OSError,ValueError):
                continue
        source_obj_material_count=len(declared_materials)
        material_count=source_obj_material_count
        missing_obj_material_refs=sorted(obj_used_materials-declared_materials)[:200]
        source_normal_vectors=len(source_normals)
        source_zero_normal_vectors=sum(1 for normal in source_normals if math.sqrt(_dot(normal,normal))<1e-8)
        source_non_unit_normal_vectors=sum(1 for normal in source_normals if math.sqrt(_dot(normal,normal))>=1e-8 and abs(math.sqrt(_dot(normal,normal))-1.0)>.02)
        source_normal_coverage_pct=round(100*source_normal_corner_count/source_face_corner_count,2) if source_face_corner_count else None
    elif path.suffix.lower()==".glb":
        source_normal_vectors=normal_accessor_vertices
        source_normal_coverage_pct=normal_coverage_pct
    normal_lengths=[math.sqrt(_dot(n,n)) for n in vertex_normals]
    invalid_normal_vectors=sum(1 for n in vertex_normals if not all(math.isfinite(float(c)) for c in n))
    zero_normal_vectors=sum(1 for length in normal_lengths if math.isfinite(length) and length<1e-8)
    non_unit_normal_vectors=sum(1 for length in normal_lengths if math.isfinite(length) and abs(length-1.0)>.02)
    return {
        "vertices":len(verts),"welded_vertices":len(welded_vertices),"triangles":len(faces),"unique_edges":len(edges),
        "surface_area":round(area,6),"signed_volume":round(vol,6),"degenerate_triangles":degenerate,
        "near_zero_area_triangles":near_zero_area,"boundary_edges":boundary,"nonmanifold_edges":nonmanifold,
        "duplicated_triangles":duplicated_triangles,"inconsistent_winding_edges":inconsistent_winding_edges,
        "connected_components":connected_components,"isolated_vertices":max(0,len(welded_vertices)-len(used_welded_vertices)),
        "boundary_component_count":boundary_component_count,"boundary_closed_loops":boundary_closed_loops,
        "boundary_open_chains":boundary_open_chains,"boundary_branch_components":boundary_branch_components,
        "euler_characteristic":euler_characteristic,"genus_estimate":genus_estimate,
        "max_triangle_aspect_ratio":round(max(aspect_samples,default=0),4),
        "bounds":{"min":[min(v[i] for v in verts) for i in range(3)],"max":[max(v[i] for v in verts) for i in range(3)]},
        "materials":material_count,"missing_obj_material_refs":missing_obj_material_refs,"nodes":node_count,"meshes":mesh_count,"animations":animation_info,"animation_count":len(animation_info),
        "primitive_count":primitive_count,"triangle_strip_primitives":triangle_strip_primitives,
        "triangle_fan_primitives":triangle_fan_primitives,"non_surface_primitives":non_surface_primitives,
        "missing_normal_primitives":missing_normal_primitives,
        "normal_accessor_coverage_pct":normal_coverage_pct,"source_normal_vectors":source_normal_vectors,
        "source_normal_coverage_pct":source_normal_coverage_pct,"source_normal_corner_count":source_normal_corner_count,
        "source_face_corner_count":source_face_corner_count,"normal_vectors_checked":len(vertex_normals),
        "invalid_normal_vectors":invalid_normal_vectors,"zero_normal_vectors":zero_normal_vectors,
        "non_unit_normal_vectors":non_unit_normal_vectors,"source_invalid_normal_vectors":source_invalid_normal_vectors,
        "source_zero_normal_vectors":source_zero_normal_vectors,"source_non_unit_normal_vectors":source_non_unit_normal_vectors,
        "invalid_normal_accessors":invalid_normal_accessors,"missing_uv_primitives":missing_uv_primitives,
        "textured_primitives":textured_primitives,
        "normals_reconstructed_for_preview":missing_normal_primitives>0,
        "status":("needs_attention" if (degenerate or nonmanifold or inconsistent_winding_edges or invalid_normal_vectors or zero_normal_vectors or source_invalid_normal_vectors or source_zero_normal_vectors or invalid_normal_accessors)
                  else ("passed_with_warnings" if (near_zero_area or boundary or duplicated_triangles or max(0,len(welded_vertices)-len(used_welded_vertices)) or source_non_unit_normal_vectors or non_unit_normal_vectors or missing_normal_primitives) else "passed")),
        "scope":"CPU topology including edge-connected shells, duplicate faces, winding consistency, boundary components and Euler/genus estimates where valid; source normal/UV coverage and vector metrics with geometric welding across UV/material seams. Preview normals are reconstructed where source normals are missing. Does not guarantee triangle self-intersection, anatomy, rig quality, UV layout or production realism",
    }


def render_web_structure(source: str, width: int=960, height: int=640):
    """Render a DOM structural map, not a browser screenshot or CSS layout."""
    from html.parser import HTMLParser
    class Parser(HTMLParser):
        def __init__(self):super().__init__(convert_charrefs=True);self.items=[];self.stack=[]
        def handle_starttag(self,tag,attrs):
            attrs=dict(attrs);depth=min(len(self.stack),12)
            if tag in {"header","nav","main","section","article","aside","footer","div","form","ul","ol","figure","canvas","svg","button","input","img","h1","h2","h3","p"}:
                self.items.append({"tag":tag,"depth":depth,"id":str(attrs.get("id") or "")[:60],"class":str(attrs.get("class") or "")[:80],"role":str(attrs.get("role") or "")[:40]})
            if tag not in {"img","input","br","hr","meta","link"}:self.stack.append(tag)
        def handle_startendtag(self,tag,attrs):self.handle_starttag(tag,attrs);self.handle_endtag(tag)
        def handle_endtag(self,tag):
            for i in range(len(self.stack)-1,-1,-1):
                if self.stack[i]==tag:self.stack=self.stack[:i];break
    if not isinstance(source,str) or len(source)>1_000_000:raise SceneStudioError("HTML source must be text up to 1 MB.")
    parser=Parser();parser.feed(source);parser.close();items=parser.items[:80]
    width=int(_finite(width,"width",480,MAX_RENDER_SIZE));height=int(_finite(height,"height",360,MAX_RENDER_SIZE))
    canvas=_Canvas(width,height,(18,24,36));y=28;row_h=max(14,min(24,(height-56)//max(1,min(35,len(items)))))
    palette={"header":(55,130,210),"nav":(45,160,155),"main":(65,150,105),"section":(75,125,190),"article":(115,105,195),"aside":(160,115,65),"footer":(105,110,125),"form":(170,95,120),"button":(70,170,110),"canvas":(60,145,175),"svg":(75,150,180)}
    for item in items[:max(1,(height-56)//row_h)]:
        depth=item["depth"];x=24+depth*12;right=max(x+40,width-24);color=palette.get(item["tag"],(80,105,140))
        # Nested DOM rows are represented as indented colored blocks. Names/ids
        # remain in structuredContent because the offline canvas has no font dependency.
        canvas.line((x,y),(right,y),color);canvas.line((x,y+row_h-4),(right,y+row_h-4),tuple(max(25,c//2) for c in color));canvas.line((x,y),(x,y+row_h-4),color);canvas.line((right,y),(right,y+row_h-4),color)
        y+=row_h
    png=canvas.png()
    return {"width":width,"height":height,"format":"image/png","image_base64":base64.b64encode(png).decode("ascii"),"element_count":len(parser.items),"displayed_elements":len(items),"elements":items,"render_mode":"DOM structure map; static HTML parsing only","limitations":"Not a browser rendering, CSS layout calculation, JavaScript execution, screenshot or runtime interaction test. Use a real browser manually for runtime behavior."}
