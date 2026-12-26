"""NODO Edge Blender Bridge add-on.

Install in Blender Preferences > Add-ons > Install from Disk, enable it, and
call dev_blender_bridge_configure from NODO. The add-on binds only to loopback
and exposes a small allowlist of JSON scene operations. It does not evaluate
Python, execute shell commands, load scripts, or accept arbitrary URLs.
"""
bl_info = {
    "name": "NODO Edge Local Modeling Bridge",
    "author": "NODO Edge",
    "version": (1, 2, 0),
    "blender": (3, 6, 0),
    "location": "Edit > Preferences > Add-ons",
    "description": "Allowlisted local scene, mesh, rig, review and GLB operations for NODO AI agents",
    "category": "3D View",
}

import hashlib
import hmac
import json
import math
import os
import queue
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

BRIDGE_VERSION = "1.2.0"
MAX_BODY = 2 * 1024 * 1024
MAX_COMMANDS = 128
MAX_VERTICES = 120_000
MAX_FACES = 180_000
_SUPPORTED = ["reset_collection", "create_material", "load_pbr_textures", "create_mesh", "create_loft_mesh", "create_curve", "apply_modifier", "shade_smooth", "uv_unwrap", "set_object_transform", "create_armature", "bind_weights", "render_review", "audit_collection", "export_glb"]
_STATE = {"server": None, "thread": None, "queue": queue.Queue(maxsize=8), "timer_registered": False, "stop": threading.Event()}


def _config_path():
    configured = os.environ.get("NODO_CONFIG_DIR", "").strip()
    if configured:
        base = Path(configured).expanduser()
    else:
        home_override = os.environ.get("NODO_HOME_DIR", "").strip()
        if home_override:
            base = Path(home_override).expanduser()
        elif os.name == "nt":
            base = Path(os.environ.get("LOCALAPPDATA") or os.environ.get("APPDATA") or (Path.home() / "AppData" / "Local")) / "NODO Edge"
        elif os.sys.platform == "darwin":
            base = Path.home() / "Library" / "Application Support" / "NODO Edge"
        else:
            base = Path(os.environ.get("XDG_DATA_HOME") or (Path.home() / ".local" / "share")) / "NODO Edge"
    return base / "blender_bridge.json"


def _load_config():
    path = _config_path()
    if not path.is_file():
        raise RuntimeError("NODO bridge config missing; call dev_blender_bridge_configure in NODO first.")
    config = json.loads(path.read_text(encoding="utf-8"))
    if config.get("schema") != "nodo.blender-bridge-config.v1" or config.get("host") != "127.0.0.1":
        raise RuntimeError("NODO bridge config must use the loopback host.")
    if not isinstance(config.get("token"), str) or len(config["token"]) < 40:
        raise RuntimeError("NODO bridge token invalid.")
    if isinstance(config.get("port"), bool) or not isinstance(config.get("port"), int) or not 1024 <= config["port"] <= 65535:
        raise RuntimeError("NODO bridge port invalid.")
    allowed_root = config.get("allowed_project_root")
    if not isinstance(allowed_root, str) or not Path(allowed_root).is_absolute():
        raise RuntimeError("NODO bridge allowed project root invalid.")
    return config


def _collection(name):
    import bpy
    collection = bpy.data.collections.get(name)
    if collection is None:
        collection = bpy.data.collections.new(name)
        bpy.context.scene.collection.children.link(collection)
    return collection


def _link_object(obj, collection):
    import bpy
    for current in list(obj.users_collection):
        current.objects.unlink(obj)
    collection.objects.link(obj)
    return obj


def _safe_output(project_root, asset_name):
    config = _load_config()
    allowed_root = Path(config["allowed_project_root"]).expanduser().resolve(strict=True)
    requested_root = Path(project_root).expanduser()
    if requested_root.is_symlink():
        raise RuntimeError("Project root cannot be a symbolic link.")
    root = requested_root.resolve(strict=True)
    if not root.is_dir():
        raise RuntimeError("Project root is not a safe directory.")
    try:
        relative = root.relative_to(allowed_root)
    except ValueError as exc:
        raise RuntimeError("Project root is outside the configured NODO workspace.") from exc
    if len(relative.parts) != 1 or relative.parts[0] in {".", ".."}:
        raise RuntimeError("Only direct child projects inside the configured NODO workspace are allowed.")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,47}", asset_name) or asset_name in {".", ".."}:
        raise RuntimeError("Invalid asset name.")
    target = (root / "assets" / "blender" / asset_name).resolve()
    if root not in target.parents:
        raise RuntimeError("Output directory escaped the current project.")
    target.mkdir(parents=True, exist_ok=True)
    return root, target


def _material(command):
    import bpy
    name = command["name"]
    material = bpy.data.materials.get(name) or bpy.data.materials.new(name)
    color = list(command.get("base_color", [.8, .8, .8, 1.0]))
    if len(color) == 3:
        color.append(1.0)
    material.diffuse_color = tuple(color)
    material.use_nodes = True
    nodes = material.node_tree.nodes
    principled = next((node for node in nodes if node.type == "BSDF_PRINCIPLED"), None)
    if principled is None:
        principled = nodes.new("ShaderNodeBsdfPrincipled")
        output = next((node for node in nodes if node.type == "OUTPUT_MATERIAL"), None)
        if output is None:
            output = nodes.new("ShaderNodeOutputMaterial")
        material.node_tree.links.new(principled.outputs["BSDF"], output.inputs["Surface"])
    values = {
        "Base Color": tuple(color),
        "Metallic": command.get("metallic", 0.0),
        "Roughness": command.get("roughness", .5),
        "Alpha": command.get("alpha", 1.0),
        "Subsurface Weight": command.get("subsurface", 0.0),
        "Coat Weight": command.get("coat", 0.0),
        "Emission Color": (*command.get("emission_color", [0.0, 0.0, 0.0]), 1.0),
        "Emission Strength": command.get("emission_strength", 0.0),
    }
    for socket_name, value in values.items():
        socket = principled.inputs.get(socket_name)
        if socket is not None:
            socket.default_value = value
    return material


def _load_pbr_textures(project_root, command):
    import bpy
    material = bpy.data.materials.get(command["material_name"])
    if material is None:
        raise RuntimeError("PBR material not found: " + command["material_name"])
    material.use_nodes = True
    nodes = material.node_tree.nodes
    links = material.node_tree.links
    principled = next((node for node in nodes if node.type == "BSDF_PRINCIPLED"), None)
    output = next((node for node in nodes if node.type == "OUTPUT_MATERIAL"), None)
    if principled is None or output is None:
        raise RuntimeError("Material must have Principled BSDF and Material Output nodes.")
    loaded = {}
    for key, socket_name, color_space in (
        ("base_color_path", "Base Color", "sRGB"),
        ("roughness_path", "Roughness", "Non-Color"),
        ("metallic_path", "Metallic", "Non-Color"),
    ):
        relative = command.get(key)
        if not relative:
            continue
        path = (Path(project_root) / relative).resolve(strict=True)
        root = Path(project_root).resolve(strict=True)
        if root not in path.parents or not path.is_file() or path.stat().st_size > 32 * 1024 * 1024:
            raise RuntimeError("Texture path must be a regular file inside the project and <=32 MiB.")
        image = bpy.data.images.load(str(path), check_existing=True)
        image.colorspace_settings.name = color_space
        texture = nodes.new("ShaderNodeTexImage")
        texture.label = key.replace("_path", "")
        texture.image = image
        links.new(texture.outputs["Color"], principled.inputs[socket_name])
        loaded[key] = {"path": relative, "image": image.name}
    normal_path = command.get("normal_path")
    if normal_path:
        path = (Path(project_root) / normal_path).resolve(strict=True)
        root = Path(project_root).resolve(strict=True)
        if root not in path.parents or not path.is_file() or path.stat().st_size > 32 * 1024 * 1024:
            raise RuntimeError("Normal map path must be a regular file inside the project and <=32 MiB.")
        image = bpy.data.images.load(str(path), check_existing=True)
        image.colorspace_settings.name = "Non-Color"
        texture = nodes.new("ShaderNodeTexImage")
        texture.label = "normal_map"
        texture.image = image
        normal = nodes.new("ShaderNodeNormalMap")
        normal.inputs["Strength"].default_value = command.get("normal_strength", 1.0)
        links.new(texture.outputs["Color"], normal.inputs["Color"])
        links.new(normal.outputs["Normal"], principled.inputs["Normal"])
        loaded["normal_path"] = {"path": normal_path, "image": image.name}
    displacement_path = command.get("displacement_path")
    if displacement_path:
        path = (Path(project_root) / displacement_path).resolve(strict=True)
        root = Path(project_root).resolve(strict=True)
        if root not in path.parents or not path.is_file() or path.stat().st_size > 32 * 1024 * 1024:
            raise RuntimeError("Displacement map path must be a regular file inside the project and <=32 MiB.")
        image = bpy.data.images.load(str(path), check_existing=True)
        image.colorspace_settings.name = "Non-Color"
        texture = nodes.new("ShaderNodeTexImage")
        texture.label = "displacement_map"
        texture.image = image
        displacement = nodes.new("ShaderNodeDisplacement")
        displacement.inputs["Scale"].default_value = command.get("displacement_strength", 0.02)
        links.new(texture.outputs["Color"], displacement.inputs["Height"])
        if "Displacement" in output.inputs:
            links.new(displacement.outputs["Displacement"], output.inputs["Displacement"])
        loaded["displacement_path"] = {"path": displacement_path, "image": image.name}
    return {"op": "load_pbr_textures", "material": material.name, "loaded_maps": loaded}


def _object_for_collection(obj_name, collection):
    obj = __import__("bpy").data.objects.get(obj_name)
    if obj is None or collection not in obj.users_collection:
        raise RuntimeError("Object not found inside the active NODO asset collection: " + str(obj_name))
    return obj


def _catmull_scalar(p0, p1, p2, p3, t):
    t2 = t * t
    t3 = t2 * t
    return 0.5 * ((2.0 * p1) + (-p0 + p2) * t + (2.0*p0 - 5.0*p1 + 4.0*p2 - p3) * t2 + (-p0 + 3.0*p1 - 3.0*p2 + p3) * t3)


def _catmull_vec(p0, p1, p2, p3, t):
    return tuple(_catmull_scalar(p0[i], p1[i], p2[i], p3[i], t) for i in range(3))


def _v_sub(a, b):
    return (a[0]-b[0], a[1]-b[1], a[2]-b[2])


def _v_add(a, b):
    return (a[0]+b[0], a[1]+b[1], a[2]+b[2])


def _v_mul(a, factor):
    return (a[0]*factor, a[1]*factor, a[2]*factor)


def _v_dot(a, b):
    return a[0]*b[0] + a[1]*b[1] + a[2]*b[2]


def _v_cross(a, b):
    return (a[1]*b[2]-a[2]*b[1], a[2]*b[0]-a[0]*b[2], a[0]*b[1]-a[1]*b[0])


def _v_normalize(a):
    length = math.sqrt(max(0.0, _v_dot(a, a)))
    if length <= 1e-10:
        raise ValueError("Loft path contains a zero tangent.")
    return _v_mul(a, 1.0/length)


def _loft_mesh_data(command):
    """Build a capped spline loft using parallel local cross-section frames.

    This is a continuous authoring primitive for limbs, torso sections, tails,
    necks and similar forms; it is deliberately not a one-click character
    generator. The caller can combine it with detailed meshes, PBR maps and a rig.
    """
    controls = command["rings"]
    radial = int(command.get("radial_segments", 32))
    subdivisions = int(command.get("subdivisions", 4))
    samples = []
    for segment in range(len(controls)-1):
        p0 = controls[max(0, segment-1)]
        p1 = controls[segment]
        p2 = controls[segment+1]
        p3 = controls[min(len(controls)-1, segment+2)]
        for step in range(subdivisions):
            t = step / subdivisions
            samples.append({
                "center": _catmull_vec(p0["center"], p1["center"], p2["center"], p3["center"], t),
                "radius_a": max(0.002, _catmull_scalar(p0["radius_a"], p1["radius_a"], p2["radius_a"], p3["radius_a"], t)),
                "radius_b": max(0.002, _catmull_scalar(p0["radius_b"], p1["radius_b"], p2["radius_b"], p3["radius_b"], t)),
                "twist_degrees": _catmull_scalar(p0.get("twist_degrees", 0.0), p1.get("twist_degrees", 0.0), p2.get("twist_degrees", 0.0), p3.get("twist_degrees", 0.0), t),
            })
    samples.append({
        "center": tuple(float(x) for x in controls[-1]["center"]),
        "radius_a": float(controls[-1]["radius_a"]),
        "radius_b": float(controls[-1]["radius_b"]),
        "twist_degrees": float(controls[-1].get("twist_degrees", 0.0)),
    })

    vertices = []
    tangents = []
    for index, sample in enumerate(samples):
        before = samples[max(0, index-1)]["center"]
        after = samples[min(len(samples)-1, index+1)]["center"]
        tangent_vec = _v_sub(after, before)
        if _v_dot(tangent_vec, tangent_vec) <= 1e-16:
            # A repeated control point can flatten one local derivative. Search
            # outward for the nearest non-coincident samples rather than emitting
            # NaNs or a collapsed ring.
            for distance in range(1, len(samples)):
                lo = samples[max(0, index-distance)]["center"]
                hi = samples[min(len(samples)-1, index+distance)]["center"]
                tangent_vec = _v_sub(hi, lo)
                if _v_dot(tangent_vec, tangent_vec) > 1e-16:
                    break
            if _v_dot(tangent_vec, tangent_vec) <= 1e-16:
                # An exact cusp can cancel a symmetric difference. Prefer the
                # outgoing direction, then the incoming direction.
                outgoing = _v_sub(samples[min(len(samples)-1, index+1)]["center"], sample["center"])
                incoming = _v_sub(sample["center"], samples[max(0, index-1)]["center"])
                tangent_vec = outgoing if _v_dot(outgoing, outgoing) > 1e-16 else incoming
        tangents.append(_v_normalize(tangent_vec))

    # Parallel-transport the cross-section frame along the centerline. This
    # avoids the sudden 90-degree frame flips caused by choosing a new world-up
    # vector independently at every ring.
    axis_u_previous = None
    for index, sample in enumerate(samples):
        tangent = tangents[index]
        if axis_u_previous is None:
            reference = (0.0, 0.0, 1.0)
            if abs(_v_dot(tangent, reference)) > 0.92:
                reference = (0.0, 1.0, 0.0)
            axis_u = _v_normalize(_v_cross(tangent, reference))
        else:
            projected = _v_sub(axis_u_previous, _v_mul(tangent, _v_dot(axis_u_previous, tangent)))
            if _v_dot(projected, projected) <= 1e-14:
                reference = (0.0, 0.0, 1.0) if abs(_v_dot(tangent, (0.0, 0.0, 1.0))) <= 0.92 else (0.0, 1.0, 0.0)
                projected = _v_cross(tangent, reference)
            axis_u = _v_normalize(projected)
        axis_v = _v_normalize(_v_cross(tangent, axis_u))
        axis_u_previous = axis_u
        twist = math.radians(sample["twist_degrees"])
        c, sn = math.cos(twist), math.sin(twist)
        twisted_u = _v_add(_v_mul(axis_u, c), _v_mul(axis_v, sn))
        twisted_v = _v_add(_v_mul(axis_u, -sn), _v_mul(axis_v, c))
        for side in range(radial):
            angle = 2.0 * math.pi * side / radial
            offset = _v_add(
                _v_mul(twisted_u, sample["radius_a"] * math.cos(angle)),
                _v_mul(twisted_v, sample["radius_b"] * math.sin(angle)),
            )
            vertices.append(_v_add(sample["center"], offset))

    faces = []
    ring_count = len(samples)
    for ring_index in range(ring_count-1):
        base = ring_index * radial
        next_base = (ring_index+1) * radial
        for side in range(radial):
            nxt = (side+1) % radial
            faces.append((base+side, base+nxt, next_base+nxt, next_base+side))

    if command.get("cap_ends", True):
        start_center = len(vertices)
        vertices.append(tuple(samples[0]["center"]))
        end_center = len(vertices)
        vertices.append(tuple(samples[-1]["center"]))
        end_base = (ring_count-1) * radial
        for side in range(radial):
            nxt = (side+1) % radial
            faces.append((start_center, nxt, side))
            faces.append((end_center, end_base+side, end_base+nxt))

    return vertices, faces


def _command(context, collection, project_root, output_dir, command):
    import bpy
    op = command["op"]
    if op == "reset_collection":
        removed = 0
        for obj in list(collection.objects):
            bpy.data.objects.remove(obj, do_unlink=True)
            removed += 1
        return {"op": op, "removed_objects": removed}
    if op == "create_material":
        material = _material(command)
        return {"op": op, "material": material.name}
    if op == "load_pbr_textures":
        return _load_pbr_textures(project_root, command)
    if op == "create_mesh":
        mesh = bpy.data.meshes.new(command["name"] + "_Mesh")
        mesh.from_pydata(command["vertices"], [], command["faces"])
        mesh.validate(verbose=False, clean_customdata=True)
        mesh.update(calc_edges=True)
        obj = bpy.data.objects.new(command["name"], mesh)
        _link_object(obj, collection)
        for material_name in command.get("material_names", []):
            material = bpy.data.materials.get(material_name)
            if material is None:
                raise RuntimeError("Material not found: " + material_name)
            mesh.materials.append(material)
        for index, material_index in enumerate(command.get("face_materials", [])):
            if index < len(mesh.polygons):
                mesh.polygons[index].material_index = material_index
        smooth = command.get("smooth", True)
        for polygon in mesh.polygons:
            polygon.use_smooth = smooth
        return {"op": op, "object": obj.name, "vertices": len(mesh.vertices), "faces": len(mesh.polygons)}
    if op == "create_loft_mesh":
        vertices, faces = _loft_mesh_data(command)
        mesh = bpy.data.meshes.new(command["name"] + "_Mesh")
        mesh.from_pydata(vertices, [], faces)
        mesh.validate(verbose=False, clean_customdata=True)
        mesh.update(calc_edges=True)
        obj = bpy.data.objects.new(command["name"], mesh)
        _link_object(obj, collection)
        material_name = command.get("material_name")
        if material_name:
            material = bpy.data.materials.get(material_name)
            if material is None:
                raise RuntimeError("Material not found: " + material_name)
            mesh.materials.append(material)
        smooth = command.get("smooth", True)
        for polygon in mesh.polygons:
            polygon.use_smooth = smooth
        return {"op": op, "object": obj.name, "vertices": len(mesh.vertices), "faces": len(mesh.polygons), "rings": (len(command["rings"])-1)*command.get("subdivisions", 4)+1}
    if op == "create_curve":
        data = bpy.data.curves.new(command["name"] + "_Curve", "CURVE")
        data.dimensions = "3D"
        data.resolution_u = command.get("resolution", 8)
        data.bevel_depth = command.get("bevel_depth", .01)
        data.bevel_resolution = 3
        spline = data.splines.new("POLY")
        spline.points.add(len(command["points"]) - 1)
        for point, xyz in zip(spline.points, command["points"]):
            point.co = (*xyz, 1.0)
        spline.use_cyclic_u = command.get("cyclic", False)
        obj = bpy.data.objects.new(command["name"], data)
        _link_object(obj, collection)
        material_name = command.get("material_name")
        if material_name:
            material = bpy.data.materials.get(material_name)
            if material is None:
                raise RuntimeError("Material not found: " + material_name)
            data.materials.append(material)
        return {"op": op, "object": obj.name, "points": len(command["points"])}
    if op == "apply_modifier":
        obj = _object_for_collection(command["object_name"], collection)
        modifier_type = command["modifier"]
        modifier = obj.modifiers.new(name=modifier_type.title(), type=modifier_type)
        properties = command.get("properties", {})
        allowed = {
            "SUBSURF": {"levels", "render_levels", "subdivision_type"},
            "BEVEL": {"width", "segments", "limit_method", "angle_limit"},
            "SOLIDIFY": {"thickness", "offset", "use_even_offset"},
            "MIRROR": {"use_axis", "use_clip", "use_mirror_merge"},
            "WEIGHTED_NORMAL": {"keep_sharp", "weight", "thresh"},
            "REMESH": {"mode", "voxel_size", "octree_depth", "use_smooth_shade"},
            "DECIMATE": {"ratio", "use_collapse_triangulate"},
            "SMOOTH": {"factor", "iterations"},
        }[modifier_type]
        for key, value in properties.items():
            if key in allowed and hasattr(modifier, key):
                setattr(modifier, key, value)
        return {"op": op, "object": obj.name, "modifier": modifier.name, "type": modifier_type}
    if op == "shade_smooth":
        obj = _object_for_collection(command["object_name"], collection)
        smooth = command.get("smooth", True)
        if obj.type == "MESH":
            for polygon in obj.data.polygons:
                polygon.use_smooth = smooth
        return {"op": op, "object": obj.name, "smooth": smooth}
    if op == "uv_unwrap":
        obj = _object_for_collection(command["object_name"], collection)
        if obj.type != "MESH":
            raise RuntimeError("UV unwrap is only supported for mesh objects.")
        for selected in context.selected_objects:
            selected.select_set(False)
        obj.select_set(True)
        context.view_layer.objects.active = obj
        if obj.mode != "OBJECT":
            bpy.ops.object.mode_set(mode="OBJECT")
        bpy.ops.object.mode_set(mode="EDIT")
        bpy.ops.mesh.select_all(action="SELECT")
        if command.get("method", "SMART") == "ANGLE":
            bpy.ops.uv.unwrap(method="ANGLE_BASED", margin=command.get("margin", .02))
        else:
            bpy.ops.uv.smart_project(island_margin=command.get("margin", .02))
        bpy.ops.object.mode_set(mode="OBJECT")
        return {"op": op, "object": obj.name, "uv_layers": len(obj.data.uv_layers)}
    if op == "set_object_transform":
        obj = _object_for_collection(command["object_name"], collection)
        if "location" in command: obj.location = command["location"]
        if "rotation_degrees" in command: obj.rotation_euler = [math.radians(value) for value in command["rotation_degrees"]]
        if "scale" in command: obj.scale = command["scale"]
        return {"op": op, "object": obj.name}
    if op == "create_armature":
        armature_data = bpy.data.armatures.new(command["name"] + "_Data")
        armature_obj = bpy.data.objects.new(command["name"], armature_data)
        _link_object(armature_obj, collection)
        for selected in context.selected_objects:
            selected.select_set(False)
        armature_obj.select_set(True)
        context.view_layer.objects.active = armature_obj
        bpy.ops.object.mode_set(mode="EDIT")
        edit_bones = armature_data.edit_bones
        created = {}
        for spec in command["bones"]:
            bone = edit_bones.new(spec["name"])
            bone.head = spec["head"]
            bone.tail = spec["tail"]
            bone.use_deform = spec.get("deform", True)
            created[spec["name"]] = bone
        for spec in command["bones"]:
            if spec.get("parent"):
                created[spec["name"]].parent = created[spec["parent"]]
        bpy.ops.object.mode_set(mode="OBJECT")
        return {"op": op, "armature": armature_obj.name, "bones": len(created)}
    if op == "bind_weights":
        obj = _object_for_collection(command["object_name"], collection)
        armature = _object_for_collection(command["armature_name"], collection)
        if obj.type != "MESH" or armature.type != "ARMATURE":
            raise RuntimeError("bind_weights requires a mesh object and an armature object.")
        if len(command["weights"]) != len(obj.data.vertices):
            raise RuntimeError("One weight map is required for each mesh vertex.")
        bone_names = {bone.name for bone in armature.data.bones}
        groups = {name: obj.vertex_groups.get(name) or obj.vertex_groups.new(name=name) for name in bone_names}
        for vertex_index, entries in enumerate(command["weights"]):
            filtered = {name: weight for name, weight in entries.items() if name in bone_names and weight > 0}
            total = sum(filtered.values())
            if total <= 0:
                continue
            normalize = command.get("normalize", True)
            for name, weight in filtered.items():
                groups[name].add([vertex_index], weight / total if normalize else weight, "REPLACE")
        modifier = obj.modifiers.new("NODO Armature", "ARMATURE")
        modifier.object = armature
        obj.parent = armature
        return {"op": op, "object": obj.name, "armature": armature.name, "weighted_vertices": len(command["weights"])}
    if op == "audit_collection":
        return _audit(collection)
    if op == "render_review":
        return _render_review(context, collection, project_root, output_dir, command)
    if op == "export_glb":
        filename = command.get("filename", "character.glb")
        filepath = output_dir / filename
        for selected in context.selected_objects:
            selected.select_set(False)
        objects = list(collection.objects)
        for obj in objects:
            obj.select_set(True)
        if objects:
            context.view_layer.objects.active = next((obj for obj in objects if obj.type == "MESH"), objects[0])
        bpy.ops.export_scene.gltf(
            filepath=str(filepath), export_format="GLB", use_selection=True,
            export_animations=command.get("animations", True), export_materials="EXPORT",
            export_apply=True,
        )
        for obj in objects:
            obj.select_set(False)
        if not filepath.is_file():
            raise RuntimeError("Blender export operator returned without writing a GLB.")
        return {"op": op, "path": filepath.relative_to(project_root).as_posix(), "bytes": filepath.stat().st_size, "sha256": hashlib.sha256(filepath.read_bytes()).hexdigest()}
    raise RuntimeError("Unsupported operation: " + str(op))


def _audit(collection):
    import bpy
    import bmesh
    objects = [obj for obj in collection.objects if obj.type == "MESH"]
    total_vertices = total_faces = nonmanifold = boundary = degenerate = uv_layers = materials = 0
    component_sizes = []
    for obj in objects:
        mesh = obj.data
        total_vertices += len(mesh.vertices)
        total_faces += len(mesh.polygons)
        uv_layers += len(mesh.uv_layers)
        materials += len(mesh.materials)
        bm = bmesh.new()
        bm.from_mesh(mesh)
        nonmanifold += sum(1 for edge in bm.edges if not edge.is_manifold)
        boundary += sum(1 for edge in bm.edges if edge.is_boundary)
        degenerate += sum(1 for face in bm.faces if face.calc_area() <= 1e-12)
        # Connected-component count is measured over vertex adjacency.
        unseen = set(bm.verts)
        while unseen:
            seed = unseen.pop()
            stack, size = [seed], 1
            while stack:
                current = stack.pop()
                for edge in current.link_edges:
                    other = edge.other_vert(current)
                    if other in unseen:
                        unseen.remove(other); stack.append(other); size += 1
            component_sizes.append(size)
        bm.free()
    return {
        "op": "audit_collection", "collection": collection.name,
        "mesh_object_count": len(objects), "vertex_count": total_vertices,
        "polygon_count": total_faces, "boundary_edge_count": boundary,
        "nonmanifold_edge_count": nonmanifold, "degenerate_face_count": degenerate,
        "uv_layer_count": uv_layers, "material_slot_count": materials,
        "connected_mesh_components": len(component_sizes),
        "smallest_component_vertices": min(component_sizes) if component_sizes else 0,
        "mesh_objects": [obj.name for obj in objects],
        "topology_status": "passed" if boundary == 0 and nonmanifold == 0 and degenerate == 0 else "needs_attention",
        "artistic_quality_status": "not_assessed_by_topology_audit",
    }


def _render_review(context, collection, project_root, output_dir, command):
    import bpy
    from mathutils import Vector
    mesh_objects = [obj for obj in collection.objects if obj.type in {"MESH", "CURVE", "SURFACE", "FONT"}]
    if not mesh_objects:
        raise RuntimeError("Cannot render an empty asset collection.")
    corners = [obj.matrix_world @ Vector(corner) for obj in mesh_objects for corner in obj.bound_box]
    minimum = Vector((min(v.x for v in corners), min(v.y for v in corners), min(v.z for v in corners)))
    maximum = Vector((max(v.x for v in corners), max(v.y for v in corners), max(v.z for v in corners)))
    center = (minimum + maximum) * .5
    extent = max((maximum - minimum).length, .2)
    review_collection = _collection("NODO_REVIEW_" + collection.name.replace("NODO_", "")[:48])
    camera_data = bpy.data.cameras.new("NODO_ReviewCamera")
    camera = bpy.data.objects.new("NODO_ReviewCamera", camera_data)
    review_collection.objects.link(camera)
    camera_data.type = "ORTHO"
    camera_data.ortho_scale = extent * 1.55
    scene = context.scene
    previous_camera = scene.camera
    previous_engine = scene.render.engine
    previous_x, previous_y, previous_pct = scene.render.resolution_x, scene.render.resolution_y, scene.render.resolution_percentage
    previous_format = scene.render.image_settings.file_format
    previous_path = scene.render.filepath
    created_lights = []
    def area_light(name, position, power, size):
        data = bpy.data.lights.new(name, "AREA")
        data.energy = power
        data.shape = "DISK"
        data.size = size
        obj = bpy.data.objects.new(name, data)
        review_collection.objects.link(obj)
        obj.location = center + Vector(position) * extent
        obj.rotation_euler = (center - obj.location).to_track_quat("-Z", "Y").to_euler()
        created_lights.append(obj)
    area_light("NODO_Key", (2.4, -3.0, 3.0), 1250, extent * 1.7)
    area_light("NODO_Fill", (-2.8, -1.0, 1.4), 760, extent * 2.0)
    area_light("NODO_Rim", (.4, 2.8, 2.0), 1450, extent * 1.4)
    # Eevee is the predictable review renderer; cycles is intentionally not
    # forced, so the review remains responsive on machines without a GPU.
    available_engines = {item.identifier for item in scene.render.bl_rna.properties["engine"].enum_items}
    scene.render.engine = "BLENDER_EEVEE_NEXT" if "BLENDER_EEVEE_NEXT" in available_engines else ("BLENDER_EEVEE" if "BLENDER_EEVEE" in available_engines else previous_engine)
    review_engine_name = scene.render.engine
    eevee_settings = getattr(scene, "eevee", None)
    if eevee_settings is not None and hasattr(eevee_settings, "taa_render_samples"):
        eevee_settings.taa_render_samples = command.get("samples", 64)
    scene.render.resolution_x = command.get("resolution", 1024)
    scene.render.resolution_y = command.get("resolution", 1024)
    scene.render.resolution_percentage = 100
    scene.render.image_settings.file_format = "PNG"
    try:
        scene.view_settings.view_transform = "AgX"
    except Exception:
        pass
    scene.camera = camera
    views = {
        "front": Vector((0, -1, .15)),
        "side": Vector((1, 0, .08)),
        "back": Vector((0, 1, .12)),
        "top": Vector((0, -.05, 1)),
        "three_quarter": Vector((2.1, -2.6, 1.35)),
        "opposite_three_quarter": Vector((-2.1, -2.6, 1.35)),
    }
    outputs = []
    try:
        for view in command.get("views", ["front", "side", "back", "three_quarter"]):
            direction = views[view].normalized()
            camera.location = center + direction * extent * 2.8
            camera.rotation_euler = (center - camera.location).to_track_quat("-Z", "Y").to_euler()
            scene.render.filepath = str(output_dir / (view + ".png"))
            bpy.ops.render.render(write_still=True)
            path = Path(scene.render.filepath)
            outputs.append({"view": view, "path": path.relative_to(project_root).as_posix(), "bytes": path.stat().st_size if path.is_file() else 0})
    finally:
        scene.camera = previous_camera
        scene.render.engine = previous_engine
        scene.render.resolution_x, scene.render.resolution_y, scene.render.resolution_percentage = previous_x, previous_y, previous_pct
        scene.render.image_settings.file_format = previous_format
        scene.render.filepath = previous_path
        for obj in [camera, *created_lights]:
            bpy.data.objects.remove(obj, do_unlink=True)
        bpy.data.cameras.remove(camera_data)
        if review_collection.name in bpy.data.collections and len(review_collection.objects) == 0:
            bpy.data.collections.remove(review_collection)
    return {"op": "render_review", "views": outputs, "resolution": command.get("resolution", 1024), "renderer": review_engine_name, "rendered_with_blender": True}


def _execute_payload(context, payload):
    asset_name = payload.get("asset_name")
    if not isinstance(asset_name, str):
        raise RuntimeError("asset_name missing")
    project_root, output_dir = _safe_output(payload.get("project_root", ""), asset_name)
    collection = _collection("NODO_" + asset_name)
    results = []
    for index, command in enumerate(payload.get("commands", [])):
        try:
            results.append(_command(context, collection, project_root, output_dir, command))
        except Exception as exc:
            raise RuntimeError("Command %d (%s) failed: %s" % (index, command.get("op"), str(exc)[:700])) from exc
    audit = _audit(collection)
    outputs = []
    for item in results:
        if not isinstance(item, dict):
            continue
        if item.get("path"):
            outputs.append(item)
        for view in item.get("views", []) if isinstance(item.get("views"), list) else []:
            if isinstance(view, dict) and view.get("path"):
                outputs.append(view)
    return {"ok": True, "asset_name": asset_name, "collection": collection.name, "results": results,
            "audit": audit, "outputs": outputs,
            "note": "Blender executed allowlisted modeling operations. Topology audit does not certify artistic quality."}


def _timer_pump():
    import bpy
    processed = 0
    while processed < 4:
        try:
            payload, response = _STATE["queue"].get_nowait()
        except queue.Empty:
            break
        try:
            result = _execute_payload(bpy.context, payload)
            response["result"] = result
        except Exception as exc:
            response["result"] = {"ok": False, "error": str(exc)[:1200]}
        finally:
            response["event"].set()
            _STATE["queue"].task_done()
        processed += 1
    return .04 if _STATE["server"] is not None else None


_COMMAND_KEYS = {
    "reset_collection": {"op"},
    "create_material": {"op", "name", "base_color", "metallic", "roughness", "alpha", "subsurface", "coat", "emission_color", "emission_strength"},
    "load_pbr_textures": {"op", "material_name", "base_color_path", "normal_path", "roughness_path", "metallic_path", "displacement_path", "normal_strength", "displacement_strength"},
    "create_mesh": {"op", "name", "vertices", "faces", "material_names", "face_materials", "smooth"},
    "create_loft_mesh": {"op", "name", "rings", "radial_segments", "subdivisions", "cap_ends", "smooth", "material_name"},
    "create_curve": {"op", "name", "points", "bevel_depth", "resolution", "cyclic", "material_name"},
    "apply_modifier": {"op", "object_name", "modifier", "properties"},
    "shade_smooth": {"op", "object_name", "smooth"},
    "uv_unwrap": {"op", "object_name", "method", "margin"},
    "set_object_transform": {"op", "object_name", "location", "rotation_degrees", "scale"},
    "create_armature": {"op", "name", "bones"},
    "bind_weights": {"op", "object_name", "armature_name", "weights", "normalize"},
    "render_review": {"op", "views", "resolution", "samples"},
    "audit_collection": {"op"},
    "export_glb": {"op", "filename", "animations"},
}


def _finite_tree(value, *, depth=0):
    if depth > 10:
        raise ValueError("Nested command data is too deep.")
    if isinstance(value, bool) or value is None or isinstance(value, str):
        return
    if isinstance(value, (int, float)):
        if not math.isfinite(float(value)):
            raise ValueError("NaN and infinity are not allowed.")
        return
    if isinstance(value, list):
        for part in value:
            _finite_tree(part, depth=depth + 1)
        return
    if isinstance(value, dict):
        for part in value.values():
            _finite_tree(part, depth=depth + 1)
        return
    raise ValueError("Unsupported JSON value in command.")


def _validate_payload(payload):
    if not isinstance(payload, dict) or set(payload) != {"project_root", "asset_name", "commands"}:
        raise ValueError("Payload must contain project_root, asset_name and commands only.")
    if not isinstance(payload.get("project_root"), str) or len(payload["project_root"]) > 1024:
        raise ValueError("project_root is invalid.")
    asset_name = payload.get("asset_name")
    if not isinstance(asset_name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,47}", asset_name) or asset_name in {".", ".."}:
        raise ValueError("asset_name is invalid.")
    commands = payload.get("commands")
    if not isinstance(commands, list) or not 1 <= len(commands) <= MAX_COMMANDS:
        raise ValueError("commands must contain 1-128 operations.")
    vertices_total = faces_total = 0
    modifier_allowlist = {"SUBSURF", "BEVEL", "SOLIDIFY", "MIRROR", "WEIGHTED_NORMAL", "REMESH", "DECIMATE", "SMOOTH"}
    texture_fields = ("base_color_path", "normal_path", "roughness_path", "metallic_path", "displacement_path")
    for index, command in enumerate(commands):
        if not isinstance(command, dict) or command.get("op") not in _COMMAND_KEYS:
            raise ValueError("Command %d has an unsupported operation." % index)
        op = command["op"]
        if set(command) - _COMMAND_KEYS[op]:
            raise ValueError("Command %d contains unsupported properties." % index)
        _finite_tree(command)
        if op in {"create_mesh", "create_loft_mesh", "create_curve", "create_material", "create_armature"}:
            name = command.get("name")
            if not isinstance(name, str) or not 1 <= len(name.strip()) <= 80 or "\x00" in name:
                raise ValueError("Command %d has an invalid name." % index)
        if op == "create_mesh":
            verts, faces = command.get("vertices"), command.get("faces")
            if not isinstance(verts, list) or not 3 <= len(verts) <= MAX_VERTICES:
                raise ValueError("Mesh vertex count is outside limits.")
            if not isinstance(faces, list) or not 1 <= len(faces) <= MAX_FACES:
                raise ValueError("Mesh face count is outside limits.")
            for vertex in verts:
                if not isinstance(vertex, list) or len(vertex) != 3 or any(not isinstance(v, (int, float)) or isinstance(v, bool) or abs(v) > 10000 for v in vertex):
                    raise ValueError("Mesh vertices must be finite XYZ triples within bounds.")
            for face in faces:
                if not isinstance(face, list) or not 3 <= len(face) <= 16 or len(set(face)) != len(face) or any(isinstance(v, bool) or not isinstance(v, int) or not 0 <= v < len(verts) for v in face):
                    raise ValueError("Mesh faces must contain 3-16 unique valid indices.")
            vertices_total += len(verts); faces_total += len(faces)
        elif op == "create_loft_mesh":
            rings = command.get("rings")
            if not isinstance(rings, list) or not 3 <= len(rings) <= 48:
                raise ValueError("Loft rings must contain 3-48 cross-section controls.")
            checked_centers = []
            for ring in rings:
                if not isinstance(ring, dict) or set(ring) - {"center", "radius_a", "radius_b", "twist_degrees"}:
                    raise ValueError("Loft ring specification is invalid.")
                center = ring.get("center")
                if not isinstance(center, list) or len(center) != 3 or any(isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(float(v)) or abs(v) > 1000 for v in center):
                    raise ValueError("Loft ring center must be a finite XYZ point within bounds.")
                checked_centers.append(center)
                for radius_name in ("radius_a", "radius_b"):
                    radius = ring.get(radius_name)
                    if isinstance(radius, bool) or not isinstance(radius, (int, float)) or not math.isfinite(float(radius)) or not .002 <= radius <= 100:
                        raise ValueError("Loft cross-section radii must be within .002..100.")
                twist = ring.get("twist_degrees", 0)
                if isinstance(twist, bool) or not isinstance(twist, (int, float)) or not math.isfinite(float(twist)) or abs(twist) > 1800:
                    raise ValueError("Loft twist must be within -1800..1800 degrees.")
            if all(sum((checked_centers[i][axis] - checked_centers[0][axis])**2 for axis in range(3)) <= 1e-12 for i in range(1, len(checked_centers))):
                raise ValueError("Loft ring centers must define a non-zero path.")
            radial = command.get("radial_segments", 32)
            subdivisions = command.get("subdivisions", 4)
            if isinstance(radial, bool) or not isinstance(radial, int) or not 8 <= radial <= 96:
                raise ValueError("Loft radial_segments must be 8-96.")
            if isinstance(subdivisions, bool) or not isinstance(subdivisions, int) or not 1 <= subdivisions <= 8:
                raise ValueError("Loft subdivisions must be 1-8.")
            if not isinstance(command.get("cap_ends", True), bool) or not isinstance(command.get("smooth", True), bool):
                raise ValueError("Loft cap_ends and smooth must be booleans.")
            material_name = command.get("material_name")
            if material_name is not None and (not isinstance(material_name, str) or not 1 <= len(material_name.strip()) <= 80):
                raise ValueError("Loft material_name is invalid.")
            ring_count = (len(rings)-1)*subdivisions+1
            vertices_total += ring_count*radial + (2 if command.get("cap_ends", True) else 0)
            faces_total += (ring_count-1)*radial + (2*radial if command.get("cap_ends", True) else 0)
        elif op == "create_material":
            color = command.get("base_color", [.8, .8, .8, 1.0])
            if not isinstance(color, list) or len(color) not in {3, 4} or any(isinstance(v, bool) or not isinstance(v, (int, float)) or not 0 <= v <= 1 for v in color):
                raise ValueError("Material base_color must have 3/4 channels in 0..1.")
            for field in ("metallic", "roughness", "alpha", "subsurface", "coat"):
                if field in command and (isinstance(command[field], bool) or not isinstance(command[field], (int, float)) or not 0 <= command[field] <= 1):
                    raise ValueError("Material property %s is outside 0..1." % field)
            if "emission_strength" in command and (isinstance(command["emission_strength"], bool) or not isinstance(command["emission_strength"], (int, float)) or not 0 <= command["emission_strength"] <= 20):
                raise ValueError("emission_strength must be 0..20.")
        elif op == "load_pbr_textures":
            if not isinstance(command.get("material_name"), str) or not command["material_name"]:
                raise ValueError("load_pbr_textures requires material_name.")
            for field in texture_fields:
                value = command.get(field)
                if value is not None:
                    if not isinstance(value, str) or not 1 <= len(value) <= 240 or "\\" in value:
                        raise ValueError("PBR texture path is invalid.")
                    path = Path(value)
                    if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
                        raise ValueError("PBR texture path must stay inside the project.")
            if not any(command.get(field) for field in texture_fields):
                raise ValueError("At least one PBR texture path is required.")
        elif op == "create_curve":
            points = command.get("points")
            if not isinstance(points, list) or not 2 <= len(points) <= 4096 or any(not isinstance(p, list) or len(p) != 3 or any(isinstance(v, bool) or not isinstance(v, (int, float)) or abs(v) > 10000 for v in p) for p in points):
                raise ValueError("Curve points are invalid.")
            depth = command.get("bevel_depth", .01)
            if isinstance(depth, bool) or not isinstance(depth, (int, float)) or not .0001 <= depth <= 2:
                raise ValueError("Curve bevel depth is outside limits.")
        elif op == "apply_modifier":
            if command.get("modifier") not in modifier_allowlist or not isinstance(command.get("object_name"), str):
                raise ValueError("Modifier operation is invalid or not allowlisted.")
            modifier_keys = {
                "SUBSURF": {"levels", "render_levels", "subdivision_type"},
                "BEVEL": {"width", "segments", "limit_method", "angle_limit"},
                "SOLIDIFY": {"thickness", "offset", "use_even_offset"},
                "MIRROR": {"use_axis", "use_clip", "use_mirror_merge"},
                "WEIGHTED_NORMAL": {"keep_sharp", "weight", "thresh"},
                "REMESH": {"mode", "voxel_size", "octree_depth", "use_smooth_shade"},
                "DECIMATE": {"ratio", "use_collapse_triangulate"},
                "SMOOTH": {"factor", "iterations"},
            }[command["modifier"]]
            props = command.get("properties", {})
            if not isinstance(props, dict) or len(props) > 16 or set(props) - modifier_keys:
                raise ValueError("Modifier properties are not allowlisted.")
        elif op in {"shade_smooth", "uv_unwrap", "set_object_transform"}:
            if not isinstance(command.get("object_name"), str) or not command["object_name"]:
                raise ValueError("Object operation requires object_name.")
        elif op == "create_armature":
            bones = command.get("bones")
            if not isinstance(bones, list) or not 1 <= len(bones) <= 128:
                raise ValueError("Armatures require 1-128 bones.")
            names = set()
            for bone in bones:
                if not isinstance(bone, dict) or set(bone) - {"name", "head", "tail", "parent", "deform"}:
                    raise ValueError("Armature bone spec is invalid.")
                name = bone.get("name")
                if not isinstance(name, str) or not name.strip() or len(name) > 64 or name in names:
                    raise ValueError("Armature bone names must be unique and safe.")
                names.add(name)
                for vector_name in ("head", "tail"):
                    vector = bone.get(vector_name)
                    if not isinstance(vector, list) or len(vector) != 3 or any(isinstance(v, bool) or not isinstance(v, (int, float)) or abs(v) > 10000 for v in vector):
                        raise ValueError("Armature bone coordinates are invalid.")
            if any(bone.get("parent") is not None and bone.get("parent") not in names for bone in bones):
                raise ValueError("Armature bone parent must refer to a bone in the same rig.")
        elif op == "bind_weights":
            weights = command.get("weights")
            if not isinstance(command.get("object_name"), str) or not isinstance(command.get("armature_name"), str) or not isinstance(weights, list) or not 1 <= len(weights) <= MAX_VERTICES:
                raise ValueError("Weight maps exceed limits or object names are invalid.")
            for weight_map in weights:
                if not isinstance(weight_map, dict) or len(weight_map) > 8 or any(not isinstance(name, str) or len(name) > 64 or isinstance(weight, bool) or not isinstance(weight, (int, float)) or not 0 <= weight <= 1 for name, weight in weight_map.items()):
                    raise ValueError("Each vertex weight map must contain at most eight named weights in 0..1.")
        elif op == "render_review":
            views = command.get("views", ["front", "side", "back", "three_quarter"])
            if not isinstance(views, list) or not 1 <= len(views) <= 6 or any(v not in {"front", "side", "back", "top", "three_quarter", "opposite_three_quarter"} for v in views):
                raise ValueError("Review views are invalid.")
            resolution = command.get("resolution", 1024)
            samples = command.get("samples", 64)
            if isinstance(resolution, bool) or not isinstance(resolution, int) or not 256 <= resolution <= 2048:
                raise ValueError("Review resolution must be 256-2048.")
            if isinstance(samples, bool) or not isinstance(samples, int) or not 8 <= samples <= 256:
                raise ValueError("Review samples must be 8-256.")
        elif op == "export_glb":
            filename = command.get("filename", "character.glb")
            if not isinstance(filename, str) or not filename.lower().endswith(".glb") or Path(filename).name != filename or len(filename) > 96:
                raise ValueError("Export filename must be a simple .glb name.")
    if vertices_total > MAX_VERTICES or faces_total > MAX_FACES:
        raise ValueError("Combined mesh batch exceeds geometry limits.")


class _Handler(BaseHTTPRequestHandler):
    server_version = "NODOBlenderBridge/1.0"
    def log_message(self, _format, *args):
        return
    def _send(self, code, payload):
        raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)
    def _authorized(self):
        try:
            config = _load_config()
        except Exception:
            return False
        auth = self.headers.get("Authorization", "")
        expected = "Bearer " + config["token"]
        host = self.headers.get("Host", "").split(":", 1)[0].lower()
        return hmac.compare_digest(auth, expected) and host in {"127.0.0.1", "localhost"}
    def do_GET(self):
        if self.path != "/health":
            self._send(404, {"ok": False, "error": "not_found"}); return
        if not self._authorized():
            self._send(403, {"ok": False, "error": "forbidden"}); return
        import bpy
        self._send(200, {"ok": True, "bridge_version": BRIDGE_VERSION,
                         "blender_version": bpy.app.version_string,
                         "scene_objects": len(bpy.context.scene.objects),
                         "supported_operations": _SUPPORTED})
    def do_POST(self):
        if self.path != "/v1/execute":
            self._send(404, {"ok": False, "error": "not_found"}); return
        if not self._authorized():
            self._send(403, {"ok": False, "error": "forbidden"}); return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send(400, {"ok": False, "error": "invalid_content_length"}); return
        self.connection.settimeout(10)
        if length <= 0 or length > MAX_BODY:
            self._send(413, {"ok": False, "error": "body_limit"}); return
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"), parse_constant=lambda value: (_ for _ in ()).throw(ValueError("Non-finite JSON number: " + value)))
            _validate_payload(payload)
        except Exception as exc:
            self._send(400, {"ok": False, "error": str(exc)[:800]}); return
        response = {"event": threading.Event(), "result": None}
        try:
            _STATE["queue"].put_nowait((payload, response))
        except queue.Full:
            self._send(429, {"ok": False, "error": "blender_command_queue_full"}); return
        if not response["event"].wait(180):
            self._send(504, {"ok": False, "error": "blender_main_thread_timeout"}); return
        result = response["result"] or {"ok": False, "error": "empty_result"}
        self._send(200 if result.get("ok") else 422, result)
    def do_OPTIONS(self):
        self._send(405, {"ok": False, "error": "method_not_allowed"})


def _start_server():
    if _STATE["server"] is not None:
        return
    config = _load_config()
    server = ThreadingHTTPServer(("127.0.0.1", config["port"]), _Handler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, name="NODO-Blender-Bridge", daemon=True)
    thread.start()
    _STATE["server"], _STATE["thread"] = server, thread
    import bpy
    if not _STATE["timer_registered"]:
        bpy.app.timers.register(_timer_pump, first_interval=.05, persistent=True)
        _STATE["timer_registered"] = True


def _stop_server():
    server = _STATE.get("server")
    if server is not None:
        server.shutdown()
        server.server_close()
    thread = _STATE.get("thread")
    if thread is not None:
        thread.join(timeout=2)
    _STATE["server"], _STATE["thread"] = None, None


def register():
    import bpy
    try:
        _start_server()
        print("[NODO Edge] Blender modeling bridge listening on 127.0.0.1")
    except Exception as exc:
        print("[NODO Edge] Blender bridge not started:", str(exc))


def unregister():
    _stop_server()
    print("[NODO Edge] Blender modeling bridge stopped")
