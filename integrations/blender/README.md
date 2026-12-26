# NODO Edge Blender Bridge add-on

1. Install this `nodo_edge_bridge.py` file in Blender 3.6+ via Preferences → Add-ons → Install from Disk.
2. Enable **NODO Edge Local Modeling Bridge**.
3. Keep Blender running under the same OS account as NODO Edge.
4. In NODO, call `dev_blender_bridge_configure` followed by `dev_blender_bridge_status`.

The server listens only on `127.0.0.1` and requires a private bearer token from the NODO config. The agent sends allowlisted JSON operations only; this add-on does not evaluate Python, run shell commands, or load scripts. Project outputs are confined to the configured workspace.

For high-detail work, use custom `create_mesh` topology and `create_loft_mesh` continuous spline sections, then author features, PBR maps, UVs and weights. The built-in SDF archetype generator remains a blockout tool. A valid loft or GLB is not proof of professional character quality: inspect multiple renders and iterate.

See `docs/BLENDER_AI_CHARACTER_PIPELINE_v2.0.0.md` for the complete workflow and limitations.
