from __future__ import annotations

import json
import re
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from .sensitive_fields import is_sensitive_field_name
from .sqlite_utils import connect_sqlite


NODE_TYPES = frozenset({
    "device", "connector", "capability", "tool", "agent", "workflow", "dataset", "location", "document", "custom",
    "project", "objective", "task", "external_record", "memory_entry", "flow_run", "related_project",
})
RELATIONS = frozenset({
    "depends_on", "exposes", "uses", "monitors", "located_at", "derived_from", "collaborates_with", "related_to",
    "contains_objective", "contains_memory", "contains_workflow", "contains_record", "contains_task",
    "has_task", "has_run", "provided_by", "references_record", "supports", "blocks", "delivers",
    "references_objective", "references_task", "references", "shares_component", "supersedes",
})
_NAME_RE = re.compile(r"^[^\x00-\x1f]{1,120}$")
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,95}$")
_MAX_ATTR_BYTES = 8192
_MAX_NODES = 20000
_MAX_EDGES = 50000


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: datetime | None = None) -> str:
    return (value or _now()).astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _json_safe(value: Any, depth: int = 0) -> None:
    if depth > 10:
        raise ValueError("Knowledge attributes exceed 10 nesting levels.")
    if isinstance(value, dict):
        if len(value) > 100:
            raise ValueError("Knowledge objects may contain at most 100 fields.")
        for key, child in value.items():
            if not isinstance(key, str) or len(key) > 80:
                raise ValueError("Knowledge object keys must be strings of at most 80 characters.")
            if is_sensitive_field_name(key):
                raise ValueError(f"Knowledge graph cannot store credential-like field '{key}'.")
            _json_safe(child, depth + 1)
    elif isinstance(value, list):
        if len(value) > 200:
            raise ValueError("Knowledge arrays may contain at most 200 items.")
        for child in value:
            _json_safe(child, depth + 1)


def _encode_attributes(value: Any) -> str:
    if not isinstance(value, dict):
        raise ValueError("attributes must be a JSON object.")
    _json_safe(value)
    try:
        encoded = json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
    except (TypeError, ValueError) as exc:
        raise ValueError("attributes must contain finite JSON-compatible values.") from exc
    if len(encoded.encode("utf-8")) > _MAX_ATTR_BYTES:
        raise ValueError(f"attributes exceed {_MAX_ATTR_BYTES} bytes.")
    return encoded


def _summarize_input_schema(schema: Any) -> dict[str, Any]:
    """Keep a shallow, bounded capability summary instead of storing nested MCP schemas."""
    if not isinstance(schema, dict):
        return {"type": "unknown", "property_count": 0, "properties": [], "required": []}
    raw_properties = schema.get("properties")
    properties: list[dict[str, Any]] = []
    if isinstance(raw_properties, dict):
        for name, definition in list(raw_properties.items())[:60]:
            if not isinstance(name, str) or not isinstance(definition, dict):
                continue
            item: dict[str, Any] = {"name": name[:80], "type": str(definition.get("type", "unknown"))[:24]}
            enum = definition.get("enum")
            if isinstance(enum, list):
                safe_enum = [value for value in enum[:8] if isinstance(value, (str, int, float, bool)) or value is None]
                if safe_enum:
                    item["enum"] = safe_enum
            if isinstance(definition.get("description"), str):
                item["description"] = definition["description"][:180]
            properties.append(item)
    required = schema.get("required")
    return {
        "type": str(schema.get("type", "object"))[:24],
        "property_count": len(raw_properties) if isinstance(raw_properties, dict) else 0,
        "properties": properties,
        "required": [item[:80] for item in required[:60] if isinstance(item, str)] if isinstance(required, list) else [],
        "additional_properties": schema.get("additionalProperties") if isinstance(schema.get("additionalProperties"), bool) else None,
    }


class KnowledgeGraphError(ValueError):
    pass


class KnowledgeGraphService:
    """SQLite property graph with explicit ownership, audience and bounded queries."""

    def __init__(self, database: Path) -> None:
        self.database = Path(database)
        self.database.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = connect_sqlite(self.database, timeout=10, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=10000")
        conn.execute("PRAGMA foreign_keys=ON")
        try:
            yield conn
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("""CREATE TABLE IF NOT EXISTS kg_nodes (
                node_id TEXT PRIMARY KEY, node_type TEXT NOT NULL, name TEXT NOT NULL,
                description TEXT NOT NULL, attributes_json TEXT NOT NULL,
                owner TEXT NOT NULL, audience_json TEXT NOT NULL DEFAULT '[]', visibility TEXT NOT NULL DEFAULT 'private',
                source TEXT NOT NULL DEFAULT 'user', source_ref TEXT, version INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL, updated_at TEXT NOT NULL, expires_at TEXT,
                UNIQUE(owner, node_type, source_ref)
            )""")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_kg_nodes_owner_updated ON kg_nodes(owner, updated_at DESC)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_kg_nodes_type_name ON kg_nodes(node_type, name)")
            conn.execute("""CREATE TABLE IF NOT EXISTS kg_edges (
                edge_id TEXT PRIMARY KEY, source_node_id TEXT NOT NULL REFERENCES kg_nodes(node_id) ON DELETE CASCADE,
                target_node_id TEXT NOT NULL REFERENCES kg_nodes(node_id) ON DELETE CASCADE,
                relation TEXT NOT NULL, owner TEXT NOT NULL, attributes_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL, UNIQUE(source_node_id,target_node_id,relation,owner)
            )""")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_kg_edges_source ON kg_edges(source_node_id, relation)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_kg_edges_target ON kg_edges(target_node_id, relation)")
            conn.execute("""CREATE TABLE IF NOT EXISTS kg_project_memberships(
                owner TEXT NOT NULL, project_id TEXT NOT NULL, node_id TEXT NOT NULL REFERENCES kg_nodes(node_id) ON DELETE CASCADE,
                node_type TEXT NOT NULL, source_ref TEXT NOT NULL, updated_at TEXT NOT NULL,
                PRIMARY KEY(owner,project_id,node_id), UNIQUE(owner,project_id,node_type,source_ref)
            )""")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_kg_project_membership_scope ON kg_project_memberships(owner,project_id,node_type)")
            conn.execute("""CREATE TABLE IF NOT EXISTS kg_project_edge_memberships(
                owner TEXT NOT NULL, project_id TEXT NOT NULL, edge_id TEXT NOT NULL REFERENCES kg_edges(edge_id) ON DELETE CASCADE,
                source_key TEXT NOT NULL, target_key TEXT NOT NULL, relation TEXT NOT NULL,
                PRIMARY KEY(owner,project_id,edge_id), UNIQUE(owner,project_id,source_key,target_key,relation)
            )""")
            conn.execute("""CREATE TABLE IF NOT EXISTS kg_project_sync_audit(
                sequence INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT NOT NULL UNIQUE,
                owner TEXT NOT NULL, project_id TEXT NOT NULL, summary_json TEXT NOT NULL,
                occurred_at TEXT NOT NULL, previous_sha256 TEXT NOT NULL, event_sha256 TEXT NOT NULL
            )""")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_kg_project_sync_audit_scope ON kg_project_sync_audit(owner,project_id,sequence DESC)")
            conn.execute("""CREATE TABLE IF NOT EXISTS kg_project_source_health(
                owner TEXT NOT NULL, project_id TEXT NOT NULL, source_kind TEXT NOT NULL,
                revision_sha256 TEXT NOT NULL, item_count INTEGER NOT NULL DEFAULT 0,
                last_checked_at TEXT NOT NULL, last_changed_at TEXT NOT NULL,
                stale_after_seconds INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'fresh',
                PRIMARY KEY(owner,project_id,source_kind)
            )""")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_kg_project_source_health_scope ON kg_project_source_health(owner,project_id,last_checked_at DESC)")

    @staticmethod
    def _node_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "node_id": row["node_id"], "node_type": row["node_type"], "name": row["name"],
            "description": row["description"], "attributes": json.loads(row["attributes_json"]),
            "owner": row["owner"], "audience": json.loads(row["audience_json"]),
            "visibility": row["visibility"], "source": row["source"], "source_ref": row["source_ref"],
            "version": row["version"], "created_at": row["created_at"], "updated_at": row["updated_at"],
            "expires_at": row["expires_at"],
        }

    @staticmethod
    def _edge_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {"edge_id": row["edge_id"], "source_node_id": row["source_node_id"], "target_node_id": row["target_node_id"],
                "relation": row["relation"], "owner": row["owner"], "attributes": json.loads(row["attributes_json"]), "created_at": row["created_at"]}

    @staticmethod
    def _can_view(row: sqlite3.Row, actor: str, is_admin: bool) -> bool:
        if is_admin or row["visibility"] == "system" or row["owner"] == actor:
            return True
        try:
            audience = json.loads(row["audience_json"])
        except (json.JSONDecodeError, TypeError):
            return False
        return actor in audience


    def get_node(self, node_id: str, actor: str, is_admin: bool = False) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM kg_nodes WHERE node_id=? AND (expires_at IS NULL OR expires_at>?)", (node_id, _iso())).fetchone()
        return self._node_dict(row) if row and self._can_view(row, actor, is_admin) else None

    def list_nodes(self, actor: str, is_admin: bool = False, node_type: str | None = None, query: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise KnowledgeGraphError("limit must be between 1 and 100.")
        if node_type is not None and node_type not in NODE_TYPES:
            raise KnowledgeGraphError("Unsupported node_type.")
        if query is not None and (not isinstance(query, str) or len(query) > 120):
            raise KnowledgeGraphError("query must contain at most 120 characters.")
        clauses = ["(expires_at IS NULL OR expires_at>?)"]
        params: list[Any] = [_iso()]
        if node_type:
            clauses.append("node_type=?"); params.append(node_type)
        if query:
            clauses.append("(name LIKE ? ESCAPE '\\' OR description LIKE ? ESCAPE '\\')")
            escaped = query.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            params.extend([f"%{escaped}%", f"%{escaped}%"])
        with self._connect() as conn:
            rows = conn.execute(f"SELECT * FROM kg_nodes WHERE {' AND '.join(clauses)} ORDER BY updated_at DESC LIMIT ?", (*params, min(1000, limit * 10))).fetchall()
        visible = [self._node_dict(row) for row in rows if self._can_view(row, actor, is_admin)]
        return visible[:limit]


    def share_node(self, node_id: str, actor: str, audience: list[str], is_admin: bool = False) -> dict[str, Any]:
        if not isinstance(audience, list) or len(audience) > 20 or any(not isinstance(x, str) or not x or len(x) > 120 or x in {actor,"*","local-admin"} for x in audience) or len(audience) != len(set(audience)):
            raise KnowledgeGraphError("Only up to 20 explicit recipient principals can be specified.")
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM kg_nodes WHERE node_id=?", (node_id,)).fetchone()
            if not row or (row["owner"] != actor and not is_admin) or row["visibility"] == "system":
                raise KeyError(node_id)
            conn.execute("UPDATE kg_nodes SET audience_json=?,version=version+1,updated_at=? WHERE node_id=?", (json.dumps(sorted(audience)),_iso(),node_id))
            updated = conn.execute("SELECT * FROM kg_nodes WHERE node_id=?", (node_id,)).fetchone()
        return self._node_dict(updated)



    @staticmethod
    def _path_exists(conn: sqlite3.Connection, start: str, goal: str, relation: str) -> bool:
        pending = [start]; visited = set()
        while pending and len(visited) <= 5000:
            current = pending.pop()
            if current == goal:
                return True
            if current in visited:
                continue
            visited.add(current)
            rows = conn.execute("SELECT target_node_id FROM kg_edges WHERE source_node_id=? AND relation=?",(current,relation)).fetchall()
            pending.extend(row["target_node_id"] for row in rows if row["target_node_id"] not in visited)
        if len(visited) > 5000:
            raise KnowledgeGraphError("Graph path search exceeded its safety bound.")
        return False


    def neighborhood(self, node_id: str, actor: str, is_admin: bool = False, depth: int = 1, limit: int = 50) -> dict[str, Any] | None:
        if isinstance(depth,bool) or not isinstance(depth,int) or not 1 <= depth <= 2:
            raise KnowledgeGraphError("depth must be 1 or 2.")
        if isinstance(limit,bool) or not isinstance(limit,int) or not 1 <= limit <= 50:
            raise KnowledgeGraphError("limit must be between 1 and 50.")
        root = self.get_node(node_id,actor,is_admin)
        if root is None:
            return None
        found = {node_id: root}; edges: dict[str,dict[str,Any]] = {}; frontier = {node_id}
        with self._connect() as conn:
            for _ in range(depth):
                next_frontier = set()
                for current in frontier:
                    rows = conn.execute("SELECT * FROM kg_edges WHERE source_node_id=? OR target_node_id=? ORDER BY created_at DESC LIMIT 500", (current,current)).fetchall()
                    for edge_row in rows:
                        if not (is_admin or edge_row["owner"] in {actor,"system:nodo"}):
                            continue
                        other = edge_row["target_node_id"] if edge_row["source_node_id"] == current else edge_row["source_node_id"]
                        if other in found:
                            edges[edge_row["edge_id"]] = self._edge_dict(edge_row); continue
                        nrow = conn.execute("SELECT * FROM kg_nodes WHERE node_id=? AND (expires_at IS NULL OR expires_at>?)", (other,_iso())).fetchone()
                        if nrow and self._can_view(nrow,actor,is_admin) and len(found) < limit:
                            found[other] = self._node_dict(nrow); next_frontier.add(other); edges[edge_row["edge_id"]] = self._edge_dict(edge_row)
                frontier = next_frontier
                if not frontier or len(found) >= limit:
                    break
        return {"root": root, "nodes": list(found.values()), "edges": list(edges.values()), "depth": depth, "truncated": len(frontier) > 0}

    def sync_system_inventory(self, devices: list[dict[str, Any]], connectors: list[dict[str, Any]], capabilities: list[dict[str, Any]], tools: list[dict[str, Any]]) -> dict[str, int]:
        """Idempotently publish sanitized NODO inventory as system-visible graph nodes."""
        items: list[tuple[str,str,str,dict[str,Any],str]] = []
        desired_edges: list[tuple[str,str,str]] = []
        for d in devices[:1000]:
            if isinstance(d,dict) and isinstance(d.get("id"),str):
                device_ref = f"device:{d['id']}"
                items.append(("device",str(d.get("name",d["id"])),"Dispositivo registrado en NODO.",{"kind":d.get("kind"),"status":d.get("status"),"simulated":bool(d.get("simulated",False))},device_ref))
                location = d.get("location")
                if isinstance(location,str) and location.strip():
                    location_ref = "location:" + __import__("hashlib").sha256(location.encode("utf-8")).hexdigest()[:16]
                    items.append(("location",location.strip()[:120],"Ubicación declarada en los metadatos locales del dispositivo.",{},location_ref))
                    desired_edges.append((device_ref,location_ref,"located_at"))
        for c in connectors[:200]:
            if isinstance(c,dict) and isinstance(c.get("id"),str):
                connector_ref = f"connector:{c['id']}"
                items.append(("connector",str(c.get("name",c["id"])),str(c.get("description","Conector NODO."))[:500],{"status":c.get("status"),"protocol":c.get("protocol")},connector_ref))
                if isinstance(c.get("capabilities"),list):
                    desired_edges.extend((connector_ref, f"capability:{cap_id}", "exposes") for cap_id in c["capabilities"] if isinstance(cap_id,str))
        for cap in capabilities[:200]:
            if isinstance(cap,dict) and isinstance(cap.get("id"),str):
                capability_ref = f"capability:{cap['id']}"
                items.append(("capability",cap["id"],str(cap.get("description",""))[:500],{"effect":cap.get("effect"),"version":cap.get("version"),"tools":cap.get("tools",[])[:30]},capability_ref))
                if isinstance(cap.get("tools"),list):
                    desired_edges.extend((capability_ref, f"tool:{tool_name}", "exposes") for tool_name in cap["tools"] if isinstance(tool_name,str))
        for tool in tools[:100]:
            if isinstance(tool,dict) and isinstance(tool.get("name"),str):
                items.append(("tool",tool["name"],str(tool.get("description",""))[:500],{"input_schema_summary":_summarize_input_schema(tool.get("inputSchema",{}))},f"tool:{tool['name']}"))
        created = updated = 0
        now = _iso()
        with self._connect() as conn:
            for node_type,name,description,attributes,source_ref in items:
                encoded = _encode_attributes(attributes)
                existing = conn.execute("SELECT node_id FROM kg_nodes WHERE owner='system:nodo' AND node_type=? AND source_ref=?",(node_type,source_ref)).fetchone()
                if existing:
                    current = conn.execute("SELECT name,description,attributes_json FROM kg_nodes WHERE node_id=?", (existing["node_id"],)).fetchone()
                    if (current["name"], current["description"], current["attributes_json"]) != (name[:120], description[:1000], encoded):
                        conn.execute("UPDATE kg_nodes SET name=?,description=?,attributes_json=?,version=version+1,updated_at=? WHERE node_id=?",(name[:120],description[:1000],encoded,now,existing["node_id"]))
                        updated += 1
                else:
                    if conn.execute("SELECT COUNT(*) AS n FROM kg_nodes").fetchone()["n"] >= _MAX_NODES:
                        break
                    conn.execute("INSERT INTO kg_nodes(node_id,node_type,name,description,attributes_json,owner,audience_json,visibility,source,source_ref,version,created_at,updated_at,expires_at) VALUES(?,?,?,?,?,'system:nodo','[]','system','nodo-core',?,1,?,?,NULL)",("kg_sys_"+uuid.uuid4().hex[:16],node_type,name[:120],description[:1000],encoded,source_ref,now,now))
                    created += 1
            for source_ref, target_ref, relation in desired_edges:
                source = conn.execute("SELECT node_id FROM kg_nodes WHERE owner='system:nodo' AND source_ref=?", (source_ref,)).fetchone()
                target = conn.execute("SELECT node_id FROM kg_nodes WHERE owner='system:nodo' AND source_ref=?", (target_ref,)).fetchone()
                if source and target:
                    conn.execute("INSERT OR IGNORE INTO kg_edges(edge_id,source_node_id,target_node_id,relation,owner,attributes_json,created_at) VALUES(?,?,?,?,'system:nodo','{}',?)", ("edge_sys_"+uuid.uuid4().hex[:16],source["node_id"],target["node_id"],relation,now))
        return {"created":created,"updated":updated,"total_synced":len(items),"relationships_considered":len(desired_edges)}

    def replace_project_subgraph(self, owner: str, project_id: str, nodes: list[dict[str, Any]],
                                 edges: list[dict[str, Any]], snapshot_sha256: str) -> dict[str, Any]:
        """Atomically replace one owner's bounded project projection and append a hash-chained sync record.

        This projection stores metadata only. Callers must never put provider payloads, prompts,
        credentials, external IDs, or Flow outputs into node attributes.
        """
        if not isinstance(owner, str) or not owner.strip() or len(owner) > 120:
            raise KnowledgeGraphError("owner is invalid.")
        if not isinstance(project_id, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}", project_id):
            raise KnowledgeGraphError("project_id is invalid.")
        if not isinstance(nodes, list) or len(nodes) > 500:
            raise KnowledgeGraphError("project graph nodes must be a list of at most 500 items.")
        if not isinstance(edges, list) or len(edges) > 1000:
            raise KnowledgeGraphError("project graph edges must be a list of at most 1000 items.")
        if not isinstance(snapshot_sha256, str) or not re.fullmatch(r"[a-f0-9]{64}", snapshot_sha256):
            raise KnowledgeGraphError("snapshot_sha256 is invalid.")

        prepared_nodes: dict[str, tuple[str, str, str, str]] = {}
        for item in nodes:
            if not isinstance(item, dict):
                raise KnowledgeGraphError("project graph node must be an object.")
            node_type = item.get("node_type")
            source_ref = item.get("source_ref")
            name = item.get("name")
            description = item.get("description", "")
            attributes = item.get("attributes", {})
            if node_type not in NODE_TYPES or not isinstance(source_ref, str) or not _ID_RE.fullmatch(source_ref):
                raise KnowledgeGraphError("project graph node type or source_ref is invalid.")
            if not isinstance(name, str) or not _NAME_RE.fullmatch(name.strip()):
                raise KnowledgeGraphError("project graph node name is invalid.")
            if not isinstance(description, str) or len(description) > 1000:
                raise KnowledgeGraphError("project graph node description is invalid.")
            try:
                encoded = _encode_attributes(attributes)
            except ValueError as exc:
                raise KnowledgeGraphError(str(exc)) from exc
            key = f"{node_type}|{source_ref}"
            if key in prepared_nodes:
                raise KnowledgeGraphError("project graph contains duplicate nodes.")
            prepared_nodes[key] = (node_type, source_ref, name.strip(), json.dumps({"description": description, "attributes": json.loads(encoded)}, ensure_ascii=False, sort_keys=True, separators=(",", ":")))

        prepared_edges: dict[tuple[str, str, str], str] = {}
        for item in edges:
            if not isinstance(item, dict):
                raise KnowledgeGraphError("project graph edge must be an object.")
            source_key, target_key, relation = item.get("source_key"), item.get("target_key"), item.get("relation")
            if not isinstance(source_key, str) or source_key not in prepared_nodes or not isinstance(target_key, str) or target_key not in prepared_nodes:
                raise KnowledgeGraphError("project graph edge references an unknown node.")
            if source_key == target_key or relation not in RELATIONS:
                raise KnowledgeGraphError("project graph edge relation is invalid.")
            try:
                attrs = _encode_attributes(item.get("attributes", {}))
            except ValueError as exc:
                raise KnowledgeGraphError(str(exc)) from exc
            key = (source_key, target_key, relation)
            if key in prepared_edges:
                continue
            prepared_edges[key] = attrs

        now = _iso()
        node_ids: dict[str, str] = {}
        created_nodes = updated_nodes = created_edges = 0
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            old_members = conn.execute("SELECT node_id FROM kg_project_memberships WHERE owner=? AND project_id=?", (owner, project_id)).fetchall()
            old_node_ids = {str(row["node_id"]) for row in old_members}
            for key, (node_type, source_ref, name, packed) in prepared_nodes.items():
                unpacked = json.loads(packed)
                desc = unpacked["description"]
                attrs_json = json.dumps(unpacked["attributes"], ensure_ascii=False, sort_keys=True, separators=(",", ":"))
                row = conn.execute("SELECT * FROM kg_nodes WHERE owner=? AND node_type=? AND source_ref=?", (owner, node_type, source_ref)).fetchone()
                if row:
                    node_id = str(row["node_id"])
                    if (row["name"], row["description"], row["attributes_json"], row["source"]) != (name[:120], desc, attrs_json, "project-operational"):
                        conn.execute("UPDATE kg_nodes SET name=?,description=?,attributes_json=?,source='project-operational',version=version+1,updated_at=? WHERE node_id=?",
                                     (name[:120], desc, attrs_json, now, node_id))
                        updated_nodes += 1
                else:
                    if int(conn.execute("SELECT COUNT(*) FROM kg_nodes").fetchone()[0]) >= _MAX_NODES:
                        raise KnowledgeGraphError("Knowledge graph node limit reached.")
                    node_id = "kg_" + uuid.uuid4().hex[:20]
                    conn.execute("INSERT INTO kg_nodes(node_id,node_type,name,description,attributes_json,owner,audience_json,visibility,source,source_ref,version,created_at,updated_at,expires_at) VALUES(?,?,?,?,?,?, '[]','private','project-operational',?,1,?,?,NULL)",
                                 (node_id, node_type, name[:120], desc, attrs_json, owner, source_ref, now, now))
                    created_nodes += 1
                node_ids[key] = node_id
                conn.execute("INSERT INTO kg_project_memberships(owner,project_id,node_id,node_type,source_ref,updated_at) VALUES(?,?,?,?,?,?) ON CONFLICT(owner,project_id,node_id) DO UPDATE SET updated_at=excluded.updated_at",
                             (owner, project_id, node_id, node_type, source_ref, now))

            desired_edge_ids: set[str] = set()
            for (source_key, target_key, relation), attrs_json in prepared_edges.items():
                source_id, target_id = node_ids[source_key], node_ids[target_key]
                if relation in {"depends_on", "derived_from"} and self._path_exists(conn, target_id, source_id, relation):
                    raise KnowledgeGraphError(f"Adding this {relation} edge would create a cycle.")
                existing = conn.execute("SELECT edge_id,attributes_json FROM kg_edges WHERE source_node_id=? AND target_node_id=? AND relation=? AND owner=?",
                                        (source_id, target_id, relation, owner)).fetchone()
                if existing:
                    edge_id = str(existing["edge_id"])
                    if existing["attributes_json"] != attrs_json:
                        conn.execute("UPDATE kg_edges SET attributes_json=? WHERE edge_id=?", (attrs_json, edge_id))
                else:
                    if int(conn.execute("SELECT COUNT(*) FROM kg_edges").fetchone()[0]) >= _MAX_EDGES:
                        raise KnowledgeGraphError("Knowledge graph edge limit reached.")
                    edge_id = "edge_" + uuid.uuid4().hex[:20]
                    conn.execute("INSERT INTO kg_edges(edge_id,source_node_id,target_node_id,relation,owner,attributes_json,created_at) VALUES(?,?,?,?,?,?,?)",
                                 (edge_id, source_id, target_id, relation, owner, attrs_json, now))
                    created_edges += 1
                desired_edge_ids.add(edge_id)
                conn.execute("INSERT INTO kg_project_edge_memberships(owner,project_id,edge_id,source_key,target_key,relation) VALUES(?,?,?,?,?,?) ON CONFLICT(owner,project_id,edge_id) DO UPDATE SET source_key=excluded.source_key,target_key=excluded.target_key,relation=excluded.relation",
                             (owner, project_id, edge_id, source_key, target_key, relation))

            old_edges = conn.execute("SELECT edge_id FROM kg_project_edge_memberships WHERE owner=? AND project_id=?", (owner, project_id)).fetchall()
            stale_edges = [str(row["edge_id"]) for row in old_edges if str(row["edge_id"]) not in desired_edge_ids]
            for edge_id in stale_edges:
                conn.execute("DELETE FROM kg_project_edge_memberships WHERE owner=? AND project_id=? AND edge_id=?", (owner, project_id, edge_id))
                conn.execute("DELETE FROM kg_edges WHERE edge_id=? AND owner=?", (edge_id, owner))
            desired_node_ids = set(node_ids.values())
            stale_nodes = old_node_ids - desired_node_ids
            for node_id in stale_nodes:
                conn.execute("DELETE FROM kg_project_memberships WHERE owner=? AND project_id=? AND node_id=?", (owner, project_id, node_id))
                conn.execute("DELETE FROM kg_nodes WHERE node_id=? AND owner=? AND source='project-operational'", (node_id, owner))

            summary = {
                "snapshot_sha256": snapshot_sha256, "nodes": len(prepared_nodes), "edges": len(prepared_edges),
                "created_nodes": created_nodes, "updated_nodes": updated_nodes, "created_edges": created_edges,
                "removed_nodes": len(stale_nodes), "removed_edges": len(stale_edges),
                "source_kinds": sorted({str(json.loads(v[3])["attributes"].get("provenance", {}).get("source_kind", "unknown")) for v in prepared_nodes.values()}),
            }
            summary_json = json.dumps(summary, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
            previous_row = conn.execute("SELECT event_sha256 FROM kg_project_sync_audit WHERE owner=? AND project_id=? ORDER BY sequence DESC LIMIT 1",
                                        (owner, project_id)).fetchone()
            previous = str(previous_row["event_sha256"]) if previous_row else "0" * 64
            event_id = "kgs_" + uuid.uuid4().hex[:24]
            event_hash = __import__("hashlib").sha256("\0".join((event_id, owner, project_id, summary_json, now, previous)).encode("utf-8")).hexdigest()
            conn.execute("INSERT INTO kg_project_sync_audit(event_id,owner,project_id,summary_json,occurred_at,previous_sha256,event_sha256) VALUES(?,?,?,?,?,?,?)",
                         (event_id, owner, project_id, summary_json, now, previous, event_hash))
            conn.commit()
        return {"schema": "nodo.project-knowledge-graph.sync.v1", "project_id": project_id,
                "event_id": event_id, "summary": summary, "event_sha256": event_hash,
                "provider_requests_sent": 0, "payloads_copied": False}

    def project_sync_state(self, owner: str, project_id: str) -> dict[str, Any]:
        """Return the last committed snapshot hash without exposing graph contents."""
        if not isinstance(owner, str) or not owner.strip() or len(owner) > 120:
            raise KnowledgeGraphError("owner is invalid.")
        if not isinstance(project_id, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}", project_id):
            raise KnowledgeGraphError("project_id is invalid.")
        with self._connect() as conn:
            row = conn.execute(
                "SELECT event_id,summary_json,occurred_at,event_sha256 FROM kg_project_sync_audit WHERE owner=? AND project_id=? ORDER BY sequence DESC LIMIT 1",
                (owner, project_id),
            ).fetchone()
        if row is None:
            return {"exists": False, "snapshot_sha256": None, "occurred_at": None}
        summary = json.loads(row["summary_json"])
        return {"exists": True, "snapshot_sha256": summary.get("snapshot_sha256"),
                "event_id": row["event_id"], "occurred_at": row["occurred_at"],
                "event_sha256": row["event_sha256"]}

    def record_project_source_health(self, owner: str, project_id: str,
                                     sources: dict[str, dict[str, Any]]) -> dict[str, Any]:
        """Persist bounded source fingerprints and freshness windows for one project."""
        if not isinstance(owner, str) or not owner.strip() or len(owner) > 120:
            raise KnowledgeGraphError("owner is invalid.")
        if not isinstance(project_id, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}", project_id):
            raise KnowledgeGraphError("project_id is invalid.")
        if not isinstance(sources, dict) or len(sources) > 32:
            raise KnowledgeGraphError("sources must be a bounded object.")
        prepared: list[tuple[str, str, int, int]] = []
        for kind, item in sources.items():
            if not isinstance(kind, str) or not re.fullmatch(r"[a-z][a-z0-9_]{0,47}", kind) or not isinstance(item, dict):
                raise KnowledgeGraphError("source health entry is invalid.")
            digest = item.get("revision_sha256")
            count = item.get("item_count")
            stale_after = item.get("stale_after_seconds")
            if not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest):
                raise KnowledgeGraphError("source revision hash is invalid.")
            if type(count) is not int or not 0 <= count <= 2000:
                raise KnowledgeGraphError("source item_count is invalid.")
            if type(stale_after) is not int or not 60 <= stale_after <= 31_536_000:
                raise KnowledgeGraphError("source stale_after_seconds is invalid.")
            prepared.append((kind, digest, count, stale_after))
        now = _iso()
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            for kind, digest, count, stale_after in prepared:
                row = conn.execute(
                    "SELECT revision_sha256,last_changed_at FROM kg_project_source_health WHERE owner=? AND project_id=? AND source_kind=?",
                    (owner, project_id, kind),
                ).fetchone()
                last_changed = now if row is None or row["revision_sha256"] != digest else str(row["last_changed_at"])
                conn.execute(
                    "INSERT INTO kg_project_source_health(owner,project_id,source_kind,revision_sha256,item_count,last_checked_at,last_changed_at,stale_after_seconds,status) "
                    "VALUES(?,?,?,?,?,?,?,?,'fresh') ON CONFLICT(owner,project_id,source_kind) DO UPDATE SET "
                    "revision_sha256=excluded.revision_sha256,item_count=excluded.item_count,last_checked_at=excluded.last_checked_at,"
                    "last_changed_at=excluded.last_changed_at,stale_after_seconds=excluded.stale_after_seconds,status='fresh'",
                    (owner, project_id, kind, digest, count, now, last_changed, stale_after),
                )
            conn.commit()
        return self.project_source_health(owner, project_id)

    def project_source_health(self, owner: str, project_id: str) -> dict[str, Any]:
        if not isinstance(owner, str) or not owner.strip() or len(owner) > 120:
            raise KnowledgeGraphError("owner is invalid.")
        if not isinstance(project_id, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}", project_id):
            raise KnowledgeGraphError("project_id is invalid.")
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT source_kind,item_count,last_checked_at,last_changed_at,stale_after_seconds,revision_sha256 FROM kg_project_source_health WHERE owner=? AND project_id=? ORDER BY source_kind",
                (owner, project_id),
            ).fetchall()
        now = _now()
        sources: list[dict[str, Any]] = []
        for row in rows:
            checked = str(row["last_checked_at"])
            try:
                checked_dt = datetime.fromisoformat(checked.replace("Z", "+00:00"))
                age = max(0, int((now - checked_dt).total_seconds()))
            except ValueError:
                age = int(row["stale_after_seconds"]) + 1
            threshold = int(row["stale_after_seconds"])
            status = "fresh" if age <= threshold else "stale"
            sources.append({"source_kind": row["source_kind"], "item_count": int(row["item_count"]),
                            "last_checked_at": checked, "last_changed_at": row["last_changed_at"],
                            "age_seconds": age, "stale_after_seconds": threshold, "status": status,
                            "revision_sha256": row["revision_sha256"]})
        stale_count = sum(1 for item in sources if item["status"] == "stale")
        overall = "unknown" if not sources else ("stale" if stale_count else "fresh")
        return {"schema": "nodo.project-knowledge-graph.health.v1", "project_id": project_id,
                "status": overall, "source_count": len(sources), "stale_source_count": stale_count,
                "sources": sources, "provider_requests_sent": 0}

    def get_project_subgraph(self, owner: str, project_id: str, *, limit: int = 100, depth: int = 2) -> dict[str, Any]:
        if not isinstance(owner, str) or not owner.strip() or len(owner) > 120:
            raise KnowledgeGraphError("owner is invalid.")
        if not isinstance(project_id, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}", project_id):
            raise KnowledgeGraphError("project_id is invalid.")
        if type(limit) is not int or not 1 <= limit <= 200:
            raise KnowledgeGraphError("limit must be from 1 to 200.")
        if type(depth) is not int or not 1 <= depth <= 2:
            raise KnowledgeGraphError("depth must be 1 or 2.")
        with self._connect() as conn:
            rows = conn.execute("SELECT n.* FROM kg_project_memberships m JOIN kg_nodes n ON n.node_id=m.node_id WHERE m.owner=? AND m.project_id=? ORDER BY n.node_type,n.updated_at DESC LIMIT 500",
                                (owner, project_id)).fetchall()
            edge_rows = conn.execute("SELECT e.* FROM kg_project_edge_memberships m JOIN kg_edges e ON e.edge_id=m.edge_id WHERE m.owner=? AND m.project_id=? ORDER BY e.created_at DESC LIMIT 1000",
                                     (owner, project_id)).fetchall()
            audit = conn.execute("SELECT event_id,summary_json,occurred_at,event_sha256 FROM kg_project_sync_audit WHERE owner=? AND project_id=? ORDER BY sequence DESC LIMIT 1",
                                 (owner, project_id)).fetchone()
        all_nodes = {str(row["node_id"]): row for row in rows}
        all_edges = [row for row in edge_rows if row["source_node_id"] in all_nodes and row["target_node_id"] in all_nodes]
        root_row = next((row for row in rows if row["node_type"] == "project"), None)
        selected_ids: set[str] = set()
        frontier: set[str] = set()
        if root_row is not None:
            root_id = str(root_row["node_id"])
            selected_ids.add(root_id)
            frontier.add(root_id)
            for _ in range(depth):
                next_frontier: set[str] = set()
                for edge in all_edges:
                    source_id, target_id = str(edge["source_node_id"]), str(edge["target_node_id"])
                    if source_id in frontier and target_id not in selected_ids:
                        next_frontier.add(target_id)
                    if target_id in frontier and source_id not in selected_ids:
                        next_frontier.add(source_id)
                next_frontier -= selected_ids
                # Stable order keeps response snapshots deterministic.
                room = max(0, limit - len(selected_ids))
                added = set(sorted(next_frontier)[:room])
                selected_ids.update(added)
                frontier = added
                if not frontier or len(selected_ids) >= limit:
                    break
        selected_nodes = [self._node_dict(all_nodes[node_id]) for node_id in sorted(selected_ids)]
        edges = [self._edge_dict(row) for row in all_edges
                 if row["source_node_id"] in selected_ids and row["target_node_id"] in selected_ids]
        source_health = self.project_source_health(owner, project_id)
        return {"schema": "nodo.project-knowledge-graph.v1", "project_id": project_id,
                "nodes": selected_nodes, "edges": edges,
                "node_count": len(selected_nodes), "edge_count": len(edges), "depth": depth,
                "truncated": len(selected_ids) < len(all_nodes),
                "latest_sync": ({"event_id": audit["event_id"], "summary": json.loads(audit["summary_json"]),
                "occurred_at": audit["occurred_at"], "event_sha256": audit["event_sha256"]} if audit else None),
                "source_health": source_health, "graph_freshness": source_health["status"],
                "provider_requests_sent": 0, "payloads_included": False}

    def project_provenance(self, owner: str, project_id: str, *, limit: int = 50) -> dict[str, Any]:
        if not isinstance(owner, str) or not owner.strip() or len(owner) > 120:
            raise KnowledgeGraphError("owner is invalid.")
        if not isinstance(project_id, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}", project_id):
            raise KnowledgeGraphError("project_id is invalid.")
        if type(limit) is not int or not 1 <= limit <= 100:
            raise KnowledgeGraphError("limit must be from 1 to 100.")
        with self._connect() as conn:
            rows = conn.execute("SELECT event_id,summary_json,occurred_at,previous_sha256,event_sha256 FROM kg_project_sync_audit WHERE owner=? AND project_id=? ORDER BY sequence ASC",
                                (owner, project_id)).fetchall()
        previous = "0" * 64
        valid = True
        for row in rows:
            digest = __import__("hashlib").sha256("\0".join((row["event_id"], owner, project_id, row["summary_json"], row["occurred_at"], previous)).encode("utf-8")).hexdigest()
            if row["previous_sha256"] != previous or row["event_sha256"] != digest:
                valid = False
                break
            previous = row["event_sha256"]
        selected = rows[-limit:]
        return {"schema": "nodo.project-knowledge-graph.provenance.v1", "project_id": project_id,
                "integrity": "valid" if valid else "invalid", "verified_events": len(rows) if valid else None,
                "events": [{"event_id": row["event_id"], "summary": json.loads(row["summary_json"]),
                            "occurred_at": row["occurred_at"], "previous_sha256": row["previous_sha256"],
                            "event_sha256": row["event_sha256"]} for row in reversed(selected)],
                "limit": limit, "tamper_evident_not_tamper_proof": True}

    def stats(self, actor: str, is_admin: bool = False) -> dict[str, int]:
        nodes = self.list_nodes(actor,is_admin,limit=100)
        with self._connect() as conn:
            edge_rows = conn.execute("SELECT owner FROM kg_edges").fetchall()
        edges = sum(1 for row in edge_rows if is_admin or row["owner"] in {actor,"system:nodo"})
        return {"visible_nodes_sample":len(nodes),"visible_edges":edges,"node_limit":_MAX_NODES,"edge_limit":_MAX_EDGES}
