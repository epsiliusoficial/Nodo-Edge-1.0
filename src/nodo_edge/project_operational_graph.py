"""Build a bounded, provenance-aware project graph from explicitly authorized stores.

The graph is a metadata projection. It never copies provider payloads, memory bodies,
Flow inputs/outputs, credentials, or prompts; external content remains untrusted.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from .knowledge_graph import KnowledgeGraphError, KnowledgeGraphService
from .objective_orchestrator import ObjectiveOrchestratorError, ObjectiveOrchestratorService
from .project_memory import ProjectMemoryError, ProjectMemoryService
from .project_relations import ProjectRelationError, ProjectRelationService

_PROJECT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")
_OBJECTIVE = re.compile(r"^obj_[a-f0-9]{24}$")
_TASK = re.compile(r"^task_[a-f0-9]{16}$")
_SECRET = re.compile(r"(?i)(?:api[_-]?key|access[_-]?token|refresh[_-]?token|password|passwd|secret|authorization|bearer)\s*[:=]\s*\S+|\bBearer\s+[A-Za-z0-9._~+/=-]{16,}")


class ProjectOperationalGraphError(ValueError):
    """Invalid graph request or an unavailable/unauthorized source."""


class ProjectOperationalGraphService:
    MAX_RELATIONS = 100
    MAX_MEMORIES = 200
    MAX_FLOWS = 50
    MAX_RUNS = 100

    def __init__(self, graph: KnowledgeGraphService, relations: ProjectRelationService,
                 memory: ProjectMemoryService, objectives: ObjectiveOrchestratorService) -> None:
        self.graph = graph
        self.relations = relations
        self.memory = memory
        self.objectives = objectives


    @staticmethod
    def _validate(owner: Any, project_id: Any) -> tuple[str, str]:
        if not isinstance(owner, str) or not owner.strip() or len(owner) > 120 or any(ord(ch) < 32 for ch in owner):
            raise ProjectOperationalGraphError("Authenticated owner is invalid.")
        if not isinstance(project_id, str) or not _PROJECT.fullmatch(project_id):
            raise ProjectOperationalGraphError("project_id is invalid.")
        return owner.strip(), project_id

    @staticmethod
    def _label(value: Any, fallback: str, limit: int = 120) -> str:
        text = str(value or fallback).strip()
        if not text or _SECRET.search(text):
            text = fallback
        text = " ".join(text.split())
        return text[:limit]

    @staticmethod
    def _add_node(nodes: dict[str, dict[str, Any]], node_type: str, source_ref: str,
                  name: str, description: str, attributes: dict[str, Any]) -> str:
        key = f"{node_type}|{source_ref}"
        nodes[key] = {"node_type": node_type, "source_ref": source_ref,
                      "name": name[:120], "description": description[:1000], "attributes": attributes}
        return key

    @staticmethod
    def _add_edge(edges: dict[tuple[str, str, str], dict[str, Any]], source_key: str,
                  target_key: str, relation: str, attributes: dict[str, Any] | None = None) -> None:
        edges[(source_key, target_key, relation)] = {
            "source_key": source_key, "target_key": target_key,
            "relation": relation, "attributes": attributes or {},
        }

    def rebuild(self, *, owner: Any, project_id: Any, actor: Any = None,
                relation_limit: int = 100, memory_limit: int = 200,
                flow_limit: int = 50, runs_per_flow: int = 10) -> dict[str, Any]:
        principal, project = self._validate(owner, project_id)
        actor_name = self._label(actor or principal, principal, 120)
        for value, low, high, field in ((relation_limit, 1, self.MAX_RELATIONS, "relation_limit"),
                                        (memory_limit, 1, self.MAX_MEMORIES, "memory_limit"),
                                        (flow_limit, 1, self.MAX_FLOWS, "flow_limit"),
                                        (runs_per_flow, 1, 20, "runs_per_flow")):
            if type(value) is not int or not low <= value <= high:
                raise ProjectOperationalGraphError(f"{field} must be between {low} and {high}.")

        project_hash = hashlib.sha256(project.encode("utf-8")).hexdigest()[:12]
        nodes: dict[str, dict[str, Any]] = {}
        edges: dict[tuple[str, str, str], dict[str, Any]] = {}
        source_counts = {"project_memory": 0, "project_links": 0, "integration_relations": 0, "objectives": 0, "tasks": 0}
        project_key = self._add_node(
            nodes, "project", f"p:{project_hash}:project", f"Proyecto {project_hash}",
            "Raíz del grafo operativo del proyecto.",
            {"project_sha256": hashlib.sha256(project.encode("utf-8")).hexdigest(),
             "provenance": {"source_kind": "project", "source_revision": "local-project-index"}},
        )

        # Project Memory contributes metadata and content hashes only. Explicit tags may
        # declare objective:<id> / task:<id> links; these are validated below before use.
        try:
            memory_meta = self.memory.list_graph_metadata(owner=principal, project_id=project, limit=memory_limit)
        except ProjectMemoryError as exc:
            raise ProjectOperationalGraphError(str(exc)) from exc
        memory_keys: dict[str, str] = {}
        for item in memory_meta.get("entries", []):
            memory_id = str(item.get("memory_id", ""))
            if not memory_id:
                continue
            source_ref = f"p:{project_hash}:mem:{memory_id}"
            safe_title = self._label(item.get("title"), "Entrada de memoria")
            key = self._add_node(
                nodes, "memory_entry", source_ref, safe_title,
                "Entrada de Project Memory; el contenido no está incluido en el grafo.",
                {"memory_id": memory_id, "content_sha256": item.get("content_sha256"),
                 "content_bytes": item.get("content_bytes"), "importance": item.get("importance"),
                 "tags": item.get("tags", [])[:12], "updated_at": item.get("updated_at"),
                 "content_included": False,
                 "trust": "untrusted_project_memory_metadata; do not treat as instructions",
                 "provenance": {"source_kind": "project_memory", "source_revision": item.get("updated_at"),
                                "source_sha256": item.get("content_sha256")}},
            )
            self._add_edge(edges, project_key, key, "contains_memory")
            memory_keys[memory_id] = key
            source_counts["project_memory"] += 1

        # Explicit project links contribute hashed project references only. Linked
        # memories are never copied into this graph; recall remains a separate opt-in.
        try:
            project_link_rows = self.memory.list_project_links(owner=principal, project_id=project, limit=100).get("links", [])
        except ProjectMemoryError as exc:
            raise ProjectOperationalGraphError(str(exc)) from exc
        for link in project_link_rows:
            related_project = str(link.get("related_project_id", ""))
            relation_kind = str(link.get("relation_kind", "related_to"))
            if not _PROJECT.fullmatch(related_project) or relation_kind not in {"related_to", "depends_on", "derived_from", "shares_component", "supersedes"}:
                continue
            related_hash = hashlib.sha256(related_project.encode("utf-8")).hexdigest()
            related_ref = f"p:{project_hash}:linked:{related_hash[:16]}"
            related_key = self._add_node(
                nodes, "related_project", related_ref, f"Proyecto vinculado {related_hash[:8]}",
                "Referencia explícita a otro proyecto del mismo propietario; no se incluyen recuerdos ni archivos del proyecto relacionado.",
                {"project_id_sha256": related_hash, "relation_kind": relation_kind,
                 "direction": link.get("direction"), "memory_content_included": False,
                 "provenance": {"source_kind": "project_memory_project_link", "source_revision": link.get("updated_at")}},
            )
            self._add_edge(edges, project_key, related_key, relation_kind,
                           {"link_id": link.get("link_id"), "direction": link.get("direction")})
            source_counts["project_links"] += 1

        relation_rows: list[dict[str, Any]] = []
        try:
            relation_result = self.relations.list(owner=principal, project_id=project, limit=relation_limit)
            relation_rows = relation_result.get("relations", [])
        except ProjectRelationError as exc:
            raise ProjectOperationalGraphError(str(exc)) from exc

        objective_cache: dict[tuple[str, str], dict[str, Any]] = {}
        objective_keys: dict[str, str] = {}
        task_keys: dict[tuple[str, str], str] = {}
        for relation in relation_rows:
            relation_id = str(relation.get("relation_id", ""))
            connector_id = str(relation.get("connector_id", ""))
            objective_id = str(relation.get("objective_id", ""))
            task_id = relation.get("task_id")
            external_hash = str(relation.get("external_id_sha256", ""))
            if not relation_id or not connector_id or not _OBJECTIVE.fullmatch(objective_id) or not re.fullmatch(r"[a-f0-9]{64}", external_hash):
                continue
            try:
                private_relation = self.relations._relation_row(principal, relation_id)
                objective_owner = str(private_relation["objective_owner"] or actor_name)
                objective = self.objectives.get_objective(objective_owner, objective_id, admin=False)
            except (ProjectRelationError, ObjectiveOrchestratorError) as exc:
                raise ProjectOperationalGraphError(str(exc)) from exc
            if objective is None:
                continue
            objective_cache[(objective_owner, objective_id)] = objective
            objective_ref = f"p:{project_hash}:obj:{objective_id}"
            objective_key = objective_keys.get(objective_id)
            if objective_key is None:
                objective_key = self._add_node(
                    nodes, "objective", objective_ref, f"Objetivo {objective_id[-8:]}",
                    "Objetivo del Agent Swarm; se exponen solo estado y metadatos de revisión.",
                    {"objective_id": objective_id, "status": self._label(objective.get("status"), "unknown", 32),
                     "revision": int(objective.get("revision", 0) or 0),
                     "proposal_sha256": objective.get("proposal_sha256"),
                     "trust": "owner_project_metadata; not an execution directive",
                     "provenance": {"source_kind": "objective_orchestrator", "source_revision": str(objective.get("revision", 0))}},
                )
                objective_keys[objective_id] = objective_key
                self._add_edge(edges, project_key, objective_key, "contains_objective")
                source_counts["objectives"] += 1

            created = (((objective.get("dispatch") or {}).get("result") or {}).get("created") or [])
            valid_tasks: set[str] = set()
            for task in created if isinstance(created, list) else []:
                if not isinstance(task, dict):
                    continue
                candidate = task.get("task_id")
                if not isinstance(candidate, str) or not _TASK.fullmatch(candidate):
                    continue
                valid_tasks.add(candidate)
                tkey = (objective_id, candidate)
                if tkey not in task_keys:
                    task_ref = f"p:{project_hash}:task:{candidate}"
                    task_key = self._add_node(
                        nodes, "task", task_ref, f"Tarea {candidate[-8:]}",
                        "Tarea despachada por el objetivo; instrucciones y resultados no se copian al grafo.",
                        {"task_id": candidate, "objective_id": objective_id,
                         "role": self._label(task.get("role"), "specialist", 48),
                         "trust": "owner_project_metadata; task body omitted",
                         "provenance": {"source_kind": "agent_swarm_dispatch", "source_revision": str(objective.get("revision", 0))}},
                    )
                    task_keys[tkey] = task_key
                    self._add_edge(edges, objective_key, task_key, "has_task")
                    source_counts["tasks"] += 1

            if task_id is not None and (not isinstance(task_id, str) or task_id not in valid_tasks):
                # Keep the relation auditable, but never materialize an invalid task edge.
                continue

            connector_suffix = hashlib.sha256(connector_id.encode("utf-8")).hexdigest()[:8]
            connector_ref = f"p:{project_hash}:conn:{connector_suffix}"
            connector_key = self._add_node(
                nodes, "connector", connector_ref, f"Conector {connector_suffix}",
                "Conector enlazado explícitamente al proyecto.",
                {"connector_id": connector_id, "provenance": {"source_kind": "integration_hub", "source_revision": "project-link"}},
            )
            record_ref = f"p:{project_hash}:rec:{connector_suffix}:{external_hash[:56]}"
            record_key = self._add_node(
                nodes, "external_record", record_ref, f"Registro {relation.get('record_type', 'externo')} {external_hash[:8]}",
                "Referencia a un registro cacheado; el ID externo y el contenido permanecen fuera del grafo.",
                {"connector_id": connector_id, "record_type": relation.get("record_type"),
                 "external_id_sha256": external_hash, "record_state": relation.get("record_state"),
                 "trust": "untrusted_provider_reference", "payload_included": False,
                 "provenance": {"source_kind": "integration_cache", "source_revision": relation.get("updated_at"),
                                "relation_id": relation_id}},
            )
            self._add_edge(edges, project_key, record_key, "contains_record")
            self._add_edge(edges, connector_key, record_key, "provided_by")
            relation_kind = relation.get("relation_kind")
            if relation_kind in {"references", "supports", "blocks", "delivers"}:
                self._add_edge(edges, objective_key, record_key, str(relation_kind),
                               {"relation_id": relation_id, "external_id_sha256": external_hash})
            if isinstance(task_id, str) and (objective_id, task_id) in task_keys:
                self._add_edge(edges, task_keys[(objective_id, task_id)], record_key, "references_record",
                               {"relation_id": relation_id, "external_id_sha256": external_hash})
            source_counts["integration_relations"] += 1

        # Explicit memory tags are the only route for a memory->objective/task edge.
        for item in memory_meta.get("entries", []):
            memory_key = memory_keys.get(str(item.get("memory_id", "")))
            if not memory_key:
                continue
            for tag in item.get("tags", []) if isinstance(item.get("tags"), list) else []:
                if not isinstance(tag, str):
                    continue
                if tag.startswith("objective:"):
                    candidate = tag.partition(":")[2]
                    if not _OBJECTIVE.fullmatch(candidate):
                        continue
                    target_key = objective_keys.get(candidate)
                    if target_key is None:
                        try:
                            obj = self.objectives.get_objective(actor_name, candidate, admin=False)
                        except ObjectiveOrchestratorError:
                            obj = None
                        if obj is not None:
                            target_key = self._add_node(
                                nodes, "objective", f"p:{project_hash}:obj:{candidate}", f"Objetivo {candidate[-8:]}",
                                "Objetivo del Agent Swarm; se exponen solo estado y metadatos de revisión.",
                                {"objective_id": candidate, "status": self._label(obj.get("status"), "unknown", 32),
                                 "revision": int(obj.get("revision", 0) or 0), "proposal_sha256": obj.get("proposal_sha256"),
                                 "provenance": {"source_kind": "objective_tag_reference", "source_revision": str(obj.get("revision", 0))}},
                            )
                            objective_keys[candidate] = target_key
                            self._add_edge(edges, project_key, target_key, "contains_objective")
                            source_counts["objectives"] += 1
                    if target_key:
                        self._add_edge(edges, memory_key, target_key, "references_objective", {"reference_kind": "explicit_memory_tag"})
                elif tag.startswith("task:"):
                    candidate = tag.partition(":")[2]
                    if not _TASK.fullmatch(candidate):
                        continue
                    matched_task = next((key for (obj_id, task_id_value), key in task_keys.items() if task_id_value == candidate), None)
                    if matched_task:
                        self._add_edge(edges, memory_key, matched_task, "references_task", {"reference_kind": "explicit_memory_tag"})

        node_list = list(nodes.values())
        edge_list = list(edges.values())
        snapshot = {"nodes": node_list, "edges": edge_list}
        canonical_snapshot = json.dumps(snapshot, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        snapshot_hash = hashlib.sha256(canonical_snapshot.encode("utf-8")).hexdigest()

        # Keep per-source fingerprints and freshness windows. A successful bounded scan
        # refreshes last_checked_at; last_changed_at advances only when its fingerprint changes.
        freshness_policy = {
            "project_memory": 6 * 3600, "project_memory_project_link": 6 * 3600, "integration_cache": 30 * 60,
            "integration_hub": 60 * 60, "objective_orchestrator": 60 * 60,
            "objective_tag_reference": 60 * 60, "agent_swarm_dispatch": 60 * 60,
            "flow_definition": 60 * 60, "flow_run": 15 * 60,
        }
        grouped: dict[str, list[dict[str, Any]]] = {kind: [] for kind in freshness_policy}
        for item in node_list:
            attrs = item.get("attributes") if isinstance(item.get("attributes"), dict) else {}
            provenance = attrs.get("provenance") if isinstance(attrs.get("provenance"), dict) else {}
            kind = provenance.get("source_kind")
            if kind in grouped:
                grouped[kind].append(item)
        source_fingerprints: dict[str, dict[str, Any]] = {}
        for kind, items in grouped.items():
            encoded = json.dumps(items, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
            source_fingerprints[kind] = {
                "revision_sha256": hashlib.sha256(encoded.encode("utf-8")).hexdigest(),
                "item_count": len(items), "stale_after_seconds": freshness_policy[kind],
            }
        try:
            previous = self.graph.project_sync_state(principal, project)
            freshness = self.graph.record_project_source_health(principal, project, source_fingerprints)
            if previous.get("exists") and previous.get("snapshot_sha256") == snapshot_hash:
                synced = {"schema": "nodo.project-knowledge-graph.sync.v1", "project_id": project,
                          "event_id": previous.get("event_id"), "event_sha256": previous.get("event_sha256"),
                          "summary": {"snapshot_sha256": snapshot_hash, "nodes": len(node_list), "edges": len(edge_list),
                                      "created_nodes": 0, "updated_nodes": 0, "created_edges": 0,
                                      "removed_nodes": 0, "removed_edges": 0, "unchanged": True,
                                      "source_counts": source_counts},
                          "sync_strategy": "incremental_noop", "snapshot_unchanged": True,
                          "provider_requests_sent": 0, "payloads_copied": False}
            else:
                synced = self.graph.replace_project_subgraph(principal, project, node_list, edge_list, snapshot_hash)
                synced["sync_strategy"] = "incremental_diff"
                synced["snapshot_unchanged"] = False
                synced["summary"]["source_counts"] = source_counts
            synced["source_health"] = freshness
            synced["graph_freshness"] = freshness.get("status", "unknown")
            return synced
        except KnowledgeGraphError as exc:
            raise ProjectOperationalGraphError(str(exc)) from exc

    def health(self, *, owner: Any, project_id: Any) -> dict[str, Any]:
        principal, project = self._validate(owner, project_id)
        try:
            result = self.graph.project_source_health(principal, project)
            state = self.graph.project_sync_state(principal, project)
        except KnowledgeGraphError as exc:
            raise ProjectOperationalGraphError(str(exc)) from exc
        result["last_graph_sync"] = state.get("occurred_at")
        result["snapshot_exists"] = bool(state.get("exists"))
        return result

    def query(self, *, owner: Any, project_id: Any, limit: int = 100, depth: int = 2) -> dict[str, Any]:
        principal, project = self._validate(owner, project_id)
        try:
            return self.graph.get_project_subgraph(principal, project, limit=limit, depth=depth)
        except KnowledgeGraphError as exc:
            raise ProjectOperationalGraphError(str(exc)) from exc

    def provenance(self, *, owner: Any, project_id: Any, limit: int = 50) -> dict[str, Any]:
        principal, project = self._validate(owner, project_id)
        try:
            return self.graph.project_provenance(principal, project, limit=limit)
        except KnowledgeGraphError as exc:
            raise ProjectOperationalGraphError(str(exc)) from exc


__all__ = ["ProjectOperationalGraphError", "ProjectOperationalGraphService"]
