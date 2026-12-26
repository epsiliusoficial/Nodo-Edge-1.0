"""Knowledge, context, projects, evaluations and calendars.

``core`` is the running ``nodo_edge.api`` module: the services and access rules are read
from it on every request, so each instance of the application uses its own.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException

from ..agent_evaluation import AgentEvaluationError
from ..api_models import (
    ContextShareInput,
    EvaluationCompareInput,
    EvaluationObservedRunInput,
    KnowledgeShareInput,
    ProjectKnowledgeGraphSyncInput,
)
from ..knowledge_graph import KnowledgeGraphError
from ..project_operational_graph import ProjectOperationalGraphError
from ..security import Principal


def build_router(core: Any) -> APIRouter:
    router = APIRouter()






    @router.get("/api/knowledge/nodes")
    async def knowledge_nodes(node_type: str | None = None, query: str | None = None, limit: int = 50, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "knowledge:read")
        try:
            nodes = core.knowledge_graph.list_nodes(principal.name, is_admin="credentials:manage" in principal.scopes, node_type=node_type, query=query, limit=limit)
            return {"nodes": nodes, "visibility": "principal_scoped", "max_limit": 100}
        except KnowledgeGraphError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc


    @router.get("/api/knowledge/nodes/{node_id}")
    async def get_knowledge_node(node_id: str, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "knowledge:read")
        node = core.knowledge_graph.get_node(node_id, principal.name, is_admin="credentials:manage" in principal.scopes)
        if node is None:
            raise HTTPException(status_code=404, detail="Knowledge node not found or not visible to this principal.")
        return {"node": node}


    @router.post("/api/knowledge/nodes/{node_id}/share")
    async def share_knowledge_node(node_id: str, payload: KnowledgeShareInput, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "knowledge:share")
        try:
            node = core.knowledge_graph.share_node(node_id, principal.name, payload.audience, is_admin="credentials:manage" in principal.scopes)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="Knowledge node not found or not owned by this principal.") from exc
        except KnowledgeGraphError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"node": node}




    @router.get("/api/knowledge/nodes/{node_id}/neighborhood")
    async def knowledge_neighborhood(node_id: str, depth: int = 1, limit: int = 30, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "knowledge:read")
        try:
            result = core.knowledge_graph.neighborhood(node_id, principal.name, is_admin="credentials:manage" in principal.scopes, depth=depth, limit=limit)
        except KnowledgeGraphError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if result is None:
            raise HTTPException(status_code=404, detail="Knowledge node not found or not visible.")
        return result

    @router.get("/api/knowledge/stats")
    async def knowledge_stats(principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "knowledge:read")
        return core.knowledge_graph.stats(principal.name, is_admin="credentials:manage" in principal.scopes)

    @router.post("/api/projects/{project_id}/knowledge-graph/sync")
    async def sync_project_knowledge_graph(project_id: str, payload: ProjectKnowledgeGraphSyncInput,
                                           principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        for scope in ('context:read', 'integration:read', 'swarm:read'):
            core.enforce_scope(principal, scope)
        try:
            return core.project_operational_graph.rebuild(
                owner=principal.credential_id or principal.name, actor=principal.name, project_id=project_id,
                relation_limit=payload.relation_limit, memory_limit=payload.memory_limit,
                flow_limit=payload.flow_limit, runs_per_flow=payload.runs_per_flow,
            )
        except ProjectOperationalGraphError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.get("/api/projects/{project_id}/knowledge-graph")
    async def get_project_knowledge_graph(project_id: str, limit: int = 100, depth: int = 2,
                                          principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        for scope in ("knowledge:read", "context:read", "integration:read", "swarm:read"):
            core.enforce_scope(principal, scope)
        try:
            return core.project_operational_graph.query(owner=principal.credential_id or principal.name,
                                                   project_id=project_id, limit=limit, depth=depth)
        except ProjectOperationalGraphError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.get("/api/projects/{project_id}/knowledge-graph/health")
    async def get_project_knowledge_graph_health(project_id: str,
                                                 principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "knowledge:read")
        try:
            return core.project_operational_graph.health(owner=principal.credential_id or principal.name,
                                                    project_id=project_id)
        except ProjectOperationalGraphError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc


    @router.get("/api/projects/{project_id}/knowledge-graph/provenance")
    async def get_project_knowledge_graph_provenance(project_id: str, limit: int = 50,
                                                      principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "knowledge:read")
        try:
            return core.project_operational_graph.provenance(owner=principal.credential_id or principal.name,
                                                        project_id=project_id, limit=limit)
        except ProjectOperationalGraphError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.get("/api/evaluations/suites")
    async def evaluation_suites(principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "evaluation:read")
        return {"suites": core.agent_evaluation.list_suites(), "execution": "agent_not_invoked"}

    @router.get("/api/evaluations/suites/{suite_id}")
    async def evaluation_suite(suite_id: str, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "evaluation:read")
        suite = core.agent_evaluation.get_suite(suite_id)
        if suite is None:
            raise HTTPException(status_code=404, detail="Evaluation suite not found.")
        return {"suite": suite}


    @router.post("/api/evaluations/observed-runs")
    async def run_observed_agent_evaluation(payload: EvaluationObservedRunInput, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "evaluation:execute")
        responses = [item.model_dump(exclude_none=True) for item in payload.responses]
        try:
            result = core.agent_evaluation.evaluate_observed(payload.suite_id, responses, principal, core.tool_service.call)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except AgentEvaluationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        core.store.add_event("info", "agent.evaluation.observed_completed", "Se ejecutó una evaluación observada con herramientas locales de solo lectura; no se invocó el modelo.", {"run_id": result["run_id"], "principal": principal.name, "score": result["summary"]["overall_score"], "execution_attempts": result["summary"]["execution_attempts"]})
        return result

    @router.get("/api/evaluations/runs")
    async def list_agent_evaluations(limit: int = 50, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "evaluation:read")
        try:
            runs = core.agent_evaluation.list_runs(principal.name, is_admin="credentials:manage" in principal.scopes, limit=limit)
        except AgentEvaluationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"runs": runs, "run_modes": {"agent_submitted": "self_reported", "observed_execution": "local_read_only_tools"}, "results_may_be_self_reported_or_observed": True}

    @router.get("/api/evaluations/runs/{run_id}")
    async def get_agent_evaluation(run_id: str, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "evaluation:read")
        result = core.agent_evaluation.get_run(run_id, principal.name, is_admin="credentials:manage" in principal.scopes)
        if result is None:
            raise HTTPException(status_code=404, detail="Evaluation run not found.")
        return {"run": result}

    @router.post("/api/evaluations/compare")
    async def compare_agent_evaluations(payload: EvaluationCompareInput, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "evaluation:read")
        try:
            result = core.agent_evaluation.compare(payload.first_run_id, payload.second_run_id, principal.name, is_admin="credentials:manage" in principal.scopes)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="One or both evaluation runs were not found.") from exc
        except AgentEvaluationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return result

    @router.get("/api/context")
    async def list_shared_context(namespace: str | None = None, limit: int = 100, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "context:read")
        is_admin = "credentials:manage" in principal.scopes
        return {"items": core.shared_context.list_for(principal.name, is_admin=is_admin, namespace=namespace, limit=limit), "max_ttl_seconds": 604800, "sharing": "explicit-recipient-only"}


    @router.get("/api/context/{context_id}")
    async def get_shared_context(context_id: str, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "context:read")
        item = core.shared_context.get(context_id, principal.name, is_admin="credentials:manage" in principal.scopes)
        if item is None:
            raise HTTPException(status_code=404, detail="Context item not found or not shared with this principal.")
        return {"item": item}


    @router.post("/api/context/{context_id}/share")
    async def share_context(context_id: str, payload: ContextShareInput, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "context:share")
        try:
            item = core.shared_context.share(context_id, principal.name, payload.audience, is_admin="credentials:manage" in principal.scopes)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        core.store.add_event("warning", "context.shared", "Se cambió la audiencia explícita de un contexto.", {"context_id": context_id, "owner": principal.name, "audience_count": len(item["audience"])})
        return {"item": item}


    return router
