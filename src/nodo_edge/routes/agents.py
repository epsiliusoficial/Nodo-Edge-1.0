"""Agent teams, objectives, runtime and orchestration.

``core`` is the running ``nodo_edge.api`` module: the services and access rules are read
from it on every request, so each instance of the application uses its own.
"""
from __future__ import annotations

import asyncio
from typing import Any

from fastapi import APIRouter, Depends, HTTPException

from ..agent_runtime import AgentRuntimeError
from ..api_models import (
    AgentBenchmarkCompareInput,
    AgentBenchmarkInput,
    AgentRuntimeBindingInput,
    AgentRuntimeRunInput,
    ObjectivePlanInput,
    ObjectiveReviewInput,
)
from ..objective_orchestrator import ObjectiveOrchestratorError
from ..security import Principal


def build_router(core: Any) -> APIRouter:
    router = APIRouter()
















    @router.get("/api/objectives/capabilities")
    async def objective_capabilities(principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "swarm:read")
        return {
            "can_plan": "swarm:work" in principal.scopes,
            "can_review": "swarm:work" in principal.scopes,
            "can_dispatch": "swarm:work" in principal.scopes,
            "dispatch_mode": "explicit_human_approval_then_idempotent_agent_swarm_queue",
            "model_invoked_by_nodo": False,
            "direct_code_execution": False,
        }

    @router.get("/api/objectives")
    async def objective_list(limit: int = 20, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "swarm:read")
        try:
            return core.objective_orchestrator.list_objectives(
                principal.name, limit, admin="credentials:manage" in principal.scopes, swarm=core.agent_swarm,
            )
        except ObjectiveOrchestratorError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc


    @router.post("/api/objectives/plan")
    async def objective_create_plan(
        payload: ObjectivePlanInput, principal: Principal = Depends(core.require_principal),
    ) -> dict[str, Any]:
        core.enforce_scope(principal, "swarm:work")
        try:
            return core.objective_orchestrator.create_plan(
                owner=principal.name, team_id=payload.team_id, goal=payload.goal,
                intelligence=core.intelligence_core, swarm=core.agent_swarm, max_tasks=payload.max_tasks,
                ttl_hours=payload.ttl_hours, idempotency_key=payload.idempotency_key,
                dependency_gate=payload.dependency_gate,
                admin="credentials:manage" in principal.scopes,
            )
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail="No pertenecés al equipo seleccionado.") from exc
        except ObjectiveOrchestratorError as exc:
            message = str(exc)
            status = 403 if "not a member" in message.casefold() or "permission" in message.casefold() else 422
            raise HTTPException(status_code=status, detail=message) from exc

    @router.get("/api/objectives/{objective_id}")
    async def objective_get(objective_id: str, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "swarm:read")
        try:
            result = core.objective_orchestrator.get_objective(
                principal.name, objective_id, swarm=core.agent_swarm,
                admin="credentials:manage" in principal.scopes,
            )
        except ObjectiveOrchestratorError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        if result is None:
            raise HTTPException(status_code=404, detail="Objective not found.")
        return result

    @router.post("/api/objectives/{objective_id}/review")
    async def objective_review(
        objective_id: str, payload: ObjectiveReviewInput, principal: Principal = Depends(core.require_principal),
    ) -> dict[str, Any]:
        core.enforce_scope(principal, "swarm:work")
        try:
            return core.objective_orchestrator.review(
                owner=principal.name, objective_id=objective_id, decision=payload.decision,
                expected_revision=payload.expected_revision, reviewer=principal.name, note=payload.note,
                admin="credentials:manage" in principal.scopes,
            )
        except ObjectiveOrchestratorError as exc:
            message = str(exc)
            code = 404 if "not found" in message.casefold() else 409 if "changed" in message.casefold() or "no longer" in message.casefold() or "expired" in message.casefold() else 422
            raise HTTPException(status_code=code, detail=message) from exc







    @router.get("/api/objectives/{objective_id}/verify")
    async def objective_verify(objective_id: str, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "swarm:read")
        result = core.objective_orchestrator.verify_history(
            principal.name, objective_id, admin="credentials:manage" in principal.scopes,
        )
        if result["event_count"] == 0:
            raise HTTPException(status_code=404, detail="Objective history not found.")
        return result











    @router.get("/api/agent-runtime")
    async def agent_runtime_status(principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "tools:discover")
        try:
            return core.agent_runtime.list_bindings(100)
        except AgentRuntimeError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.post("/api/agent-runtime/bindings")
    async def agent_runtime_bind(payload: AgentRuntimeBindingInput, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_admin(principal)
        try:
            result = core.agent_runtime.bind(payload.agent_package_key, payload.connector_package_key, principal.name)
        except AgentRuntimeError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        core.store.add_event("warning", "agent_runtime.binding_created", "Se vinculó una ficha de agente con una implementación OCI aprobada.", {"agent_package_key": result["agent_package_key"], "connector_package_key": result["connector_package_key"], "operator": principal.name})
        return result

    @router.delete("/api/agent-runtime/bindings/{agent_package_key}")
    async def agent_runtime_revoke(agent_package_key: str, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_admin(principal)
        try:
            revoked = core.agent_runtime.revoke(agent_package_key)
        except AgentRuntimeError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if not revoked:
            raise HTTPException(status_code=404, detail="Agent runtime binding not found or already revoked.")
        core.store.add_event("warning", "agent_runtime.binding_revoked", "Se revocó una vinculación de ejecución de agente.", {"agent_package_key": agent_package_key, "operator": principal.name})
        return {"agent_package_key": agent_package_key, "status": "revoked", "execution_enabled": False}

    @router.post("/api/agent-runtime/run")
    async def agent_runtime_run(payload: AgentRuntimeRunInput, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_admin(principal)
        try:
            result = await asyncio.to_thread(core.agent_runtime.run, payload.agent_package_key, payload.input)
        except AgentRuntimeError as exc:
            message = str(exc)
            status_code = 503 if "Sandbox is not ready" in message else 400
            raise HTTPException(status_code=status_code, detail=message) from exc
        core.store.add_event("info", "agent_runtime.completed", "Se completó una ejecución de agente dentro del sandbox OCI.", {"run_id": result["run_id"], "agent_package_key": result["agent_package_key"], "operator": principal.name, "output_sha256": result["output_sha256"]})
        return result

    @router.get("/api/agent-runtime/runs")
    async def agent_runtime_runs(agent_package_key: str | None = None, limit: int = 50, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "evaluation:read")
        try:
            return {"runs": core.agent_runtime.list_runs(agent_package_key, limit)}
        except AgentRuntimeError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.post("/api/agent-runtime/benchmark")
    async def agent_runtime_benchmark(payload: AgentBenchmarkInput, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_admin(principal)
        try:
            result = await asyncio.to_thread(core.agent_benchmarks.run, payload.agent_package_key, payload.cases)
        except AgentRuntimeError as exc:
            message = str(exc)
            status_code = 503 if "Sandbox is not ready" in message else 400
            raise HTTPException(status_code=status_code, detail=message) from exc
        core.store.add_event("info", "agent_runtime.benchmark_completed", "Se completó un benchmark reproducible de un agente aislado.", {"benchmark_id": result["benchmark_id"], "agent_package_key": result["agent_package_key"], "score": result["score"], "operator": principal.name})
        return result

    @router.get("/api/agent-runtime/benchmarks")
    async def agent_runtime_benchmarks(limit: int = 50, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "evaluation:read")
        try:
            return {"runs": core.agent_benchmarks.list_runs(limit)}
        except AgentRuntimeError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.post("/api/agent-runtime/benchmarks/compare")
    async def agent_runtime_benchmark_compare(payload: AgentBenchmarkCompareInput, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "evaluation:read")
        try:
            return core.agent_benchmarks.compare(payload.first_id, payload.second_id)
        except AgentRuntimeError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc








    return router
