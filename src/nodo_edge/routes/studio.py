"""Studio, office and code views.

``core`` is the running ``nodo_edge.api`` module: the services and access rules are read
from it on every request, so each instance of the application uses its own.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import PlainTextResponse, Response

from ..api_models import (
    StudioAssetVariantInput,
    StudioProjectCreateInput,
    StudioSceneCreateInput,
    StudioSceneEditInput,
    ViewcodeChangeInput,
    ViewcodeDecisionInput,
)
from ..dev_workbench import WorkbenchError
from ..office_viewcode import OfficeViewcodeError
from ..security import Principal


def build_router(core: Any) -> APIRouter:
    router = APIRouter()

    @router.get("/api/studio/projects")
    async def studio_projects(principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "studio:read")
        return core.tool_service.dev_workbench.list_projects()

    @router.post("/api/studio/projects")
    async def studio_create_project(payload: StudioProjectCreateInput, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "studio:write")
        try:
            return core.tool_service.dev_workbench.create_project(payload.project_id, payload.project_type, payload.description)
        except WorkbenchError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.get("/api/studio/projects/{project_id}/files/{relative_path:path}")
    async def studio_read_project_file(project_id: str, relative_path: str, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "dev:read")
        try:
            result = core.tool_service.dev_workbench.read_file(project_id, relative_path)
            import hashlib as _hashlib
            result["sha256"] = _hashlib.sha256(result["content"].encode("utf-8")).hexdigest()
            return result
        except WorkbenchError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.post("/api/studio/projects/{project_id}/scenes")
    async def studio_create_scene(project_id: str, payload: StudioSceneCreateInput, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "studio:write")
        try:
            return core.tool_service.dev_workbench.studio_scene_create(project_id, payload.scene_id, payload.title, payload.dimension, payload.engine)
        except WorkbenchError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.get("/api/studio/projects/{project_id}/scenes/{scene_id}")
    async def studio_read_scene(project_id: str, scene_id: str, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "studio:read")
        scene_path = f"studio/scenes/{scene_id}.nodo-scene.json"
        try:
            return core.tool_service.dev_workbench.studio_scene_read(project_id, scene_path)
        except WorkbenchError as exc:
            raise HTTPException(status_code=404 if "not found" in str(exc).lower() else 400, detail=str(exc)) from exc

    @router.patch("/api/studio/projects/{project_id}/scenes/{scene_id}")
    async def studio_edit_scene(project_id: str, scene_id: str, payload: StudioSceneEditInput, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "studio:write")
        scene_path = f"studio/scenes/{scene_id}.nodo-scene.json"
        try:
            return core.tool_service.dev_workbench.studio_scene_edit(project_id, scene_path, payload.expected_version, payload.operations)
        except WorkbenchError as exc:
            status = 409 if "version conflict" in str(exc).lower() else 400
            raise HTTPException(status_code=status, detail=str(exc)) from exc



    @router.get("/api/studio/projects/{project_id}/scan")
    async def studio_scan_project(project_id: str, engine: str = "auto", principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "studio:read")
        try:
            return core.tool_service.dev_workbench.studio_engine_scan(project_id, engine)
        except WorkbenchError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc


    @router.post("/api/studio/projects/{project_id}/snapshot")
    async def studio_snapshot_project(project_id: str, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "studio:read")
        try:
            return core.tool_service.dev_workbench.studio_project_snapshot(project_id)
        except WorkbenchError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.post("/api/studio/projects/{project_id}/variants")
    async def studio_create_variant(project_id: str, payload: StudioAssetVariantInput, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "studio:write")
        try:
            return core.tool_service.dev_workbench.studio_asset_variant_generate(
                project_id, payload.asset_id, payload.source_path, payload.variant_type, payload.variant_name, payload.overrides
            )
        except WorkbenchError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc












    @router.get("/api/viewcode/changes")
    async def viewcode_changes(limit: int = 100, team_id: str | None = None, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "dev:read")
        return core.viewcode_service.list_events(principal.name, limit, team_id)

    @router.post("/api/viewcode/changes")
    async def viewcode_propose_change(payload: ViewcodeChangeInput, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "dev:write")
        try:
            result = core.viewcode_service.propose_change(principal.name, action=payload.action, file_path=payload.file_path,
                summary=payload.summary, before=payload.before, after=payload.after, team_id=payload.team_id)
            return {"preview": result, "applies_changes": False, "message": "Change captured for review. Approval does not modify files; the connected agent must apply it separately."}
        except OfficeViewcodeError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @router.post("/api/viewcode/changes/{event_id}/validate")
    async def viewcode_validate_isolated_change(event_id: str, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "dev:write")
        try:
            return core.viewcode_service.validate_in_isolated_workspace(principal.name, event_id)
        except OfficeViewcodeError as exc:
            raise HTTPException(status_code=404 if "not found" in str(exc).casefold() else 409, detail=str(exc)) from exc

    @router.get("/api/viewcode/changes/{event_id}/patch")
    async def viewcode_export_approved_patch(event_id: str, principal: Principal = Depends(core.require_principal)) -> Response:
        core.enforce_scope(principal, "dev:read")
        try:
            result = core.viewcode_service.export_approved_patch(principal.name, event_id)
        except OfficeViewcodeError as exc:
            raise HTTPException(status_code=404 if "not found" in str(exc).casefold() else 409, detail=str(exc)) from exc
        return PlainTextResponse(result["patch"], media_type="text/x-diff; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="nodo-viewcode-approved.patch"',
                     "X-NODO-Patch-SHA256": result["patch_sha256"],
                     "X-NODO-Base-SHA256": result["base_sha256"],
                     "X-NODO-Proposed-SHA256": result["proposed_sha256"],
                     "X-NODO-Applied": "false"})

    @router.post("/api/viewcode/changes/{event_id}/decision")
    async def viewcode_decide_change(event_id: str, payload: ViewcodeDecisionInput, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "dev:write")
        try:
            return core.viewcode_service.decide(principal.name, event_id, payload.decision, payload.note)
        except OfficeViewcodeError as exc:
            raise HTTPException(status_code=404 if "not found" in str(exc).casefold() else 409, detail=str(exc)) from exc

    @router.get("/api/viewcode/verify")
    async def viewcode_verify(principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "dev:read")
        return core.viewcode_service.verify_chain(principal.name)

















    return router
