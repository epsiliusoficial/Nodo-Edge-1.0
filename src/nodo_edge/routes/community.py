"""Community, company, portal and marketplace.

``core`` is the running ``nodo_edge.api`` module: the services and access rules are read
from it on every request, so each instance of the application uses its own.
"""
from __future__ import annotations

import asyncio
import json
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request

from ..sandbox import SandboxError
from ..security import Principal


def build_router(core: Any) -> APIRouter:
    router = APIRouter()





















































    @router.get("/api/marketplace")
    async def marketplace_catalog(principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "connectors:read")
        return core.marketplace.list_packages()

    @router.post("/api/marketplace/import")
    async def marketplace_import(request: Request, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_admin(principal)
        content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        if content_type not in {"application/zip", "application/octet-stream"}:
            raise HTTPException(status_code=415, detail="Use Content-Type application/zip.")
        archive = await core.read_bounded_body(request, 12 * 1024 * 1024)
        result = core.marketplace.import_archive(archive)
        core.store.add_event("warning", "marketplace.package_quarantined", "Un paquete de conector fue importado a cuarentena sin ejecutarse.", {"package_key": result["package_key"], "lifecycle": result["lifecycle"], "operator": principal.name})
        return result

    @router.post("/api/marketplace/{package_key}/promote")
    async def marketplace_promote(package_key: str, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_admin(principal)
        result = core.marketplace.promote(package_key)
        core.store.add_event("warning", "marketplace.package_promoted", "Un administrador promovió un paquete firmado al catálogo local; el código no fue ejecutado.", {"package_key": package_key, "operator": principal.name})
        return result

    @router.get("/api/marketplace/{package_key}/sbom")
    async def marketplace_sbom(package_key: str, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "connectors:read")
        return core.marketplace.sbom(package_key)

    @router.get("/api/marketplace/{package_key}/audit")
    async def marketplace_audit(package_key: str, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "connectors:read")
        return core.marketplace.audit(package_key)

    @router.put("/api/marketplace/advisories")
    async def marketplace_update_advisories(request: Request, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_admin(principal)
        raw = await core.read_bounded_body(request, 2 * 1024 * 1024)
        try:
            feed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise HTTPException(status_code=400, detail="Advisory feed must be UTF-8 JSON.") from exc
        result = core.marketplace.set_advisory_feed(feed)
        core.store.add_event("warning", "marketplace.advisory_feed_updated", "Se actualizó la fuente local de avisos de dependencias.", {"advisories": result["advisories"], "operator": principal.name})
        return result

    @router.post("/api/marketplace/{package_key}/run")
    async def sandbox_run(package_key: str, request: Request, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "sandbox:run")
        raw = await core.read_bounded_body(request, core.sandbox.limits.max_input_bytes)
        try:
            payload = json.loads(raw.decode("utf-8")) if raw else {}
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise HTTPException(status_code=400, detail="Request must be a UTF-8 JSON object.") from exc
        if not isinstance(payload, dict):
            raise HTTPException(status_code=400, detail="Connector input must be a JSON object.")
        try:
            result = await asyncio.to_thread(core.sandbox.run_package, package_key, payload)
        except SandboxError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        core.store.add_event("warning", "sandbox.connector_executed", "Un conector firmado se ejecutó dentro del sandbox OCI.", {
            "package_key": package_key, "connector_id": result.get("connector_id"),
            "duration_ms": result.get("duration_ms"), "operator": principal.name,
            "sandboxed": True,
        })
        return result

    return router
