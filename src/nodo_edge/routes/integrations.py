"""External integrations and connectors.

``core`` is the running ``nodo_edge.api`` module: the services and access rules are read
from it on every request, so each instance of the application uses its own.
"""
from __future__ import annotations

import asyncio
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import RedirectResponse

from ..api_models import IntegrationCompatibilityInput
from ..integration_hub import IntegrationHubError
from ..oauth2_vault import OAuthVaultError
from ..security import Principal


def build_router(core: Any) -> APIRouter:
    router = APIRouter()

    @router.get("/api/connectors")
    async def connectors(principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "connectors:read")
        return {"connectors": core.connector_registry.list_connectors(core.mqtt_connector.health(), core.modbus_connector.health())}

    @router.get("/api/connectors/modbus/status")
    async def modbus_status(principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "connectors:read")
        return core.modbus_connector.health()

    @router.post("/api/connectors/modbus/reload")
    async def reload_modbus_config(principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_admin(principal)
        health = core.modbus_connector.reload()
        core.store.add_event("info", "modbus.config_reloaded", "Se recargó la lista local de dispositivos Modbus permitidos.", health)
        return health

    @router.get("/api/connectors/modbus/devices")
    async def modbus_devices(principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "modbus:read")
        return {"devices": core.modbus_connector.list_devices(), "read_only": True}

    @router.post("/api/connectors/modbus/devices/{device_id}/read")
    async def read_modbus_device(device_id: str, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "modbus:read")
        try:
            result = await asyncio.to_thread(core.modbus_connector.read_device, device_id)
        except (OSError, TimeoutError, RuntimeError) as exc:
            core.store.add_event("warning", "modbus.read_failed", "Falló una lectura Modbus permitida.", {"device_id": device_id, "error_type": type(exc).__name__})
            raise HTTPException(status_code=502, detail=f"Modbus read failed: {type(exc).__name__}.") from exc
        return {"reading": result, "physical_writes": 0}

    @router.get("/api/connectors/mqtt/status")
    async def mqtt_status(principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "connectors:read")
        return core.mqtt_connector.health()

    @router.get("/api/connectors/mqtt/devices")
    async def mqtt_devices(principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "connectors:read")
        return {"devices": core.store.list_mqtt_devices()}

    @router.get("/api/connectors/mqtt/devices/{device_id}/readings")
    async def mqtt_readings(device_id: str, limit: int = 50, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "connectors:read")
        if not core.store.get_mqtt_latest_reading(device_id):
            raise HTTPException(status_code=404, detail="Dispositivo MQTT no encontrado.")
        return {"device_id": device_id, "readings": core.store.get_mqtt_readings(device_id, limit)}





    @router.post("/api/integrations/{connector_id}/test")
    async def integration_connection_test(connector_id: str, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        """Run a read-only GET health probe and deliberately omit the provider response body."""
        core.enforce_scope(principal, "integration:execute")
        try:
            return core.tool_service.integration_hub.test_connection(
                principal.governance_owner, connector_id,
                scopes=frozenset({"integration:execute"}),
            )
        except (IntegrationHubError, OAuthVaultError) as exc:
            status = 404 if "not found" in str(exc).casefold() else 409 if "disabled" in str(exc).casefold() else 422
            raise HTTPException(status_code=status, detail=str(exc)) from exc

    @router.post("/api/integrations/{connector_id}/sync")
    async def integration_sync_page(connector_id: str, page_size: int = 100, reset: bool = False,
                                    principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "integration:execute")
        owner = principal.governance_owner
        try:
            result = core.tool_service.integration_hub.sync_page(
                owner, connector_id, page_size=page_size, reset=reset,
                scopes=frozenset({"integration:execute"}),
            )
            changes = result.pop("change_events", [])
            projects = core.tool_service.integration_hub.list_linked_projects(owner, connector_id).get("projects", [])
            graph_refresh = {"projects_considered": 0, "projects_refreshed": 0, "projects_skipped_permissions": 0,
                             "refresh_errors": 0, "incremental_noops": 0, "changed_snapshots": 0}
            if changes:
                relevant_projects = [item for item in projects if item.get("enabled") and any(
                    change.get("record_type") in item.get("record_types", []) for change in changes[:200]
                )]
                graph_refresh["projects_considered"] = len(relevant_projects)
                graph_scopes = {"context:read", "integration:read", "swarm:read"}
                for linked_project in relevant_projects:
                    if not graph_scopes.issubset(set(principal.scopes)):
                        graph_refresh["projects_skipped_permissions"] += 1
                        continue
                    try:
                        refreshed = core.project_operational_graph.rebuild(
                            owner=owner, actor=principal.name, project_id=linked_project["project_id"],
                        )
                        graph_refresh["projects_refreshed"] += 1
                        if refreshed.get("snapshot_unchanged"):
                            graph_refresh["incremental_noops"] += 1
                        else:
                            graph_refresh["changed_snapshots"] += 1
                    except Exception:
                        # The provider page and checkpoint are already committed. A graph
                        # projection failure is reported but never causes provider re-sync.
                        graph_refresh["refresh_errors"] += 1
                        core.logger.exception("Could not incrementally refresh a linked project graph")
            result["graph_refresh"] = {**graph_refresh, "provider_requests_sent": 0,
                                       "note": "Linked project graphs are incrementally refreshed from the local cache only. Missing graph scopes skip refresh; provider sync success is preserved."}
            return result
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except (IntegrationHubError, OAuthVaultError) as exc:
            status = 404 if "not found" in str(exc).casefold() else 409 if "disabled" in str(exc).casefold() else 422
            raise HTTPException(status_code=status, detail=str(exc)) from exc

    @router.get("/api/integrations/{connector_id}/records")
    async def integration_records(connector_id: str, limit: int = 50, offset: int = 0,
                                   record_type: str | None = None, query: str | None = None,
                                   include_deleted: bool = False,
                                   principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "integration:read")
        try:
            return core.tool_service.integration_hub.list_records(
                principal.governance_owner, connector_id, limit=limit, offset=offset,
                record_type=record_type, query=query, include_deleted=include_deleted,
            )
        except IntegrationHubError as exc:
            status = 404 if "not found" in str(exc).casefold() else 422
            raise HTTPException(status_code=status, detail=str(exc)) from exc


    @router.get("/api/integrations/{connector_id}/records/changes")
    async def integration_record_changes(connector_id: str, limit: int = 50, before_change_id: int | None = None,
                                         principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "integration:read")
        try:
            return core.tool_service.integration_hub.list_record_changes(
                principal.governance_owner, connector_id, limit=limit, before_change_id=before_change_id,
            )
        except IntegrationHubError as exc:
            status = 404 if "not found" in str(exc).casefold() else 422
            raise HTTPException(status_code=status, detail=str(exc)) from exc

    @router.get("/api/integrations/{connector_id}/sync/status")
    async def integration_sync_status(connector_id: str, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "integration:read")
        try:
            return core.tool_service.integration_hub.sync_status(principal.governance_owner, connector_id)
        except (IntegrationHubError, OAuthVaultError) as exc:
            raise HTTPException(status_code=404 if "not found" in str(exc).casefold() else 422, detail=str(exc)) from exc

    @router.get("/api/integrations/oauth/providers")
    async def integration_oauth_provider_presets(principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "integration:read")
        return {"providers": core.tool_service.integration_hub.oauth_vault.provider_presets(),
                "note": "Plantillas OAuth PKCE: registrá tu propia app, verificá los scopes y usá el callback exacto de cada conector. No son credenciales compartidas ni conexiones preautorizadas."}



    @router.get("/api/integrations/{connector_id}/oauth/callback")
    async def integration_oauth_callback(connector_id: str, state: str | None = None,
                                         code: str | None = None, error: str | None = None) -> RedirectResponse:
        # Query mode is retained for providers that do not implement form_post.
        # The redirect removes the one-time authorization code from the address bar.
        return core._complete_oauth_callback(connector_id, state=state, code=code, error=error)

    @router.get("/api/integrations/{connector_id}/oauth/status")
    async def integration_oauth_status(connector_id: str, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "integration:read")
        try:
            return core.tool_service.integration_hub.oauth_vault.status(principal.governance_owner, connector_id)
        except (OAuthVaultError, IntegrationHubError) as exc:
            raise HTTPException(status_code=404 if "not found" in str(exc).casefold() else 422, detail=str(exc)) from exc



    @router.post("/api/integrations/{connector_id}/contract-test-plan")
    async def integration_contract_test_plan(connector_id: str, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "integration:read")
        try:
            return core.tool_service.integration_hub.contract_test_plan(principal.governance_owner, connector_id)
        except IntegrationHubError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @router.post("/api/integrations/{connector_id}/compatibility-diff")
    async def integration_compatibility_diff(connector_id: str, payload: IntegrationCompatibilityInput,
                                             principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "integration:read")
        try:
            return core.tool_service.integration_hub.compatibility_diff(principal.governance_owner,
                                                                    connector_id, payload.candidate_spec)
        except IntegrationHubError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    return router
