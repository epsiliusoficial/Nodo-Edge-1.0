"""Fabric, mesh, federation and cloud devices.

``core`` is the running ``nodo_edge.api`` module: the services and access rules are read
from it on every request, so each instance of the application uses its own.
"""
from __future__ import annotations

import json
import os
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import ValidationError

from ..ai_fabric import AIFabricError
from ..api_models import (
    CloudConfigAssignmentInput,
    CloudConfigInput,
    CloudEnrollInput,
    CloudEnrollmentInviteInput,
    CloudHeartbeatInput,
    CloudOrganizationInput,
    CloudSiteInput,
    FabricBenchmarkCompareInput,
    FabricMemoryShareInput,
    FabricPatchInput,
    FederationAgentInput,
    FederationEnvelopeInput,
    FederationIdentityInput,
    FederationReviewInput,
    MeshPeerInput,
)
from ..control_plane import ControlPlaneError
from ..federation import FederationError
from ..fleet_intelligence import FleetIntelligenceError
from ..mesh import MeshError
from ..project_context import ProjectContextError
from ..project_memory import ProjectMemoryError
from ..project_relations import ProjectRelationError
from ..security import Principal


def build_router(core: Any) -> APIRouter:
    router = APIRouter()

    @router.get("/api/mesh/status")
    async def mesh_status(principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "mesh:read")
        result = core.mesh_service.status()
        result["background_sync_enabled"] = core.settings.mesh_sync_enabled
        result["background_sync_interval_seconds"] = core.settings.mesh_sync_interval
        return result

    @router.get("/api/mesh/identity")
    async def mesh_identity(principal: Principal = Depends(core.require_principal)) -> dict[str, Any] | None:
        core.enforce_admin(principal)
        try:
            return core.mesh_service.public_identity()
        except MeshError as exc:
            if "not initialized" in str(exc).lower():
                # An uninitialized local identity is a normal first-run state, not
                # a failed dashboard request. The UI renders its setup guidance.
                return None
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @router.get("/api/mesh/peers")
    async def mesh_peers(principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "mesh:manage")
        return {"peers": core.mesh_service.list_peers()}

    @router.get("/api/mesh/messages")
    async def mesh_messages(limit: int = 50, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "mesh:read")
        try:
            return {"messages": core.mesh_service.list_messages(limit)}
        except MeshError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.get("/api/mesh/snapshots")
    async def mesh_snapshots(limit: int = 100, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "mesh:read")
        try:
            return {"snapshots": core.mesh_service.list_snapshots(limit)}
        except MeshError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.get("/api/mesh/outbox")
    async def mesh_outbox(limit: int = 50, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "mesh:manage")
        try:
            return {"outbox": core.mesh_service.list_outbox(limit)}
        except MeshError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.post("/api/mesh/outbox/{message_id}/retry")
    async def mesh_retry_outbox(message_id: str, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_admin(principal)
        try:
            result = core.mesh_service.retry_outbox(message_id)
        except MeshError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        core.store.add_event("warning", "mesh.outbox.retried", "Se reprogramó un mensaje Mesh para reintento.", {"message_id": message_id, "operator": principal.name})
        return result

    @router.post("/api/mesh/peers")
    async def mesh_register_peer(payload: MeshPeerInput, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_admin(principal)
        try:
            result = core.mesh_service.register_peer(payload.node_id, payload.public_key, payload.allowed_message_types)
        except MeshError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        core.store.add_event("warning", "mesh.peer_enrolled", "Se incorporó explícitamente un par Mesh confiable.", {"node_id": payload.node_id, "operator": principal.name})
        return result

    @router.delete("/api/mesh/peers/{node_id}")
    async def mesh_revoke_peer(node_id: str, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_admin(principal)
        try:
            revoked = core.mesh_service.revoke_peer(node_id)
        except MeshError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if not revoked:
            raise HTTPException(status_code=404, detail="Mesh peer was not found.")
        core.store.add_event("warning", "mesh.peer_revoked", "Se revocó un par Mesh.", {"node_id": node_id, "operator": principal.name})
        return {"node_id": node_id, "revoked": True}

    @router.post("/api/mesh/inbox")
    async def mesh_inbox(request: Request) -> dict[str, Any]:
        # Non-local deployments must terminate TLS directly or through a proxy that
        # strips/overwrites X-Forwarded-Proto before forwarding to NODO.
        if core.settings.allow_remote and request.url.scheme != "https":
            proxy_tls = os.getenv("NODO_MESH_TRUST_PROXY_TLS", "false").lower() in {"1", "true", "yes"}
            forwarded = request.headers.get("x-forwarded-proto", "").split(",", 1)[0].strip().lower()
            if not (proxy_tls and forwarded == "https"):
                raise HTTPException(status_code=426, detail="NODO Mesh remoto requiere HTTPS o un proxy TLS explícitamente confiado.")
        raw = await core.read_bounded_body(request, 20 * 1024)
        try:
            envelope = json.loads(raw.decode("utf-8"))
            result = core.mesh_service.accept_envelope(envelope)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise HTTPException(status_code=400, detail="Mesh envelope must be UTF-8 JSON.") from exc
        except MeshError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc
        if not result.get("duplicate"):
            core.store.add_event("info", "mesh.message.accepted", "Se recibió una instantánea firmada de un par Mesh; permanece en un dominio externo separado.", {
                "message_id": result["message_id"], "sender_id": result["sender_id"], "message_type": result["message_type"],
                "snapshot_state": result.get("snapshot_state", "unknown"),
            })
        return result

    @router.get("/api/federation/identity")
    async def get_federation_identity(principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "federation:read")
        identity = core.federation.get_local_identity(principal.governance_owner)
        return {"identity": identity, "created": False,
                "note": "The public key can be shared with the receiving workspace for explicit trust enrollment. Private key material is never returned."}

    @router.post("/api/federation/identity")
    async def create_federation_identity(payload: FederationIdentityInput,
                                         principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "federation:manage")
        try:
            identity = core.federation.create_local_identity(
                principal.governance_owner, payload.label, list(payload.allowed_types)
            )
        except FederationError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return {"identity": identity,
                "enrollment": "Share agent_id, public_key_b64, label and allowed_types with the receiving workspace. Register there before sending envelopes.",
                "private_key_returned": False}

    @router.post("/api/federation/envelopes")
    async def create_federation_envelope(payload: FederationEnvelopeInput,
                                        principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "federation:manage")
        try:
            envelope = core.federation.sign_envelope(
                principal.governance_owner, payload.recipient_owner, payload.message_type,
                payload.payload, payload.ttl_seconds,
            )
        except FederationError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return {"envelope": envelope, "transport_performed": False,
                "delivery": "Send this signed envelope to the recipient installation's POST /api/federation/inbox. The receiving workspace must have trusted this agent ID and public key first.",
                "auto_execution": False}

    @router.get("/api/federation/agents")
    async def list_federated_agents(principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "federation:read")
        owner = principal.governance_owner
        return {"agents": core.federation.list_agents(owner_id=owner), "recipient_owner": owner,
                "supported_schemas": ["nodo.agent-federation.v2", "nodo.agent-federation.v1"],
                "supported_message_types": ["agent.hello", "workflow.proposal", "context.proposal"],
                "privacy": "Trust, inbox and review actions are isolated to this workspace. V1 remains local-admin-only.",
                "auto_execution": False}

    @router.post("/api/federation/agents")
    async def register_federated_agent(payload: FederationAgentInput, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "federation:manage")
        try:
            result = core.federation.register_agent(payload.agent_id, payload.public_key_b64, payload.label, payload.allowed_types,
                                               owner_id=principal.governance_owner)
        except FederationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        core.store.add_event("warning", "federation.agent_enrolled", "Se confió explícitamente la identidad criptográfica de un agente remoto.", {"agent_id": result["agent_id"], "key_id": result["key_id"], "operator": principal.name})
        return {"agent": result}

    @router.delete("/api/federation/agents/{agent_id}")
    async def revoke_federated_agent(agent_id: str, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "federation:manage")
        if not core.federation.revoke_agent(agent_id, owner_id=principal.governance_owner):
            raise HTTPException(status_code=404, detail="Federated agent not found or already revoked.")
        core.store.add_event("warning", "federation.agent_revoked", "Se revocó una identidad federada.", {"agent_id": agent_id, "operator": principal.name})
        return {"agent_id": agent_id, "revoked": True}

    @router.post("/api/federation/inbox")
    async def receive_federation_envelope(request: Request) -> dict[str, Any]:
        raw = await core.read_bounded_body(request, 20 * 1024)
        try:
            envelope = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise HTTPException(status_code=400, detail="Federation envelope must be UTF-8 JSON.") from exc
        try:
            result = core.federation.accept_envelope(envelope)
        except FederationError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc
        core.store.add_event("info", "federation.envelope_received", "Se recibió una propuesta firmada de un agente federado; no se ejecuta automáticamente.", {"agent_id": result["agent_id"], "message_id": result["message_id"], "message_type": result["message_type"]})
        return result

    @router.get("/api/federation/inbox")
    async def list_federation_inbox(principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "federation:read")
        return {"messages": core.federation.list_inbox(100, owner_id=principal.governance_owner)}

    @router.post("/api/federation/inbox/{message_id}/review")
    async def review_federation_message(message_id: str, payload: FederationReviewInput, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "federation:manage")
        if not core.federation.mark_reviewed(message_id, payload.decision, owner_id=principal.governance_owner):
            raise HTTPException(status_code=404, detail="Federation message not found or already reviewed.")
        core.store.add_event("warning", "federation.message_reviewed", "Se revisó manualmente una propuesta federada; no se ejecutó.", {"message_id": message_id, "decision": payload.decision, "operator": principal.name})
        return {"message_id": message_id, "review_status": payload.decision, "auto_execution": False}




    @router.get("/api/fabric/benchmarks")
    async def fabric_list_benchmarks(limit: int = 100, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "evaluation:read")
        try:
            return core.ai_fabric.list_benchmarks(principal.credential_id or principal.name, limit)
        except AIFabricError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.post("/api/fabric/benchmarks/compare")
    async def fabric_compare_benchmarks(payload: FabricBenchmarkCompareInput, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "evaluation:read")
        try:
            return core.ai_fabric.compare_benchmarks(principal.credential_id or principal.name, payload.suite, payload.task_class, payload.objective)
        except AIFabricError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.post("/api/fabric/patches")
    async def fabric_create_patch(payload: FabricPatchInput, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "dev:write")
        try:
            patch = core.ai_fabric.create_patch(
                principal.credential_id or principal.name, payload.project_id, payload.path,
                payload.expected_sha256, payload.proposed_content, payload.rationale,
                payload.proposal_type,
            )
            core.store.add_event("info", "fabric.patch_proposed", "Se creó una propuesta de cambio de código; todavía no se aplicó.",
                            {"patch_id": patch["patch_id"], "project_id": payload.project_id, "path": payload.path,
                             "proposal_type": payload.proposal_type, "author": principal.name})
            return {"patch": patch, "execution_performed": False, "next": "Validar, solicitar revisión independiente y aplicar explícitamente."}
        except AIFabricError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc


    @router.get("/api/fabric/patches")
    async def fabric_list_patches(limit: int = 50, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "dev:read")
        try:
            return core.ai_fabric.list_patches(principal.credential_id or principal.name, limit)
        except AIFabricError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.get("/api/fabric/patches/{patch_id}")
    async def fabric_get_patch(patch_id: str, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "dev:read")
        try:
            return {"patch": core.ai_fabric.get_patch(patch_id, principal.credential_id or principal.name, admin="credentials:manage" in principal.scopes)}
        except AIFabricError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc



    @router.post("/api/fabric/patches/{patch_id}/apply")
    async def fabric_apply_patch(patch_id: str, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "dev:write")
        try:
            result = core.ai_fabric.apply_patch(patch_id, principal.credential_id or principal.name, admin="credentials:manage" in principal.scopes)
            core.store.add_event("warning", "fabric.patch_applied", "Se aplicó explícitamente un cambio previamente revisado y con hash de origen vigente.",
                            {"patch_id": patch_id, "operator": principal.name, "project_id": result["project_id"], "path": result["relative_path"]})
            return {"patch": result, "backup_created": True}
        except AIFabricError as exc:
            raise HTTPException(status_code=409 if "changed" in str(exc) or "approved" in str(exc) else 400, detail=str(exc)) from exc

    @router.post("/api/fabric/patches/{patch_id}/rollback")
    async def fabric_rollback_patch(patch_id: str, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "dev:write")
        try:
            result = core.ai_fabric.rollback_patch(patch_id, principal.credential_id or principal.name, admin="credentials:manage" in principal.scopes)
            core.store.add_event("warning", "fabric.patch_rolled_back", "Se restauró una copia de seguridad tras comprobar el hash del archivo aplicado.",
                            {"patch_id": patch_id, "operator": principal.name})
            return {"patch": result, "rollback_verified": True}
        except AIFabricError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc


    @router.get("/api/fabric/projects/{project_id}/integration-links")
    async def project_integration_links(project_id: str,
                                        principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "context:read")
        core.enforce_scope(principal, "integration:read")
        try:
            return core.project_context_federation.list_connectors(
                owner=principal.credential_id or principal.name, project_id=project_id,
            )
        except ProjectContextError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc


    @router.get("/api/fabric/projects/{project_id}/context")
    async def project_federated_context(project_id: str, q: str, limit: int = 10,
                                       objective_id: str | None = None, task_id: str | None = None,
                                       principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "context:read")
        core.enforce_scope(principal, "integration:read")
        if objective_id is not None:
            core.enforce_scope(principal, "swarm:read")
        try:
            return core.project_context_federation.search(
                owner=principal.credential_id or principal.name, project_id=project_id, query=q, limit=limit,
                objective_id=objective_id, task_id=task_id,
            )
        except ProjectContextError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc


    @router.get("/api/fabric/projects/{project_id}/relations")
    async def project_relation_list(project_id: str, objective_id: str | None = None, task_id: str | None = None,
                                    limit: int = 50, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "context:read")
        core.enforce_scope(principal, "integration:read")
        try:
            return core.project_relations.list(owner=principal.credential_id or principal.name, project_id=project_id,
                                          objective_id=objective_id, task_id=task_id, limit=limit)
        except ProjectRelationError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc


    @router.get("/api/fabric/memory/shares")
    async def fabric_memory_shares(project_id: str, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "context:share")
        try:
            return core.project_memory.list_shares(owner=principal.credential_id or principal.name, project_id=project_id)
        except ProjectMemoryError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.post("/api/fabric/memory/shares")
    async def fabric_memory_grant(payload: FabricMemoryShareInput, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "context:share")
        active_ids = {item["credential_id"] for item in core.store.list_api_credentials() if item.get("status") == "active"}
        if payload.grantee_id not in active_ids:
            raise HTTPException(status_code=400, detail="grantee_id must identify an active NODO credential.")
        try:
            return core.project_memory.grant(owner=principal.credential_id or principal.name, project_id=payload.project_id,
                                        grantee_id=payload.grantee_id, permission=payload.permission, ttl_days=payload.ttl_days)
        except ProjectMemoryError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.delete("/api/fabric/memory/shares")
    async def fabric_memory_revoke(project_id: str, grantee_id: str, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "context:share")
        try:
            return core.project_memory.revoke(owner=principal.credential_id or principal.name, project_id=project_id, grantee_id=grantee_id)
        except ProjectMemoryError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.get("/api/cloud/overview")
    async def cloud_overview(principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "cloud:read")
        return core.control_plane.overview()

    @router.get("/api/cloud/fleet")
    async def cloud_fleet_report(
        org_id: str | None = None,
        site_id: str | None = None,
        limit: int = 500,
        principal: Principal = Depends(core.require_principal),
    ) -> dict[str, Any]:
        core.enforce_scope(principal, "cloud:read")
        try:
            return core.fleet_intelligence.report(org_id=org_id, site_id=site_id, limit=limit)
        except FleetIntelligenceError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.get("/api/cloud/nodes/{node_id}/assessment")
    async def cloud_node_assessment(node_id: str, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "cloud:read")
        try:
            assessment = core.fleet_intelligence.assess_node(node_id)
        except FleetIntelligenceError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if assessment is None:
            raise HTTPException(status_code=404, detail="Node not found.")
        return {"assessment": assessment}

    @router.get("/api/cloud/snapshot")
    async def cloud_snapshot(
        org_id: str | None = None,
        site_id: str | None = None,
        principal: Principal = Depends(core.require_principal),
    ) -> dict[str, Any]:
        core.enforce_scope(principal, "cloud:read")
        try:
            result = core.control_plane.export_snapshot(org_id=org_id, site_id=site_id)
        except ControlPlaneError as exc:
            message = str(exc)
            status_code = 413 if "8 MiB" in message or "entity count" in message or "5000 nodes" in message else 400
            raise HTTPException(status_code=status_code, detail=message) from exc
        core.store.add_event("info", "cloud.snapshot_exported", "Se exportó un snapshot declarativo de la flota.", {"snapshot_cursor": result["snapshot_cursor"], "org_id": org_id, "site_id": site_id, "operator": principal.name})
        return result

    @router.get("/api/cloud/sync/status")
    async def cloud_sync_status(principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "cloud:read")
        return core.control_plane.sync_status()

    @router.get("/api/cloud/sync/changes")
    async def cloud_sync_changes(
        cursor: int = 0,
        limit: int = 100,
        org_id: str | None = None,
        site_id: str | None = None,
        principal: Principal = Depends(core.require_principal),
    ) -> dict[str, Any]:
        core.enforce_scope(principal, "cloud:read")
        try:
            return core.control_plane.get_sync_changes(cursor=cursor, limit=limit, org_id=org_id, site_id=site_id)
        except ControlPlaneError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.get("/api/cloud/organizations")
    async def cloud_organizations(principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "cloud:read")
        return {"organizations": core.control_plane.list_organizations()}

    @router.post("/api/cloud/organizations")
    async def cloud_create_organization(payload: CloudOrganizationInput, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "cloud:manage")
        try:
            item = core.control_plane.create_organization(payload.name)
        except ControlPlaneError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        core.store.add_event("info", "cloud.organization_created", "Se creó una organización del Control Plane local.", {"org_id": item["org_id"], "operator": principal.name})
        return {"organization": item}

    @router.get("/api/cloud/sites")
    async def cloud_sites(org_id: str | None = None, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "cloud:read")
        return {"sites": core.control_plane.list_sites(org_id)}

    @router.post("/api/cloud/organizations/{org_id}/sites")
    async def cloud_create_site(org_id: str, payload: CloudSiteInput, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "cloud:manage")
        try:
            site = core.control_plane.create_site(org_id, payload.name, payload.region)
        except ControlPlaneError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        core.store.add_event("info", "cloud.site_created", "Se creó un sitio del Control Plane local.", {"site_id": site["site_id"], "org_id": org_id, "operator": principal.name})
        return {"site": site}

    @router.post("/api/cloud/enrollments")
    async def cloud_create_enrollment(payload: CloudEnrollmentInviteInput, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "cloud:manage")
        try:
            invite = core.control_plane.create_enrollment_invite(payload.org_id, payload.site_id, payload.ttl_seconds)
        except ControlPlaneError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        core.store.add_event("warning", "cloud.enrollment_invite_created", "Se creó una invitación de enrolamiento de un solo uso.", {"invite_id": invite["invite_id"], "org_id": payload.org_id, "site_id": payload.site_id, "operator": principal.name})
        return {"enrollment": invite}

    @router.post("/api/cloud/enroll")
    async def cloud_enroll_node(request: Request) -> dict[str, Any]:
        raw = await core.read_bounded_body(request, 8 * 1024)
        try:
            payload = CloudEnrollInput.model_validate_json(raw)
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail="Invalid node enrollment schema.") from exc
        try:
            node = core.control_plane.enroll_node(payload.token, payload.node_id, payload.name, payload.public_key_b64, payload.software_version, payload.capabilities)
        except ControlPlaneError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        core.store.add_event("info", "cloud.node_enrolled", "Un nodo completó enrolamiento de un solo uso.", {"node_id": node["node_id"], "org_id": node["org_id"], "site_id": node["site_id"]})
        return {"node": node, "heartbeat_endpoint": "/api/cloud/heartbeat", "heartbeat_schema": "nodo.control-plane.heartbeat.v1"}

    @router.post("/api/cloud/heartbeat")
    async def cloud_heartbeat(request: Request) -> dict[str, Any]:
        raw = await core.read_bounded_body(request, 16 * 1024)
        try:
            payload = CloudHeartbeatInput.model_validate_json(raw)
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail="Invalid heartbeat schema.") from exc
        try:
            node = core.control_plane.accept_heartbeat(payload.model_dump(by_alias=True))
        except ControlPlaneError as exc:
            message = str(exc)
            status_code = 401 if "signature" in message or "unknown or revoked" in message else (409 if "stale" in message else 400)
            raise HTTPException(status_code=status_code, detail=message) from exc
        core.store.add_event("info", "cloud.node_heartbeat", "Se aceptó un heartbeat firmado de un nodo enrolado.", {"node_id": node["node_id"], "seq": node["last_seq"], "status": node["status"], "presence": node["presence"], "config_drift": node["config_drift"]})
        return {"accepted": True, "node_id": node["node_id"], "last_seq": node["last_seq"], "presence": node["presence"], "assigned_config_version": node["assigned_config_version"], "config_drift": node["config_drift"], "remote_commands_enabled": False}

    @router.get("/api/cloud/nodes")
    async def cloud_nodes(org_id: str | None = None, site_id: str | None = None, limit: int = 200, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "cloud:read")
        try:
            return {"nodes": core.control_plane.list_nodes(org_id, site_id, limit)}
        except ControlPlaneError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.get("/api/cloud/nodes/{node_id}")
    async def cloud_get_node(node_id: str, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "cloud:read")
        node = core.control_plane.get_node(node_id)
        if node is None:
            raise HTTPException(status_code=404, detail="Node not found.")
        return {"node": node}

    @router.post("/api/cloud/nodes/{node_id}/revoke")
    async def cloud_revoke_node(node_id: str, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "cloud:manage")
        if not core.control_plane.revoke_node(node_id):
            raise HTTPException(status_code=404, detail="Active node not found.")
        core.store.add_event("warning", "cloud.node_revoked", "Se revocó la identidad de un nodo.", {"node_id": node_id, "operator": principal.name})
        return {"node_id": node_id, "status": "revoked", "heartbeats_accepted": False}

    @router.post("/api/cloud/configs")
    async def cloud_create_config(request: Request, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "cloud:manage")
        raw = await core.read_bounded_body(request, 16 * 1024)
        try:
            payload = CloudConfigInput.model_validate_json(raw)
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail="Invalid node configuration schema.") from exc
        try:
            result = core.control_plane.create_config(payload.org_id, payload.config, principal.name)
        except ControlPlaneError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        core.store.add_event("info", "cloud.config_created", "Se creó una versión de configuración declarativa; no se aplicó remotamente.", {"config_id": result["config_id"], "org_id": payload.org_id, "version": result["version"], "operator": principal.name})
        return {"config": result, "remote_apply": False}

    @router.get("/api/cloud/organizations/{org_id}/configs")
    async def cloud_list_configs(org_id: str, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "cloud:read")
        try:
            return {"configs": core.control_plane.list_configs(org_id)}
        except ControlPlaneError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.post("/api/cloud/configs/{config_id}/assign")
    async def cloud_assign_config(config_id: str, payload: CloudConfigAssignmentInput, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "cloud:manage")
        try:
            result = core.control_plane.assign_config(config_id, payload.node_ids)
        except ControlPlaneError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        core.store.add_event("warning", "cloud.config_assigned", "Se asignó una configuración declarativa; ningún comando remoto fue ejecutado.", {"config_id": config_id, "node_count": result["assigned_count"], "operator": principal.name})
        return result

    @router.get("/api/cloud/nodes/{node_id}/config")
    async def cloud_get_assigned_config(node_id: str, principal: Principal = Depends(core.require_principal)) -> dict[str, Any]:
        core.enforce_scope(principal, "cloud:read")
        config = core.control_plane.get_assigned_config(node_id)
        if config is None:
            raise HTTPException(status_code=404, detail="Active node or assigned config not found.")
        return {"assignment": config}

    return router
