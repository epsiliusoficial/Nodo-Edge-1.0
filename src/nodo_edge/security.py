from __future__ import annotations

import hashlib
import hmac
import secrets
import re
from dataclasses import dataclass
from typing import Any

from .storage import Store
from .professional_ops_v156 import NEXT_WORKFLOW_SPECS
from .sense_tools import SENSE_TOOL_SCOPES


ADMIN_SCOPES = frozenset({
    "devices:read", "telemetry:read", "alerts:create", "alerts:read", "device:read", "device:control", "device:configure",
    "events:read", "events:manage", "connectors:read", "tools:discover", "simulation:read",
    "simulation:write", "system:read", "credentials:manage", "device:approve", "approvals:review", "approval:request",
    "trust:read", "twin:read", "replay:run", "rules:read", "rules:manage", "modbus:read",
    "sandbox:run", "mesh:read", "mesh:manage", 
    "context:read", "context:share", "federation:read", "federation:manage",
    "policy:read", "policy:manage", "observability:read",
    "knowledge:read", "knowledge:share",
    "evaluation:read", "evaluation:execute",
    "cloud:read", "cloud:manage", 
    "changeguard:read", "changeguard:manage", 
    
    "selfaudit:read", "chat-bridge:manage",
    "dev:read", "dev:write", "dev:preview", 
    "swarm:read", "swarm:work", "ai:execute",
    "studio:read", "studio:write", "dev:android",
    "notifications:read", 
    "superate:run", "superate:read",
    "integration:read", "integration:execute", "integration:approve",
    
    "cyber:read", "study:read", "utility:read",
    "professional:read", "ai:credentials:manage",
})
ISSUABLE_SCOPES = frozenset((ADMIN_SCOPES - {"credentials:manage", "device:approve", "device:configure", "approvals:review", "rules:manage", "mesh:manage", "policy:manage", "policy:read", "cloud:manage", "changeguard:manage", "selfaudit:read", "chat-bridge:manage"}) | {"dev:read", "dev:write", "dev:preview", "swarm:read", "swarm:work", "ai:execute", "approval:request", "observability:read", "changeguard:read", "studio:read", "studio:write", "dev:android", "superate:run", "superate:read", "integration:read", "integration:execute", "events:read", "events:manage", "ai:credentials:manage"})




@dataclass(frozen=True)
class Principal:
    name: str
    scopes: frozenset[str]
    credential_id: str | None = None
    account_id: str | None = None
    auth_type: str = "bearer"
    email_verified: bool = False
    owner_id: str | None = None


    @property
    def governance_owner(self) -> str:
        """Stable account/workspace namespace shared by web, REST and delegated MCP credentials."""
        return self.owner_id or self.credential_id or self.name


class Authenticator:
    """Local admin token plus revocable, hash-stored, least-privilege agent tokens."""

    def __init__(self, token: str, store: Store | None = None) -> None:
        if len(token) < 24:
            raise ValueError("API token is too short.")
        self._token = token
        self._store = store

    def authenticate(self, supplied: str | None) -> Principal | None:
        if not supplied:
            return None
        if hmac.compare_digest(supplied, self._token):
            return Principal(name="local-admin", scopes=ADMIN_SCOPES)
        if self._store is None or len(supplied) > 256:
            return None
        token_hash = hashlib.sha256(supplied.encode("utf-8")).hexdigest()
        credential = self._store.get_api_credential_by_hash(token_hash)
        if not credential:
            return None
        return Principal(
            name=f"agent:{credential['label']}",
            scopes=frozenset(credential["scopes"]),
            credential_id=credential["credential_id"],
            owner_id=credential.get("owner_id"),
        )


class CredentialManager:
    """Creates opaque agent tokens; only SHA-256 digests are persisted."""

    def __init__(self, store: Store) -> None:
        self.store = store

    def create(self, label: str, scopes: list[str], *, owner_id: str | None = None) -> dict[str, Any]:
        if not isinstance(label, str):
            raise ValueError("label must be a string.")
        label = label.strip()
        if not label or len(label) > 80:
            raise ValueError("label must contain 1 to 80 characters.")
        if not isinstance(scopes, list) or not scopes or any(not isinstance(scope, str) for scope in scopes):
            raise ValueError("At least one string scope is required.")
        if len(scopes) != len(set(scopes)):
            raise ValueError("Duplicate scopes are not allowed.")
        unknown = set(scopes) - ISSUABLE_SCOPES
        if unknown:
            raise ValueError(f"Unsupported or non-delegable scopes: {', '.join(sorted(unknown))}.")
        token = "nodo_agent_" + secrets.token_urlsafe(36)
        credential_id = "cred_" + secrets.token_hex(8)
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        if owner_id is not None:
            if not isinstance(owner_id, str) or not owner_id.strip() or len(owner_id) > 120 or any(ord(ch) < 32 for ch in owner_id):
                raise ValueError("owner_id must be a stable account/workspace identifier of at most 120 characters.")
            owner_id = owner_id.strip()
        self.store.create_api_credential(credential_id, label, digest, scopes, owner_id=owner_id)
        return {"credential_id": credential_id, "label": label, "token": token, "scopes": sorted(scopes),
                "owner_bound": owner_id is not None,
                "warning": "Copy this token now. It will not be shown again."}

    def revoke(self, credential_id: str) -> bool:
        return self.store.revoke_api_credential(credential_id)

    def list(self) -> list[dict[str, Any]]:
        return self.store.list_api_credentials()


class Policy:
    """Explicit least-privilege policy. Physical actuation is not part of NODO."""

    TOOL_SCOPES = {
        "list_devices": {"devices:read"},
        "read_temperature": {"devices:read", "telemetry:read"},
        "read_device_status": {"devices:read"},
        "get_history": {"devices:read", "telemetry:read"},
        "detect_anomaly": {"devices:read", "telemetry:read"},
        "list_mqtt_devices": {"devices:read", "connectors:read"},
        "read_mqtt_device": {"devices:read", "connectors:read", "telemetry:read"},
        "create_alert": {"alerts:create"},
        "list_connectors": {"connectors:read"},
        "get_device_health": {"devices:read", "telemetry:read"},
        "list_simulation_scenarios": {"simulation:read"},
        "run_simulation": {"simulation:write"},
        "get_runtime_diagnostics": {"system:read"},
        "nodo_tool_registry_health": {"system:read"},
        "nodo_environment_capability_probe": {"system:read"},
        "nodo_task_readiness_assess": {"system:read"},
        "nodo_tool_intelligence_recommend": {"tools:discover"},
        "nodo_tool_intelligence_evaluate": {"tools:discover"},
        "nodo_tool_quality_feedback": {"tools:discover"},
        "nodo_tool_lab_plan": {"tools:discover"},
        "nodo_tool_search": {"tools:discover"},
        "nodo_tool_describe": {"tools:discover"},
        "nodo_capability_benchmark_run": {"evaluation:execute"},
        "nodo_tool_evolution_assess": {"evaluation:execute"},
        "nodo_tool_evolution_benchmark_run": {"evaluation:execute"},
        "nodo_tool_evolution_history": {"evaluation:execute"},
        "nodo_tool_evolution_compare": {"evaluation:execute"},
        "nodo_metoll_inspect": {"superate:read"},
        "nodo_metoll_history": {"superate:read"},
        "nodo_metoll_audit_verify": {"superate:read"},
        "nodo_superate_list": {"superate:read"},
        "nodo_superate_run": {"superate:run"},
        "nodo_superate_history": {"superate:read"},
        "nodo_superate_capability_plan": {"superate:read"},
        "nodo_superate_audit_verify": {"superate:read"},
        "nodo_superate_evolution_plan": {"superate:read"},
        "nodo_superate_evolution_report": {"superate:read"},
        "nodo_superate_version_diff": {"superate:read"},
        "nodo_superate_evolution_benchmark_compare": {"superate:read"},
        "nodo_superate_extension_compare_versions": {"superate:read", "sandbox:run"},
        "nodo_superate_extension_test_history": {"superate:read"},
        "nodo_superate_extension_adversarial_history": {"superate:read"},
        "nodo_superate_extension_run": {"superate:run", "sandbox:run"},
        "nodo_superate_extension_list": {"superate:read"},
        "nodo_superate_extension_audit_verify": {"superate:read"},
        "nodo_project_context_federated_search": {"context:read", "integration:read"},
        "nodo_project_relations_list": {"context:read", "integration:read"},
        "nodo_project_knowledge_graph_query": {"knowledge:read", "context:read", "integration:read", "swarm:read"},
        "nodo_project_knowledge_graph_provenance": {"knowledge:read"},
        "nodo_project_knowledge_graph_health": {"knowledge:read"},
        "nodo_project_memory_share": {"context:share"},
        "nodo_project_memory_unshare": {"context:share"},
        "nodo_project_memory_share_list": {"context:share"},
        "nodo_ai_workflow_dispatch": {"ai:execute"},
        "nodo_ai_response_council": {"ai:execute"},
        "nodo_ai_blind_eval_review_report": {"evaluation:read"},
        "nodo_ai_debate_execute": {"ai:execute"},
        "nodo_ai_claim_review_dispatch": {"ai:execute"},
        "dev_material_texture_generate": {"dev:write"},
        "dev_2d_atlas_generate": {"dev:write"},
        "dev_2d_autotile_generate": {"dev:write"},
        "dev_graphics_pipeline_plan": {"dev:write"},
        "dev_2d_background_generate": {"dev:write"},
        "dev_terrain_generate": {"dev:write"},
        "dev_graphics_profile_generate": {"dev:write"},
        "dev_2d_level_layout_generate": {"dev:write"},
        "dev_3d_scene_blockout_generate": {"dev:write"},
        "dev_shader_recipe_generate": {"dev:write"},
        "dev_model_lod_plan": {"dev:write"},
        "dev_graphics_prompt_generate": {"dev:read"},
        "dev_2d_sprite_sheet_generate": {"dev:write"},
        "dev_3d_prop_forge_generate": {"dev:write"},
        "dev_3d_rig_blueprint_generate": {"dev:write"},
        "dev_3d_world_partition_plan": {"dev:write"},
        "dev_graphics_budget_plan": {"dev:write"},
        "dev_2d_blob_autotile_generate": {"dev:write"},
        "dev_graphics_style_bible_generate": {"dev:write"},
        "dev_3d_mesh_repair": {"dev:write"},
        "dev_2d_tiled_map_package_generate": {"dev:write"},
        "dev_3d_uv_projection_generate": {"dev:write"},
        "studio_scene_create": {"studio:write"},
        "studio_scene_read": {"studio:read"},
        "studio_scene_edit": {"studio:write"},
        "studio_asset_variant_generate": {"studio:write"},
        "studio_engine_scan": {"studio:read"},
        "studio_project_snapshot": {"studio:read"},
        "dev_mod_workspace_create": {"dev:write"},
        "dev_mod_bedrock_pack_build": {"dev:write"},
        "dev_mod_package_build": {"dev:write"},
        "dev_mod_asset_stage": {"dev:write"},
        "dev_storyboard_generate": {"dev:write"},
        "dev_story_animation_plan": {"dev:write"},
        "dev_story_visual_prompt_generate": {"dev:write"},
        "dev_story_package_export": {"dev:write"},
        "dev_2d_animation_pipeline_generate": {"dev:write"},
        "dev_3d_rig_pipeline_export": {"dev:write"},
        "dev_scene_lighting_plan_generate": {"dev:write"},
        "dev_material_suite_generate": {"dev:write"},
        "dev_story_dialogue_graph_generate": {"dev:write"},
        "dev_cinematic_delivery_package_generate": {"dev:write"},
        "dev_mod_safe_install_stage": {"dev:write"},
        "dev_3d_production_blueprint_generate": {"dev:write"},
        "dev_2d_atlas_layout_generate": {"dev:write"},
        "dev_3d_lod_manifest_generate": {"dev:write"},
        "dev_mod_release_manifest_generate": {"dev:write"},
        "request_approval": {"approval:request"},
        "get_device_twin": {"twin:read"},
        "verify_trust_chain": {"trust:read"},
        "replay_mqtt_history": {"replay:run"},
        "list_modbus_devices": {"modbus:read"},
        "read_modbus_device": {"modbus:read"},
        "verify_connector_identity": {"connectors:read"},
        "search_knowledge_graph": {"knowledge:read"},
        "dev_project_list": {"dev:read"},
        "dev_project_create": {"dev:write"},
        "dev_project_files": {"dev:read"},
        "dev_project_search": {"dev:read"},
        "dev_file_diff": {"dev:read"},
        "dev_file_validate": {"dev:read"},
        "dev_file_read": {"dev:read"},
        "dev_file_write": {"dev:write"},
        "dev_patch_apply": {"dev:write"},
        "dev_patch_restore": {"dev:write"},
        "dev_prompt_generate": {"dev:read"},
        "dev_preview_start": {"dev:preview"},
        "dev_preview_capture": {"dev:preview"},
        "dev_preview_stop": {"dev:preview"},
        "dev_environment_probe": {"dev:read"},
        "dev_android_environment": {"dev:android"},
        "dev_android_project_create": {"dev:android"},
        "dev_android_build": {"dev:android"},
        "dev_android_devices": {"dev:android"},
        "dev_android_emulators": {"dev:android"},
        "dev_android_emulator_start": {"dev:android"},
        "dev_android_emulator_stop": {"dev:android"},
        "dev_android_install": {"dev:android"},
        "dev_android_launch": {"dev:android"},
        "dev_android_capture": {"dev:android"},
        "dev_android_ui_test": {"dev:android"},
        "dev_android_smoke_test": {"dev:android"},
        "dev_android_logcat_errors": {"dev:android"},
        "dev_android_remote_status": {"dev:android"},
        "dev_android_auto_pipeline": {"dev:android"},
        "viewcode_change_propose": {"dev:write"},
        "dev_blender_bridge_configure": {"dev:write"},
        "nodo_apps_connector_search": {"connectors:read"},
        "nodo_skills_search": {"tools:discover"},
        "nodo_skills_get": {"tools:discover"},
        "nodo_skills_stats": {"tools:discover"},
        "dev_device_agent_configure": {"device:configure"},
        "dev_device_agent_status": {"dev:read"},
        "dev_device_agent_catalog": {"dev:read"},
        "dev_device_agent_execute": {"device:control"},
        "dev_device_agent_action_status": {"device:control"},
        "dev_device_agent_register_app": {"device:control"},
        "dev_blender_bridge_status": {"dev:read"},
        "dev_blender_scene_apply": {"dev:write"},
        "dev_blender_asset_review": {"dev:write"},
        "dev_blender_asset_export": {"dev:write"},
        "dev_model_generate": {"dev:write"},
        "nodo_repair_candidate_generate": {"dev:write"},
        "nodo_repair_cycle_prepare": {"dev:write"},
        "nodo_repair_cycle_apply": {"dev:write"},
        "nodo_repair_cycle_rollback": {"dev:write"},
        "dev_project_qa_sandbox_run": {"dev:write", "sandbox:run"},
        "dev_ui_e2e_suite_generate": {"dev:write"},
        "dev_runtime_probe_script": {"dev:preview"},
        "nodo_objective_plan": {"swarm:work"},
        "nodo_objective_get": {"swarm:read"},
        "nodo_trust_resource": {"trust:read"},
        "nodo_trust_agent": {"trust:read"},
        "nodo_trust_agent_leaderboard": {"trust:read"},
        "nodo_integration_list": {"integration:read"},
        "nodo_integration_describe": {"integration:read"},
        "nodo_integration_prepare": {"integration:execute"},
        "nodo_integration_approve": {"integration:approve"},
        "nodo_integration_execute": {"integration:execute"},
        "nodo_integration_records_search": {"integration:read"},
        "nodo_integration_changes_list": {"integration:read"},
        "nodo_integration_history": {"integration:read"},
        "nodo_integration_contract_test_plan": {"integration:read"},
        "nodo_integration_compatibility_diff": {"integration:read"},
        # v1.7.0: signed agent adapter runtime via MCP.
        "nodo_agent_runtime_status": {"tools:discover"},
        "nodo_agent_runtime_run": {"sandbox:run", "evaluation:execute"},
        "nodo_agent_runtime_runs": {"evaluation:read"},
        "nodo_agent_runtime_benchmark": {"sandbox:run", "evaluation:execute"},
        "nodo_agent_runtime_benchmarks": {"evaluation:read"},
        "nodo_agent_runtime_benchmark_compare": {"evaluation:read"},
        # v1.50.0: local defensive cybersecurity and academic productivity utilities.
        "cyber_project_secret_scan": {"cyber:read"},
        "cyber_dependency_inventory": {"cyber:read"},
        "cyber_security_headers_review": {"cyber:read"},
        "cyber_hash_project_file": {"cyber:read"},
        "cyber_threat_model": {"cyber:read"},
        "cyber_incident_triage": {"cyber:read"},
        "cyber_authorized_lab_plan": {"cyber:read"},
        "study_notes_summary": {"study:read"},
        "study_flashcards_generate": {"study:read"},
        "study_quiz_generate": {"study:read"},
        "study_citation_format": {"study:read"},
        "study_plan_create": {"study:read"},
        "study_grade_calculate": {"study:read"},
        "study_math_calculate": {"study:read"},
        "study_research_outline": {"study:read"},
        "utility_unit_convert": {"utility:read"},
        "utility_text_analyze": {"utility:read"},
        "cyber_static_code_audit": {"cyber:read"},
        "cyber_configuration_audit": {"cyber:read"},
        "cyber_lab_exercise": {"cyber:read"},
        "cyber_lab_exercise_review": {"cyber:read"},
        "cyber_project_risk_assessment": {"cyber:read"},
        "cyber_patch_preview": {"cyber:read"},
        "cyber_verification_plan": {"cyber:read"},
        "study_spaced_review_schedule": {"study:read"},
        "study_assignment_rubric": {"study:read"},
        "study_dataset_profile": {"study:read"},
    }

    # v1.53.0: profession-specific persistent operational workspaces.
    for _domain in ("accounting", "legal", "healthcare_admin", "architecture", "construction", "engineering", "hr", "logistics", "retail", "manufacturing", "real_estate", "hospitality", "education_ops", "agriculture", "it_service", "research_lab"):
        for _action in ("get", "list", "report", "export"):
            TOOL_SCOPES[f"pro_{_domain}_{_action}"] = {"professional:read"}
    del _domain, _action

    # v1.54.0: domain-specific deterministic professional capabilities.
    _PROFESSIONAL_WORKFLOW_ACTIONS = {
        "accounting": ("invoice_totals", "ledger_reconcile", "receivables_aging", "tax_summary"),
        "legal": ("deadline_schedule", "conflict_check", "checklist_validate"),
        "healthcare_admin": ("appointment_conflicts", "claim_validate", "waitlist_fifo", "capacity_plan"),
        "architecture": ("area_schedule", "material_takeoff", "revision_compare", "room_fit"),
        "construction": ("boq_estimate", "progress_variance", "rfi_aging", "safety_checklist"),
        "engineering": ("maintenance_due", "asset_criticality", "calibration_due", "spare_parts_reorder"),
        "hr": ("timesheet_validate", "leave_balance", "onboarding_gaps", "shift_coverage"),
        "logistics": ("load_utilization", "shipment_eta", "inventory_reorder", "delivery_exceptions"),
        "retail": ("gross_margin", "reorder_plan", "sales_variance", "return_rate"),
        "manufacturing": ("oee", "yield", "downtime_analysis"),
        "real_estate": ("rental_yield", "lease_escalation", "vacancy_metrics", "maintenance_reserve"),
        "hospitality": ("revpar", "occupancy", "booking_conflicts", "housekeeping_load"),
        "education_ops": ("gradebook", "attendance", "room_capacity", "workload"),
        "agriculture": ("plant_population", "irrigation_volume", "yield_estimate", "harvest_loss"),
        "it_service": ("sla_clock", "incident_priority", "change_risk", "capacity_utilization"),
        "research_lab": ("dilution", "replicate_stats", "instrument_availability"),
    }
    for _domain, _actions in _PROFESSIONAL_WORKFLOW_ACTIONS.items():
        for _action in _actions:
            TOOL_SCOPES[f"pro_{_domain}_{_action}"] = {"professional:read"}
    # v1.55.0: extended deterministic workflows; all are read-scope calculations
    # over caller-supplied data and do not connect to external systems.
    _EXTENDED_PROFESSIONAL_WORKFLOW_ACTIONS = {
        "accounting": ("payables_aging", "cash_flow_projection", "bank_statement_match", "invoice_line_validate"),
        "legal": ("matter_deadline_matrix", "document_retention_due", "time_billing_rollup", "matter_budget_variance"),
        "healthcare_admin": ("no_show_metrics", "room_turnover_capacity", "authorization_queue", "provider_schedule_utilization"),
        "architecture": ("drawing_scale_convert", "energy_load_estimate", "window_wall_ratio", "project_fee_schedule"),
        "construction": ("concrete_volume", "change_order_valuation", "schedule_critical_path", "equipment_utilization"),
        "engineering": ("pump_hydraulic_power", "tolerance_stackup", "bearing_life_estimate", "power_energy_cost"),
        "hr": ("gross_pay_estimate", "recruitment_funnel", "training_compliance", "absence_rate"),
        "logistics": ("fleet_fuel_efficiency", "shipment_manifest_reconcile", "dock_schedule_conflicts", "cold_chain_excursions"),
        "retail": ("basket_metrics", "stock_count_variance", "promotion_lift", "price_floor_check"),
        "manufacturing": ("scrap_cost", "cycle_time_capacity", "defect_pareto", "material_requirement_plan"),
        "real_estate": ("mortgage_payment_estimate", "operating_expense_ratio", "lease_expiry_schedule", "tenant_payment_balance"),
        "hospitality": ("menu_food_cost", "rate_parity_check", "staffing_demand", "housekeeping_turnaround"),
        "education_ops": ("exam_schedule_conflicts", "graduation_audit", "scholarship_criteria_check", "classroom_schedule_conflicts"),
        "agriculture": ("seed_rate_estimate", "nutrient_mass_balance", "field_area_rectangle", "storage_capacity"),
        "it_service": ("sla_breach_report", "backup_retention_check", "license_seat_audit", "patch_status_inventory"),
        "research_lab": ("linear_calibration_fit", "uncertainty_budget", "inventory_expiry_fifo", "sample_batch_capacity"),
    }
    for _domain, _actions in _EXTENDED_PROFESSIONAL_WORKFLOW_ACTIONS.items():
        for _action in _actions:
            TOOL_SCOPES[f"pro_{_domain}_{_action}"] = {"professional:read"}
    del _EXTENDED_PROFESSIONAL_WORKFLOW_ACTIONS

    # v1.56.0: additional sector-specific local calculations; all are read-only.
    for _domain, _specs in NEXT_WORKFLOW_SPECS.items():
        for _spec in _specs:
            TOOL_SCOPES[f"pro_{_domain}_{_spec['action']}"] = {"professional:read"}
    del _specs, _spec
    TOOL_SCOPES.update(SENSE_TOOL_SCOPES)

    TOOL_SCOPES["pro_workflow_catalog_search"] = {"professional:read"}
    TOOL_SCOPES["pro_workflow_catalog_get"] = {"professional:read"}
    TOOL_SCOPES["pro_workflow_recipe_search"] = {"professional:read"}
    TOOL_SCOPES["pro_workflow_recipe_get"] = {"professional:read"}
    TOOL_SCOPES["pro_workflow_recipe_build"] = {"professional:read"}
    TOOL_SCOPES["pro_workflow_preview"] = {"professional:read"}
    TOOL_SCOPES["pro_workflow_run"] = {"professional:read"}
    TOOL_SCOPES["pro_professional_audit_trail"] = {"professional:read"}
    TOOL_SCOPES["pro_professional_audit_verify"] = {"professional:read"}
    del _domain, _action, _actions, _PROFESSIONAL_WORKFLOW_ACTIONS

    ALLOWED_TOOLS = frozenset(TOOL_SCOPES)

    def authorize(self, tool_name: str, scopes: frozenset[str]) -> tuple[bool, str]:
        required = self.TOOL_SCOPES.get(tool_name)
        if required is None and isinstance(tool_name, str) and re.fullmatch(r"superate_[a-z][a-z0-9_]{1,31}_[a-f0-9]{8}", tool_name):
            required = {"superate:run"}
        if required is None:
            return False, "Tool is not in the NODO allow-list."
        missing = required - scopes
        if missing:
            return False, f"Missing permission scopes: {', '.join(sorted(missing))}."
        return True, "Authorized by local least-privilege policy."
