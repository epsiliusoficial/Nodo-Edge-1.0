from __future__ import annotations

from pathlib import Path

import pytest

from nodo_edge.professional_ops import (
    DOMAINS,
    NEXT_WORKFLOW_SPECS,
    PROFESSIONAL_PIPELINE_TOOL_DEFINITIONS,
    PROFESSIONAL_WORKFLOW_TOOL_DEFINITIONS,
    ProfessionalOps,
)
from nodo_edge.security import ADMIN_SCOPES, ISSUABLE_SCOPES, Policy
from nodo_edge.tool_contracts import audit_tool_registry, validate_tool_arguments
from nodo_edge.tools import TOOL_DEFINITIONS

CASES = {
    "pro_accounting_cashbook_rollforward": {"opening_balance": 100, "entries": [{"date": "2026-12-01", "direction": "inflow", "amount": 50}, {"date": "2026-12-02", "direction": "outflow", "amount": 20}]},
    "pro_accounting_duplicate_invoice_screen": {"invoices": [{"supplier_ref": "S1", "invoice_number": "A-1", "amount": 10}, {"supplier_ref": "s1", "invoice_number": " a-1 ", "amount": 10}]},
    "pro_accounting_payment_allocation_plan": {"payment_amount": 150, "strategy": "oldest_due_first", "invoices": [{"invoice_ref": "I1", "balance": 100, "due_date": "2026-11-01"}, {"invoice_ref": "I2", "balance": 100, "due_date": "2026-12-01"}]},
    "pro_accounting_period_close_control_check": {"controls": [{"control_id": "bank", "status": "complete", "blocking": True}, {"control_id": "tax", "status": "pending", "blocking": True}]},
    "pro_legal_retainer_balance_rollup": {"opening_balance": 1000, "replenishments": [100], "fees": [200], "expenses": [50]},
    "pro_legal_obligation_due_register": {"obligations": [{"obligation_ref": "O1", "due_date": "2026-12-01", "status": "open"}], "as_of_date": "2026-12-12"},
    "pro_legal_deadline_proximity_conflicts": {"deadlines": [{"matter_ref": "M1", "due_date": "2026-12-12"}, {"matter_ref": "M2", "due_date": "2026-12-14"}], "window_days": 3},
    "pro_legal_evidence_manifest_integrity": {"items": [{"evidence_ref": "E1", "sha256": "a" * 64}]},
    "pro_healthcare_admin_referral_queue_age": {"referrals": [{"referral_ref": "R1", "received_date": "2026-12-01", "status": "pending"}], "as_of_date": "2026-12-12"},
    "pro_healthcare_admin_bed_turnover_capacity": {"beds_to_turnover": 4, "minutes_per_bed": 30, "staff_count": 2, "window_minutes": 60, "beds_per_staff_parallel": 1},
    "pro_healthcare_admin_claim_duplicate_screen": {"claims": [{"claim_ref": "C1", "member_ref": "M1", "provider_ref": "P1", "service_date": "2026-12-01", "amount": 100}, {"claim_ref": "C2", "member_ref": "M1", "provider_ref": "P1", "service_date": "2026-12-01", "amount": 100}]},
    "pro_healthcare_admin_staff_skill_mix_gap": {"requirements": [{"skill": "RN", "required": 2}], "available": [{"skill": "RN", "count": 1}]},
    "pro_architecture_space_program_area_check": {"spaces": [{"space_ref": "R1", "required_area_m2": 20, "designed_area_m2": 18}]},
    "pro_architecture_fixture_schedule_reconcile": {"specified": [{"fixture_ref": "F1", "quantity": 10}], "installed": [{"fixture_ref": "F1", "quantity": 8}]},
    "pro_architecture_orientation_glazing_summary": {"facades": [{"orientation": "N", "glazing_area_m2": 4}, {"orientation": "S", "glazing_area_m2": 6}]},
    "pro_architecture_room_occupancy_load": {"spaces": [{"space_ref": "A", "area_m2": 100, "m2_per_person": 5}]},
    "pro_construction_labor_productivity_rollup": {"entries": [{"work_item": "Brick", "completed_quantity": 100, "labor_hours": 10, "unit": "m2"}]},
    "pro_construction_equipment_fuel_cost": {"assets": [{"asset_ref": "EQ1", "operating_hours": 5, "litres_per_hour": 3}], "fuel_price_per_litre": 1.5},
    "pro_construction_subcontractor_certificate_estimate": {"measured_work_value": 1000, "previously_certified": 400, "retention_pct": 5, "advance_recovery": 20, "deductions": [10]},
    "pro_construction_concrete_delivery_reconcile": {"tickets": [{"ticket_ref": "T1", "ordered_m3": 10, "delivered_m3": 10, "rejected_m3": 1}]},
    "pro_engineering_thermal_expansion": {"coefficient_per_c": 0.000012, "length_m": 10, "temperature_change_c": 50},
    "pro_engineering_shaft_power_torque": {"power_kw": 10, "speed_rpm": 1500},
    "pro_engineering_pipe_reynolds_number": {"density_kg_m3": 1000, "velocity_m_s": 1, "diameter_m": 0.1, "dynamic_viscosity_pa_s": 0.001},
    "pro_engineering_pipe_darcy_pressure_loss": {"friction_factor": 0.02, "length_m": 100, "diameter_m": 0.1, "velocity_m_s": 2, "density_kg_m3": 1000, "minor_loss_k": 1},
    "pro_hr_fte_requirement_estimate": {"workload_hours": 300, "productive_hours_per_fte": 150, "availability_pct": 90},
    "pro_hr_employee_turnover_rate": {"separations": 2, "average_headcount": 100, "period_label": "Q4"},
    "pro_hr_shift_rest_gap_check": {"shifts": [{"employee_ref": "E1", "start": "2026-12-10T08:00:00Z", "end": "2026-12-10T16:00:00Z"}, {"employee_ref": "E1", "start": "2026-12-11T08:00:00Z", "end": "2026-12-11T16:00:00Z"}], "minimum_rest_hours": 12},
    "pro_hr_headcount_cost_projection": {"headcount": 10, "cost_per_employee_per_period": 1000, "periods": 12},
    "pro_logistics_order_fill_rate": {"orders": [{"order_ref": "O1", "ordered_units": 10, "fulfilled_units": 8}]},
    "pro_logistics_pallet_cube_utilization": {"pallet_length_m": 1.2, "pallet_width_m": 1, "pallet_height_m": 1.5, "cargo_items": [{"length_m": 0.5, "width_m": 0.5, "height_m": 0.5, "quantity": 4}]},
    "pro_logistics_route_leg_distance_rollup": {"legs": [{"from_ref": "A", "to_ref": "B", "distance_km": 10, "duration_minutes": 15}]},
    "pro_logistics_picking_productivity": {"picked_units": 100, "picked_lines": 20, "labor_hours": 5},
    "pro_retail_sell_through_rate": {"units_received": 100, "units_sold": 60},
    "pro_retail_abc_inventory_classification": {"items": [{"item_ref": "A", "annual_units": 10, "unit_cost": 100}, {"item_ref": "B", "annual_units": 10, "unit_cost": 10}], "a_threshold_pct": 70, "b_threshold_pct": 90},
    "pro_retail_inventory_shrinkage": {"book_quantity": 100, "physical_quantity": 95, "unit_cost": 2},
    "pro_retail_stock_cover_days": {"stock_units": 100, "average_daily_demand": 10},
    "pro_manufacturing_takt_time_estimate": {"available_seconds": 3600, "demand_units": 120},
    "pro_manufacturing_first_pass_yield": {"input_units": 100, "passed_first_time": 90, "reworked_units": 5},
    "pro_manufacturing_process_capability_cp_cpk": {"measurements": [9.9, 10.0, 10.1, 10.0], "lower_spec": 9, "upper_spec": 11},
    "pro_manufacturing_line_balance_efficiency": {"stations": [{"station_ref": "S1", "task_times_seconds": [10, 20]}, {"station_ref": "S2", "task_times_seconds": [25]}], "target_cycle_seconds": 30},
    "pro_real_estate_capitalization_rate": {"net_operating_income": 10000, "property_value": 100000},
    "pro_real_estate_cash_on_cash_return": {"annual_cash_flow": 5000, "cash_invested": 50000},
    "pro_real_estate_tenant_ledger_reconcile": {"entries": [{"tenant_ref": "T1", "entry_type": "charge", "amount": 100}, {"tenant_ref": "T1", "entry_type": "payment", "amount": 80}]},
    "pro_real_estate_maintenance_response_sla": {"requests": [{"request_ref": "R1", "created_at": "2026-12-12T08:00:00Z", "first_response_at": "2026-12-12T09:00:00Z"}], "target_minutes": 30},
    "pro_hospitality_average_daily_rate": {"room_revenue": 1000, "sold_room_nights": 10},
    "pro_hospitality_cancellation_no_show_rate": {"reservations": 100, "cancelled": 5, "no_show": 2},
    "pro_hospitality_food_batch_scale": {"base_covers": 10, "target_covers": 25, "ingredients": [{"ingredient": "Rice", "quantity": 1, "unit": "kg"}]},
    "pro_hospitality_labor_cost_ratio": {"labor_cost": 2000, "revenue": 10000},
    "pro_education_ops_course_completion_rate": {"courses": [{"course_ref": "C1", "enrolled": 20, "completed": 18}]},
    "pro_education_ops_student_teacher_ratio": {"cohorts": [{"cohort_ref": "A", "students": 30, "teachers": 2}]},
    "pro_education_ops_credit_load_audit": {"students": [{"student_ref": "S1", "credits": 15}], "minimum_credits": 12, "maximum_credits": 24},
    "pro_education_ops_tuition_balance_rollup": {"entries": [{"student_ref": "S1", "entry_type": "charge", "amount": 500}, {"student_ref": "S1", "entry_type": "payment", "amount": 200}]},
    "pro_agriculture_rainwater_harvest_estimate": {"catchment_area_m2": 100, "rainfall_mm": 20, "runoff_coefficient": 0.8},
    "pro_agriculture_fertilizer_application_cost": {"rate_kg_per_hectare": 100, "area_hectares": 2, "price_per_kg": 1.5},
    "pro_agriculture_field_operation_capacity": {"area_hectares": 10, "working_width_m": 5, "speed_km_h": 8, "field_efficiency_pct": 80},
    "pro_agriculture_harvest_maturity_window": {"lots": [{"lot_ref": "L1", "target_date": "2026-12-15"}], "as_of_date": "2026-12-12", "window_days": 5},
    "pro_it_service_mttr_mtbf_metrics": {"observation_hours": 720, "incidents": [{"incident_ref": "I1", "repair_hours": 2}, {"incident_ref": "I2", "repair_hours": 4}]},
    "pro_it_service_incident_duplicate_fingerprint": {"incidents": [{"incident_ref": "I1", "asset_ref": "A", "category": "network", "summary_key": "link down"}, {"incident_ref": "I2", "asset_ref": "a", "category": "NETWORK", "summary_key": "link down"}]},
    "pro_it_service_storage_growth_projection": {"current_gb": 100, "growth_gb_per_period": 5, "periods": 12},
    "pro_it_service_service_availability": {"observation_minutes": 1000, "downtime_minutes": 5},
    "pro_research_lab_molar_solution_mass": {"molarity_mol_l": 0.1, "volume_l": 1, "molar_mass_g_mol": 58.44},
    "pro_research_lab_serial_dilution_series": {"stock_concentration": 100, "dilution_factors": [0.1, 0.1, 0.5]},
    "pro_research_lab_calibration_drift_check": {"readings": [{"timestamp": "2026-12-01T00:00:00Z", "response": 10}, {"timestamp": "2026-12-12T00:00:00Z", "response": 10.5}], "tolerance_pct": 10},
    "pro_research_lab_qc_control_limits": {"baseline": [9, 10, 11, 10, 10], "observations": [10, 20]},
}


def test_every_v156_operation_executes_and_is_hash_audited(tmp_path: Path):
    ops = ProfessionalOps(tmp_path / "professional.db")
    for name, arguments in CASES.items():
        result = ops.execute(name, arguments, "owner-1")
        assert result["ok"] is True, name
        assert result["audit_event_id"].startswith("pwe_"), name
        assert len(result["audit_hash"]) == 64, name
    verification = ops.execute("pro_professional_audit_verify", {}, "owner-1")
    assert verification["ok"] is True
    assert verification["events_checked"] == 64


def test_professional_pipeline_chains_typed_scalar_outputs_after_preview(tmp_path: Path):
    ops = ProfessionalOps(tmp_path / "professional.db")
    steps = [
        {"step_id": "invoice_total", "tool_name": "pro_accounting_invoice_totals", "arguments": {"lines": [{"quantity": 2, "unit_price": 10, "tax_rate_pct": 0}]}},
        {"step_id": "invoice_check", "tool_name": "pro_accounting_invoice_line_validate", "arguments": {"lines": [{"quantity": 2, "unit_price": 10, "tax_rate_pct": 0}], "declared_total": {"$from": "invoice_total", "$path": "total"}}},
    ]
    preview = ops.execute("pro_workflow_preview", {"steps": steps}, "owner-1")
    assert preview["ok"] and preview["execution_performed"] is False
    assert preview["reference_count"] == 1
    run = ops.execute("pro_workflow_run", {"steps": steps, "expected_plan_sha256": preview["plan_sha256"]}, "owner-1")
    assert run["ok"] is True
    assert run["completed_steps"] == 2
    assert run["results"][1]["result"]["valid"] is True
    assert run["external_systems_changed"] is False
    assert ops.execute("pro_professional_audit_verify", {}, "owner-1")["ok"] is True


def test_professional_pipeline_rejects_mutations_forward_refs_and_stale_hash(tmp_path: Path):
    ops = ProfessionalOps(tmp_path / "professional.db")
    forbidden = [{"step_id": "write_record", "tool_name": "pro_accounting_create", "arguments": {"record_type": "invoice", "data": {}}}]
    with pytest.raises(ValueError, match="not allowed"):
        ops.execute("pro_workflow_preview", {"steps": forbidden}, "owner-1")
    forward = [
        {"step_id": "first_step", "tool_name": "pro_accounting_invoice_line_validate", "arguments": {"lines": [{"quantity": 1, "unit_price": 1}], "declared_total": {"$from": "later_step", "$path": "total"}}},
        {"step_id": "later_step", "tool_name": "pro_accounting_invoice_totals", "arguments": {"lines": [{"quantity": 1, "unit_price": 1}]}},
    ]
    with pytest.raises(ValueError, match="earlier step"):
        ops.execute("pro_workflow_preview", {"steps": forward}, "owner-1")
    clean = [{"step_id": "simple_step", "tool_name": "pro_accounting_invoice_totals", "arguments": {"lines": [{"quantity": 1, "unit_price": 1}]}}]
    ops.execute("pro_workflow_preview", {"steps": clean}, "owner-1")
    with pytest.raises(ValueError, match="fingerprint mismatch"):
        ops.execute("pro_workflow_run", {"steps": clean, "expected_plan_sha256": "0" * 64}, "owner-1")
    bad_path = [
        {"step_id": "one", "tool_name": "pro_accounting_cash_flow_projection", "arguments": {"opening_cash": 100, "periods": [{"label": "P1", "inflows": 0, "outflows": 0}]}},
        {"step_id": "two", "tool_name": "pro_accounting_invoice_line_validate", "arguments": {"lines": [{"quantity": 1, "unit_price": 1}], "declared_total": {"$from": "one", "$path": "periods.0"}}},
    ]
    p = ops.execute("pro_workflow_preview", {"steps": bad_path}, "owner-1")
    failed = ops.execute("pro_workflow_run", {"steps": bad_path, "expected_plan_sha256": p["plan_sha256"]}, "owner-1")
    assert failed["ok"] is False and "scalar" in failed["error"]


def test_sensitive_or_external_tools_are_not_pipeline_callable(tmp_path: Path):
    ops = ProfessionalOps(tmp_path / "professional.db")
    for tool_name in ("pro_legal_evidence_append", "pro_manufacturing_batch_trace", "pro_research_lab_sample_trace", "pro_accounting_export", "nodo_integration_execute"):
        steps = [{"step_id": "blocked_tool", "tool_name": tool_name, "arguments": {}}]
        with pytest.raises(ValueError, match="not allowed"):
            ops.execute("pro_workflow_preview", {"steps": steps}, "owner-1")


def test_tool_service_enforces_professional_read_scope_for_v156_pipeline(tmp_path: Path):
    from nodo_edge.storage import Store
    from nodo_edge.tools import ToolService
    from nodo_edge.security import Principal

    service = ToolService(Store(tmp_path / "nodo.db"), Policy())
    steps = [{"step_id": "total", "tool_name": "pro_accounting_invoice_totals", "arguments": {"lines": [{"quantity": 1, "unit_price": 10}]}}]
    reader = Principal("reader", frozenset({"professional:read"}))
    result = service.call("pro_workflow_preview", {"steps": steps}, reader)
    assert result["ok"] is True
    write_only = Principal("writer", frozenset({"professional:write"}))
    with pytest.raises(PermissionError):
        service.call("pro_workflow_preview", {"steps": steps}, write_only)
