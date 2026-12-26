from __future__ import annotations

from pathlib import Path

import pytest

from nodo_edge.professional_ops import (
    DOMAINS,
    EXTENDED_WORKFLOW_SPECS,
    PROFESSIONAL_WORKFLOW_TOOL_DEFINITIONS,
    ProfessionalOps,
)
from nodo_edge.security import ADMIN_SCOPES, ISSUABLE_SCOPES, Policy
from nodo_edge.tool_contracts import audit_tool_registry, validate_tool_arguments
from nodo_edge.tools import TOOL_DEFINITIONS

CASES = {
    "pro_accounting_payables_aging": {"bills": [{"due_date": "2026-12-01", "amount": 100}], "as_of_date": "2026-12-12"},
    "pro_accounting_cash_flow_projection": {"opening_cash": 1000, "periods": [{"label": "P1", "inflows": 500, "outflows": 300}]},
    "pro_accounting_bank_statement_match": {"ledger": [{"reference": "R1", "amount": 100}], "statement": [{"reference": "R1", "amount": 100}]},
    "pro_accounting_invoice_line_validate": {"lines": [{"quantity": 2, "unit_price": 50, "tax_rate_pct": 21}], "declared_total": 121},
    "pro_legal_matter_deadline_matrix": {"matters": [{"matter_ref": "M1", "start_date": "2026-12-12", "days": 3, "calendar_type": "business_days", "holidays": []}]},
    "pro_legal_document_retention_due": {"records": [{"record_ref": "D1", "event_date": "2020-02-29", "retention_years": 5}], "as_of_date": "2026-12-12"},
    "pro_legal_time_billing_rollup": {"entries": [{"matter_ref": "M1", "duration_minutes": 90, "hourly_rate": 100, "billable": True}]},
    "pro_legal_matter_budget_variance": {"budget": 1000, "actual_costs": [500], "committed_costs": [200]},
    "pro_healthcare_admin_no_show_metrics": {"booked": 10, "completed": 7, "cancelled": 1, "no_show": 1},
    "pro_healthcare_admin_room_turnover_capacity": {"rooms_to_turnover": 10, "cleaning_minutes_per_room": 20, "staff_count": 2, "window_minutes": 60},
    "pro_healthcare_admin_authorization_queue": {"requests": [{"request_ref": "A1", "submitted_date": "2026-12-01", "status": "pending"}], "as_of_date": "2026-12-12", "stale_after_days": 7},
    "pro_healthcare_admin_provider_schedule_utilization": {"resources": [{"resource_ref": "R1", "available_minutes": 100, "booked_minutes": 80}]},
    "pro_architecture_drawing_scale_convert": {"scale_real_units": 100, "scale_drawing_units": 1, "measurements": [{"label": "Wall", "drawing_length": 2.5}]},
    "pro_architecture_energy_load_estimate": {"equipment": [{"name": "Lamp", "watts_each": 20, "quantity": 10, "hours_per_day": 5}], "diversity_factor": 0.8},
    "pro_architecture_window_wall_ratio": {"glazing_area_m2": 5, "gross_wall_area_m2": 20},
    "pro_architecture_project_fee_schedule": {"fee_total": 10000, "milestones": [{"name": "Design", "weight_pct": 40}, {"name": "Delivery", "weight_pct": 60}]},
    "pro_construction_concrete_volume": {"length_m": 5, "width_m": 2, "depth_m": 0.2, "count": 2, "waste_pct": 5},
    "pro_construction_change_order_valuation": {"direct_cost": 1000, "overhead_pct": 10, "profit_pct": 5, "contingency_pct": 5},
    "pro_construction_schedule_critical_path": {"tasks": [{"task_id": "A", "duration_days": 2}, {"task_id": "B", "duration_days": 3, "depends_on": ["A"]}, {"task_id": "C", "duration_days": 1, "depends_on": ["A"]}]},
    "pro_construction_equipment_utilization": {"assets": [{"asset_ref": "EQ1", "operating_hours": 8, "available_hours": 10}]},
    "pro_engineering_pump_hydraulic_power": {"flow_m3_per_hour": 10, "head_m": 20, "efficiency_pct": 70},
    "pro_engineering_tolerance_stackup": {"dimensions": [{"name": "A", "nominal": 10, "tolerance_plus": 0.1, "tolerance_minus": 0.1}, {"name": "B", "nominal": 5, "tolerance_plus": 0.05, "tolerance_minus": 0.05}]},
    "pro_engineering_bearing_life_estimate": {"dynamic_rating_n": 10000, "equivalent_load_n": 2000, "speed_rpm": 1500},
    "pro_engineering_power_energy_cost": {"power_kw": 2, "hours_per_day": 8, "days": 30, "tariff_per_kwh": 0.2},
    "pro_hr_gross_pay_estimate": {"regular_hours": 40, "overtime_hours": 5, "hourly_rate": 10, "overtime_multiplier": 1.5},
    "pro_hr_recruitment_funnel": {"stages": [{"name": "Applied", "candidate_count": 100}, {"name": "Interview", "candidate_count": 20}, {"name": "Offer", "candidate_count": 5}]},
    "pro_hr_training_compliance": {"assignments": [{"employee_ref": "E1", "course_ref": "C1", "status": "completed"}, {"employee_ref": "E2", "course_ref": "C1", "status": "assigned"}]},
    "pro_hr_absence_rate": {"scheduled_days": 20, "absent_days": 2},
    "pro_logistics_fleet_fuel_efficiency": {"distance_km": 300, "fuel_litres": 30, "fuel_price_per_litre": 1.5},
    "pro_logistics_shipment_manifest_reconcile": {"manifest": [{"item_ref": "A", "quantity": 5}], "scanned": [{"item_ref": "A", "quantity": 4}]},
    "pro_logistics_dock_schedule_conflicts": {"reservations": [{"reservation_ref": "1", "dock_ref": "D1", "start": "2026-12-12T09:00:00Z", "end": "2026-12-12T10:00:00Z"}, {"reservation_ref": "2", "dock_ref": "D1", "start": "2026-12-12T09:30:00Z", "end": "2026-12-12T11:00:00Z"}]},
    "pro_logistics_cold_chain_excursions": {"readings": [{"timestamp": "2026-12-12T09:00:00Z", "temperature_c": 8}], "minimum_c": 2, "maximum_c": 6},
    "pro_retail_basket_metrics": {"orders": 10, "revenue": 500, "units": 20},
    "pro_retail_stock_count_variance": {"system_quantity": 100, "counted_quantity": 95, "unit_cost": 3},
    "pro_retail_promotion_lift": {"baseline_units": 100, "promotion_units": 130, "baseline_revenue": 1000, "promotion_revenue": 1200},
    "pro_retail_price_floor_check": {"unit_cost": 50, "fixed_fee_per_unit": 2, "percentage_fee_pct": 5, "target_margin_pct": 20},
    "pro_manufacturing_scrap_cost": {"rejected_units": 10, "unit_cost": 5, "disposal_cost_per_unit": 1},
    "pro_manufacturing_cycle_time_capacity": {"cycle_seconds_per_unit": 30, "shift_minutes": 480, "uptime_pct": 90, "demand_units": 800},
    "pro_manufacturing_defect_pareto": {"defects": [{"category": "A", "count": 10}, {"category": "B", "count": 5}]},
    "pro_manufacturing_material_requirement_plan": {"planned_units": 100, "components": [{"item_ref": "X", "quantity_per_unit": 2, "stock_on_hand": 50, "waste_pct": 5}]},
    "pro_real_estate_mortgage_payment_estimate": {"principal": 100000, "annual_rate_pct": 6, "term_months": 240},
    "pro_real_estate_operating_expense_ratio": {"operating_expenses": 10000, "effective_gross_income": 50000},
    "pro_real_estate_lease_expiry_schedule": {"leases": [{"lease_ref": "L1", "end_date": "2026-12-20"}], "as_of_date": "2026-12-12", "notice_days": 30},
    "pro_real_estate_tenant_payment_balance": {"entries": [{"tenant_ref": "T1", "entry_type": "charge", "amount": 100}, {"tenant_ref": "T1", "entry_type": "payment", "amount": 60}]},
    "pro_hospitality_menu_food_cost": {"ingredients": [{"quantity": 2, "unit_cost": 3}], "selling_price": 20},
    "pro_hospitality_rate_parity_check": {"rates": [{"channel": "A", "rate": 100, "stay_date": "2026-12-20"}, {"channel": "B", "rate": 110, "stay_date": "2026-12-20"}], "tolerance_pct": 5},
    "pro_hospitality_staffing_demand": {"tasks": [{"task": "checkin", "units": 20, "minutes_per_unit": 5}], "available_staff": 2, "shift_minutes_per_staff": 240},
    "pro_hospitality_housekeeping_turnaround": {"rooms": 20, "minutes_per_room": 20, "staff_count": 4, "deadline_minutes": 120},
    "pro_education_ops_exam_schedule_conflicts": {"exams": [{"exam_ref": "E1", "room_ref": "R1", "cohort_ref": "C1", "start": "2026-12-12T09:00:00Z", "end": "2026-12-12T10:00:00Z"}, {"exam_ref": "E2", "room_ref": "R2", "cohort_ref": "C1", "start": "2026-12-12T09:30:00Z", "end": "2026-12-12T10:30:00Z"}]},
    "pro_education_ops_graduation_audit": {"earned_credits": 100, "required_credits": 120, "required_courses": ["A", "B"], "completed_courses": ["A"]},
    "pro_education_ops_scholarship_criteria_check": {"student_metrics": {"gpa": 8.5, "hours": 20}, "criteria": [{"field": "gpa", "operator": "gte", "value": 8}, {"field": "hours", "operator": "gte", "value": 15}]},
    "pro_education_ops_classroom_schedule_conflicts": {"classes": [{"class_ref": "C1", "room_ref": "R1", "start": "2026-12-12T09:00:00Z", "end": "2026-12-12T10:00:00Z"}, {"class_ref": "C2", "room_ref": "R1", "start": "2026-12-12T09:30:00Z", "end": "2026-12-12T10:30:00Z"}]},
    "pro_agriculture_seed_rate_estimate": {"target_plants_per_hectare": 50000, "area_hectares": 2, "germination_pct": 90, "purity_pct": 95, "seeds_per_kg": 3000},
    "pro_agriculture_nutrient_mass_balance": {"product_mass_kg": 100, "area_hectares": 2, "nutrients": {"N": 10, "P": 5}},
    "pro_agriculture_field_area_rectangle": {"length_m": 100, "width_m": 50},
    "pro_agriculture_storage_capacity": {"capacity_m3": 100, "units_stored": 20, "volume_per_unit_m3": 2},
    "pro_it_service_sla_breach_report": {"incidents": [{"incident_ref": "I1", "created_at": "2026-12-12T08:00:00Z", "sla_minutes": 120}], "as_of": "2026-12-12T10:30:00Z"},
    "pro_it_service_backup_retention_check": {"snapshots": [{"snapshot_ref": "B1", "created_date": "2026-11-01"}], "as_of_date": "2026-12-12", "retention_days": 30},
    "pro_it_service_license_seat_audit": {"purchased_seats": 10, "assigned_seats": 12, "active_seats": 8},
    "pro_it_service_patch_status_inventory": {"assets": [{"asset_ref": "S1", "severity": "critical", "patched": False}, {"asset_ref": "S2", "severity": "low", "patched": True}]},
    "pro_research_lab_linear_calibration_fit": {"standards": [{"concentration": 0, "response": 1}, {"concentration": 1, "response": 3}, {"concentration": 2, "response": 5}]},
    "pro_research_lab_uncertainty_budget": {"components": [{"name": "A", "standard_uncertainty": 0.1, "sensitivity_coefficient": 2}, {"name": "B", "standard_uncertainty": 0.2, "sensitivity_coefficient": 1}]},
    "pro_research_lab_inventory_expiry_fifo": {"batches": [{"batch_ref": "B1", "expiry_date": "2026-12-01", "quantity": 3}, {"batch_ref": "B2", "expiry_date": "2027-01-01", "quantity": 4}], "as_of_date": "2026-12-12"},
    "pro_research_lab_sample_batch_capacity": {"sample_count": 25, "slots_per_batch": 12, "control_slots_per_batch": 2},
}


@pytest.mark.parametrize("tool_name", sorted(CASES))
def test_each_extended_workflow_validates_executes_and_is_owner_audited(tmp_path: Path, tool_name: str):
    definitions = {x["name"]: x for x in TOOL_DEFINITIONS}
    validate_tool_arguments(tool_name, CASES[tool_name], definitions[tool_name])
    ops = ProfessionalOps(tmp_path / "professional.db")
    result = ops.execute(tool_name, CASES[tool_name], "owner-1")
    assert result["ok"] is True
    assert result["domain"]
    assert result["audit_event_id"].startswith("pwe_")
    assert len(result["audit_hash"]) == 64
    assert ops.execute("pro_professional_audit_verify", {}, "owner-1")["ok"] is True
    assert ops.execute("pro_professional_audit_verify", {}, "owner-2")["events_checked"] == 0


def test_critical_path_rejects_cycles_and_reports_longest_path(tmp_path: Path):
    ops = ProfessionalOps(tmp_path / "professional.db")
    result = ops.execute("pro_construction_schedule_critical_path", CASES["pro_construction_schedule_critical_path"], "owner")
    assert result["project_duration_days"] == 5
    assert result["critical_path"] == ["A", "B"]
    with pytest.raises(ValueError, match="cycle"):
        ops.execute("pro_construction_schedule_critical_path", {"tasks": [{"task_id": "A", "duration_days": 1, "depends_on": ["B"]}, {"task_id": "B", "duration_days": 1, "depends_on": ["A"]}]}, "owner")


def test_bank_match_does_not_hide_amount_mismatch_when_references_match(tmp_path: Path):
    ops = ProfessionalOps(tmp_path / "professional.db")
    result = ops.execute("pro_accounting_bank_statement_match", {"ledger": [{"reference": "R-1", "amount": 100}], "statement": [{"reference": "R-1", "amount": 90}], "tolerance": 0.01}, "owner")
    assert result["match_count"] == 1
    assert result["fully_reconciled"] is False
    assert result["amount_mismatches"][0]["amount_difference"] == 10


def test_calibration_fit_and_uncertainty_budget_are_deterministic(tmp_path: Path):
    ops = ProfessionalOps(tmp_path / "professional.db")
    fit = ops.execute("pro_research_lab_linear_calibration_fit", CASES["pro_research_lab_linear_calibration_fit"], "owner")
    assert fit["slope"] == 2 and fit["intercept"] == 1 and fit["r_squared"] == 1
    uncertainty = ops.execute("pro_research_lab_uncertainty_budget", CASES["pro_research_lab_uncertainty_budget"], "owner")
    assert uncertainty["combined_standard_uncertainty"] == pytest.approx((0.2**2 + 0.2**2) ** 0.5)


def test_new_workflows_reject_invalid_domain_inputs(tmp_path: Path):
    ops = ProfessionalOps(tmp_path / "professional.db")
    with pytest.raises(ValueError):
        ops.execute("pro_construction_schedule_critical_path", {"tasks": [{"task_id": "A", "duration_days": 1, "depends_on": ["missing"]}]}, "owner")
    with pytest.raises(ValueError):
        ops.execute("pro_engineering_pump_hydraulic_power", {"flow_m3_per_hour": 1, "head_m": 2, "efficiency_pct": 0}, "owner")
    with pytest.raises(ValueError, match="zero"):
        ops.execute("pro_engineering_pump_hydraulic_power", {"flow_m3_per_hour": 1, "head_m": 2, "efficiency_pct": 0}, "owner")
    with pytest.raises(ValueError, match="increase"):
        ops.execute("pro_hr_recruitment_funnel", {"stages": [{"name": "Applied", "candidate_count": 5}, {"name": "Offer", "candidate_count": 6}]}, "owner")
    with pytest.raises(ValueError, match="future"):
        ops.execute("pro_it_service_backup_retention_check", {"snapshots": [{"snapshot_ref": "future", "created_date": "2026-12-13"}], "as_of_date": "2026-12-12", "retention_days": 30}, "owner")
    with pytest.raises(ValueError, match="100%"):
        ops.execute("pro_agriculture_nutrient_mass_balance", {"product_mass_kg": 10, "area_hectares": 1, "nutrients": {"N": 70, "P": 40}}, "owner")


def test_tool_service_enforces_read_scope_for_extended_professional_tools(tmp_path: Path):
    from nodo_edge.storage import Store
    from nodo_edge.tools import ToolService
    from nodo_edge.security import Principal

    store = Store(tmp_path / "nodo.db")
    service = ToolService(store, Policy())
    reader = Principal("reader", frozenset({"professional:read"}))
    result = service.call("pro_accounting_cash_flow_projection", CASES["pro_accounting_cash_flow_projection"], reader)
    assert result["ok"] is True
    write_only = Principal("write-only", frozenset({"professional:write"}))
    with pytest.raises(PermissionError):
        service.call("pro_accounting_cash_flow_projection", CASES["pro_accounting_cash_flow_projection"], write_only)
