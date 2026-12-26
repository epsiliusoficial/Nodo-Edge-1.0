from __future__ import annotations

from pathlib import Path

import pytest

from nodo_edge.professional_ops import (
    DOMAINS,
    PROFESSIONAL_TOOL_DEFINITIONS,
    PROFESSIONAL_WORKFLOW_TOOL_DEFINITIONS,
    WORKFLOW_SPECS,
    ProfessionalOps,
)
from nodo_edge.security import Policy, ADMIN_SCOPES, ISSUABLE_SCOPES
from nodo_edge.tool_contracts import ToolContractError, audit_tool_registry, validate_tool_arguments
from nodo_edge.tools import TOOL_DEFINITIONS

CASES = {
    "pro_accounting_invoice_totals": {"lines": [{"quantity": 2, "unit_price": 10, "tax_rate_pct": 21}]},
    "pro_accounting_ledger_reconcile": {"entries": [{"debit": 20, "credit": 20}]},
    "pro_accounting_receivables_aging": {"invoices": [{"due_date": "2026-12-01", "amount": 100}], "as_of_date": "2026-12-12"},
    "pro_accounting_tax_summary": {"transactions": [{"net_amount": 100, "tax_rate_pct": 21}]},
    "pro_legal_deadline_schedule": {"start_date": "2026-12-12", "days": 5, "calendar_type": "business_days", "holidays": []},
    "pro_legal_conflict_check": {"parties": ["Acme SA"], "known_parties": [{"name": "ACME SA", "matter_ref": "M-1"}]},
    "pro_legal_evidence_append": {"evidence_id": "E-1", "event": "received", "sha256": "a" * 64},
    "pro_legal_checklist_validate": {"required_items": ["contract", "ID"], "completed_items": ["contract"]},
    "pro_healthcare_admin_appointment_conflicts": {"appointments": [{"appointment_id": "A1", "resource": "R1", "start": "2026-12-12T09:00:00Z", "end": "2026-12-12T09:30:00Z"}, {"appointment_id": "A2", "resource": "R1", "start": "2026-12-12T09:15:00Z", "end": "2026-12-12T09:45:00Z"}]},
    "pro_healthcare_admin_claim_validate": {"claim": {"claim_id": "C1", "member_ref": "P1", "service_date": "2026-12-12", "provider_ref": "PR1", "lines": [{"quantity": 2, "unit_amount": 25}], "declared_total": 50}},
    "pro_healthcare_admin_waitlist_fifo": {"requests": [{"request_id": "W1", "requested_at": "2026-12-12T09:00:00Z"}]},
    "pro_healthcare_admin_capacity_plan": {"rooms": 2, "slots_per_room": 4, "demand": 10},
    "pro_architecture_area_schedule": {"spaces": [{"name": "Room 1", "area_m2": 20}], "gross_area_m2": 25},
    "pro_architecture_material_takeoff": {"items": [{"name": "Floor", "length_m": 5, "width_m": 4, "quantity": 1, "waste_pct": 10}]},
    "pro_architecture_revision_compare": {"previous": [{"id": "D1", "revision": "A"}], "current": [{"id": "D1", "revision": "B"}, {"id": "D2", "revision": "A"}]},
    "pro_architecture_room_fit": {"room_length_m": 5, "room_width_m": 4, "object_length_m": 3, "object_width_m": 2},
    "pro_construction_boq_estimate": {"lines": [{"item": "Concrete", "quantity": 10, "unit_cost": 4, "waste_pct": 5}]},
    "pro_construction_progress_variance": {"planned_pct": 60, "actual_pct": 50},
    "pro_construction_rfi_aging": {"rfis": [{"rfi_id": "R1", "issued_date": "2026-12-01", "status": "open"}], "as_of_date": "2026-12-12"},
    "pro_construction_safety_checklist": {"required_items": ["barrier", "signage"], "completed_items": ["barrier"]},
    "pro_engineering_maintenance_due": {"last_service": "2026-12-01", "interval_days": 30, "as_of_date": "2026-12-12"},
    "pro_engineering_asset_criticality": {"likelihood": 3, "impact": 4, "detectability": 2},
    "pro_engineering_calibration_due": {"last_calibration": "2026-12-01", "interval_days": 365},
    "pro_engineering_spare_parts_reorder": {"daily_usage": 3, "lead_time_days": 4, "safety_stock": 5, "on_hand": 10},
    "pro_hr_timesheet_validate": {"entries": [{"date": "2026-12-12", "hours": 8}]},
    "pro_hr_leave_balance": {"accrued_days": 20, "used_days": 5, "pending_days": 2},
    "pro_hr_onboarding_gaps": {"required_steps": ["account", "training"], "completed_steps": ["account"]},
    "pro_hr_shift_coverage": {"required_roles": {"cashier": 2}, "assigned_roles": {"cashier": 1}},
    "pro_logistics_load_utilization": {"capacity_weight_kg": 1000, "capacity_volume_m3": 10, "items": [{"weight_kg": 50, "volume_m3": 1, "quantity": 2}]},
    "pro_logistics_shipment_eta": {"distance_km": 120, "average_speed_kmh": 60, "dwell_minutes": 15},
    "pro_logistics_inventory_reorder": {"average_daily_demand": 5, "lead_time_days": 4, "safety_stock": 10, "on_hand": 20},
    "pro_logistics_delivery_exceptions": {"deliveries": [{"delivery_id": "D1", "planned_at": "2026-12-12T09:00:00Z", "actual_at": "2026-12-12T10:00:00Z"}]},
    "pro_retail_gross_margin": {"unit_price": 100, "unit_cost": 60, "quantity": 2},
    "pro_retail_reorder_plan": {"average_daily_sales": 2, "lead_time_days": 5, "safety_stock": 3, "on_hand": 10},
    "pro_retail_sales_variance": {"target": 1000, "actual": 1100},
    "pro_retail_return_rate": {"sold_units": 100, "returned_units": 3},
    "pro_manufacturing_oee": {"availability_pct": 90, "performance_pct": 95, "quality_pct": 98},
    "pro_manufacturing_yield": {"total_units": 100, "good_units": 97},
    "pro_manufacturing_batch_trace": {"batch_id": "B-1", "inputs": ["LOT-A"], "outputs": ["LOT-B"]},
    "pro_manufacturing_downtime_analysis": {"events": [{"start": "2026-12-12T09:00:00Z", "end": "2026-12-12T10:30:00Z", "category": "maintenance"}]},
    "pro_real_estate_rental_yield": {"purchase_price": 100000, "monthly_rent": 1000, "annual_costs": 1200},
    "pro_real_estate_lease_escalation": {"base_rent": 500, "annual_rate_pct": 10, "periods": 2},
    "pro_real_estate_vacancy_metrics": {"total_units": 10, "vacant_units": 2},
    "pro_real_estate_maintenance_reserve": {"asset_value": 100000, "annual_rate_pct": 1.5},
    "pro_hospitality_revpar": {"room_revenue": 10000, "available_room_nights": 100},
    "pro_hospitality_occupancy": {"sold_room_nights": 70, "available_room_nights": 100},
    "pro_hospitality_booking_conflicts": {"bookings": [{"booking_id": "B1", "room": "101", "check_in": "2026-12-12", "check_out": "2026-12-15"}, {"booking_id": "B2", "room": "101", "check_in": "2026-12-14", "check_out": "2026-12-16"}]},
    "pro_hospitality_housekeeping_load": {"checkout_rooms": 10, "occupied_rooms": 5, "staff_count": 2, "rooms_per_staff": 8},
    "pro_education_ops_gradebook": {"components": [{"score": 80, "weight_pct": 40}, {"score": 90, "weight_pct": 60}]},
    "pro_education_ops_attendance": {"sessions_total": 20, "sessions_attended": 15},
    "pro_education_ops_room_capacity": {"enrolment": 35, "room_capacity": 30},
    "pro_education_ops_workload": {"teaching_hours": 20, "assessment_hours": 4, "independent_hours": 10},
    "pro_agriculture_plant_population": {"row_spacing_m": 0.7, "plant_spacing_m": 0.2, "area_hectares": 2},
    "pro_agriculture_irrigation_volume": {"area_hectares": 1, "depth_mm": 10},
    "pro_agriculture_yield_estimate": {"area_hectares": 3, "yield_per_hectare_kg": 5000},
    "pro_agriculture_harvest_loss": {"total_kg": 1000, "damaged_kg": 40},
    "pro_it_service_sla_clock": {"created_at": "2026-12-12T09:00:00Z", "sla_minutes": 120},
    "pro_it_service_incident_priority": {"impact": 4, "urgency": 5},
    "pro_it_service_change_risk": {"impact": 4, "complexity": 3, "test_coverage_pct": 80, "rollback_ready": True},
    "pro_it_service_capacity_utilization": {"used_units": 80, "available_units": 100},
    "pro_research_lab_dilution": {"stock_concentration": 10, "target_concentration": 2, "final_volume": 100},
    "pro_research_lab_replicate_stats": {"values": [1.0, 1.1, 0.9]},
    "pro_research_lab_sample_trace": {"sample_id": "S-1", "event": "collected", "actor_ref": "operator-1"},
    "pro_research_lab_instrument_availability": {"requested_start": "2026-12-12T09:00:00Z", "requested_end": "2026-12-12T10:00:00Z", "maintenance_blocks": []},
}


def test_key_calculations_and_conflict_detection(tmp_path: Path):
    service = ProfessionalOps(tmp_path / "professional.db")
    invoice = service.execute("pro_accounting_invoice_totals", CASES["pro_accounting_invoice_totals"], "owner")
    assert invoice["subtotal"] == 20 and invoice["tax"] == 4.2 and invoice["total"] == 24.2
    ledger = service.execute("pro_accounting_ledger_reconcile", {"entries": [{"debit": 50, "credit": 45}]}, "owner")
    assert ledger["balanced"] is False and ledger["difference"] == 5
    conflict = service.execute("pro_hospitality_booking_conflicts", CASES["pro_hospitality_booking_conflicts"], "owner")
    assert conflict["conflict_count"] == 1
    dilution = service.execute("pro_research_lab_dilution", CASES["pro_research_lab_dilution"], "owner")
    assert dilution["stock_volume"] == 20 and dilution["diluent_volume"] == 80


def test_invalid_workflow_inputs_fail_closed(tmp_path: Path):
    service = ProfessionalOps(tmp_path / "professional.db")
    with pytest.raises(ValueError):
        service.execute("pro_retail_return_rate", {"sold_units": 5, "returned_units": 6}, "owner")
    with pytest.raises(ValueError):
        service.execute("pro_education_ops_gradebook", {"components": [{"score": 50, "weight_pct": 40}]}, "owner")
    with pytest.raises(ValueError):
        service.execute("pro_research_lab_dilution", {"stock_concentration": 1, "target_concentration": 2, "final_volume": 100}, "owner")


def test_professional_scopes_are_least_privilege_and_issuable():
    for item in PROFESSIONAL_TOOL_DEFINITIONS:
        scope = Policy.TOOL_SCOPES[item["name"]]
        assert scope in ({"professional:read"}, {"professional:write"})
        assert scope <= ADMIN_SCOPES and scope <= ISSUABLE_SCOPES


def test_full_registry_has_no_duplicates_or_missing_contracts():
    report = audit_tool_registry(TOOL_DEFINITIONS, Policy.TOOL_SCOPES)
    assert report["healthy"] is True
    assert report["tool_count"] == report["policy_count"]
    assert report["duplicate_count"] == 0
    assert report["issues"] == []


def test_extended_schema_validation_enforces_exclusive_bounds_and_iso_dates():
    definitions = {x["name"]: x for x in TOOL_DEFINITIONS}
    with pytest.raises(ToolContractError):
        validate_tool_arguments("pro_accounting_invoice_totals", {"lines": [{"quantity": 0, "unit_price": 10}]}, definitions["pro_accounting_invoice_totals"])
    with pytest.raises(ToolContractError):
        validate_tool_arguments("pro_legal_deadline_schedule", {"start_date": "12/12/2026", "days": 3, "calendar_type": "calendar_days"}, definitions["pro_legal_deadline_schedule"])
    with pytest.raises(ToolContractError):
        validate_tool_arguments("pro_healthcare_admin_appointment_conflicts", {"appointments": [{"resource": "R1", "start": "2026-12-12T09:00:00", "end": "2026-12-12T10:00:00Z"}]}, definitions["pro_healthcare_admin_appointment_conflicts"])
