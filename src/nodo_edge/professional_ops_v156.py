from __future__ import annotations

"""Additional v1.56.0 deterministic, read-only professional operations.

All operations consume caller-supplied, bounded data. They do not contact third
parties, write external systems, or make regulated professional decisions.
"""

import math
from typing import Any


def _array(item_schema: dict[str, Any], *, minimum: int = 1, maximum: int = 5000) -> dict[str, Any]:
    return {"type": "array", "minItems": minimum, "maxItems": maximum, "items": item_schema}


def _number(*, minimum: float | None = None, exclusive_minimum: float | None = None, maximum: float | None = None) -> dict[str, Any]:
    schema: dict[str, Any] = {"type": "number"}
    if minimum is not None:
        schema["minimum"] = minimum
    if exclusive_minimum is not None:
        schema["exclusiveMinimum"] = exclusive_minimum
    if maximum is not None:
        schema["maximum"] = maximum
    return schema


def _str(*, max_length: int = 120, min_length: int = 0) -> dict[str, Any]:
    return {"type": "string", "minLength": min_length, "maxLength": max_length}


def _obj(properties: dict[str, Any], required: list[str]) -> dict[str, Any]:
    return {"type": "object", "properties": properties, "required": required, "additionalProperties": False}


NEXT_WORKFLOW_SPECS: dict[str, list[dict[str, Any]]] = {
    "accounting": [
        {"action": "cashbook_rollforward", "description": "Roll forward a supplied cashbook opening balance across dated inflow/outflow entries and flag negative balances.", "props": {"opening_balance": _number(), "entries": _array(_obj({"date": {"type": "string", "format": "date"}, "direction": {"type": "string", "enum": ["inflow", "outflow"]}, "amount": _number(minimum=0), "reference": _str()}, ["date", "direction", "amount"]), maximum=10000)}, "required": ["opening_balance", "entries"]},
        {"action": "duplicate_invoice_screen", "description": "Identify exact normalized duplicate supplier/invoice-number pairs in a supplied invoice batch; flags for human review.", "props": {"invoices": _array(_obj({"supplier_ref": _str(min_length=1), "invoice_number": _str(min_length=1), "amount": _number(minimum=0), "invoice_date": {"type": "string", "format": "date"}}, ["supplier_ref", "invoice_number", "amount"]), maximum=10000)}, "required": ["invoices"]},
        {"action": "payment_allocation_plan", "description": "Allocate a supplied payment across open invoices using an explicit ordering rule; no payment is initiated.", "props": {"payment_amount": _number(minimum=0), "strategy": {"type": "string", "enum": ["oldest_due_first", "largest_balance_first"]}, "invoices": _array(_obj({"invoice_ref": _str(min_length=1), "balance": _number(minimum=0), "due_date": {"type": "string", "format": "date"}}, ["invoice_ref", "balance", "due_date"]), maximum=5000)}, "required": ["payment_amount", "strategy", "invoices"]},
        {"action": "period_close_control_check", "description": "Check supplied accounting close controls against an operator-defined required list and identify blockers.", "props": {"controls": _array(_obj({"control_id": _str(min_length=1), "status": {"type": "string", "enum": ["complete", "pending", "blocked", "not_applicable"]}, "blocking": {"type": "boolean"}}, ["control_id", "status"]), maximum=2000)}, "required": ["controls"]},
    ],
    "legal": [
        {"action": "retainer_balance_rollup", "description": "Calculate a matter retainer balance from supplied opening funds, replenishments, fees and expenses; not legal or trust-account compliance advice.", "props": {"opening_balance": _number(minimum=0), "replenishments": _array(_number(minimum=0), minimum=0), "fees": _array(_number(minimum=0), minimum=0), "expenses": _array(_number(minimum=0), minimum=0)}, "required": ["opening_balance", "replenishments", "fees", "expenses"]},
        {"action": "obligation_due_register", "description": "Classify supplied contract obligations by due/overdue/completed status against an explicit as-of date; does not interpret contract enforceability.", "props": {"obligations": _array(_obj({"obligation_ref": _str(min_length=1), "due_date": {"type": "string", "format": "date"}, "status": {"type": "string", "enum": ["open", "completed", "waived"]}}, ["obligation_ref", "due_date", "status"]), minimum=0, maximum=10000), "as_of_date": {"type": "string", "format": "date"}}, "required": ["obligations", "as_of_date"]},
        {"action": "deadline_proximity_conflicts", "description": "Group supplied matter deadlines that fall within a selected number of days of each other for workload planning, not legal priority assessment.", "props": {"deadlines": _array(_obj({"matter_ref": _str(min_length=1), "due_date": {"type": "string", "format": "date"}}, ["matter_ref", "due_date"]), maximum=5000), "window_days": {"type": "integer", "minimum": 0, "maximum": 365}}, "required": ["deadlines", "window_days"]},
        {"action": "evidence_manifest_integrity", "description": "Validate uniqueness and SHA-256 formatting in a supplied evidence manifest; does not certify source authenticity.", "props": {"items": _array(_obj({"evidence_ref": _str(min_length=1), "sha256": {"type": "string", "pattern": "^[a-fA-F0-9]{64}$"}}, ["evidence_ref", "sha256"]), maximum=10000)}, "required": ["items"]},
    ],
    "healthcare_admin": [
        {"action": "referral_queue_age", "description": "Calculate age bands for supplied administrative referrals by received date and status; no clinical triage or urgency ranking.", "props": {"referrals": _array(_obj({"referral_ref": _str(min_length=1), "received_date": {"type": "string", "format": "date"}, "status": {"type": "string", "enum": ["pending", "accepted", "closed", "cancelled"]}}, ["referral_ref", "received_date", "status"]), minimum=0, maximum=10000), "as_of_date": {"type": "string", "format": "date"}}, "required": ["referrals", "as_of_date"]},
        {"action": "bed_turnover_capacity", "description": "Estimate administrative bed turnover capacity from supplied cleaning times, staff and available window; not clinical bed assignment.", "props": {"beds_to_turnover": {"type": "integer", "minimum": 0}, "minutes_per_bed": _number(exclusive_minimum=0), "staff_count": {"type": "integer", "minimum": 0}, "window_minutes": _number(minimum=0), "beds_per_staff_parallel": _number(exclusive_minimum=0)}, "required": ["beds_to_turnover", "minutes_per_bed", "staff_count", "window_minutes", "beds_per_staff_parallel"]},
        {"action": "claim_duplicate_screen", "description": "Flag exact duplicate administrative claim keys within a supplied batch; returns supplied claim references for review and does not determine coverage.", "props": {"claims": _array(_obj({"claim_ref": _str(min_length=1), "member_ref": _str(min_length=1), "provider_ref": _str(min_length=1), "service_date": {"type": "string", "format": "date"}, "amount": _number(minimum=0)}, ["claim_ref", "member_ref", "provider_ref", "service_date", "amount"]), maximum=10000)}, "required": ["claims"]},
        {"action": "staff_skill_mix_gap", "description": "Compare operator-defined shift skill requirements with supplied staff skill counts; does not authorize clinical staffing decisions.", "props": {"requirements": _array(_obj({"skill": _str(min_length=1), "required": {"type": "integer", "minimum": 0}}, ["skill", "required"]), maximum=1000), "available": _array(_obj({"skill": _str(min_length=1), "count": {"type": "integer", "minimum": 0}}, ["skill", "count"]), minimum=0, maximum=1000)}, "required": ["requirements", "available"]},
    ],
    "architecture": [
        {"action": "space_program_area_check", "description": "Compare scheduled room areas against an explicit design brief and report area deficits/surpluses; not code compliance.", "props": {"spaces": _array(_obj({"space_ref": _str(min_length=1), "required_area_m2": _number(minimum=0), "designed_area_m2": _number(minimum=0)}, ["space_ref", "required_area_m2", "designed_area_m2"]), maximum=5000)}, "required": ["spaces"]},
        {"action": "fixture_schedule_reconcile", "description": "Compare specified and installed fixture quantities by fixture key and flag shortages/excesses.", "props": {"specified": _array(_obj({"fixture_ref": _str(min_length=1), "quantity": {"type": "number", "minimum": 0}}, ["fixture_ref", "quantity"]), maximum=5000), "installed": _array(_obj({"fixture_ref": _str(min_length=1), "quantity": {"type": "number", "minimum": 0}}, ["fixture_ref", "quantity"]), minimum=0, maximum=5000)}, "required": ["specified", "installed"]},
        {"action": "orientation_glazing_summary", "description": "Aggregate glazing area by supplied facade orientation and calculate each orientation share.", "props": {"facades": _array(_obj({"orientation": {"type": "string", "enum": ["N", "NE", "E", "SE", "S", "SW", "W", "NW"]}, "glazing_area_m2": _number(minimum=0)}, ["orientation", "glazing_area_m2"]), maximum=5000)}, "required": ["facades"]},
        {"action": "room_occupancy_load", "description": "Calculate occupant load using explicit user-provided occupancy factors; not a fire or building-code determination.", "props": {"spaces": _array(_obj({"space_ref": _str(min_length=1), "area_m2": _number(minimum=0), "m2_per_person": _number(exclusive_minimum=0)}, ["space_ref", "area_m2", "m2_per_person"]), maximum=5000)}, "required": ["spaces"]},
    ],
    "construction": [
        {"action": "labor_productivity_rollup", "description": "Calculate labor productivity by work item from completed quantity and labor hours supplied by the operator.", "props": {"entries": _array(_obj({"work_item": _str(min_length=1), "completed_quantity": _number(minimum=0), "labor_hours": _number(exclusive_minimum=0), "unit": _str()}, ["work_item", "completed_quantity", "labor_hours"]), maximum=5000)}, "required": ["entries"]},
        {"action": "equipment_fuel_cost", "description": "Calculate fuel consumed and cost from equipment hours, consumption rate and supplied fuel price.", "props": {"assets": _array(_obj({"asset_ref": _str(min_length=1), "operating_hours": _number(minimum=0), "litres_per_hour": _number(minimum=0)}, ["asset_ref", "operating_hours", "litres_per_hour"]), maximum=5000), "fuel_price_per_litre": _number(minimum=0)}, "required": ["assets", "fuel_price_per_litre"]},
        {"action": "subcontractor_certificate_estimate", "description": "Estimate a subcontractor progress certificate from measured value, prior certificates and retention; does not authorize payment.", "props": {"measured_work_value": _number(minimum=0), "previously_certified": _number(minimum=0), "retention_pct": _number(minimum=0, maximum=100), "advance_recovery": _number(minimum=0), "deductions": _array(_number(minimum=0), minimum=0)}, "required": ["measured_work_value", "previously_certified", "retention_pct", "advance_recovery", "deductions"]},
        {"action": "concrete_delivery_reconcile", "description": "Compare ordered, delivered and rejected concrete volumes by ticket and flag quantity differences; no quality certification.", "props": {"tickets": _array(_obj({"ticket_ref": _str(min_length=1), "ordered_m3": _number(minimum=0), "delivered_m3": _number(minimum=0), "rejected_m3": _number(minimum=0)}, ["ticket_ref", "ordered_m3", "delivered_m3", "rejected_m3"]), maximum=5000)}, "required": ["tickets"]},
    ],
    "engineering": [
        {"action": "thermal_expansion", "description": "Calculate linear thermal expansion from supplied coefficient, original length and temperature change; verify material assumptions independently.", "props": {"coefficient_per_c": _number(exclusive_minimum=0), "length_m": _number(minimum=0), "temperature_change_c": {"type": "number"}}, "required": ["coefficient_per_c", "length_m", "temperature_change_c"]},
        {"action": "shaft_power_torque", "description": "Convert between shaft power, torque and rotational speed using a declared input pair; does not size or certify machinery.", "props": {"power_kw": _number(minimum=0), "speed_rpm": _number(exclusive_minimum=0)}, "required": ["power_kw", "speed_rpm"]},
        {"action": "pipe_reynolds_number", "description": "Calculate pipe-flow Reynolds number from supplied density, velocity, diameter and dynamic viscosity; flow regime is a screening estimate.", "props": {"density_kg_m3": _number(exclusive_minimum=0), "velocity_m_s": _number(minimum=0), "diameter_m": _number(exclusive_minimum=0), "dynamic_viscosity_pa_s": _number(exclusive_minimum=0)}, "required": ["density_kg_m3", "velocity_m_s", "diameter_m", "dynamic_viscosity_pa_s"]},
        {"action": "pipe_darcy_pressure_loss", "description": "Estimate straight-pipe Darcy-Weisbach pressure loss using operator-supplied friction factor and minor-loss coefficient.", "props": {"friction_factor": _number(minimum=0, maximum=1), "length_m": _number(minimum=0), "diameter_m": _number(exclusive_minimum=0), "velocity_m_s": _number(minimum=0), "density_kg_m3": _number(exclusive_minimum=0), "minor_loss_k": _number(minimum=0)}, "required": ["friction_factor", "length_m", "diameter_m", "velocity_m_s", "density_kg_m3", "minor_loss_k"]},
    ],
    "hr": [
        {"action": "fte_requirement_estimate", "description": "Estimate staffing FTE from workload hours and productive hours per FTE with an explicit absence/availability factor; not an employment-law calculation.", "props": {"workload_hours": _number(minimum=0), "productive_hours_per_fte": _number(exclusive_minimum=0), "availability_pct": _number(exclusive_minimum=0, maximum=100)}, "required": ["workload_hours", "productive_hours_per_fte", "availability_pct"]},
        {"action": "employee_turnover_rate", "description": "Calculate employee turnover percentage from separations and average headcount for an explicitly selected period.", "props": {"separations": {"type": "integer", "minimum": 0}, "average_headcount": _number(exclusive_minimum=0), "period_label": _str()}, "required": ["separations", "average_headcount", "period_label"]},
        {"action": "shift_rest_gap_check", "description": "Calculate rest intervals between supplied shifts for each employee and flag intervals below an operator-provided threshold; not a legal compliance finding.", "props": {"shifts": _array(_obj({"employee_ref": _str(min_length=1), "start": {"type": "string", "format": "date-time"}, "end": {"type": "string", "format": "date-time"}}, ["employee_ref", "start", "end"]), maximum=10000), "minimum_rest_hours": _number(minimum=0)}, "required": ["shifts", "minimum_rest_hours"]},
        {"action": "headcount_cost_projection", "description": "Project recurring staff cost from headcount, period cost per employee and number of periods; excludes statutory on-costs unless included by operator.", "props": {"headcount": {"type": "integer", "minimum": 0}, "cost_per_employee_per_period": _number(minimum=0), "periods": {"type": "integer", "minimum": 1, "maximum": 120}}, "required": ["headcount", "cost_per_employee_per_period", "periods"]},
    ],
    "logistics": [
        {"action": "order_fill_rate", "description": "Calculate order fill rate from ordered and fulfilled units; identifies unfilled quantity.", "props": {"orders": _array(_obj({"order_ref": _str(min_length=1), "ordered_units": _number(minimum=0), "fulfilled_units": _number(minimum=0)}, ["order_ref", "ordered_units", "fulfilled_units"]), maximum=10000)}, "required": ["orders"]},
        {"action": "pallet_cube_utilization", "description": "Calculate pallet cube utilization from pallet and cargo dimensions, item count and orientation-independent volume; does not check weight or stack stability.", "props": {"pallet_length_m": _number(exclusive_minimum=0), "pallet_width_m": _number(exclusive_minimum=0), "pallet_height_m": _number(exclusive_minimum=0), "cargo_items": _array(_obj({"length_m": _number(exclusive_minimum=0), "width_m": _number(exclusive_minimum=0), "height_m": _number(exclusive_minimum=0), "quantity": _number(minimum=0)}, ["length_m", "width_m", "height_m", "quantity"]), maximum=5000)}, "required": ["pallet_length_m", "pallet_width_m", "pallet_height_m", "cargo_items"]},
        {"action": "route_leg_distance_rollup", "description": "Aggregate supplied route-leg distances and durations; does not query maps, traffic or road restrictions.", "props": {"legs": _array(_obj({"from_ref": _str(min_length=1), "to_ref": _str(min_length=1), "distance_km": _number(minimum=0), "duration_minutes": _number(minimum=0)}, ["from_ref", "to_ref", "distance_km", "duration_minutes"]), maximum=5000)}, "required": ["legs"]},
        {"action": "picking_productivity", "description": "Calculate picking units and lines per labor hour from supplied warehouse shift totals.", "props": {"picked_units": _number(minimum=0), "picked_lines": _number(minimum=0), "labor_hours": _number(exclusive_minimum=0)}, "required": ["picked_units", "picked_lines", "labor_hours"]},
    ],
    "retail": [
        {"action": "sell_through_rate", "description": "Calculate sell-through from units received and sold over a declared period.", "props": {"units_received": _number(exclusive_minimum=0), "units_sold": _number(minimum=0)}, "required": ["units_received", "units_sold"]},
        {"action": "abc_inventory_classification", "description": "Classify supplied inventory items by cumulative annual consumption value using explicit A/B thresholds; planning aid, not an accounting valuation.", "props": {"items": _array(_obj({"item_ref": _str(min_length=1), "annual_units": _number(minimum=0), "unit_cost": _number(minimum=0)}, ["item_ref", "annual_units", "unit_cost"]), maximum=10000), "a_threshold_pct": _number(exclusive_minimum=0, maximum=100), "b_threshold_pct": _number(exclusive_minimum=0, maximum=100)}, "required": ["items", "a_threshold_pct", "b_threshold_pct"]},
        {"action": "inventory_shrinkage", "description": "Calculate stock shrinkage between book and physical quantities and estimate value at supplied unit cost.", "props": {"book_quantity": _number(minimum=0), "physical_quantity": _number(minimum=0), "unit_cost": _number(minimum=0)}, "required": ["book_quantity", "physical_quantity", "unit_cost"]},
        {"action": "stock_cover_days", "description": "Estimate stock cover days from current units and average daily demand; returns null when demand is zero.", "props": {"stock_units": _number(minimum=0), "average_daily_demand": _number(minimum=0)}, "required": ["stock_units", "average_daily_demand"]},
    ],
    "manufacturing": [
        {"action": "takt_time_estimate", "description": "Calculate takt time from available production seconds and customer demand for the selected period.", "props": {"available_seconds": _number(minimum=0), "demand_units": _number(exclusive_minimum=0)}, "required": ["available_seconds", "demand_units"]},
        {"action": "first_pass_yield", "description": "Calculate first-pass yield and rework/reject counts from supplied unit counts.", "props": {"input_units": {"type": "integer", "minimum": 0}, "passed_first_time": {"type": "integer", "minimum": 0}, "reworked_units": {"type": "integer", "minimum": 0}}, "required": ["input_units", "passed_first_time", "reworked_units"]},
        {"action": "process_capability_cp_cpk", "description": "Calculate Cp/Cpk from supplied continuous measurements and specification limits using sample standard deviation; assumes a stable process and is not a certification.", "props": {"measurements": _array(_number(), minimum=2, maximum=100000), "lower_spec": {"type": "number"}, "upper_spec": {"type": "number"}}, "required": ["measurements", "lower_spec", "upper_spec"]},
        {"action": "line_balance_efficiency", "description": "Calculate assembly-line balance efficiency from station task times and target cycle time; highlights bottleneck stations.", "props": {"stations": _array(_obj({"station_ref": _str(min_length=1), "task_times_seconds": _array(_number(minimum=0), minimum=0, maximum=1000)}, ["station_ref", "task_times_seconds"]), maximum=1000), "target_cycle_seconds": _number(exclusive_minimum=0)}, "required": ["stations", "target_cycle_seconds"]},
    ],
    "real_estate": [
        {"action": "capitalization_rate", "description": "Calculate property capitalization rate from supplied net operating income and market value; not an investment recommendation.", "props": {"net_operating_income": _number(), "property_value": _number(exclusive_minimum=0)}, "required": ["net_operating_income", "property_value"]},
        {"action": "cash_on_cash_return", "description": "Calculate annual pre-tax cash flow relative to supplied cash invested; excludes tax, financing suitability and future performance.", "props": {"annual_cash_flow": _number(), "cash_invested": _number(exclusive_minimum=0)}, "required": ["annual_cash_flow", "cash_invested"]},
        {"action": "tenant_ledger_reconcile", "description": "Calculate tenant-level charges, payments and open balances from supplied entries; not a legal rent determination.", "props": {"entries": _array(_obj({"tenant_ref": _str(min_length=1), "entry_type": {"type": "string", "enum": ["charge", "payment", "credit"]}, "amount": _number(minimum=0)}, ["tenant_ref", "entry_type", "amount"]), maximum=20000)}, "required": ["entries"]},
        {"action": "maintenance_response_sla", "description": "Calculate maintenance request response durations and threshold breaches from supplied timestamps; does not dispatch contractors.", "props": {"requests": _array(_obj({"request_ref": _str(min_length=1), "created_at": {"type": "string", "format": "date-time"}, "first_response_at": {"type": ["string", "null"]}}, ["request_ref", "created_at"]), minimum=0, maximum=10000), "target_minutes": _number(minimum=0)}, "required": ["requests", "target_minutes"]},
    ],
    "hospitality": [
        {"action": "average_daily_rate", "description": "Calculate average daily room rate from room revenue and sold room nights.", "props": {"room_revenue": _number(minimum=0), "sold_room_nights": _number(exclusive_minimum=0)}, "required": ["room_revenue", "sold_room_nights"]},
        {"action": "cancellation_no_show_rate", "description": "Calculate cancellation and no-show rates against supplied room reservations; not a forecast.", "props": {"reservations": {"type": "integer", "minimum": 0}, "cancelled": {"type": "integer", "minimum": 0}, "no_show": {"type": "integer", "minimum": 0}}, "required": ["reservations", "cancelled", "no_show"]},
        {"action": "food_batch_scale", "description": "Scale supplied ingredient quantities from a base yield to a target covers count; not a food safety validation.", "props": {"base_covers": {"type": "number", "exclusiveMinimum": 0}, "target_covers": {"type": "number", "minimum": 0}, "ingredients": _array(_obj({"ingredient": _str(min_length=1), "quantity": _number(minimum=0), "unit": _str()}, ["ingredient", "quantity", "unit"]), maximum=2000)}, "required": ["base_covers", "target_covers", "ingredients"]},
        {"action": "labor_cost_ratio", "description": "Calculate labor-cost percentage against supplied revenue and report the absolute labor cost.", "props": {"labor_cost": _number(minimum=0), "revenue": _number(exclusive_minimum=0)}, "required": ["labor_cost", "revenue"]},
    ],
    "education_ops": [
        {"action": "course_completion_rate", "description": "Calculate completion rates by course from supplied enrollment and completion counts.", "props": {"courses": _array(_obj({"course_ref": _str(min_length=1), "enrolled": {"type": "integer", "minimum": 0}, "completed": {"type": "integer", "minimum": 0}}, ["course_ref", "enrolled", "completed"]), maximum=5000)}, "required": ["courses"]},
        {"action": "student_teacher_ratio", "description": "Calculate student-to-teacher ratios for supplied cohorts; not a regulatory class-size determination.", "props": {"cohorts": _array(_obj({"cohort_ref": _str(min_length=1), "students": {"type": "integer", "minimum": 0}, "teachers": {"type": "number", "exclusiveMinimum": 0}}, ["cohort_ref", "students", "teachers"]), maximum=5000)}, "required": ["cohorts"]},
        {"action": "credit_load_audit", "description": "Compare student credit loads against operator-defined minimum and maximum thresholds.", "props": {"students": _array(_obj({"student_ref": _str(min_length=1), "credits": _number(minimum=0)}, ["student_ref", "credits"]), maximum=20000), "minimum_credits": _number(minimum=0), "maximum_credits": _number(exclusive_minimum=0)}, "required": ["students", "minimum_credits", "maximum_credits"]},
        {"action": "tuition_balance_rollup", "description": "Calculate per-student tuition balances from charges, payments and credits supplied by the institution.", "props": {"entries": _array(_obj({"student_ref": _str(min_length=1), "entry_type": {"type": "string", "enum": ["charge", "payment", "credit"]}, "amount": _number(minimum=0)}, ["student_ref", "entry_type", "amount"]), maximum=20000)}, "required": ["entries"]},
    ],
    "agriculture": [
        {"action": "rainwater_harvest_estimate", "description": "Estimate harvestable rainwater from catchment area, rainfall depth and runoff coefficient; excludes local regulations and water quality.", "props": {"catchment_area_m2": _number(minimum=0), "rainfall_mm": _number(minimum=0), "runoff_coefficient": _number(minimum=0, maximum=1)}, "required": ["catchment_area_m2", "rainfall_mm", "runoff_coefficient"]},
        {"action": "fertilizer_application_cost", "description": "Calculate fertilizer mass and cost for an explicit application rate, field area and supplied unit price.", "props": {"rate_kg_per_hectare": _number(minimum=0), "area_hectares": _number(minimum=0), "price_per_kg": _number(minimum=0)}, "required": ["rate_kg_per_hectare", "area_hectares", "price_per_kg"]},
        {"action": "field_operation_capacity", "description": "Estimate fieldwork duration from area, implement width, speed and field efficiency; excludes terrain and weather effects not supplied.", "props": {"area_hectares": _number(minimum=0), "working_width_m": _number(exclusive_minimum=0), "speed_km_h": _number(exclusive_minimum=0), "field_efficiency_pct": _number(exclusive_minimum=0, maximum=100)}, "required": ["area_hectares", "working_width_m", "speed_km_h", "field_efficiency_pct"]},
        {"action": "harvest_maturity_window", "description": "Classify supplied crop lots by an operator-defined target harvest date and tolerance window; does not determine agronomic readiness.", "props": {"lots": _array(_obj({"lot_ref": _str(min_length=1), "target_date": {"type": "string", "format": "date"}}, ["lot_ref", "target_date"]), maximum=10000), "as_of_date": {"type": "string", "format": "date"}, "window_days": {"type": "integer", "minimum": 0, "maximum": 365}}, "required": ["lots", "as_of_date", "window_days"]},
    ],
    "it_service": [
        {"action": "mttr_mtbf_metrics", "description": "Calculate MTTR and MTBF from supplied incidents and observation hours; operational metrics only.", "props": {"observation_hours": _number(exclusive_minimum=0), "incidents": _array(_obj({"incident_ref": _str(min_length=1), "repair_hours": _number(minimum=0)}, ["incident_ref", "repair_hours"]), minimum=0, maximum=10000)}, "required": ["observation_hours", "incidents"]},
        {"action": "incident_duplicate_fingerprint", "description": "Group exact normalized incident fingerprints from supplied category, asset and summary keys; no external log correlation.", "props": {"incidents": _array(_obj({"incident_ref": _str(min_length=1), "asset_ref": _str(min_length=1), "category": _str(min_length=1), "summary_key": _str(min_length=1)}, ["incident_ref", "asset_ref", "category", "summary_key"]), minimum=0, maximum=20000)}, "required": ["incidents"]},
        {"action": "storage_growth_projection", "description": "Project storage use from current size, observed growth per period and a declared forecast horizon; no telemetry collection.", "props": {"current_gb": _number(minimum=0), "growth_gb_per_period": {"type": "number"}, "periods": {"type": "integer", "minimum": 1, "maximum": 120}}, "required": ["current_gb", "growth_gb_per_period", "periods"]},
        {"action": "service_availability", "description": "Calculate availability percentage from supplied observation window and downtime minutes; excludes maintenance policy unless included as downtime.", "props": {"observation_minutes": _number(exclusive_minimum=0), "downtime_minutes": _number(minimum=0)}, "required": ["observation_minutes", "downtime_minutes"]},
    ],
    "research_lab": [
        {"action": "molar_solution_mass", "description": "Calculate solute mass from molarity, final solution volume and molecular mass; requires consistent units and lab review.", "props": {"molarity_mol_l": _number(minimum=0), "volume_l": _number(minimum=0), "molar_mass_g_mol": _number(exclusive_minimum=0)}, "required": ["molarity_mol_l", "volume_l", "molar_mass_g_mol"]},
        {"action": "serial_dilution_series", "description": "Calculate sequential concentrations for a supplied dilution-factor series; assumes ideal mixing and correct technique.", "props": {"stock_concentration": _number(exclusive_minimum=0), "dilution_factors": _array(_number(exclusive_minimum=0), maximum=1000)}, "required": ["stock_concentration", "dilution_factors"]},
        {"action": "calibration_drift_check", "description": "Compare first and latest calibration responses and calculate absolute/relative drift against an operator-provided tolerance.", "props": {"readings": _array(_obj({"timestamp": {"type": "string", "format": "date-time"}, "response": {"type": "number"}}, ["timestamp", "response"]), minimum=2, maximum=10000), "tolerance_pct": _number(minimum=0)}, "required": ["readings", "tolerance_pct"]},
        {"action": "qc_control_limits", "description": "Calculate mean and three-sigma control limits from supplied reference observations, then flag out-of-limit values; assumes independent comparable measurements.", "props": {"baseline": _array(_number(), minimum=2, maximum=10000), "observations": _array(_number(), minimum=0, maximum=10000)}, "required": ["baseline", "observations"]},
    ],
}


def build_next_workflow_definitions(domains: dict[str, str]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for domain, specs in NEXT_WORKFLOW_SPECS.items():
        label = domains[domain]
        for spec in specs:
            out.append({
                "name": f"pro_{domain}_{spec['action']}",
                "description": f"{label}: {spec['description']} Deterministic local computation over supplied data; no external request or third-party write.",
                "inputSchema": {"type": "object", "properties": spec["props"], "required": spec["required"], "additionalProperties": False},
            })
    return out


def execute_next_workflow(ops: Any, domain: str, action: str, a: dict[str, Any]) -> dict[str, Any]:
    from collections import Counter, defaultdict
    from statistics import mean, stdev

    result: dict[str, Any] = {"ok": True, "domain": domain, "workflow": action}
    if domain == "accounting":
        if action == "cashbook_rollforward":
            balance = float(a["opening_balance"]); rows = []
            for entry in sorted(a["entries"], key=lambda x: (x["date"], x.get("reference", ""))):
                amount = float(entry["amount"])
                balance += amount if entry["direction"] == "inflow" else -amount
                rows.append({"date": entry["date"], "reference": entry.get("reference"), "running_balance": round(balance, 2), "negative": balance < 0})
            result.update(closing_balance=round(balance, 2), negative_balance_occurred=any(x["negative"] for x in rows), entries=rows)
        elif action == "duplicate_invoice_screen":
            seen: dict[tuple[str, str], list[str]] = defaultdict(list)
            for idx, inv in enumerate(a["invoices"]):
                key = (" ".join(inv["supplier_ref"].casefold().split()), " ".join(inv["invoice_number"].casefold().split()))
                seen[key].append(str(inv.get("invoice_date", "")) + "|" + str(idx))
            groups = [{"supplier_ref": k[0], "invoice_number": k[1], "indexes": [int(x.split("|")[-1]) for x in vals]} for k, vals in seen.items() if len(vals) > 1]
            result.update(duplicate_group_count=len(groups), duplicate_groups=groups, decision_required=True)
        elif action == "payment_allocation_plan":
            invoices = sorted(a["invoices"], key=(lambda x: (x["due_date"], x["invoice_ref"])) if a["strategy"] == "oldest_due_first" else (lambda x: (-float(x["balance"]), x["due_date"], x["invoice_ref"])))
            remaining = float(a["payment_amount"]); allocations = []
            for inv in invoices:
                take = min(remaining, float(inv["balance"]))
                if take > 0: allocations.append({"invoice_ref": inv["invoice_ref"], "allocated": round(take, 2)})
                remaining -= take
            result.update(strategy=a["strategy"], allocations=allocations, unallocated_payment=round(max(0, remaining), 2), allocation_exceeds_balance=remaining > 0)
        elif action == "period_close_control_check":
            ids = [x["control_id"] for x in a["controls"]]
            if len(ids) != len(set(ids)): raise ValueError("control_id values must be unique")
            pending = [x["control_id"] for x in a["controls"] if x["status"] not in {"complete", "not_applicable"}]
            blockers = [x["control_id"] for x in a["controls"] if x.get("blocking", True) and x["status"] not in {"complete", "not_applicable"}]
            result.update(control_count=len(ids), pending_controls=pending, blocking_controls=blockers, close_ready=not blockers)
    elif domain == "legal":
        if action == "retainer_balance_rollup":
            inflow = sum(map(float, a["replenishments"])); deductions = sum(map(float, a["fees"])) + sum(map(float, a["expenses"]))
            result.update(total_funding=round(float(a["opening_balance"]) + inflow, 2), total_deductions=round(deductions, 2), ending_balance=round(float(a["opening_balance"]) + inflow - deductions, 2), negative_balance=float(a["opening_balance"]) + inflow - deductions < -0.005)
        elif action == "obligation_due_register":
            asof = ops._date(a["as_of_date"]); rows = []
            for x in a["obligations"]:
                due = ops._date(x["due_date"]); days = (due - asof).days
                rows.append({"obligation_ref": x["obligation_ref"], "status": x["status"], "days_to_due": days, "overdue": x["status"] == "open" and days < 0})
            result.update(overdue_count=sum(x["overdue"] for x in rows), obligations=rows)
        elif action == "deadline_proximity_conflicts":
            rows = sorted(a["deadlines"], key=lambda x: (x["due_date"], x["matter_ref"])); clusters = []
            for i, left in enumerate(rows):
                close = [right["matter_ref"] for right in rows[i + 1:] if (ops._date(right["due_date"]) - ops._date(left["due_date"])).days <= int(a["window_days"])]
                if close: clusters.append({"matter_ref": left["matter_ref"], "due_date": left["due_date"], "nearby_matters": close})
            result.update(proximity_group_count=len(clusters), groups=clusters, prioritization_performed=False)
        elif action == "evidence_manifest_integrity":
            refs = [x["evidence_ref"] for x in a["items"]]
            counts = Counter(refs)
            duplicates = sorted(x for x, count in counts.items() if count > 1)
            result.update(item_count=len(refs), duplicate_evidence_refs=duplicates, hashes_well_formed=True, manifest_valid=not duplicates, authenticity_verified=False)
    elif domain == "healthcare_admin":
        if action == "referral_queue_age":
            asof = ops._date(a["as_of_date"]); groups = {"0_7": 0, "8_30": 0, "31_90": 0, "over_90": 0}; rows=[]
            for x in a["referrals"]:
                age = max(0, (asof - ops._date(x["received_date"])).days)
                if age <= 7: bucket="0_7"
                elif age <= 30: bucket="8_30"
                elif age <= 90: bucket="31_90"
                else: bucket="over_90"
                groups[bucket] += int(x["status"] == "pending")
                rows.append({"referral_ref": x["referral_ref"], "age_days": age, "status": x["status"]})
            result.update(pending_age_buckets=groups, referrals=rows, clinical_priority_applied=False)
        elif action == "bed_turnover_capacity":
            capacity = float(a["staff_count"]) * float(a["window_minutes"]) * float(a["beds_per_staff_parallel"]) / float(a["minutes_per_bed"])
            result.update(estimated_beds=int(math.floor(capacity)), requested_beds=int(a["beds_to_turnover"]), sufficient=capacity >= int(a["beds_to_turnover"]), estimated_utilization_pct=round(int(a["beds_to_turnover"])*100/capacity, 2) if capacity else None, clinical_assignment_performed=False)
        elif action == "claim_duplicate_screen":
            groups: dict[tuple[str, str, str, float], list[str]] = defaultdict(list)
            for x in a["claims"]: groups[(x["member_ref"].casefold(), x["provider_ref"].casefold(), x["service_date"], round(float(x["amount"]), 2))].append(x["claim_ref"])
            duplicates = [{"claim_refs": vals} for vals in groups.values() if len(vals) > 1]
            result.update(duplicate_group_count=len(duplicates), duplicate_groups=duplicates, coverage_determined=False)
        elif action == "staff_skill_mix_gap":
            available: dict[str, int] = defaultdict(int)
            for x in a["available"]: available[x["skill"].casefold()] += int(x["count"])
            gaps = []
            for x in a["requirements"]:
                count = available.get(x["skill"].casefold(), 0); gap = max(0, int(x["required"])-count)
                if gap: gaps.append({"skill": x["skill"], "required": int(x["required"]), "available": count, "gap": gap})
            result.update(skill_gaps=gaps, sufficient=not gaps, clinical_authorization_required=True)
    elif domain == "architecture":
        if action == "space_program_area_check":
            rows=[]
            for x in a["spaces"]:
                variance=float(x["designed_area_m2"])-float(x["required_area_m2"])
                rows.append({"space_ref":x["space_ref"],"variance_m2":round(variance,3),"meets_area":variance>=-0.001})
            result.update(spaces=rows, deficit_count=sum(not x["meets_area"] for x in rows))
        elif action == "fixture_schedule_reconcile":
            expected: dict[str, float]=defaultdict(float); actual: dict[str, float]=defaultdict(float)
            for x in a["specified"]: expected[x["fixture_ref"]]+=float(x["quantity"])
            for x in a["installed"]: actual[x["fixture_ref"]]+=float(x["quantity"])
            refs=sorted(set(expected)|set(actual)); rows=[{"fixture_ref":k,"specified":expected[k],"installed":actual[k],"variance":round(actual[k]-expected[k],3)} for k in refs]
            result.update(items=rows, shortage_count=sum(x["variance"]<0 for x in rows), excess_count=sum(x["variance"]>0 for x in rows))
        elif action == "orientation_glazing_summary":
            totals: dict[str,float]=defaultdict(float)
            for x in a["facades"]: totals[x["orientation"]]+=float(x["glazing_area_m2"])
            total=sum(totals.values()); result.update(total_glazing_area_m2=round(total,3),by_orientation={k:{"area_m2":round(v,3),"share_pct":round(v*100/total,2) if total else 0} for k,v in sorted(totals.items())})
        elif action == "room_occupancy_load":
            rows=[]
            for x in a["spaces"]: rows.append({"space_ref":x["space_ref"],"estimated_occupants":math.ceil(float(x["area_m2"])/float(x["m2_per_person"])) if x["area_m2"] else 0})
            result.update(spaces=rows,total_estimated_occupants=sum(x["estimated_occupants"] for x in rows),code_compliance_determined=False)
    elif domain == "construction":
        if action == "labor_productivity_rollup":
            rows=[]
            for x in a["entries"]: rows.append({"work_item":x["work_item"],"quantity_per_labor_hour":round(float(x["completed_quantity"])/float(x["labor_hours"]),4),"unit":x.get("unit")})
            result.update(entries=rows)
        elif action == "equipment_fuel_cost":
            rows=[]
            for x in a["assets"]:
                litres=float(x["operating_hours"])*float(x["litres_per_hour"]); rows.append({"asset_ref":x["asset_ref"],"fuel_litres":round(litres,3),"fuel_cost":round(litres*float(a["fuel_price_per_litre"]),2)})
            result.update(assets=rows,total_litres=round(sum(x["fuel_litres"] for x in rows),3),total_cost=round(sum(x["fuel_cost"] for x in rows),2))
        elif action == "subcontractor_certificate_estimate":
            earned=float(a["measured_work_value"])-float(a["previously_certified"])
            if earned < -0.005: raise ValueError("measured_work_value cannot be below previously_certified")
            retention=earned*float(a["retention_pct"])/100; deductions=sum(map(float,a["deductions"]))+float(a["advance_recovery"])
            net=earned-retention-deductions
            result.update(current_period_value=round(earned,2),retention=round(retention,2),deductions=round(deductions,2),estimated_net_certificate=round(net,2),payment_authorized=False)
        elif action == "concrete_delivery_reconcile":
            rows=[]
            for x in a["tickets"]:
                if float(x["rejected_m3"])>float(x["delivered_m3"]): raise ValueError("rejected_m3 cannot exceed delivered_m3")
                accepted=float(x["delivered_m3"])-float(x["rejected_m3"]); variance=accepted-float(x["ordered_m3"])
                rows.append({"ticket_ref":x["ticket_ref"],"accepted_m3":round(accepted,3),"variance_m3":round(variance,3)})
            result.update(tickets=rows,total_accepted_m3=round(sum(x["accepted_m3"] for x in rows),3))
    elif domain == "engineering":
        if action == "thermal_expansion":
            delta=float(a["coefficient_per_c"])*float(a["length_m"])*float(a["temperature_change_c"])
            result.update(expansion_m=round(delta,9),final_length_m=round(float(a["length_m"])+delta,9),linear_model=True)
        elif action == "shaft_power_torque":
            omega=2*math.pi*float(a["speed_rpm"])/60; torque=float(a["power_kw"])*1000/omega
            result.update(angular_speed_rad_s=round(omega,6),torque_nm=round(torque,6),power_kw=float(a["power_kw"]))
        elif action == "pipe_reynolds_number":
            re=float(a["density_kg_m3"])*float(a["velocity_m_s"])*float(a["diameter_m"])/float(a["dynamic_viscosity_pa_s"])
            regime="laminar_screen" if re<2300 else "transitional_screen" if re<=4000 else "turbulent_screen"
            result.update(reynolds_number=round(re,3),regime_hint=regime,thresholds_are_approximate=True)
        elif action == "pipe_darcy_pressure_loss":
            velocity=float(a["velocity_m_s"]); dynamic=float(a["density_kg_m3"])*velocity*velocity/2
            factor=float(a["friction_factor"])*float(a["length_m"])/float(a["diameter_m"])+float(a["minor_loss_k"])
            result.update(total_loss_coefficient=round(factor,6),pressure_loss_pa=round(factor*dynamic,3),head_loss_m=round(factor*velocity*velocity/(2*9.80665),6),friction_factor_user_supplied=True)
    elif domain == "hr":
        if action == "fte_requirement_estimate":
            availability=float(a["availability_pct"])/100; effective=float(a["productive_hours_per_fte"])*availability
            result.update(required_fte=round(float(a["workload_hours"])/effective,3),effective_hours_per_fte=round(effective,3),availability_pct=float(a["availability_pct"]))
        elif action == "employee_turnover_rate":
            result.update(turnover_pct=round(float(a["separations"])*100/float(a["average_headcount"]),3),period_label=a["period_label"])
        elif action == "shift_rest_gap_check":
            grouped: dict[str,list[dict[str,Any]]]=defaultdict(list)
            for x in a["shifts"]:
                start=ops._dt(x["start"]); end=ops._dt(x["end"])
                if end<=start: raise ValueError("shift end must be after start")
                grouped[x["employee_ref"]].append({"start":start,"end":end})
            gaps=[]
            for employee, shifts in grouped.items():
                ordered=sorted(shifts,key=lambda x:x["start"])
                for i in range(1,len(ordered)):
                    hours=(ordered[i]["start"]-ordered[i-1]["end"]).total_seconds()/3600
                    if hours<0: raise ValueError("overlapping shifts found for employee")
                    gaps.append({"employee_ref":employee,"rest_hours":round(hours,3),"below_threshold":hours<float(a["minimum_rest_hours"])})
            result.update(gaps=gaps,below_threshold_count=sum(x["below_threshold"] for x in gaps),legal_compliance_determined=False)
        elif action == "headcount_cost_projection":
            total=int(a["headcount"])*float(a["cost_per_employee_per_period"])*int(a["periods"])
            result.update(total_projected_cost=round(total,2),headcount=int(a["headcount"]),periods=int(a["periods"]))
    elif domain == "logistics":
        if action == "order_fill_rate":
            ordered=sum(float(x["ordered_units"]) for x in a["orders"]); fulfilled=sum(float(x["fulfilled_units"]) for x in a["orders"])
            if fulfilled>ordered: raise ValueError("fulfilled units cannot exceed ordered units")
            result.update(ordered_units=round(ordered,3),fulfilled_units=round(fulfilled,3),unfilled_units=round(ordered-fulfilled,3),fill_rate_pct=round(fulfilled*100/ordered,3) if ordered else None)
        elif action == "pallet_cube_utilization":
            pallet=float(a["pallet_length_m"])*float(a["pallet_width_m"])*float(a["pallet_height_m"])
            cargo=sum(float(x["length_m"])*float(x["width_m"])*float(x["height_m"])*float(x["quantity"]) for x in a["cargo_items"])
            if cargo>pallet+1e-9: result.update(over_volume_capacity=True)
            else: result.update(over_volume_capacity=False)
            result.update(pallet_volume_m3=round(pallet,5),cargo_volume_m3=round(cargo,5),cube_utilization_pct=round(cargo*100/pallet,3),weight_or_stability_checked=False)
        elif action == "route_leg_distance_rollup":
            distance=sum(float(x["distance_km"]) for x in a["legs"]); duration=sum(float(x["duration_minutes"]) for x in a["legs"])
            result.update(total_distance_km=round(distance,3),total_duration_minutes=round(duration,2),average_speed_kmh=round(distance/(duration/60),2) if duration else None,external_map_lookup=False)
        elif action == "picking_productivity":
            result.update(units_per_labor_hour=round(float(a["picked_units"])/float(a["labor_hours"]),3),lines_per_labor_hour=round(float(a["picked_lines"])/float(a["labor_hours"]),3))
    elif domain == "retail":
        if action == "sell_through_rate":
            sold=float(a["units_sold"]); received=float(a["units_received"])
            if sold>received: raise ValueError("units_sold cannot exceed units_received")
            result.update(sell_through_pct=round(sold*100/received,3),remaining_units=round(received-sold,3))
        elif action == "abc_inventory_classification":
            if float(a["a_threshold_pct"])>=float(a["b_threshold_pct"]): raise ValueError("A threshold must be lower than B threshold")
            rows=sorted(a["items"],key=lambda x:float(x["annual_units"])*float(x["unit_cost"]),reverse=True); total=sum(float(x["annual_units"])*float(x["unit_cost"]) for x in rows); cumulative=0; out=[]
            for x in rows:
                value=float(x["annual_units"])*float(x["unit_cost"]); cumulative+=value; pct=cumulative*100/total if total else 0
                cls="A" if pct<=float(a["a_threshold_pct"]) else "B" if pct<=float(a["b_threshold_pct"]) else "C"
                out.append({"item_ref":x["item_ref"],"annual_value":round(value,2),"cumulative_value_pct":round(pct,2),"class":cls})
            result.update(total_annual_value=round(total,2),items=out,thresholds_operator_supplied=True)
        elif action == "inventory_shrinkage":
            diff=float(a["book_quantity"])-float(a["physical_quantity"]); result.update(shrinkage_units=round(diff,3),shrinkage_value=round(diff*float(a["unit_cost"]),2),shrinkage_pct=round(diff*100/float(a["book_quantity"]),3) if a["book_quantity"] else None,negative_shrinkage=diff<0)
        elif action == "stock_cover_days":
            demand=float(a["average_daily_demand"]); result.update(stock_cover_days=round(float(a["stock_units"])/demand,2) if demand else None, zero_demand=demand==0)
    elif domain == "manufacturing":
        if action == "takt_time_estimate":
            result.update(takt_seconds_per_unit=round(float(a["available_seconds"])/float(a["demand_units"]),5))
        elif action == "first_pass_yield":
            total=int(a["input_units"]); passed=int(a["passed_first_time"]); reworked=int(a["reworked_units"])
            if passed+reworked>total: raise ValueError("passed_first_time plus reworked_units cannot exceed input_units")
            result.update(first_pass_yield_pct=round(passed*100/total,3) if total else None,rework_units=reworked,reject_units=total-passed-reworked)
        elif action == "process_capability_cp_cpk":
            values=list(map(float,a["measurements"])); lower=float(a["lower_spec"]); upper=float(a["upper_spec"])
            if upper<=lower: raise ValueError("upper_spec must exceed lower_spec")
            sd=stdev(values)
            if sd==0: raise ValueError("measurement standard deviation must be greater than zero")
            avg=mean(values); cp=(upper-lower)/(6*sd); cpk=min((upper-avg)/(3*sd),(avg-lower)/(3*sd))
            result.update(mean=round(avg,6),sample_sd=round(sd,6),cp=round(cp,4),cpk=round(cpk,4),process_stability_assumed=True)
        elif action == "line_balance_efficiency":
            times=[sum(map(float,x["task_times_seconds"])) for x in a["stations"]]; target=float(a["target_cycle_seconds"])
            if not times: raise ValueError("at least one station is required")
            result.update(station_times_seconds=[round(x,3) for x in times],bottleneck_seconds=round(max(times),3),line_balance_efficiency_pct=round(sum(times)*100/(len(times)*target),3),stations_over_target=sum(x>target for x in times))
    elif domain == "real_estate":
        if action == "capitalization_rate":
            result.update(cap_rate_pct=round(float(a["net_operating_income"])*100/float(a["property_value"]),4))
        elif action == "cash_on_cash_return":
            result.update(cash_on_cash_pct=round(float(a["annual_cash_flow"])*100/float(a["cash_invested"]),4))
        elif action == "tenant_ledger_reconcile":
            balances: dict[str,float]=defaultdict(float)
            for x in a["entries"]: balances[x["tenant_ref"]] += float(x["amount"]) * (1 if x["entry_type"]=="charge" else -1)
            result.update(tenant_balances={k:round(v,2) for k,v in sorted(balances.items())},total_open_balance=round(sum(balances.values()),2))
        elif action == "maintenance_response_sla":
            rows=[]
            for x in a["requests"]:
                if x.get("first_response_at") is None: rows.append({"request_ref":x["request_ref"],"responded":False,"breached":False}); continue
                minutes=(ops._dt(x["first_response_at"])-ops._dt(x["created_at"])).total_seconds()/60
                if minutes<0: raise ValueError("first_response_at cannot precede created_at")
                rows.append({"request_ref":x["request_ref"],"responded":True,"response_minutes":round(minutes,2),"breached":minutes>float(a["target_minutes"])})
            result.update(requests=rows,breach_count=sum(x.get("breached",False) for x in rows if x["responded"]))
    elif domain == "hospitality":
        if action == "average_daily_rate":
            result.update(average_daily_rate=round(float(a["room_revenue"])/float(a["sold_room_nights"]),2))
        elif action == "cancellation_no_show_rate":
            total=int(a["reservations"]); cancelled=int(a["cancelled"]); no_show=int(a["no_show"])
            if cancelled+no_show>total: raise ValueError("cancelled plus no_show cannot exceed reservations")
            result.update(cancellation_pct=round(cancelled*100/total,3) if total else None,no_show_pct=round(no_show*100/total,3) if total else None,retained_reservations=total-cancelled-no_show)
        elif action == "food_batch_scale":
            factor=float(a["target_covers"])/float(a["base_covers"]); rows=[{"ingredient":x["ingredient"],"quantity":round(float(x["quantity"])*factor,6),"unit":x["unit"]} for x in a["ingredients"]]
            result.update(scale_factor=round(factor,6),ingredients=rows,food_safety_checked=False)
        elif action == "labor_cost_ratio":
            result.update(labor_cost_pct=round(float(a["labor_cost"])*100/float(a["revenue"]),3),labor_cost=float(a["labor_cost"]))
    elif domain == "education_ops":
        if action == "course_completion_rate":
            rows=[]
            for x in a["courses"]:
                if int(x["completed"])>int(x["enrolled"]): raise ValueError("completed cannot exceed enrolled")
                rows.append({"course_ref":x["course_ref"],"completion_pct":round(int(x["completed"])*100/int(x["enrolled"]),3) if x["enrolled"] else None})
            result.update(courses=rows)
        elif action == "student_teacher_ratio":
            rows=[{"cohort_ref":x["cohort_ref"],"students_per_teacher":round(int(x["students"])/float(x["teachers"]),2)} for x in a["cohorts"]]
            result.update(cohorts=rows)
        elif action == "credit_load_audit":
            low=float(a["minimum_credits"]); high=float(a["maximum_credits"])
            if high<low: raise ValueError("maximum_credits must be greater than or equal to minimum_credits")
            rows=[]
            for x in a["students"]:
                credits=float(x["credits"]); rows.append({"student_ref":x["student_ref"],"status":"below" if credits<low else "above" if credits>high else "within"})
            result.update(students=rows,below_count=sum(x["status"]=="below" for x in rows),above_count=sum(x["status"]=="above" for x in rows))
        elif action == "tuition_balance_rollup":
            balances: dict[str,float]=defaultdict(float)
            for x in a["entries"]: balances[x["student_ref"]]+=float(x["amount"])*(1 if x["entry_type"]=="charge" else -1)
            result.update(student_balances={k:round(v,2) for k,v in sorted(balances.items())},total_balance=round(sum(balances.values()),2))
    elif domain == "agriculture":
        if action == "rainwater_harvest_estimate":
            litres=float(a["catchment_area_m2"])*float(a["rainfall_mm"])*float(a["runoff_coefficient"])
            result.update(volume_litres=round(litres,2),volume_m3=round(litres/1000,4),water_quality_checked=False)
        elif action == "fertilizer_application_cost":
            mass=float(a["rate_kg_per_hectare"])*float(a["area_hectares"]); result.update(total_mass_kg=round(mass,3),estimated_cost=round(mass*float(a["price_per_kg"]),2),agronomic_rate_validated=False)
        elif action == "field_operation_capacity":
            eff=float(a["field_efficiency_pct"])/100; capacity=float(a["working_width_m"])*float(a["speed_km_h"])*1000/10000*eff
            hours=float(a["area_hectares"])/capacity if capacity else None
            result.update(theoretical_or_effective_capacity_ha_h=round(capacity,4),estimated_hours=round(hours,3) if hours is not None else None)
        elif action == "harvest_maturity_window":
            asof=ops._date(a["as_of_date"]); window=int(a["window_days"]); rows=[]
            for x in a["lots"]:
                delta=(ops._date(x["target_date"])-asof).days
                rows.append({"lot_ref":x["lot_ref"],"days_until_target":delta,"within_window":abs(delta)<=window,"target_passed":delta<0})
            result.update(lots=rows,agronomic_readiness_determined=False)
    elif domain == "it_service":
        if action == "mttr_mtbf_metrics":
            incidents=a["incidents"]; count=len(incidents); repair=sum(float(x["repair_hours"]) for x in incidents)
            result.update(mttr_hours=round(repair/count,4) if count else None,mtbf_hours=round(max(0,float(a["observation_hours"])-repair)/count,4) if count else None,incident_count=count)
        elif action == "incident_duplicate_fingerprint":
            groups: dict[tuple[str,str,str],list[str]]=defaultdict(list)
            for x in a["incidents"]:
                key=(x["asset_ref"].casefold().strip(),x["category"].casefold().strip()," ".join(x["summary_key"].casefold().split()))
                groups[key].append(x["incident_ref"])
            duplicates=[{"fingerprint":{"asset_ref":k[0],"category":k[1],"summary_key":k[2]},"incident_refs":v} for k,v in groups.items() if len(v)>1]
            result.update(duplicate_group_count=len(duplicates),duplicate_groups=duplicates,automatic_merge_performed=False)
        elif action == "storage_growth_projection":
            projected=float(a["current_gb"])+float(a["growth_gb_per_period"])*int(a["periods"])
            result.update(projected_gb=round(projected,3),net_change_gb=round(projected-float(a["current_gb"]),3),forecast_is_linear=True)
        elif action == "service_availability":
            total=float(a["observation_minutes"]); down=float(a["downtime_minutes"])
            if down>total: raise ValueError("downtime_minutes cannot exceed observation_minutes")
            result.update(availability_pct=round((total-down)*100/total,5),uptime_minutes=round(total-down,2),downtime_minutes=down)
    elif domain == "research_lab":
        if action == "molar_solution_mass":
            moles=float(a["molarity_mol_l"])*float(a["volume_l"]); mass=moles*float(a["molar_mass_g_mol"])
            result.update(amount_mol=round(moles,9),solute_mass_g=round(mass,6),unit_consistency_assumed=True)
        elif action == "serial_dilution_series":
            concentration=float(a["stock_concentration"]); rows=[]
            for idx,factor in enumerate(a["dilution_factors"],1):
                factor=float(factor)
                if factor<=0 or factor>1: raise ValueError("each dilution factor must be greater than zero and at most one")
                concentration*=factor; rows.append({"step":idx,"factor":factor,"concentration":round(concentration,12)})
            result.update(steps=rows,final_concentration=round(concentration,12),ideal_mixing_assumed=True)
        elif action == "calibration_drift_check":
            rows=sorted(a["readings"],key=lambda x:x["timestamp"]); first=float(rows[0]["response"]); last=float(rows[-1]["response"]); diff=last-first
            pct=diff*100/abs(first) if first else None
            result.update(first_response=first,last_response=last,drift_absolute=round(diff,8),drift_pct=round(pct,6) if pct is not None else None,within_tolerance=abs(pct)<=float(a["tolerance_pct"]) if pct is not None else None)
        elif action == "qc_control_limits":
            baseline=list(map(float,a["baseline"])); avg=mean(baseline); sd=stdev(baseline); lower=avg-3*sd; upper=avg+3*sd
            flags=[{"index":idx,"value":float(v),"out_of_control":float(v)<lower or float(v)>upper} for idx,v in enumerate(a["observations"])]
            result.update(baseline_mean=round(avg,8),baseline_sample_sd=round(sd,8),lower_control_limit=round(lower,8),upper_control_limit=round(upper,8),observations=flags,out_of_control_count=sum(x["out_of_control"] for x in flags))
    else:
        raise ValueError("Unknown v1.56 professional domain")
    return result
