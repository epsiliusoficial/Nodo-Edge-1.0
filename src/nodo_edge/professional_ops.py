from __future__ import annotations

import csv
import io
import json
import math
import re
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .sqlite_utils import connect_sqlite
from .professional_ops_v156 import NEXT_WORKFLOW_SPECS, build_next_workflow_definitions, execute_next_workflow

# Persistent, owner-isolated operational records for professional workflows.
DOMAINS = {
    "accounting": "Accounting and bookkeeping",
    "legal": "Legal matter administration",
    "healthcare_admin": "Healthcare administration (non-clinical)",
    "architecture": "Architecture and design project administration",
    "construction": "Construction and site operations",
    "engineering": "Engineering asset and maintenance operations",
    "hr": "Human resources administration",
    "logistics": "Logistics and fleet operations",
    "retail": "Retail and point-of-sale operations",
    "manufacturing": "Manufacturing and quality operations",
    "real_estate": "Real-estate property and tenancy operations",
    "hospitality": "Hospitality and booking operations",
    "education_ops": "Education administration",
    "agriculture": "Agriculture and farm operations",
    "it_service": "IT service management",
    "research_lab": "Research laboratory operations",
}
ACTIONS = ("get", "list", "report", "export")


def build_definitions() -> list[dict[str, Any]]:
    out = []
    for domain, label in DOMAINS.items():
        for action in ACTIONS:
            name = f"pro_{domain}_{action}"
            props: dict[str, Any] = {"record_type": {"type": "string", "minLength": 1, "maxLength": 64}}
            required = ["record_type"]
            if action == "get":
                props["record_id"] = {"type": "string", "minLength": 1, "maxLength": 80}
                required.append("record_id")
            if action == "list":
                props["limit"] = {"type": "integer", "minimum": 1, "maximum": 200, "default": 50}
                props["include_archived"] = {"type": "boolean", "default": False}
            if action == "import":
                props["records"] = {"type": "array", "minItems": 1, "maxItems": 200, "items": {"type": "object", "additionalProperties": True}}
                required.append("records")
            if action == "export":
                props["limit"] = {"type": "integer", "minimum": 1, "maximum": 500, "default": 200}
                props["format"] = {"type": "string", "enum": ["json", "csv"], "default": "json"}
            if action == "report":
                props["group_by"] = {"type": "string", "maxLength": 64}
            descriptions = {
                "create": "Persist a structured operational record.", "get": "Retrieve one owner-scoped record.",
                "list": "List owner-scoped operational records.", "update": "Update a record using a merge; preserves unspecified fields.",
                "archive": "Soft-archive a record without deleting its audit history.",
                "report": "Produce aggregate counts and numeric summaries from stored records.",
                "import": "Import structured records with per-record validation and idempotent external_ref handling.",
                "export": "Export owner-scoped records as JSON or CSV; sensitive field names are redacted."
            }
            out.append({"name": name, "description": f"{label}: {descriptions[action]} Uses NODO's local persistent operational store, isolated by authenticated owner. This is an operational data tool, not a chat-generation function. Does not connect to third-party systems unless a separate connector is configured.", "inputSchema": {"type": "object", "properties": props, "required": required, "additionalProperties": False}})
    return out


PROFESSIONAL_TOOL_DEFINITIONS = build_definitions()

# Domain-specific capabilities. Each operation performs a bounded calculation,
# validation, scheduling check, or traceability action; none is a chat-generation alias.
WORKFLOW_SPECS: dict[str, list[dict[str, Any]]] = {
    "accounting": [
        {"action":"invoice_totals","description":"Calculate invoice subtotal, discount, tax and payable total from line items.","props":{"lines":{"type":"array","minItems":1,"maxItems":500,"items":{"type":"object","properties":{"quantity":{"type":"number","exclusiveMinimum":0},"unit_price":{"type":"number","minimum":0},"tax_rate_pct":{"type":"number","minimum":0,"maximum":100}},"required":["quantity","unit_price"],"additionalProperties":False}},"discount_pct":{"type":"number","minimum":0,"maximum":100}},"required":["lines"]},
        {"action":"ledger_reconcile","description":"Reconcile debit and credit entries and identify the net imbalance.","props":{"entries":{"type":"array","minItems":1,"maxItems":5000,"items":{"type":"object","properties":{"debit":{"type":"number","minimum":0},"credit":{"type":"number","minimum":0},"reference":{"type":"string","maxLength":120}},"additionalProperties":False}},"tolerance":{"type":"number","minimum":0,"default":0.01}},"required":["entries"]},
        {"action":"receivables_aging","description":"Classify unpaid receivables into aging buckets using supplied due dates and an as-of date.","props":{"invoices":{"type":"array","minItems":1,"maxItems":5000,"items":{"type":"object","properties":{"due_date":{"type":"string","format":"date"},"amount":{"type":"number","minimum":0},"paid":{"type":"boolean","default":False}},"required":["due_date","amount"],"additionalProperties":False}},"as_of_date":{"type":"string","format":"date"}},"required":["invoices","as_of_date"]},
        {"action":"tax_summary","description":"Aggregate supplied taxable amounts by tax rate; does not determine statutory tax treatment.","props":{"transactions":{"type":"array","minItems":1,"maxItems":5000,"items":{"type":"object","properties":{"net_amount":{"type":"number"},"tax_rate_pct":{"type":"number","minimum":0,"maximum":100}},"required":["net_amount","tax_rate_pct"],"additionalProperties":False}},"currency":{"type":"string","maxLength":8}},"required":["transactions"]},
    ],
    "legal": [
        {"action":"deadline_schedule","description":"Calculate a date offset using an explicitly selected calendar-day or business-day rule and supplied holidays; not legal advice.","props":{"start_date":{"type":"string","format":"date"},"days":{"type":"integer","minimum":0,"maximum":3650},"calendar_type":{"type":"string","enum":["calendar_days","business_days"]},"holidays":{"type":"array","items":{"type":"string","format":"date"},"maxItems":500}},"required":["start_date","days","calendar_type"]},
        {"action":"conflict_check","description":"Compare supplied party names against a supplied matter list and flag exact normalized matches for human review.","props":{"parties":{"type":"array","minItems":1,"maxItems":500,"items":{"type":"string","minLength":1,"maxLength":200}},"known_parties":{"type":"array","maxItems":10000,"items":{"type":"object","properties":{"name":{"type":"string","minLength":1,"maxLength":200},"matter_ref":{"type":"string","maxLength":120}},"required":["name"],"additionalProperties":False}},"case_sensitive":{"type":"boolean","default":False}},"required":["parties","known_parties"]},
        {"action":"checklist_validate","description":"Measure completion of a matter/document checklist and list missing items.","props":{"required_items":{"type":"array","minItems":1,"maxItems":1000,"items":{"type":"string","minLength":1,"maxLength":200}},"completed_items":{"type":"array","maxItems":1000,"items":{"type":"string","maxLength":200}}},"required":["required_items","completed_items"]},
    ],
    "healthcare_admin": [
        {"action":"appointment_conflicts","description":"Detect overlapping appointments for the same resource; administrative scheduling only.","props":{"appointments":{"type":"array","minItems":1,"maxItems":3000,"items":{"type":"object","properties":{"appointment_id":{"type":"string","maxLength":120},"resource":{"type":"string","minLength":1,"maxLength":120},"start":{"type":"string","format":"date-time"},"end":{"type":"string","format":"date-time"}},"required":["resource","start","end"],"additionalProperties":False}}},"required":["appointments"]},
        {"action":"claim_validate","description":"Check administrative claim fields and arithmetic consistency; does not assess medical necessity or coverage.","props":{"claim":{"type":"object","properties":{"claim_id":{"type":"string"},"member_ref":{"type":"string"},"service_date":{"type":"string","format":"date"},"provider_ref":{"type":"string"},"lines":{"type":"array","minItems":1,"items":{"type":"object","properties":{"quantity":{"type":"number","exclusiveMinimum":0},"unit_amount":{"type":"number","minimum":0}},"required":["quantity","unit_amount"],"additionalProperties":False}},"declared_total":{"type":"number","minimum":0}},"required":["claim_id","service_date","provider_ref","lines","declared_total"],"additionalProperties":False}},"required":["claim"]},
        {"action":"waitlist_fifo","description":"Order administrative waitlist requests by submission timestamp; does not perform clinical triage or urgency ranking.","props":{"requests":{"type":"array","minItems":1,"maxItems":5000,"items":{"type":"object","properties":{"request_id":{"type":"string","maxLength":120},"requested_at":{"type":"string","format":"date-time"}},"required":["request_id","requested_at"],"additionalProperties":False}}},"required":["requests"]},
        {"action":"capacity_plan","description":"Compare expected appointment demand with supplied room and slot capacity.","props":{"rooms":{"type":"integer","minimum":0,"maximum":10000},"slots_per_room":{"type":"integer","minimum":0,"maximum":10000},"demand":{"type":"integer","minimum":0,"maximum":10000000}},"required":["rooms","slots_per_room","demand"]},
    ],
    "architecture": [
        {"action":"area_schedule","description":"Sum room/space areas and calculate their share of the declared gross area.","props":{"spaces":{"type":"array","minItems":1,"maxItems":5000,"items":{"type":"object","properties":{"name":{"type":"string","maxLength":120},"area_m2":{"type":"number","minimum":0}},"required":["name","area_m2"],"additionalProperties":False}},"gross_area_m2":{"type":"number","minimum":0}},"required":["spaces"]},
        {"action":"material_takeoff","description":"Estimate rectangular material quantities from supplied dimensions and waste allowance.","props":{"items":{"type":"array","minItems":1,"maxItems":2000,"items":{"type":"object","properties":{"name":{"type":"string","maxLength":120},"length_m":{"type":"number","minimum":0},"width_m":{"type":"number","minimum":0},"quantity":{"type":"number","exclusiveMinimum":0},"waste_pct":{"type":"number","minimum":0,"maximum":100}},"required":["name","length_m","width_m","quantity"],"additionalProperties":False}}},"required":["items"]},
        {"action":"revision_compare","description":"Compare two supplied revision manifests by item identifier and report added, removed and changed items.","props":{"previous":{"type":"array","items":{"type":"object","properties":{"id":{"type":"string","minLength":1,"maxLength":120},"revision":{"type":"string","maxLength":80}},"required":["id"],"additionalProperties":False},"maxItems":10000},"current":{"type":"array","items":{"type":"object","properties":{"id":{"type":"string","minLength":1,"maxLength":120},"revision":{"type":"string","maxLength":80}},"required":["id"],"additionalProperties":False},"maxItems":10000}},"required":["previous","current"]},
        {"action":"room_fit","description":"Check whether a supplied rectangular object footprint fits a room in its unrotated orientation.","props":{"room_length_m":{"type":"number","exclusiveMinimum":0},"room_width_m":{"type":"number","exclusiveMinimum":0},"object_length_m":{"type":"number","exclusiveMinimum":0},"object_width_m":{"type":"number","exclusiveMinimum":0},"clearance_m":{"type":"number","minimum":0,"default":0}},"required":["room_length_m","room_width_m","object_length_m","object_width_m"]},
    ],
    "construction": [
        {"action":"boq_estimate","description":"Calculate a bill-of-quantities estimate from measured quantities, unit rates and waste percentages.","props":{"lines":{"type":"array","minItems":1,"maxItems":5000,"items":{"type":"object","properties":{"item":{"type":"string","maxLength":120},"quantity":{"type":"number","minimum":0},"unit_cost":{"type":"number","minimum":0},"waste_pct":{"type":"number","minimum":0,"maximum":100}},"required":["item","quantity","unit_cost"],"additionalProperties":False}}},"required":["lines"]},
        {"action":"progress_variance","description":"Compare planned and actual completion and quantify schedule progress variance.","props":{"planned_pct":{"type":"number","minimum":0,"maximum":100},"actual_pct":{"type":"number","minimum":0,"maximum":100}},"required":["planned_pct","actual_pct"]},
        {"action":"rfi_aging","description":"Calculate age of open requests for information from supplied issue dates.","props":{"rfis":{"type":"array","minItems":1,"maxItems":5000,"items":{"type":"object","properties":{"rfi_id":{"type":"string","maxLength":120},"issued_date":{"type":"string","format":"date"},"status":{"type":"string","maxLength":80}},"required":["rfi_id","issued_date","status"],"additionalProperties":False}},"as_of_date":{"type":"string","format":"date"}},"required":["rfis","as_of_date"]},
        {"action":"safety_checklist","description":"Evaluate completion of supplied non-specialized site checklist items; does not replace a qualified safety inspection.","props":{"required_items":{"type":"array","minItems":1,"maxItems":1000,"items":{"type":"string","maxLength":200}},"completed_items":{"type":"array","maxItems":1000,"items":{"type":"string","maxLength":200}}},"required":["required_items","completed_items"]},
    ],
    "engineering": [
        {"action":"maintenance_due","description":"Calculate maintenance due date from last service and a supplied interval.","props":{"last_service":{"type":"string","format":"date"},"interval_days":{"type":"integer","minimum":1,"maximum":36500},"as_of_date":{"type":"string","format":"date"}},"required":["last_service","interval_days"]},
        {"action":"asset_criticality","description":"Calculate a transparent likelihood × impact score from supplied 1–5 ratings; not a certified engineering assessment.","props":{"likelihood":{"type":"integer","minimum":1,"maximum":5},"impact":{"type":"integer","minimum":1,"maximum":5},"detectability":{"type":"integer","minimum":1,"maximum":5}},"required":["likelihood","impact","detectability"]},
        {"action":"calibration_due","description":"Calculate instrument calibration due date from last calibration and a supplied interval.","props":{"last_calibration":{"type":"string","format":"date"},"interval_days":{"type":"integer","minimum":1,"maximum":36500},"as_of_date":{"type":"string","format":"date"}},"required":["last_calibration","interval_days"]},
        {"action":"spare_parts_reorder","description":"Calculate reorder point and suggested replenishment from average consumption, lead time, safety stock and available stock.","props":{"daily_usage":{"type":"number","minimum":0},"lead_time_days":{"type":"number","minimum":0},"safety_stock":{"type":"number","minimum":0},"on_hand":{"type":"number","minimum":0}},"required":["daily_usage","lead_time_days","safety_stock","on_hand"]},
    ],
    "hr": [
        {"action":"timesheet_validate","description":"Check time entries for negative, excessive daily and excessive weekly hours.","props":{"entries":{"type":"array","minItems":1,"maxItems":5000,"items":{"type":"object","properties":{"date":{"type":"string","format":"date"},"hours":{"type":"number","minimum":0,"maximum":24}},"required":["date","hours"],"additionalProperties":False}},"daily_limit":{"type":"number","exclusiveMinimum":0,"maximum":24,"default":12},"weekly_limit":{"type":"number","exclusiveMinimum":0,"maximum":168,"default":48}},"required":["entries"]},
        {"action":"leave_balance","description":"Calculate available leave from accrued, used and pending quantities.","props":{"accrued_days":{"type":"number","minimum":0},"used_days":{"type":"number","minimum":0},"pending_days":{"type":"number","minimum":0}},"required":["accrued_days","used_days","pending_days"]},
        {"action":"onboarding_gaps","description":"Identify missing employee onboarding checklist steps.","props":{"required_steps":{"type":"array","minItems":1,"maxItems":1000,"items":{"type":"string","maxLength":200}},"completed_steps":{"type":"array","maxItems":1000,"items":{"type":"string","maxLength":200}}},"required":["required_steps","completed_steps"]},
        {"action":"shift_coverage","description":"Compare required role counts with assigned counts without evaluating employee suitability.","props":{"required_roles":{"type":"object","minProperties":1,"additionalProperties":{"type":"integer","minimum":0,"maximum":10000}},"assigned_roles":{"type":"object","additionalProperties":{"type":"integer","minimum":0,"maximum":10000}}},"required":["required_roles","assigned_roles"]},
    ],
    "logistics": [
        {"action":"load_utilization","description":"Calculate weight and volume utilization against supplied vehicle capacity.","props":{"capacity_weight_kg":{"type":"number","exclusiveMinimum":0},"capacity_volume_m3":{"type":"number","exclusiveMinimum":0},"items":{"type":"array","minItems":1,"maxItems":5000,"items":{"type":"object","properties":{"weight_kg":{"type":"number","minimum":0},"volume_m3":{"type":"number","minimum":0},"quantity":{"type":"number","exclusiveMinimum":0}},"required":["weight_kg","volume_m3","quantity"],"additionalProperties":False}}},"required":["capacity_weight_kg","capacity_volume_m3","items"]},
        {"action":"shipment_eta","description":"Estimate transit duration from user-supplied distance, average speed and dwell time; no live routing or traffic.","props":{"distance_km":{"type":"number","minimum":0},"average_speed_kmh":{"type":"number","exclusiveMinimum":0},"dwell_minutes":{"type":"number","minimum":0,"default":0}},"required":["distance_km","average_speed_kmh"]},
        {"action":"inventory_reorder","description":"Calculate inventory reorder point and suggested replenishment quantity.","props":{"average_daily_demand":{"type":"number","minimum":0},"lead_time_days":{"type":"number","minimum":0},"safety_stock":{"type":"number","minimum":0},"on_hand":{"type":"number","minimum":0}},"required":["average_daily_demand","lead_time_days","safety_stock","on_hand"]},
        {"action":"delivery_exceptions","description":"Compare planned and actual delivery timestamps and flag late or early deliveries.","props":{"deliveries":{"type":"array","minItems":1,"maxItems":5000,"items":{"type":"object","properties":{"delivery_id":{"type":"string","maxLength":120},"planned_at":{"type":"string","format":"date-time"},"actual_at":{"type":"string","format":"date-time"}},"required":["delivery_id","planned_at","actual_at"],"additionalProperties":False}}},"required":["deliveries"]},
    ],
    "retail": [
        {"action":"gross_margin","description":"Calculate gross profit and gross margin using price, cost, quantity and discount.","props":{"unit_price":{"type":"number","minimum":0},"unit_cost":{"type":"number","minimum":0},"quantity":{"type":"number","exclusiveMinimum":0},"discount_pct":{"type":"number","minimum":0,"maximum":100,"default":0}},"required":["unit_price","unit_cost","quantity"]},
        {"action":"reorder_plan","description":"Calculate reorder point and suggested replenishment from daily sales and lead time.","props":{"average_daily_sales":{"type":"number","minimum":0},"lead_time_days":{"type":"number","minimum":0},"safety_stock":{"type":"number","minimum":0},"on_hand":{"type":"number","minimum":0}},"required":["average_daily_sales","lead_time_days","safety_stock","on_hand"]},
        {"action":"sales_variance","description":"Calculate sales variance against target in absolute and percentage terms.","props":{"target":{"type":"number","minimum":0},"actual":{"type":"number","minimum":0}},"required":["target","actual"]},
        {"action":"return_rate","description":"Calculate returned-unit rate against sold units.","props":{"sold_units":{"type":"number","exclusiveMinimum":0},"returned_units":{"type":"number","minimum":0}},"required":["sold_units","returned_units"]},
    ],
    "manufacturing": [
        {"action":"oee","description":"Calculate overall equipment effectiveness from supplied availability, performance and quality percentages.","props":{"availability_pct":{"type":"number","minimum":0,"maximum":100},"performance_pct":{"type":"number","minimum":0,"maximum":100},"quality_pct":{"type":"number","minimum":0,"maximum":100}},"required":["availability_pct","performance_pct","quality_pct"]},
        {"action":"yield","description":"Calculate good-unit yield and reject count from supplied production counts.","props":{"total_units":{"type":"integer","minimum":1},"good_units":{"type":"integer","minimum":0}},"required":["total_units","good_units"]},
        {"action":"downtime_analysis","description":"Calculate planned/unplanned downtime duration from supplied timestamps and categories.","props":{"events":{"type":"array","minItems":1,"maxItems":5000,"items":{"type":"object","properties":{"start":{"type":"string","format":"date-time"},"end":{"type":"string","format":"date-time"},"category":{"type":"string","maxLength":80}},"required":["start","end","category"],"additionalProperties":False}}},"required":["events"]},
    ],
    "real_estate": [
        {"action":"rental_yield","description":"Calculate gross and net annual rental yield from supplied property value, rent and costs.","props":{"purchase_price":{"type":"number","exclusiveMinimum":0},"monthly_rent":{"type":"number","minimum":0},"annual_costs":{"type":"number","minimum":0}},"required":["purchase_price","monthly_rent","annual_costs"]},
        {"action":"lease_escalation","description":"Calculate projected rent after periodic compounding using a supplied escalation rate.","props":{"base_rent":{"type":"number","minimum":0},"annual_rate_pct":{"type":"number","minimum":-100,"maximum":500},"periods":{"type":"integer","minimum":0,"maximum":100}},"required":["base_rent","annual_rate_pct","periods"]},
        {"action":"vacancy_metrics","description":"Calculate occupied and vacant units and vacancy percentage.","props":{"total_units":{"type":"integer","minimum":1},"vacant_units":{"type":"integer","minimum":0}},"required":["total_units","vacant_units"]},
        {"action":"maintenance_reserve","description":"Calculate annual reserve from supplied asset value and reserve percentage.","props":{"asset_value":{"type":"number","minimum":0},"annual_rate_pct":{"type":"number","minimum":0,"maximum":100}},"required":["asset_value","annual_rate_pct"]},
    ],
    "hospitality": [
        {"action":"revpar","description":"Calculate revenue per available room-night from supplied revenue and inventory.","props":{"room_revenue":{"type":"number","minimum":0},"available_room_nights":{"type":"number","exclusiveMinimum":0}},"required":["room_revenue","available_room_nights"]},
        {"action":"occupancy","description":"Calculate room-night occupancy percentage.","props":{"sold_room_nights":{"type":"number","minimum":0},"available_room_nights":{"type":"number","exclusiveMinimum":0}},"required":["sold_room_nights","available_room_nights"]},
        {"action":"booking_conflicts","description":"Detect overlapping date intervals for the same room; check-out date is treated as exclusive.","props":{"bookings":{"type":"array","minItems":1,"maxItems":10000,"items":{"type":"object","properties":{"booking_id":{"type":"string","maxLength":120},"room":{"type":"string","minLength":1,"maxLength":80},"check_in":{"type":"string","format":"date"},"check_out":{"type":"string","format":"date"}},"required":["booking_id","room","check_in","check_out"],"additionalProperties":False}}},"required":["bookings"]},
        {"action":"housekeeping_load","description":"Estimate rooms per staff member and staffing gap from supplied workload assumptions.","props":{"checkout_rooms":{"type":"integer","minimum":0},"occupied_rooms":{"type":"integer","minimum":0},"staff_count":{"type":"integer","minimum":0},"rooms_per_staff":{"type":"number","exclusiveMinimum":0}},"required":["checkout_rooms","occupied_rooms","staff_count","rooms_per_staff"]},
    ],
    "education_ops": [
        {"action":"gradebook","description":"Calculate weighted grade from supplied component scores and weights.","props":{"components":{"type":"array","minItems":1,"maxItems":500,"items":{"type":"object","properties":{"name":{"type":"string","maxLength":120},"score":{"type":"number","minimum":0,"maximum":100},"weight_pct":{"type":"number","minimum":0,"maximum":100}},"required":["score","weight_pct"],"additionalProperties":False}}},"required":["components"]},
        {"action":"attendance","description":"Calculate attendance percentage and sessions remaining under a supplied target.","props":{"sessions_total":{"type":"integer","minimum":1},"sessions_attended":{"type":"integer","minimum":0},"target_pct":{"type":"number","minimum":0,"maximum":100,"default":75}},"required":["sessions_total","sessions_attended"]},
        {"action":"room_capacity","description":"Check enrolment against room capacity and report the capacity gap.","props":{"enrolment":{"type":"integer","minimum":0},"room_capacity":{"type":"integer","minimum":0}},"required":["enrolment","room_capacity"]},
        {"action":"workload","description":"Sum planned teaching, assessment and independent-study hours.","props":{"teaching_hours":{"type":"number","minimum":0},"assessment_hours":{"type":"number","minimum":0},"independent_hours":{"type":"number","minimum":0}},"required":["teaching_hours","assessment_hours","independent_hours"]},
    ],
    "agriculture": [
        {"action":"plant_population","description":"Estimate plant population per hectare from row and in-row spacing.","props":{"row_spacing_m":{"type":"number","exclusiveMinimum":0},"plant_spacing_m":{"type":"number","exclusiveMinimum":0},"area_hectares":{"type":"number","exclusiveMinimum":0,"default":1}},"required":["row_spacing_m","plant_spacing_m"]},
        {"action":"irrigation_volume","description":"Calculate gross irrigation water volume from area and supplied application depth; does not prescribe crop needs.","props":{"area_hectares":{"type":"number","exclusiveMinimum":0},"depth_mm":{"type":"number","minimum":0}},"required":["area_hectares","depth_mm"]},
        {"action":"yield_estimate","description":"Project harvest quantity from measured yield per hectare and area.","props":{"area_hectares":{"type":"number","minimum":0},"yield_per_hectare_kg":{"type":"number","minimum":0}},"required":["area_hectares","yield_per_hectare_kg"]},
        {"action":"harvest_loss","description":"Calculate damaged/marketable ratio from supplied harvested and damaged weights.","props":{"total_kg":{"type":"number","exclusiveMinimum":0},"damaged_kg":{"type":"number","minimum":0}},"required":["total_kg","damaged_kg"]},
    ],
    "it_service": [
        {"action":"sla_clock","description":"Calculate a response deadline from a timestamp and supplied SLA minutes; does not model business calendars unless supplied externally.","props":{"created_at":{"type":"string","format":"date-time"},"sla_minutes":{"type":"integer","minimum":1,"maximum":525600}},"required":["created_at","sla_minutes"]},
        {"action":"incident_priority","description":"Map supplied impact and urgency ratings to a transparent 1–5 priority matrix.","props":{"impact":{"type":"integer","minimum":1,"maximum":5},"urgency":{"type":"integer","minimum":1,"maximum":5}},"required":["impact","urgency"]},
        {"action":"change_risk","description":"Calculate an explainable change-risk score from impact, complexity, test coverage and rollback readiness.","props":{"impact":{"type":"integer","minimum":1,"maximum":5},"complexity":{"type":"integer","minimum":1,"maximum":5},"test_coverage_pct":{"type":"number","minimum":0,"maximum":100},"rollback_ready":{"type":"boolean"}},"required":["impact","complexity","test_coverage_pct","rollback_ready"]},
        {"action":"capacity_utilization","description":"Calculate service capacity utilization and remaining headroom.","props":{"used_units":{"type":"number","minimum":0},"available_units":{"type":"number","exclusiveMinimum":0}},"required":["used_units","available_units"]},
    ],
    "research_lab": [
        {"action":"dilution","description":"Calculate stock-solution volume using C1V1=C2V2; assumes concentrations use the same units and compatible chemistry.","props":{"stock_concentration":{"type":"number","exclusiveMinimum":0},"target_concentration":{"type":"number","minimum":0},"final_volume":{"type":"number","exclusiveMinimum":0}},"required":["stock_concentration","target_concentration","final_volume"]},
        {"action":"replicate_stats","description":"Calculate mean, median, sample standard deviation and coefficient of variation for supplied numeric replicates.","props":{"values":{"type":"array","minItems":2,"maxItems":100000,"items":{"type":"number"}}},"required":["values"]},
        {"action":"instrument_availability","description":"Check a requested instrument time interval against supplied maintenance blocks.","props":{"requested_start":{"type":"string","format":"date-time"},"requested_end":{"type":"string","format":"date-time"},"maintenance_blocks":{"type":"array","maxItems":5000,"items":{"type":"object","properties":{"start":{"type":"string","format":"date-time"},"end":{"type":"string","format":"date-time"}},"required":["start","end"],"additionalProperties":False}}},"required":["requested_start","requested_end"]},
    ],
}



# v1.55.0: deeper profession-specific operations. These are bounded local
# calculations/validators over operator-supplied data, not chat-generation tools.
EXTENDED_WORKFLOW_SPECS: dict[str, list[dict[str, Any]]] = {
    "accounting": [
        {"action":"payables_aging","description":"Classify unpaid supplier bills into aging buckets using supplied due dates and an as-of date.","props":{"bills":{"type":"array","minItems":1,"maxItems":5000,"items":{"type":"object","properties":{"due_date":{"type":"string","format":"date"},"amount":{"type":"number","minimum":0},"paid":{"type":"boolean","default":False}},"required":["due_date","amount"],"additionalProperties":False}},"as_of_date":{"type":"string","format":"date"}},"required":["bills","as_of_date"]},
        {"action":"cash_flow_projection","description":"Roll forward cash balances across supplied periods using explicit inflows and outflows; no bank connection.","props":{"opening_cash":{"type":"number"},"periods":{"type":"array","minItems":1,"maxItems":120,"items":{"type":"object","properties":{"label":{"type":"string","maxLength":80},"inflows":{"type":"number","minimum":0},"outflows":{"type":"number","minimum":0}},"required":["label","inflows","outflows"],"additionalProperties":False}}},"required":["opening_cash","periods"]},
        {"action":"bank_statement_match","description":"Match supplied ledger and statement lines one-to-one by reference or amount tolerance; no bank login or retrieval.","props":{"ledger":{"type":"array","minItems":1,"maxItems":5000,"items":{"type":"object","properties":{"reference":{"type":"string","maxLength":120},"amount":{"type":"number"}},"required":["amount"],"additionalProperties":False}},"statement":{"type":"array","minItems":1,"maxItems":5000,"items":{"type":"object","properties":{"reference":{"type":"string","maxLength":120},"amount":{"type":"number"}},"required":["amount"],"additionalProperties":False}},"tolerance":{"type":"number","minimum":0,"default":0.01}},"required":["ledger","statement"]},
        {"action":"invoice_line_validate","description":"Recalculate invoice line extensions and compare their sum with an operator-supplied declared total.","props":{"lines":{"type":"array","minItems":1,"maxItems":1000,"items":{"type":"object","properties":{"quantity":{"type":"number","exclusiveMinimum":0},"unit_price":{"type":"number","minimum":0},"tax_rate_pct":{"type":"number","minimum":0,"maximum":100}},"required":["quantity","unit_price"],"additionalProperties":False}},"discount_pct":{"type":"number","minimum":0,"maximum":100,"default":0},"declared_total":{"type":"number","minimum":0},"tolerance":{"type":"number","minimum":0,"default":0.02}},"required":["lines","declared_total"]},
    ],
    "legal": [
        {"action":"matter_deadline_matrix","description":"Calculate multiple explicitly defined matter deadlines with calendar/business-day rules and supplied holidays; legal rule selection remains human-controlled.","props":{"matters":{"type":"array","minItems":1,"maxItems":1000,"items":{"type":"object","properties":{"matter_ref":{"type":"string","maxLength":120},"start_date":{"type":"string","format":"date"},"days":{"type":"integer","minimum":0,"maximum":3650},"calendar_type":{"type":"string","enum":["calendar_days","business_days"]},"holidays":{"type":"array","maxItems":500,"items":{"type":"string","format":"date"}}},"required":["matter_ref","start_date","days","calendar_type"],"additionalProperties":False}}},"required":["matters"]},
        {"action":"document_retention_due","description":"Calculate a record-retention date from a supplied retention period and identify whether the supplied as-of date has passed it; does not decide applicable law.","props":{"records":{"type":"array","minItems":1,"maxItems":5000,"items":{"type":"object","properties":{"record_ref":{"type":"string","maxLength":120},"event_date":{"type":"string","format":"date"},"retention_years":{"type":"integer","minimum":0,"maximum":200}},"required":["record_ref","event_date","retention_years"],"additionalProperties":False}},"as_of_date":{"type":"string","format":"date"}},"required":["records","as_of_date"]},
        {"action":"time_billing_rollup","description":"Aggregate billable time and fees from explicit durations and hourly rates; does not determine fee reasonableness.","props":{"entries":{"type":"array","minItems":1,"maxItems":5000,"items":{"type":"object","properties":{"matter_ref":{"type":"string","maxLength":120},"duration_minutes":{"type":"number","minimum":0},"hourly_rate":{"type":"number","minimum":0},"billable":{"type":"boolean","default":True}},"required":["duration_minutes","hourly_rate"],"additionalProperties":False}}},"required":["entries"]},
        {"action":"matter_budget_variance","description":"Compare matter budget with actual and committed costs and calculate remaining forecast headroom.","props":{"budget":{"type":"number","minimum":0},"actual_costs":{"type":"array","minItems":0,"maxItems":5000,"items":{"type":"number","minimum":0}},"committed_costs":{"type":"array","maxItems":5000,"items":{"type":"number","minimum":0}}},"required":["budget","actual_costs"]},
    ],
    "healthcare_admin": [
        {"action":"no_show_metrics","description":"Calculate administrative appointment completion, cancellation and no-show rates from supplied counts; not a clinical quality metric.","props":{"booked":{"type":"integer","minimum":0},"completed":{"type":"integer","minimum":0},"cancelled":{"type":"integer","minimum":0},"no_show":{"type":"integer","minimum":0}},"required":["booked","completed","cancelled","no_show"]},
        {"action":"room_turnover_capacity","description":"Estimate administrative room turnover capacity from cleaning duration, room count, staff and available minutes.","props":{"rooms_to_turnover":{"type":"integer","minimum":0},"cleaning_minutes_per_room":{"type":"number","exclusiveMinimum":0},"staff_count":{"type":"integer","minimum":0},"window_minutes":{"type":"number","minimum":0},"parallel_rooms_per_staff":{"type":"number","exclusiveMinimum":0,"default":1}},"required":["rooms_to_turnover","cleaning_minutes_per_room","staff_count","window_minutes"]},
        {"action":"authorization_queue","description":"Summarize supplied administrative authorization requests by status and age threshold; no insurer eligibility lookup.","props":{"requests":{"type":"array","minItems":0,"maxItems":10000,"items":{"type":"object","properties":{"request_ref":{"type":"string","maxLength":120},"submitted_date":{"type":"string","format":"date"},"status":{"type":"string","enum":["pending","approved","denied","cancelled"]}},"required":["submitted_date","status"],"additionalProperties":False}},"as_of_date":{"type":"string","format":"date"},"stale_after_days":{"type":"integer","minimum":0,"maximum":3650,"default":7}},"required":["requests","as_of_date"]},
        {"action":"provider_schedule_utilization","description":"Compute schedule utilization from booked and available minutes by resource; does not assess clinical suitability.","props":{"resources":{"type":"array","minItems":1,"maxItems":1000,"items":{"type":"object","properties":{"resource_ref":{"type":"string","maxLength":120},"available_minutes":{"type":"number","exclusiveMinimum":0},"booked_minutes":{"type":"number","minimum":0}},"required":["available_minutes","booked_minutes"],"additionalProperties":False}}},"required":["resources"]},
    ],
    "architecture": [
        {"action":"drawing_scale_convert","description":"Convert measured drawing lengths to real dimensions using an explicitly supplied scale ratio.","props":{"scale_real_units":{"type":"number","exclusiveMinimum":0},"scale_drawing_units":{"type":"number","exclusiveMinimum":0},"measurements":{"type":"array","minItems":1,"maxItems":2000,"items":{"type":"object","properties":{"label":{"type":"string","maxLength":120},"drawing_length":{"type":"number","minimum":0}},"required":["drawing_length"],"additionalProperties":False}}},"required":["scale_real_units","scale_drawing_units","measurements"]},
        {"action":"energy_load_estimate","description":"Aggregate connected electrical load and estimated energy from supplied equipment ratings, quantities and use hours; not an electrical code assessment.","props":{"equipment":{"type":"array","minItems":1,"maxItems":2000,"items":{"type":"object","properties":{"name":{"type":"string","maxLength":120},"watts_each":{"type":"number","minimum":0},"quantity":{"type":"number","exclusiveMinimum":0},"hours_per_day":{"type":"number","minimum":0,"maximum":24}},"required":["watts_each","quantity","hours_per_day"],"additionalProperties":False}},"diversity_factor":{"type":"number","minimum":0,"maximum":1,"default":1}},"required":["equipment"]},
        {"action":"window_wall_ratio","description":"Calculate glazing-to-wall area ratio from supplied dimensions; does not assert compliance with local building regulations.","props":{"glazing_area_m2":{"type":"number","minimum":0},"gross_wall_area_m2":{"type":"number","exclusiveMinimum":0}},"required":["glazing_area_m2","gross_wall_area_m2"]},
        {"action":"project_fee_schedule","description":"Allocate a project fee across milestones and verify supplied milestone weights total 100 percent.","props":{"fee_total":{"type":"number","minimum":0},"milestones":{"type":"array","minItems":1,"maxItems":200,"items":{"type":"object","properties":{"name":{"type":"string","maxLength":120},"weight_pct":{"type":"number","minimum":0,"maximum":100}},"required":["name","weight_pct"],"additionalProperties":False}}},"required":["fee_total","milestones"]},
    ],
    "construction": [
        {"action":"concrete_volume","description":"Calculate geometric concrete volume from dimensions, count and a supplied waste allowance; not a structural design calculation.","props":{"length_m":{"type":"number","minimum":0},"width_m":{"type":"number","minimum":0},"depth_m":{"type":"number","minimum":0},"count":{"type":"number","exclusiveMinimum":0,"default":1},"waste_pct":{"type":"number","minimum":0,"maximum":100,"default":0}},"required":["length_m","width_m","depth_m"]},
        {"action":"change_order_valuation","description":"Calculate a change-order estimate from direct cost and supplied overhead, profit and contingency rates.","props":{"direct_cost":{"type":"number","minimum":0},"overhead_pct":{"type":"number","minimum":0,"maximum":100,"default":0},"profit_pct":{"type":"number","minimum":0,"maximum":100,"default":0},"contingency_pct":{"type":"number","minimum":0,"maximum":100,"default":0}},"required":["direct_cost"]},
        {"action":"schedule_critical_path","description":"Compute earliest dates and a deterministic critical path from a dependency graph of project tasks; rejects missing dependencies and cycles.","props":{"tasks":{"type":"array","minItems":1,"maxItems":2000,"items":{"type":"object","properties":{"task_id":{"type":"string","minLength":1,"maxLength":80},"duration_days":{"type":"number","minimum":0},"depends_on":{"type":"array","maxItems":200,"items":{"type":"string","maxLength":80}}},"required":["task_id","duration_days"],"additionalProperties":False}}},"required":["tasks"]},
        {"action":"equipment_utilization","description":"Calculate utilization and unused capacity from operating and available equipment hours.","props":{"assets":{"type":"array","minItems":1,"maxItems":2000,"items":{"type":"object","properties":{"asset_ref":{"type":"string","maxLength":120},"operating_hours":{"type":"number","minimum":0},"available_hours":{"type":"number","exclusiveMinimum":0}},"required":["operating_hours","available_hours"],"additionalProperties":False}}},"required":["assets"]},
    ],
    "engineering": [
        {"action":"pump_hydraulic_power","description":"Calculate ideal hydraulic power and estimated shaft input from supplied flow, head, fluid density and efficiency; not equipment selection advice.","props":{"flow_m3_per_hour":{"type":"number","minimum":0},"head_m":{"type":"number","minimum":0},"density_kg_m3":{"type":"number","exclusiveMinimum":0,"default":1000},"efficiency_pct":{"type":"number","exclusiveMinimum":0,"maximum":100}},"required":["flow_m3_per_hour","head_m","efficiency_pct"]},
        {"action":"tolerance_stackup","description":"Calculate worst-case minimum and maximum dimensions from nominal values and bilateral tolerances.","props":{"dimensions":{"type":"array","minItems":1,"maxItems":1000,"items":{"type":"object","properties":{"name":{"type":"string","maxLength":120},"nominal":{"type":"number"},"tolerance_plus":{"type":"number","minimum":0},"tolerance_minus":{"type":"number","minimum":0}},"required":["nominal","tolerance_plus","tolerance_minus"],"additionalProperties":False}}},"required":["dimensions"]},
        {"action":"bearing_life_estimate","description":"Estimate basic bearing rating life from supplied dynamic rating, equivalent load, exponent and speed; use manufacturer data for engineering decisions.","props":{"dynamic_rating_n":{"type":"number","exclusiveMinimum":0},"equivalent_load_n":{"type":"number","exclusiveMinimum":0},"life_exponent":{"type":"number","exclusiveMinimum":0,"default":3},"speed_rpm":{"type":"number","exclusiveMinimum":0}},"required":["dynamic_rating_n","equivalent_load_n","speed_rpm"]},
        {"action":"power_energy_cost","description":"Calculate energy consumption and cost from supplied power, duty hours, days and tariff.","props":{"power_kw":{"type":"number","minimum":0},"hours_per_day":{"type":"number","minimum":0,"maximum":24},"days":{"type":"number","minimum":0},"tariff_per_kwh":{"type":"number","minimum":0}},"required":["power_kw","hours_per_day","days","tariff_per_kwh"]},
    ],
    "hr": [
        {"action":"gross_pay_estimate","description":"Estimate gross pay from supplied hours, rates and overtime multiplier; excludes taxes, statutory deductions and jurisdictional rules.","props":{"regular_hours":{"type":"number","minimum":0},"overtime_hours":{"type":"number","minimum":0},"hourly_rate":{"type":"number","minimum":0},"overtime_multiplier":{"type":"number","minimum":0,"default":1.5}},"required":["regular_hours","overtime_hours","hourly_rate"]},
        {"action":"recruitment_funnel","description":"Calculate stage-to-stage candidate conversion from supplied recruitment counts.","props":{"stages":{"type":"array","minItems":2,"maxItems":30,"items":{"type":"object","properties":{"name":{"type":"string","maxLength":80},"candidate_count":{"type":"integer","minimum":0}},"required":["name","candidate_count"],"additionalProperties":False}}},"required":["stages"]},
        {"action":"training_compliance","description":"Measure completion of required training records by employee and course; administrative tracking only.","props":{"assignments":{"type":"array","minItems":0,"maxItems":10000,"items":{"type":"object","properties":{"employee_ref":{"type":"string","maxLength":120},"course_ref":{"type":"string","maxLength":120},"status":{"type":"string","enum":["assigned","in_progress","completed","waived"]}},"required":["employee_ref","course_ref","status"],"additionalProperties":False}}},"required":["assignments"]},
        {"action":"absence_rate","description":"Calculate absence rate from scheduled and missed workdays and return remaining attendance days.","props":{"scheduled_days":{"type":"number","exclusiveMinimum":0},"absent_days":{"type":"number","minimum":0}},"required":["scheduled_days","absent_days"]},
    ],
    "logistics": [
        {"action":"fleet_fuel_efficiency","description":"Calculate fleet fuel economy, fuel consumption and cost from supplied distance, fuel and tariff.","props":{"distance_km":{"type":"number","minimum":0},"fuel_litres":{"type":"number","exclusiveMinimum":0},"fuel_price_per_litre":{"type":"number","minimum":0}},"required":["distance_km","fuel_litres","fuel_price_per_litre"]},
        {"action":"shipment_manifest_reconcile","description":"Compare manifested and scanned quantities by item reference and report shortages/excesses.","props":{"manifest":{"type":"array","minItems":1,"maxItems":5000,"items":{"type":"object","properties":{"item_ref":{"type":"string","minLength":1,"maxLength":120},"quantity":{"type":"number","minimum":0}},"required":["item_ref","quantity"],"additionalProperties":False}},"scanned":{"type":"array","maxItems":5000,"items":{"type":"object","properties":{"item_ref":{"type":"string","minLength":1,"maxLength":120},"quantity":{"type":"number","minimum":0}},"required":["item_ref","quantity"],"additionalProperties":False}}},"required":["manifest","scanned"]},
        {"action":"dock_schedule_conflicts","description":"Detect overlapping loading-bay reservations using supplied UTC or offset-aware intervals.","props":{"reservations":{"type":"array","minItems":1,"maxItems":5000,"items":{"type":"object","properties":{"reservation_ref":{"type":"string","maxLength":120},"dock_ref":{"type":"string","minLength":1,"maxLength":80},"start":{"type":"string","format":"date-time"},"end":{"type":"string","format":"date-time"}},"required":["dock_ref","start","end"],"additionalProperties":False}}},"required":["reservations"]},
        {"action":"cold_chain_excursions","description":"Flag supplied temperature readings outside operator-specified min/max bounds; does not decide product disposition.","props":{"readings":{"type":"array","minItems":1,"maxItems":10000,"items":{"type":"object","properties":{"timestamp":{"type":"string","format":"date-time"},"temperature_c":{"type":"number"}},"required":["timestamp","temperature_c"],"additionalProperties":False}},"minimum_c":{"type":"number"},"maximum_c":{"type":"number"}},"required":["readings","minimum_c","maximum_c"]},
    ],
    "retail": [
        {"action":"basket_metrics","description":"Calculate average order value, units per transaction and revenue per unit from aggregate POS counts.","props":{"orders":{"type":"integer","exclusiveMinimum":0},"revenue":{"type":"number","minimum":0},"units":{"type":"number","minimum":0}},"required":["orders","revenue","units"]},
        {"action":"stock_count_variance","description":"Compare counted stock with system quantity and calculate the inventory value variance.","props":{"system_quantity":{"type":"number","minimum":0},"counted_quantity":{"type":"number","minimum":0},"unit_cost":{"type":"number","minimum":0}},"required":["system_quantity","counted_quantity","unit_cost"]},
        {"action":"promotion_lift","description":"Calculate units and revenue lift versus a supplied baseline; baseline zero is reported without division.","props":{"baseline_units":{"type":"number","minimum":0},"promotion_units":{"type":"number","minimum":0},"baseline_revenue":{"type":"number","minimum":0},"promotion_revenue":{"type":"number","minimum":0}},"required":["baseline_units","promotion_units","baseline_revenue","promotion_revenue"]},
        {"action":"price_floor_check","description":"Calculate minimum selling price for a target gross margin including unit cost and percentage fees.","props":{"unit_cost":{"type":"number","minimum":0},"fixed_fee_per_unit":{"type":"number","minimum":0,"default":0},"percentage_fee_pct":{"type":"number","minimum":0,"maximum":99.99,"default":0},"target_margin_pct":{"type":"number","minimum":0,"maximum":99.99}},"required":["unit_cost","target_margin_pct"]},
    ],
    "manufacturing": [
        {"action":"scrap_cost","description":"Calculate direct scrap value and disposal cost from rejected quantity and supplied unit costs.","props":{"rejected_units":{"type":"number","minimum":0},"unit_cost":{"type":"number","minimum":0},"disposal_cost_per_unit":{"type":"number","minimum":0,"default":0}},"required":["rejected_units","unit_cost"]},
        {"action":"cycle_time_capacity","description":"Estimate theoretical and adjusted output capacity from cycle time, shift duration and uptime.","props":{"cycle_seconds_per_unit":{"type":"number","exclusiveMinimum":0},"shift_minutes":{"type":"number","minimum":0},"uptime_pct":{"type":"number","minimum":0,"maximum":100,"default":100},"demand_units":{"type":"number","minimum":0}},"required":["cycle_seconds_per_unit","shift_minutes","demand_units"]},
        {"action":"defect_pareto","description":"Rank supplied defect categories by count and calculate cumulative percentage for quality prioritization.","props":{"defects":{"type":"array","minItems":1,"maxItems":1000,"items":{"type":"object","properties":{"category":{"type":"string","minLength":1,"maxLength":120},"count":{"type":"integer","minimum":0}},"required":["category","count"],"additionalProperties":False}}},"required":["defects"]},
        {"action":"material_requirement_plan","description":"Calculate gross and net component requirements for a planned build using a supplied bill of materials and stock quantities.","props":{"planned_units":{"type":"number","minimum":0},"components":{"type":"array","minItems":1,"maxItems":1000,"items":{"type":"object","properties":{"item_ref":{"type":"string","minLength":1,"maxLength":120},"quantity_per_unit":{"type":"number","minimum":0},"stock_on_hand":{"type":"number","minimum":0},"waste_pct":{"type":"number","minimum":0,"maximum":100,"default":0}},"required":["item_ref","quantity_per_unit","stock_on_hand"],"additionalProperties":False}}},"required":["planned_units","components"]},
    ],
    "real_estate": [
        {"action":"mortgage_payment_estimate","description":"Estimate fixed monthly principal-and-interest payment from supplied principal, nominal annual rate and term; excludes fees, insurance and taxes.","props":{"principal":{"type":"number","exclusiveMinimum":0},"annual_rate_pct":{"type":"number","minimum":0,"maximum":100},"term_months":{"type":"integer","minimum":1,"maximum":1200}},"required":["principal","annual_rate_pct","term_months"]},
        {"action":"operating_expense_ratio","description":"Calculate property operating expense ratio from supplied operating expenses and effective gross income.","props":{"operating_expenses":{"type":"number","minimum":0},"effective_gross_income":{"type":"number","exclusiveMinimum":0}},"required":["operating_expenses","effective_gross_income"]},
        {"action":"lease_expiry_schedule","description":"Identify leases approaching expiration within a supplied notice window from explicit end dates.","props":{"leases":{"type":"array","minItems":0,"maxItems":10000,"items":{"type":"object","properties":{"lease_ref":{"type":"string","maxLength":120},"end_date":{"type":"string","format":"date"}},"required":["end_date"],"additionalProperties":False}},"as_of_date":{"type":"string","format":"date"},"notice_days":{"type":"integer","minimum":0,"maximum":3650}},"required":["leases","as_of_date","notice_days"]},
        {"action":"tenant_payment_balance","description":"Calculate charge, payment and outstanding balance per tenant from supplied ledger lines; no payment processing.","props":{"entries":{"type":"array","minItems":0,"maxItems":20000,"items":{"type":"object","properties":{"tenant_ref":{"type":"string","minLength":1,"maxLength":120},"entry_type":{"type":"string","enum":["charge","payment"]},"amount":{"type":"number","minimum":0}},"required":["tenant_ref","entry_type","amount"],"additionalProperties":False}}},"required":["entries"]},
    ],
    "hospitality": [
        {"action":"menu_food_cost","description":"Calculate recipe ingredient cost, food-cost percentage and gross contribution using supplied ingredient quantities and costs.","props":{"ingredients":{"type":"array","minItems":1,"maxItems":1000,"items":{"type":"object","properties":{"quantity":{"type":"number","minimum":0},"unit_cost":{"type":"number","minimum":0}},"required":["quantity","unit_cost"],"additionalProperties":False}},"selling_price":{"type":"number","exclusiveMinimum":0}},"required":["ingredients","selling_price"]},
        {"action":"rate_parity_check","description":"Compare supplied room rates across sales channels for the same stay date and flag differences beyond an operator-defined tolerance.","props":{"rates":{"type":"array","minItems":2,"maxItems":1000,"items":{"type":"object","properties":{"channel":{"type":"string","maxLength":80},"rate":{"type":"number","minimum":0},"stay_date":{"type":"string","format":"date"}},"required":["channel","rate","stay_date"],"additionalProperties":False}},"tolerance_pct":{"type":"number","minimum":0,"maximum":100,"default":0}},"required":["rates"]},
        {"action":"staffing_demand","description":"Estimate staffing required for supplied room operations using explicit per-task productivity assumptions.","props":{"tasks":{"type":"array","minItems":1,"maxItems":1000,"items":{"type":"object","properties":{"task":{"type":"string","maxLength":80},"units":{"type":"number","minimum":0},"minutes_per_unit":{"type":"number","minimum":0}},"required":["units","minutes_per_unit"],"additionalProperties":False}},"available_staff":{"type":"integer","minimum":0},"shift_minutes_per_staff":{"type":"number","exclusiveMinimum":0}},"required":["tasks","available_staff","shift_minutes_per_staff"]},
        {"action":"housekeeping_turnaround","description":"Estimate housekeeping completion time and whether a supplied turnover deadline can be met.","props":{"rooms":{"type":"integer","minimum":0},"minutes_per_room":{"type":"number","minimum":0},"staff_count":{"type":"integer","minimum":0},"parallel_rooms_per_staff":{"type":"number","exclusiveMinimum":0,"default":1},"deadline_minutes":{"type":"number","minimum":0}},"required":["rooms","minutes_per_room","staff_count","deadline_minutes"]},
    ],
    "education_ops": [
        {"action":"exam_schedule_conflicts","description":"Detect overlapping exams sharing a room or student cohort using supplied intervals.","props":{"exams":{"type":"array","minItems":1,"maxItems":5000,"items":{"type":"object","properties":{"exam_ref":{"type":"string","maxLength":120},"room_ref":{"type":"string","maxLength":80},"cohort_ref":{"type":"string","maxLength":80},"start":{"type":"string","format":"date-time"},"end":{"type":"string","format":"date-time"}},"required":["start","end"],"additionalProperties":False}}},"required":["exams"]},
        {"action":"graduation_audit","description":"Compare earned credits and completed courses with institution-supplied graduation requirements; does not certify graduation.","props":{"earned_credits":{"type":"number","minimum":0},"required_credits":{"type":"number","minimum":0},"required_courses":{"type":"array","maxItems":1000,"items":{"type":"string","maxLength":120}},"completed_courses":{"type":"array","maxItems":1000,"items":{"type":"string","maxLength":120}}},"required":["earned_credits","required_credits","required_courses","completed_courses"]},
        {"action":"scholarship_criteria_check","description":"Evaluate numeric and categorical inputs against explicit operator-supplied scholarship criteria; not a final eligibility decision.","props":{"student_metrics":{"type":"object","additionalProperties":{"type":["number","string","boolean"]}},"criteria":{"type":"array","minItems":1,"maxItems":100,"items":{"type":"object","properties":{"field":{"type":"string","minLength":1,"maxLength":80},"operator":{"type":"string","enum":["gte","lte","eq"]},"value":{"type":["number","string","boolean"]}},"required":["field","operator","value"],"additionalProperties":False}}},"required":["student_metrics","criteria"]},
        {"action":"classroom_schedule_conflicts","description":"Detect overlapping class reservations for the same room from supplied date-time intervals.","props":{"classes":{"type":"array","minItems":1,"maxItems":10000,"items":{"type":"object","properties":{"class_ref":{"type":"string","maxLength":120},"room_ref":{"type":"string","minLength":1,"maxLength":80},"start":{"type":"string","format":"date-time"},"end":{"type":"string","format":"date-time"}},"required":["room_ref","start","end"],"additionalProperties":False}}},"required":["classes"]},
    ],
    "agriculture": [
        {"action":"seed_rate_estimate","description":"Estimate seed quantity from target population, field area, germination and purity supplied by the operator; not a crop recommendation.","props":{"target_plants_per_hectare":{"type":"number","exclusiveMinimum":0},"area_hectares":{"type":"number","exclusiveMinimum":0},"germination_pct":{"type":"number","exclusiveMinimum":0,"maximum":100},"purity_pct":{"type":"number","exclusiveMinimum":0,"maximum":100},"seeds_per_kg":{"type":"number","exclusiveMinimum":0}},"required":["target_plants_per_hectare","area_hectares","germination_pct","purity_pct","seeds_per_kg"]},
        {"action":"nutrient_mass_balance","description":"Convert supplied product mass and nutrient fractions into nutrient mass and per-hectare application totals; does not prescribe rates.","props":{"product_mass_kg":{"type":"number","minimum":0},"area_hectares":{"type":"number","exclusiveMinimum":0},"nutrients":{"type":"object","minProperties":1,"maxProperties":20,"additionalProperties":{"type":"number","minimum":0,"maximum":100}}},"required":["product_mass_kg","area_hectares","nutrients"]},
        {"action":"field_area_rectangle","description":"Calculate rectangular field area and perimeter from measured side lengths; not a cadastral survey.","props":{"length_m":{"type":"number","exclusiveMinimum":0},"width_m":{"type":"number","exclusiveMinimum":0}},"required":["length_m","width_m"]},
        {"action":"storage_capacity","description":"Calculate occupied and remaining storage volume from unit count and volume per unit.","props":{"capacity_m3":{"type":"number","exclusiveMinimum":0},"units_stored":{"type":"number","minimum":0},"volume_per_unit_m3":{"type":"number","exclusiveMinimum":0}},"required":["capacity_m3","units_stored","volume_per_unit_m3"]},
    ],
    "it_service": [
        {"action":"sla_breach_report","description":"Classify supplied incidents as breached, at-risk or within SLA from timestamps and operator-supplied thresholds.","props":{"incidents":{"type":"array","minItems":1,"maxItems":10000,"items":{"type":"object","properties":{"incident_ref":{"type":"string","maxLength":120},"created_at":{"type":"string","format":"date-time"},"resolved_at":{"type":"string","format":"date-time"},"sla_minutes":{"type":"number","exclusiveMinimum":0}},"required":["created_at","sla_minutes"],"additionalProperties":False}},"as_of":{"type":"string","format":"date-time"},"at_risk_within_pct":{"type":"number","minimum":0,"maximum":100,"default":20}},"required":["incidents","as_of"]},
        {"action":"backup_retention_check","description":"Classify supplied backup snapshots against a retention window and as-of date; never deletes backup files.","props":{"snapshots":{"type":"array","minItems":0,"maxItems":10000,"items":{"type":"object","properties":{"snapshot_ref":{"type":"string","maxLength":120},"created_date":{"type":"string","format":"date"}},"required":["created_date"],"additionalProperties":False}},"as_of_date":{"type":"string","format":"date"},"retention_days":{"type":"integer","minimum":0,"maximum":36500}},"required":["snapshots","as_of_date","retention_days"]},
        {"action":"license_seat_audit","description":"Compare purchased, assigned and active license seats and report utilization and over-allocation.","props":{"purchased_seats":{"type":"integer","minimum":0},"assigned_seats":{"type":"integer","minimum":0},"active_seats":{"type":"integer","minimum":0}},"required":["purchased_seats","assigned_seats","active_seats"]},
        {"action":"patch_status_inventory","description":"Summarize operator-supplied asset patch states and severity classes; does not scan assets or verify vendor advisories.","props":{"assets":{"type":"array","minItems":0,"maxItems":20000,"items":{"type":"object","properties":{"asset_ref":{"type":"string","maxLength":120},"severity":{"type":"string","enum":["critical","high","medium","low","unknown"]},"patched":{"type":"boolean"}},"required":["severity","patched"],"additionalProperties":False}}},"required":["assets"]},
    ],
    "research_lab": [
        {"action":"linear_calibration_fit","description":"Fit a simple least-squares linear calibration curve and report slope, intercept and R-squared from supplied standards.","props":{"standards":{"type":"array","minItems":3,"maxItems":10000,"items":{"type":"object","properties":{"concentration":{"type":"number"},"response":{"type":"number"}},"required":["concentration","response"],"additionalProperties":False}}},"required":["standards"]},
        {"action":"uncertainty_budget","description":"Combine independent standard uncertainties using root-sum-square with supplied sensitivity coefficients.","props":{"components":{"type":"array","minItems":1,"maxItems":1000,"items":{"type":"object","properties":{"name":{"type":"string","maxLength":120},"standard_uncertainty":{"type":"number","minimum":0},"sensitivity_coefficient":{"type":"number"}},"required":["standard_uncertainty","sensitivity_coefficient"],"additionalProperties":False}}},"required":["components"]},
        {"action":"inventory_expiry_fifo","description":"Sort supplied stock batches by expiry date and calculate available quantities in FIFO order; does not release or dispose material.","props":{"batches":{"type":"array","minItems":0,"maxItems":10000,"items":{"type":"object","properties":{"batch_ref":{"type":"string","maxLength":120},"expiry_date":{"type":"string","format":"date"},"quantity":{"type":"number","minimum":0}},"required":["expiry_date","quantity"],"additionalProperties":False}},"as_of_date":{"type":"string","format":"date"}},"required":["batches","as_of_date"]},
        {"action":"sample_batch_capacity","description":"Calculate sample throughput per batch after reserving supplied control slots and account for required batch count.","props":{"sample_count":{"type":"integer","minimum":0},"slots_per_batch":{"type":"integer","minimum":1},"control_slots_per_batch":{"type":"integer","minimum":0}},"required":["sample_count","slots_per_batch","control_slots_per_batch"]},
    ],
}


def build_extended_workflow_definitions() -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for domain, specs in EXTENDED_WORKFLOW_SPECS.items():
        for spec in specs:
            out.append({
                "name": f"pro_{domain}_{spec['action']}",
                "description": f"{DOMAINS[domain]}: {spec['description']} Uses bounded local computations over supplied data; no third-party connection or external request is performed.",
                "inputSchema": {"type": "object", "properties": spec["props"], "required": spec["required"], "additionalProperties": False},
            })
    return out

def build_workflow_definitions() -> list[dict[str, Any]]:
    definitions: list[dict[str, Any]] = []
    for specs_by_domain in (WORKFLOW_SPECS, EXTENDED_WORKFLOW_SPECS):
        for domain, specs in specs_by_domain.items():
            for spec in specs:
                name = f"pro_{domain}_{spec['action']}"
                definitions.append({"name": name, "description": f"{DOMAINS[domain]}: {spec['description']} Inputs are explicit and bounded; outputs are deterministic and locally computed. No external system is contacted.",
                    "inputSchema": {"type":"object", "properties": spec["props"], "required": spec["required"], "additionalProperties":False}})
    definitions.extend([
        {"name":"pro_professional_audit_trail","description":"List metadata-only, owner-isolated hash-linked audit events for professional workflows. No input records or sensitive payloads are returned.","inputSchema":{"type":"object","properties":{"limit":{"type":"integer","minimum":1,"maximum":200,"default":50}},"additionalProperties":False}},
        {"name":"pro_professional_audit_verify","description":"Verify the integrity of the local per-owner professional workflow hash chain.","inputSchema":{"type":"object","properties":{},"additionalProperties":False}},
    ])
    return definitions

PROFESSIONAL_WORKFLOW_TOOL_DEFINITIONS = build_workflow_definitions()

PROFESSIONAL_WORKFLOW_TOOL_DEFINITIONS.extend(build_next_workflow_definitions(DOMAINS))
PROFESSIONAL_TOOL_DEFINITIONS.extend(PROFESSIONAL_WORKFLOW_TOOL_DEFINITIONS)

# v1.56.0: deterministic, read-only professional calculation pipelines.
_PIPELINE_STEPS_SCHEMA = {"type": "array", "minItems": 1, "maxItems": 20, "items": {
    "type": "object", "properties": {
        "step_id": {"type": "string", "pattern": "^[a-z][a-z0-9_]{1,31}$"},
        "tool_name": {"type": "string", "pattern": "^pro_[a-z0-9_]{3,90}$"},
        "arguments": {"type": "object", "additionalProperties": True},
    }, "required": ["step_id", "tool_name", "arguments"], "additionalProperties": False
}}
PROFESSIONAL_PIPELINE_TOOL_DEFINITIONS = [
    {"name": "pro_workflow_preview", "description": "Validate and fingerprint a professional workflow of up to 20 read-only NODO professional calculations. Supports typed scalar references between earlier steps. Does not execute steps, persist plan inputs, contact third parties or write external systems.", "inputSchema": {"type": "object", "properties": {"steps": _PIPELINE_STEPS_SCHEMA}, "required": ["steps"], "additionalProperties": False}},
    {"name": "pro_workflow_run", "description": "Run a previously previewed professional workflow after matching its SHA-256 plan fingerprint. Only allowlisted local read-only calculations can run; CRUD/import/export, audit mutation and external connectors are blocked. Intermediate results stay in memory and the audit ledger stores only redacted result digests.", "inputSchema": {"type": "object", "properties": {"steps": _PIPELINE_STEPS_SCHEMA, "expected_plan_sha256": {"type": "string", "pattern": "^[a-fA-F0-9]{64}$"}}, "required": ["steps", "expected_plan_sha256"], "additionalProperties": False}},
]
PROFESSIONAL_TOOL_DEFINITIONS.extend(PROFESSIONAL_PIPELINE_TOOL_DEFINITIONS)

# v1.57.0: compact, deterministic discovery for the professional tool catalogue.
PROFESSIONAL_CATALOG_TOOL_DEFINITIONS = [
    {"name": "pro_workflow_catalog_search", "description": "Search the local professional workflow catalogue by natural-language terms and optional sector. Returns concise tool names, descriptions and required input fields so an AI can discover capabilities without loading the full registry. Read-only; does not execute tools.", "inputSchema": {"type": "object", "properties": {"query": {"type": "string", "minLength": 1, "maxLength": 240}, "domain": {"type": "string", "enum": sorted(DOMAINS)}, "limit": {"type": "integer", "minimum": 1, "maximum": 30, "default": 10}}, "required": ["query"], "additionalProperties": False}},
    {"name": "pro_workflow_catalog_get", "description": "Return the exact JSON input schema and metadata for one professional calculation tool. Read-only discovery only; does not execute the tool.", "inputSchema": {"type": "object", "properties": {"tool_name": {"type": "string", "minLength": 1, "maxLength": 128}}, "required": ["tool_name"], "additionalProperties": False}},
]
PROFESSIONAL_TOOL_DEFINITIONS.extend(PROFESSIONAL_CATALOG_TOOL_DEFINITIONS)

PROFESSIONAL_WORKFLOW_DEFINITION_BY_NAME = {item["name"]: item for item in PROFESSIONAL_WORKFLOW_TOOL_DEFINITIONS}
PROFESSIONAL_PIPELINE_SAFE_TOOLS = {
    f"pro_{domain}_{spec['action']}"
    for specs_by_domain in (WORKFLOW_SPECS, EXTENDED_WORKFLOW_SPECS, NEXT_WORKFLOW_SPECS)
    for domain, specs in specs_by_domain.items()
    for spec in specs
}


# v1.58.0: curated, schema-validated recipe plans spanning professional calculations.
# Recipes are templates only: they never execute calculations or persist caller inputs.
PROFESSIONAL_RECIPE_SPECS: list[dict[str, Any]] = [
    {"recipe_id":"accounting_close_review","title":"Revisión de cierre contable","domain":"accounting","description":"Agrupa detección de facturas duplicadas, cotejo bancario y conciliación de débitos/créditos para una revisión de cierre.","keywords":["contabilidad","cierre","facturas duplicadas","conciliar banco","libro mayor","invoice duplicate","bank reconciliation"],"tools":[("duplicate_invoice_check","pro_accounting_duplicate_invoice_screen"),("bank_statement_match","pro_accounting_bank_statement_match"),("ledger_reconcile","pro_accounting_ledger_reconcile")]},
    {"recipe_id":"legal_deadline_control","title":"Control de plazos y expedientes","domain":"legal","description":"Combina cálculo de vencimientos, conflictos de proximidad entre fechas y validación de checklist documental.","keywords":["legal","juridico","expediente","plazos","vencimientos","documentos","deadlines","case checklist"],"tools":[("deadline_schedule","pro_legal_deadline_schedule"),("deadline_conflicts","pro_legal_deadline_proximity_conflicts"),("document_checklist","pro_legal_checklist_validate")]},
    {"recipe_id":"healthcare_admin_capacity","title":"Capacidad y agenda administrativa","domain":"healthcare_admin","description":"Revisa cruces de citas, utilización de agenda profesional y capacidad administrativa disponible. No realiza diagnóstico clínico.","keywords":["salud","clinica","hospital","turnos","citas","agenda","capacidad","healthcare scheduling"],"tools":[("appointment_conflicts","pro_healthcare_admin_appointment_conflicts"),("provider_utilization","pro_healthcare_admin_provider_schedule_utilization"),("capacity_plan","pro_healthcare_admin_capacity_plan")]},
    {"recipe_id":"architecture_space_materials","title":"Espacios y cómputo de materiales","domain":"architecture","description":"Agrupa programación de superficies, cómputo de materiales y estimación de cargas energéticas preliminares.","keywords":["arquitectura","planos","superficies","materiales","energia","espacios","architecture space takeoff"],"tools":[("area_schedule","pro_architecture_area_schedule"),("material_takeoff","pro_architecture_material_takeoff"),("energy_load","pro_architecture_energy_load_estimate")]},
    {"recipe_id":"construction_site_control","title":"Control de obra","domain":"construction","description":"Combina volumen de hormigón, variación de avance y análisis de ruta crítica para control de obra.","keywords":["construccion","obra","hormigon","avance","cronograma","ruta critica","construction site"],"tools":[("concrete_volume","pro_construction_concrete_volume"),("progress_variance","pro_construction_progress_variance"),("critical_path","pro_construction_schedule_critical_path")]},
    {"recipe_id":"engineering_pump_diagnostics","title":"Análisis hidráulico de bombeo","domain":"engineering","description":"Agrupa potencia hidráulica de bomba, pérdida de presión en tuberías y número de Reynolds. Requiere revisar unidades y supuestos de diseño.","keywords":["ingenieria","bomba","caudal","presion","tuberia","reynolds","hidraulica","pump hydraulic"],"tools":[("pump_hydraulic_power","pro_engineering_pump_hydraulic_power"),("pipe_pressure_loss","pro_engineering_pipe_darcy_pressure_loss"),("pipe_reynolds","pro_engineering_pipe_reynolds_number")]},
    {"recipe_id":"hr_workforce_review","title":"Revisión de fuerza laboral","domain":"hr","description":"Combina métricas de reclutamiento, cumplimiento de capacitación y tasa de ausentismo con datos suministrados.","keywords":["rrhh","recursos humanos","empleados","personal","reclutamiento","capacitacion","ausentismo","workforce"],"tools":[("recruitment_funnel","pro_hr_recruitment_funnel"),("training_compliance","pro_hr_training_compliance"),("absence_rate","pro_hr_absence_rate")]},
    {"recipe_id":"logistics_delivery_quality","title":"Control de entregas y cadena de frío","domain":"logistics","description":"Agrupa estimación de ETA, conflictos de muelles y detección de excursiones de temperatura en cadena de frío.","keywords":["logistica","envios","entregas","transporte","muelles","cadena de frio","shipment delivery"],"tools":[("shipment_eta","pro_logistics_shipment_eta"),("dock_schedule","pro_logistics_dock_schedule_conflicts"),("cold_chain","pro_logistics_cold_chain_excursions")]},
    {"recipe_id":"retail_store_performance","title":"Rendimiento comercial e inventario","domain":"retail","description":"Combina métricas de canasta, margen bruto y planificación de reposición para analizar ventas e inventario.","keywords":["retail","tienda","ventas","comercio","margen","inventario","stock","reposicion","basket"],"tools":[("basket_metrics","pro_retail_basket_metrics"),("gross_margin","pro_retail_gross_margin"),("reorder_plan","pro_retail_reorder_plan")]},
    {"recipe_id":"manufacturing_quality_review","title":"Calidad y eficiencia de fabricación","domain":"manufacturing","description":"Agrupa OEE, Pareto de defectos y capacidad de proceso Cp/Cpk para una revisión de calidad y eficiencia.","keywords":["fabricacion","manufactura","produccion","calidad","defectos","oee","cpk","manufacturing"],"tools":[("oee","pro_manufacturing_oee"),("defect_pareto","pro_manufacturing_defect_pareto"),("process_capability","pro_manufacturing_process_capability_cp_cpk")]},
    {"recipe_id":"real_estate_investment_review","title":"Evaluación operativa inmobiliaria","domain":"real_estate","description":"Combina cuota hipotecaria estimada, ratio de gastos operativos y rendimiento de alquiler. No sustituye asesoramiento financiero.","keywords":["inmobiliaria","inmueble","alquiler","hipoteca","propiedad","renta","real estate investment"],"tools":[("mortgage_payment","pro_real_estate_mortgage_payment_estimate"),("operating_expense_ratio","pro_real_estate_operating_expense_ratio"),("rental_yield","pro_real_estate_rental_yield")]},
    {"recipe_id":"hospitality_revenue_review","title":"Análisis de ingresos hoteleros","domain":"hospitality","description":"Agrupa ocupación, RevPAR y tarifa diaria promedio para analizar rendimiento de alojamiento.","keywords":["hotel","hoteleria","turismo","reservas","ocupacion","revpar","tarifa","hospitality"],"tools":[("occupancy","pro_hospitality_occupancy"),("revpar","pro_hospitality_revpar"),("average_daily_rate","pro_hospitality_average_daily_rate")]},
    {"recipe_id":"education_program_review","title":"Revisión de programa educativo","domain":"education_ops","description":"Combina conflictos de horarios de examen, auditoría de graduación y tasa de finalización de cursos.","keywords":["educacion","universidad","estudiantes","examenes","graduacion","cursos","materias","education"],"tools":[("exam_schedule","pro_education_ops_exam_schedule_conflicts"),("graduation_audit","pro_education_ops_graduation_audit"),("course_completion","pro_education_ops_course_completion_rate")]},
    {"recipe_id":"agriculture_crop_planning","title":"Planificación básica de cultivo","domain":"agriculture","description":"Agrupa cálculo de superficie rectangular, dosis de siembra y estimación de rendimiento usando parámetros suministrados.","keywords":["agricultura","campo","cultivo","siembra","semillas","cosecha","rendimiento","agriculture"],"tools":[("field_area","pro_agriculture_field_area_rectangle"),("seed_rate","pro_agriculture_seed_rate_estimate"),("yield_estimate","pro_agriculture_yield_estimate")]},
    {"recipe_id":"it_service_incident_sla","title":"Gestión de incidentes y SLA","domain":"it_service","description":"Combina reloj SLA, clasificación de prioridad de incidentes y revisión de retención de respaldos.","keywords":["informatica","soporte tecnico","incidentes","sla","prioridad","copias de seguridad","backup","it service"],"tools":[("sla_clock","pro_it_service_sla_clock"),("incident_priority","pro_it_service_incident_priority"),("backup_retention","pro_it_service_backup_retention_check")]},
    {"recipe_id":"research_lab_quality","title":"Calibración e integridad de laboratorio","domain":"research_lab","description":"Agrupa ajuste de calibración lineal, presupuesto de incertidumbre y límites de control de calidad.","keywords":["laboratorio","investigacion","calibracion","incertidumbre","control de calidad","muestras","research lab"],"tools":[("linear_calibration","pro_research_lab_linear_calibration_fit"),("uncertainty_budget","pro_research_lab_uncertainty_budget"),("qc_control_limits","pro_research_lab_qc_control_limits")]},
]

def build_professional_recipe_definitions() -> list[dict[str, Any]]:
    built = []
    for recipe in PROFESSIONAL_RECIPE_SPECS:
        steps = []
        for step_id, tool_name in recipe["tools"]:
            definition = PROFESSIONAL_WORKFLOW_DEFINITION_BY_NAME.get(tool_name)
            if definition is None or tool_name not in PROFESSIONAL_PIPELINE_SAFE_TOOLS:
                raise RuntimeError(f"Invalid or non-pipeline-safe professional recipe step: {tool_name}")
            steps.append({"step_id": step_id, "tool_name": tool_name, "description": definition["description"],
                          "input_schema": definition["inputSchema"],
                          "required_fields": definition["inputSchema"].get("required", []),
                          "input_fields": list(definition["inputSchema"].get("properties", {}))})
        built.append({**recipe, "steps": steps, "step_count": len(steps)})
    return built

PROFESSIONAL_RECIPES = build_professional_recipe_definitions()
PROFESSIONAL_RECIPE_BY_ID = {item["recipe_id"]: item for item in PROFESSIONAL_RECIPES}
PROFESSIONAL_RECIPE_TOOL_DEFINITIONS = [
    {"name":"pro_workflow_recipe_search", "description":"Find curated, reusable multi-step professional workflow recipes by natural-language goal, profession or Spanish/English terms. Discovery only; no steps execute.", "inputSchema":{"type":"object","properties":{"query":{"type":"string","minLength":1,"maxLength":240},"domain":{"type":"string","enum":sorted(DOMAINS)},"limit":{"type":"integer","minimum":1,"maximum":20,"default":8}},"required":["query"],"additionalProperties":False}},
    {"name":"pro_workflow_recipe_get", "description":"Return a curated professional workflow recipe with the exact schema and required fields for each step. Does not execute or persist inputs.", "inputSchema":{"type":"object","properties":{"recipe_id":{"type":"string","minLength":3,"maxLength":80}},"required":["recipe_id"],"additionalProperties":False}},
    {"name":"pro_workflow_recipe_build", "description":"Fill a curated recipe with caller-supplied arguments, validate every step against its exact schema and return a fingerprinted read-only pipeline plan. Does not execute steps or persist arguments.", "inputSchema":{"type":"object","properties":{"recipe_id":{"type":"string","minLength":3,"maxLength":80},"arguments_by_step":{"type":"object","additionalProperties":{"type":"object"}}},"required":["recipe_id","arguments_by_step"],"additionalProperties":False}},
]
PROFESSIONAL_TOOL_DEFINITIONS.extend(PROFESSIONAL_RECIPE_TOOL_DEFINITIONS)

class ProfessionalOps:
    SENSITIVE = re.compile(r"(?i)(password|passwd|secret|token|api[_-]?key|authorization|private[_-]?key)")

    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._db() as db:
            db.execute("PRAGMA journal_mode = WAL")
            db.execute("""CREATE TABLE IF NOT EXISTS professional_records (
                owner TEXT NOT NULL, domain TEXT NOT NULL, record_type TEXT NOT NULL,
                record_id TEXT NOT NULL, data_json TEXT NOT NULL, archived INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
                PRIMARY KEY(owner, domain, record_type, record_id))""")
            db.execute("CREATE INDEX IF NOT EXISTS idx_prof_records ON professional_records(owner,domain,record_type,archived,updated_at)")
            db.execute("""CREATE TABLE IF NOT EXISTS professional_workflow_events (
                seq INTEGER PRIMARY KEY AUTOINCREMENT, owner TEXT NOT NULL, event_id TEXT NOT NULL UNIQUE,
                domain TEXT NOT NULL, workflow TEXT NOT NULL, created_at TEXT NOT NULL,
                result_digest TEXT NOT NULL, prev_hash TEXT NOT NULL, event_hash TEXT NOT NULL)""")
            db.execute("CREATE INDEX IF NOT EXISTS idx_prof_events_owner ON professional_workflow_events(owner,seq)")

    def _db(self):
        db = connect_sqlite(self.db_path, timeout=10)
        db.row_factory = sqlite3.Row
        return db

    @classmethod
    def _redact(cls, value: Any) -> Any:
        if isinstance(value, dict):
            return {k: ("[REDACTED]" if cls.SENSITIVE.search(str(k)) else cls._redact(v)) for k, v in value.items()}
        if isinstance(value, list):
            return [cls._redact(v) for v in value]
        return value


    @staticmethod
    def _date(value: str):
        from datetime import date
        return date.fromisoformat(value)

    @staticmethod
    def _dt(value: str):
        from datetime import datetime
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed

    @staticmethod
    def _missing(required: list[str], completed: list[str]) -> dict[str, Any]:
        done = {str(x).strip().casefold() for x in completed}
        missing = [x for x in required if str(x).strip().casefold() not in done]
        return {"required_count": len(required), "completed_count": len(required)-len(missing), "missing": missing, "completion_pct": round((len(required)-len(missing))*100/len(required), 2) if required else 100.0}

    def _execute_extended_workflow(self, domain: str, action: str, a: dict[str, Any], owner: str) -> dict[str, Any]:
        from collections import defaultdict, deque
        from datetime import timedelta
        import math
        result: dict[str, Any] = {"ok": True, "domain": domain, "workflow": action}
        if domain == "accounting":
            if action == "payables_aging":
                asof=self._date(a["as_of_date"]); buckets={"current":0.0,"1_30":0.0,"31_60":0.0,"61_90":0.0,"over_90":0.0}; count=0
                for bill in a["bills"]:
                    if bill.get("paid"): continue
                    days=(asof-self._date(bill["due_date"])).days; key="current" if days<=0 else "1_30" if days<=30 else "31_60" if days<=60 else "61_90" if days<=90 else "over_90"
                    buckets[key]+=float(bill["amount"]); count+=1
                result.update(unpaid_count=count,buckets={k:round(v,2) for k,v in buckets.items()},total=round(sum(buckets.values()),2))
            elif action == "cash_flow_projection":
                balance=float(a["opening_cash"]); periods=[]
                for row in a["periods"]:
                    net=float(row["inflows"])-float(row["outflows"]); balance+=net
                    periods.append({"label":row["label"],"inflows":round(float(row["inflows"]),2),"outflows":round(float(row["outflows"]),2),"net":round(net,2),"closing_cash":round(balance,2)})
                result.update(opening_cash=round(float(a["opening_cash"]),2),periods=periods,closing_cash=round(balance,2),minimum_closing_cash=min(x["closing_cash"] for x in periods))
            elif action == "bank_statement_match":
                ledger=a["ledger"]; statement=a["statement"]; tolerance=float(a.get("tolerance",0.01)); used=set(); matches=[]; unmatched_ledger=[]
                for li,lrow in enumerate(ledger):
                    candidate=None
                    for si,srow in enumerate(statement):
                        if si in used: continue
                        ref=str(lrow.get("reference") or "").strip()
                        sref=str(srow.get("reference") or "").strip()
                        ref_match=bool(ref and sref and ref==sref)
                        amount_match=abs(float(lrow["amount"])-float(srow["amount"]))<=tolerance
                        if ref_match or (not ref and not sref and amount_match): candidate=si; break
                    if candidate is None: unmatched_ledger.append(li)
                    else:
                        used.add(candidate)
                        srow=statement[candidate]
                        delta=round(float(lrow["amount"])-float(srow["amount"]),2)
                        matches.append({"ledger_index":li,"statement_index":candidate,"match":"reference" if lrow.get("reference") and srow.get("reference") and lrow["reference"]==srow["reference"] else "amount","amount_difference":delta,"amount_within_tolerance":abs(delta)<=tolerance})
                unmatched_statement=[i for i in range(len(statement)) if i not in used]
                amount_mismatches=[x for x in matches if not x["amount_within_tolerance"]]
                result.update(match_count=len(matches),matches=matches,unmatched_ledger_indices=unmatched_ledger,unmatched_statement_indices=unmatched_statement,amount_mismatches=amount_mismatches,fully_reconciled=not unmatched_ledger and not unmatched_statement and not amount_mismatches)
            elif action == "invoice_line_validate":
                subtotal=sum(float(x["quantity"])*float(x["unit_price"]) for x in a["lines"]); discount=subtotal*float(a.get("discount_pct",0))/100
                tax=sum(float(x["quantity"])*float(x["unit_price"])*(1-float(a.get("discount_pct",0))/100)*float(x.get("tax_rate_pct",0))/100 for x in a["lines"])
                calculated=round(subtotal-discount+tax,2); variance=round(calculated-float(a["declared_total"]),2); tol=float(a.get("tolerance",0.02))
                result.update(subtotal=round(subtotal,2),discount=round(discount,2),tax=round(tax,2),calculated_total=calculated,declared_total=round(float(a["declared_total"]),2),variance=variance,valid=abs(variance)<=tol,tolerance=tol)
        elif domain == "legal":
            if action == "matter_deadline_matrix":
                output=[]
                for item in a["matters"]:
                    d=self._date(item["start_date"]); n=int(item["days"]); holidays={self._date(x) for x in item.get("holidays",[])}
                    if item["calendar_type"]=="calendar_days": due=d+timedelta(days=n)
                    else:
                        due=d; added=0
                        while added<n:
                            due+=timedelta(days=1)
                            if due.weekday()<5 and due not in holidays: added+=1
                    output.append({"matter_ref":item["matter_ref"],"due_date":due.isoformat(),"calendar_type":item["calendar_type"]})
                result.update(deadlines=output,count=len(output),legal_rule_confirmation_required=True)
            elif action == "document_retention_due":
                asof=self._date(a["as_of_date"]); rows=[]
                for item in a["records"]:
                    event=self._date(item["event_date"]); year=event.year+int(item["retention_years"])
                    try: due=event.replace(year=year)
                    except ValueError: due=event.replace(year=year,day=28)
                    rows.append({"record_ref":item["record_ref"],"retention_due_date":due.isoformat(),"retention_period_elapsed":asof>=due})
                result.update(records=rows,elapsed_count=sum(x["retention_period_elapsed"] for x in rows),legal_rule_confirmation_required=True)
            elif action == "time_billing_rollup":
                billable_minutes=sum(float(x["duration_minutes"]) for x in a["entries"] if x.get("billable",True)); total_minutes=sum(float(x["duration_minutes"]) for x in a["entries"]); fees=sum(float(x["duration_minutes"])/60*float(x["hourly_rate"]) for x in a["entries"] if x.get("billable",True))
                result.update(total_hours=round(total_minutes/60,2),billable_hours=round(billable_minutes/60,2),nonbillable_hours=round((total_minutes-billable_minutes)/60,2),billable_fees=round(fees,2))
            elif action == "matter_budget_variance":
                actual=sum(float(x) for x in a["actual_costs"]); committed=sum(float(x) for x in a.get("committed_costs",[])); budget=float(a["budget"]); forecast=actual+committed
                result.update(actual=round(actual,2),committed=round(committed,2),forecast_total=round(forecast,2),remaining_budget=round(budget-forecast,2),over_budget=forecast>budget,variance_pct=round((forecast-budget)*100/budget,2) if budget else None)
        elif domain == "healthcare_admin":
            if action == "no_show_metrics":
                booked=int(a["booked"]); completed=int(a["completed"]); cancelled=int(a["cancelled"]); no_show=int(a["no_show"])
                if completed+cancelled+no_show>booked: raise ValueError("Appointment outcomes cannot exceed booked count")
                result.update(completed_pct=round(completed*100/booked,2) if booked else 0.0,cancellation_pct=round(cancelled*100/booked,2) if booked else 0.0,no_show_pct=round(no_show*100/booked,2) if booked else 0.0,unclassified=booked-completed-cancelled-no_show)
            elif action == "room_turnover_capacity":
                minutes=float(a["cleaning_minutes_per_room"]); capacity=math.floor(float(a["staff_count"])*float(a["window_minutes"])*float(a.get("parallel_rooms_per_staff",1))/minutes)
                need=math.ceil(int(a["rooms_to_turnover"])*minutes/(float(a.get("parallel_rooms_per_staff",1))*float(a["window_minutes"]))) if float(a["window_minutes"])>0 else (0 if int(a["rooms_to_turnover"])==0 else None)
                result.update(required_rooms=int(a["rooms_to_turnover"]),estimated_capacity_rooms=capacity,capacity_sufficient=capacity>=int(a["rooms_to_turnover"]),additional_staff_estimate=need-int(a["staff_count"]) if need is not None else None)
            elif action == "authorization_queue":
                asof=self._date(a["as_of_date"]); stale=int(a.get("stale_after_days",7)); counts={x:0 for x in ("pending","approved","denied","cancelled")}; aging=[]
                for req in a["requests"]:
                    counts[req["status"]]+=1; age=(asof-self._date(req["submitted_date"])).days
                    if req["status"]=="pending" and age>=stale: aging.append({"request_ref":req.get("request_ref"),"age_days":age})
                result.update(status_counts=counts,stale_pending=aging,stale_pending_count=len(aging))
            elif action == "provider_schedule_utilization":
                rows=[]
                for item in a["resources"]:
                    booked=float(item["booked_minutes"]); available=float(item["available_minutes"])
                    rows.append({"resource_ref":item.get("resource_ref"),"utilization_pct":round(booked*100/available,2),"overbooked":booked>available,"remaining_minutes":round(available-booked,2)})
                result.update(resources=rows,overbooked_resources=sum(x["overbooked"] for x in rows))
        elif domain == "architecture":
            if action == "drawing_scale_convert":
                ratio=float(a["scale_real_units"])/float(a["scale_drawing_units"]); result.update(real_measurements=[{"label":x.get("label"),"drawing_length":x["drawing_length"],"real_length":round(float(x["drawing_length"])*ratio,6)} for x in a["measurements"]],scale_ratio=ratio)
            elif action == "energy_load_estimate":
                connected=sum(float(x["watts_each"])*float(x["quantity"]) for x in a["equipment"]); energy=sum(float(x["watts_each"])*float(x["quantity"])*float(x["hours_per_day"])/1000 for x in a["equipment"])
                factor=float(a.get("diversity_factor",1)); result.update(connected_load_kw=round(connected/1000,3),diversified_load_kw=round(connected*factor/1000,3),estimated_daily_energy_kwh=round(energy,3),diversity_factor=factor,code_compliance_assessed=False)
            elif action == "window_wall_ratio":
                glazing=float(a["glazing_area_m2"]); wall=float(a["gross_wall_area_m2"])
                if glazing>wall: raise ValueError("Glazing area cannot exceed gross wall area")
                result.update(glazing_to_wall_pct=round(glazing*100/wall,2),opaque_wall_area_m2=round(wall-glazing,3),code_compliance_assessed=False)
            elif action == "project_fee_schedule":
                total=sum(float(x["weight_pct"]) for x in a["milestones"])
                rows=[{"name":x["name"],"weight_pct":float(x["weight_pct"]),"fee_amount":round(float(a["fee_total"])*float(x["weight_pct"])/100,2)} for x in a["milestones"]]
                result.update(weight_total_pct=round(total,4),valid=abs(total-100)<=0.01,milestones=rows)
        elif domain == "construction":
            if action == "concrete_volume":
                base=float(a["length_m"])*float(a["width_m"])*float(a["depth_m"])*float(a.get("count",1)); result.update(net_volume_m3=round(base,4),waste_adjusted_volume_m3=round(base*(1+float(a.get("waste_pct",0))/100),4),waste_pct=float(a.get("waste_pct",0)),structural_design_performed=False)
            elif action == "change_order_valuation":
                direct=float(a["direct_cost"]); overhead=direct*float(a.get("overhead_pct",0))/100; profit=(direct+overhead)*float(a.get("profit_pct",0))/100; contingency=(direct+overhead+profit)*float(a.get("contingency_pct",0))/100
                result.update(direct_cost=round(direct,2),overhead=round(overhead,2),profit=round(profit,2),contingency=round(contingency,2),total=round(direct+overhead+profit+contingency,2))
            elif action == "schedule_critical_path":
                tasks=a["tasks"]; by_id={x["task_id"]:x for x in tasks}
                if len(by_id)!=len(tasks): raise ValueError("task_id values must be unique")
                indegree={k:0 for k in by_id}; dependents=defaultdict(list)
                for task in tasks:
                    for dep in task.get("depends_on",[]):
                        if dep not in by_id: raise ValueError(f"Unknown dependency: {dep}")
                        indegree[task["task_id"]]+=1; dependents[dep].append(task["task_id"])
                queue=deque(k for k,v in indegree.items() if v==0); order=[]; earliest={}; predecessor={}
                while queue:
                    tid=queue.popleft(); task=by_id[tid]; deps=task.get("depends_on",[])
                    start=max((earliest[d][1] for d in deps),default=0.0); finish=start+float(task["duration_days"]); earliest[tid]=(start,finish)
                    if deps: predecessor[tid]=max(deps,key=lambda d:earliest[d][1])
                    order.append(tid)
                    for nxt in dependents[tid]:
                        indegree[nxt]-=1
                        if indegree[nxt]==0: queue.append(nxt)
                if len(order)!=len(tasks): raise ValueError("Dependency graph contains a cycle")
                end_task=max(order,key=lambda tid:earliest[tid][1]); path=[]; cur=end_task
                while cur: path.append(cur); cur=predecessor.get(cur)
                path.reverse(); rows=[{"task_id":tid,"earliest_start_day":round(earliest[tid][0],3),"earliest_finish_day":round(earliest[tid][1],3)} for tid in order]
                result.update(tasks=rows,project_duration_days=round(max(x[1] for x in earliest.values()),3),critical_path=path,critical_path_is_one_longest_path=True)
            elif action == "equipment_utilization":
                rows=[]
                for x in a["assets"]:
                    pct=float(x["operating_hours"])*100/float(x["available_hours"]); rows.append({"asset_ref":x.get("asset_ref"),"utilization_pct":round(pct,2),"unused_hours":round(float(x["available_hours"])-float(x["operating_hours"]),2),"over_capacity":pct>100})
                result.update(assets=rows,over_capacity_assets=sum(x["over_capacity"] for x in rows))
        elif domain == "engineering":
            if action == "pump_hydraulic_power":
                flow=float(a["flow_m3_per_hour"])/3600; hydraulic=float(a.get("density_kg_m3",1000))*9.80665*flow*float(a["head_m"]); efficiency=float(a["efficiency_pct"])/100
                if efficiency<=0: raise ValueError("efficiency_pct must be greater than zero")
                result.update(hydraulic_power_w=round(hydraulic,3),estimated_shaft_power_w=round(hydraulic/efficiency,3),assumptions="steady incompressible flow; supplied density, head and efficiency")
            elif action == "tolerance_stackup":
                nominal=sum(float(x["nominal"]) for x in a["dimensions"]); plus=sum(float(x["tolerance_plus"]) for x in a["dimensions"]); minus=sum(float(x["tolerance_minus"]) for x in a["dimensions"])
                result.update(nominal_total=round(nominal,6),worst_case_min=round(nominal-minus,6),worst_case_max=round(nominal+plus,6),plus_tolerance=round(plus,6),minus_tolerance=round(minus,6))
            elif action == "bearing_life_estimate":
                ratio=float(a["dynamic_rating_n"])/float(a["equivalent_load_n"]); millions=ratio**float(a.get("life_exponent",3)); hours=millions*1_000_000/(60*float(a["speed_rpm"]))
                result.update(rating_life_million_revolutions=round(millions,4),estimated_life_hours=round(hours,2),basic_rating_life_only=True,manufacturer_validation_required=True)
            elif action == "power_energy_cost":
                kwh=float(a["power_kw"])*float(a["hours_per_day"])*float(a["days"]); result.update(energy_kwh=round(kwh,3),estimated_cost=round(kwh*float(a["tariff_per_kwh"]),2))
        elif domain == "hr":
            if action == "gross_pay_estimate":
                regular=float(a["regular_hours"])*float(a["hourly_rate"]); overtime=float(a["overtime_hours"])*float(a["hourly_rate"])*float(a.get("overtime_multiplier",1.5)); result.update(regular_pay=round(regular,2),overtime_pay=round(overtime,2),gross_pay_estimate=round(regular+overtime,2),statutory_deductions_calculated=False)
            elif action == "recruitment_funnel":
                rows=a["stages"]
                for prev,cur in zip(rows,rows[1:]):
                    if int(cur["candidate_count"])>int(prev["candidate_count"]): raise ValueError("Candidate counts cannot increase between funnel stages")
                result.update(stages=[{**x,"conversion_from_previous_pct":None if i==0 or int(rows[i-1]["candidate_count"])==0 else round(int(x["candidate_count"])*100/int(rows[i-1]["candidate_count"]),2)} for i,x in enumerate(rows)],overall_conversion_pct=round(int(rows[-1]["candidate_count"])*100/int(rows[0]["candidate_count"]),2) if int(rows[0]["candidate_count"]) else None)
            elif action == "training_compliance":
                counts={x:0 for x in ("assigned","in_progress","completed","waived")}
                for item in a["assignments"]: counts[item["status"]]+=1
                total=len(a["assignments"]); done=counts["completed"]+counts["waived"]; result.update(status_counts=counts,total_assignments=total,compliance_pct=round(done*100/total,2) if total else 100.0)
            elif action == "absence_rate":
                absent=float(a["absent_days"]); scheduled=float(a["scheduled_days"])
                if absent>scheduled: raise ValueError("absent_days cannot exceed scheduled_days")
                result.update(absence_pct=round(absent*100/scheduled,2),worked_days=round(scheduled-absent,2))
        elif domain == "logistics":
            if action == "fleet_fuel_efficiency":
                distance=float(a["distance_km"]); litres=float(a["fuel_litres"]); result.update(km_per_litre=round(distance/litres,3),litres_per_100km=round(litres*100/distance,3) if distance else None,fuel_cost=round(litres*float(a["fuel_price_per_litre"]),2))
            elif action == "shipment_manifest_reconcile":
                manifest=defaultdict(float); scanned=defaultdict(float)
                for x in a["manifest"]: manifest[x["item_ref"]]+=float(x["quantity"])
                for x in a["scanned"]: scanned[x["item_ref"]]+=float(x["quantity"])
                rows=[{"item_ref":k,"manifest_qty":round(manifest[k],3),"scanned_qty":round(scanned[k],3),"variance":round(scanned[k]-manifest[k],3)} for k in sorted(set(manifest)|set(scanned))]
                result.update(items=rows,variance_item_count=sum(x["variance"]!=0 for x in rows),balanced=all(x["variance"]==0 for x in rows))
            elif action == "dock_schedule_conflicts":
                ordered=sorted(a["reservations"],key=lambda x:(x["dock_ref"],self._dt(x["start"]))); conflicts=[]
                for i,left in enumerate(ordered):
                    ls=self._dt(left["start"]); le=self._dt(left["end"])
                    if le<=ls: raise ValueError("Reservation end must follow start")
                    for right in ordered[i+1:]:
                        if right["dock_ref"]!=left["dock_ref"]: break
                        rs=self._dt(right["start"]); re_=self._dt(right["end"])
                        if re_<=rs: raise ValueError("Reservation end must follow start")
                        if rs<le and re_>ls: conflicts.append({"first":left.get("reservation_ref"),"second":right.get("reservation_ref"),"dock_ref":left["dock_ref"]})
                result.update(conflict_count=len(conflicts),conflicts=conflicts)
            elif action == "cold_chain_excursions":
                low=float(a["minimum_c"]); high=float(a["maximum_c"])
                if low>high: raise ValueError("minimum_c cannot exceed maximum_c")
                readings=sorted(a["readings"],key=lambda x:x["timestamp"]); flagged=[]
                for row in readings:
                    temp=float(row["temperature_c"])
                    if temp<low or temp>high: flagged.append({"timestamp":row["timestamp"],"temperature_c":temp,"excursion":"below" if temp<low else "above"})
                result.update(reading_count=len(readings),excursion_count=len(flagged),excursions=flagged,product_disposition_decided=False)
        elif domain == "retail":
            if action == "basket_metrics":
                orders=int(a["orders"]); revenue=float(a["revenue"]); units=float(a["units"]); result.update(average_order_value=round(revenue/orders,2),units_per_transaction=round(units/orders,3),revenue_per_unit=round(revenue/units,2) if units else None)
            elif action == "stock_count_variance":
                variance=float(a["counted_quantity"])-float(a["system_quantity"]); result.update(quantity_variance=round(variance,3),value_variance=round(variance*float(a["unit_cost"]),2),counted_short=variance<0,counted_over=variance>0)
            elif action == "promotion_lift":
                def lift(base,promo): return round((promo-base)*100/base,2) if base else None
                result.update(unit_lift_pct=lift(float(a["baseline_units"]),float(a["promotion_units"])),revenue_lift_pct=lift(float(a["baseline_revenue"]),float(a["promotion_revenue"])),unit_delta=round(float(a["promotion_units"])-float(a["baseline_units"]),2),revenue_delta=round(float(a["promotion_revenue"])-float(a["baseline_revenue"]),2))
            elif action == "price_floor_check":
                cost=float(a["unit_cost"])+float(a.get("fixed_fee_per_unit",0)); fee=float(a.get("percentage_fee_pct",0))/100; margin=float(a["target_margin_pct"])/100
                if fee+margin>=1: raise ValueError("Percentage fees plus target margin must be below 100%")
                floor=cost/(1-fee-margin); result.update(minimum_price=round(floor,2),target_margin_pct=margin*100,percentage_fee_pct=fee*100,assumptions="margin and percentage fee are both fractions of selling price")
        elif domain == "manufacturing":
            if action == "scrap_cost":
                units=float(a["rejected_units"]); direct=units*float(a["unit_cost"]); disposal=units*float(a.get("disposal_cost_per_unit",0)); result.update(scrap_material_cost=round(direct,2),disposal_cost=round(disposal,2),total_scrap_cost=round(direct+disposal,2))
            elif action == "cycle_time_capacity":
                minutes=float(a["shift_minutes"]); theoretical=minutes*60/float(a["cycle_seconds_per_unit"]); available=theoretical*float(a.get("uptime_pct",100))/100; demand=float(a["demand_units"])
                result.update(theoretical_capacity_units=round(theoretical,2),adjusted_capacity_units=round(available,2),capacity_gap_units=round(available-demand,2),demand_covered=available>=demand)
            elif action == "defect_pareto":
                rows=sorted(a["defects"],key=lambda x:int(x["count"]),reverse=True); total=sum(int(x["count"]) for x in rows); cumulative=0; out=[]
                for row in rows:
                    cumulative+=int(row["count"]); out.append({"category":row["category"],"count":int(row["count"]),"pct":round(int(row["count"])*100/total,2) if total else 0,"cumulative_pct":round(cumulative*100/total,2) if total else 0})
                result.update(total_defects=total,pareto=out)
            elif action == "material_requirement_plan":
                rows=[]
                for item in a["components"]:
                    gross=float(a["planned_units"])*float(item["quantity_per_unit"])*(1+float(item.get("waste_pct",0))/100); net=max(0,gross-float(item["stock_on_hand"]))
                    rows.append({"item_ref":item["item_ref"],"gross_requirement":round(gross,3),"stock_on_hand":float(item["stock_on_hand"]),"purchase_requirement":round(net,3)})
                result.update(components=rows,total_distinct_components=len(rows))
        elif domain == "real_estate":
            if action == "mortgage_payment_estimate":
                principal=float(a["principal"]); n=int(a["term_months"]); rate=float(a["annual_rate_pct"])/1200
                payment=principal/n if rate==0 else principal*rate/(1-(1+rate)**(-n))
                result.update(monthly_payment=round(payment,2),total_payments=round(payment*n,2),total_interest=round(payment*n-principal,2),fees_insurance_and_taxes_excluded=True)
            elif action == "operating_expense_ratio":
                ratio=float(a["operating_expenses"])/float(a["effective_gross_income"]); result.update(operating_expense_ratio_pct=round(ratio*100,2),net_operating_income=round(float(a["effective_gross_income"])-float(a["operating_expenses"]),2))
            elif action == "lease_expiry_schedule":
                asof=self._date(a["as_of_date"]); notice=int(a["notice_days"]); rows=[]
                for lease in a["leases"]:
                    end=self._date(lease["end_date"]); days=(end-asof).days
                    if days<=notice: rows.append({"lease_ref":lease.get("lease_ref"),"end_date":end.isoformat(),"days_remaining":days,"expired":days<0})
                result.update(alerts=sorted(rows,key=lambda x:x["days_remaining"]),alert_count=len(rows),notice_days=notice)
            elif action == "tenant_payment_balance":
                grouped=defaultdict(lambda:{"charges":0.0,"payments":0.0})
                for entry in a["entries"]: grouped[entry["tenant_ref"]]["charges" if entry["entry_type"]=="charge" else "payments"]+=float(entry["amount"])
                rows=[{"tenant_ref":k,"charges":round(v["charges"],2),"payments":round(v["payments"],2),"balance_due":round(v["charges"]-v["payments"],2)} for k,v in sorted(grouped.items())]
                result.update(tenants=rows,total_balance_due=round(sum(x["balance_due"] for x in rows),2))
        elif domain == "hospitality":
            if action == "menu_food_cost":
                cost=sum(float(x["quantity"])*float(x["unit_cost"]) for x in a["ingredients"]); price=float(a["selling_price"]); result.update(recipe_cost=round(cost,2),food_cost_pct=round(cost*100/price,2),gross_contribution=round(price-cost,2))
            elif action == "rate_parity_check":
                grouped=defaultdict(list)
                for row in a["rates"]: grouped[row["stay_date"]].append(row)
                diffs=[]; tolerance=float(a.get("tolerance_pct",0))
                for date,rows in grouped.items():
                    if len(rows)<2: continue
                    low=min(float(x["rate"]) for x in rows); high=max(float(x["rate"]) for x in rows); pct=(high-low)*100/low if low else (0 if high==0 else None)
                    diffs.append({"stay_date":date,"minimum_rate":low,"maximum_rate":high,"spread_pct":round(pct,2) if pct is not None else None,"outside_tolerance":pct is None or pct>tolerance})
                result.update(comparisons=diffs,parity_exceptions=sum(x["outside_tolerance"] for x in diffs))
            elif action == "staffing_demand":
                minutes=sum(float(x["units"])*float(x["minutes_per_unit"]) for x in a["tasks"]); capacity=float(a["shift_minutes_per_staff"]); need=math.ceil(minutes/capacity) if minutes else 0
                result.update(total_work_minutes=round(minutes,2),staff_required=need,staff_available=int(a["available_staff"]),staff_gap=max(0,need-int(a["available_staff"])))
            elif action == "housekeeping_turnaround":
                rooms=int(a["rooms"]); staff=int(a["staff_count"]); parallel=float(a.get("parallel_rooms_per_staff",1)); duration=math.ceil(rooms*float(a["minutes_per_room"])/(staff*parallel)) if staff and parallel else (0 if rooms==0 else None)
                result.update(estimated_turnaround_minutes=duration,deadline_minutes=float(a["deadline_minutes"]),deadline_met=duration is not None and duration<=float(a["deadline_minutes"]),staff_available=staff)
        elif domain == "education_ops":
            if action in {"exam_schedule_conflicts","classroom_schedule_conflicts"}:
                key_fields=("room_ref","cohort_ref") if action=="exam_schedule_conflicts" else ("room_ref",)
                items=a["exams"] if action=="exam_schedule_conflicts" else a["classes"]; conflicts=[]
                for idx,left in enumerate(items):
                    ls=self._dt(left["start"]); le=self._dt(left["end"])
                    if le<=ls: raise ValueError("Schedule end must follow start")
                    for right in items[idx+1:]:
                        rs=self._dt(right["start"]); re_=self._dt(right["end"])
                        if re_<=rs: raise ValueError("Schedule end must follow start")
                        shared=[k for k in key_fields if left.get(k) and left.get(k)==right.get(k)]
                        if shared and rs<le and re_>ls: conflicts.append({"first":left.get("exam_ref",left.get("class_ref")),"second":right.get("exam_ref",right.get("class_ref")),"shared_resources":shared})
                result.update(conflict_count=len(conflicts),conflicts=conflicts)
            elif action == "graduation_audit":
                missing=self._missing(a["required_courses"],a.get("completed_courses",[])); credits_short=max(0,float(a["required_credits"])-float(a["earned_credits"]))
                result.update(credits_satisfied=credits_short==0,credit_shortfall=round(credits_short,2),course_check=missing,requirements_satisfied=credits_short==0 and not missing["missing"],institutional_approval_required=True)
            elif action == "scholarship_criteria_check":
                results=[]
                for criterion in a["criteria"]:
                    field=criterion["field"]; present=field in a["student_metrics"]; actual=a["student_metrics"].get(field); target=criterion["value"]; op=criterion["operator"]
                    try: passed=(actual>=target if op=="gte" else actual<=target if op=="lte" else actual==target) if present else False
                    except TypeError: passed=False
                    results.append({"field":field,"operator":op,"passed":passed,"field_present":present})
                result.update(criteria=results,all_criteria_met=all(x["passed"] for x in results),final_decision_not_made=True)
        elif domain == "agriculture":
            if action == "seed_rate_estimate":
                efficiency=float(a["germination_pct"])/100*float(a["purity_pct"])/100; seeds=float(a["target_plants_per_hectare"])*float(a["area_hectares"])/efficiency
                result.update(required_seed_count=round(seeds),estimated_seed_mass_kg=round(seeds/float(a["seeds_per_kg"]),3),effective_planting_fraction=round(efficiency,5),recommendation_not_performed=True)
            elif action == "nutrient_mass_balance":
                if sum(float(v) for v in a["nutrients"].values())>100.000001: raise ValueError("Nutrient mass fractions cannot total more than 100%")
                nutrients={k:round(float(a["product_mass_kg"])*float(v)/100,3) for k,v in a["nutrients"].items()}; per_ha={k:round(v/float(a["area_hectares"]),3) for k,v in nutrients.items()}
                result.update(nutrient_mass_kg=nutrients,nutrient_mass_kg_per_hectare=per_ha,total_product_kg=float(a["product_mass_kg"]))
            elif action == "field_area_rectangle":
                length=float(a["length_m"]); width=float(a["width_m"]); result.update(area_m2=round(length*width,3),area_hectares=round(length*width/10000,6),perimeter_m=round(2*(length+width),3),survey_certification=False)
            elif action == "storage_capacity":
                used=float(a["units_stored"])*float(a["volume_per_unit_m3"]); capacity=float(a["capacity_m3"])
                result.update(occupied_volume_m3=round(used,3),remaining_volume_m3=round(capacity-used,3),utilization_pct=round(used*100/capacity,2),over_capacity=used>capacity)
        elif domain == "it_service":
            if action == "sla_breach_report":
                asof=self._dt(a["as_of"]); rows=[]; at_risk=float(a.get("at_risk_within_pct",20))
                for incident in a["incidents"]:
                    created=self._dt(incident["created_at"]); endpoint=self._dt(incident["resolved_at"]) if incident.get("resolved_at") else asof
                    elapsed=max(0,(endpoint-created).total_seconds()/60); sla=float(incident["sla_minutes"]); remaining=sla-elapsed
                    status="breached" if remaining<0 else "at_risk" if remaining<=sla*at_risk/100 else "within_sla"
                    rows.append({"incident_ref":incident.get("incident_ref"),"elapsed_minutes":round(elapsed,2),"remaining_minutes":round(remaining,2),"status":status})
                result.update(incidents=rows,status_counts={k:sum(x["status"]==k for x in rows) for k in ("breached","at_risk","within_sla")})
            elif action == "backup_retention_check":
                asof=self._date(a["as_of_date"]); retention=int(a["retention_days"]); rows=[]
                for snap in a["snapshots"]:
                    created=self._date(snap["created_date"])
                    if created>asof: raise ValueError("Backup snapshot date cannot be in the future")
                    age=(asof-created).days; rows.append({"snapshot_ref":snap.get("snapshot_ref"),"age_days":age,"within_retention":age<=retention,"delete_candidate_only":age>retention})
                result.update(snapshots=rows,expired_count=sum(not x["within_retention"] for x in rows),files_deleted=False)
            elif action == "license_seat_audit":
                purchased=int(a["purchased_seats"]); assigned=int(a["assigned_seats"]); active=int(a["active_seats"])
                result.update(unassigned_seats=max(0,purchased-assigned),overallocated_seats=max(0,assigned-purchased),inactive_assigned_seats=max(0,assigned-active),utilization_pct=round(assigned*100/purchased,2) if purchased else None,overallocated=assigned>purchased)
            elif action == "patch_status_inventory":
                counts={k:0 for k in ("critical","high","medium","low","unknown")}; patched=0
                for asset in a["assets"]: counts[asset["severity"]]+=1; patched+=int(bool(asset["patched"]))
                total=len(a["assets"]); result.update(severity_counts=counts,total_assets=total,patched_assets=patched,unpatched_assets=total-patched,patch_compliance_pct=round(patched*100/total,2) if total else 100.0,external_advisories_checked=False)
        elif domain == "research_lab":
            if action == "linear_calibration_fit":
                xs=[float(x["concentration"]) for x in a["standards"]]; ys=[float(x["response"]) for x in a["standards"]]; xbar=sum(xs)/len(xs); ybar=sum(ys)/len(ys); denom=sum((x-xbar)**2 for x in xs)
                if denom==0: raise ValueError("Calibration concentrations must not all be identical")
                slope=sum((x-xbar)*(y-ybar) for x,y in zip(xs,ys))/denom; intercept=ybar-slope*xbar; ss_tot=sum((y-ybar)**2 for y in ys); ss_res=sum((y-(slope*x+intercept))**2 for x,y in zip(xs,ys))
                result.update(slope=round(slope,10),intercept=round(intercept,10),r_squared=round(1-ss_res/ss_tot,8) if ss_tot else None,standard_count=len(xs),fit_method="ordinary_least_squares",extrapolation_warning=True)
            elif action == "uncertainty_budget":
                components=[]; total_sq=0.0
                for item in a["components"]:
                    contribution=abs(float(item["sensitivity_coefficient"]))*float(item["standard_uncertainty"]); total_sq+=contribution**2; components.append({"name":item.get("name"),"contribution":round(contribution,10)})
                result.update(components=components,combined_standard_uncertainty=round(math.sqrt(total_sq),10),combination="root_sum_square_assuming_independent_inputs")
            elif action == "inventory_expiry_fifo":
                asof=self._date(a["as_of_date"]); rows=sorted(a["batches"],key=lambda x:x["expiry_date"]); expired=[]; available=[]
                for batch in rows:
                    item={"batch_ref":batch.get("batch_ref"),"expiry_date":batch["expiry_date"],"quantity":float(batch["quantity"])}
                    (expired if self._date(batch["expiry_date"])<asof else available).append(item)
                result.update(expired_batches=expired,fifo_available_batches=available,available_quantity=round(sum(x["quantity"] for x in available),3),disposal_performed=False)
            elif action == "sample_batch_capacity":
                slots=int(a["slots_per_batch"]); controls=int(a["control_slots_per_batch"])
                if controls>=slots: raise ValueError("Control slots must be fewer than total slots per batch")
                capacity=slots-controls; samples=int(a["sample_count"]); batches=math.ceil(samples/capacity) if samples else 0
                result.update(sample_slots_per_batch=capacity,batches_required=batches,control_slots_total=batches*controls,total_plates_or_batches=batches)
        else:
            raise ValueError("Unknown extended professional domain")
        return result

    def _execute_workflow(self, domain: str, action: str, a: dict[str, Any], owner: str) -> dict[str, Any]:
        if any(item["action"] == action for item in NEXT_WORKFLOW_SPECS.get(domain, [])):
            return execute_next_workflow(self, domain, action, a)
        if any(item["action"] == action for item in EXTENDED_WORKFLOW_SPECS.get(domain, [])):
            return self._execute_extended_workflow(domain, action, a, owner)
        from collections import defaultdict
        from statistics import mean, median, stdev
        from datetime import timedelta
        result: dict[str, Any] = {"ok": True, "domain": domain, "workflow": action}
        if action == "invoice_totals":
            subtotal = sum(float(x["quantity"])*float(x["unit_price"]) for x in a["lines"])
            discount = subtotal*float(a.get("discount_pct",0))/100
            taxable = subtotal-discount
            tax = sum(float(x["quantity"])*float(x["unit_price"])*(1-float(a.get("discount_pct",0))/100)*float(x.get("tax_rate_pct",0))/100 for x in a["lines"])
            result.update(subtotal=round(subtotal,2),discount=round(discount,2),tax=round(tax,2),total=round(taxable+tax,2))
        elif action == "ledger_reconcile":
            debit=sum(float(x.get("debit",0)) for x in a["entries"]); credit=sum(float(x.get("credit",0)) for x in a["entries"]); diff=debit-credit
            result.update(total_debits=round(debit,2),total_credits=round(credit,2),difference=round(diff,2),balanced=abs(diff)<=float(a.get("tolerance",0.01)))
        elif action == "receivables_aging":
            asof=self._date(a["as_of_date"]); buckets={"current":0.0,"1_30":0.0,"31_60":0.0,"61_90":0.0,"over_90":0.0}; count=0
            for inv in a["invoices"]:
                if inv.get("paid"): continue
                days=(asof-self._date(inv["due_date"])).days; key="current" if days<=0 else "1_30" if days<=30 else "31_60" if days<=60 else "61_90" if days<=90 else "over_90"
                buckets[key]+=float(inv["amount"]); count+=1
            result.update(unpaid_count=count,buckets={k:round(v,2) for k,v in buckets.items()},total=round(sum(buckets.values()),2))
        elif action == "tax_summary":
            groups=defaultdict(lambda:{"net":0.0,"tax":0.0})
            for row in a["transactions"]:
                rate=float(row["tax_rate_pct"]); groups[str(rate)]["net"]+=float(row["net_amount"]); groups[str(rate)]["tax"]+=float(row["net_amount"])*rate/100
            result.update(currency=a.get("currency"),rates={k:{"net":round(v["net"],2),"tax":round(v["tax"],2)} for k,v in sorted(groups.items())})
        elif action == "deadline_schedule":
            d=self._date(a["start_date"]); n=int(a["days"]); holidays={self._date(x) for x in a.get("holidays",[])}
            if a["calendar_type"]=="calendar_days": due=d+timedelta(days=n)
            else:
                due=d; added=0
                while added<n:
                    due+=timedelta(days=1)
                    if due.weekday()<5 and due not in holidays: added+=1
            result.update(start_date=d.isoformat(),due_date=due.isoformat(),days=n,calendar_type=a["calendar_type"],holiday_calendar_supplied=bool(holidays),legal_rule_confirmed_by_user=True)
        elif action == "conflict_check":
            key=lambda x: str(x).strip() if a.get("case_sensitive") else " ".join(str(x).casefold().split())
            known={key(x["name"]):x for x in a["known_parties"]}; matches=[]
            for party in a["parties"]:
                found=known.get(key(party))
                if found: matches.append({"party":party,"matter_ref":found.get("matter_ref"),"review_required":True})
            result.update(match_count=len(matches),matches=matches,comparison="exact normalized name only",not_a_legal_conflict_determination=True)
        elif action == "checklist_validate" or action == "safety_checklist" or action == "onboarding_gaps":
            req=a.get("required_items",a.get("required_steps")); done=a.get("completed_items",a.get("completed_steps")); result.update(self._missing(req,done))
        elif action == "appointment_conflicts":
            bookings=sorted(a["appointments"],key=lambda x:(x["resource"],x["start"])); conflicts=[]
            for i,left in enumerate(bookings):
                ls=self._dt(left["start"]); le=self._dt(left["end"])
                if le<=ls: raise ValueError("Appointment end must be after start")
                for right in bookings[i+1:]:
                    if right["resource"]!=left["resource"]: break
                    if self._dt(right["start"])<le and self._dt(right["end"])>ls:
                        conflicts.append({"first":left.get("appointment_id"),"second":right.get("appointment_id"),"resource":left["resource"]})
            result.update(conflict_count=len(conflicts),conflicts=conflicts)
        elif action == "claim_validate":
            claim=a["claim"]; calculated=sum(float(x["quantity"])*float(x["unit_amount"]) for x in claim["lines"]); diff=calculated-float(claim["declared_total"])
            missing=[k for k in ("member_ref",) if not claim.get(k)]
            result.update(calculated_total=round(calculated,2),declared_total=round(float(claim["declared_total"]),2),difference=round(diff,2),missing_administrative_fields=missing,arithmetic_consistent=abs(diff)<=0.01)
        elif action == "waitlist_fifo":
            rows=sorted(a["requests"],key=lambda x:(self._dt(x["requested_at"]),x["request_id"]))
            result.update(ordered_request_ids=[x["request_id"] for x in rows],ordering="oldest request first",clinical_priority_applied=False)
        elif action == "capacity_plan":
            cap=int(a["rooms"])*int(a["slots_per_room"]); result.update(capacity=cap,demand=int(a["demand"]),shortfall=max(0,int(a["demand"])-cap),surplus=max(0,cap-int(a["demand"])),sufficient=cap>=int(a["demand"]))
        elif action == "area_schedule":
            total=sum(float(x["area_m2"]) for x in a["spaces"]); gross=a.get("gross_area_m2")
            result.update(net_area_m2=round(total,3),gross_area_m2=gross,area_ratio_pct=round(total*100/float(gross),2) if gross else None)
        elif action == "material_takeoff":
            lines=[]
            for x in a["items"]:
                area=float(x["length_m"])*float(x["width_m"])*float(x["quantity"]); lines.append({"name":x["name"],"base_area_m2":round(area,3),"with_waste_m2":round(area*(1+float(x.get("waste_pct",0))/100),3)})
            result.update(lines=lines,total_with_waste_m2=round(sum(x["with_waste_m2"] for x in lines),3))
        elif action == "revision_compare":
            old={x["id"]:x.get("revision") for x in a["previous"]}; new={x["id"]:x.get("revision") for x in a["current"]}
            if len(old)!=len(a["previous"]) or len(new)!=len(a["current"]): raise ValueError("Duplicate item identifiers in revision manifest")
            result.update(added=sorted(set(new)-set(old)),removed=sorted(set(old)-set(new)),changed=sorted(k for k in set(old)&set(new) if old[k]!=new[k]),unchanged=sorted(k for k in set(old)&set(new) if old[k]==new[k]))
        elif action == "room_fit":
            avail_l=float(a["room_length_m"])-2*float(a.get("clearance_m",0)); avail_w=float(a["room_width_m"])-2*float(a.get("clearance_m",0)); fits=float(a["object_length_m"])<=avail_l and float(a["object_width_m"])<=avail_w
            result.update(fits_unrotated=fits,available_length_m=round(avail_l,3),available_width_m=round(avail_w,3),rotation_considered=False,clearance_considered=True)
        elif action == "boq_estimate":
            lines=[]
            for x in a["lines"]:
                q=float(x["quantity"])*(1+float(x.get("waste_pct",0))/100); lines.append({"item":x["item"],"adjusted_quantity":round(q,3),"estimated_cost":round(q*float(x["unit_cost"]),2)})
            result.update(lines=lines,total_estimated_cost=round(sum(x["estimated_cost"] for x in lines),2),rates_user_supplied=True)
        elif action == "progress_variance":
            var=float(a["actual_pct"])-float(a["planned_pct"]); result.update(variance_percentage_points=round(var,2),status="ahead" if var>0 else "behind" if var<0 else "on_plan")
        elif action == "rfi_aging":
            asof=self._date(a["as_of_date"]); rows=[]
            for x in a["rfis"]:
                age=(asof-self._date(x["issued_date"])).days
                if str(x["status"]).casefold() not in {"closed","answered","cancelled"}: rows.append({"rfi_id":x["rfi_id"],"age_days":age,"status":x["status"]})
            result.update(open_count=len(rows),open_rfis=sorted(rows,key=lambda x:x["age_days"],reverse=True))
        elif action == "maintenance_due" or action == "calibration_due":
            field="last_service" if action=="maintenance_due" else "last_calibration"; last=self._date(a[field]); due=last+timedelta(days=int(a["interval_days"])); asof=self._date(a["as_of_date"]) if a.get("as_of_date") else self._date(datetime.now(timezone.utc).date().isoformat())
            result.update(last_event_date=last.isoformat(),due_date=due.isoformat(),overdue=(asof>due),days_until_due=(due-asof).days)
        elif action == "asset_criticality":
            score=int(a["likelihood"])*int(a["impact"])*int(a["detectability"]); result.update(score=score,scale="1–125",priority="high" if score>=60 else "medium" if score>=25 else "low",factors={k:a[k] for k in ("likelihood","impact","detectability")})
        elif action == "spare_parts_reorder" or action == "inventory_reorder" or action == "reorder_plan":
            demand=float(a.get("daily_usage",a.get("average_daily_demand",a.get("average_daily_sales",0)))); lead=float(a["lead_time_days"]); stock=float(a["safety_stock"]); onhand=float(a["on_hand"]); point=demand*lead+stock
            result.update(reorder_point=round(point,3),on_hand=onhand,shortage=round(max(0,point-onhand),3),reorder_recommended=onhand<=point)
        elif action == "timesheet_validate":
            daily=defaultdict(float); weekly=defaultdict(float)
            for x in a["entries"]:
                d=self._date(x["date"]); daily[d.isoformat()]+=float(x["hours"]); weekly[f"{d.isocalendar().year}-W{d.isocalendar().week:02d}"]+=float(x["hours"])
            issues=[{"date":k,"hours":v,"limit":a.get("daily_limit",12)} for k,v in daily.items() if v>float(a.get("daily_limit",12))]; issues += [{"week":k,"hours":v,"limit":a.get("weekly_limit",48)} for k,v in weekly.items() if v>float(a.get("weekly_limit",48))]
            result.update(total_hours=round(sum(daily.values()),2),daily_totals=dict(daily),weekly_totals=dict(weekly),issue_count=len(issues),issues=issues)
        elif action == "leave_balance":
            bal=float(a["accrued_days"])-float(a["used_days"])-float(a["pending_days"]); result.update(available_days=round(bal,2),negative_balance=bal<0)
        elif action == "shift_coverage":
            gaps={k:max(0,int(v)-int(a["assigned_roles"].get(k,0))) for k,v in a["required_roles"].items() if int(a["assigned_roles"].get(k,0))<int(v)}; result.update(gaps=gaps,fully_covered=not gaps)
        elif action == "load_utilization":
            weight=sum(float(x["weight_kg"])*float(x["quantity"]) for x in a["items"]); volume=sum(float(x["volume_m3"])*float(x["quantity"]) for x in a["items"]); wp=weight/float(a["capacity_weight_kg"])*100; vp=volume/float(a["capacity_volume_m3"])*100
            result.update(weight_kg=round(weight,2),volume_m3=round(volume,3),weight_utilization_pct=round(wp,2),volume_utilization_pct=round(vp,2),within_capacity=wp<=100 and vp<=100)
        elif action == "shipment_eta":
            travel=float(a["distance_km"])/float(a["average_speed_kmh"])*60; total=travel+float(a.get("dwell_minutes",0)); result.update(travel_minutes=round(travel,2),total_estimated_minutes=round(total,2),assumes_constant_speed=True,live_traffic_checked=False)
        elif action == "delivery_exceptions":
            rows=[]
            for x in a["deliveries"]:
                delta=(self._dt(x["actual_at"])-self._dt(x["planned_at"])).total_seconds()/60; rows.append({"delivery_id":x["delivery_id"],"variance_minutes":round(delta,2),"status":"late" if delta>0 else "early" if delta<0 else "on_time"})
            result.update(exception_count=sum(x["status"]!="on_time" for x in rows),deliveries=rows)
        elif action == "gross_margin":
            gross=float(a["unit_price"])*(1-float(a.get("discount_pct",0))/100); revenue=gross*float(a["quantity"]); cost=float(a["unit_cost"])*float(a["quantity"]); profit=revenue-cost
            result.update(revenue=round(revenue,2),cost=round(cost,2),gross_profit=round(profit,2),gross_margin_pct=round(profit*100/revenue,2) if revenue else None)
        elif action == "sales_variance":
            diff=float(a["actual"])-float(a["target"]); result.update(variance=round(diff,2),variance_pct=round(diff*100/float(a["target"]),2) if a["target"] else None)
        elif action == "return_rate":
            returned=float(a["returned_units"]); sold=float(a["sold_units"])
            if returned>sold: raise ValueError("returned_units cannot exceed sold_units")
            result.update(return_rate_pct=round(returned*100/sold,2),net_kept_units=round(sold-returned,2))
        elif action == "oee":
            oee=float(a["availability_pct"])*float(a["performance_pct"])*float(a["quality_pct"])/10000; result.update(oee_pct=round(oee,2),method="availability × performance × quality")
        elif action == "yield":
            total=int(a["total_units"]); good=int(a["good_units"])
            if good>total: raise ValueError("good_units cannot exceed total_units")
            result.update(yield_pct=round(good*100/total,2),reject_units=total-good)
        elif action == "downtime_analysis":
            minutes=defaultdict(float)
            for x in a["events"]:
                delta=(self._dt(x["end"])-self._dt(x["start"])).total_seconds()/60
                if delta<0: raise ValueError("Downtime end must be after start")
                minutes[x["category"]]+=delta
            result.update(total_downtime_minutes=round(sum(minutes.values()),2),by_category={k:round(v,2) for k,v in minutes.items()})
        elif action == "rental_yield":
            gross=float(a["monthly_rent"])*12; net=gross-float(a["annual_costs"]); price=float(a["purchase_price"]); result.update(gross_annual_income=round(gross,2),net_annual_income=round(net,2),gross_yield_pct=round(gross*100/price,2),net_yield_pct=round(net*100/price,2))
        elif action == "lease_escalation":
            rent=float(a["base_rent"])*(1+float(a["annual_rate_pct"])/100)**int(a["periods"]); result.update(projected_rent=round(rent,2),periods=int(a["periods"]))
        elif action == "vacancy_metrics":
            if int(a["vacant_units"])>int(a["total_units"]): raise ValueError("vacant_units cannot exceed total_units")
            result.update(occupied_units=int(a["total_units"])-int(a["vacant_units"]),vacant_units=int(a["vacant_units"]),vacancy_pct=round(int(a["vacant_units"])*100/int(a["total_units"]),2))
        elif action == "maintenance_reserve":
            reserve=float(a["asset_value"])*float(a["annual_rate_pct"])/100; result.update(annual_reserve=round(reserve,2),monthly_reserve=round(reserve/12,2))
        elif action == "revpar":
            result.update(revpar=round(float(a["room_revenue"])/float(a["available_room_nights"]),2))
        elif action == "occupancy":
            sold=float(a["sold_room_nights"]); available=float(a["available_room_nights"])
            if sold>available: raise ValueError("sold_room_nights cannot exceed available_room_nights")
            result.update(occupancy_pct=round(sold*100/available,2),unsold_room_nights=round(available-sold,2))
        elif action == "booking_conflicts":
            rooms=defaultdict(list); conflicts=[]
            for b in a["bookings"]:
                start=self._date(b["check_in"]); end=self._date(b["check_out"])
                if end<=start: raise ValueError("check_out must be after check_in")
                for prev in rooms[b["room"]]:
                    if start<prev["end"] and end>prev["start"]: conflicts.append({"first":prev["id"],"second":b["booking_id"],"room":b["room"]})
                rooms[b["room"]].append({"id":b["booking_id"],"start":start,"end":end})
            result.update(conflict_count=len(conflicts),conflicts=conflicts)
        elif action == "housekeeping_load":
            workload=int(a["checkout_rooms"])+int(a["occupied_rooms"]); need=__import__("math").ceil(workload/float(a["rooms_per_staff"]))
            result.update(total_rooms=workload,staff_required=need,staff_available=int(a["staff_count"]),staff_gap=max(0,need-int(a["staff_count"])))
        elif action == "gradebook":
            weight=sum(float(x["weight_pct"]) for x in a["components"])
            if abs(weight-100)>0.01: raise ValueError("Component weights must sum to 100%")
            score=sum(float(x["score"])*float(x["weight_pct"])/100 for x in a["components"]); result.update(weight_total_pct=round(weight,2),weighted_score=round(score,2))
        elif action == "attendance":
            total=int(a["sessions_total"]); attended=int(a["sessions_attended"])
            if attended>total: raise ValueError("sessions_attended cannot exceed sessions_total")
            pct=attended*100/total; need=__import__("math").ceil(float(a.get("target_pct",75))*total/100)
            result.update(attendance_pct=round(pct,2),target_met=pct>=float(a.get("target_pct",75)),additional_sessions_needed=max(0,need-attended))
        elif action == "room_capacity":
            gap=int(a["enrolment"])-int(a["room_capacity"]); result.update(sufficient=gap<=0,shortfall=max(0,gap),unused_seats=max(0,-gap))
        elif action == "workload":
            total=sum(float(a[k]) for k in ("teaching_hours","assessment_hours","independent_hours")); result.update(total_hours=round(total,2),breakdown={k:float(a[k]) for k in ("teaching_hours","assessment_hours","independent_hours")})
        elif action == "plant_population":
            density=10000/(float(a["row_spacing_m"])*float(a["plant_spacing_m"])); result.update(plants_per_hectare=round(density),estimated_plants=round(density*float(a.get("area_hectares",1))),formula="10,000 m² / (row spacing × in-row spacing)")
        elif action == "irrigation_volume":
            litres=float(a["area_hectares"])*10000*float(a["depth_mm"]); result.update(volume_litres=round(litres,2),volume_m3=round(litres/1000,3),conversion="1 mm over 1 m² = 1 litre")
        elif action == "yield_estimate":
            total=float(a["area_hectares"])*float(a["yield_per_hectare_kg"]); result.update(estimated_yield_kg=round(total,2),estimated_yield_tonnes=round(total/1000,3))
        elif action == "harvest_loss":
            damaged=float(a["damaged_kg"]); total=float(a["total_kg"])
            if damaged>total: raise ValueError("damaged_kg cannot exceed total_kg")
            result.update(damaged_pct=round(damaged*100/total,2),marketable_kg=round(total-damaged,2))
        elif action == "sla_clock":
            created=self._dt(a["created_at"]); due=created+timedelta(minutes=int(a["sla_minutes"])); result.update(response_deadline=due.isoformat(),sla_minutes=int(a["sla_minutes"]),business_calendar_applied=False)
        elif action == "incident_priority":
            score=int(a["impact"])*int(a["urgency"]); level=1 if score>=20 else 2 if score>=15 else 3 if score>=8 else 4 if score>=4 else 5; result.update(priority=level,score=score,matrix="impact × urgency",requires_human_validation=True)
        elif action == "change_risk":
            raw=int(a["impact"])*int(a["complexity"])*(1-float(a["test_coverage_pct"])/100)*(0.6 if a["rollback_ready"] else 1); result.update(risk_score=round(raw,2),rollback_ready=a["rollback_ready"],heuristic=True)
        elif action == "capacity_utilization":
            pct=float(a["used_units"])*100/float(a["available_units"]); result.update(utilization_pct=round(pct,2),headroom=max(0,round(float(a["available_units"])-float(a["used_units"]),3)),over_capacity=pct>100)
        elif action == "dilution":
            stock=float(a["stock_concentration"]); target=float(a["target_concentration"]); final=float(a["final_volume"])
            if target>stock: raise ValueError("target_concentration cannot exceed stock_concentration for a dilution")
            v1=target*final/stock; result.update(stock_volume=round(v1,6),diluent_volume=round(final-v1,6),final_volume=final,equation="C1 × V1 = C2 × V2",same_units_assumed=True)
        elif action == "replicate_stats":
            values=[float(x) for x in a["values"]]; avg=mean(values); sd=stdev(values); result.update(n=len(values),mean=avg,median=median(values),sample_sd=sd,cv_pct=round(sd*100/abs(avg),4) if avg else None)
        elif action == "instrument_availability":
            start=self._dt(a["requested_start"]); end=self._dt(a["requested_end"])
            if end<=start: raise ValueError("requested_end must be after requested_start")
            overlaps=[]
            for block in a.get("maintenance_blocks",[]):
                bs=self._dt(block["start"]); be=self._dt(block["end"])
                if be<=bs: raise ValueError("Maintenance block end must be after start")
                if start<be and end>bs: overlaps.append(block)
            result.update(available=not overlaps,overlapping_maintenance_blocks=len(overlaps),conflicts=overlaps)
        else:
            raise ValueError("Unknown professional workflow")
        return result

    def _audit_workflow_result(self, owner: str, domain: str, workflow: str, result: dict[str, Any]) -> dict[str, Any]:
        digest=__import__("hashlib").sha256(json.dumps(self._redact(result),ensure_ascii=False,sort_keys=True,separators=(",",":")).encode()).hexdigest()
        event_id="pwe_"+uuid.uuid4().hex[:20]; now=datetime.now(timezone.utc).isoformat()
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            row=db.execute("SELECT event_hash FROM professional_workflow_events WHERE owner=? ORDER BY seq DESC LIMIT 1",(owner,)).fetchone(); prev=row["event_hash"] if row else "0"*64
            event_hash=__import__("hashlib").sha256((prev+event_id+domain+workflow+digest+now).encode()).hexdigest()
            db.execute("INSERT INTO professional_workflow_events(owner,event_id,domain,workflow,created_at,result_digest,prev_hash,event_hash) VALUES(?,?,?,?,?,?,?,?)",(owner,event_id,domain,workflow,now,digest,prev,event_hash))
        result["audit_event_id"]=event_id; result["audit_hash"]=event_hash
        return result


    def _verify_audit_chain(self, owner: str) -> dict[str, Any]:
        with self._db() as db:
            rows=db.execute("SELECT event_id,domain,workflow,created_at,result_digest,prev_hash,event_hash FROM professional_workflow_events WHERE owner=? ORDER BY seq",(owner,)).fetchall()
        previous="0"*64; invalid=[]
        for row in rows:
            expected=__import__("hashlib").sha256((previous+row["event_id"]+row["domain"]+row["workflow"]+row["result_digest"]+row["created_at"]).encode()).hexdigest()
            if row["prev_hash"]!=previous or row["event_hash"]!=expected: invalid.append(row["event_id"])
            previous=row["event_hash"]
        return {"ok":not invalid,"events_checked":len(rows),"invalid_event_ids":invalid,"integrity":"valid" if not invalid else "invalid"}

    @staticmethod
    def _pipeline_placeholder(schema: dict[str, Any]) -> Any:
        accepted = schema.get("type", "object")
        if isinstance(accepted, list):
            accepted = next((x for x in accepted if x != "null"), accepted[0] if accepted else "object")
        if "enum" in schema:
            return schema["enum"][0]
        if schema.get("format") == "date":
            return "2000-01-01"
        if schema.get("format") == "date-time":
            return "2000-01-01T00:00:00Z"
        if accepted == "string":
            if schema.get("pattern"):
                pattern = schema["pattern"]
                if "[a-fA-F0-9]{64}" in pattern:
                    return "a" * 64
                raise ValueError("Pipeline references into patterned strings require an enum or supported fixed hash pattern")
            return "x" * max(1, int(schema.get("minLength", 0)))
        if accepted == "integer":
            return int(schema.get("minimum", 0)) if "exclusiveMinimum" not in schema else int(schema["exclusiveMinimum"]) + 1
        if accepted == "number":
            return float(schema.get("minimum", 0)) if "exclusiveMinimum" not in schema else float(schema["exclusiveMinimum"]) + 0.001
        if accepted == "boolean":
            return False
        raise ValueError("Pipeline references may target only scalar string, number, integer or boolean fields")

    @staticmethod
    def _pipeline_reference(value: Any) -> bool:
        return isinstance(value, dict) and ("$from" in value or "$path" in value)

    def _pipeline_prepare_steps(self, steps: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
        import re
        from .tool_contracts import validate_tool_arguments

        if not isinstance(steps, list) or not 1 <= len(steps) <= 20:
            raise ValueError("A professional workflow must contain between 1 and 20 steps")
        prepared: list[dict[str, Any]] = []
        refs: list[dict[str, str]] = []
        seen: set[str] = set()
        for index, raw in enumerate(steps):
            if not isinstance(raw, dict) or set(raw) != {"step_id", "tool_name", "arguments"}:
                raise ValueError("Each pipeline step must contain exactly step_id, tool_name and arguments")
            step_id = raw["step_id"]
            tool_name = raw["tool_name"]
            if not isinstance(step_id, str) or not re.fullmatch(r"[a-z][a-z0-9_]{1,31}", step_id) or step_id in seen:
                raise ValueError("Pipeline step_id values must be unique lowercase identifiers")
            if tool_name not in PROFESSIONAL_PIPELINE_SAFE_TOOLS:
                raise ValueError(f"Tool is not allowed in read-only professional pipelines: {tool_name}")
            definition = PROFESSIONAL_WORKFLOW_DEFINITION_BY_NAME.get(tool_name)
            if not definition:
                raise ValueError(f"Professional workflow tool has no registered schema: {tool_name}")
            if not isinstance(raw["arguments"], dict):
                raise ValueError("Pipeline step arguments must be an object")

            def substitute(value: Any, schema: dict[str, Any], arg_path: str) -> Any:
                if self._pipeline_reference(value):
                    if set(value) != {"$from", "$path"}:
                        raise ValueError(f"Malformed pipeline reference at {arg_path}")
                    source = value["$from"]
                    path = value["$path"]
                    if not isinstance(source, str) or source not in seen:
                        raise ValueError(f"Pipeline reference at {arg_path} must point to an earlier step")
                    if not isinstance(path, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*(?:\.(?:[A-Za-z][A-Za-z0-9_]*|[0-9]{1,6}))*", path):
                        raise ValueError(f"Invalid scalar output path at {arg_path}")
                    placeholder = self._pipeline_placeholder(schema)
                    refs.append({"step_id": step_id, "argument_path": arg_path, "source_step": source, "source_path": path})
                    return placeholder
                if isinstance(value, dict):
                    properties = schema.get("properties", {}) if isinstance(schema, dict) else {}
                    additional = schema.get("additionalProperties", True) if isinstance(schema, dict) else True
                    out = {}
                    for key, child in value.items():
                        child_schema = properties.get(key)
                        if child_schema is None:
                            child_schema = additional if isinstance(additional, dict) else {}
                        out[key] = substitute(child, child_schema, f"{arg_path}.{key}")
                    return out
                if isinstance(value, list):
                    item_schema = schema.get("items", {}) if isinstance(schema, dict) else {}
                    return [substitute(child, item_schema, f"{arg_path}[{i}]") for i, child in enumerate(value)]
                return value

            args_schema = definition["inputSchema"]
            preview_args = substitute(raw["arguments"], args_schema, "arguments")
            validate_tool_arguments(tool_name, preview_args, definition)
            prepared.append({"step_id": step_id, "tool_name": tool_name, "arguments": raw["arguments"]})
            seen.add(step_id)
        # Enforce a serialized plan size cap before hashing or execution.
        encoded = json.dumps(prepared, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
        if len(encoded) > 128_000:
            raise ValueError("Professional workflow plan exceeds 128 KB")
        return prepared, refs

    @staticmethod
    def _pipeline_digest(steps: list[dict[str, Any]]) -> str:
        import hashlib
        encoded = json.dumps(steps, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    def _pipeline_preview(self, args: dict[str, Any]) -> dict[str, Any]:
        steps, refs = self._pipeline_prepare_steps(args["steps"])
        digest = self._pipeline_digest(steps)
        return {"ok": True, "plan_sha256": digest, "step_count": len(steps),
                "steps": [{"step_id": x["step_id"], "tool_name": x["tool_name"]} for x in steps],
                "reference_count": len(refs), "references": refs,
                "execution_performed": False, "external_requests_performed": False,
                "mutating_tools_allowed": False, "plan_inputs_persisted": False}

    @staticmethod
    def _pipeline_get_path(value: Any, path: str) -> Any:
        current = value
        for segment in path.split("."):
            if isinstance(current, dict) and segment in current:
                current = current[segment]
            elif isinstance(current, list) and segment.isdigit() and int(segment) < len(current):
                current = current[int(segment)]
            else:
                raise ValueError(f"Pipeline output path does not exist: {path}")
        if isinstance(current, (dict, list)) or current is None:
            raise ValueError("Pipeline references must resolve to non-null scalar values")
        if isinstance(current, float) and not math.isfinite(current):
            raise ValueError("Pipeline reference resolved to a non-finite number")
        return current

    def _pipeline_resolve(self, value: Any, outputs: dict[str, Any]) -> Any:
        if self._pipeline_reference(value):
            if set(value) != {"$from", "$path"} or value["$from"] not in outputs:
                raise ValueError("Invalid or unavailable pipeline output reference")
            return self._pipeline_get_path(outputs[value["$from"]], value["$path"])
        if isinstance(value, dict):
            return {k: self._pipeline_resolve(v, outputs) for k, v in value.items()}
        if isinstance(value, list):
            return [self._pipeline_resolve(v, outputs) for v in value]
        return value

    def _pipeline_run(self, args: dict[str, Any], owner: str) -> dict[str, Any]:
        from .tool_contracts import validate_tool_arguments

        steps, refs = self._pipeline_prepare_steps(args["steps"])
        digest = self._pipeline_digest(steps)
        if digest.lower() != str(args["expected_plan_sha256"]).lower():
            raise ValueError("Professional workflow plan fingerprint mismatch; preview the exact plan again")
        outputs: dict[str, Any] = {}
        completed: list[dict[str, Any]] = []
        try:
            for step in steps:
                tool_name = step["tool_name"]
                resolved = self._pipeline_resolve(step["arguments"], outputs)
                validate_tool_arguments(tool_name, resolved, PROFESSIONAL_WORKFLOW_DEFINITION_BY_NAME[tool_name])
                domain, action = next((d, tool_name[len(f"pro_{d}_"):]) for d in DOMAINS if tool_name.startswith(f"pro_{d}_"))
                raw_result = self._execute_workflow(domain, action, resolved, owner)
                audited = self._audit_workflow_result(owner, domain, action, raw_result)
                outputs[step["step_id"]] = audited
                completed.append({"step_id": step["step_id"], "tool_name": tool_name, "result": audited})
        except Exception as exc:
            failed = {"ok": False, "plan_sha256": digest, "completed_steps": len(completed),
                      "failed_step": step.get("step_id", "unknown"), "error": str(exc),
                      "results": completed, "external_requests_performed": False,
                      "mutating_tools_allowed": False}
            return self._audit_workflow_result(owner, "automation", "professional_pipeline_failed", failed)
        final = {"ok": True, "plan_sha256": digest, "step_count": len(steps),
                 "completed_steps": len(completed), "results": completed,
                 "reference_count": len(refs), "external_requests_performed": False,
                 "external_systems_changed": False, "mutating_tools_allowed": False,
                 "intermediate_payloads_persisted": False}
        return self._audit_workflow_result(owner, "automation", "professional_pipeline_run", final)

    @staticmethod
    def _catalog_normalize(value: str) -> str:
        import unicodedata
        folded = unicodedata.normalize("NFKD", str(value).casefold())
        return "".join(ch for ch in folded if not unicodedata.combining(ch))

    @classmethod
    def _catalog_tokens(cls, value: str) -> set[str]:
        stop = {"para", "con", "del", "las", "los", "the", "and", "for", "una", "uno", "por", "que", "como", "desde", "sobre"}
        return {token for token in re.findall(r"[a-z0-9_]{2,}", cls._catalog_normalize(value)) if token not in stop}

    @classmethod
    def _catalog_expand_tokens(cls, value: str) -> set[str]:
        synonyms = {
            "factura": {"invoice", "billing"}, "facturas": {"invoice", "invoices", "billing"},
            "duplicada": {"duplicate", "duplicates"}, "duplicadas": {"duplicate", "duplicates"},
            "conciliar": {"reconcile", "reconciliation", "match"}, "conciliacion": {"reconcile", "reconciliation", "match"},
            "banco": {"bank", "statement"}, "bancario": {"bank", "statement"}, "contabilidad": {"accounting", "ledger"},
            "bomba": {"pump"}, "bombas": {"pump"}, "caudal": {"flow"}, "flujo": {"flow"}, "presion": {"pressure"},
            "tuberia": {"pipe"}, "ingenieria": {"engineering"}, "hidraulica": {"hydraulic"},
            "laboratorio": {"lab", "research"}, "investigacion": {"research"}, "calibracion": {"calibration"},
            "incidente": {"incident"}, "incidentes": {"incident"}, "respaldo": {"backup"}, "respaldos": {"backup"},
            "copia": {"backup"}, "copias": {"backup"}, "retencion": {"retention"}, "informatica": {"it", "service"},
            "turno": {"appointment", "schedule"}, "turnos": {"appointment", "schedule"}, "cita": {"appointment"},
            "citas": {"appointment"}, "agenda": {"schedule"}, "salud": {"healthcare"}, "clinica": {"healthcare"},
            "obra": {"construction", "site"}, "construccion": {"construction"}, "hormigon": {"concrete"},
            "universidad": {"education", "student"}, "universitario": {"education"}, "estudiante": {"student"},
            "examen": {"exam"}, "examenes": {"exam"}, "materia": {"course"}, "materias": {"course"},
            "inventario": {"inventory"}, "stock": {"inventory"}, "fabricacion": {"manufacturing"},
            "produccion": {"manufacturing", "production"}, "defecto": {"defect"}, "defectos": {"defect"},
            "envio": {"shipment", "delivery"}, "envios": {"shipment", "delivery"}, "entrega": {"delivery"},
            "logistica": {"logistics"}, "cultivo": {"crop", "yield"}, "agricultura": {"agriculture"},
            "alquiler": {"rental", "lease"}, "inmueble": {"real", "estate", "property"},
            "hotel": {"hospitality", "booking"}, "reserva": {"booking", "reservation"},
            "nomina": {"payroll", "gross", "pay"}, "sueldo": {"payroll", "gross", "pay"},
            "empleado": {"employee", "hr"}, "empleados": {"employee", "hr"}, "personal": {"workforce", "hr"},
            "juridico": {"legal"}, "expediente": {"matter", "case"}, "plazo": {"deadline"}, "plazos": {"deadline"},
            "arquitectura": {"architecture"}, "plano": {"drawing", "plan"}, "planos": {"drawing", "plan"},
            "tienda": {"retail", "store"}, "ventas": {"sales"}, "margen": {"margin"}, "calidad": {"quality"},
            "siembra": {"seed", "planting"}, "cosecha": {"harvest", "yield"}, "frio": {"cold", "chain"},
        }
        tokens = cls._catalog_tokens(value)
        expanded = set(tokens)
        for token in tuple(tokens):
            expanded.update(synonyms.get(token, ()))
        return expanded

    @staticmethod
    def _catalog_domain_for_tool(tool_name: str) -> str:
        return next((key for key in DOMAINS if tool_name.startswith(f"pro_{key}_")), "unknown")

    def _catalog_search(self, args: dict[str, Any]) -> dict[str, Any]:
        query_tokens = self._catalog_expand_tokens(args["query"])
        domain_filter = args.get("domain")
        ranked = []
        for item in PROFESSIONAL_WORKFLOW_TOOL_DEFINITIONS:
            domain = self._catalog_domain_for_tool(item["name"])
            if domain_filter and domain != domain_filter:
                continue
            schema = item.get("inputSchema", {})
            required = schema.get("required", [])
            fields = schema.get("properties", {})
            domain_label = DOMAINS.get(domain, "")
            searchable = " ".join([item["name"], item.get("description", ""), domain_label, " ".join(fields), " ".join(required)])
            tokens = self._catalog_expand_tokens(searchable)
            overlap = query_tokens & tokens
            if not overlap:
                continue
            name_tokens = self._catalog_expand_tokens(item["name"])
            name_overlap = query_tokens & name_tokens
            score = len(overlap) / max(1, len(query_tokens)) + (0.35 * len(name_overlap))
            normalized_query = self._catalog_normalize(args["query"])
            if item["name"].casefold() in normalized_query:
                score += 2.0
            matched_terms = sorted(overlap & query_tokens)
            ranked.append((score, item["name"], item, required, matched_terms))
        ranked.sort(key=lambda row: (-row[0], row[1]))
        results = []
        for score, _, item, required, matched_terms in ranked[:int(args.get("limit", 10))]:
            domain = self._catalog_domain_for_tool(item["name"])
            results.append({"tool_name": item["name"], "domain": domain, "description": item["description"], "required_fields": required, "input_fields": list(item["inputSchema"].get("properties", {})), "pipeline_safe": item["name"] in PROFESSIONAL_PIPELINE_SAFE_TOOLS, "matched_terms": matched_terms, "match_score": round(score, 4)})
        return {"ok": True, "query": args["query"], "domain_filter": domain_filter, "count": len(results), "results": results, "execution_performed": False, "external_requests_performed": False}

    @staticmethod
    def _catalog_get(args: dict[str, Any]) -> dict[str, Any]:
        item = PROFESSIONAL_WORKFLOW_DEFINITION_BY_NAME.get(args["tool_name"])
        if not item:
            raise ValueError("Unknown professional workflow tool")
        domain = ProfessionalOps._catalog_domain_for_tool(item["name"])
        return {"ok": True, "tool_name": item["name"], "domain": domain, "description": item["description"], "input_schema": item["inputSchema"], "pipeline_safe": item["name"] in PROFESSIONAL_PIPELINE_SAFE_TOOLS, "execution_performed": False}

    def _recipe_search(self, args: dict[str, Any]) -> dict[str, Any]:
        query_tokens = self._catalog_expand_tokens(args["query"])
        domain_filter = args.get("domain")
        ranked = []
        for recipe in PROFESSIONAL_RECIPES:
            if domain_filter and recipe["domain"] != domain_filter:
                continue
            tool_text = " ".join(step["tool_name"] + " " + step["description"] for step in recipe["steps"])
            searchable = " ".join([recipe["recipe_id"], recipe["title"], recipe["description"], DOMAINS[recipe["domain"]], " ".join(recipe["keywords"]), tool_text])
            tokens = self._catalog_expand_tokens(searchable)
            overlap = query_tokens & tokens
            if not overlap:
                continue
            score = len(overlap) / max(1, len(query_tokens))
            score += 0.25 * len(query_tokens & self._catalog_expand_tokens(recipe["recipe_id"] + " " + recipe["title"]))
            ranked.append((score, recipe["recipe_id"], recipe, sorted(overlap)))
        ranked.sort(key=lambda row: (-row[0], row[1]))
        results = [{"recipe_id": recipe["recipe_id"], "title": recipe["title"], "domain": recipe["domain"], "description": recipe["description"], "step_count": recipe["step_count"], "step_tools": [step["tool_name"] for step in recipe["steps"]], "matched_terms": terms, "match_score": round(score, 4)} for score, _, recipe, terms in ranked[:int(args.get("limit", 8))]]
        return {"ok": True, "query": args["query"], "domain_filter": domain_filter, "count": len(results), "results": results, "execution_performed": False}

    @staticmethod
    def _recipe_get(args: dict[str, Any]) -> dict[str, Any]:
        recipe = PROFESSIONAL_RECIPE_BY_ID.get(args["recipe_id"])
        if recipe is None:
            raise ValueError("Unknown professional workflow recipe")
        return {"ok": True, "recipe_id": recipe["recipe_id"], "title": recipe["title"], "domain": recipe["domain"], "description": recipe["description"], "step_count": recipe["step_count"], "steps": recipe["steps"], "execution_performed": False, "external_requests_performed": False, "inputs_persisted": False}

    def _recipe_build(self, args: dict[str, Any]) -> dict[str, Any]:
        recipe = PROFESSIONAL_RECIPE_BY_ID.get(args["recipe_id"])
        if recipe is None:
            raise ValueError("Unknown professional workflow recipe")
        supplied = args["arguments_by_step"]
        if not isinstance(supplied, dict):
            raise ValueError("arguments_by_step must be an object keyed by recipe step_id")
        expected_ids = [step["step_id"] for step in recipe["steps"]]
        missing = sorted(set(expected_ids) - set(supplied))
        extra = sorted(set(supplied) - set(expected_ids))
        if missing or extra:
            raise ValueError(f"Recipe arguments must match the exact step IDs; missing={missing}, extra={extra}")
        steps = []
        for template in recipe["steps"]:
            step_arguments = supplied[template["step_id"]]
            if not isinstance(step_arguments, dict):
                raise ValueError(f"Arguments for {template['step_id']} must be an object")
            steps.append({"step_id": template["step_id"], "tool_name": template["tool_name"], "arguments": step_arguments})
        prepared, refs = self._pipeline_prepare_steps(steps)
        digest = self._pipeline_digest(prepared)
        return {"ok": True, "recipe_id": recipe["recipe_id"], "title": recipe["title"], "plan_sha256": digest, "step_count": len(prepared), "steps": prepared, "reference_count": len(refs), "references": refs, "ready_for_preview": True, "execution_performed": False, "external_requests_performed": False, "mutating_tools_allowed": False, "plan_inputs_persisted": False}

    def execute(self, name: str, args: dict[str, Any], owner: str) -> dict[str, Any]:
        if name == "pro_workflow_catalog_search":
            return self._catalog_search(args)
        if name == "pro_workflow_catalog_get":
            return self._catalog_get(args)
        if name == "pro_workflow_recipe_search":
            return self._recipe_search(args)
        if name == "pro_workflow_recipe_get":
            return self._recipe_get(args)
        if name == "pro_workflow_recipe_build":
            return self._recipe_build(args)
        if name == "pro_professional_audit_trail":
            with self._db() as db:
                rows = db.execute("SELECT event_id,domain,workflow,created_at,result_digest,event_hash FROM professional_workflow_events WHERE owner=? ORDER BY seq DESC LIMIT ?", (owner, args.get("limit", 50))).fetchall()
            return {"ok": True, "count": len(rows), "events": [dict(row) for row in rows], "payloads_stored": False}
        if name == "pro_professional_audit_verify":
            return self._verify_audit_chain(owner)
        if name == "pro_workflow_preview":
            return self._pipeline_preview(args)
        if name == "pro_workflow_run":
            return self._pipeline_run(args, owner)
        for specs_by_domain in (WORKFLOW_SPECS, EXTENDED_WORKFLOW_SPECS, NEXT_WORKFLOW_SPECS):
            for domain in specs_by_domain:
                prefix = f"pro_{domain}_"
                if name.startswith(prefix):
                    action = name[len(prefix):]
                    known = any(x["action"] == action for x in WORKFLOW_SPECS.get(domain, []) + EXTENDED_WORKFLOW_SPECS.get(domain, []) + NEXT_WORKFLOW_SPECS.get(domain, []))
                    if known:
                        result = self._execute_workflow(domain, action, args, owner)
                        return self._audit_workflow_result(owner, domain, action, result)
                    break
        m = re.fullmatch(r"pro_([a-z_]+)_(get|list|report|export)", name)
        if not m or m.group(1) not in DOMAINS:
            raise ValueError("Unknown professional operation")
        domain, action = m.groups()
        rtype = args["record_type"]
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_. -]{0,63}", rtype):
            raise ValueError("Invalid record_type")
        with self._db() as db:
            if action == "get":
                row = db.execute("SELECT * FROM professional_records WHERE owner=? AND domain=? AND record_type=? AND record_id=?", (owner, domain, rtype, args["record_id"])).fetchone()
                if not row: return {"ok": False, "found": False}
                return {"ok": True, "found": True, "record": {"record_id": row["record_id"], "data": self._redact(json.loads(row["data_json"])), "archived": bool(row["archived"]), "created_at": row["created_at"], "updated_at": row["updated_at"]}}
            where = "owner=? AND domain=? AND record_type=?"; params: list[Any] = [owner, domain, rtype]
            if action == "list":
                if not args.get("include_archived", False): where += " AND archived=0"
                rows = db.execute(f"SELECT * FROM professional_records WHERE {where} ORDER BY updated_at DESC LIMIT ?", (*params, args.get("limit", 50))).fetchall()
                return {"ok": True, "domain": domain, "count": len(rows), "records": [{"record_id": r["record_id"], "data": self._redact(json.loads(r["data_json"])), "archived": bool(r["archived"]), "updated_at": r["updated_at"]} for r in rows]}
            if action in {"report", "export"}:
                rows = db.execute(f"SELECT * FROM professional_records WHERE {where} ORDER BY updated_at DESC LIMIT ?", (*params, args.get("limit", 200 if action == "export" else 500))).fetchall()
                records = [{"record_id": r["record_id"], **self._redact(json.loads(r["data_json"])), "archived": bool(r["archived"])} for r in rows]
                if action == "report":
                    group = args.get("group_by"); groups: dict[str, int] = {}
                    if group:
                        for rec in records: groups[str(rec.get(group, "(sin dato)"))] = groups.get(str(rec.get(group, "(sin dato)")), 0) + 1
                    numeric = {}
                    keys = {k for rec in records for k,v in rec.items() if isinstance(v,(int,float)) and not isinstance(v,bool)}
                    for key in keys: numeric[key] = {"sum": sum(float(r[key]) for r in records if isinstance(r.get(key),(int,float))), "count": sum(isinstance(r.get(key),(int,float)) for r in records)}
                    return {"ok": True, "domain": domain, "record_count": len(records), "groups": groups, "numeric_summaries": numeric}
                if args.get("format", "json") == "csv":
                    output = io.StringIO(); keys = sorted({k for r in records for k in r})
                    writer = csv.DictWriter(output, fieldnames=keys); writer.writeheader(); writer.writerows(records)
                    return {"ok": True, "format": "csv", "count": len(records), "content": output.getvalue()[:500000]}
                return {"ok": True, "format": "json", "count": len(records), "records": records}
        raise ValueError("Unsupported professional operation")
