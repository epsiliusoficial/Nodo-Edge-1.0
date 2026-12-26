"""What each tool has proved, and whether this account can use it here and now.

``tool_maturity.json`` is written by ``scripts/build_tool_maturity.py`` from tools
that really ran in the test suite. Nothing in it is declared by hand.
"""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

from .professional_ops import PROFESSIONAL_PIPELINE_SAFE_TOOLS
from .tools import TOOL_DEFINITIONS

EVIDENCE = Path(__file__).with_name("tool_maturity.json")
TITLES: dict[str, str] = json.loads(Path(__file__).with_name("tool_titles.json").read_text(encoding="utf-8"))

# Tools that compute only from their arguments keep nothing that could leak.
# The professional calculators only add a digest of the result to their owner's log.
def keeps_no_data(name: str) -> bool:
    return name.startswith("utility_") or name in PROFESSIONAL_PIPELINE_SAFE_TOOLS


LABELS = {
    "contract": "Contrato validado",
    "functional": "Probada en funcionamiento",
    "isolated": "Aislada por cuenta",
    "load": "Probada bajo carga",
    "integrated": "Probada con el servicio real",
    "hosted": "Certificada para Hosted",
}

# Settings a tool needs before it can work at all.
_NEEDS_SETUP = (
    ("read_modbus_device", "modbus_connector", "Falta configurar un equipo Modbus."),
    ("list_modbus_devices", "modbus_connector", "Falta configurar un equipo Modbus."),
    ("verify_connector_identity", "plugin_inspector", "Falta el inspector de conectores."),
    ("search_knowledge_graph", "knowledge_graph", "Falta el grafo de conocimiento."),
    ("nodo_superate_extension_", "superate_extensions", "Faltan las extensiones Superate."),
    ("dev_project_qa_sandbox_run", "project_qa_sandbox", "Falta Docker o Podman para la prueba aislada."),
)


@lru_cache(maxsize=1)
def _evidence() -> dict[str, list[str]]:
    try:
        return json.loads(EVIDENCE.read_text(encoding="utf-8"))["tools"]
    except (OSError, ValueError, KeyError):
        return {}


def maturity(name: str) -> dict[str, Any]:
    proved = _evidence().get(name, [])
    levels = {level: level in proved for level in LABELS if level != "hosted"}
    levels["hosted"] = levels["contract"] and levels["functional"] and levels["isolated"] and levels["load"]
    if levels["hosted"]:
        stage = "certified"
    elif levels["functional"]:
        stage = "tested"
    else:
        stage = "experimental"
    return {"stage": stage, "levels": levels, "pending": [LABELS[level] for level, ok in levels.items() if not ok]}


def _availability(name: str, required: frozenset[str], principal: Any, *, service: Any,
                  denied: frozenset[str]) -> dict[str, Any]:
    if name in denied or "*" in denied:
        return {"state": "denied", "reason": "La administración de esta instancia la bloqueó.", "how": "Pedile a quien administra NODO que quite el bloqueo."}
    for prefix, attribute, reason in _NEEDS_SETUP:
        if name.startswith(prefix) and getattr(service, attribute, None) is None:
            return {"state": "needs_setup", "reason": reason, "how": "Se configura en el equipo donde corre NODO."}
    missing = sorted(required - principal.scopes)
    if not missing:
        return {"state": "available"}
    return {"state": "missing_permission", "missing": missing,
            "reason": "Tu acceso no incluye: " + ", ".join(missing) + ".",
            "how": "Quien administra NODO puede crear una credencial con ese permiso."}


def tool_status(service: Any, principal: Any) -> dict[str, Any]:
    """Status of the whole catalogue, including what this account cannot use."""
    scopes = service.policy.TOOL_SCOPES
    denied = frozenset(service.policy_engine.denied_tools_for(principal.name)) if service.policy_engine is not None else frozenset()
    tools, states, stages = [], {}, {}
    for definition in TOOL_DEFINITIONS:
        name = definition["name"]
        required = frozenset(scopes.get(name, {"unassigned"}))
        availability = _availability(name, required, principal, service=service, denied=denied)
        level = maturity(name)
        states[availability["state"]] = states.get(availability["state"], 0) + 1
        stages[level["stage"]] = stages.get(level["stage"], 0) + 1
        entry = {"name": name, "title": TITLES.get(name, name), "availability": availability, **level}
        if availability["state"] != "available":  # the regular catalogue already describes the others
            entry["description"] = str(definition.get("description", ""))[:240]
        tools.append(entry)
    return {"tools": tools, "count": len(tools), "by_state": states, "by_stage": stages, "labels": LABELS,
            "deployment": "local",
            "meaning": "Cada nivel sale de una prueba ejecutada. «Probada con el servicio real» solo se marca con credenciales de quien opera la instancia."}
