"""A tool announced as read-only may run without asking, so it must not change anything."""
import re
import sqlite3

import pytest

from nodo_edge.security import Policy, Principal
from nodo_edge.storage import Store
from nodo_edge.tool_metadata import enrich_tool_definition
from nodo_edge.tools import TOOL_DEFINITIONS, ToolService

HINTS = {item["name"]: enrich_tool_definition(item, Policy.TOOL_SCOPES)["annotations"]["readOnlyHint"] for item in TOOL_DEFINITIONS}
# Written for every call: the activity log and the reliability counters.
CALL_LOG = {"events", "sqlite_sequence", "tool_call_reliability", "professional_workflow_events"}


def test_a_name_that_commands_a_change_is_never_read_only():
    verbs = re.compile(r"_(create|update|delete|store|install|start|stop|claim|publish|configure|apply)$")
    wrong = [name for name, hint in HINTS.items() if hint and verbs.search(name) and not name.startswith("study_")]
    assert not wrong


def _tables(folder):
    content = {}
    for path in folder.rglob("*.db"):
        with sqlite3.connect(path) as conn:
            for (table,) in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall():
                if table not in CALL_LOG:
                    content[path.name, table] = conn.execute(f'SELECT * FROM "{table}"').fetchall()
    return content


def test_read_only_tools_without_arguments_leave_the_data_as_it_was(tmp_path):
    service = ToolService(Store(tmp_path / "nodo.db"))
    everyone = Principal("ana", frozenset().union(*Policy.TOOL_SCOPES.values()), "ana")
    names = [item["name"] for item in TOOL_DEFINITIONS if HINTS[item["name"]] and not item["inputSchema"].get("required")
             and not re.search("android|environment|blender|mqtt|modbus", item["name"])]
    before = _tables(tmp_path)
    answered = 0
    for name in names:
        try:
            service.call(name, {}, everyone)
            answered += 1
        except (ValueError, RuntimeError, LookupError):
            pass  # needs a service that this instance does not have
    assert answered >= 15
    assert _tables(tmp_path) == before
