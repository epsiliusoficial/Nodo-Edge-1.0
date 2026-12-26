"""Record which tools really ran, and which refused another owner's object.

Only calls made inside a test that passed count. The arguments are kept so that
``scripts/build_tool_maturity.py`` can replay them; they are test data and are
written to the folder the script asks for, never into the project.
"""
from __future__ import annotations

import contextlib
import inspect
import json
import os
import re
import sys
from pathlib import Path

from nodo_edge import tools
from nodo_edge.agent_swarm import AgentSwarmService
from nodo_edge.dev_workbench import DevelopmentWorkbench
from nodo_edge.professional_ops import ProfessionalOps
from nodo_edge.tools import ToolService

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from build_tool_showcase import example  # noqa: E402

OBJECT_ID = re.compile(r"\b[a-z]+_[a-f0-9]{16,32}\b")
MAX_ARGUMENTS = 20_000
# ``elif name == "tool": ... result = self.service.method(`` in ToolService.
DISPATCH = re.compile(r'if name == "(\w+)":\s*\n(?:.*\n)??\s*(?:result|return)[^\n]*?self\.(\w+)\.(\w+)\(')

SERVICES = {"dev_workbench": DevelopmentWorkbench, "agent_swarm": AgentSwarmService}


def methods_behind_tools() -> dict[tuple[str, str], str]:
    """Service methods that belong to exactly one tool, read from the dispatcher itself."""
    found: dict[tuple[str, str], list[str]] = {}
    for tool, attribute, method in DISPATCH.findall(Path(tools.__file__).read_text(encoding="utf-8")):
        found.setdefault((attribute, method), []).append(tool)
    return {key: names[0] for key, names in found.items() if len(names) == 1}


def _ids(value) -> set[str]:
    return {found for found in OBJECT_ID.findall(json.dumps(value, default=str)) if not found.startswith("cred_")}


def _negative(result) -> bool:
    return isinstance(result, dict) and any(result.get(key) is False for key in ("ok", "found", "deleted", "revoked", "cancelled"))


class ToolEvidence:
    def __init__(self, folder: str) -> None:
        self.output = Path(folder) / f"tools-{os.getpid()}.jsonl"
        self.output.parent.mkdir(parents=True, exist_ok=True)
        self.calls: list[tuple] | None = None
        self.direct: set[str] = set()
        self.shown: dict[str, list] = {}
        original = ToolService.call

        def recorded(service, name, arguments, principal, **options):
            try:
                response = original(service, name, arguments, principal, **options)
            except Exception as exc:
                authorized = service.policy.authorize(name, principal.scopes)[0]
                self._note(name, arguments, principal.credential_id or principal.name, None, "refused" if authorized and isinstance(exc, (ValueError, PermissionError, LookupError)) else "error")
                raise
            inner = response.get("result") if isinstance(response, dict) else None
            bad = _negative(response) or _negative(inner)
            self._note(name, arguments, principal.credential_id or principal.name, inner, "refused" if bad else "ok")
            return response

        ToolService.call = recorded
        self._watch_professional_tools()
        self._watch_services()

    def _watch_professional_tools(self) -> None:
        """Many tests call the service directly, with the tool name and its arguments."""
        original = ProfessionalOps.execute

        def execute(service, name, args, owner):
            result = original(service, name, args, owner)
            self._note(name, args, owner, result, "refused" if _negative(result) else "ok")
            return result

        ProfessionalOps.execute = execute

    def _watch_services(self) -> None:
        """Other tests call the method a tool delegates to; its arguments are not kept."""
        for (attribute, method), tool in methods_behind_tools().items():
            cls = SERVICES.get(attribute)
            if callable(getattr(cls, method, None)):
                self._watch_method(cls, method, tool)

    def _watch_method(self, cls, method: str, tool: str) -> None:
        original = getattr(cls, method)
        static = isinstance(inspect.getattr_static(cls, method), staticmethod)

        def called(*args, **kwargs):
            result = original(*args, **kwargs)
            if self.calls is not None and not _negative(result):
                self.direct.add(tool)
                self._show(tool, result)
            return result

        setattr(cls, method, staticmethod(called) if static else called)

    def _note(self, name, arguments, who, result, outcome) -> None:
        if self.calls is not None and isinstance(name, str):
            self.calls.append((name, arguments, who, _ids(arguments), _ids(result), outcome))
            if outcome == "ok":
                self._show(name, result)

    def _show(self, name, result) -> None:
        """Keep the readable facts of one result: they are the example on the tool's card."""
        if isinstance(result, (dict, list)) and len(lines := example(result)) > len(self.shown.get(name, [])):
            self.shown[name] = lines

    def discard(self) -> None:
        self.calls = None
        self.direct = set()

    @contextlib.contextmanager
    def of_test(self):
        self.calls, self.direct, self.shown = [], set(), {}
        try:
            yield
        finally:
            calls, self.calls = self.calls, None
            if calls or self.direct:
                self._write(calls or [])

    def _write(self, calls) -> None:
        owners: dict[str, set[str]] = {}
        listed: dict[str, dict[str, set[str]]] = {}
        for name, _, who, asked, returned, outcome in calls:
            if outcome == "ok":
                for item in asked | returned:
                    owners.setdefault(item, set()).add(who)
                listed.setdefault(name, {}).setdefault(who, set()).update(returned)
        found: dict[str, dict] = {}
        for name, arguments, who, asked, _, outcome in calls:
            entry = found.setdefault(name, {"tool": name, "ok": False, "isolated": False})
            if outcome == "ok":
                entry["ok"] = True
                text = json.dumps(arguments, default=str)
                if "arguments" not in entry and len(text) <= MAX_ARGUMENTS:
                    entry["arguments"] = json.loads(text)
            elif outcome == "refused" and any(owners.get(item) and who not in owners[item] for item in asked):
                entry["isolated"] = True
        for name in self.direct:
            found.setdefault(name, {"tool": name, "ok": False, "isolated": False})["ok"] = True
        for name, by_owner in listed.items():  # a listing: each owner sees only their own objects
            sets = list(by_owner.values())
            if len(sets) > 1 and any(sets) and not set.intersection(*sets) and sum(map(len, sets)) == len(set.union(*sets)):
                found[name]["isolated"] = True
        for name, lines in self.shown.items():
            if name in found:
                found[name]["example"] = lines
        with self.output.open("a", encoding="utf-8", newline="\n") as handle:
            for entry in found.values():
                handle.write(json.dumps(entry, ensure_ascii=False) + "\n")
