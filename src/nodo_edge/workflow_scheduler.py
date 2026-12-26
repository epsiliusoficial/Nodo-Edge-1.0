"""Deterministic DAG scheduler for safe parallel agent workstreams.

The scheduler creates a plan only. It never starts agents, touches files or calls
providers. File scopes are used as conservative conflict hints before dispatch.
"""
from __future__ import annotations

import re
from typing import Any


_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")
_ROLE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_. -]{0,47}$")


class WorkflowScheduleError(ValueError):
    """Invalid, unsafe or cyclic workflow task graph."""


def _safe_path(value: Any) -> str:
    if not isinstance(value, str) or not value or len(value) > 240:
        raise WorkflowScheduleError("file_paths entries must be non-empty paths up to 240 characters.")
    if "\\" in value or value.startswith("/") or re.match(r"^[A-Za-z]:", value):
        raise WorkflowScheduleError("file_paths must be project-relative POSIX paths.")
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise WorkflowScheduleError("file_paths cannot contain control characters.")
    parts = value.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise WorkflowScheduleError("file_paths cannot contain empty, dot or traversal segments.")
    if len(parts) > 24:
        raise WorkflowScheduleError("file_paths cannot contain more than 24 path segments.")
    return "/".join(parts).casefold()


def _paths_conflict(left: list[str], right: list[str]) -> bool:
    for a in left:
        for b in right:
            if a == b or a.startswith(b.rstrip("/") + "/") or b.startswith(a.rstrip("/") + "/"):
                return True
    return False


def build_workflow_schedule(tasks: Any, *, max_parallel: Any = 4) -> dict[str, Any]:
    """Build deterministic parallel waves while respecting dependencies and file scopes."""
    if isinstance(max_parallel, bool) or not isinstance(max_parallel, int) or not 1 <= max_parallel <= 18:
        raise WorkflowScheduleError("max_parallel must be an integer from 1 to 18.")
    if not isinstance(tasks, list) or not 1 <= len(tasks) <= 50:
        raise WorkflowScheduleError("tasks must contain between 1 and 50 task objects.")

    normalized: dict[str, dict[str, Any]] = {}
    allowed = {"key", "role", "depends_on", "priority", "estimated_duration_ms", "file_paths"}
    for raw in tasks:
        if not isinstance(raw, dict) or set(raw) - allowed:
            raise WorkflowScheduleError("Each task must be an object with only supported fields.")
        key = raw.get("key")
        role = raw.get("role", "worker")
        if not isinstance(key, str) or not _KEY_RE.fullmatch(key):
            raise WorkflowScheduleError("Task key is invalid or duplicated.")
        if key in normalized:
            raise WorkflowScheduleError(f"Duplicate task key: {key}.")
        if not isinstance(role, str) or not _ROLE_RE.fullmatch(role.strip()):
            raise WorkflowScheduleError(f"Task role is invalid for {key}.")
        deps = raw.get("depends_on", [])
        if not isinstance(deps, list) or len(deps) > 12 or any(not isinstance(dep, str) or not _KEY_RE.fullmatch(dep) for dep in deps):
            raise WorkflowScheduleError(f"depends_on is invalid for {key}.")
        if len(deps) != len(set(deps)) or key in deps:
            raise WorkflowScheduleError(f"depends_on contains duplicates or self-dependency for {key}.")
        priority = raw.get("priority", 3)
        if isinstance(priority, bool) or not isinstance(priority, int) or not 1 <= priority <= 5:
            raise WorkflowScheduleError(f"priority must be from 1 to 5 for {key}.")
        duration = raw.get("estimated_duration_ms")
        if duration is not None and (isinstance(duration, bool) or not isinstance(duration, int) or not 1 <= duration <= 86_400_000):
            raise WorkflowScheduleError(f"estimated_duration_ms must be from 1 to 86400000 for {key}.")
        paths = raw.get("file_paths", [])
        if not isinstance(paths, list) or len(paths) > 32:
            raise WorkflowScheduleError(f"file_paths must contain at most 32 paths for {key}.")
        normalized_paths = [_safe_path(path) for path in paths]
        if len(normalized_paths) != len(set(normalized_paths)):
            raise WorkflowScheduleError(f"file_paths contains duplicates for {key}.")
        # Preserve original case for Linux/macOS dispatch; use a case-folded shadow
        # only for conservative conflict detection across mixed host filesystems.
        normalized[key] = {
            "key": key, "role": role.strip(), "depends_on": list(deps),
            "priority": priority, "estimated_duration_ms": duration,
            "file_paths": list(paths), "_scope_paths": normalized_paths,
        }

    for item in normalized.values():
        missing = sorted(set(item["depends_on"]) - set(normalized))
        if missing:
            raise WorkflowScheduleError(f"Unknown dependencies for {item['key']}: {', '.join(missing)}.")

    # Kahn's algorithm also gives a cheap, deterministic cycle check.
    remaining = set(normalized)
    completed: set[str] = set()
    waves: list[list[dict[str, Any]]] = []
    conflicts_prevented = 0
    while remaining:
        ready = [normalized[key] for key in remaining if set(normalized[key]["depends_on"]).issubset(completed)]
        if not ready:
            raise WorkflowScheduleError("Workflow dependencies contain a cycle.")
        ready.sort(key=lambda item: (-item["priority"], -(item["estimated_duration_ms"] or 0), item["key"].casefold()))
        selected: list[dict[str, Any]] = []
        deferred: list[dict[str, Any]] = []
        for candidate in ready:
            if len(selected) >= max_parallel:
                deferred.append(candidate)
                continue
            if any(_paths_conflict(candidate["_scope_paths"], chosen["_scope_paths"]) for chosen in selected):
                conflicts_prevented += 1
                deferred.append(candidate)
                continue
            selected.append(candidate)
        if not selected:
            # A single task must always fit an otherwise valid wave. This is defensive.
            raise WorkflowScheduleError("Scheduler could not make progress; inspect task scopes.")
        wave_number = len(waves) + 1
        waves.append([
            {
                "key": item["key"], "role": item["role"], "priority": item["priority"],
                "depends_on": item["depends_on"],
                "estimated_duration_ms": item["estimated_duration_ms"],
                "file_paths": item["file_paths"],
                "wave": wave_number,
            }
            for item in selected
        ])
        for item in selected:
            completed.add(item["key"])
            remaining.remove(item["key"])

    durations_known = all(item["estimated_duration_ms"] is not None for item in normalized.values())
    sequential_total = sum(item["estimated_duration_ms"] for item in normalized.values()) if durations_known else None
    makespan = sum(max(item["estimated_duration_ms"] for item in wave) for wave in waves) if durations_known else None
    estimated_speedup = round(sequential_total / makespan, 4) if sequential_total and makespan else None
    return {
        "schema": "nodo.workflow-schedule.v1",
        "status": "planned",
        "task_count": len(normalized),
        "wave_count": len(waves),
        "max_parallel": max_parallel,
        "waves": waves,
        "conflicts_prevented": conflicts_prevented,
        "estimates": {
            "all_task_durations_supplied": durations_known,
            "sequential_total_ms": sequential_total,
            "estimated_makespan_ms": makespan,
            "estimated_speedup_x": estimated_speedup,
            "warning": "Durations are user-supplied estimates, not measured execution times. The scheduler creates a plan and does not dispatch agents.",
        },
        "policy": "Dependencies are strict wave barriers. Overlapping or nested file scopes cannot share a wave. Independent scopes may run in parallel.",
    }


__all__ = ["WorkflowScheduleError", "build_workflow_schedule"]
