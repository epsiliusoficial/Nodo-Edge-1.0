"""Shared setup so the suite can run on Windows as well as on Linux.

``with sqlite3.connect(...)`` commits but does not close, and Windows refuses to
delete an open file. Only connections opened by the tests themselves are closed
before their temporary folder disappears: a handle leaked by NODO still fails.
"""
from __future__ import annotations

import atexit
import os
import shutil
import sqlite3
import sys
import tempfile
import weakref

import pytest

# Private data lives under the user's profile by default. The suite gets its own:
# one test migrates that folder, and on Windows it moved the real one away.
_profile = tempfile.mkdtemp(prefix="nodo-test-profile-")
for _name in ("LOCALAPPDATA", "XDG_DATA_HOME"):
    os.environ[_name] = _profile
atexit.register(shutil.rmtree, _profile, ignore_errors=True)

if os.name == "nt":
    _opened_by_tests: weakref.WeakSet = weakref.WeakSet()
    _connect = sqlite3.connect
    _cleanup = tempfile.TemporaryDirectory.cleanup

    class _TrackedConnection(sqlite3.Connection):
        """A plain Connection cannot be weakly referenced."""

    def _tracked_connect(*args, **kwargs):
        caller = sys._getframe(1).f_code.co_filename.replace("\\", "/")
        if "/tests/" not in caller or "factory" in kwargs or len(args) > 5:
            return _connect(*args, **kwargs)
        connection = _connect(*args, factory=_TrackedConnection, **kwargs)
        _opened_by_tests.add(connection)
        return connection

    def _close_leftovers() -> None:
        for connection in list(_opened_by_tests):
            try:
                connection.close()
            except sqlite3.ProgrammingError:
                pass  # opened in another thread; that thread owns it

    def _close_then_cleanup(self) -> None:
        _close_leftovers()
        _cleanup(self)

    sqlite3.connect = _tracked_connect
    tempfile.TemporaryDirectory.cleanup = _close_then_cleanup
    tempfile.TemporaryDirectory.__exit__ = lambda self, *exc: self.cleanup()

    @pytest.fixture(autouse=True)
    def _close_test_connections():
        yield
        _close_leftovers()

# scripts/build_tool_maturity.py sets this to learn which tools really ran.
if os.environ.get("NODO_TOOL_EVIDENCE"):
    from tool_evidence import ToolEvidence

    _evidence = ToolEvidence(os.environ["NODO_TOOL_EVIDENCE"])

    @pytest.hookimpl(wrapper=True)
    def pytest_runtest_protocol(item):
        with _evidence.of_test():
            return (yield)

    @pytest.hookimpl(wrapper=True)
    def pytest_runtest_makereport(item, call):
        report = yield
        if report.failed:
            _evidence.discard()
        return report
