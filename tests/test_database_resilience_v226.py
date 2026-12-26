"""Upgrades from older schemas, concurrent writers, killed processes and live backups."""
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import textwrap
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src" / "nodo_edge"
ADDED = re.compile(r"ALTER TABLE ([a-z_]+) ADD COLUMN ([a-z_]+)")


def _start(home: Path) -> None:
    """Import the API in a clean process: every store creates or upgrades its schema."""
    env = {**os.environ, "NODO_HOME_DIR": str(home), "NODO_DATA_DIR": str(home / "data"),
           "NODO_PROJECTS_DIR": str(home / "projects"), "NODO_SIMULATOR_ENABLED": "false", "PYTHONPATH": str(SOURCE.parent)}
    done = subprocess.run([sys.executable, "-c", "import nodo_edge.api"], env=env, capture_output=True, text=True, timeout=200)
    assert done.returncode == 0, done.stderr[-3000:]


def _schema(data: Path) -> dict[str, dict[str, set[str]]]:
    found = {}
    for path in sorted(data.glob("*.db")):
        with sqlite3.connect(path) as conn:
            tables = [row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")]
            found[path.name] = {table: {row[1] for row in conn.execute(f'PRAGMA table_info("{table}")')} for table in tables}
    return found


def _healthy(path: Path) -> bool:
    with sqlite3.connect(path) as conn:
        return conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"


def test_many_writers_lose_nothing(tmp_path):
    from nodo_edge.storage import Store

    # Two instances stand for two processes of the same server.
    stores = [Store(tmp_path / "nodo.db"), Store(tmp_path / "nodo.db")]
    with ThreadPoolExecutor(16) as pool:
        list(pool.map(lambda n: stores[n % 2].add_event("info", "load", f"evento {n}", {"n": n}), range(400)))
    with sqlite3.connect(tmp_path / "nodo.db") as conn:
        assert conn.execute("SELECT COUNT(DISTINCT message) FROM events WHERE event_type='load'").fetchone()[0] == 400


WRITER = """
import sys
from pathlib import Path
from nodo_edge.storage import Store
store = Store(Path(sys.argv[1]))
for n in range(1_000_000):
    store.add_event("info", "crash", f"evento {n}", {"n": n})
    print(n, flush=True)
"""


def test_a_killed_process_keeps_what_it_had_confirmed(tmp_path):
    database = tmp_path / "nodo.db"
    writer = subprocess.Popen([sys.executable, "-c", textwrap.dedent(WRITER), str(database)], stdout=subprocess.PIPE, text=True,
                              env={**os.environ, "PYTHONPATH": str(SOURCE.parent)})
    confirmed = -1
    for line in writer.stdout:
        confirmed = int(line)
        if confirmed >= 60:
            break
    writer.kill()
    confirmed = max([confirmed, *(int(line) for line in writer.stdout.read().split() if line.isdigit())])
    writer.wait(timeout=30)
    writer.stdout.close()
    assert _healthy(database)
    with sqlite3.connect(database) as conn:
        assert conn.execute("SELECT COUNT(*) FROM events WHERE event_type='crash'").fetchone()[0] >= confirmed + 1


@pytest.mark.parametrize("module", sorted(path.name for path in SOURCE.glob("*.py")))
def test_every_connection_waits_instead_of_failing_when_busy(module):
    """sqlite3 waits 5 s by default; a shorter wait fails under a normal burst."""
    text = (SOURCE / module).read_text(encoding="utf-8")
    for call in re.findall(r"(?:sqlite3\.connect|connect_sqlite)\([^\n]*", text):
        waits = re.search(r"timeout=([0-9.]+)", call)
        if waits and float(waits[1]) < 3:
            assert (module, waits[1]) in SHORT_WAITS, f"{module}: {call}"


# Read-only probes that must answer quickly even if the database is busy.
SHORT_WAITS = {("sqlite_utils.py", "1"), ("config.py", "2"), ("health.py", "2")}
