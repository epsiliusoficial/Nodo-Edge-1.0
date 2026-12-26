from __future__ import annotations

import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from nodo_edge.config import secure_private_file
from nodo_edge.storage import Store


class SQLiteSidecarACLRegressionV121Tests(unittest.TestCase):
    def test_windows_transient_sidecars_inherit_directory_acl_without_icacls_race(self):
        with tempfile.TemporaryDirectory() as temp:
            sidecar = Path(temp) / "nodo.db-journal"
            sidecar.write_bytes(b"sqlite journal")
            with patch("nodo_edge.config.os.name", "nt"), patch("nodo_edge.config.subprocess.run") as run:
                secure_private_file(sidecar)
            run.assert_not_called()

    def test_store_transaction_does_not_resecure_sqlite_journal_per_request(self):
        with tempfile.TemporaryDirectory() as temp:
            store = Store(Path(temp) / "nodo.db")
            with patch("nodo_edge.storage.secure_private_file") as secure:
                store.list_devices()
            secure.assert_not_called()

    def test_store_remains_readable_after_repeated_concurrent_reads(self):
        with tempfile.TemporaryDirectory() as temp:
            store = Store(Path(temp) / "nodo.db")
            with ThreadPoolExecutor(max_workers=8) as pool:
                results = list(pool.map(lambda _: store.list_devices(), range(32)))
            self.assertEqual(32, len(results))


if __name__ == "__main__":
    unittest.main()
