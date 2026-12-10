"""RunStore must close every SQLite connection it opens.

``with sqlite3.connect(...) as c`` only commits or rolls back; it never closes. The app's runtime is long-lived
and the UI polls it, so leaked connections (two descriptors each with WAL) exhausted the process's file
limit within minutes on Python 3.14 ("OSError: [Errno 24] Too many open files" from /setup/status).
"""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path

import pytest

from runtime.storage import RunStore


def _open_fds() -> int:
    return len(os.listdir("/dev/fd"))


@pytest.mark.skipif(not Path("/dev/fd").is_dir(), reason="needs /dev/fd")
def test_repeated_reads_do_not_leak_connections(tmp_path: Path):
    store = RunStore(tmp_path / "runtime.sqlite3")
    store.list_approvals()
    before = _open_fds()
    for _ in range(200):
        store.list_approvals()
        store.list_path_index_items()
    assert _open_fds() - before < 5


def test_failed_write_rolls_back_and_closes(tmp_path: Path):
    store = RunStore(tmp_path / "runtime.sqlite3")
    with store._connect() as connection:
        connection.execute("CREATE TABLE scratch (x INTEGER)")  # DDL autocommits in sqlite3
    with pytest.raises(sqlite3.OperationalError):
        with store._connect() as connection:
            connection.execute("INSERT INTO scratch VALUES (1)")
            connection.execute("SELECT * FROM no_such_table")
    with store._connect() as connection:
        count = connection.execute("SELECT COUNT(*) FROM scratch").fetchone()[0]
    assert count == 0
    with pytest.raises(sqlite3.ProgrammingError):
        connection.execute("SELECT 1")
