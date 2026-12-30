"""The simulator's own state, in one SQLite file: settings it learns, the data budget's ledger, and (from later
features) incidents, alerts and cases. One connection is shared by the generator, the detection runner and the
console, so every statement runs under one lock."""
from __future__ import annotations

import sqlite3
import threading
from collections.abc import Mapping
from pathlib import Path

# Each feature appends the tables it keeps; migrate() creates whatever is missing and never drops anything.
SCHEMA: list[str] = [
    "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS ledger (day TEXT PRIMARY KEY, bytes INTEGER NOT NULL DEFAULT 0)",
]


_SET_META = "INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value"


class Store:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None, timeout=30)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")

    def migrate(self) -> None:
        with self._lock:
            for statement in SCHEMA:
                self._conn.execute(statement)

    def execute(self, sql: str, params: tuple = ()) -> sqlite3.Cursor:
        with self._lock:
            return self._conn.execute(sql, params)

    def query(self, sql: str, params: tuple = ()) -> list[tuple]:
        with self._lock:
            return self._conn.execute(sql, params).fetchall()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # --- what the simulator remembers between runs ------------------------------------------------------------
    def get_meta(self, key: str) -> str | None:
        rows = self.query("SELECT value FROM meta WHERE key = ?", (key,))
        return rows[0][0] if rows else None

    def set_meta(self, key: str, value: str) -> None:
        self.execute(_SET_META, (key, value))

    def set_metas(self, values: Mapping[str, str]) -> None:
        """Write several meta values in one transaction: all of them, or none."""
        with self._lock:
            self._conn.execute("BEGIN")
            try:
                for key, value in values.items():
                    self._conn.execute(_SET_META, (key, value))
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
            self._conn.execute("COMMIT")

    # --- the data budget: bytes sent to Splunk per license day ------------------------------------------------
    def ledger_used(self, day: str) -> int:
        rows = self.query("SELECT bytes FROM ledger WHERE day = ?", (day,))
        return rows[0][0] if rows else 0

    def ledger_add(self, day: str, nbytes: int) -> None:
        self.execute("INSERT INTO ledger (day, bytes) VALUES (?, ?) "
                     "ON CONFLICT(day) DO UPDATE SET bytes = bytes + excluded.bytes", (day, nbytes))
