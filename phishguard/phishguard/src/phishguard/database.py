"""SQLite scan history.

Privacy by design: only the verdict and the *explanations* are stored. Email
bodies are never written to disk. Every query is parameterised, so user input
is never concatenated into SQL.
"""
from __future__ import annotations

import json
import os
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_type    TEXT    NOT NULL CHECK (scan_type IN ('url', 'email')),
    target       TEXT    NOT NULL,
    risk_score   INTEGER NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
    risk_level   TEXT    NOT NULL CHECK (risk_level IN ('low', 'medium', 'high')),
    explanations TEXT    NOT NULL,
    created_at   TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scans_created ON scans (created_at DESC);
"""


class ScanRepository:
    def __init__(self, db_path: Path | str, max_rows: int = 200) -> None:
        self.db_path = Path(db_path)
        self.max_rows = max_rows

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, timeout=5)
        conn.row_factory = sqlite3.Row
        try:
            with conn:  # commit on success, roll back on error
                yield conn
        finally:
            conn.close()

    def init_db(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        existed = self.db_path.exists()
        with self._connect() as conn:
            conn.executescript(SCHEMA)
        if not existed:
            try:
                os.chmod(self.db_path, 0o600)  # owner-only: history is private
            except OSError:
                pass  # e.g. Windows; not fatal

    def add_scan(self, scan_type: str, target: str, score: int, level: str, indicators: list[dict[str, Any]]) -> int:
        if scan_type not in ("url", "email"):
            raise ValueError(f"Invalid scan_type: {scan_type!r}")
        if level not in ("low", "medium", "high"):
            raise ValueError(f"Invalid risk level: {level!r}")
        explanations = [
            {"title": i["title"], "detail": i["detail"], "severity": i["severity"], "points": i["points"]}
            for i in indicators
        ]
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with self._connect() as conn:
            cur = conn.execute(
                "INSERT INTO scans (scan_type, target, risk_score, risk_level, explanations, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (scan_type, target[:200], score, level, json.dumps(explanations), now),
            )
            # Retention: keep only the newest N rows so the file cannot grow forever.
            conn.execute(
                "DELETE FROM scans WHERE id NOT IN (SELECT id FROM scans ORDER BY id DESC LIMIT ?)",
                (self.max_rows,),
            )
            return int(cur.lastrowid)

    @staticmethod
    def _row(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        d["explanations"] = json.loads(d["explanations"])
        return d

    def list_scans(self, limit: int = 50) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), self.max_rows))
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [self._row(r) for r in rows]

    def get_scan(self, scan_id: int) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM scans WHERE id = ?", (int(scan_id),)).fetchone()
        return self._row(row) if row else None

    def clear(self) -> int:
        with self._connect() as conn:
            return conn.execute("DELETE FROM scans").rowcount

    def stats(self) -> dict[str, int]:
        with self._connect() as conn:
            rows = conn.execute("SELECT risk_level, COUNT(*) FROM scans GROUP BY risk_level").fetchall()
        counts: dict[str, int] = {"low": 0, "medium": 0, "high": 0}
        counts.update({row["risk_level"]: row[1] for row in rows})
        counts["total"] = sum(counts.values())
        return counts
