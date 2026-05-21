"""SQLite-backed scan history for trend tracking.

Each scan is persisted so you can compare results over time, plot issue
counts, and see which rules are most frequently triggered.

Database location (in order of preference):
  1. Path from config ``history.db_path``
  2. ``.vulnscanner.db``  in the target directory
  3. ``.vulnscanner.db``  in the current working directory
"""
from __future__ import annotations

import hashlib
import logging
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from scanner.models import ScanResult, Vulnerability

logger = logging.getLogger(__name__)

_SCHEMA = """
PRAGMA journal_mode=WAL;

CREATE TABLE IF NOT EXISTS scans (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    target       TEXT    NOT NULL,
    scanned_at   TEXT    NOT NULL,
    git_commit   TEXT,
    git_branch   TEXT,
    duration     REAL,
    scanned_files INTEGER,
    critical     INTEGER DEFAULT 0,
    high         INTEGER DEFAULT 0,
    medium       INTEGER DEFAULT 0,
    low          INTEGER DEFAULT 0,
    info         INTEGER DEFAULT 0,
    dep_vulns    INTEGER DEFAULT 0,
    total        INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS findings (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id     INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    rule_id     TEXT,
    name        TEXT,
    severity    TEXT,
    category    TEXT,
    file_path   TEXT,
    line        INTEGER,
    fingerprint TEXT
);

CREATE INDEX IF NOT EXISTS idx_scans_target  ON scans(target);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
"""


def _fp(v: Vulnerability) -> str:
    key = f"{v.rule_id}::{v.location.file.name}::{v.location.line}"
    return hashlib.sha256(key.encode()).hexdigest()[:16]


class ScanHistory:
    """Read and write scan results to an SQLite database."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._conn() as conn:
            conn.executescript(_SCHEMA)
        logger.debug("History DB: %s", db_path)

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    # ── write ─────────────────────────────────────────────────────────────────

    def record(
        self,
        result: ScanResult,
        git_commit: Optional[str] = None,
        git_branch: Optional[str] = None,
    ) -> int:
        """Persist *result* and return the new scan row id."""
        s = result.summary()
        with self._conn() as conn:
            cur = conn.execute(
                """INSERT INTO scans
                   (target, scanned_at, git_commit, git_branch,
                    duration, scanned_files,
                    critical, high, medium, low, info, dep_vulns, total)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    str(result.target),
                    result.started_at.isoformat(),
                    git_commit,
                    git_branch,
                    round(result.duration, 3),
                    result.scanned_files,
                    s.get("CRITICAL", 0),
                    s.get("HIGH", 0),
                    s.get("MEDIUM", 0),
                    s.get("LOW", 0),
                    s.get("INFO", 0),
                    len(result.dependency_vulns),
                    result.total_issues,
                ),
            )
            scan_id = cur.lastrowid
            conn.executemany(
                """INSERT INTO findings
                   (scan_id, rule_id, name, severity, category, file_path, line, fingerprint)
                   VALUES (?,?,?,?,?,?,?,?)""",
                [
                    (
                        scan_id,
                        v.rule_id,
                        v.name,
                        v.severity.value,
                        v.category,
                        str(v.location.file),
                        v.location.line,
                        _fp(v),
                    )
                    for v in result.vulnerabilities
                ],
            )
        logger.info("Scan #%d recorded to history", scan_id)
        return scan_id

    # ── read ──────────────────────────────────────────────────────────────────

    def trend(self, target: str, limit: int = 20) -> List[Dict[str, Any]]:
        """Return the last *limit* scans for *target*, oldest first."""
        with self._conn() as conn:
            rows = conn.execute(
                """SELECT * FROM scans WHERE target = ?
                   ORDER BY scanned_at DESC LIMIT ?""",
                (target, limit),
            ).fetchall()
        return [dict(r) for r in reversed(rows)]

    def compare(self, result: ScanResult) -> Optional[Dict[str, Any]]:
        """Compare *result* against the immediately preceding scan."""
        rows = self.trend(str(result.target), limit=1)
        if not rows:
            return None
        prev = rows[0]
        curr = result.summary()
        delta: Dict[str, Any] = {
            "previous_scan":    prev["scanned_at"],
            "previous_commit":  prev.get("git_commit"),
            "previous_total":   prev["total"],
            "current_total":    result.total_issues,
            "delta_total":      result.total_issues - prev["total"],
            "delta_critical":   curr.get("CRITICAL", 0) - prev["critical"],
            "delta_high":       curr.get("HIGH", 0)     - prev["high"],
            "delta_medium":     curr.get("MEDIUM", 0)   - prev["medium"],
            "delta_low":        curr.get("LOW", 0)      - prev["low"],
            "trend":            "improved" if result.total_issues < prev["total"]
                                else "regressed" if result.total_issues > prev["total"]
                                else "unchanged",
        }
        return delta

    def new_findings(self, result: ScanResult) -> List[Vulnerability]:
        """Return findings whose fingerprint wasn't in the previous scan."""
        rows = self.trend(str(result.target), limit=1)
        if not rows:
            return result.vulnerabilities
        prev_scan_id = rows[0]["id"]
        with self._conn() as conn:
            prev_fps = {
                r["fingerprint"]
                for r in conn.execute(
                    "SELECT fingerprint FROM findings WHERE scan_id = ?",
                    (prev_scan_id,),
                ).fetchall()
            }
        return [v for v in result.vulnerabilities if _fp(v) not in prev_fps]

    def top_rules(self, target: str, limit: int = 10) -> List[Dict[str, Any]]:
        """Return the most frequently fired rules across all scans for *target*."""
        with self._conn() as conn:
            rows = conn.execute(
                """SELECT rule_id, name, severity, COUNT(*) as hits
                   FROM findings f
                   JOIN scans s ON s.id = f.scan_id
                   WHERE s.target = ?
                   GROUP BY rule_id ORDER BY hits DESC LIMIT ?""",
                (target, limit),
            ).fetchall()
        return [dict(r) for r in rows]
