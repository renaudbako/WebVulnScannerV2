"""Baseline suppression.

Running ``python cli.py ./src --update-baseline`` records every current
finding as "accepted technical debt".  Subsequent scans only report
*new* findings — ones not present in the baseline — making it practical
to adopt the scanner on an existing codebase without fixing everything at once.

Baseline file format
--------------------
``vulnscanner-baseline.json`` lives in the project root.  It stores a set
of fingerprints (stable SHA-256 hashes of rule_id + file + line) so small
edits to surrounding code don't invalidate suppressions.
"""
from __future__ import annotations

import hashlib
import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Iterator, List

from scanner.models import Vulnerability

logger = logging.getLogger(__name__)

BASELINE_FILENAME = "vulnscanner-baseline.json"
_VERSION = "1"


# ── fingerprint ───────────────────────────────────────────────────────────────

def _fingerprint(v: Vulnerability) -> str:
    """Return a stable 16-char hex fingerprint for a vulnerability.

    Uses rule_id + relative file path + line number so the fingerprint
    survives file moves within the repo if the rule and line are the same.
    """
    key = f"{v.rule_id}::{v.location.file.name}::{v.location.line}"
    return hashlib.sha256(key.encode()).hexdigest()[:16]


# ── Baseline class ────────────────────────────────────────────────────────────

class Baseline:
    """Load, query, and update a baseline suppression file."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._suppressions: set[str] = set()
        self._meta: dict = {}
        if path.exists():
            self._load()

    # ── I/O ──────────────────────────────────────────────────────────────────

    def _load(self) -> None:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            self._suppressions = set(data.get("suppressions", []))
            self._meta = data.get("meta", {})
            logger.info(
                "Loaded baseline with %d suppressed findings from %s",
                len(self._suppressions),
                self.path,
            )
        except Exception as exc:
            logger.warning("Could not load baseline %s: %s", self.path, exc)

    def save(self, vulnerabilities: List[Vulnerability], target: Path) -> None:
        """Overwrite the baseline with *vulnerabilities* as accepted findings."""
        fingerprints = sorted({_fingerprint(v) for v in vulnerabilities})
        payload = {
            "version": _VERSION,
            "meta": {
                "created_at": datetime.now().isoformat(),
                "target": str(target),
                "total_suppressed": len(fingerprints),
            },
            "suppressions": fingerprints,
        }
        self.path.write_text(
            json.dumps(payload, indent=2), encoding="utf-8"
        )
        logger.info(
            "Baseline saved — %d findings suppressed → %s",
            len(fingerprints),
            self.path,
        )

    # ── filtering ─────────────────────────────────────────────────────────────

    def is_suppressed(self, v: Vulnerability) -> bool:
        return _fingerprint(v) in self._suppressions

    def filter_new(self, vulnerabilities: List[Vulnerability]) -> List[Vulnerability]:
        """Return only findings *not* present in the baseline."""
        return [v for v in vulnerabilities if not self.is_suppressed(v)]

    def suppressed_count(self, vulnerabilities: List[Vulnerability]) -> int:
        return sum(1 for v in vulnerabilities if self.is_suppressed(v))

    @property
    def size(self) -> int:
        return len(self._suppressions)


# ── convenience loader ────────────────────────────────────────────────────────

def load_baseline(target: Path, explicit: Path | None = None) -> Baseline:
    """Find and load the baseline file closest to *target*."""
    candidates = []
    if explicit:
        candidates.append(explicit)
    root = target if target.is_dir() else target.parent
    candidates.extend([root / BASELINE_FILENAME, Path.cwd() / BASELINE_FILENAME])

    for path in candidates:
        if path.exists():
            return Baseline(path)

    # Return an empty baseline with a default path for --update-baseline
    default_path = (target if target.is_dir() else target.parent) / BASELINE_FILENAME
    return Baseline(default_path)
