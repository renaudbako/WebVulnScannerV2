"""Dependency vulnerability checker.

Queries the free OSV API (https://api.osv.dev) — no API key required.
Supports batch queries to minimise round-trips.
"""
from __future__ import annotations

import logging
import time
from typing import List, Optional

import requests

from scanner.models import Dependency, DependencyVulnerability

logger = logging.getLogger(__name__)

_OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
_OSV_QUERY_URL = "https://api.osv.dev/v1/query"
_BATCH_SIZE = 50          # OSV allows up to 1 000; 50 keeps payloads small
_TIMEOUT = 20             # seconds
_RETRY_WAIT = 2           # seconds between retries
_MAX_RETRIES = 3

# Ecosystems the OSV API recognises
_OSV_ECOSYSTEMS = {
    "PyPI", "npm", "Maven", "Go", "RubyGems", "NuGet", "Packagist",
    "crates.io", "Pub", "Hex", "CRAN",
}


def _severity_from_osv(vuln: dict) -> str:
    """Extract the highest severity string from an OSV vulnerability record."""
    # CVSS v3 / v2 in database_specific or severity array
    for sev in vuln.get("severity", []):
        score_type = sev.get("type", "")
        score = sev.get("score", "")
        if score_type.startswith("CVSS_V3"):
            try:
                base = float(score.split("/")[0] if "/" in score else score)
                if base >= 9.0:
                    return "CRITICAL"
                if base >= 7.0:
                    return "HIGH"
                if base >= 4.0:
                    return "MEDIUM"
                return "LOW"
            except ValueError:
                pass
    return "UNKNOWN"


def _fixed_version(vuln: dict, ecosystem: str, pkg_name: str) -> Optional[str]:
    """Extract the first 'fixed' version from an OSV record."""
    for affected in vuln.get("affected", []):
        if affected.get("package", {}).get("ecosystem") != ecosystem:
            continue
        for rng in affected.get("ranges", []):
            for event in rng.get("events", []):
                if "fixed" in event:
                    return event["fixed"]
    return None


def _aliases(vuln: dict) -> List[str]:
    return vuln.get("aliases", [])


class DependencyChecker:
    """Check a list of Dependency objects against the OSV vulnerability database."""

    def __init__(self, timeout: int = _TIMEOUT) -> None:
        self._timeout = timeout
        self._session = requests.Session()
        self._session.headers.update({"Content-Type": "application/json"})

    def check(self, dependencies: List[Dependency]) -> List[DependencyVulnerability]:
        """Return all known vulnerabilities for the supplied dependencies."""
        # Filter to ecosystems the OSV API supports; Docker/OS packages are skipped
        supported = [
            d for d in dependencies
            if d.ecosystem in _OSV_ECOSYSTEMS and d.version not in ("UNKNOWN", "latest", "")
        ]
        if not supported:
            return []

        logger.info("Checking %d dependencies against OSV …", len(supported))
        results: List[DependencyVulnerability] = []

        for batch_start in range(0, len(supported), _BATCH_SIZE):
            batch = supported[batch_start: batch_start + _BATCH_SIZE]
            batch_results = self._query_batch(batch)
            results.extend(batch_results)

        logger.info("Found %d dependency vulnerabilities", len(results))
        return results

    # ── OSV API calls ─────────────────────────────────────────────────────────

    def _query_batch(self, batch: List[Dependency]) -> List[DependencyVulnerability]:
        """POST to /v1/querybatch and parse results."""
        payload = {
            "queries": [
                {
                    "version": dep.version,
                    "package": {"name": dep.name, "ecosystem": dep.ecosystem},
                }
                for dep in batch
            ]
        }

        for attempt in range(1, _MAX_RETRIES + 1):
            try:
                resp = self._session.post(
                    _OSV_BATCH_URL, json=payload, timeout=self._timeout
                )
                resp.raise_for_status()
                data = resp.json()
                break
            except requests.RequestException as exc:
                logger.warning("OSV batch query attempt %d failed: %s", attempt, exc)
                if attempt < _MAX_RETRIES:
                    time.sleep(_RETRY_WAIT * attempt)
                else:
                    logger.error("OSV batch query gave up after %d attempts", _MAX_RETRIES)
                    return []

        results: List[DependencyVulnerability] = []
        for dep, result in zip(batch, data.get("results", [])):
            for vuln in result.get("vulns", []):
                results.append(
                    DependencyVulnerability(
                        dependency=dep,
                        vuln_id=vuln.get("id", "UNKNOWN"),
                        severity=_severity_from_osv(vuln),
                        summary=vuln.get("summary", "No summary available"),
                        details=vuln.get("details", "")[:500],
                        fixed_version=_fixed_version(vuln, dep.ecosystem, dep.name),
                        aliases=_aliases(vuln),
                    )
                )
        return results

    def check_single(self, dep: Dependency) -> List[DependencyVulnerability]:
        """Query a single dependency (useful for testing)."""
        if dep.ecosystem not in _OSV_ECOSYSTEMS:
            return []
        try:
            resp = self._session.post(
                _OSV_QUERY_URL,
                json={
                    "version": dep.version,
                    "package": {"name": dep.name, "ecosystem": dep.ecosystem},
                },
                timeout=self._timeout,
            )
            resp.raise_for_status()
            data = resp.json()
        except requests.RequestException as exc:
            logger.warning("OSV single query failed: %s", exc)
            return []

        return [
            DependencyVulnerability(
                dependency=dep,
                vuln_id=v.get("id", "UNKNOWN"),
                severity=_severity_from_osv(v),
                summary=v.get("summary", ""),
                details=v.get("details", "")[:500],
                fixed_version=_fixed_version(v, dep.ecosystem, dep.name),
                aliases=_aliases(v),
            )
            for v in data.get("vulns", [])
        ]

    def close(self) -> None:
        self._session.close()

    def __enter__(self) -> "DependencyChecker":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
