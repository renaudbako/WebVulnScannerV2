"""Core scanner orchestrator — parallel static analysis with framework detection."""
from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from threading import Lock
from typing import List, Optional, Set

from scanner.analyzers.ast_analyzer import ASTAnalyzer
from scanner.analyzers.dependency_checker import DependencyChecker
from scanner.analyzers.pattern_analyzer import PatternAnalyzer
from scanner.config import Config
from scanner.framework import detect as detect_framework, rules_dir_for
from scanner.models import Dependency, ScanResult, Vulnerability
from scanner.parsers import parse_file
from scanner.parsers.base import DEPENDENCY_FILES, EXTENSION_MAP
from scanner.parsers.dependencies import parse_dependency_file

logger = logging.getLogger(__name__)

_SKIP_DIRS: Set[str] = {
    ".git", ".hg", ".svn",
    "node_modules", "vendor", "bower_components",
    "__pycache__", ".pytest_cache", ".mypy_cache",
    "venv", ".venv", "env",
    "dist", "build", "target", ".next", ".nuxt",
    "coverage", ".tox", "eggs", ".eggs",
}


class Scanner:
    """Orchestrates parallel static analysis with optional dependency scanning."""

    def __init__(
        self,
        config:           Optional[Config] = None,
        *,
        skip_deps:        bool = False,
        skip_dirs:        Optional[Set[str]] = None,
        max_file_bytes:   Optional[int] = None,
        exclude_patterns: Optional[List[str]] = None,
    ) -> None:
        self._cfg = config or Config()

        # CLI overrides
        if skip_deps:
            self._cfg.scan.skip_deps = True
        if exclude_patterns:
            self._cfg.scan.exclude.extend(exclude_patterns)
        if max_file_bytes is not None:
            self._cfg.scan.max_file_kb = max_file_bytes // 1024

        self._skip_dirs = (skip_dirs or set()) | _SKIP_DIRS
        self._lock = Lock()

    # ── public API ─────────────────────────────────────────────────────────────

    def scan(self, target: Path, diff_files: Optional[Set[Path]] = None) -> ScanResult:
        """Scan *target*.  If *diff_files* is supplied only those files are analysed."""
        result = ScanResult(target=target, started_at=datetime.now())

        # Detect framework and load its extra rules
        framework = detect_framework(target)
        fw_rules  = rules_dir_for(framework)
        if framework:
            logger.info("Framework detected: %s — loading targeted rules", framework.name)

        self._pattern_analyzer = PatternAnalyzer(
            disabled_rules=self._cfg.disabled_rules,
            extra_rules_dir=self._cfg.rules.extra_rules_dir or fw_rules,
        )
        self._ast_analyzer = ASTAnalyzer(disabled_rules=self._cfg.disabled_rules)
        self._dep_checker: Optional[DependencyChecker] = (
            None if self._cfg.scan.skip_deps else DependencyChecker()
        )

        if target.is_file():
            self._scan_file(target, result)
        elif target.is_dir():
            self._scan_directory(target, result, diff_files=diff_files)
        else:
            result.errors.append(f"Target not found: {target}")

        result.finished_at = datetime.now()
        logger.info(
            "Scan complete — %d files, %d issues, %.2fs",
            result.scanned_files, result.total_issues, result.duration,
        )
        return result

    # ── internals ─────────────────────────────────────────────────────────────

    def _scan_directory(
        self,
        directory: Path,
        result:    ScanResult,
        diff_files: Optional[Set[Path]] = None,
    ) -> None:
        all_deps: List[Dependency] = []
        source_files: List[Path]  = []

        for item in sorted(directory.rglob("*")):
            if any(part in self._skip_dirs for part in item.parts):
                continue
            if any(item.match(pat) for pat in self._cfg.scan.exclude):
                continue
            if not item.is_file():
                continue

            # Dependency manifests handled separately
            if item.name in DEPENDENCY_FILES or (
                item.name.startswith("requirements") and item.suffix == ".txt"
            ):
                all_deps.extend(self._parse_dep_file(item, result))
                continue

            # Incremental mode: only scan changed files
            if diff_files is not None and item not in diff_files:
                continue

            source_files.append(item)

        # ── parallel static analysis ──────────────────────────────────────────
        workers = max(1, self._cfg.scan.workers)
        logger.info("Analysing %d files with %d workers …", len(source_files), workers)

        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {pool.submit(self._scan_file_threadsafe, f): f for f in source_files}
            for future in as_completed(futures):
                findings, scanned, errors = future.result()
                with self._lock:
                    result.scanned_files += scanned
                    result.errors.extend(errors)
                    # Deduplicate per-file before appending
                    existing = {
                        (v.rule_id, str(v.location.file), v.location.line)
                        for v in result.vulnerabilities
                    }
                    for v in findings:
                        key = (v.rule_id, str(v.location.file), v.location.line)
                        if key not in existing:
                            existing.add(key)
                            result.vulnerabilities.append(v)

        # ── dependency check (single batched API call) ────────────────────────
        if all_deps and not self._cfg.scan.skip_deps and self._dep_checker:
            logger.info("Checking %d dependencies against OSV …", len(all_deps))
            try:
                result.dependency_vulns.extend(self._dep_checker.check(all_deps))
            except Exception as exc:
                msg = f"Dependency check failed: {exc}"
                logger.error(msg)
                result.errors.append(msg)

    def _scan_file_threadsafe(
        self, path: Path
    ) -> tuple[List[Vulnerability], int, List[str]]:
        """Thread-safe wrapper — returns (findings, files_scanned, errors)."""
        findings: List[Vulnerability] = []
        errors:   List[str]           = []

        try:
            if path.stat().st_size > self._cfg.max_file_bytes:
                return findings, 0, errors
        except OSError:
            return findings, 0, errors

        ext = path.suffix.lower()
        compound = "".join(path.suffixes).lower()
        if ext not in EXTENSION_MAP and compound not in EXTENSION_MAP:
            return findings, 0, errors

        parsed = parse_file(path)
        if parsed is None:
            return findings, 0, errors

        try:
            findings.extend(self._pattern_analyzer.analyze(parsed))
            findings.extend(self._ast_analyzer.analyze(parsed))
        except Exception as exc:
            errors.append(f"Analysis error on {path}: {exc}")

        return findings, 1, errors

    def _scan_file(self, path: Path, result: ScanResult) -> None:
        """Single-file scan (non-parallel, used when target is a file)."""
        findings, scanned, errors = self._scan_file_threadsafe(path)
        result.scanned_files += scanned
        result.errors.extend(errors)
        seen: Set[tuple] = set()
        for v in findings:
            key = (v.rule_id, str(v.location.file), v.location.line)
            if key not in seen:
                seen.add(key)
                result.vulnerabilities.append(v)

    def _parse_dep_file(self, path: Path, result: ScanResult) -> List[Dependency]:
        try:
            return parse_dependency_file(path)
        except Exception as exc:
            result.errors.append(f"Could not parse {path}: {exc}")
            return []

    def close(self) -> None:
        if self._dep_checker:
            self._dep_checker.close()

    def __enter__(self) -> "Scanner":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
