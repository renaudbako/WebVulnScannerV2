"""Regex-pattern–based vulnerability analyzer."""
from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

import yaml

from scanner.analyzers.base import BaseAnalyzer
from scanner.models import Location, ParsedFile, Severity, Vulnerability

logger = logging.getLogger(__name__)

_RULES_DIR = Path(__file__).parent.parent.parent / "rules"


def _load_rules(extra_rules_dir: Optional[Path] = None) -> List[Dict[str, Any]]:
    all_rules: List[Dict[str, Any]] = []
    dirs = [_RULES_DIR]
    if extra_rules_dir and extra_rules_dir.is_dir():
        dirs.append(extra_rules_dir)

    for rules_dir in dirs:
        for yaml_file in sorted(rules_dir.glob("*.yaml")):
            try:
                with yaml_file.open(encoding="utf-8") as fh:
                    data = yaml.safe_load(fh)
                    if data and "rules" in data:
                        all_rules.extend(data["rules"])
            except Exception as exc:
                logger.warning("Could not load rule file %s: %s", yaml_file, exc)

    logger.debug("Loaded %d rules", len(all_rules))
    return all_rules


class PatternAnalyzer(BaseAnalyzer):
    """Applies regex patterns from YAML rules to source files."""

    def __init__(
        self,
        disabled_rules: Optional[Set[str]] = None,
        extra_rules_dir: Optional[Path] = None,
    ) -> None:
        self._disabled = disabled_rules or set()
        self._compiled: List[Dict[str, Any]] = []

        for rule in _load_rules(extra_rules_dir):
            if rule.get("id") in self._disabled:
                continue
            lang_patterns = rule.get("patterns", {})
            compiled_langs: Dict[str, List[Dict[str, Any]]] = {}
            for lang, patterns in lang_patterns.items():
                compiled_patterns = []
                for pat in patterns:
                    try:
                        compiled_patterns.append({
                            "regex": re.compile(pat["regex"], re.IGNORECASE),
                            "message": pat["message"],
                        })
                    except re.error as exc:
                        logger.warning("Bad regex in rule %s: %s — %s",
                                       rule.get("id"), pat.get("regex"), exc)
                compiled_langs[lang] = compiled_patterns
            self._compiled.append({**rule, "_patterns": compiled_langs})

    def analyze(self, parsed_file: ParsedFile) -> List[Vulnerability]:
        findings: List[Vulnerability] = []
        lang = parsed_file.language
        for rule in self._compiled:
            for pat in rule["_patterns"].get(lang, []):
                findings.extend(self._scan_pattern(parsed_file, rule, pat))
        return findings

    def _scan_pattern(self, parsed_file: ParsedFile, rule: Dict[str, Any],
                      pat: Dict[str, Any]) -> List[Vulnerability]:
        findings: List[Vulnerability] = []
        for match in pat["regex"].finditer(parsed_file.content):
            line_num = parsed_file.content[: match.start()].count("\n") + 1
            context = self._context_snippet(parsed_file.lines, line_num)
            findings.append(Vulnerability(
                rule_id=rule["id"],
                name=rule["name"],
                severity=Severity.from_string(rule.get("severity", "MEDIUM")),
                category=rule.get("category", "general"),
                cwe=rule.get("cwe"),
                confidence=rule.get("confidence", "MEDIUM"),
                message=pat["message"],
                fix=rule.get("fix", "").strip(),
                references=rule.get("references", []),
                location=Location(
                    file=parsed_file.path,
                    line=line_num,
                    snippet=context,
                ),
            ))
        return findings

    @staticmethod
    def _context_snippet(lines: List[str], line_num: int, context: int = 2) -> str:
        start = max(0, line_num - 1 - context)
        end = min(len(lines), line_num + context)
        parts = []
        for i, ln in enumerate(lines[start:end], start=start + 1):
            marker = "→" if i == line_num else " "
            parts.append(f"{marker} {i:4d} │ {ln}")
        return "\n".join(parts)
