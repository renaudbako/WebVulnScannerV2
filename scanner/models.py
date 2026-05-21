"""Core data models for the vulnerability scanner."""
from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional
from datetime import datetime


class Severity(Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def color(self) -> str:
        return {
            "CRITICAL": "#dc2626",
            "HIGH": "#ea580c",
            "MEDIUM": "#d97706",
            "LOW": "#65a30d",
            "INFO": "#0891b2",
        }[self.value]

    @property
    def badge_bg(self) -> str:
        return {
            "CRITICAL": "#fef2f2",
            "HIGH": "#fff7ed",
            "MEDIUM": "#fffbeb",
            "LOW": "#f7fee7",
            "INFO": "#ecfeff",
        }[self.value]

    @property
    def score(self) -> int:
        return {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}[self.value]

    @classmethod
    def from_string(cls, s: str) -> "Severity":
        s = s.upper().strip()
        try:
            return cls(s)
        except ValueError:
            mapping = {"WARN": cls.MEDIUM, "WARNING": cls.MEDIUM, "ERROR": cls.HIGH}
            return mapping.get(s, cls.INFO)


@dataclass
class Location:
    file: Path
    line: int
    column: Optional[int] = None
    end_line: Optional[int] = None
    snippet: Optional[str] = None


@dataclass
class Vulnerability:
    rule_id: str
    name: str
    severity: Severity
    location: Location
    message: str
    fix: str
    category: str
    cwe: Optional[str] = None
    references: List[str] = field(default_factory=list)
    confidence: str = "HIGH"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "name": self.name,
            "severity": self.severity.value,
            "category": self.category,
            "cwe": self.cwe,
            "confidence": self.confidence,
            "message": self.message,
            "fix": self.fix,
            "references": self.references,
            "location": {
                "file": str(self.location.file),
                "line": self.location.line,
                "column": self.location.column,
                "snippet": self.location.snippet,
            },
        }


@dataclass
class Dependency:
    name: str
    version: str
    ecosystem: str
    source_file: str


@dataclass
class DependencyVulnerability:
    dependency: Dependency
    vuln_id: str
    severity: str
    summary: str
    details: str
    fixed_version: Optional[str] = None
    aliases: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "vuln_id": self.vuln_id,
            "severity": self.severity,
            "summary": self.summary,
            "details": self.details,
            "fixed_version": self.fixed_version,
            "aliases": self.aliases,
            "package": self.dependency.name,
            "version": self.dependency.version,
            "ecosystem": self.dependency.ecosystem,
            "source_file": self.dependency.source_file,
        }


@dataclass
class ParsedFile:
    path: Path
    language: str
    content: str
    lines: List[str]
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ScanResult:
    target: Path
    started_at: datetime = field(default_factory=datetime.now)
    finished_at: Optional[datetime] = None
    vulnerabilities: List[Vulnerability] = field(default_factory=list)
    dependency_vulns: List[DependencyVulnerability] = field(default_factory=list)
    scanned_files: int = 0
    errors: List[str] = field(default_factory=list)

    @property
    def duration(self) -> float:
        if self.finished_at:
            return (self.finished_at - self.started_at).total_seconds()
        return 0.0

    @property
    def total_issues(self) -> int:
        return len(self.vulnerabilities) + len(self.dependency_vulns)

    def by_severity(self) -> Dict[str, List[Vulnerability]]:
        result: Dict[str, List[Vulnerability]] = {s.value: [] for s in Severity}
        for v in self.vulnerabilities:
            result[v.severity.value].append(v)
        return result

    def summary(self) -> Dict[str, int]:
        counts: Dict[str, int] = {s.value: 0 for s in Severity}
        for v in self.vulnerabilities:
            counts[v.severity.value] += 1
        return counts
