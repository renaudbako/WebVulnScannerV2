"""SARIF 2.1.0 reporter — compatible with GitHub Code Scanning / Advanced Security.

Upload the generated .sarif file as a GitHub Actions artifact or via the
``github/codeql-action/upload-sarif`` action to see results in the
Security tab of your repository.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from scanner.models import ScanResult, Severity, Vulnerability

_LEVEL_MAP: Dict[str, str] = {
    "CRITICAL": "error",
    "HIGH":     "error",
    "MEDIUM":   "warning",
    "LOW":      "note",
    "INFO":     "none",
}

_TOOL_URI = "https://github.com/your-org/webvulnscanner"


def _rule_entry(v: Vulnerability) -> Dict[str, Any]:
    return {
        "id": v.rule_id,
        "name": v.name,
        "shortDescription": {"text": v.name},
        "fullDescription": {"text": v.message},
        "helpUri": v.references[0] if v.references else _TOOL_URI,
        "help": {"text": v.fix, "markdown": f"**Fix:** {v.fix}"},
        "properties": {
            "tags": [v.category, v.severity.value.lower()],
            "precision": v.confidence.lower(),
            "security-severity": _cvss_score(v.severity),
        },
        "defaultConfiguration": {
            "level": _LEVEL_MAP.get(v.severity.value, "warning")
        },
    }


def _cvss_score(severity: Severity) -> str:
    """Approximate CVSS numeric score string for SARIF security-severity."""
    return {"CRITICAL": "9.8", "HIGH": "8.0", "MEDIUM": "5.5",
            "LOW": "2.0", "INFO": "0.0"}[severity.value]


def _result_entry(v: Vulnerability, rule_index: int) -> Dict[str, Any]:
    uri = v.location.file.as_posix()
    return {
        "ruleId": v.rule_id,
        "ruleIndex": rule_index,
        "level": _LEVEL_MAP.get(v.severity.value, "warning"),
        "message": {"text": v.message},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": uri, "uriBaseId": "%SRCROOT%"},
                    "region": {
                        "startLine": v.location.line,
                        "startColumn": v.location.column or 1,
                    },
                }
            }
        ],
        "properties": {"confidence": v.confidence},
    }


class SARIFReporter:
    """Emit a SARIF 2.1.0 document from a ScanResult."""

    def write(self, result: ScanResult, output_path: Optional[Path] = None) -> str:
        # Deduplicate rules
        seen_rules: Dict[str, int] = {}
        rules: List[Dict[str, Any]] = []
        sarif_results: List[Dict[str, Any]] = []

        for v in result.vulnerabilities:
            if v.rule_id not in seen_rules:
                seen_rules[v.rule_id] = len(rules)
                rules.append(_rule_entry(v))
            sarif_results.append(_result_entry(v, seen_rules[v.rule_id]))

        doc: Dict[str, Any] = {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "WebVulnScanner",
                            "version": "1.0.0",
                            "informationUri": _TOOL_URI,
                            "rules": rules,
                        }
                    },
                    "results": sarif_results,
                    "invocations": [
                        {
                            "executionSuccessful": len(result.errors) == 0,
                            "toolExecutionNotifications": [
                                {
                                    "message": {"text": err},
                                    "level": "error",
                                }
                                for err in result.errors
                            ],
                        }
                    ],
                    "properties": {
                        "scannedFiles": result.scanned_files,
                        "durationSeconds": round(result.duration, 3),
                    },
                }
            ],
        }

        text = json.dumps(doc, indent=2)
        if output_path:
            output_path.parent.mkdir(parents=True, exist_ok=True)
            output_path.write_text(text, encoding="utf-8")
        return text
