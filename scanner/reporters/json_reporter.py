"""JSON reporter — machine-readable output for CI pipelines and tooling."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

from scanner.models import ScanResult


class JSONReporter:
    def write(
        self,
        result:         ScanResult,
        output_path:    Optional[Path] = None,
        dynamic_result: Optional[object] = None,
    ) -> str:
        payload = {
            "meta": {
                "scanner":         "WebVulnScanner",
                "version":         "1.1.0",
                "target":          str(result.target),
                "started_at":      result.started_at.isoformat(),
                "finished_at":     result.finished_at.isoformat() if result.finished_at else None,
                "duration_seconds": round(result.duration, 3),
                "scanned_files":   result.scanned_files,
            },
            "summary": {
                **result.summary(),
                "dependency_vulnerabilities": len(result.dependency_vulns),
                "total_issues": result.total_issues,
            },
            "vulnerabilities":        [v.to_dict() for v in result.vulnerabilities],
            "dependency_vulnerabilities": [d.to_dict() for d in result.dependency_vulns],
            "errors": result.errors,
        }

        if dynamic_result is not None:
            payload["dynamic"] = dynamic_result.to_dict()

        text = json.dumps(payload, indent=2, default=str)
        if output_path:
            output_path.parent.mkdir(parents=True, exist_ok=True)
            output_path.write_text(text, encoding="utf-8")
        return text
