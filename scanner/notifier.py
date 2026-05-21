"""Webhook notification support.

Supported targets:
  • Slack  — ``slack://T.../B.../xxx``  or a full ``https://hooks.slack.com/…`` URL
  • Generic — any HTTPS URL receives a JSON POST body
"""
from __future__ import annotations

import json
import logging
from typing import Any, Dict, Optional
from urllib.parse import urlparse

import requests

from scanner.models import ScanResult

logger = logging.getLogger(__name__)

_TIMEOUT = 10


def _slack_url(raw: str) -> str:
    """Normalise a slack:// URI to a full hooks URL."""
    if raw.startswith("https://"):
        return raw
    # slack://hooks.slack.com/services/T.../B.../xxx
    return raw.replace("slack://", "https://", 1)


def _emoji(delta: int) -> str:
    if delta < 0:
        return "✅"
    if delta > 0:
        return "🔴"
    return "➡️"


class WebhookNotifier:
    """Send scan result summaries to a Slack or HTTP webhook."""

    def __init__(self, url: str) -> None:
        parsed = urlparse(url if url.startswith("http") else _slack_url(url))
        self._url = parsed.geturl() if parsed.scheme.startswith("http") else _slack_url(url)
        self._is_slack = "hooks.slack.com" in self._url

    def notify(
        self,
        result: ScanResult,
        comparison: Optional[Dict[str, Any]] = None,
    ) -> bool:
        """POST the notification.  Returns True on success."""
        payload = (
            self._slack_payload(result, comparison)
            if self._is_slack
            else self._generic_payload(result, comparison)
        )
        try:
            resp = requests.post(self._url, json=payload, timeout=_TIMEOUT)
            resp.raise_for_status()
            logger.info("Webhook notification sent → %s", self._url)
            return True
        except requests.RequestException as exc:
            logger.warning("Webhook failed: %s", exc)
            return False

    # ── payload builders ──────────────────────────────────────────────────────

    def _slack_payload(
        self,
        result: ScanResult,
        comparison: Optional[Dict[str, Any]],
    ) -> Dict[str, Any]:
        s = result.summary()
        total = result.total_issues
        status = "🟢 Clean" if total == 0 else f"🔴 {total} issue{'s' if total != 1 else ''}"
        trend_line = ""
        if comparison:
            delta = comparison["delta_total"]
            trend_line = (
                f"\n*Trend:* {_emoji(delta)} "
                f"{'▲' if delta > 0 else '▼' if delta < 0 else '='} "
                f"{abs(delta)} vs previous scan"
            )

        blocks = [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": f"🛡 WebVulnScanner — {status}",
                },
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": (
                        f"*Target:* `{result.target}`\n"
                        f"*Files scanned:* {result.scanned_files}  "
                        f"*Duration:* {result.duration:.1f}s"
                        f"{trend_line}"
                    ),
                },
            },
            {
                "type": "section",
                "fields": [
                    {"type": "mrkdwn", "text": f"🔴 *Critical:* {s.get('CRITICAL', 0)}"},
                    {"type": "mrkdwn", "text": f"🟠 *High:* {s.get('HIGH', 0)}"},
                    {"type": "mrkdwn", "text": f"🟡 *Medium:* {s.get('MEDIUM', 0)}"},
                    {"type": "mrkdwn", "text": f"🟢 *Low:* {s.get('LOW', 0)}"},
                    {"type": "mrkdwn", "text": f"📦 *Dep vulns:* {len(result.dependency_vulns)}"},
                    {"type": "mrkdwn", "text": f"ℹ️  *Info:* {s.get('INFO', 0)}"},
                ],
            },
        ]
        return {"blocks": blocks}

    def _generic_payload(
        self,
        result: ScanResult,
        comparison: Optional[Dict[str, Any]],
    ) -> Dict[str, Any]:
        return {
            "scanner": "WebVulnScanner",
            "target": str(result.target),
            "scanned_at": result.started_at.isoformat(),
            "duration_seconds": round(result.duration, 2),
            "scanned_files": result.scanned_files,
            "summary": result.summary(),
            "dep_vulns": len(result.dependency_vulns),
            "total_issues": result.total_issues,
            "comparison": comparison,
        }
