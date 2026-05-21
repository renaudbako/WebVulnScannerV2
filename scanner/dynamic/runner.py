"""Dynamic analysis runner.

Ties together the spider, probes, and browser into a single entry-point.

Usage
-----
    from scanner.dynamic.runner import DynamicScanner

    scanner = DynamicScanner(
        target_url = "http://localhost:8000",
        use_browser = True,
        auth = {"login_url": "/login", "username": "admin", "password": "secret"},
    )
    result = scanner.run()
    for finding in result.findings:
        print(finding.severity, finding.name, finding.url)
"""
from __future__ import annotations

import logging
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Set, Type

import requests

from scanner.dynamic.browser import Browser, DynamicFinding, PageInfo, SELENIUM_AVAILABLE
from scanner.dynamic.probes import ALL_PROBES, BaseProbe
from scanner.dynamic.spider import Spider

logger = logging.getLogger(__name__)


# ── Result container ──────────────────────────────────────────────────────────

@dataclass
class DynamicScanResult:
    target_url:   str
    started_at:   datetime = field(default_factory=datetime.now)
    finished_at:  Optional[datetime] = None
    findings:     List[DynamicFinding] = field(default_factory=list)
    pages_tested: int = 0
    errors:       List[str] = field(default_factory=list)

    @property
    def duration(self) -> float:
        if self.finished_at:
            return (self.finished_at - self.started_at).total_seconds()
        return 0.0

    def summary(self) -> Dict[str, int]:
        counts: Dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts

    def to_dict(self) -> dict:
        return {
            "target_url":   self.target_url,
            "started_at":   self.started_at.isoformat(),
            "finished_at":  self.finished_at.isoformat() if self.finished_at else None,
            "duration_seconds": round(self.duration, 2),
            "pages_tested": self.pages_tested,
            "summary":      self.summary(),
            "findings":     [f.to_dict() for f in self.findings],
            "errors":       self.errors,
        }


# ── Scanner ───────────────────────────────────────────────────────────────────

class DynamicScanner:
    """
    Runs active security probes against a live web application.

    Parameters
    ----------
    target_url   : Base URL of the application (e.g. 'http://localhost:8000')
    use_browser  : Enable Selenium for JS-rendered pages and DOM XSS detection
    browser_name : 'chrome' (default) or 'firefox'
    headless     : Run browser in headless mode (default True)
    max_pages    : Maximum number of pages to spider
    max_depth    : Maximum crawl depth from the base URL
    timeout      : HTTP request timeout in seconds
    workers      : Number of parallel probe workers
    probes       : List of probe classes to run (default: all)
    auth         : Authentication config dict:
                   { login_url, username_field, password_field, username, password }
                   OR { username, password }  for HTTP Basic Auth
    cookies      : Dict of cookies to include in every request
    headers      : Dict of extra HTTP headers
    screenshot_dir : Directory to save XSS proof screenshots (requires browser)
    """

    def __init__(
        self,
        target_url:     str,
        *,
        use_browser:    bool = False,
        browser_name:   str  = "chrome",
        headless:       bool = True,
        max_pages:      int  = 50,
        max_depth:      int  = 3,
        timeout:        int  = 10,
        workers:        int  = 4,
        probes:         Optional[List[Type[BaseProbe]]] = None,
        auth:           Optional[Dict[str, str]] = None,
        cookies:        Optional[Dict[str, str]] = None,
        headers:        Optional[Dict[str, str]] = None,
        screenshot_dir: Optional[Path] = None,
    ) -> None:
        self._url         = target_url.rstrip("/")
        self._use_browser = use_browser and SELENIUM_AVAILABLE
        self._browser_name = browser_name
        self._headless    = headless
        self._max_pages   = max_pages
        self._max_depth   = max_depth
        self._timeout     = timeout
        self._workers     = workers
        self._probe_classes = probes or ALL_PROBES
        self._auth        = auth
        self._cookies     = cookies or {}
        self._headers     = headers or {}
        self._screenshot_dir = screenshot_dir

        if use_browser and not SELENIUM_AVAILABLE:
            logger.warning(
                "selenium not installed — browser probes disabled. "
                "Run: pip install selenium"
            )

    # ── public API ────────────────────────────────────────────────────────────

    def run(self) -> DynamicScanResult:
        result = DynamicScanResult(target_url=self._url)
        browser: Optional[Browser] = None

        try:
            # Set up browser if requested
            if self._use_browser:
                try:
                    browser = Browser(
                        driver_name=self._browser_name,
                        headless=self._headless,
                        timeout=self._timeout,
                        screenshot_dir=self._screenshot_dir,
                    )
                    logger.info("Browser (%s) initialised", self._browser_name)
                except RuntimeError as exc:
                    logger.warning("Browser init failed — falling back to requests: %s", exc)
                    result.errors.append(f"Browser unavailable: {exc}")

            # Build a shared requests session
            session = self._build_session()

            # Spider the application
            logger.info("Spidering %s (max %d pages, depth %d) …",
                        self._url, self._max_pages, self._max_depth)
            spider = Spider(
                base_url=self._url,
                max_pages=self._max_pages,
                max_depth=self._max_depth,
                timeout=self._timeout,
                auth=self._auth,
                cookies=self._cookies,
                headers=self._headers,
                browser=browser,
            )
            pages = spider.crawl()
            result.pages_tested = len(pages)
            logger.info("Spider found %d pages", len(pages))

            if not pages:
                result.errors.append(
                    f"Spider found 0 pages at {self._url} — "
                    "check that the target is running and reachable"
                )

            # Instantiate probes
            probe_instances = [cls() for cls in self._probe_classes]

            # Run probes in parallel across pages
            findings = self._run_probes(pages, probe_instances, session, browser, result)

            # Deduplicate: same probe + url + parameter + payload → keep one
            seen: Set[tuple] = set()
            for f in findings:
                key = (f.probe, f.url, f.parameter, f.payload[:50])
                if key not in seen:
                    seen.add(key)
                    result.findings.append(f)

        except Exception as exc:
            msg = f"Dynamic scan error: {exc}"
            logger.error(msg, exc_info=True)
            result.errors.append(msg)

        finally:
            if browser:
                browser.close()

        result.finished_at = datetime.now()
        logger.info(
            "Dynamic scan complete — %d pages, %d findings, %.1fs",
            result.pages_tested, len(result.findings), result.duration,
        )
        return result

    # ── internals ─────────────────────────────────────────────────────────────

    def _build_session(self) -> requests.Session:
        s = requests.Session()
        s.headers.update({
            "User-Agent": "WebVulnScanner/1.0 (security-research)",
            **self._headers,
        })
        s.cookies.update(self._cookies)
        if self._auth and not self._auth.get("login_url"):
            s.auth = (self._auth.get("username", ""), self._auth.get("password", ""))
        return s

    def _run_probes(
        self,
        pages:          List[PageInfo],
        probes:         List[BaseProbe],
        session:        requests.Session,
        browser:        Optional[Browser],
        result:         DynamicScanResult,
    ) -> List[DynamicFinding]:
        """Run every probe against every page, parallelised per probe×page."""
        all_findings: List[DynamicFinding] = []

        # Header / cookie / CORS probes only need to run once per unique URL
        # XSS / SQLi probes run per form
        tasks = [(probe, page) for probe in probes for page in pages]

        logger.info("Running %d probe×page tasks with %d workers …",
                    len(tasks), self._workers)

        # Browser probes must run sequentially (one browser, single-threaded)
        # Requests-only probes can run in parallel
        browser_probe_names = {"xss"}  # probes that use the browser

        sequential_tasks = [(p, pg) for p, pg in tasks if p.name in browser_probe_names and browser]
        parallel_tasks   = [(p, pg) for p, pg in tasks if not (p.name in browser_probe_names and browser)]

        # Parallel (requests-based)
        with ThreadPoolExecutor(max_workers=self._workers) as executor:
            futures = {
                executor.submit(self._safe_probe, probe, page, session, None): (probe, page)
                for probe, page in parallel_tasks
            }
            for future in as_completed(futures):
                probe, page = futures[future]
                try:
                    all_findings.extend(future.result())
                except Exception as exc:
                    msg = f"Probe {probe.name} error on {page.url}: {exc}"
                    logger.debug(msg)
                    result.errors.append(msg)

        # Sequential (browser)
        for probe, page in sequential_tasks:
            try:
                all_findings.extend(self._safe_probe(probe, page, session, browser))
            except Exception as exc:
                msg = f"Browser probe {probe.name} error on {page.url}: {exc}"
                logger.debug(msg)
                result.errors.append(msg)

        return all_findings

    @staticmethod
    def _safe_probe(
        probe:   BaseProbe,
        page:    PageInfo,
        session: requests.Session,
        browser: Optional[Browser],
    ) -> List[DynamicFinding]:
        try:
            return probe.run(page, session, browser)
        except Exception as exc:
            logger.debug("Probe %s raised on %s: %s", probe.name, page.url, exc)
            return []
