"""BFS web spider — maps a web application's pages, forms, and parameters.

The spider crawls the target, staying within the same origin, and returns
a list of PageInfo objects that the probes then test against.
"""
from __future__ import annotations

import logging
import re
import time
from collections import deque
from typing import Dict, List, Optional, Set
from urllib.parse import urljoin, urlparse, parse_qs

import requests
from requests import Session

from scanner.dynamic.browser import Browser, PageInfo, SELENIUM_AVAILABLE

logger = logging.getLogger(__name__)

_DEFAULT_TIMEOUT   = 10
_DEFAULT_MAX_PAGES = 50
_DEFAULT_MAX_DEPTH = 3

# Tags/attributes that contain links
_HREF_RE    = re.compile(r'href=["\']([^"\'#?][^"\']*)["\']', re.IGNORECASE)
_ACTION_RE  = re.compile(r'<form[^>]+action=["\']([^"\']*)["\']', re.IGNORECASE)
_INPUT_RE   = re.compile(
    r'<input[^>]+name=["\']([^"\']+)["\']',
    re.IGNORECASE,
)
_TEXTAREA_RE = re.compile(r'<textarea[^>]+name=["\']([^"\']+)["\']', re.IGNORECASE)
_SELECT_RE   = re.compile(r'<select[^>]+name=["\']([^"\']+)["\']',   re.IGNORECASE)
_METHOD_RE   = re.compile(r'<form[^>]+method=["\'](\w+)["\']',       re.IGNORECASE)
_INPUT_TYPE_RE = re.compile(r'<input[^>]+type=["\']([^"\']+)["\']',  re.IGNORECASE)


class Spider:
    """BFS crawler scoped to a single origin."""

    def __init__(
        self,
        base_url:  str,
        max_pages: int = _DEFAULT_MAX_PAGES,
        max_depth: int = _DEFAULT_MAX_DEPTH,
        timeout:   int = _DEFAULT_TIMEOUT,
        auth:      Optional[Dict[str, str]] = None,
        cookies:   Optional[Dict[str, str]] = None,
        headers:   Optional[Dict[str, str]] = None,
        browser:   Optional[Browser] = None,
    ) -> None:
        parsed         = urlparse(base_url)
        self._origin   = f"{parsed.scheme}://{parsed.netloc}"
        self._base_url = base_url
        self._max_pages = max_pages
        self._max_depth = max_depth
        self._timeout   = timeout
        self._browser   = browser
        self._session   = self._build_session(auth, cookies, headers)

    def _build_session(
        self,
        auth:    Optional[Dict[str, str]],
        cookies: Optional[Dict[str, str]],
        headers: Optional[Dict[str, str]],
    ) -> Session:
        s = requests.Session()
        s.headers.update({
            "User-Agent": "WebVulnScanner/1.0 (security-research)",
            **(headers or {}),
        })
        if cookies:
            s.cookies.update(cookies)
        if auth:
            # Try form-based login first, fall back to HTTP basic auth
            login_url = auth.get("login_url")
            if login_url:
                s.post(
                    login_url,
                    data={
                        auth.get("username_field", "username"): auth.get("username", ""),
                        auth.get("password_field", "password"): auth.get("password", ""),
                    },
                    timeout=self._timeout,
                )
            else:
                s.auth = (auth.get("username", ""), auth.get("password", ""))
        return s

    # ── public API ────────────────────────────────────────────────────────────

    def crawl(self) -> List[PageInfo]:
        """Return a list of discovered PageInfo objects."""
        visited: Set[str]    = set()
        queue:   deque       = deque([(self._base_url, 0)])
        pages:   List[PageInfo] = []

        while queue and len(pages) < self._max_pages:
            url, depth = queue.popleft()
            url = url.rstrip("/")
            if url in visited:
                continue
            visited.add(url)

            if not self._same_origin(url):
                continue

            page = self._fetch_page(url)
            if page is None:
                continue

            pages.append(page)
            logger.debug("Spider: %s  (%d forms, %d params)",
                         url, len(page.forms), len(page.params))

            if depth < self._max_depth:
                for link in self._extract_links(page):
                    if link not in visited:
                        queue.append((link, depth + 1))

        logger.info("Spider finished: %d pages crawled", len(pages))
        return pages

    # ── internal ──────────────────────────────────────────────────────────────

    def _same_origin(self, url: str) -> bool:
        p = urlparse(url)
        return f"{p.scheme}://{p.netloc}" == self._origin

    def _fetch_page(self, url: str) -> Optional[PageInfo]:
        try:
            # Use Selenium if available (renders JS, discovers more forms)
            if self._browser:
                return self._fetch_with_browser(url)
            return self._fetch_with_requests(url)
        except Exception as exc:
            logger.debug("Spider fetch error %s: %s", url, exc)
            return None

    def _fetch_with_requests(self, url: str) -> Optional[PageInfo]:
        resp = self._session.get(url, timeout=self._timeout, allow_redirects=True)
        if resp.status_code >= 400:
            return None
        html = resp.text
        return PageInfo(
            url=resp.url,
            status=resp.status_code,
            title=self._extract_title(html),
            forms=self._extract_forms(html, resp.url),
            params=self._extract_url_params(url),
        )

    def _fetch_with_browser(self, url: str) -> Optional[PageInfo]:
        if not self._browser.get(url):
            return None
        html = self._browser.page_source()
        forms = self._browser.find_forms()
        return PageInfo(
            url=self._browser.current_url(),
            title=self._browser.title(),
            forms=forms,
            params=self._extract_url_params(url),
        )

    def _extract_links(self, page: PageInfo) -> List[str]:
        """Re-fetch page source to extract links (requests mode)."""
        links = []
        try:
            resp = self._session.get(page.url, timeout=self._timeout)
            html = resp.text
            for href in _HREF_RE.findall(html):
                abs_url = urljoin(page.url, href).split("#")[0].split("?")[0]
                if self._same_origin(abs_url):
                    links.append(abs_url)
            # Also pull form actions
            for action in _ACTION_RE.findall(html):
                abs_url = urljoin(page.url, action)
                if self._same_origin(abs_url):
                    links.append(abs_url)
        except Exception:
            pass
        return links

    def _extract_forms(self, html: str, base_url: str) -> List[Dict]:
        """Parse HTML form metadata from raw HTML."""
        forms = []
        # Split on <form to process each form block
        form_blocks = re.split(r"<form\b", html, flags=re.IGNORECASE)[1:]
        for block in form_blocks:
            end = block.find("</form>")
            form_html = "<form" + (block[:end] if end != -1 else block)

            action_m = re.search(r'action=["\']([^"\']*)["\']', form_html, re.IGNORECASE)
            action = urljoin(base_url, action_m.group(1)) if action_m else base_url
            method_m = re.search(r'method=["\'](\w+)["\']', form_html, re.IGNORECASE)
            method = method_m.group(1).upper() if method_m else "GET"

            inputs = []
            for name in _INPUT_RE.findall(form_html):
                inp_type_m = re.search(
                    rf'<input[^>]+name=["\'{name}["\'][^>]*type=["\']([^"\']+)["\']',
                    form_html, re.IGNORECASE,
                )
                inp_type = inp_type_m.group(1) if inp_type_m else "text"
                if inp_type not in ("submit", "button", "image", "reset"):
                    inputs.append({"name": name, "type": inp_type, "value": ""})

            for name in _TEXTAREA_RE.findall(form_html):
                inputs.append({"name": name, "type": "textarea", "value": ""})
            for name in _SELECT_RE.findall(form_html):
                inputs.append({"name": name, "type": "select", "value": ""})

            if inputs:
                forms.append({"action": action, "method": method, "inputs": inputs})
        return forms

    @staticmethod
    def _extract_url_params(url: str) -> List[str]:
        parsed = urlparse(url)
        return list(parse_qs(parsed.query).keys())

    @staticmethod
    def _extract_title(html: str) -> str:
        m = re.search(r"<title[^>]*>([^<]+)</title>", html, re.IGNORECASE)
        return m.group(1).strip() if m else ""
