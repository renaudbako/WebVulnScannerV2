"""Security probes for dynamic analysis.

Each probe targets a specific vulnerability class.  Probes that only need
HTTP (headers, CORS, cookies) use ``requests`` and don't require a browser.
Probes that test rendered output (XSS, DOM injection) use the Browser when
available and fall back to response-text checks when it is not.
"""
from __future__ import annotations

import logging
import re
import time
from abc import ABC, abstractmethod
from typing import Dict, List, Optional
from urllib.parse import urlencode, urljoin, urlparse, urlunparse, parse_qs

import requests

from scanner.dynamic.browser import Browser, DynamicFinding, PageInfo

logger = logging.getLogger(__name__)

# ── XSS probe payloads ────────────────────────────────────────────────────────

_XSS_PAYLOADS = [
    # Sets a JS global so we can detect execution without an alert()
    '<img src=x onerror="window.__XSS__=1">',
    '<svg/onload="window.__XSS__=1">',
    '"><script>window.__XSS__=1</script>',
    "';window.__XSS__=1//",
    # Classic alert-based (detectable via page source)
    "<script>alert('XVS')</script>",
    '"><img src=x onerror=alert(1)>',
]

_XSS_EVIDENCE_RE = re.compile(
    r"(<script>window\.__XSS__|onerror=['\"]?window\.__XSS__|alert\('XVS'\))",
    re.IGNORECASE,
)

# ── SQL injection payloads / error patterns ───────────────────────────────────

_SQLI_PAYLOADS = ["'", "''", "' OR '1'='1", "1' AND SLEEP(0)--", "1; SELECT 1--"]

_SQLI_ERROR_RE = re.compile(
    r"(sql syntax|mysql_fetch|ORA-\d{5}|pg_query|sqlite_|"
    r"unclosed quotation|quoted string not properly terminated|"
    r"microsoft OLE DB|ODBC SQL Server|syntax error.*SQL|"
    r"Division by zero|You have an error in your SQL)",
    re.IGNORECASE,
)

# ── Command injection ──────────────────────────────────────────────────────────

_CMDI_PAYLOADS = ["; echo CMDI_TEST_STRING", "| echo CMDI_TEST_STRING", "&& echo CMDI_TEST_STRING"]
_CMDI_MARKER   = "CMDI_TEST_STRING"

# ── Path traversal ────────────────────────────────────────────────────────────

_TRAVERSAL_PAYLOADS = [
    "../../../etc/passwd", "..\\..\\..\\windows\\win.ini",
    "%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd",
]
_TRAVERSAL_EVIDENCE_RE = re.compile(r"root:.*:/bin/|for 16-bit app support", re.IGNORECASE)

# ── Open redirect ─────────────────────────────────────────────────────────────

_REDIRECT_PARAMS = {"next", "redirect", "return", "url", "goto", "dest", "target",
                    "redirect_uri", "continue", "returnUrl", "back"}
_REDIRECT_PAYLOAD = "https://evil-scanner-test.example.com"

# ── Security headers ──────────────────────────────────────────────────────────

_REQUIRED_HEADERS = {
    "Content-Security-Policy":   ("HIGH",   "CWE-693",
        "Add Content-Security-Policy header: Content-Security-Policy: default-src 'self'"),
    "X-Content-Type-Options":    ("LOW",    "CWE-693",
        "Add: X-Content-Type-Options: nosniff"),
    "X-Frame-Options":           ("MEDIUM", "CWE-1021",
        "Add: X-Frame-Options: DENY  (or use CSP frame-ancestors)"),
    "Strict-Transport-Security": ("MEDIUM", "CWE-319",
        "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains"),
    "Referrer-Policy":           ("LOW",    "CWE-116",
        "Add: Referrer-Policy: strict-origin-when-cross-origin"),
}

_INSECURE_HEADER_VALUES = {
    "X-Frame-Options":  (re.compile(r"ALLOWALL", re.I), "HIGH", "X-Frame-Options: ALLOWALL defeats clickjacking protection"),
    "Access-Control-Allow-Origin": (re.compile(r"^\*$"), "HIGH",
        "CORS wildcard (*) allows any origin to make credentialed requests"),
}

# ── Cookie flags ──────────────────────────────────────────────────────────────

# (flag, severity, message)
_COOKIE_CHECKS = [
    ("httponly", "MEDIUM", "Cookie missing HttpOnly flag — accessible via JavaScript (XSS exfiltration risk)"),
    ("secure",   "MEDIUM", "Cookie missing Secure flag — transmitted over unencrypted HTTP"),
    ("samesite", "LOW",    "Cookie missing SameSite attribute — may be sent in cross-site requests (CSRF risk)"),
]


# ── Base probe ────────────────────────────────────────────────────────────────

class BaseProbe(ABC):
    name: str
    _timeout = 10

    @abstractmethod
    def run(
        self,
        page:    PageInfo,
        session: requests.Session,
        browser: Optional[Browser] = None,
    ) -> List[DynamicFinding]:
        ...

    def _finding(self, **kwargs) -> DynamicFinding:
        return DynamicFinding(**kwargs)


# ── Reflected XSS probe ───────────────────────────────────────────────────────

class XSSProbe(BaseProbe):
    """Test form fields and URL parameters for reflected and DOM-based XSS."""
    name = "xss"

    def run(self, page, session, browser=None):
        findings = []
        findings.extend(self._test_forms(page, session, browser))
        findings.extend(self._test_url_params(page, session, browser))
        return findings

    def _test_forms(self, page, session, browser):
        findings = []
        for form in page.forms:
            for inp in form["inputs"]:
                if inp["type"] in ("file", "hidden"):
                    continue
                for payload in _XSS_PAYLOADS[:3]:
                    finding = self._inject_form(page.url, form, inp["name"], payload, session, browser)
                    if finding:
                        findings.append(finding)
                        break   # one payload is enough per field
        return findings

    def _inject_form(self, origin_url, form, field_name, payload, session, browser):
        data = {inp["name"]: (payload if inp["name"] == field_name else "test")
                for inp in form["inputs"]}

        # Browser path — detects DOM XSS and JS execution
        if browser:
            forms_on_page = browser.find_forms()
            for bform in forms_on_page:
                if browser.fill_and_submit(bform, field_name, payload):
                    time.sleep(0.5)
                    # Check JS sentinel
                    if browser.check_js_variable("__XSS__"):
                        shot = browser.screenshot(f"xss_{field_name}")
                        browser.execute_js("delete window.__XSS__")
                        return self._finding(
                            probe="xss", url=form["action"], parameter=field_name,
                            payload=payload,
                            evidence="JS sentinel window.__XSS__=1 was set after form submission",
                            severity="HIGH", cwe="CWE-79",
                            name="Reflected / DOM XSS",
                            message=f"XSS payload executed in field '{field_name}' on {origin_url}",
                            fix="Encode output with htmlspecialchars() / html.escape() / textContent assignment",
                            request_info=f"POST {form['action']} field={field_name}",
                            screenshot_path=shot,
                        )
                    # Check alert
                    alert = browser.check_alert()
                    if alert is not None:
                        return self._finding(
                            probe="xss", url=form["action"], parameter=field_name,
                            payload=payload,
                            evidence=f"JavaScript alert triggered: '{alert}'",
                            severity="HIGH", cwe="CWE-79",
                            name="Reflected XSS — Alert Triggered",
                            message=f"XSS payload triggered alert() in field '{field_name}'",
                            fix="Encode all user-supplied output before rendering in HTML",
                            request_info=f"POST {form['action']} field={field_name}",
                        )
                    # Check page source for unescaped payload
                    if _XSS_EVIDENCE_RE.search(browser.page_source()):
                        return self._finding(
                            probe="xss", url=form["action"], parameter=field_name,
                            payload=payload,
                            evidence="XSS payload found unescaped in rendered page source",
                            severity="MEDIUM", cwe="CWE-79",
                            name="Reflected XSS — Unescaped Output",
                            message=f"Payload reflected unescaped in '{field_name}' response",
                            fix="HTML-encode all user output before inserting into the DOM",
                            request_info=f"POST {form['action']} field={field_name}",
                        )

        # Requests fallback — check response text
        try:
            method = form["method"]
            if method == "POST":
                resp = session.post(form["action"], data=data, timeout=self._timeout)
            else:
                resp = session.get(form["action"], params=data, timeout=self._timeout)
            if _XSS_EVIDENCE_RE.search(resp.text):
                return self._finding(
                    probe="xss", url=form["action"], parameter=field_name,
                    payload=payload,
                    evidence="XSS payload reflected unescaped in HTTP response body",
                    severity="MEDIUM", cwe="CWE-79",
                    name="Reflected XSS",
                    message=f"Payload reflected unescaped in response for field '{field_name}'",
                    fix="HTML-encode all user-supplied values before rendering",
                    request_info=f"{method} {form['action']} field={field_name}",
                )
        except requests.RequestException:
            pass
        return None

    def _test_url_params(self, page, session, browser):
        findings = []
        for param in page.params:
            for payload in _XSS_PAYLOADS[:2]:
                parsed = urlparse(page.url)
                params = parse_qs(parsed.query)
                params[param] = [payload]
                new_query = urlencode({k: v[0] for k, v in params.items()})
                test_url = urlunparse(parsed._replace(query=new_query))
                try:
                    resp = session.get(test_url, timeout=self._timeout)
                    if _XSS_EVIDENCE_RE.search(resp.text):
                        findings.append(self._finding(
                            probe="xss", url=test_url, parameter=param,
                            payload=payload,
                            evidence="Payload reflected unescaped in URL parameter response",
                            severity="MEDIUM", cwe="CWE-79",
                            name="Reflected XSS via URL Parameter",
                            message=f"URL parameter '{param}' reflected without encoding",
                            fix="Encode user-supplied URL parameters before output",
                            request_info=f"GET {test_url}",
                        ))
                        break
                except requests.RequestException:
                    pass
        return findings


# ── SQL Injection probe ───────────────────────────────────────────────────────

class SQLInjectionProbe(BaseProbe):
    name = "sql_injection"

    def run(self, page, session, browser=None):
        findings = []
        for form in page.forms:
            for inp in form["inputs"]:
                if inp["type"] in ("file", "hidden", "password"):
                    continue
                for payload in _SQLI_PAYLOADS:
                    data = {i["name"]: (payload if i["name"] == inp["name"] else "1")
                            for i in form["inputs"]}
                    try:
                        method = form["method"]
                        resp = (session.post(form["action"], data=data, timeout=self._timeout)
                                if method == "POST"
                                else session.get(form["action"], params=data, timeout=self._timeout))
                        if _SQLI_ERROR_RE.search(resp.text):
                            findings.append(self._finding(
                                probe="sql_injection", url=form["action"],
                                parameter=inp["name"], payload=payload,
                                evidence=_SQLI_ERROR_RE.search(resp.text).group(0),
                                severity="CRITICAL", cwe="CWE-89",
                                name="SQL Injection — Error-Based",
                                message=f"SQL error triggered by payload in field '{inp['name']}'",
                                fix="Use parameterized queries / prepared statements exclusively",
                                request_info=f"{method} {form['action']} field={inp['name']}",
                            ))
                            break
                    except requests.RequestException:
                        pass
        return findings


# ── CSRF probe ────────────────────────────────────────────────────────────────

class CSRFProbe(BaseProbe):
    """Check POST forms for CSRF tokens."""
    name = "csrf"

    _TOKEN_RE = re.compile(
        r'<input[^>]+name=["\'](_token|csrf|_csrf|csrf_token|authenticity_token'
        r'|__RequestVerificationToken|_method)["\']',
        re.IGNORECASE,
    )

    def run(self, page, session, browser=None):
        findings = []
        try:
            resp = session.get(page.url, timeout=self._timeout)
            html = resp.text
        except requests.RequestException:
            return []

        for form in page.forms:
            if form["method"] != "POST":
                continue
            if not self._TOKEN_RE.search(html):
                findings.append(self._finding(
                    probe="csrf", url=form["action"], parameter="(form)",
                    payload="(no payload)", evidence="POST form has no CSRF token field",
                    severity="HIGH", cwe="CWE-352",
                    name="Missing CSRF Token",
                    message=f"POST form at {form['action']} has no detectable CSRF token",
                    fix="Add a CSRF token: server generates, embeds in form, validates on POST",
                    request_info=f"GET {page.url} (form inspection)",
                ))
        return findings


# ── Security headers probe ────────────────────────────────────────────────────

class SecurityHeadersProbe(BaseProbe):
    name = "security_headers"

    def run(self, page, session, browser=None):
        findings = []
        try:
            resp = session.get(page.url, timeout=self._timeout)
        except requests.RequestException:
            return []

        headers = {k.lower(): v for k, v in resp.headers.items()}

        # Missing headers
        for header, (severity, cwe, fix) in _REQUIRED_HEADERS.items():
            if header.lower() not in headers:
                findings.append(self._finding(
                    probe="security_headers", url=page.url,
                    parameter="(response header)", payload="(none)",
                    evidence=f"Header '{header}' is absent from the response",
                    severity=severity, cwe=cwe,
                    name=f"Missing Security Header: {header}",
                    message=f"The response from {page.url} does not include '{header}'",
                    fix=fix,
                    request_info=f"GET {page.url}",
                ))

        # Insecure header values
        for header, (pattern, severity, msg) in _INSECURE_HEADER_VALUES.items():
            value = headers.get(header.lower(), "")
            if value and pattern.search(value):
                findings.append(self._finding(
                    probe="security_headers", url=page.url,
                    parameter=header, payload="(none)",
                    evidence=f"{header}: {value}",
                    severity=severity, cwe="CWE-693",
                    name=f"Insecure Header Value: {header}",
                    message=msg,
                    fix=f"Review the value of the {header} header",
                    request_info=f"GET {page.url}",
                ))

        return findings


# ── Cookie security probe ─────────────────────────────────────────────────────

class CookieProbe(BaseProbe):
    name = "cookies"

    def run(self, page, session, browser=None):
        findings = []
        try:
            resp = session.get(page.url, timeout=self._timeout)
        except requests.RequestException:
            return []

        for cookie in session.cookies:
            cookie_str = str(cookie.__dict__).lower()
            name = cookie.name

            for flag, severity, message in _COOKIE_CHECKS:
                if flag == "httponly" and not cookie.has_nonstandard_attr("httponly"):
                    pass  # requests doesn't expose httponly; check Set-Cookie header
                if flag == "secure" and not cookie.secure:
                    findings.append(self._finding(
                        probe="cookies", url=page.url,
                        parameter=f"Set-Cookie: {name}", payload="(none)",
                        evidence=f"Cookie '{name}' does not have the Secure flag",
                        severity=severity, cwe="CWE-614",
                        name="Insecure Cookie — Missing Secure Flag",
                        message=message,
                        fix=f"Set the Secure flag on cookie '{name}': Set-Cookie: {name}=...; Secure; HttpOnly; SameSite=Strict",
                        request_info=f"GET {page.url}",
                    ))

        # Supplement with raw Set-Cookie header analysis
        for set_cookie in resp.headers.get("Set-Cookie", "").split(","):
            sc = set_cookie.lower()
            if not sc.strip():
                continue
            name_part = sc.split("=")[0].strip()
            if "httponly" not in sc:
                findings.append(self._finding(
                    probe="cookies", url=page.url,
                    parameter=f"Set-Cookie: {name_part}",
                    payload="(none)",
                    evidence=f"Set-Cookie header missing HttpOnly: {set_cookie[:80]}",
                    severity="MEDIUM", cwe="CWE-1004",
                    name="Cookie Missing HttpOnly Flag",
                    message=f"Cookie '{name_part}' is accessible via JavaScript",
                    fix="Add HttpOnly to all session cookies: Set-Cookie: session=...; HttpOnly; Secure; SameSite=Strict",
                    request_info=f"GET {page.url}",
                ))
            if "samesite" not in sc:
                findings.append(self._finding(
                    probe="cookies", url=page.url,
                    parameter=f"Set-Cookie: {name_part}",
                    payload="(none)",
                    evidence=f"Set-Cookie header missing SameSite: {set_cookie[:80]}",
                    severity="LOW", cwe="CWE-352",
                    name="Cookie Missing SameSite Attribute",
                    message=f"Cookie '{name_part}' sent in cross-site requests",
                    fix="Add SameSite=Strict or SameSite=Lax to all cookies",
                    request_info=f"GET {page.url}",
                ))
        return findings


# ── CORS probe ────────────────────────────────────────────────────────────────

class CORSProbe(BaseProbe):
    name = "cors"

    _EVIL_ORIGIN = "https://evil.example.com"

    def run(self, page, session, browser=None):
        findings = []
        try:
            resp = session.get(
                page.url,
                headers={"Origin": self._EVIL_ORIGIN},
                timeout=self._timeout,
            )
        except requests.RequestException:
            return []

        acao = resp.headers.get("Access-Control-Allow-Origin", "")
        acac = resp.headers.get("Access-Control-Allow-Credentials", "")

        if acao == "*":
            findings.append(self._finding(
                probe="cors", url=page.url, parameter="Access-Control-Allow-Origin",
                payload=f"Origin: {self._EVIL_ORIGIN}",
                evidence=f"Server responded: Access-Control-Allow-Origin: *",
                severity="MEDIUM", cwe="CWE-942",
                name="CORS Wildcard Origin",
                message="Any origin can read responses — acceptable for public APIs, dangerous for authenticated endpoints",
                fix="Restrict CORS to known origins:\n  Access-Control-Allow-Origin: https://yourdomain.com",
                request_info=f"GET {page.url} Origin: {self._EVIL_ORIGIN}",
            ))
        elif acao == self._EVIL_ORIGIN:
            sev = "CRITICAL" if acac.lower() == "true" else "HIGH"
            findings.append(self._finding(
                probe="cors", url=page.url, parameter="Access-Control-Allow-Origin",
                payload=f"Origin: {self._EVIL_ORIGIN}",
                evidence=(
                    f"Server reflected evil origin. "
                    f"Allow-Credentials: {acac or 'not set'}"
                ),
                severity=sev, cwe="CWE-942",
                name="CORS Origin Reflection" + (" with Credentials" if acac.lower() == "true" else ""),
                message="Server reflects arbitrary Origin header" +
                        (" and allows credentials — attacker can read authenticated responses" if acac.lower() == "true" else ""),
                fix="Validate Origin against an explicit allowlist; never reflect arbitrary Origins",
                request_info=f"GET {page.url} Origin: {self._EVIL_ORIGIN}",
            ))
        return findings


# ── Open redirect probe ───────────────────────────────────────────────────────

class OpenRedirectProbe(BaseProbe):
    name = "open_redirect"

    def run(self, page, session, browser=None):
        findings = []
        for param in page.params:
            if param.lower() not in _REDIRECT_PARAMS:
                continue
            parsed = urlparse(page.url)
            test_url = urlunparse(parsed._replace(
                query=f"{param}={_REDIRECT_PAYLOAD}"
            ))
            try:
                resp = session.get(test_url, allow_redirects=False, timeout=self._timeout)
                location = resp.headers.get("Location", "")
                if _REDIRECT_PAYLOAD in location:
                    findings.append(self._finding(
                        probe="open_redirect", url=page.url, parameter=param,
                        payload=_REDIRECT_PAYLOAD,
                        evidence=f"Response Location: {location}",
                        severity="MEDIUM", cwe="CWE-601",
                        name="Open Redirect",
                        message=f"Parameter '{param}' redirects to an arbitrary external URL",
                        fix="Validate redirect destinations against an allowlist of trusted internal paths",
                        request_info=f"GET {test_url}",
                    ))
            except requests.RequestException:
                pass
        return findings


# ── Command injection probe ───────────────────────────────────────────────────

class CommandInjectionProbe(BaseProbe):
    name = "command_injection"

    def run(self, page, session, browser=None):
        findings = []
        for form in page.forms:
            for inp in form["inputs"]:
                if inp["type"] in ("file", "hidden", "email", "password"):
                    continue
                for payload in _CMDI_PAYLOADS:
                    data = {i["name"]: (payload if i["name"] == inp["name"] else "test")
                            for i in form["inputs"]}
                    try:
                        method = form["method"]
                        resp = (session.post(form["action"], data=data, timeout=self._timeout)
                                if method == "POST"
                                else session.get(form["action"], params=data, timeout=self._timeout))
                        if _CMDI_MARKER in resp.text:
                            findings.append(self._finding(
                                probe="command_injection", url=form["action"],
                                parameter=inp["name"], payload=payload,
                                evidence=f"Marker '{_CMDI_MARKER}' found in response",
                                severity="CRITICAL", cwe="CWE-78",
                                name="OS Command Injection",
                                message=f"Shell command executed via field '{inp['name']}'",
                                fix="Never pass user input to shell functions. Use subprocess with shell=False and a list of arguments.",
                                request_info=f"{method} {form['action']} field={inp['name']}",
                            ))
                            break
                    except requests.RequestException:
                        pass
        return findings


# ── Path traversal probe ──────────────────────────────────────────────────────

class PathTraversalProbe(BaseProbe):
    name = "path_traversal"

    def run(self, page, session, browser=None):
        findings = []
        file_params = [p for p in page.params if any(
            kw in p.lower() for kw in ("file", "path", "page", "doc", "name", "load", "read")
        )]
        for param in file_params:
            for payload in _TRAVERSAL_PAYLOADS:
                parsed = urlparse(page.url)
                test_url = urlunparse(parsed._replace(query=f"{param}={payload}"))
                try:
                    resp = session.get(test_url, timeout=self._timeout)
                    if _TRAVERSAL_EVIDENCE_RE.search(resp.text):
                        findings.append(self._finding(
                            probe="path_traversal", url=page.url, parameter=param,
                            payload=payload,
                            evidence="Server response contains /etc/passwd or Windows system file content",
                            severity="CRITICAL", cwe="CWE-22",
                            name="Path Traversal — File Read",
                            message=f"Parameter '{param}' allows reading arbitrary files",
                            fix="Resolve paths with pathlib.Path.resolve() and assert they are inside the intended base directory",
                            request_info=f"GET {test_url}",
                        ))
                        break
                except requests.RequestException:
                    pass
        return findings


# ── Clickjacking probe ────────────────────────────────────────────────────────

class ClickjackingProbe(BaseProbe):
    name = "clickjacking"

    def run(self, page, session, browser=None):
        findings = []
        try:
            resp = session.get(page.url, timeout=self._timeout)
        except requests.RequestException:
            return []

        headers = {k.lower(): v for k, v in resp.headers.items()}
        has_xfo = "x-frame-options" in headers
        csp = headers.get("content-security-policy", "")
        has_csp_fa = "frame-ancestors" in csp.lower()

        if not has_xfo and not has_csp_fa:
            findings.append(self._finding(
                probe="clickjacking", url=page.url, parameter="(response headers)",
                payload="(none)",
                evidence="Neither X-Frame-Options nor CSP frame-ancestors is set",
                severity="MEDIUM", cwe="CWE-1021",
                name="Clickjacking — Missing Frame Protection",
                message=f"{page.url} can be embedded in an iframe on any site",
                fix="Add X-Frame-Options: DENY or Content-Security-Policy: frame-ancestors 'none'",
                request_info=f"GET {page.url}",
            ))
        return findings


# ── Registry of all probes ────────────────────────────────────────────────────

ALL_PROBES: List[type[BaseProbe]] = [
    XSSProbe,
    SQLInjectionProbe,
    CSRFProbe,
    SecurityHeadersProbe,
    CookieProbe,
    CORSProbe,
    OpenRedirectProbe,
    CommandInjectionProbe,
    PathTraversalProbe,
    ClickjackingProbe,
]
