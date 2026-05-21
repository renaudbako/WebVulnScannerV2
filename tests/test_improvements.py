"""Tests for all v1.1.0 improvements."""
import json
import sqlite3
import textwrap
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import requests

# ── Entropy ───────────────────────────────────────────────────────────────────

class TestEntropy:
    def test_high_entropy_random_token(self):
        from scanner.entropy import looks_like_secret, shannon_entropy
        token = "xK9mP2nQ7vL4wR8sT5uY1zA3bE6cJ0dF"
        assert shannon_entropy(token) > 3.5
        assert looks_like_secret(token)

    def test_low_entropy_placeholder(self):
        from scanner.entropy import looks_like_secret
        assert not looks_like_secret("changeme")
        assert not looks_like_secret("password")
        assert not looks_like_secret("aaaaaaaaaaaaaaaa")

    def test_short_string_rejected(self):
        from scanner.entropy import looks_like_secret
        assert not looks_like_secret("abc123")

    def test_env_var_reference_rejected(self):
        from scanner.entropy import looks_like_secret
        assert not looks_like_secret("${MY_SECRET}")
        assert not looks_like_secret("%(secret)s")

    def test_aws_key_pattern_is_critical(self):
        from scanner.entropy import score_assignment
        result = score_assignment("api_key", "AKIAIOSFODNN7EXAMPLE12345")
        assert result == "CRITICAL"

    def test_credential_name_with_placeholder_value(self):
        from scanner.entropy import score_assignment
        result = score_assignment("password", "changeme")
        # Low entropy placeholder — LOW or None
        assert result in ("LOW", None)

    def test_non_credential_name_ignored(self):
        from scanner.entropy import score_assignment
        result = score_assignment("count", "xK9mP2nQ7vL4wR8sT5uY1zA3bE")
        assert result is None


# ── Baseline ──────────────────────────────────────────────────────────────────

class TestBaseline:
    def _make_vuln(self, rule_id="TEST-001", line=10, fname="app.py"):
        from scanner.models import Vulnerability, Severity, Location
        return Vulnerability(
            rule_id=rule_id, name="Test", severity=Severity.HIGH,
            location=Location(file=Path(fname), line=line),
            message="test", fix="fix", category="test",
        )

    def test_empty_baseline_suppresses_nothing(self, tmp_path):
        from scanner.baseline import Baseline
        b = Baseline(tmp_path / "baseline.json")
        v = self._make_vuln()
        assert not b.is_suppressed(v)
        assert b.filter_new([v]) == [v]

    def test_save_and_reload(self, tmp_path):
        from scanner.baseline import Baseline
        path = tmp_path / "baseline.json"
        vulns = [self._make_vuln("A-001", 5), self._make_vuln("B-002", 10)]
        b = Baseline(path)
        b.save(vulns, tmp_path)

        b2 = Baseline(path)
        assert b2.size == 2
        assert b2.is_suppressed(vulns[0])
        assert b2.is_suppressed(vulns[1])

    def test_filter_new_removes_suppressed(self, tmp_path):
        from scanner.baseline import Baseline
        path = tmp_path / "baseline.json"
        old = self._make_vuln("OLD-001", 5)
        new = self._make_vuln("NEW-001", 20)
        b = Baseline(path)
        b.save([old], tmp_path)

        b2 = Baseline(path)
        result = b2.filter_new([old, new])
        assert len(result) == 1
        assert result[0].rule_id == "NEW-001"

    def test_suppressed_count(self, tmp_path):
        from scanner.baseline import Baseline
        path = tmp_path / "baseline.json"
        vulns = [self._make_vuln("X", i) for i in range(5)]
        b = Baseline(path)
        b.save(vulns[:3], tmp_path)
        b2 = Baseline(path)
        assert b2.suppressed_count(vulns) == 3

    def test_load_baseline_finds_file_in_target_dir(self, tmp_path):
        from scanner.baseline import load_baseline, BASELINE_FILENAME
        bf = tmp_path / BASELINE_FILENAME
        bf.write_text('{"version":"1","meta":{},"suppressions":[]}')
        b = load_baseline(tmp_path)
        assert b.path == bf


# ── Scan History ──────────────────────────────────────────────────────────────

class TestScanHistory:
    def _result(self, tmp_path, n_vulns=3):
        from scanner.models import ScanResult, Vulnerability, Severity, Location
        from datetime import datetime
        r = ScanResult(target=tmp_path, started_at=datetime.now())
        r.finished_at = datetime.now()
        r.scanned_files = 5
        for i in range(n_vulns):
            r.vulnerabilities.append(Vulnerability(
                rule_id=f"TEST-{i:03d}", name="T", severity=Severity.HIGH,
                location=Location(file=tmp_path/"a.py", line=i+1),
                message="m", fix="f", category="c",
            ))
        return r

    def test_record_and_retrieve(self, tmp_path):
        from scanner.history import ScanHistory
        h = ScanHistory(tmp_path / "h.db")
        r = self._result(tmp_path, n_vulns=4)
        scan_id = h.record(r)
        assert scan_id > 0
        trend = h.trend(str(tmp_path))
        assert len(trend) == 1
        assert trend[0]["total"] == 4

    def test_compare_detects_improvement(self, tmp_path):
        from scanner.history import ScanHistory
        h = ScanHistory(tmp_path / "h.db")
        r1 = self._result(tmp_path, n_vulns=10)
        h.record(r1)
        r2 = self._result(tmp_path, n_vulns=6)
        comp = h.compare(r2)
        assert comp is not None
        assert comp["delta_total"] == -4
        assert comp["trend"] == "improved"

    def test_compare_detects_regression(self, tmp_path):
        from scanner.history import ScanHistory
        h = ScanHistory(tmp_path / "h.db")
        h.record(self._result(tmp_path, n_vulns=2))
        r2 = self._result(tmp_path, n_vulns=8)
        comp = h.compare(r2)
        assert comp["trend"] == "regressed"
        assert comp["delta_total"] == 6

    def test_no_comparison_on_first_scan(self, tmp_path):
        from scanner.history import ScanHistory
        h = ScanHistory(tmp_path / "h.db")
        r = self._result(tmp_path)
        comp = h.compare(r)
        assert comp is None

    def test_new_findings_on_first_scan(self, tmp_path):
        from scanner.history import ScanHistory
        h = ScanHistory(tmp_path / "h.db")
        r = self._result(tmp_path, n_vulns=3)
        # Before recording, compare returns None so all findings are "new"
        new = h.new_findings(r)
        assert len(new) == 3   # no previous scan → everything is new
        h.record(r)

    def test_top_rules(self, tmp_path):
        from scanner.history import ScanHistory
        h = ScanHistory(tmp_path / "h.db")
        for _ in range(3):
            h.record(self._result(tmp_path, n_vulns=2))
        rules = h.top_rules(str(tmp_path))
        assert len(rules) > 0
        assert "rule_id" in rules[0]


# ── Git diff ──────────────────────────────────────────────────────────────────

class TestGitDiff:
    def test_repo_root_outside_git(self, tmp_path):
        from scanner.git_diff import repo_root
        assert repo_root(tmp_path) is None

    def test_git_error_on_bad_command(self, tmp_path):
        from scanner.git_diff import GitError, _git
        with pytest.raises(GitError):
            _git(["status"], cwd=tmp_path)

    def test_changed_files_returns_set(self):
        """Smoke-test: if we're in a git repo, changed_files returns a set."""
        from scanner.git_diff import repo_root, changed_files
        here = Path(__file__).parent
        repo = repo_root(here)
        if repo is None:
            pytest.skip("Test not running inside a git repository")
        files = changed_files(repo, "HEAD")
        assert isinstance(files, set)


# ── Framework detection ───────────────────────────────────────────────────────

class TestFrameworkDetection:
    def test_detects_django(self, tmp_path):
        from scanner.framework import detect, FRAMEWORK_DJANGO
        (tmp_path / "manage.py").write_text("import django\nos.environ.setdefault('DJANGO_SETTINGS_MODULE', 'mysite.settings')\n")
        result = detect(tmp_path)
        assert result is not None
        assert result.name == FRAMEWORK_DJANGO

    def test_detects_flask(self, tmp_path):
        from scanner.framework import detect, FRAMEWORK_FLASK
        (tmp_path / "app.py").write_text("from flask import Flask\napp = Flask(__name__)\n")
        result = detect(tmp_path)
        assert result is not None
        assert result.name == FRAMEWORK_FLASK

    def test_detects_express_from_package_json(self, tmp_path):
        from scanner.framework import detect, FRAMEWORK_EXPRESS
        (tmp_path / "package.json").write_text(
            json.dumps({"dependencies": {"express": "^4.18.0"}})
        )
        result = detect(tmp_path)
        assert result is not None
        assert result.name == FRAMEWORK_EXPRESS

    def test_detects_laravel_from_artisan(self, tmp_path):
        from scanner.framework import detect, FRAMEWORK_LARAVEL
        (tmp_path / "artisan").write_text("#!/usr/bin/env php\n")
        (tmp_path / "composer.json").write_text(
            json.dumps({"require": {"laravel/framework": "^10.0"}})
        )
        result = detect(tmp_path)
        assert result is not None
        assert result.name == FRAMEWORK_LARAVEL

    def test_returns_none_for_unknown(self, tmp_path):
        from scanner.framework import detect
        (tmp_path / "main.c").write_text("int main() { return 0; }")
        result = detect(tmp_path)
        assert result is None

    def test_rules_dir_for_known_framework(self):
        from scanner.framework import detect, rules_dir_for, FrameworkInfo, FRAMEWORK_DJANGO
        info = FrameworkInfo(FRAMEWORK_DJANGO)
        path = rules_dir_for(info)
        # Path may or may not exist depending on directory layout
        assert path is None or isinstance(path, Path)


# ── Dynamic analysis — probes (requests-only, no browser) ────────────────────

class TestDynamicProbes:
    """Unit-test probes by mocking HTTP responses."""

    def _page(self, url="http://test.local/", forms=None, params=None):
        from scanner.dynamic.browser import PageInfo
        return PageInfo(url=url, forms=forms or [], params=params or [])

    def _mock_session(self, text="", status=200, headers=None):
        resp = MagicMock()
        resp.status_code = status
        resp.text = text
        resp.headers = headers or {}
        resp.url = "http://test.local/"
        session = MagicMock(spec=requests.Session)
        session.get.return_value  = resp
        session.post.return_value = resp
        return session

    def test_security_headers_probe_missing_csp(self):
        from scanner.dynamic.probes import SecurityHeadersProbe
        probe = SecurityHeadersProbe()
        page = self._page()
        session = self._mock_session(headers={"X-Content-Type-Options": "nosniff"})
        findings = probe.run(page, session)
        names = [f.name for f in findings]
        assert any("Content-Security-Policy" in n for n in names)

    def test_security_headers_probe_all_present_no_findings(self):
        from scanner.dynamic.probes import SecurityHeadersProbe
        probe = SecurityHeadersProbe()
        page = self._page()
        session = self._mock_session(headers={
            "Content-Security-Policy":   "default-src 'self'",
            "X-Content-Type-Options":    "nosniff",
            "X-Frame-Options":           "DENY",
            "Strict-Transport-Security": "max-age=31536000",
            "Referrer-Policy":           "strict-origin-when-cross-origin",
        })
        findings = probe.run(page, session)
        assert findings == []

    def test_cors_wildcard_detected(self):
        from scanner.dynamic.probes import CORSProbe
        probe = CORSProbe()
        page = self._page()
        session = self._mock_session(headers={"Access-Control-Allow-Origin": "*"})
        findings = probe.run(page, session)
        assert any(f.probe == "cors" for f in findings)
        assert any("Wildcard" in f.name for f in findings)

    def test_cors_reflected_origin_critical(self):
        from scanner.dynamic.probes import CORSProbe
        probe = CORSProbe()
        page = self._page()
        session = self._mock_session(headers={
            "Access-Control-Allow-Origin":      "https://evil.example.com",
            "Access-Control-Allow-Credentials": "true",
        })
        findings = probe.run(page, session)
        assert any(f.severity == "CRITICAL" for f in findings)

    def test_open_redirect_detected(self):
        from scanner.dynamic.probes import OpenRedirectProbe, _REDIRECT_PAYLOAD
        probe = OpenRedirectProbe()
        page = self._page(url="http://test.local/?next=home", params=["next"])
        resp = MagicMock()
        resp.headers = {"Location": _REDIRECT_PAYLOAD}   # must match the probe's own payload
        resp.status_code = 302
        session = MagicMock()
        session.get.return_value = resp
        findings = probe.run(page, session)
        assert any(f.probe == "open_redirect" for f in findings)

    def test_csrf_missing_token_flagged(self):
        from scanner.dynamic.probes import CSRFProbe
        probe = CSRFProbe()
        form = {"action": "http://test.local/submit", "method": "POST",
                "inputs": [{"name": "email", "type": "text", "value": ""}]}
        page = self._page(forms=[form])
        session = self._mock_session(text="<form method='post'><input name='email'></form>")
        findings = probe.run(page, session)
        assert any("CSRF" in f.name for f in findings)

    def test_csrf_token_present_no_finding(self):
        from scanner.dynamic.probes import CSRFProbe
        probe = CSRFProbe()
        form = {"action": "http://test.local/submit", "method": "POST",
                "inputs": [{"name": "email", "type": "text", "value": ""}]}
        page = self._page(forms=[form])
        session = self._mock_session(
            text="<form method='post'>"
                 "<input name='csrf_token' type='hidden' value='abc'>"
                 "<input name='email'></form>"
        )
        findings = probe.run(page, session)
        assert findings == []

    def test_sql_injection_error_detected(self):
        from scanner.dynamic.probes import SQLInjectionProbe
        probe = SQLInjectionProbe()
        form = {"action": "http://test.local/search", "method": "GET",
                "inputs": [{"name": "q", "type": "text", "value": ""}]}
        page = self._page(forms=[form])
        session = self._mock_session(text="You have an error in your SQL syntax near '1'")
        findings = probe.run(page, session)
        assert any(f.probe == "sql_injection" for f in findings)
        assert any(f.severity == "CRITICAL" for f in findings)

    def test_clickjacking_no_headers(self):
        from scanner.dynamic.probes import ClickjackingProbe
        probe = ClickjackingProbe()
        page = self._page()
        session = self._mock_session()
        findings = probe.run(page, session)
        assert any("Clickjacking" in f.name for f in findings)

    def test_clickjacking_csp_frame_ancestors_ok(self):
        from scanner.dynamic.probes import ClickjackingProbe
        probe = ClickjackingProbe()
        page = self._page()
        session = self._mock_session(
            headers={"Content-Security-Policy": "frame-ancestors 'none'"}
        )
        findings = probe.run(page, session)
        assert findings == []

    def test_cookie_missing_secure_flag(self):
        from scanner.dynamic.probes import CookieProbe
        probe = CookieProbe()
        page = self._page()
        session = MagicMock()
        resp = MagicMock()
        # Missing SameSite and Secure in the header (no HttpOnly either)
        resp.headers = {"Set-Cookie": "session=abc123; Path=/"}
        resp.status_code = 200
        session.get.return_value = resp
        session.cookies = []
        findings = probe.run(page, session)
        # Should flag missing HttpOnly and SameSite from Set-Cookie header
        assert len(findings) >= 1
        names = " ".join(f.name for f in findings)
        assert "HttpOnly" in names or "SameSite" in names

    def test_xss_reflected_in_url_param(self):
        from scanner.dynamic.probes import XSSProbe
        probe = XSSProbe()
        page = self._page(url="http://test.local/?search=hello", params=["search"])
        # Response reflects the payload unescaped
        session = self._mock_session(
            text='<p>Results for: <img src=x onerror="window.__XSS__=1"></p>'
        )
        findings = probe.run(page, session)
        assert any(f.probe == "xss" for f in findings)


# ── DynamicScanner integration (requests-only) ────────────────────────────────

class TestDynamicScannerIntegration:
    def test_unreachable_target_records_error(self):
        from scanner.dynamic.runner import DynamicScanner
        scanner = DynamicScanner(
            target_url="http://127.0.0.1:19999",  # nothing listening
            use_browser=False,
            max_pages=1,
            timeout=2,
        )
        result = scanner.run()
        # Should complete without crashing
        assert result.pages_tested == 0 or len(result.errors) > 0

    def test_result_has_required_fields(self):
        from scanner.dynamic.runner import DynamicScanner, DynamicScanResult
        with patch("scanner.dynamic.spider.Spider.crawl", return_value=[]):
            scanner = DynamicScanner("http://example.com", use_browser=False)
            result = scanner.run()
        assert isinstance(result, DynamicScanResult)
        assert result.target_url == "http://example.com"
        assert result.finished_at is not None
        assert isinstance(result.findings, list)
        assert isinstance(result.to_dict(), dict)

    def test_to_dict_structure(self):
        from scanner.dynamic.runner import DynamicScanner
        with patch("scanner.dynamic.spider.Spider.crawl", return_value=[]):
            result = DynamicScanner("http://example.com", use_browser=False).run()
        d = result.to_dict()
        assert "target_url" in d
        assert "summary" in d
        assert "findings" in d
        assert "pages_tested" in d


# ── Notifier ──────────────────────────────────────────────────────────────────

class TestWebhookNotifier:
    def _result(self, tmp_path):
        from scanner.models import ScanResult
        from datetime import datetime
        r = ScanResult(target=tmp_path, started_at=datetime.now())
        r.finished_at = datetime.now()
        r.scanned_files = 3
        return r

    def test_slack_url_normalisation(self):
        from scanner.notifier import WebhookNotifier, _slack_url
        assert _slack_url("slack://hooks.slack.com/services/T/B/x").startswith("https://")
        assert _slack_url("https://hooks.slack.com/services/T/B/x").startswith("https://")

    def test_generic_payload_structure(self, tmp_path):
        from scanner.notifier import WebhookNotifier
        n = WebhookNotifier("https://example.com/hook")
        r = self._result(tmp_path)
        payload = n._generic_payload(r, None)
        assert "scanner" in payload
        assert "summary" in payload
        assert "total_issues" in payload

    def test_slack_payload_has_blocks(self, tmp_path):
        from scanner.notifier import WebhookNotifier
        n = WebhookNotifier("https://hooks.slack.com/services/T/B/x")
        r = self._result(tmp_path)
        payload = n._slack_payload(r, None)
        assert "blocks" in payload
        assert len(payload["blocks"]) > 0

    def test_notify_returns_false_on_failure(self, tmp_path):
        from scanner.notifier import WebhookNotifier
        n = WebhookNotifier("https://127.0.0.1:19999/hook")
        r = self._result(tmp_path)
        result = n.notify(r)
        assert result is False


# ── Parallel scanning ─────────────────────────────────────────────────────────

class TestParallelScanning:
    def test_parallel_produces_same_results_as_sequential(self, tmp_path):
        """Parallel and sequential scans of the same directory agree."""
        for i in range(6):
            f = tmp_path / f"file{i}.py"
            f.write_text(textwrap.dedent(f"""
                import pickle
                SECRET_{i} = 'hardcoded_secret_{i}'
                def run():
                    pickle.loads(data)
            """))

        from scanner.config import Config, ScanConfig
        from scanner.core import Scanner

        cfg1 = Config(scan=ScanConfig(skip_deps=True, workers=1))
        cfg4 = Config(scan=ScanConfig(skip_deps=True, workers=4))

        with Scanner(config=cfg1) as s1:
            r1 = s1.scan(tmp_path)
        with Scanner(config=cfg4) as s4:
            r4 = s4.scan(tmp_path)

        assert r1.scanned_files == r4.scanned_files
        # Same number of findings (order may differ)
        assert len(r1.vulnerabilities) == len(r4.vulnerabilities)


# ── Rule testing framework ────────────────────────────────────────────────────

class TestRuleTestingFramework:
    def test_pass_match(self, tmp_path):
        import yaml
        rules = {"rules": [{
            "id": "TEST-001", "name": "T", "category": "t",
            "severity": "HIGH", "fix": "f",
            "patterns": {"python": [{"regex": "eval\\(", "message": "eval used"}]},
            "tests": {"match": ["eval(x)"], "no_match": ["safe_evaluate(x)"]},
        }]}
        p = tmp_path / "test.yaml"
        p.write_text(yaml.dump(rules))

        # Simulate cli test-rules
        import re
        for rule in rules["rules"]:
            for lang, patterns in rule.get("patterns", {}).items():
                compiled = [re.compile(pat["regex"], re.IGNORECASE) for pat in patterns]
                for snippet in rule.get("tests", {}).get("match", []):
                    assert any(rx.search(snippet) for rx in compiled), \
                        f"Expected MATCH for: {snippet}"
                for snippet in rule.get("tests", {}).get("no_match", []):
                    assert not any(rx.search(snippet) for rx in compiled), \
                        f"Expected NO MATCH for: {snippet}"
