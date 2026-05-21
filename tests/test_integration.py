"""Integration tests — full pipeline from scan to report."""
import json
import textwrap
from pathlib import Path

import pytest

from scanner.core import Scanner
from scanner.config import Config, ScanConfig
from scanner.reporters.json_reporter import JSONReporter
from scanner.reporters.html_reporter import HTMLReporter
from scanner.reporters.sarif_reporter import SARIFReporter


# ── fixtures ──────────────────────────────────────────────────────────────────

def _write(path: Path, name: str, code: str) -> Path:
    f = path / name
    f.write_text(textwrap.dedent(code), encoding="utf-8")
    return f


@pytest.fixture()
def vuln_project(tmp_path):
    """A small project with known vulnerabilities in multiple languages."""
    _write(tmp_path, "auth.py", """
        import pickle, hashlib, os

        DEBUG = True
        SECRET_KEY = 'hardcoded-secret-key'

        def login(user_id):
            cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")

        def run(cmd):
            os.system(cmd)

        def load_session(data):
            return pickle.loads(data)

        def hash_password(pwd):
            return hashlib.md5(pwd.encode()).hexdigest()
    """)
    _write(tmp_path, "app.js", """
        document.getElementById('out').innerHTML = location.hash;
        eval(userCode);
        const secret = 'AKIAIOSFODNN7EXAMPLE';
    """)
    _write(tmp_path, "page.php", """
        <?php
        echo $_GET['name'];
        $q = mysql_query("SELECT * FROM t WHERE id=" . $_GET['id']);
        system($_GET['cmd']);
        $h = md5($password);
        ?>
    """)
    return tmp_path


@pytest.fixture()
def safe_project(tmp_path):
    """A project with no detectable vulnerabilities."""
    _write(tmp_path, "safe.py", """
        import os
        import secrets

        DEBUG = os.environ.get('DEBUG', 'False') == 'True'

        def login(user_id):
            cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))

        def token():
            return secrets.token_hex(32)
    """)
    return tmp_path


# ── Scanner integration ───────────────────────────────────────────────────────

class TestScannerIntegration:
    def _scanner(self, **kwargs) -> Scanner:
        cfg = Config(scan=ScanConfig(skip_deps=True))
        return Scanner(config=cfg, **kwargs)

    def test_finds_vulnerabilities_in_vulnerable_project(self, vuln_project):
        with self._scanner() as s:
            result = s.scan(vuln_project)
        assert result.total_issues > 0
        assert result.scanned_files >= 3

    def test_finds_python_ast_issues(self, vuln_project):
        with self._scanner() as s:
            result = s.scan(vuln_project)
        ids = [v.rule_id for v in result.vulnerabilities]
        assert any("AST" in i for i in ids), "Expected at least one AST finding"

    def test_finds_cross_language_issues(self, vuln_project):
        with self._scanner() as s:
            result = s.scan(vuln_project)
        files = {str(v.location.file) for v in result.vulnerabilities}
        extensions = {Path(f).suffix for f in files}
        assert len(extensions) >= 2, "Expected findings in multiple languages"

    def test_no_false_positives_in_safe_project(self, safe_project):
        with self._scanner() as s:
            result = s.scan(safe_project)
        critical_high = [
            v for v in result.vulnerabilities
            if v.severity.value in ("CRITICAL", "HIGH")
        ]
        assert critical_high == [], (
            f"False positives detected: {[(v.rule_id, v.location.line) for v in critical_high]}"
        )

    def test_single_file_scan(self, tmp_path):
        p = _write(tmp_path, "vuln.py", "import pickle\npickle.loads(data)")
        with self._scanner() as s:
            result = s.scan(p)
        assert result.scanned_files == 1
        assert result.total_issues > 0

    def test_skips_node_modules(self, tmp_path):
        nm = tmp_path / "node_modules" / "evil"
        nm.mkdir(parents=True)
        (nm / "index.js").write_text("eval(x);")
        _write(tmp_path, "app.js", "console.log('hello');")
        with self._scanner() as s:
            result = s.scan(tmp_path)
        files = {str(v.location.file) for v in result.vulnerabilities}
        assert not any("node_modules" in f for f in files)

    def test_exclude_pattern(self, tmp_path):
        _write(tmp_path, "vuln.py", "import pickle\npickle.loads(data)")
        _write(tmp_path, "safe.py", "x = 1")
        cfg = Config(scan=ScanConfig(skip_deps=True, exclude=["vuln.py"]))
        with Scanner(config=cfg) as s:
            result = s.scan(tmp_path)
        files = {Path(v.location.file).name for v in result.vulnerabilities}
        assert "vuln.py" not in files

    def test_disabled_rule_not_reported(self, tmp_path):
        _write(tmp_path, "t.py", "DEBUG = True")
        cfg = Config(scan=ScanConfig(skip_deps=True))
        cfg.rules.disable = ["IDEBUG-001", "IDEBUG-AST-001"]
        with Scanner(config=cfg) as s:
            result = s.scan(tmp_path)
        ids = [v.rule_id for v in result.vulnerabilities]
        assert "IDEBUG-001" not in ids
        assert "IDEBUG-AST-001" not in ids

    def test_scan_result_metadata(self, vuln_project):
        with self._scanner() as s:
            result = s.scan(vuln_project)
        assert result.target == vuln_project
        assert result.started_at is not None
        assert result.finished_at is not None
        assert result.duration > 0
        summary = result.summary()
        assert set(summary.keys()) == {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
        assert sum(summary.values()) == len(result.vulnerabilities)

    def test_large_file_skipped(self, tmp_path):
        p = tmp_path / "big.py"
        p.write_text("x = 1\n" * 100_000)
        cfg = Config(scan=ScanConfig(skip_deps=True, max_file_kb=1))
        with Scanner(config=cfg) as s:
            result = s.scan(p)
        assert result.scanned_files == 0

    def test_nonexistent_target(self, tmp_path):
        with self._scanner() as s:
            result = s.scan(tmp_path / "does_not_exist")
        assert len(result.errors) > 0


# ── Reporter integration ──────────────────────────────────────────────────────

class TestReporters:
    @pytest.fixture()
    def result(self, vuln_project):
        cfg = Config(scan=ScanConfig(skip_deps=True))
        with Scanner(config=cfg) as s:
            return s.scan(vuln_project)

    # JSON ────────────────────────────────────────────────────────────────────

    def test_json_reporter_structure(self, result, tmp_path):
        out = tmp_path / "report.json"
        JSONReporter().write(result, out)
        assert out.exists()
        data = json.loads(out.read_text())
        assert "meta" in data
        assert "summary" in data
        assert "vulnerabilities" in data
        assert "dependency_vulnerabilities" in data
        assert data["meta"]["scanner"] == "WebVulnScanner"

    def test_json_reporter_severity_counts(self, result, tmp_path):
        out = tmp_path / "report.json"
        JSONReporter().write(result, out)
        data = json.loads(out.read_text())
        summary = data["summary"]
        total_from_summary = sum(
            summary[k] for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
        )
        assert total_from_summary == len(result.vulnerabilities)

    def test_json_reporter_location_fields(self, result, tmp_path):
        out = tmp_path / "report.json"
        JSONReporter().write(result, out)
        data = json.loads(out.read_text())
        for vuln in data["vulnerabilities"]:
            assert "file" in vuln["location"]
            assert "line" in vuln["location"]
            assert isinstance(vuln["location"]["line"], int)

    def test_json_reporter_returns_string(self, result):
        text = JSONReporter().write(result)
        data = json.loads(text)
        assert isinstance(data, dict)

    # HTML ────────────────────────────────────────────────────────────────────

    def test_html_reporter_creates_file(self, result, tmp_path):
        out = tmp_path / "report.html"
        HTMLReporter().write(result, out)
        assert out.exists()
        content = out.read_text()
        assert "<!DOCTYPE html>" in content
        assert "WebVulnScanner" in content

    def test_html_reporter_contains_severity_counts(self, result, tmp_path):
        out = tmp_path / "report.html"
        HTMLReporter().write(result, out)
        content = out.read_text()
        s = result.summary()
        for sev, count in s.items():
            if count > 0:
                assert str(count) in content

    def test_html_reporter_contains_rule_ids(self, result, tmp_path):
        out = tmp_path / "report.html"
        HTMLReporter().write(result, out)
        content = out.read_text()
        first_id = result.vulnerabilities[0].rule_id if result.vulnerabilities else None
        if first_id:
            assert first_id in content

    def test_html_is_self_contained(self, result, tmp_path):
        out = tmp_path / "report.html"
        HTMLReporter().write(result, out)
        content = out.read_text()
        # No external script tags pulling from a CDN
        assert '<script src="http' not in content
        assert "<link rel=\"stylesheet\" href=\"http" not in content

    # SARIF ───────────────────────────────────────────────────────────────────

    def test_sarif_reporter_creates_valid_sarif(self, result, tmp_path):
        out = tmp_path / "report.sarif"
        SARIFReporter().write(result, out)
        assert out.exists()
        data = json.loads(out.read_text())
        assert data["version"] == "2.1.0"
        assert "runs" in data
        assert len(data["runs"]) == 1

    def test_sarif_has_rules_and_results(self, result, tmp_path):
        out = tmp_path / "report.sarif"
        SARIFReporter().write(result, out)
        data = json.loads(out.read_text())
        run = data["runs"][0]
        assert "rules" in run["tool"]["driver"]
        assert "results" in run
        assert len(run["results"]) == len(result.vulnerabilities)

    def test_sarif_result_locations(self, result, tmp_path):
        out = tmp_path / "report.sarif"
        SARIFReporter().write(result, out)
        data = json.loads(out.read_text())
        for sarif_result in data["runs"][0]["results"]:
            loc = sarif_result["locations"][0]["physicalLocation"]
            assert "artifactLocation" in loc
            assert "region" in loc
            assert loc["region"]["startLine"] >= 1

    def test_sarif_levels_map_correctly(self, result, tmp_path):
        out = tmp_path / "report.sarif"
        SARIFReporter().write(result, out)
        data = json.loads(out.read_text())
        valid_levels = {"error", "warning", "note", "none"}
        for r in data["runs"][0]["results"]:
            assert r["level"] in valid_levels


# ── Config integration ────────────────────────────────────────────────────────

class TestConfigIntegration:
    def test_config_file_loaded_from_target_dir(self, tmp_path):
        import yaml
        (tmp_path / ".vulnscanner.yaml").write_text(
            yaml.dump({"scan": {"skip_deps": True}, "gate": {"fail_on": "CRITICAL"}})
        )
        from scanner.config import load_config
        cfg = load_config(tmp_path)
        assert cfg.scan.skip_deps is True
        assert cfg.gate.fail_on == "CRITICAL"

    def test_defaults_when_no_config_file(self, tmp_path):
        from scanner.config import load_config
        # Use a fresh subdirectory with no config file and pass it as explicit target
        isolated = tmp_path / "isolated_project"
        isolated.mkdir()
        cfg = load_config(isolated, explicit_path=None)
        # Config file in CWD (project root) may be picked up — only assert pure defaults
        # when no file exists anywhere in the search chain
        if cfg.source_file is None:
            assert cfg.scan.skip_deps is False
            assert cfg.scan.exclude == []

    def test_explicit_config_path_takes_priority(self, tmp_path):
        import yaml
        cfg_file = tmp_path / "custom.yaml"
        cfg_file.write_text(yaml.dump({"scan": {"max_file_kb": 512}}))
        from scanner.config import load_config
        cfg = load_config(tmp_path, explicit_path=cfg_file)
        assert cfg.scan.max_file_kb == 512
