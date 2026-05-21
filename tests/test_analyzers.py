"""Tests for the pattern and AST analyzers."""
import textwrap
from pathlib import Path

import pytest

from scanner.analyzers.pattern_analyzer import PatternAnalyzer
from scanner.analyzers.ast_analyzer import ASTAnalyzer
from scanner.parsers.python import PythonParser
from scanner.parsers.php import PHPParser
from scanner.parsers.javascript import JavaScriptParser
from scanner.models import Severity


# ── helpers ───────────────────────────────────────────────────────────────────

def _py(tmp_path: Path, code: str) -> object:
    p = tmp_path / "test.py"
    p.write_text(textwrap.dedent(code), encoding="utf-8")
    return PythonParser().parse(p)

def _php(tmp_path: Path, code: str) -> object:
    p = tmp_path / "test.php"
    p.write_text(textwrap.dedent(code), encoding="utf-8")
    return PHPParser().parse(p)

def _js(tmp_path: Path, code: str) -> object:
    p = tmp_path / "test.js"
    p.write_text(textwrap.dedent(code), encoding="utf-8")
    return JavaScriptParser().parse(p)

def _rule_ids(findings) -> list:
    return [f.rule_id for f in findings]

def _names(findings) -> list:
    return [f.name for f in findings]


# ── Pattern Analyzer — SQL Injection ──────────────────────────────────────────

class TestSQLInjectionPatterns:
    def setup_method(self):
        self.analyzer = PatternAnalyzer()

    def test_php_mysql_query_concat(self, tmp_path):
        parsed = _php(tmp_path, '<?php mysql_query("SELECT * FROM t WHERE id=" . $id); ?>')
        findings = self.analyzer.analyze(parsed)
        assert any("SQLI" in r for r in _rule_ids(findings))

    def test_php_superglobal_in_query(self, tmp_path):
        parsed = _php(tmp_path, '<?php mysql_query("SELECT * FROM t WHERE id=" . $_GET["id"]); ?>')
        findings = self.analyzer.analyze(parsed)
        assert any("SQLI" in r for r in _rule_ids(findings))

    def test_php_deprecated_mysql(self, tmp_path):
        parsed = _php(tmp_path, '<?php $r = mysql_connect("localhost", "user", "pass"); ?>')
        findings = self.analyzer.analyze(parsed)
        assert any("SQLI-002" in r for r in _rule_ids(findings))

    def test_python_fstring_execute(self, tmp_path):
        parsed = _py(tmp_path, """
            user_id = 1
            cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")
        """)
        findings = self.analyzer.analyze(parsed)
        assert any("SQLI" in r for r in _rule_ids(findings))

    def test_python_concat_execute(self, tmp_path):
        parsed = _py(tmp_path, """
            cursor.execute("SELECT * FROM users WHERE id = " + user_id)
        """)
        findings = self.analyzer.analyze(parsed)
        assert any("SQLI" in r for r in _rule_ids(findings))

    def test_safe_parameterized_not_flagged(self, tmp_path):
        parsed = _py(tmp_path, """
            cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))
        """)
        findings = self.analyzer.analyze(parsed)
        sqli = [f for f in findings if "SQLI" in f.rule_id]
        assert sqli == [], f"False positive: {sqli}"


# ── Pattern Analyzer — XSS ────────────────────────────────────────────────────

class TestXSSPatterns:
    def setup_method(self):
        self.analyzer = PatternAnalyzer()

    def test_php_echo_get(self, tmp_path):
        parsed = _php(tmp_path, "<?php echo $_GET['name']; ?>")
        findings = self.analyzer.analyze(parsed)
        assert any("XSS" in r for r in _rule_ids(findings))

    def test_php_echo_post(self, tmp_path):
        parsed = _php(tmp_path, "<?php echo $_POST['username']; ?>")
        findings = self.analyzer.analyze(parsed)
        assert any("XSS" in r for r in _rule_ids(findings))

    def test_js_innerhtml(self, tmp_path):
        parsed = _js(tmp_path, "el.innerHTML = userInput;")
        findings = self.analyzer.analyze(parsed)
        assert any("XSS" in r for r in _rule_ids(findings))

    def test_js_document_write(self, tmp_path):
        parsed = _js(tmp_path, "document.write(data);")
        findings = self.analyzer.analyze(parsed)
        assert any("XSS" in r for r in _rule_ids(findings))

    def test_js_eval(self, tmp_path):
        parsed = _js(tmp_path, "eval(userCode);")
        findings = self.analyzer.analyze(parsed)
        assert any("XSS-003" in r for r in _rule_ids(findings))

    def test_php_eval(self, tmp_path):
        parsed = _php(tmp_path, "<?php eval($_POST['code']); ?>")
        findings = self.analyzer.analyze(parsed)
        assert any("XSS-003" in r for r in _rule_ids(findings))

    def test_javascript_uri_html(self, tmp_path):
        from scanner.parsers.html import HTMLParser
        p = tmp_path / "test.html"
        p.write_text('<a href="javascript:alert(1)">click</a>')
        parsed = HTMLParser().parse(p)
        findings = self.analyzer.analyze(parsed)
        assert any("XSS-004" in r for r in _rule_ids(findings))


# ── Pattern Analyzer — Insecure Practices ────────────────────────────────────

class TestInsecurePracticePatterns:
    def setup_method(self):
        self.analyzer = PatternAnalyzer()

    def test_php_command_injection(self, tmp_path):
        parsed = _php(tmp_path, "<?php system($_GET['cmd']); ?>")
        findings = self.analyzer.analyze(parsed)
        assert any("ICMD" in r for r in _rule_ids(findings))

    def test_php_file_inclusion(self, tmp_path):
        parsed = _php(tmp_path, "<?php include($_GET['page'] . '.php'); ?>")
        findings = self.analyzer.analyze(parsed)
        assert any("IFILE" in r for r in _rule_ids(findings))

    def test_python_os_system(self, tmp_path):
        parsed = _py(tmp_path, "import os\nos.system('ls')")
        findings = self.analyzer.analyze(parsed)
        assert any("ICMD" in r for r in _rule_ids(findings))

    def test_python_pickle_loads(self, tmp_path):
        parsed = _py(tmp_path, "import pickle\nobj = pickle.loads(data)")
        findings = self.analyzer.analyze(parsed)
        assert any("IDESER" in r for r in _rule_ids(findings))

    def test_php_weak_hash_md5(self, tmp_path):
        parsed = _php(tmp_path, "<?php $h = md5($password); ?>")
        findings = self.analyzer.analyze(parsed)
        assert any("ICRYPTO" in r for r in _rule_ids(findings))

    def test_python_weak_hash(self, tmp_path):
        parsed = _py(tmp_path, "import hashlib\nhashlib.md5(data)")
        findings = self.analyzer.analyze(parsed)
        assert any("ICRYPTO" in r for r in _rule_ids(findings))

    def test_debug_true_python(self, tmp_path):
        parsed = _py(tmp_path, "DEBUG = True")
        findings = self.analyzer.analyze(parsed)
        assert any("IDEBUG" in r for r in _rule_ids(findings))

    def test_disabled_rule_is_suppressed(self, tmp_path):
        analyzer = PatternAnalyzer(disabled_rules={"IDEBUG-001"})
        parsed = _py(tmp_path, "DEBUG = True")
        findings = analyzer.analyze(parsed)
        assert not any("IDEBUG-001" == r for r in _rule_ids(findings))


# ── Pattern Analyzer — Secrets ────────────────────────────────────────────────

class TestSecretsPatterns:
    def setup_method(self):
        self.analyzer = PatternAnalyzer()

    def test_python_hardcoded_password(self, tmp_path):
        parsed = _py(tmp_path, "DB_PASSWORD = 'supersecret123'")
        findings = self.analyzer.analyze(parsed)
        assert any("SEC" in r for r in _rule_ids(findings))

    def test_aws_access_key(self, tmp_path):
        parsed = _py(tmp_path, "key = 'AKIAIOSFODNN7EXAMPLE'")
        findings = self.analyzer.analyze(parsed)
        assert any("SEC-003" in r for r in _rule_ids(findings))

    def test_private_key_header(self, tmp_path):
        parsed = _py(tmp_path, "pem = '-----BEGIN RSA PRIVATE KEY-----'")
        findings = self.analyzer.analyze(parsed)
        assert any("SEC-004" in r for r in _rule_ids(findings))

    def test_env_var_not_flagged(self, tmp_path):
        parsed = _py(tmp_path, "import os\npassword = os.environ['DB_PASSWORD']")
        findings = self.analyzer.analyze(parsed)
        # os.environ access should not trigger hardcoded secret rules
        sec = [f for f in findings if f.rule_id == "SEC-001"]
        assert sec == []


# ── AST Analyzer ─────────────────────────────────────────────────────────────

class TestASTAnalyzer:
    def setup_method(self):
        self.analyzer = ASTAnalyzer()

    def test_subprocess_shell_true(self, tmp_path):
        parsed = _py(tmp_path, """
            import subprocess
            subprocess.run(['ls'], shell=True)
        """)
        findings = self.analyzer.analyze(parsed)
        assert any("ICMD-AST" in r for r in _rule_ids(findings))

    def test_subprocess_shell_false_not_flagged(self, tmp_path):
        parsed = _py(tmp_path, """
            import subprocess
            subprocess.run(['ls', '-la'])
        """)
        findings = self.analyzer.analyze(parsed)
        cmd = [f for f in findings if "ICMD-AST" in f.rule_id]
        assert cmd == []

    def test_pickle_loads(self, tmp_path):
        parsed = _py(tmp_path, """
            import pickle
            obj = pickle.loads(data)
        """)
        findings = self.analyzer.analyze(parsed)
        assert any("IDESER-AST-001" in r for r in _rule_ids(findings))

    def test_yaml_load_without_loader(self, tmp_path):
        parsed = _py(tmp_path, """
            import yaml
            config = yaml.load(open('conf.yaml'))
        """)
        findings = self.analyzer.analyze(parsed)
        assert any("IDESER-AST-002" in r for r in _rule_ids(findings))

    def test_yaml_safe_load_not_flagged(self, tmp_path):
        parsed = _py(tmp_path, """
            import yaml
            config = yaml.safe_load(open('conf.yaml'))
        """)
        findings = self.analyzer.analyze(parsed)
        deser = [f for f in findings if "IDESER-AST" in f.rule_id]
        assert deser == []

    def test_eval_flagged(self, tmp_path):
        parsed = _py(tmp_path, "eval(user_input)")
        findings = self.analyzer.analyze(parsed)
        assert any("XSS-AST-001" in r for r in _rule_ids(findings))

    def test_fstring_in_execute(self, tmp_path):
        parsed = _py(tmp_path, """
            def get(uid):
                cursor.execute(f"SELECT * FROM t WHERE id={uid}")
        """)
        findings = self.analyzer.analyze(parsed)
        assert any("SQLI-AST" in r for r in _rule_ids(findings))

    def test_debug_true(self, tmp_path):
        parsed = _py(tmp_path, "DEBUG = True")
        findings = self.analyzer.analyze(parsed)
        assert any("IDEBUG-AST" in r for r in _rule_ids(findings))

    def test_hardcoded_secret_assignment(self, tmp_path):
        parsed = _py(tmp_path, "api_key = 'abc123def456'")
        findings = self.analyzer.analyze(parsed)
        assert any("SEC-AST" in r for r in _rule_ids(findings))

    def test_disabled_rule_suppressed(self, tmp_path):
        analyzer = ASTAnalyzer(disabled_rules={"ICMD-AST-002"})
        parsed = _py(tmp_path, "import os\nos.system('ls')")
        findings = analyzer.analyze(parsed)
        assert not any(r == "ICMD-AST-002" for r in _rule_ids(findings))

    def test_non_python_file_skipped(self, tmp_path):
        p = tmp_path / "test.js"
        p.write_text("eval(x);")
        from scanner.parsers.javascript import JavaScriptParser
        parsed = JavaScriptParser().parse(p)
        findings = self.analyzer.analyze(parsed)
        assert findings == []

    def test_severity_levels(self, tmp_path):
        parsed = _py(tmp_path, """
            import subprocess
            subprocess.run(cmd, shell=True)
        """)
        findings = self.analyzer.analyze(parsed)
        sevs = {f.severity for f in findings}
        assert Severity.HIGH in sevs or Severity.CRITICAL in sevs
