"""Tests for all language parsers."""
import textwrap
from pathlib import Path

import pytest

from scanner.parsers.php import PHPParser
from scanner.parsers.javascript import JavaScriptParser
from scanner.parsers.python import PythonParser
from scanner.parsers.html import HTMLParser, CSSParser
from scanner.parsers.dependencies import (
    parse_requirements_txt, parse_package_json,
    parse_dockerfile, parse_docker_compose,
)


# ── helpers ───────────────────────────────────────────────────────────────────

def _write(tmp_path: Path, name: str, content: str) -> Path:
    p = tmp_path / name
    p.write_text(textwrap.dedent(content), encoding="utf-8")
    return p


# ── PHP parser ────────────────────────────────────────────────────────────────

class TestPHPParser:
    def test_detects_superglobals(self, tmp_path):
        path = _write(tmp_path, "a.php", """
            <?php
            $name = $_GET['name'];
            $pwd  = $_POST['password'];
        """)
        result = PHPParser().parse(path)
        assert result is not None
        assert result.language == "php"
        names = [s["name"] for s in result.metadata["superglobals"]]
        assert any("GET" in n for n in names)
        assert any("POST" in n for n in names)

    def test_detects_includes(self, tmp_path):
        path = _write(tmp_path, "b.php", """
            <?php
            include_once('header.php');
            require('footer.php');
        """)
        result = PHPParser().parse(path)
        assert "header.php" in result.metadata["includes"]
        assert "footer.php" in result.metadata["includes"]

    def test_has_opening_tag(self, tmp_path):
        path = _write(tmp_path, "c.php", "<?php echo 'hello'; ?>")
        result = PHPParser().parse(path)
        assert result.metadata["has_opening_tag"] is True

    def test_no_superglobals(self, tmp_path):
        path = _write(tmp_path, "d.php", "<?php echo 'safe'; ?>")
        result = PHPParser().parse(path)
        assert result.metadata["superglobals"] == []


# ── JavaScript parser ─────────────────────────────────────────────────────────

class TestJavaScriptParser:
    def test_detects_dom_sinks(self, tmp_path):
        path = _write(tmp_path, "a.js", """
            document.getElementById('x').innerHTML = userInput;
            document.write(data);
        """)
        result = JavaScriptParser().parse(path)
        assert result is not None
        sinks = [s["sink"] for s in result.metadata["dom_sinks"]]
        assert "innerHTML" in sinks
        assert "document.write" in sinks

    def test_detects_eval(self, tmp_path):
        path = _write(tmp_path, "b.js", "eval(userCode);")
        result = JavaScriptParser().parse(path)
        assert len(result.metadata["eval_calls"]) == 1

    def test_detects_imports(self, tmp_path):
        path = _write(tmp_path, "c.js", """
            import axios from 'axios';
            const fs = require('fs');
        """)
        result = JavaScriptParser().parse(path)
        assert "axios" in result.metadata["imports"]
        assert "fs" in result.metadata["imports"]

    def test_module_detection(self, tmp_path):
        path = _write(tmp_path, "d.js", "export default function foo() {}")
        result = JavaScriptParser().parse(path)
        assert result.metadata["is_module"] is True


# ── Python parser ─────────────────────────────────────────────────────────────

class TestPythonParser:
    def test_ast_available_for_valid_python(self, tmp_path):
        path = _write(tmp_path, "a.py", """
            import os
            def foo():
                os.system('ls')
        """)
        result = PythonParser().parse(path)
        assert result is not None
        assert result.metadata["ast_available"] is True

    def test_ast_unavailable_for_syntax_error(self, tmp_path):
        path = _write(tmp_path, "b.py", "def broken(:\n    pass")
        result = PythonParser().parse(path)
        assert result.metadata["ast_available"] is False

    def test_imports_extracted(self, tmp_path):
        path = _write(tmp_path, "c.py", "import os\nimport hashlib")
        result = PythonParser().parse(path)
        assert "os" in result.metadata["imports"]
        assert "hashlib" in result.metadata["imports"]

    def test_calls_extracted(self, tmp_path):
        path = _write(tmp_path, "d.py", """
            import subprocess
            subprocess.run(['ls'], shell=True)
        """)
        result = PythonParser().parse(path)
        call_names = [c["name"] for c in result.metadata["calls"]]
        assert any("run" in n for n in call_names)

    def test_assignments_extracted(self, tmp_path):
        path = _write(tmp_path, "e.py", "SECRET_KEY = 'abc123'")
        result = PythonParser().parse(path)
        assigns = {a["name"]: a["value"] for a in result.metadata["assignments"]}
        assert "SECRET_KEY" in assigns
        assert assigns["SECRET_KEY"] == "abc123"


# ── HTML parser ───────────────────────────────────────────────────────────────

class TestHTMLParser:
    def test_detects_inline_script(self, tmp_path):
        path = _write(tmp_path, "a.html", """
            <html><body>
            <script>alert(1)</script>
            </body></html>
        """)
        result = HTMLParser().parse(path)
        assert len(result.metadata["inline_scripts"]) == 1

    def test_detects_inline_events(self, tmp_path):
        path = _write(tmp_path, "b.html", '<button onclick="doSomething()">Click</button>')
        result = HTMLParser().parse(path)
        events = [e["event"] for e in result.metadata["inline_events"]]
        assert "onclick" in events

    def test_detects_csp_meta(self, tmp_path):
        path = _write(tmp_path, "c.html",
            '<meta http-equiv="Content-Security-Policy" content="default-src \'self\'">')
        result = HTMLParser().parse(path)
        assert result.metadata["has_csp"] is True

    def test_no_csp_when_absent(self, tmp_path):
        path = _write(tmp_path, "d.html", "<html><body>Hello</body></html>")
        result = HTMLParser().parse(path)
        assert result.metadata["has_csp"] is False

    def test_detects_javascript_href(self, tmp_path):
        path = _write(tmp_path, "e.html", '<a href="javascript:void(0)">link</a>')
        result = HTMLParser().parse(path)
        assert len(result.metadata["javascript_hrefs"]) == 1


# ── CSS parser ────────────────────────────────────────────────────────────────

class TestCSSParser:
    def test_detects_expression(self, tmp_path):
        path = _write(tmp_path, "a.css", "body { width: expression(alert(1)); }")
        result = CSSParser().parse(path)
        assert len(result.metadata["expression_calls"]) == 1

    def test_no_false_positive(self, tmp_path):
        path = _write(tmp_path, "b.css", "body { color: red; font-size: 14px; }")
        result = CSSParser().parse(path)
        assert result.metadata["expression_calls"] == []


# ── Dependency parsers ────────────────────────────────────────────────────────

class TestDependencyParsers:
    def test_requirements_txt_exact_version(self, tmp_path):
        path = _write(tmp_path, "requirements.txt", """
            flask==2.0.1
            requests>=2.28.0
            django==3.2.0
            # a comment
        """)
        deps = parse_requirements_txt(path)
        names = {d.name: d.version for d in deps}
        assert names["flask"] == "2.0.1"
        assert names["django"] == "3.2.0"
        assert all(d.ecosystem == "PyPI" for d in deps)

    def test_requirements_txt_no_version(self, tmp_path):
        path = _write(tmp_path, "requirements.txt", "flask\nrequests\n")
        deps = parse_requirements_txt(path)
        assert len(deps) == 2
        assert all(d.version == "UNKNOWN" for d in deps)

    def test_package_json(self, tmp_path):
        import json
        path = tmp_path / "package.json"
        path.write_text(json.dumps({
            "dependencies":    {"lodash": "4.17.20", "express": "^4.18.0"},
            "devDependencies": {"jest":   "^29.0.0"},
        }))
        deps = parse_package_json(path)
        names = {d.name: d.version for d in deps}
        assert names["lodash"] == "4.17.20"
        assert names["express"] == "4.18.0"
        assert names["jest"] == "29.0.0"
        assert all(d.ecosystem == "npm" for d in deps)

    def test_dockerfile_base_image(self, tmp_path):
        path = _write(tmp_path, "Dockerfile", """
            FROM python:3.11-slim
            FROM nginx:1.25
        """)
        deps = parse_dockerfile(path)
        images = {d.name: d.version for d in deps if d.ecosystem == "Docker"}
        assert images.get("python") == "3.11-slim"
        assert images.get("nginx") == "1.25"

    def test_docker_compose_images(self, tmp_path):
        path = _write(tmp_path, "docker-compose.yml", """
            services:
              web:
                image: myapp:latest
              db:
                image: postgres:15
        """)
        deps = parse_docker_compose(path)
        names = {d.name: d.version for d in deps}
        assert names.get("postgres") == "15"

    def test_skips_comments_and_blank_lines(self, tmp_path):
        path = _write(tmp_path, "requirements.txt", """
            # production deps
            flask==2.0.1

            # dev deps
            pytest==7.4.0
        """)
        deps = parse_requirements_txt(path)
        assert len(deps) == 2
