"""AST-based analyzer for Python files.

Uses the parsed AST metadata produced by PythonParser to find vulnerabilities
that regex alone would miss — e.g., subprocess with shell=True, pickle.loads,
weak hashes used as passwords, and SQL injection via cursor.execute().
"""
from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from scanner.analyzers.base import BaseAnalyzer
from scanner.models import Location, ParsedFile, Severity, Vulnerability

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _loc(path: Path, line: int, lines: List[str], ctx: int = 2) -> Location:
    start = max(0, line - 1 - ctx)
    end = min(len(lines), line + ctx)
    snippet_parts = []
    for i, ln in enumerate(lines[start:end], start=start + 1):
        marker = "→" if i == line else " "
        snippet_parts.append(f"{marker} {i:4d} │ {ln}")
    return Location(file=path, line=line, snippet="\n".join(snippet_parts))


def _is_string_concat(node: ast.expr) -> bool:
    """Return True if an AST expression looks like string building."""
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return True
    if isinstance(node, ast.JoinedStr):  # f-string
        return True
    if isinstance(node, ast.Mod) and isinstance(node.left, ast.Constant):
        return True  # "SELECT %s" % var
    if isinstance(node, ast.Call):
        func = node.func
        if isinstance(func, ast.Attribute) and func.attr == "format":
            return True
    return False


def _call_full_name(node: ast.Call) -> str:
    """Resolve the dotted name of a Call node, e.g. cursor.execute."""
    func = node.func
    parts: List[str] = []
    current: Any = func
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if isinstance(current, ast.Name):
        parts.append(current.id)
    return ".".join(reversed(parts))


def _has_keyword(node: ast.Call, kwarg: str, value: Any) -> bool:
    """Check if a keyword argument equals a specific value."""
    for kw in node.keywords:
        if kw.arg == kwarg and isinstance(kw.value, ast.Constant):
            if kw.value.value == value:
                return True
    return False


def _first_arg_is_dynamic(node: ast.Call) -> bool:
    """Return True if the first positional argument is not a plain string literal."""
    if not node.args:
        return False
    first = node.args[0]
    return not (isinstance(first, ast.Constant) and isinstance(first.value, str))


# ---------------------------------------------------------------------------
# Main analyzer
# ---------------------------------------------------------------------------

class ASTAnalyzer(BaseAnalyzer):
    """Deep static analysis of Python files using the AST."""

    def __init__(self, disabled_rules: Optional[Set[str]] = None) -> None:
        self._disabled: Set[str] = disabled_rules or set()

    def analyze(self, parsed_file: ParsedFile) -> List[Vulnerability]:
        if parsed_file.language != "python":
            return []
        if not parsed_file.metadata.get("ast_available"):
            return []
        try:
            tree = ast.parse(parsed_file.content, filename=str(parsed_file.path))
        except SyntaxError:
            return []
        visitor = _SecurityVisitor(parsed_file.path, parsed_file.lines, self._disabled)
        visitor.visit(tree)
        return visitor.findings


class _SecurityVisitor(ast.NodeVisitor):
    """Walk the AST collecting security issues."""

    def __init__(self, path: Path, lines: List[str], disabled: Optional[Set[str]] = None) -> None:
        self.path = path
        self.lines = lines
        self._disabled: Set[str] = disabled or set()
        self.findings: List[Vulnerability] = []
        self._imports: Dict[str, str] = {}
        self._from_imports: Dict[str, str] = {}

    # ── import tracking ──────────────────────────────────────────────────────

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            key = alias.asname or alias.name.split(".")[0]
            self._imports[key] = alias.name
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        module = node.module or ""
        for alias in node.names:
            key = alias.asname or alias.name
            self._from_imports[key] = f"{module}.{alias.name}"
        self.generic_visit(node)

    # ── call analysis ─────────────────────────────────────────────────────────

    def visit_Call(self, node: ast.Call) -> None:
        name = _call_full_name(node)
        line = node.lineno

        # subprocess.run/call/Popen with shell=True
        if re.search(r"subprocess\.(run|call|Popen|check_output|check_call)$", name):
            if _has_keyword(node, "shell", True):
                self._add(
                    rule_id="ICMD-AST-001",
                    name="subprocess with shell=True",
                    severity=Severity.HIGH,
                    cwe="CWE-78",
                    category="command_injection",
                    line=line,
                    message=(
                        f"`{name}()` called with `shell=True`. "
                        "If any argument is user-controlled this is a command injection."
                    ),
                    fix=(
                        "Pass command as a list with shell=False (the default):\n"
                        "  subprocess.run(['ls', '-la'])  # safe\n"
                        "  subprocess.run(user_cmd, shell=True)  # dangerous"
                    ),
                    refs=["https://docs.python.org/3/library/subprocess.html#security-considerations"],
                )

        # os.system
        if name in ("os.system", "system") and "os" in self._imports:
            self._add(
                rule_id="ICMD-AST-002",
                name="os.system() Usage",
                severity=Severity.HIGH,
                cwe="CWE-78",
                category="command_injection",
                line=line,
                message="os.system() passes its argument to a shell. Prefer subprocess with shell=False.",
                fix="subprocess.run(['cmd', arg], shell=False, check=True)",
                refs=["https://docs.python.org/3/library/os.html#os.system"],
            )

        # pickle.loads / pickle.load
        if re.search(r"pickle\.(loads?|Unpickler)$", name):
            self._add(
                rule_id="IDESER-AST-001",
                name="Unsafe pickle Deserialization",
                severity=Severity.HIGH,
                cwe="CWE-502",
                category="deserialization",
                line=line,
                message=(
                    f"`{name}()` deserializes arbitrary Python objects. "
                    "Malicious pickle data can execute arbitrary code."
                ),
                fix="Use json.loads() for data exchange, or restrict deserialization to signed/trusted sources.",
                refs=["https://docs.python.org/3/library/pickle.html#restricting-globals"],
            )

        # yaml.load without Loader
        if re.search(r"yaml\.load$", name) and len(node.args) < 2 and not any(
            kw.arg == "Loader" for kw in node.keywords
        ):
            self._add(
                rule_id="IDESER-AST-002",
                name="Unsafe yaml.load() (no Loader)",
                severity=Severity.HIGH,
                cwe="CWE-502",
                category="deserialization",
                line=line,
                message="yaml.load() without Loader= can execute arbitrary Python via YAML tags.",
                fix="Use yaml.safe_load() or yaml.load(data, Loader=yaml.SafeLoader)",
                refs=["https://pyyaml.org/wiki/PyYAMLDocumentation#loading-yaml"],
            )

        # eval / exec
        if name in ("eval", "exec"):
            self._add(
                rule_id="XSS-AST-001",
                name=f"Use of {name}()",
                severity=Severity.HIGH,
                cwe="CWE-95",
                category="code_injection",
                line=line,
                message=f"`{name}()` executes arbitrary code. Never pass user-controlled strings.",
                fix="Redesign to avoid dynamic code execution. Use ast.literal_eval() for safe evaluation of literals.",
                refs=["https://docs.python.org/3/library/functions.html#eval"],
            )

        # SQL injection: cursor.execute / db.execute with non-literal first arg
        if re.search(r"\.(execute|executemany)$", name):
            if node.args and _is_string_concat(node.args[0]):
                self._add(
                    rule_id="SQLI-AST-001",
                    name="SQL Injection via Dynamic Query",
                    severity=Severity.CRITICAL,
                    cwe="CWE-89",
                    category="sql_injection",
                    line=line,
                    message=(
                        f"`{name}()` called with a dynamically constructed SQL string "
                        "(f-string, %-format, or + concatenation)."
                    ),
                    fix=(
                        "Use parameterized queries:\n"
                        "  cursor.execute('SELECT * FROM t WHERE id = %s', (user_id,))  # psycopg2\n"
                        "  cursor.execute('SELECT * FROM t WHERE id = ?',  (user_id,))  # sqlite3"
                    ),
                    refs=["https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html"],
                )

        # hashlib weak algorithms used for passwords
        if re.search(r"hashlib\.(md5|sha1)$", name):
            self._add(
                rule_id="ICRYPTO-AST-001",
                name="Weak Hash Algorithm (MD5/SHA-1)",
                severity=Severity.MEDIUM,
                cwe="CWE-327",
                category="cryptography",
                line=line,
                message=f"`{name}()` uses a cryptographically weak algorithm. Do not use for passwords or integrity checks.",
                fix="Use hashlib.sha256() or better for general hashing; use bcrypt/argon2 for passwords.",
                refs=["https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html"],
            )

        # secrets vs random for security-sensitive context
        if re.search(r"^random\.(random|randint|randrange|choice|token_bytes)$", name):
            # Only flag if adjacent names suggest security context
            line_text = self.lines[line - 1].lower() if line <= len(self.lines) else ""
            security_keywords = ("token", "secret", "password", "session", "nonce", "salt", "key", "otp")
            if any(kw in line_text for kw in security_keywords):
                self._add(
                    rule_id="ICRYPTO-AST-002",
                    name="Insecure Random in Security Context",
                    severity=Severity.MEDIUM,
                    cwe="CWE-338",
                    category="cryptography",
                    line=line,
                    message="random module used near security-sensitive variable name — use the `secrets` module instead.",
                    fix="import secrets; secrets.token_hex(32)  # cryptographically secure",
                    refs=["https://docs.python.org/3/library/secrets.html"],
                )

        # open() with user-controlled path
        if name == "open" and node.args:
            first = node.args[0]
            if _is_string_concat(first):
                self._add(
                    rule_id="IPATH-AST-001",
                    name="Potential Path Traversal in open()",
                    severity=Severity.HIGH,
                    cwe="CWE-22",
                    category="path_traversal",
                    line=line,
                    message="open() called with a dynamically constructed path — validate against a base directory.",
                    fix=(
                        "safe_path = (BASE_DIR / user_input).resolve()\n"
                        "assert safe_path.is_relative_to(BASE_DIR), 'Path traversal detected'"
                    ),
                    refs=["https://owasp.org/www-community/attacks/Path_Traversal"],
                )

        self.generic_visit(node)

    # ── assignment analysis ───────────────────────────────────────────────────

    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            if not isinstance(target, ast.Name):
                continue
            name_lower = target.id.lower()
            if not isinstance(node.value, ast.Constant):
                continue
            value = str(node.value.value)

            # Hardcoded password / secret
            secret_keywords = ("password", "passwd", "pwd", "secret", "token",
                                "api_key", "apikey", "private_key")
            if any(kw in name_lower for kw in secret_keywords):
                if len(value) >= 4 and not value.startswith("${") and value != "":
                    self._add(
                        rule_id="SEC-AST-001",
                        name="Hardcoded Secret in Variable Assignment",
                        severity=Severity.HIGH,
                        cwe="CWE-798",
                        category="secrets",
                        line=node.lineno,
                        message=f"Variable `{target.id}` appears to contain a hardcoded secret value.",
                        fix="Load secrets from environment variables: os.environ['SECRET_KEY']",
                        refs=["https://cwe.mitre.org/data/definitions/798.html"],
                    )

            # DEBUG = True
            if target.id == "DEBUG" and node.value.value is True:
                self._add(
                    rule_id="IDEBUG-AST-001",
                    name="DEBUG = True Detected",
                    severity=Severity.MEDIUM,
                    cwe="CWE-489",
                    category="configuration",
                    line=node.lineno,
                    message="DEBUG = True — ensure this setting is False in production environments.",
                    fix="Set DEBUG = False in production, or read from environment: DEBUG = os.environ.get('DEBUG', 'False') == 'True'",
                    refs=["https://docs.djangoproject.com/en/stable/ref/settings/#debug"],
                )

        self.generic_visit(node)

    # ── helper ────────────────────────────────────────────────────────────────

    def _add(self, *, rule_id: str, name: str, severity: Severity, cwe: str,
             category: str, line: int, message: str, fix: str, refs: List[str]) -> None:
        if rule_id in self._disabled:
            return
        self.findings.append(Vulnerability(
                rule_id=rule_id,
                name=name,
                severity=severity,
                cwe=cwe,
                category=category,
                confidence="HIGH",
                message=message,
                fix=fix,
                references=refs,
                location=_loc(self.path, line, self.lines),
            )
        )
