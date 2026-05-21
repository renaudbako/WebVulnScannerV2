"""Python file parser — uses the stdlib ``ast`` module for accurate analysis."""
from __future__ import annotations
import ast
import logging
from pathlib import Path
from typing import Any

from scanner.models import ParsedFile
from scanner.parsers.base import BaseParser

logger = logging.getLogger(__name__)


class _Visitor(ast.NodeVisitor):
    """Walk the AST and collect security-relevant nodes."""

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []
        self.imports: list[str] = []
        self.assignments: list[dict[str, Any]] = []
        self.string_concats: list[dict[str, Any]] = []

    # ── imports ──────────────────────────────────────────────────────────────

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            self.imports.append(alias.name)
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module:
            self.imports.append(node.module)
        self.generic_visit(node)

    # ── function calls ────────────────────────────────────────────────────────

    def visit_Call(self, node: ast.Call) -> None:
        name = self._call_name(node)
        self.calls.append(
            {
                "name": name,
                "line": node.lineno,
                "col": node.col_offset,
                "node": node,
            }
        )
        self.generic_visit(node)

    # ── assignments (look for hardcoded creds) ────────────────────────────────

    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            if isinstance(target, ast.Name) and isinstance(node.value, ast.Constant):
                self.assignments.append(
                    {
                        "name": target.id,
                        "value": str(node.value.value),
                        "line": node.lineno,
                    }
                )
        self.generic_visit(node)

    # ── helpers ───────────────────────────────────────────────────────────────

    @staticmethod
    def _call_name(node: ast.Call) -> str:
        func = node.func
        if isinstance(func, ast.Name):
            return func.id
        if isinstance(func, ast.Attribute):
            parts = []
            current: Any = func
            while isinstance(current, ast.Attribute):
                parts.append(current.attr)
                current = current.value
            if isinstance(current, ast.Name):
                parts.append(current.id)
            return ".".join(reversed(parts))
        return "<unknown>"


class PythonParser(BaseParser):
    """Parser for Python source files."""

    language = "python"

    def _parse(self, path: Path, content: str, lines: list[str]) -> ParsedFile:
        metadata: dict[str, Any] = {
            "calls": [],
            "imports": [],
            "assignments": [],
            "ast_available": False,
        }

        try:
            tree = ast.parse(content, filename=str(path))
            visitor = _Visitor()
            visitor.visit(tree)

            metadata["calls"] = [
                {"name": c["name"], "line": c["line"], "col": c["col"]}
                for c in visitor.calls
            ]
            metadata["imports"] = visitor.imports
            metadata["assignments"] = visitor.assignments
            metadata["ast_available"] = True
        except SyntaxError as exc:
            logger.debug("AST parse failed for %s: %s", path, exc)

        return ParsedFile(
            path=path,
            language=self.language,
            content=content,
            lines=lines,
            metadata=metadata,
        )
