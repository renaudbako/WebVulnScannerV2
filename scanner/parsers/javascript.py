"""JavaScript / TypeScript file parser."""
from __future__ import annotations
import re
from pathlib import Path

from scanner.models import ParsedFile
from scanner.parsers.base import BaseParser


class JavaScriptParser(BaseParser):
    """Parser for JavaScript and TypeScript source files."""

    language = "javascript"

    _IMPORT_RE = re.compile(
        r"""(?:import\s+.*?from\s+['"]([^'"]+)['"]|require\s*\(\s*['"]([^'"]+)['"]\s*\))""",
        re.MULTILINE,
    )
    _DOM_SINK_RE = re.compile(
        r"""(innerHTML|outerHTML|document\.write|insertAdjacentHTML)\s*[=(]""",
        re.IGNORECASE,
    )
    _EVAL_RE = re.compile(r"""\beval\s*\(""")

    def _parse(self, path: Path, content: str, lines: list[str]) -> ParsedFile:
        metadata: dict = {
            "imports": [],
            "dom_sinks": [],
            "eval_calls": [],
            "is_module": "import " in content or "export " in content,
        }

        for m in self._IMPORT_RE.finditer(content):
            dep = m.group(1) or m.group(2)
            if dep:
                metadata["imports"].append(dep)

        for m in self._DOM_SINK_RE.finditer(content):
            line_num = content[: m.start()].count("\n") + 1
            metadata["dom_sinks"].append({"sink": m.group(1), "line": line_num})

        for m in self._EVAL_RE.finditer(content):
            line_num = content[: m.start()].count("\n") + 1
            metadata["eval_calls"].append({"line": line_num})

        return ParsedFile(
            path=path,
            language=self.language,
            content=content,
            lines=lines,
            metadata=metadata,
        )
