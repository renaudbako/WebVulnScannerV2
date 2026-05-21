"""PHP file parser."""
from __future__ import annotations
import re
from pathlib import Path

from scanner.models import ParsedFile
from scanner.parsers.base import BaseParser


class PHPParser(BaseParser):
    """Parser for PHP source files."""

    language = "php"

    # Regex to extract function calls with their arguments
    _FUNC_RE = re.compile(
        r"""(?P<func>[a-zA-Z_][a-zA-Z0-9_]*)\s*\((?P<args>[^)]{0,300})\)""",
        re.DOTALL,
    )
    # Detect superglobals
    _SUPERGLOBAL_RE = re.compile(
        r"""\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES|SESSION|ENV)\s*\["""
    )

    def _parse(self, path: Path, content: str, lines: list[str]) -> ParsedFile:
        metadata: dict = {
            "functions": [],
            "superglobals": [],
            "includes": [],
            "has_opening_tag": "<?php" in content or "<?" in content,
        }

        for m in self._FUNC_RE.finditer(content):
            metadata["functions"].append(
                {"name": m.group("func"), "args": m.group("args")}
            )

        for m in self._SUPERGLOBAL_RE.finditer(content):
            line_num = content[: m.start()].count("\n") + 1
            metadata["superglobals"].append(
                {"name": m.group(0), "line": line_num}
            )

        # Extract include/require statements
        for m in re.finditer(
            r"""(include|require)(_once)?\s*\(\s*['"]?([^'")]+)['"]?\s*\)""",
            content,
        ):
            metadata["includes"].append(m.group(3))

        return ParsedFile(
            path=path,
            language=self.language,
            content=content,
            lines=lines,
            metadata=metadata,
        )
