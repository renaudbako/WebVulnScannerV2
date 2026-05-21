"""Parser registry — maps file extensions to parser instances."""
from __future__ import annotations
from pathlib import Path
from typing import Optional

from scanner.parsers.base import EXTENSION_MAP, BaseParser
from scanner.parsers.php import PHPParser
from scanner.parsers.javascript import JavaScriptParser
from scanner.parsers.python import PythonParser
from scanner.parsers.html import HTMLParser, CSSParser
from scanner.models import ParsedFile

_PARSERS: dict[str, BaseParser] = {
    "php":        PHPParser(),
    "javascript": JavaScriptParser(),
    "python":     PythonParser(),
    "html":       HTMLParser(),
    "css":        CSSParser(),
}


def get_parser(path: Path) -> Optional[BaseParser]:
    """Return the right parser for a given file path, or None."""
    # Handle compound extensions like .blade.php
    for suffix in (path.suffix, "".join(path.suffixes)):
        lang = EXTENSION_MAP.get(suffix.lower())
        if lang:
            return _PARSERS.get(lang)
    return None


def parse_file(path: Path) -> Optional[ParsedFile]:
    """Convenience wrapper — parse a file and return a ParsedFile or None."""
    parser = get_parser(path)
    return parser.parse(path) if parser else None


__all__ = ["get_parser", "parse_file", "ParsedFile"]
