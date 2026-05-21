"""Base parser class shared by all language parsers."""
from __future__ import annotations
import logging
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Optional

from scanner.models import ParsedFile

logger = logging.getLogger(__name__)

# Map file extensions to language names
EXTENSION_MAP: dict[str, str] = {
    ".php": "php",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "javascript",
    ".tsx": "javascript",
    ".py": "python",
    ".html": "html",
    ".htm": "html",
    ".css": "css",
    ".vue": "html",
    ".twig": "html",
    ".blade.php": "html",
}

# Dependency manifest files
DEPENDENCY_FILES: set[str] = {
    "requirements.txt",
    "requirements-dev.txt",
    "requirements-test.txt",
    "package.json",
    "package-lock.json",
    "Pipfile",
    "pyproject.toml",
    "composer.json",
    "Gemfile",
    "Gemfile.lock",
    "Dockerfile",
    "docker-compose.yml",
    "docker-compose.yaml",
}


class BaseParser(ABC):
    """Abstract base class for all language parsers."""

    language: str = ""

    def parse(self, path: Path) -> Optional[ParsedFile]:
        """Read and parse a file, returning a ParsedFile or None on error."""
        try:
            content = self._read_file(path)
            if content is None:
                return None
            lines = content.splitlines()
            return self._parse(path, content, lines)
        except Exception as exc:
            logger.warning("Failed to parse %s: %s", path, exc)
            return None

    def _read_file(self, path: Path) -> Optional[str]:
        """Read file with encoding fallback."""
        for encoding in ("utf-8", "latin-1", "cp1252"):
            try:
                return path.read_text(encoding=encoding)
            except UnicodeDecodeError:
                continue
        logger.warning("Could not decode %s — skipping", path)
        return None

    @abstractmethod
    def _parse(self, path: Path, content: str, lines: list[str]) -> ParsedFile:
        """Language-specific parse logic."""
        ...

    def _extract_snippet(self, lines: list[str], line_num: int, context: int = 1) -> str:
        """Return a code snippet around a given 1-indexed line number."""
        start = max(0, line_num - 1 - context)
        end = min(len(lines), line_num + context)
        numbered = []
        for i, ln in enumerate(lines[start:end], start=start + 1):
            marker = "→ " if i == line_num else "  "
            numbered.append(f"{marker}{i:4d} │ {ln}")
        return "\n".join(numbered)
