"""HTML and CSS file parser."""
from __future__ import annotations
import re
from pathlib import Path

from scanner.models import ParsedFile
from scanner.parsers.base import BaseParser


class HTMLParser(BaseParser):
    """Parser for HTML, HTM, Vue, and Twig template files."""

    language = "html"

    _SCRIPT_TAG_RE = re.compile(
        r"""<script(?P<attrs>[^>]*)>(?P<body>.*?)</script>""",
        re.DOTALL | re.IGNORECASE,
    )
    _INLINE_EVENT_RE = re.compile(
        r"""\s(on\w+)\s*=\s*['"]([^'"]*?)['"]""",
        re.IGNORECASE,
    )
    _META_RE = re.compile(
        r"""<meta\s+(?P<attrs>[^>]+)>""",
        re.IGNORECASE,
    )
    _FORM_ACTION_RE = re.compile(
        r"""<form\s[^>]*action\s*=\s*['"]([^'"]+)['"]""",
        re.IGNORECASE,
    )
    _HREF_JS_RE = re.compile(
        r"""href\s*=\s*['"]javascript:""",
        re.IGNORECASE,
    )
    _IFRAME_RE = re.compile(r"""<iframe\s""", re.IGNORECASE)
    _INPUT_RE = re.compile(r"""<input\s[^>]*type\s*=\s*['"]?password['"]?""", re.IGNORECASE)

    def _parse(self, path: Path, content: str, lines: list[str]) -> ParsedFile:
        metadata: dict = {
            "inline_scripts": [],
            "inline_events": [],
            "meta_tags": [],
            "form_actions": [],
            "javascript_hrefs": [],
            "iframes": [],
            "password_inputs": [],
            "has_csp": False,
        }

        # Inline <script> blocks
        for m in self._SCRIPT_TAG_RE.finditer(content):
            line_num = content[: m.start()].count("\n") + 1
            metadata["inline_scripts"].append(
                {"line": line_num, "body": m.group("body")[:200]}
            )

        # Inline event handlers like onclick="..."
        for m in self._INLINE_EVENT_RE.finditer(content):
            line_num = content[: m.start()].count("\n") + 1
            metadata["inline_events"].append(
                {"event": m.group(1), "value": m.group(2), "line": line_num}
            )

        # Meta tags — detect CSP
        for m in self._META_RE.finditer(content):
            attrs = m.group("attrs")
            if "content-security-policy" in attrs.lower():
                metadata["has_csp"] = True
            line_num = content[: m.start()].count("\n") + 1
            metadata["meta_tags"].append({"attrs": attrs, "line": line_num})

        # Form actions
        for m in self._FORM_ACTION_RE.finditer(content):
            line_num = content[: m.start()].count("\n") + 1
            metadata["form_actions"].append({"action": m.group(1), "line": line_num})

        # javascript: href pseudo-protocol
        for m in self._HREF_JS_RE.finditer(content):
            line_num = content[: m.start()].count("\n") + 1
            metadata["javascript_hrefs"].append({"line": line_num})

        # Iframes
        for m in self._IFRAME_RE.finditer(content):
            line_num = content[: m.start()].count("\n") + 1
            metadata["iframes"].append({"line": line_num})

        # Password inputs without autocomplete="off"
        for m in self._INPUT_RE.finditer(content):
            tag = m.group(0)
            line_num = content[: m.start()].count("\n") + 1
            metadata["password_inputs"].append(
                {"line": line_num, "has_autocomplete": "autocomplete" in tag.lower()}
            )

        return ParsedFile(
            path=path,
            language=self.language,
            content=content,
            lines=lines,
            metadata=metadata,
        )


class CSSParser(BaseParser):
    """Parser for CSS files (looks for embedded expressions / data URIs)."""

    language = "css"

    def _parse(self, path: Path, content: str, lines: list[str]) -> ParsedFile:
        metadata: dict = {
            "data_uris": [],
            "expression_calls": [],
        }
        # IE-era expression() — potential XSS vector in old IE
        for m in re.finditer(r"expression\s*\(", content, re.IGNORECASE):
            line_num = content[: m.start()].count("\n") + 1
            metadata["expression_calls"].append({"line": line_num})

        for m in re.finditer(r"url\(\s*data:", content, re.IGNORECASE):
            line_num = content[: m.start()].count("\n") + 1
            metadata["data_uris"].append({"line": line_num})

        return ParsedFile(
            path=path,
            language=self.language,
            content=content,
            lines=lines,
            metadata=metadata,
        )
