"""Framework detector.

Identifies which web framework a project uses by inspecting imports,
config files, and dependency manifests.  The scanner then loads the
matching framework-specific rule set on top of the common rules.
"""
from __future__ import annotations

import json
import logging
import re
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)

# ── known frameworks ──────────────────────────────────────────────────────────

FRAMEWORK_DJANGO   = "django"
FRAMEWORK_FLASK    = "flask"
FRAMEWORK_FASTAPI  = "fastapi"
FRAMEWORK_LARAVEL  = "laravel"
FRAMEWORK_EXPRESS  = "express"
FRAMEWORK_NEXT     = "nextjs"
FRAMEWORK_UNKNOWN  = None


class FrameworkInfo:
    def __init__(self, name: str, version: Optional[str] = None) -> None:
        self.name    = name
        self.version = version

    def __repr__(self) -> str:
        v = f"@{self.version}" if self.version else ""
        return f"<Framework {self.name}{v}>"


# ── detection helpers ─────────────────────────────────────────────────────────

def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _grep(directory: Path, pattern: str, extensions: tuple[str, ...], max_files: int = 50) -> bool:
    """Return True if *pattern* appears in any of the first *max_files* matching files."""
    rx = re.compile(pattern)
    checked = 0
    for ext in extensions:
        for f in directory.rglob(f"*{ext}"):
            if checked >= max_files:
                return False
            if re.search(r"node_modules|vendor|\.git", str(f)):
                continue
            if rx.search(_read(f)):
                return True
            checked += 1
    return False


# ── per-framework detectors ───────────────────────────────────────────────────

def _detect_django(root: Path) -> Optional[FrameworkInfo]:
    # manage.py + INSTALLED_APPS is definitive
    if (root / "manage.py").exists():
        content = _read(root / "manage.py")
        if "django" in content.lower():
            return FrameworkInfo(FRAMEWORK_DJANGO)
    # settings.py with INSTALLED_APPS
    for settings in root.rglob("settings.py"):
        if "INSTALLED_APPS" in _read(settings):
            return FrameworkInfo(FRAMEWORK_DJANGO)
    # requirements.txt
    for req in root.glob("requirements*.txt"):
        if re.search(r"django", _read(req), re.IGNORECASE):
            return FrameworkInfo(FRAMEWORK_DJANGO)
    return None


def _detect_flask(root: Path) -> Optional[FrameworkInfo]:
    if _grep(root, r"from flask import|Flask\(__name__\)", (".py",)):
        return FrameworkInfo(FRAMEWORK_FLASK)
    for req in root.glob("requirements*.txt"):
        if re.search(r"^flask[>=\s]", _read(req), re.IGNORECASE | re.MULTILINE):
            return FrameworkInfo(FRAMEWORK_FLASK)
    return None


def _detect_fastapi(root: Path) -> Optional[FrameworkInfo]:
    if _grep(root, r"from fastapi import|FastAPI\(", (".py",)):
        return FrameworkInfo(FRAMEWORK_FASTAPI)
    return None


def _detect_laravel(root: Path) -> Optional[FrameworkInfo]:
    composer = root / "composer.json"
    if composer.exists():
        try:
            data = json.loads(_read(composer))
            deps = {**data.get("require", {}), **data.get("require-dev", {})}
            if "laravel/framework" in deps:
                return FrameworkInfo(FRAMEWORK_LARAVEL, deps["laravel/framework"])
        except json.JSONDecodeError:
            pass
    # artisan console script is definitive
    if (root / "artisan").exists():
        return FrameworkInfo(FRAMEWORK_LARAVEL)
    return None


def _detect_express(root: Path) -> Optional[FrameworkInfo]:
    pkg = root / "package.json"
    if pkg.exists():
        try:
            data = json.loads(_read(pkg))
            all_deps = {
                **data.get("dependencies", {}),
                **data.get("devDependencies", {}),
            }
            if "express" in all_deps:
                return FrameworkInfo(FRAMEWORK_EXPRESS, all_deps["express"])
        except json.JSONDecodeError:
            pass
    return None


def _detect_nextjs(root: Path) -> Optional[FrameworkInfo]:
    pkg = root / "package.json"
    if pkg.exists():
        try:
            data = json.loads(_read(pkg))
            deps = {**data.get("dependencies", {}), **data.get("devDependencies", {})}
            if "next" in deps:
                return FrameworkInfo(FRAMEWORK_NEXT, deps["next"])
        except json.JSONDecodeError:
            pass
    return None


# ── public API ────────────────────────────────────────────────────────────────

_DETECTORS = [
    _detect_django,
    _detect_flask,
    _detect_fastapi,
    _detect_laravel,
    _detect_express,
    _detect_nextjs,
]


def detect(root: Path) -> Optional[FrameworkInfo]:
    """Return the first positively identified framework, or None."""
    if not root.is_dir():
        root = root.parent
    for detector in _DETECTORS:
        try:
            info = detector(root)
            if info:
                logger.info("Detected framework: %s", info)
                return info
        except Exception as exc:
            logger.debug("Framework detector error: %s", exc)
    logger.debug("No framework detected in %s", root)
    return None


def rules_dir_for(framework: Optional[FrameworkInfo]) -> Optional[Path]:
    """Return the path to the framework-specific rules directory, or None."""
    if not framework:
        return None
    base = Path(__file__).parent.parent / "rules" / "frameworks"
    candidate = base / f"{framework.name}.yaml"
    return candidate if candidate.exists() else None
