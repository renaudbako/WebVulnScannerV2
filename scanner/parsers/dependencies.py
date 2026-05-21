"""Dependency manifest parsers.

Supports:
  - requirements.txt / requirements-*.txt  (PyPI)
  - package.json                           (npm)
  - Pipfile                                (PyPI via Pipenv)
  - pyproject.toml                         (PyPI via Poetry/PDM/Hatch)
  - composer.json                          (Packagist)
  - Gemfile.lock                           (RubyGems)
  - Dockerfile                             (base images + apt packages)
  - docker-compose.yml / .yaml            (image references)
"""
from __future__ import annotations

import json
import re
import logging
from pathlib import Path
from typing import List

from scanner.models import Dependency

logger = logging.getLogger(__name__)


# ── helpers ───────────────────────────────────────────────────────────────────

def _clean_version(raw: str) -> str:
    """Strip leading operator characters from a version string."""
    return re.sub(r"^[^0-9a-zA-Z]*", "", raw.split(",")[0]).strip()


# ── per-file parsers ──────────────────────────────────────────────────────────

def parse_requirements_txt(path: Path) -> List[Dependency]:
    """Parse a pip requirements file."""
    deps: List[Dependency] = []
    content = path.read_text(encoding="utf-8", errors="replace")
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", "-", "git+", "http")):
            continue
        # strip extras like package[extra]==1.0.0
        line = re.sub(r"\[.*?\]", "", line)
        m = re.match(r"([A-Za-z0-9_.\-]+)\s*([=><~!]{1,2}\s*[^\s;#]+)?", line)
        if m:
            name = m.group(1).strip()
            ver_raw = (m.group(2) or "").strip()
            version = _clean_version(ver_raw) if ver_raw else "UNKNOWN"
            deps.append(Dependency(name=name, version=version, ecosystem="PyPI",
                                   source_file=str(path)))
    return deps


def parse_package_json(path: Path) -> List[Dependency]:
    """Parse npm/yarn package.json."""
    deps: List[Dependency] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        logger.warning("Could not parse %s: %s", path, exc)
        return deps

    for section in ("dependencies", "devDependencies", "peerDependencies"):
        for name, version_spec in data.get(section, {}).items():
            version = _clean_version(str(version_spec))
            deps.append(Dependency(name=name, version=version, ecosystem="npm",
                                   source_file=str(path)))
    return deps


def parse_pipfile(path: Path) -> List[Dependency]:
    """Parse a Pipenv Pipfile (TOML-like but often informal)."""
    deps: List[Dependency] = []
    try:
        import tomllib  # Python 3.11+
    except ImportError:
        try:
            import tomli as tomllib  # type: ignore
        except ImportError:
            logger.debug("tomllib not available — parsing Pipfile with regex")
            return _parse_pipfile_regex(path)

    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
        for section in ("packages", "dev-packages"):
            for name, spec in data.get(section, {}).items():
                if isinstance(spec, str):
                    version = _clean_version(spec)
                elif isinstance(spec, dict):
                    version = _clean_version(spec.get("version", "UNKNOWN"))
                else:
                    version = "UNKNOWN"
                deps.append(Dependency(name=name, version=version, ecosystem="PyPI",
                                       source_file=str(path)))
    except Exception as exc:
        logger.warning("Pipfile parse error: %s", exc)
    return deps


def _parse_pipfile_regex(path: Path) -> List[Dependency]:
    deps: List[Dependency] = []
    content = path.read_text(encoding="utf-8", errors="replace")
    in_section = False
    for line in content.splitlines():
        stripped = line.strip()
        if stripped in ("[packages]", "[dev-packages]"):
            in_section = True
            continue
        if stripped.startswith("["):
            in_section = False
        if in_section and "=" in stripped and not stripped.startswith("#"):
            name, _, ver_raw = stripped.partition("=")
            version = _clean_version(ver_raw.strip().strip('"\''))
            deps.append(Dependency(name=name.strip(), version=version,
                                   ecosystem="PyPI", source_file=str(path)))
    return deps


def parse_pyproject_toml(path: Path) -> List[Dependency]:
    """Parse PEP 517/518 pyproject.toml (Poetry, PDM, Hatch, etc.)."""
    deps: List[Dependency] = []
    try:
        import tomllib
    except ImportError:
        try:
            import tomli as tomllib  # type: ignore
        except ImportError:
            logger.debug("tomllib not available — skipping pyproject.toml")
            return deps

    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        logger.warning("pyproject.toml parse error: %s", exc)
        return deps

    # Poetry-style [tool.poetry.dependencies]
    poetry_deps = data.get("tool", {}).get("poetry", {})
    for section in ("dependencies", "dev-dependencies"):
        for name, spec in poetry_deps.get(section, {}).items():
            if name.lower() == "python":
                continue
            if isinstance(spec, str):
                version = _clean_version(spec)
            elif isinstance(spec, dict):
                version = _clean_version(spec.get("version", "UNKNOWN"))
            else:
                version = "UNKNOWN"
            deps.append(Dependency(name=name, version=version, ecosystem="PyPI",
                                   source_file=str(path)))

    # PEP 508 style [project.dependencies]
    for dep_str in data.get("project", {}).get("dependencies", []):
        m = re.match(r"([A-Za-z0-9_.\-]+)\s*([>=<!~]{1,2}\s*[^\s,;]+)?", dep_str)
        if m:
            name = m.group(1)
            version = _clean_version(m.group(2) or "UNKNOWN")
            deps.append(Dependency(name=name, version=version, ecosystem="PyPI",
                                   source_file=str(path)))
    return deps


def parse_composer_json(path: Path) -> List[Dependency]:
    """Parse PHP Composer composer.json."""
    deps: List[Dependency] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        logger.warning("composer.json parse error: %s", exc)
        return deps

    for section in ("require", "require-dev"):
        for name, version_spec in data.get(section, {}).items():
            if name == "php":
                continue
            version = _clean_version(str(version_spec))
            deps.append(Dependency(name=name, version=version, ecosystem="Packagist",
                                   source_file=str(path)))
    return deps


def parse_gemfile_lock(path: Path) -> List[Dependency]:
    """Parse Ruby Gemfile.lock."""
    deps: List[Dependency] = []
    content = path.read_text(encoding="utf-8", errors="replace")
    in_gems = False
    for line in content.splitlines():
        if line.strip() == "GEM":
            in_gems = True
            continue
        if line.strip() in ("PLATFORMS", "DEPENDENCIES", "BUNDLED WITH"):
            in_gems = False
        if in_gems:
            m = re.match(r"^\s{4}([a-zA-Z0-9_\-]+)\s+\(([^)]+)\)", line)
            if m:
                deps.append(Dependency(name=m.group(1), version=m.group(2),
                                       ecosystem="RubyGems", source_file=str(path)))
    return deps


def parse_dockerfile(path: Path) -> List[Dependency]:
    """Extract base images and apt/apk packages from a Dockerfile."""
    deps: List[Dependency] = []
    content = path.read_text(encoding="utf-8", errors="replace")

    # FROM image:tag  or  FROM image:tag AS alias
    for m in re.finditer(r"^FROM\s+([^\s]+)", content, re.MULTILINE | re.IGNORECASE):
        image_ref = m.group(1)
        if ":" in image_ref:
            name, version = image_ref.rsplit(":", 1)
        else:
            name, version = image_ref, "latest"
        deps.append(Dependency(name=name, version=version,
                               ecosystem="Docker", source_file=str(path)))

    # RUN apt-get install / apk add
    apt_re = re.compile(r"apt(?:-get)?\s+install[^\\;]*?((?:[a-z0-9][a-z0-9\-\.]+\s*)+)",
                        re.IGNORECASE)
    apk_re = re.compile(r"apk\s+add[^\\;]*?((?:[a-z0-9][a-z0-9\-\.]+\s*)+)",
                        re.IGNORECASE)
    for pattern in (apt_re, apk_re):
        for m in pattern.finditer(content):
            for pkg in m.group(1).split():
                pkg = pkg.strip().strip("\\")
                if pkg and not pkg.startswith("-"):
                    deps.append(Dependency(name=pkg, version="UNKNOWN",
                                           ecosystem="OS", source_file=str(path)))
    return deps


def parse_docker_compose(path: Path) -> List[Dependency]:
    """Extract service image references from docker-compose files."""
    deps: List[Dependency] = []
    content = path.read_text(encoding="utf-8", errors="replace")
    for m in re.finditer(r"image:\s*['\"]?([^\s'\"]+)['\"]?", content):
        image_ref = m.group(1)
        if ":" in image_ref:
            name, version = image_ref.rsplit(":", 1)
        else:
            name, version = image_ref, "latest"
        deps.append(Dependency(name=name, version=version,
                               ecosystem="Docker", source_file=str(path)))
    return deps


# ── public dispatcher ─────────────────────────────────────────────────────────

_PARSERS = {
    "requirements.txt":     parse_requirements_txt,
    "package.json":          parse_package_json,
    "Pipfile":               parse_pipfile,
    "pyproject.toml":        parse_pyproject_toml,
    "composer.json":         parse_composer_json,
    "Gemfile.lock":          parse_gemfile_lock,
    "Dockerfile":            parse_dockerfile,
    "docker-compose.yml":    parse_docker_compose,
    "docker-compose.yaml":   parse_docker_compose,
}


def parse_dependency_file(path: Path) -> List[Dependency]:
    """Route a manifest file to its appropriate parser.  Returns [] on miss."""
    name = path.name
    # Handle requirements-dev.txt, requirements-test.txt, etc.
    if name.startswith("requirements") and name.endswith(".txt"):
        return parse_requirements_txt(path)
    parser = _PARSERS.get(name)
    if parser:
        try:
            return parser(path)
        except Exception as exc:
            logger.warning("Dependency parse error (%s): %s", path, exc)
    return []
