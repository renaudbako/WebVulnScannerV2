"""Configuration loader — reads .vulnscanner.yaml and merges with defaults.

Full example .vulnscanner.yaml
-------------------------------
scan:
  exclude: ["*.min.js", "node_modules/**"]
  max_file_kb: 1024
  skip_deps: false
  diff: null               # git ref, e.g. "HEAD~1" or "main"
  workers: 4               # parallel file workers

gate:
  fail_on: HIGH

rules:
  disable: []
  extra_rules_dir: ./custom-rules

baseline:
  path: vulnscanner-baseline.json
  update: false            # set true to write a new baseline this run

history:
  enabled: true
  db_path: .vulnscanner.db

output:
  html:  reports/security.html
  json:  reports/security.json
  sarif: reports/security.sarif

notify:
  webhook: null            # slack:// or https:// webhook URL

dynamic:
  enabled: false
  target_url: null         # e.g. http://localhost:8000
  browser: chrome          # chrome | firefox
  headless: true
  max_pages: 50
  max_depth: 3
  timeout: 10
  workers: 4
  screenshot_dir: null
  auth:
    login_url: null
    username_field: username
    password_field: password
    username: null
    password: null
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

import yaml

logger = logging.getLogger(__name__)
_CONFIG_FILENAME = ".vulnscanner.yaml"


@dataclass
class ScanConfig:
    exclude:     List[str]     = field(default_factory=list)
    max_file_kb: int           = 1024
    skip_deps:   bool          = False
    diff:        Optional[str] = None   # git ref for incremental scanning
    workers:     int           = 4


@dataclass
class GateConfig:
    fail_on: Optional[str] = None


@dataclass
class RulesConfig:
    disable:        List[str]      = field(default_factory=list)
    extra_rules_dir: Optional[Path] = None


@dataclass
class BaselineConfig:
    path:   Optional[Path] = None
    update: bool           = False


@dataclass
class HistoryConfig:
    enabled: bool          = True
    db_path: Optional[Path] = None


@dataclass
class OutputConfig:
    html:  Optional[Path] = None
    json:  Optional[Path] = None
    sarif: Optional[Path] = None


@dataclass
class NotifyConfig:
    webhook: Optional[str] = None


@dataclass
class DynamicConfig:
    enabled:        bool            = False
    target_url:     Optional[str]   = None
    browser:        str             = "chrome"
    headless:       bool            = True
    max_pages:      int             = 50
    max_depth:      int             = 3
    timeout:        int             = 10
    workers:        int             = 4
    screenshot_dir: Optional[Path]  = None
    auth:           Optional[Dict]  = None


@dataclass
class Config:
    scan:     ScanConfig     = field(default_factory=ScanConfig)
    gate:     GateConfig     = field(default_factory=GateConfig)
    rules:    RulesConfig    = field(default_factory=RulesConfig)
    baseline: BaselineConfig = field(default_factory=BaselineConfig)
    history:  HistoryConfig  = field(default_factory=HistoryConfig)
    output:   OutputConfig   = field(default_factory=OutputConfig)
    notify:   NotifyConfig   = field(default_factory=NotifyConfig)
    dynamic:  DynamicConfig  = field(default_factory=DynamicConfig)
    source_file: Optional[Path] = None

    @property
    def max_file_bytes(self) -> int:
        return self.scan.max_file_kb * 1024

    @property
    def disabled_rules(self) -> set[str]:
        return set(self.rules.disable)


def load_config(
    target:        Path,
    explicit_path: Optional[Path] = None,
) -> Config:
    candidates = []
    if explicit_path:
        candidates.append(explicit_path)
    if target.is_dir():
        candidates.append(target / _CONFIG_FILENAME)
    candidates.append(Path.cwd() / _CONFIG_FILENAME)

    for path in candidates:
        if path.exists():
            try:
                return _parse(path)
            except Exception as exc:
                logger.warning("Could not load config %s: %s", path, exc)
    return Config()


def _parse(path: Path) -> Config:
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    logger.info("Loaded config from %s", path)

    sc  = raw.get("scan",     {}) or {}
    ga  = raw.get("gate",     {}) or {}
    ru  = raw.get("rules",    {}) or {}
    bl  = raw.get("baseline", {}) or {}
    hi  = raw.get("history",  {}) or {}
    ou  = raw.get("output",   {}) or {}
    no  = raw.get("notify",   {}) or {}
    dy  = raw.get("dynamic",  {}) or {}
    dy_auth = dy.get("auth",  {}) or {}

    extra = ru.get("extra_rules_dir")
    ss    = dy.get("screenshot_dir")
    bl_p  = bl.get("path")
    hi_p  = hi.get("db_path")

    return Config(
        source_file=path,
        scan=ScanConfig(
            exclude=sc.get("exclude", []),
            max_file_kb=int(sc.get("max_file_kb", 1024)),
            skip_deps=bool(sc.get("skip_deps", False)),
            diff=sc.get("diff"),
            workers=int(sc.get("workers", 4)),
        ),
        gate=GateConfig(fail_on=ga.get("fail_on")),
        rules=RulesConfig(
            disable=ru.get("disable", []),
            extra_rules_dir=Path(extra) if extra else None,
        ),
        baseline=BaselineConfig(
            path=Path(bl_p) if bl_p else None,
            update=bool(bl.get("update", False)),
        ),
        history=HistoryConfig(
            enabled=bool(hi.get("enabled", True)),
            db_path=Path(hi_p) if hi_p else None,
        ),
        output=OutputConfig(
            html=Path(ou["html"])   if ou.get("html")  else None,
            json=Path(ou["json"])   if ou.get("json")  else None,
            sarif=Path(ou["sarif"]) if ou.get("sarif") else None,
        ),
        notify=NotifyConfig(webhook=no.get("webhook")),
        dynamic=DynamicConfig(
            enabled=bool(dy.get("enabled", False)),
            target_url=dy.get("target_url"),
            browser=dy.get("browser", "chrome"),
            headless=bool(dy.get("headless", True)),
            max_pages=int(dy.get("max_pages", 50)),
            max_depth=int(dy.get("max_depth", 3)),
            timeout=int(dy.get("timeout", 10)),
            workers=int(dy.get("workers", 4)),
            screenshot_dir=Path(ss) if ss else None,
            auth={k: v for k, v in dy_auth.items() if v} or None,
        ),
    )
