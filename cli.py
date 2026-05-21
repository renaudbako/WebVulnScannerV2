#!/usr/bin/env python3
"""WebVulnScanner v2.0 — multi-language vulnerability scanner + dynamic analysis."""
from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path
from typing import Optional

from scanner.config import load_config, Config, ScanConfig
from scanner.core import Scanner
from scanner.models import ScanResult, Severity
from scanner.reporters.html_reporter import HTMLReporter
from scanner.reporters.json_reporter import JSONReporter
from scanner.reporters.sarif_reporter import SARIFReporter

# ── ANSI colours ──────────────────────────────────────────────────────────────
try:
    import colorama; colorama.init()
    _C = True
except ImportError:
    _C = sys.stdout.isatty()

R="\033[0m" if _C else ""; B="\033[1m" if _C else ""
RED="\033[91m" if _C else ""; ORANGE="\033[33m" if _C else ""
YELLOW="\033[93m" if _C else ""; GREEN="\033[92m" if _C else ""
CYAN="\033[96m" if _C else ""; MUTED="\033[90m" if _C else ""
BLUE="\033[94m" if _C else ""

_SC = {"CRITICAL": RED, "HIGH": ORANGE, "MEDIUM": YELLOW, "LOW": GREEN, "INFO": CYAN}

def _badge(sev: str) -> str:
    return f"{_SC.get(sev,'')}{B}[{sev:8s}]{R}"

# ── banner / summary ──────────────────────────────────────────────────────────

def _banner(target: Path, cfg: Config) -> None:
    diff  = f"  Diff   : {CYAN}{cfg.scan.diff}{R}\n" if cfg.scan.diff else ""
    cfile = f"  Config : {MUTED}{cfg.source_file}{R}\n" if cfg.source_file else ""
    print(f"""
{B}╔══════════════════════════════════════════════════════════╗
║        🛡  WebVulnScanner  v2.0                         ║
╚══════════════════════════════════════════════════════════╝{R}
  Target : {CYAN}{target}{R}
{diff}{cfile}""")

def _summary(result: ScanResult, suppressed: int = 0,
             comparison: Optional[dict] = None) -> None:
    s = result.summary()
    print(f"\n{B}{'─'*60}{R}\n  {B}SCAN SUMMARY{R}\n{'─'*60}")
    print(f"  Files scanned : {result.scanned_files}")
    print(f"  Duration      : {result.duration:.2f}s")
    print(f"  Total issues  : {B}{result.total_issues}{R}"
          + (f"  {MUTED}({suppressed} suppressed by baseline){R}" if suppressed else ""))
    print()
    for sev in ("CRITICAL","HIGH","MEDIUM","LOW","INFO"):
        cnt = s.get(sev, 0)
        col = _SC.get(sev, "")
        print(f"  {col}{sev:8s}{R}  {cnt:4d}  {col}{'█'*min(cnt,40)}{R}")
    if result.dependency_vulns:
        print(f"\n  {CYAN}DEP VULNS{R}  {len(result.dependency_vulns):4d}")
    if comparison:
        delta = comparison['delta_total']
        icon  = "▲" if delta > 0 else "▼" if delta < 0 else "="
        col   = RED if delta > 0 else GREEN if delta < 0 else MUTED
        print(f"\n  {B}Trend vs last scan:{R} {col}{icon} {abs(delta)} issues{R} "
              f"{MUTED}(was {comparison['previous_total']}){R}")
    print(f"{'─'*60}\n")

def _print_findings(result: ScanResult, verbose: bool = False,
                    new_only: Optional[list] = None) -> None:
    vulns = new_only if new_only is not None else result.vulnerabilities
    if not vulns:
        print(f"  {GREEN}✔  No{'  new' if new_only is not None else ''} code vulnerabilities.{R}\n")
    else:
        order = ["CRITICAL","HIGH","MEDIUM","LOW","INFO"]
        for v in sorted(vulns, key=lambda v: (order.index(v.severity.value),
                                               str(v.location.file), v.location.line)):
            print(f"  {_badge(v.severity.value)} {B}{v.name}{R} {MUTED}({v.rule_id}){R}")
            print(f"  {' '*11}{CYAN}{v.location.file}{R}{MUTED}:{v.location.line}{R}")
            print(f"  {' '*11}{v.message}")
            if verbose and v.location.snippet:
                for ln in v.location.snippet.splitlines():
                    print(f"  {MUTED}{ln}{R}")
            if v.fix:
                print(f"  {' '*11}{GREEN}Fix:{R} {v.fix.splitlines()[0]}")
            if v.cwe:
                print(f"  {' '*11}{MUTED}{v.cwe}{R}")
            print()
    if result.dependency_vulns:
        print(f"{B}  📦 Dependency Vulnerabilities{R}\n")
        for dv in result.dependency_vulns:
            col = _SC.get(dv.severity, MUTED)
            print(f"  {col}{B}[{dv.severity:8s}]{R} "
                  f"{B}{dv.dependency.name}@{dv.dependency.version}{R}")
            print(f"  {' '*11}{CYAN}{dv.vuln_id}{R}  {dv.summary}")
            if dv.fixed_version:
                print(f"  {' '*11}{GREEN}Upgrade to v{dv.fixed_version}{R}")
            print()

def _print_dynamic(dyn_result: object) -> None:
    from scanner.dynamic.runner import DynamicScanResult
    if not isinstance(dyn_result, DynamicScanResult):
        return
    s = dyn_result.summary()
    total = len(dyn_result.findings)
    print(f"\n{B}{'─'*60}{R}\n  {B}🌐 DYNAMIC SCAN SUMMARY{R}\n{'─'*60}")
    print(f"  Pages tested  : {dyn_result.pages_tested}")
    print(f"  Duration      : {dyn_result.duration:.1f}s")
    print(f"  Total findings: {B}{total}{R}\n")
    for sev in ("CRITICAL","HIGH","MEDIUM","LOW","INFO"):
        cnt = s.get(sev, 0)
        col = _SC.get(sev, "")
        if cnt:
            print(f"  {col}{sev:8s}{R}  {cnt:4d}  {col}{'█'*min(cnt,40)}{R}")
    print(f"{'─'*60}\n")
    order = ["CRITICAL","HIGH","MEDIUM","LOW","INFO"]
    for f in sorted(dyn_result.findings,
                    key=lambda f: (order.index(f.severity) if f.severity in order else 9, f.url)):
        print(f"  {_badge(f.severity)} {B}{f.name}{R} {MUTED}[{f.probe}]{R}")
        print(f"  {' '*11}{CYAN}{f.url}{R}  param={MUTED}{f.parameter}{R}")
        print(f"  {' '*11}{f.message}")
        print(f"  {' '*11}{GREEN}Fix:{R} {f.fix.splitlines()[0]}")
        if f.screenshot_path:
            print(f"  {' '*11}{MUTED}Screenshot: {f.screenshot_path}{R}")
        print()

# ── test-rules subcommand ──────────────────────────────────────────────────────

def cmd_test_rules(args: argparse.Namespace) -> int:
    """Run inline tests embedded in YAML rule files."""
    import re, yaml
    from pathlib import Path

    rules_dirs = [Path("rules")]
    if args.rules_dir:
        rules_dirs.append(Path(args.rules_dir))

    passed = failed = 0
    for d in rules_dirs:
        if not d.exists():
            continue
        for yaml_file in sorted(d.rglob("*.yaml")):
            try:
                data = yaml.safe_load(yaml_file.read_text()) or {}
            except Exception as exc:
                print(f"  {YELLOW}SKIP{R} {yaml_file}: {exc}")
                continue
            for rule in data.get("rules", []):
                rule_id = rule.get("id", "?")
                tests   = rule.get("tests", {})
                for lang, patterns in rule.get("patterns", {}).items():
                    compiled = []
                    for pat in patterns:
                        try:
                            compiled.append(re.compile(pat["regex"], re.IGNORECASE))
                        except re.error:
                            pass
                    for snippet in tests.get("match", []):
                        ok = any(rx.search(snippet) for rx in compiled)
                        if ok:
                            if not args.quiet:
                                print(f"  {GREEN}PASS{R} {rule_id} match: {snippet[:60]}")
                            passed += 1
                        else:
                            print(f"  {RED}FAIL{R} {rule_id} — expected MATCH but no pattern fired:")
                            print(f"       {MUTED}{snippet[:80]}{R}")
                            failed += 1
                    for snippet in tests.get("no_match", []):
                        ok = not any(rx.search(snippet) for rx in compiled)
                        if ok:
                            if not args.quiet:
                                print(f"  {GREEN}PASS{R} {rule_id} no_match: {snippet[:60]}")
                            passed += 1
                        else:
                            print(f"  {RED}FAIL{R} {rule_id} — expected NO match but pattern fired:")
                            print(f"       {MUTED}{snippet[:80]}{R}")
                            failed += 1

    print(f"\n  {B}Rule tests:{R} {GREEN}{passed} passed{R}, "
          f"{(RED if failed else GREEN)}{failed} failed{R}")
    return 1 if failed else 0

# ── arg parser ─────────────────────────────────────────────────────────────────

def _build_parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(
        prog="webvulnscanner",
        description="Multi-language web application vulnerability scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = root.add_subparsers(dest="command")

    # ── scan (default) ────────────────────────────────────────────────────────
    scan = sub.add_parser("scan", help="Run static (and optionally dynamic) analysis")
    scan.add_argument("target", type=Path, help="File or directory to scan")

    out = scan.add_argument_group("Output")
    out.add_argument("--html",  type=Path)
    out.add_argument("--json",  type=Path)
    out.add_argument("--sarif", type=Path)

    beh = scan.add_argument_group("Behaviour")
    beh.add_argument("--config",           type=Path, metavar="FILE")
    beh.add_argument("--no-deps",          action="store_true")
    beh.add_argument("--exclude",          metavar="PATTERN", action="append", default=[])
    beh.add_argument("--diff",             metavar="REF",
                     help="Only scan files changed since this git ref (e.g. HEAD~1)")
    beh.add_argument("--fail-on",          metavar="SEV",
                     choices=["CRITICAL","HIGH","MEDIUM","LOW","INFO"])
    beh.add_argument("--baseline",         type=Path, metavar="FILE",
                     help="Suppress findings in this baseline file")
    beh.add_argument("--update-baseline",  action="store_true",
                     help="Write current findings as the new baseline and exit")
    beh.add_argument("--notify",           metavar="URL",
                     help="Slack or HTTP webhook URL for notifications")
    beh.add_argument("--workers",          type=int, default=None,
                     help="Parallel worker threads (default: 4)")

    dyn = scan.add_argument_group("Dynamic analysis")
    dyn.add_argument("--dynamic",          metavar="URL",
                     help="Also run active probes against this live URL")
    dyn.add_argument("--browser",          default="chrome", choices=["chrome","firefox"])
    dyn.add_argument("--no-headless",      action="store_true")
    dyn.add_argument("--dyn-max-pages",    type=int, default=50)
    dyn.add_argument("--dyn-screenshot-dir", type=Path)
    dyn.add_argument("--dyn-auth",         metavar="JSON",
                     help='Auth config JSON, e.g. \'{"login_url":"/login",'
                          '"username":"admin","password":"secret"}\'')

    log = scan.add_argument_group("Logging")
    log.add_argument("-v","--verbose",  action="store_true")
    log.add_argument("-q","--quiet",    action="store_true")
    log.add_argument("--debug",         action="store_true")

    # ── test-rules ────────────────────────────────────────────────────────────
    tr = sub.add_parser("test-rules", help="Run inline tests inside YAML rule files")
    tr.add_argument("--rules-dir", type=str, default=None)
    tr.add_argument("-q","--quiet", action="store_true")

    # NOTE: bare invocation without a subcommand is not supported — argparse
    # treats unknown tokens as invalid subcommand choices.  The root-level
    # target positional was removed because its None default overwrote the
    # 'scan' subparser's target value in the shared namespace.
    root.add_argument("--html",  type=Path)
    root.add_argument("--json",  type=Path)
    root.add_argument("--sarif", type=Path)
    root.add_argument("--config",         type=Path)
    root.add_argument("--no-deps",        action="store_true")
    root.add_argument("--exclude",        metavar="PATTERN", action="append", default=[])
    root.add_argument("--diff",           metavar="REF")
    root.add_argument("--fail-on",        metavar="SEV",
                      choices=["CRITICAL","HIGH","MEDIUM","LOW","INFO"])
    root.add_argument("--baseline",       type=Path)
    root.add_argument("--update-baseline",action="store_true")
    root.add_argument("--notify",         metavar="URL")
    root.add_argument("--workers",        type=int, default=None)
    root.add_argument("--dynamic",        metavar="URL")
    root.add_argument("--browser",        default="chrome", choices=["chrome","firefox"])
    root.add_argument("--no-headless",    action="store_true")
    root.add_argument("--dyn-max-pages",  type=int, default=50)
    root.add_argument("--dyn-screenshot-dir", type=Path)
    root.add_argument("--dyn-auth",       metavar="JSON")
    root.add_argument("-v","--verbose",   action="store_true")
    root.add_argument("-q","--quiet",     action="store_true")
    root.add_argument("--debug",          action="store_true")

    return root

# ── gate ──────────────────────────────────────────────────────────────────────

def _should_fail(result: ScanResult, dyn_result, threshold: str) -> bool:
    order = ["INFO","LOW","MEDIUM","HIGH","CRITICAL"]
    min_s = order.index(threshold)
    for v in result.vulnerabilities:
        if order.index(v.severity.value) >= min_s:
            return True
    for dv in result.dependency_vulns:
        sev = dv.severity.upper()
        if sev in order and order.index(sev) >= min_s:
            return True
    if dyn_result:
        for f in getattr(dyn_result, "findings", []):
            if f.severity in order and order.index(f.severity) >= min_s:
                return True
    return False

# ── main ──────────────────────────────────────────────────────────────────────

def main(argv=None) -> int:
    parser = _build_parser()
    args   = parser.parse_args(argv)

    # Route subcommand
    if args.command == "test-rules":
        return cmd_test_rules(args)

    # If no subcommand and no target → show help
    if not getattr(args, "target", None) and not args.command:
        parser.print_help()
        return 0

    logging.basicConfig(
        level=logging.DEBUG if args.debug else (logging.WARNING if args.quiet else logging.INFO),
        format="%(levelname)-8s %(name)s — %(message)s",
    )

    target = args.target.resolve()
    if not target.exists():
        print(f"Error: target not found: {target}", file=sys.stderr)
        return 2

    cfg = load_config(target, explicit_path=args.config)

    # Apply CLI overrides
    if args.no_deps:       cfg.scan.skip_deps = True
    if args.exclude:       cfg.scan.exclude.extend(args.exclude)
    if args.diff:          cfg.scan.diff = args.diff
    if args.workers:       cfg.scan.workers = args.workers
    if args.notify:        cfg.notify.webhook = args.notify
    if args.update_baseline: cfg.baseline.update = True
    if args.baseline:      cfg.baseline.path = args.baseline

    fail_on  = args.fail_on  or cfg.gate.fail_on
    html_out = args.html  or cfg.output.html
    json_out = args.json  or cfg.output.json
    sarif_out= args.sarif or cfg.output.sarif

    if not args.quiet:
        _banner(target, cfg)

    # ── incremental diff ──────────────────────────────────────────────────────
    diff_files = None
    if cfg.scan.diff:
        from scanner.git_diff import repo_root, changed_files, current_commit, current_branch
        repo = repo_root(target)
        if repo:
            diff_files = changed_files(repo, cfg.scan.diff)
            if not args.quiet:
                print(f"  {BLUE}Incremental mode:{R} {len(diff_files)} changed files "
                      f"since {CYAN}{cfg.scan.diff}{R}\n")
        else:
            print(f"  {YELLOW}Warning:{R} --diff requires a git repository. Scanning all files.\n")

    # ── static scan ───────────────────────────────────────────────────────────
    with Scanner(config=cfg) as scanner:
        result = scanner.scan(target, diff_files=diff_files)

    # ── baseline ──────────────────────────────────────────────────────────────
    suppressed = 0
    from scanner.baseline import load_baseline
    baseline_path = cfg.baseline.path
    baseline = load_baseline(target, explicit=baseline_path)

    if cfg.baseline.update:
        baseline.save(result.vulnerabilities, target)
        print(f"  {GREEN}✔ Baseline updated{R} — {len(result.vulnerabilities)} findings "
              f"saved to {baseline.path}")
        return 0

    if baseline.size > 0:
        suppressed = baseline.suppressed_count(result.vulnerabilities)
        result.vulnerabilities = baseline.filter_new(result.vulnerabilities)
        if suppressed and not args.quiet:
            print(f"  {MUTED}Baseline: {suppressed} known finding(s) suppressed.{R}\n")

    # ── history / trend ───────────────────────────────────────────────────────
    comparison = None
    if cfg.history.enabled:
        from scanner.history import ScanHistory
        db_path = cfg.history.db_path or (
            (target if target.is_dir() else target.parent) / ".vulnscanner.db"
        )
        try:
            history = ScanHistory(db_path)
            comparison = history.compare(result)
            new_findings = history.new_findings(result)

            # Record git metadata if available
            git_commit = git_branch = None
            try:
                from scanner.git_diff import current_commit, current_branch, repo_root
                repo = repo_root(target)
                if repo:
                    git_commit = current_commit(repo)
                    git_branch = current_branch(repo)
            except Exception:
                pass

            history.record(result, git_commit=git_commit, git_branch=git_branch)
        except Exception as exc:
            logger.warning("History error: %s", exc)
            new_findings = result.vulnerabilities

    else:
        new_findings = result.vulnerabilities

    # ── console output ────────────────────────────────────────────────────────
    if not args.quiet:
        _summary(result, suppressed=suppressed, comparison=comparison)
        _print_findings(result, verbose=args.verbose,
                        new_only=new_findings if comparison else None)

    # ── dynamic analysis ──────────────────────────────────────────────────────
    dyn_result = None
    dyn_url = args.dynamic or (cfg.dynamic.target_url if cfg.dynamic.enabled else None)
    if dyn_url:
        from scanner.dynamic.runner import DynamicScanner
        dyn_auth = None
        if args.dyn_auth:
            try:
                dyn_auth = json.loads(args.dyn_auth)
            except json.JSONDecodeError as exc:
                print(f"  {YELLOW}Warning:{R} --dyn-auth JSON parse error: {exc}")

        if not args.quiet:
            print(f"\n{B}  🌐 Starting dynamic analysis → {CYAN}{dyn_url}{R}\n")

        dyn_scanner = DynamicScanner(
            target_url=dyn_url,
            use_browser=not args.no_headless or cfg.dynamic.enabled,
            browser_name=args.browser or cfg.dynamic.browser,
            headless=not args.no_headless,
            max_pages=args.dyn_max_pages or cfg.dynamic.max_pages,
            timeout=cfg.dynamic.timeout,
            workers=cfg.dynamic.workers,
            auth=dyn_auth or cfg.dynamic.auth,
            screenshot_dir=args.dyn_screenshot_dir or cfg.dynamic.screenshot_dir,
        )
        dyn_result = dyn_scanner.run()

        if not args.quiet:
            _print_dynamic(dyn_result)

    # ── write reports ─────────────────────────────────────────────────────────
    if html_out:
        HTMLReporter().write(result, html_out, dynamic_result=dyn_result)
        print(f"  📄 HTML  → {html_out}")
    if json_out:
        JSONReporter().write(result, json_out, dynamic_result=dyn_result)
        print(f"  📄 JSON  → {json_out}")
    if sarif_out:
        SARIFReporter().write(result, sarif_out)
        print(f"  📄 SARIF → {sarif_out}")

    # ── webhook notification ──────────────────────────────────────────────────
    if cfg.notify.webhook:
        from scanner.notifier import WebhookNotifier
        WebhookNotifier(cfg.notify.webhook).notify(result, comparison=comparison)

    # ── exit gate ─────────────────────────────────────────────────────────────
    if fail_on and _should_fail(result, dyn_result, fail_on):
        print(f"\n  {RED}{B}✖ Security gate failed — {fail_on}+ issues found.{R}",
              file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())