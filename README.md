# 🛡 WebVulnScanner v2.0 by Kron0sA9

A multi-language static (and optional dynamic) vulnerability scanner for web application source code. It detects injection flaws, secrets, insecure practices, and vulnerable dependencies across Python, PHP, JavaScript, HTML, and more.

---

## Table of Contents

- [Requirements](#requirements)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [Commands](#commands)
  - [scan](#scan)
  - [test-rules](#test-rules)
- [All CLI Flags](#all-cli-flags)
- [Output Formats](#output-formats)
- [Configuration File](#configuration-file)
- [Baselines (Noise Suppression)](#baselines-noise-suppression)
- [Incremental Scanning (Git Diff)](#incremental-scanning-git-diff)
- [Dynamic Analysis](#dynamic-analysis)
- [Dependency Scanning](#dependency-scanning)
- [Built-in Rules](#built-in-rules)
- [Writing Custom Rules](#writing-custom-rules)
- [CI/CD Integration](#cicd-integration)
- [Exit Codes](#exit-codes)
- [Bug Fix in This Version](#bug-fix-in-this-version)

---

## Requirements

- Python 3.9 or newer
- pip

Dynamic analysis (optional) additionally requires:
- Google Chrome or Firefox
- `selenium` Python package

---

## Installation

```bash
# 1. Clone or unzip the project
cd webvulnscanner

# 2. Install dependencies
pip install -r requirements.txt

# Windows only (colour output) — already in requirements.txt
pip install colorama
```

To use the `webvulnscanner` command directly instead of `python cli.py`, install the package:

```bash
pip install -e .
```

---

## Quick Start

```bash
# Scan a directory and print findings to the terminal
python cli.py scan ./my-project

# Scan a single file
python cli.py scan ./app/views.py

# Scan and export an HTML report
python cli.py scan ./my-project --html report.html

# Scan and fail the process if any HIGH or CRITICAL issues are found
python cli.py scan ./my-project --fail-on HIGH
```

---

## Commands

### scan

Runs static analysis (and optionally dynamic analysis) on a target file or directory.

```
python cli.py scan <target> [options]
```

`<target>` is required — it must be a path to a file or a directory. Directories are scanned recursively.

### test-rules

Runs the inline tests embedded inside the YAML rule files to verify all regex patterns are working correctly. Useful after editing or adding rules.

```bash
python cli.py test-rules

# Also test rules in a custom directory
python cli.py test-rules --rules-dir ./custom-rules

# Suppress passing output (only show failures)
python cli.py test-rules --quiet
```

---

## All CLI Flags

### Output

| Flag | Description |
|------|-------------|
| `--html PATH` | Write an HTML report to `PATH` |
| `--json PATH` | Write a JSON report to `PATH` |
| `--sarif PATH` | Write a SARIF report to `PATH` (for GitHub Code Scanning) |

### Behaviour

| Flag | Description |
|------|-------------|
| `--config FILE` | Use a specific config file instead of auto-detecting `.vulnscanner.yaml` |
| `--no-deps` | Skip the OSV dependency vulnerability API call (faster, works offline) |
| `--exclude PATTERN` | Glob pattern to exclude (can be repeated, e.g. `--exclude "*.min.js" --exclude "node_modules/**"`) |
| `--diff REF` | Only scan files changed since a git ref, e.g. `--diff main` or `--diff HEAD~1` |
| `--fail-on SEV` | Exit with code 1 if any finding meets or exceeds this severity. Options: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`, `NONE` |
| `--baseline FILE` | Load a baseline file to suppress known findings |
| `--update-baseline` | Write the current findings as the new baseline and exit |
| `--notify URL` | Send a summary to a Slack or HTTP webhook after scanning |
| `--workers N` | Number of parallel worker threads (default: auto) |

### Dynamic Analysis

| Flag | Description |
|------|-------------|
| `--dynamic URL` | Enable dynamic analysis against a running app at `URL` |
| `--browser chrome\|firefox` | Browser to use for dynamic analysis (default: `chrome`) |
| `--no-headless` | Run the browser in non-headless mode (visible window) |
| `--dyn-max-pages N` | Maximum pages to crawl during dynamic analysis (default: 50) |
| `--dyn-screenshot-dir PATH` | Save a screenshot for each dynamic finding to this directory |
| `--dyn-auth JSON` | JSON string of login credentials for authenticated scanning |

### Logging

| Flag | Description |
|------|-------------|
| `-v`, `--verbose` | Print code snippets alongside each finding |
| `-q`, `--quiet` | Suppress all output except errors and the final summary |
| `--debug` | Enable debug-level logging (very verbose) |

---

## Output Formats

### Terminal (default)

Findings are printed to stdout in colour, grouped by severity (CRITICAL → INFO), with file path, line number, a short message, a suggested fix, and CWE reference.

### HTML (`--html`)

A standalone, self-contained HTML file with a filterable findings table and a severity chart. Open in any browser — no server required.

```bash
python cli.py scan ./src --html reports/security.html
```

### JSON (`--json`)

Machine-readable output with the full finding details and a summary block.

```bash
python cli.py scan ./src --json reports/security.json
```

### SARIF (`--sarif`)

Standard SARIF 2.1.0 format for direct upload to GitHub Code Scanning or other SAST tools.

```bash
python cli.py scan ./src --sarif reports/security.sarif
```

You can combine all three in one run:

```bash
python cli.py scan ./src \
  --html  reports/security.html \
  --json  reports/security.json \
  --sarif reports/security.sarif
```

---

## Configuration File

Drop a `.vulnscanner.yaml` file in your project root (next to `cli.py`, or in the scan target directory) and it will be picked up automatically. All fields are optional.

```yaml
# .vulnscanner.yaml

scan:
  exclude:
    - "*.min.js"
    - "node_modules/**"
    - "vendor/**"
    - "dist/**"
    - ".git/**"
  max_file_kb: 1024   # skip files larger than 1 MB
  skip_deps: false    # set true to skip OSV dependency lookups

gate:
  fail_on: HIGH       # fail CI on HIGH or CRITICAL findings

rules:
  disable: []         # list rule IDs here to suppress them globally
  # extra_rules_dir: ./custom-rules

output:
  # Uncomment to always generate these without passing CLI flags:
  # html:  reports/security.html
  # json:  reports/security.json
  # sarif: reports/security.sarif
```

CLI flags override config file values when both are present.

---

## Baselines (Noise Suppression)

Baselines let you acknowledge existing findings so the scanner only alerts you to new issues.

**Create a baseline from the current findings:**

```bash
python cli.py scan ./src --update-baseline
# Creates .vulnscanner-baseline.json in the project root
```

**Scan using the baseline (suppress known issues):**

```bash
python cli.py scan ./src --baseline .vulnscanner-baseline.json
```

Only findings that are absent from the baseline will be reported. The suppressed count appears in the summary line.

**Use a custom baseline path:**

```bash
python cli.py scan ./src --baseline ./baselines/sprint-12.json
```

---

## Incremental Scanning (Git Diff)

In large repositories you can limit the scan to only files that have changed since a given git ref, which is significantly faster in CI.

```bash
# Only scan files changed since branching from main
python cli.py scan ./src --diff main

# Only scan files changed in the last commit
python cli.py scan ./src --diff HEAD~1

# Only scan files changed in the last 5 commits
python cli.py scan ./src --diff HEAD~5
```

The scanner falls back to a full scan automatically if the target is not inside a git repository.

---

## Dynamic Analysis

Dynamic analysis crawls a running web application with a real browser and actively probes for reflected XSS, open redirects, and other runtime vulnerabilities. It requires the target app to be running and `selenium` to be installed.

```bash
pip install selenium
```

**Basic dynamic scan:**

```bash
python cli.py scan ./src --dynamic http://localhost:3000
```

**With authenticated scanning:**

The `--dyn-auth` value is a JSON string with `url`, `username_field`, `password_field`, `username`, and `password` keys:

```bash
python cli.py scan ./src \
  --dynamic http://localhost:3000 \
  --dyn-auth '{"url":"/login","username_field":"email","password_field":"password","username":"test@example.com","password":"testpass"}'
```

**With screenshots:**

```bash
python cli.py scan ./src \
  --dynamic http://localhost:3000 \
  --dyn-screenshot-dir ./screenshots
```

**Using Firefox:**

```bash
python cli.py scan ./src \
  --dynamic http://localhost:3000 \
  --browser firefox
```

---

## Dependency Scanning

When the scan target contains a `requirements.txt`, `package.json`, `composer.json`, or similar dependency manifest, the scanner queries the [OSV (Open Source Vulnerabilities)](https://osv.dev) API and reports vulnerable packages alongside code findings.

To skip this check (for offline use or faster scans):

```bash
python cli.py scan ./src --no-deps
```

Or set `skip_deps: true` in `.vulnscanner.yaml`.

---

## Built-in Rules

Rules are defined in YAML files inside the `rules/` directory.

| Rule ID | Name | Severity |
|---------|------|----------|
| `SQLI-001` | SQL Injection via String Concatenation | CRITICAL |
| `SQLI-002` | Use of Deprecated/Unsafe MySQL Functions | HIGH |
| `XSS-001` | Reflected XSS — Unsanitized Output | HIGH |
| `XSS-002` | DOM-Based XSS Sink | HIGH |
| `SEC-001` | Hardcoded Password | HIGH |
| `CSRF-001` | Missing CSRF Protection | HIGH |
| `SSRF-001` | Server-Side Request Forgery | HIGH |
| `REDIRECT-001` | Open Redirect | MEDIUM |
| `XXE-001` | XML External Entity Injection | HIGH |
| `HEADER-001` | Missing Security Headers | MEDIUM |
| `SQLI-NOSQL-001` | NoSQL Injection | HIGH |
| `ICMD-001` | Command Injection | CRITICAL |
| `IFILE-001` | Insecure File Upload / Inclusion | HIGH |
| `IDESER-001` | Unsafe Deserialization | HIGH |
| `ICRYPTO-001` | Weak Cryptography | MEDIUM |
| `ICRYPTO-002` | Hardcoded Cryptographic Key | HIGH |
| `IDEBUG-001` | Debug Mode Enabled in Production | MEDIUM |
| `IPATH-001` | Path Traversal | HIGH |

To disable a specific rule, add its ID to the `rules.disable` list in `.vulnscanner.yaml`.

---

## Writing Custom Rules

Create a YAML file anywhere (e.g. `./custom-rules/my-rules.yaml`) and point the scanner to it:

```yaml
# custom-rules/my-rules.yaml
rules:
  - id: MY-001
    name: "Dangerous eval() usage"
    category: code_injection
    severity: HIGH
    cwe: "CWE-95"
    confidence: HIGH
    fix: >
      Never pass user-controlled data to eval().
      Use a safe alternative such as ast.literal_eval() for data parsing.
    references:
      - "https://cwe.mitre.org/data/definitions/95.html"
    patterns:
      python:
        - regex: 'eval\s*\(\s*(request|input|data)'
          message: "eval() called with user-controlled input"
      javascript:
        - regex: 'eval\s*\(\s*(req\.|request\.|params|body|query)'
          message: "eval() called with request data"
    tests:
      match:
        - "eval(request.args['x'])"
        - "eval(req.body.code)"
      no_match:
        - "eval('2 + 2')"
```

Then scan with:

```bash
python cli.py scan ./src --config .vulnscanner.yaml
```

Add `extra_rules_dir: ./custom-rules` to your `.vulnscanner.yaml`, or pass `--rules-dir` to `test-rules` to verify the patterns:

```bash
python cli.py test-rules --rules-dir ./custom-rules
```

---

## CI/CD Integration

A ready-to-use GitHub Actions workflow is included at `.github/workflows/security_scan.yml`. It:

- Runs on every push and pull request
- Runs a scheduled full scan every Monday at 08:00 UTC
- Uploads SARIF results to GitHub Code Scanning (Security tab)
- Uploads HTML and JSON reports as build artifacts (retained 30 days)
- Posts a findings summary comment on pull requests
- Fails the job if `HIGH` or above issues are found (configurable via workflow dispatch input)

To enable it, ensure your repository has **GitHub Advanced Security** or Code Scanning enabled, then push the workflow file. No additional secrets are required.

**Manual dispatch with a custom severity gate:**

Go to Actions → 🛡 Security Scan → Run workflow, then select a severity level from the dropdown.

---

## Exit Codes

| Code | Meaning |
|------|---------|
| `0` | Scan completed; no findings at or above the `--fail-on` threshold |
| `1` | Scan completed; findings at or above the `--fail-on` threshold were found |
| `2` | Target path not found |
| `3` | Unhandled error during scanning |

The default `--fail-on` value is `HIGH` (set in the config file) unless overridden on the CLI. To never fail the process regardless of findings, pass `--fail-on NONE`.

---

## Bug Fix in This Version

**v2.0** fixes a bug present in v1.0.0 where running `python cli.py scan <target>` always crashed with:

```
AttributeError: 'NoneType' object has no attribute 'resolve'
```

**Root cause:** The root-level argument parser and the `scan` subparser both defined a positional argument named `target`. When the `scan` subcommand was used, the root parser's `target` defaulted to `None` after the subparser consumed the actual path, and that `None` overwrote the correctly parsed value in the shared namespace.

**Fix:** The unused root-level `target` positional argument was removed from `_build_parser()` in `cli.py`. The `scan` subparser's `target` argument now resolves correctly in all cases.
