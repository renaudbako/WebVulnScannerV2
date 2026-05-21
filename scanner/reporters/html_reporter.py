"""HTML reporter — generates a polished, self-contained security report."""
from __future__ import annotations

import html
import json
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Optional

from scanner.models import ScanResult, Severity, Vulnerability, DependencyVulnerability

_SEV_ORDER = [s.value for s in (Severity.CRITICAL, Severity.HIGH,
                                 Severity.MEDIUM, Severity.LOW, Severity.INFO)]


def _badge(severity: str) -> str:
    sev = Severity.from_string(severity)
    return (
        f'<span class="badge" style="background:{sev.badge_bg};'
        f'color:{sev.color};border:1px solid {sev.color}">{severity}</span>'
    )


def _esc(text: str) -> str:
    return html.escape(str(text) if text else "")


def _snippet_html(snippet: Optional[str]) -> str:
    if not snippet:
        return ""
    return f'<pre class="snippet">{_esc(snippet)}</pre>'


class HTMLReporter:
    """Generate a self-contained HTML security report."""

    def write(
        self,
        result:         ScanResult,
        output_path:    Optional[Path] = None,
        dynamic_result: Optional[object] = None,
    ) -> str:
        summary = result.summary()
        by_sev = result.by_severity()
        dep_by_sev: Dict[str, List[DependencyVulnerability]] = defaultdict(list)
        for dv in result.dependency_vulns:
            dep_by_sev[dv.severity.upper()].append(dv)

        # Group code vulns by file
        by_file: Dict[str, List[Vulnerability]] = defaultdict(list)
        for v in result.vulnerabilities:
            by_file[str(v.location.file)].append(v)

        html_out = _PAGE_TEMPLATE.format(
            target=_esc(str(result.target)),
            duration=f"{result.duration:.2f}",
            scanned_files=result.scanned_files,
            total_issues=result.total_issues,
            started_at=result.started_at.strftime("%Y-%m-%d %H:%M:%S") if result.started_at else "",
            critical_count=summary.get("CRITICAL", 0),
            high_count=summary.get("HIGH", 0),
            medium_count=summary.get("MEDIUM", 0),
            low_count=summary.get("LOW", 0),
            info_count=summary.get("INFO", 0),
            dep_vuln_count=len(result.dependency_vulns),
            chart_data=json.dumps([summary.get(s, 0) for s in _SEV_ORDER]),
            vuln_section=self._render_vuln_section(by_file),
            dep_section=self._render_dep_section(result.dependency_vulns),
            dynamic_section=self._render_dynamic_section(dynamic_result),
            errors_section=self._render_errors(result.errors),
        )

        if output_path:
            output_path.parent.mkdir(parents=True, exist_ok=True)
            output_path.write_text(html_out, encoding="utf-8")
        return html_out

    # ── section renderers ─────────────────────────────────────────────────────

    def _render_vuln_section(self, by_file: Dict[str, List[Vulnerability]]) -> str:
        if not by_file:
            return '<p class="empty">No code vulnerabilities detected.</p>'

        rows: List[str] = []
        sev_priority = {s: i for i, s in enumerate(_SEV_ORDER)}

        for file_path in sorted(by_file):
            vulns = sorted(by_file[file_path],
                           key=lambda v: sev_priority.get(v.severity.value, 99))
            file_id = _esc(file_path).replace("/", "_").replace(".", "_")
            rows.append(
                f'<div class="file-group" id="file_{file_id}">'
                f'<h3 class="file-header">📄 {_esc(file_path)}'
                f' <span class="file-count">{len(vulns)} issue{"s" if len(vulns)!=1 else ""}</span></h3>'
            )
            for v in vulns:
                rows.append(self._render_vuln_card(v))
            rows.append("</div>")

        return "\n".join(rows)

    def _render_vuln_card(self, v: Vulnerability) -> str:
        refs_html = ""
        if v.references:
            links = " ".join(
                f'<a href="{_esc(r)}" target="_blank" rel="noopener">↗ reference</a>'
                for r in v.references[:3]
            )
            refs_html = f'<div class="refs">{links}</div>'

        cwe_html = f'<span class="cwe">{_esc(v.cwe)}</span>' if v.cwe else ""
        conf_html = f'<span class="confidence">Confidence: {_esc(v.confidence)}</span>'

        return f"""
<div class="vuln-card sev-{v.severity.value.lower()}" data-sev="{v.severity.value}">
  <div class="vuln-header">
    {_badge(v.severity.value)}
    <span class="vuln-name">{_esc(v.name)}</span>
    <span class="rule-id">{_esc(v.rule_id)}</span>
    {cwe_html}
    {conf_html}
    <span class="location">Line {v.location.line}</span>
  </div>
  <div class="vuln-body">
    <p class="message">🔍 {_esc(v.message)}</p>
    {_snippet_html(v.location.snippet)}
    <div class="fix-box">
      <strong>🛠 Recommended Fix</strong>
      <pre>{_esc(v.fix)}</pre>
    </div>
    {refs_html}
  </div>
</div>"""

    def _render_dep_section(self, dep_vulns: List[DependencyVulnerability]) -> str:
        if not dep_vulns:
            return '<p class="empty">No dependency vulnerabilities found.</p>'

        rows: List[str] = []
        for dv in sorted(dep_vulns,
                         key=lambda d: _SEV_ORDER.index(d.severity) if d.severity in _SEV_ORDER else 99):
            fixed = f"<strong>Fix:</strong> Upgrade to {_esc(dv.fixed_version)}" if dv.fixed_version else "No fix available yet"
            aliases = (", ".join(_esc(a) for a in dv.aliases[:3])) if dv.aliases else ""
            rows.append(f"""
<div class="dep-card sev-{dv.severity.lower()}">
  <div class="dep-header">
    {_badge(dv.severity)}
    <span class="pkg-name">{_esc(dv.dependency.name)}</span>
    <span class="pkg-version">v{_esc(dv.dependency.version)}</span>
    <span class="ecosystem">{_esc(dv.dependency.ecosystem)}</span>
    <span class="vuln-id">{_esc(dv.vuln_id)}</span>
    {'<span class="aliases">'+aliases+'</span>' if aliases else ''}
  </div>
  <div class="dep-body">
    <p>{_esc(dv.summary)}</p>
    <p class="fix-note">{fixed}</p>
    <small>Found in: {_esc(dv.dependency.source_file)}</small>
  </div>
</div>""")
        return "\n".join(rows)

    def _render_errors(self, errors: List[str]) -> str:
        if not errors:
            return ""
        items = "\n".join(f"<li>{_esc(e)}</li>" for e in errors)
        return f'<section class="section"><h2>⚠️ Scan Errors</h2><ul class="error-list">{items}</ul></section>'

    def _render_dynamic_section(self, dyn_result: Optional[object]) -> str:
        if dyn_result is None:
            return ""
        findings = getattr(dyn_result, "findings", [])
        pages    = getattr(dyn_result, "pages_tested", 0)
        dur      = getattr(dyn_result, "duration", 0)
        if not findings:
            return (
                '<section class="section">'
                '<h2>🌐 Dynamic Analysis</h2>'
                f'<p class="empty">No dynamic vulnerabilities found '
                f'({pages} pages tested in {dur:.1f}s).</p></section>'
            )
        rows = []
        sev_priority = {s: i for i, s in enumerate(_SEV_ORDER)}
        for f in sorted(findings, key=lambda x: sev_priority.get(x.severity, 9)):
            sev = f.severity
            try:
                from scanner.models import Severity as Sev
                sev_obj = Sev.from_string(sev)
                badge = (f'<span class="badge" style="background:{sev_obj.badge_bg};'
                         f'color:{sev_obj.color};border:1px solid {sev_obj.color}">{sev}</span>')
            except Exception:
                badge = f'<span class="badge">{sev}</span>'
            shot_html = ""
            if getattr(f, "screenshot_path", None):
                shot_html = f'<br><small>📸 Screenshot: {_esc(f.screenshot_path)}</small>'
            rows.append(f"""
<div class="dep-card sev-{sev.lower()}">
  <div class="dep-header">
    {badge}
    <span class="pkg-name">{_esc(f.name)}</span>
    <span class="ecosystem">{_esc(f.probe)}</span>
    <span class="cwe">{_esc(f.cwe)}</span>
  </div>
  <div class="dep-body">
    <p><strong>URL:</strong> {_esc(f.url)}</p>
    <p><strong>Parameter:</strong> <code>{_esc(f.parameter)}</code> &nbsp;
       <strong>Payload:</strong> <code>{_esc(f.payload[:60])}</code></p>
    <p>{_esc(f.message)}</p>
    <p><strong>Evidence:</strong> {_esc(f.evidence)}</p>
    <p class="fix-note">🛠 {_esc(f.fix.splitlines()[0])}</p>
    {shot_html}
  </div>
</div>""")
        content = "\n".join(rows)
        return (
            '<section class="section">'
            f'<h2>🌐 Dynamic Analysis — {pages} pages · {dur:.1f}s</h2>'
            f'{content}</section>'
        )


# ── HTML page template ────────────────────────────────────────────────────────

_PAGE_TEMPLATE = """\
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>WebVulnScanner — Security Report — {target}</title>
<style>
  *, *::before, *::after {{ box-sizing: border-box; margin: 0; padding: 0; }}
  :root {{
    --bg: #0f1117; --surface: #1a1d27; --surface2: #22263a;
    --border: #2d3248; --text: #e2e8f0; --muted: #8892a4;
    --accent: #6366f1; --font: 'Segoe UI', system-ui, sans-serif;
    --mono: 'Cascadia Code', 'Fira Code', 'Consolas', monospace;
  }}
  body {{ background: var(--bg); color: var(--text); font-family: var(--font);
         font-size: 14px; line-height: 1.6; }}
  a {{ color: var(--accent); text-decoration: none; }}
  a:hover {{ text-decoration: underline; }}

  /* ── layout ── */
  .page {{ max-width: 1200px; margin: 0 auto; padding: 24px 20px; }}
  header {{ background: var(--surface); border: 1px solid var(--border);
            border-radius: 12px; padding: 28px 32px; margin-bottom: 24px; }}
  header h1 {{ font-size: 22px; font-weight: 700; color: #fff; margin-bottom: 6px; }}
  header .meta {{ color: var(--muted); font-size: 12px; }}

  /* ── summary cards ── */
  .summary-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr));
                   gap: 12px; margin-bottom: 24px; }}
  .summary-card {{ background: var(--surface); border: 1px solid var(--border);
                   border-radius: 10px; padding: 16px 20px; text-align: center; }}
  .summary-card .count {{ font-size: 32px; font-weight: 800; }}
  .summary-card .label {{ font-size: 11px; color: var(--muted); text-transform: uppercase;
                          letter-spacing: .06em; margin-top: 4px; }}
  .c-critical {{ border-color: #dc2626; }} .c-critical .count {{ color: #dc2626; }}
  .c-high      {{ border-color: #ea580c; }} .c-high      .count {{ color: #ea580c; }}
  .c-medium    {{ border-color: #d97706; }} .c-medium    .count {{ color: #d97706; }}
  .c-low       {{ border-color: #65a30d; }} .c-low       .count {{ color: #65a30d; }}
  .c-info      {{ border-color: #0891b2; }} .c-info      .count {{ color: #0891b2; }}
  .c-dep       {{ border-color: var(--accent); }} .c-dep .count {{ color: var(--accent); }}

  /* ── chart ── */
  .chart-wrap {{ background: var(--surface); border: 1px solid var(--border);
                 border-radius: 10px; padding: 20px 24px; margin-bottom: 24px; }}
  .chart-wrap h2 {{ font-size: 15px; margin-bottom: 12px; }}
  .bar-chart {{ display: flex; align-items: flex-end; gap: 10px; height: 90px; }}
  .bar {{ flex: 1; border-radius: 4px 4px 0 0; min-width: 30px; position: relative;
          transition: opacity .2s; cursor: default; }}
  .bar:hover {{ opacity: .8; }}
  .bar .bar-label {{ position: absolute; bottom: -22px; left: 50%; transform: translateX(-50%);
                     font-size: 10px; color: var(--muted); white-space: nowrap; }}
  .bar .bar-val {{ position: absolute; top: -20px; left: 50%; transform: translateX(-50%);
                   font-size: 11px; font-weight: 700; }}

  /* ── filter toolbar ── */
  .toolbar {{ display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 16px; }}
  .filter-btn {{ background: var(--surface2); border: 1px solid var(--border);
                 color: var(--text); padding: 6px 14px; border-radius: 20px;
                 cursor: pointer; font-size: 12px; transition: all .2s; }}
  .filter-btn:hover, .filter-btn.active {{ background: var(--accent);
                                           border-color: var(--accent); color: #fff; }}

  /* ── sections ── */
  .section {{ margin-bottom: 32px; }}
  .section > h2 {{ font-size: 17px; margin-bottom: 16px; padding-bottom: 8px;
                   border-bottom: 1px solid var(--border); }}

  /* ── file group ── */
  .file-header {{ font-size: 13px; font-family: var(--mono); color: var(--accent);
                  padding: 10px 14px; background: var(--surface2); border-radius: 8px 8px 0 0;
                  border: 1px solid var(--border); margin-top: 16px;
                  display: flex; align-items: center; justify-content: space-between; }}
  .file-count {{ background: var(--border); padding: 2px 8px; border-radius: 12px;
                 font-size: 11px; color: var(--muted); }}

  /* ── vuln card ── */
  .vuln-card {{ background: var(--surface); border: 1px solid var(--border);
                border-left: 4px solid; border-radius: 0 0 8px 8px;
                margin-bottom: 2px; overflow: hidden; }}
  .vuln-card.sev-critical {{ border-left-color: #dc2626; }}
  .vuln-card.sev-high      {{ border-left-color: #ea580c; }}
  .vuln-card.sev-medium    {{ border-left-color: #d97706; }}
  .vuln-card.sev-low       {{ border-left-color: #65a30d; }}
  .vuln-card.sev-info      {{ border-left-color: #0891b2; }}
  .vuln-header {{ display: flex; align-items: center; gap: 8px; padding: 10px 16px;
                  flex-wrap: wrap; cursor: pointer; user-select: none; }}
  .vuln-header:hover {{ background: var(--surface2); }}
  .vuln-name   {{ font-weight: 600; flex: 1; }}
  .rule-id     {{ font-family: var(--mono); font-size: 11px; color: var(--muted); }}
  .cwe         {{ font-size: 11px; background: #1e293b; padding: 2px 6px;
                  border-radius: 4px; color: #94a3b8; }}
  .confidence  {{ font-size: 11px; color: var(--muted); }}
  .location    {{ font-family: var(--mono); font-size: 11px; color: var(--accent); }}
  .vuln-body   {{ padding: 14px 16px; border-top: 1px solid var(--border);
                  display: none; }}
  .vuln-body.open {{ display: block; }}
  .message     {{ margin-bottom: 10px; }}
  .snippet     {{ background: #0a0c14; border: 1px solid var(--border); border-radius: 6px;
                  padding: 12px 16px; font-family: var(--mono); font-size: 12px;
                  overflow-x: auto; white-space: pre; margin-bottom: 12px;
                  color: #cbd5e1; line-height: 1.5; }}
  .fix-box     {{ background: #0d1f12; border: 1px solid #166534; border-radius: 6px;
                  padding: 12px 16px; margin-bottom: 10px; }}
  .fix-box strong {{ display: block; margin-bottom: 6px; color: #4ade80; }}
  .fix-box pre {{ font-family: var(--mono); font-size: 12px; color: #bbf7d0;
                  white-space: pre-wrap; }}
  .refs        {{ display: flex; gap: 8px; flex-wrap: wrap; }}
  .refs a      {{ font-size: 11px; }}

  /* ── dep card ── */
  .dep-card {{ background: var(--surface); border: 1px solid var(--border);
               border-left: 4px solid; border-radius: 8px;
               margin-bottom: 8px; overflow: hidden; }}
  .dep-card.sev-critical {{ border-left-color: #dc2626; }}
  .dep-card.sev-high      {{ border-left-color: #ea580c; }}
  .dep-card.sev-medium    {{ border-left-color: #d97706; }}
  .dep-card.sev-low, .dep-card.sev-unknown {{ border-left-color: #65a30d; }}
  .dep-header  {{ display: flex; align-items: center; gap: 8px; padding: 10px 16px; flex-wrap: wrap; }}
  .pkg-name    {{ font-weight: 700; }}
  .pkg-version {{ font-family: var(--mono); font-size: 12px; color: var(--muted); }}
  .ecosystem   {{ background: var(--surface2); border: 1px solid var(--border);
                  padding: 2px 7px; border-radius: 4px; font-size: 11px; }}
  .vuln-id     {{ font-family: var(--mono); font-size: 11px; color: var(--accent); }}
  .aliases     {{ font-size: 11px; color: var(--muted); }}
  .dep-body    {{ padding: 10px 16px; border-top: 1px solid var(--border); font-size: 13px; }}
  .fix-note    {{ color: #4ade80; margin-top: 6px; font-size: 12px; }}

  /* ── badge ── */
  .badge {{ font-size: 10px; font-weight: 700; padding: 2px 8px; border-radius: 12px;
            text-transform: uppercase; letter-spacing: .05em; white-space: nowrap; }}

  /* ── misc ── */
  .empty       {{ color: var(--muted); font-style: italic; padding: 12px 0; }}
  .error-list  {{ list-style: none; font-family: var(--mono); font-size: 12px; color: #fca5a5; }}
  .error-list li {{ padding: 4px 0; border-bottom: 1px solid var(--border); }}
</style>
</head>
<body>
<div class="page">

<!-- ── Header ── -->
<header>
  <h1>🛡 WebVulnScanner — Security Report</h1>
  <div class="meta">
    Target: <strong>{target}</strong> &nbsp;|&nbsp;
    Scanned: {scanned_files} files &nbsp;|&nbsp;
    Duration: {duration}s &nbsp;|&nbsp;
    {started_at}
  </div>
</header>

<!-- ── Summary Cards ── -->
<div class="summary-grid">
  <div class="summary-card c-critical"><div class="count">{critical_count}</div><div class="label">Critical</div></div>
  <div class="summary-card c-high">    <div class="count">{high_count}</div>   <div class="label">High</div></div>
  <div class="summary-card c-medium">  <div class="count">{medium_count}</div> <div class="label">Medium</div></div>
  <div class="summary-card c-low">     <div class="count">{low_count}</div>    <div class="label">Low</div></div>
  <div class="summary-card c-info">    <div class="count">{info_count}</div>   <div class="label">Info</div></div>
  <div class="summary-card c-dep">     <div class="count">{dep_vuln_count}</div><div class="label">Dep Vulns</div></div>
</div>

<!-- ── Bar Chart ── -->
<div class="chart-wrap">
  <h2>Severity Distribution</h2>
  <div class="bar-chart" id="barChart"></div>
</div>

<!-- ── Code Vulnerabilities ── -->
<section class="section">
  <h2>🔐 Code Vulnerabilities</h2>
  <div class="toolbar">
    <button class="filter-btn active" onclick="filterSev('ALL')">All</button>
    <button class="filter-btn" onclick="filterSev('CRITICAL')">Critical</button>
    <button class="filter-btn" onclick="filterSev('HIGH')">High</button>
    <button class="filter-btn" onclick="filterSev('MEDIUM')">Medium</button>
    <button class="filter-btn" onclick="filterSev('LOW')">Low</button>
    <button class="filter-btn" onclick="filterSev('INFO')">Info</button>
  </div>
  <div id="vulnContainer">
    {vuln_section}
  </div>
</section>

<!-- ── Dependency Vulnerabilities ── -->
<section class="section">
  <h2>📦 Dependency Vulnerabilities</h2>
  {dep_section}
</section>

{dynamic_section}

{errors_section}

</div><!-- /page -->

<script>
// ── bar chart ──────────────────────────────────────────────────────────────
(function() {{
  const data   = {chart_data};
  const labels = ['Critical','High','Medium','Low','Info'];
  const colors = ['#dc2626','#ea580c','#d97706','#65a30d','#0891b2'];
  const maxVal = Math.max(...data, 1);
  const chart  = document.getElementById('barChart');
  data.forEach((val, i) => {{
    const bar = document.createElement('div');
    bar.className = 'bar';
    bar.style.height    = (val / maxVal * 80) + 'px';
    bar.style.background = colors[i];
    bar.style.minHeight  = val > 0 ? '6px' : '2px';
    bar.innerHTML = `<span class="bar-val" style="color:${{colors[i]}}">${{val}}</span>
                     <span class="bar-label">${{labels[i]}}</span>`;
    chart.appendChild(bar);
  }});
}})();

// ── toggle vuln body ───────────────────────────────────────────────────────
document.querySelectorAll('.vuln-header').forEach(hdr => {{
  hdr.addEventListener('click', () => {{
    const body = hdr.nextElementSibling;
    if (body) body.classList.toggle('open');
  }});
}});

// ── severity filter ────────────────────────────────────────────────────────
function filterSev(sev) {{
  document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
  event.target.classList.add('active');
  document.querySelectorAll('.vuln-card').forEach(card => {{
    const show = sev === 'ALL' || card.dataset.sev === sev;
    card.style.display = show ? '' : 'none';
  }});
  // Hide file groups with no visible cards
  document.querySelectorAll('.file-group').forEach(grp => {{
    const hasVisible = [...grp.querySelectorAll('.vuln-card')]
                         .some(c => c.style.display !== 'none');
    grp.style.display = hasVisible ? '' : 'none';
  }});
}}
</script>
</body>
</html>"""
