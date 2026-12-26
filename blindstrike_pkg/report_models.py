"""
blindstrike_pkg.report_models
-----------------------------
Core report dataclasses and multi-format exporters extracted from blindstrike.py
so the scanning engine stays focused and modular while blindstrike.py re-exports
ScanResult, ScanReport, and _html_escape for 100% backward compatibility.
"""

from __future__ import annotations

import csv
import io
import json
from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional

import blindstrike_ext as ext
from blindstrike_pkg import reporters as bsrep

TOOL_NAME = "BlindStrike"
VERSION = "8.0.0"
AUTHOR = "Pratik Khairnar"


def _html_escape(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


@dataclass
class ScanResult:
    url: str
    payload: str
    tested_url: str
    method: str
    vulnerable: bool
    confirmed: bool
    status_code: Optional[int]
    response_time: Optional[float]
    baseline_time: Optional[float] = None
    delta: Optional[float] = None
    timed_out: bool = False
    mode: str = "time"
    true_similarity: Optional[float] = None
    false_similarity: Optional[float] = None
    noise_floor: Optional[float] = None
    error: Optional[str] = None
    baseline_stddev: Optional[float] = None
    effective_threshold: Optional[float] = None
    body_length_delta: Optional[int] = None
    status_diverged: bool = False
    p_value: Optional[float] = None
    timing_phases: Optional[Dict[str, Optional[float]]] = None
    redirect_hops: Optional[int] = None


@dataclass
class ScanReport:
    tool: str = TOOL_NAME
    version: str = VERSION
    author: str = AUTHOR
    started_at: str = ""
    finished_at: str = ""
    threshold_seconds: float = 10.0
    total_tests: int = 0
    vulnerabilities_found: int = 0
    confirmed_vulnerabilities: int = 0
    vulnerable_urls: List[str] = field(default_factory=list)
    results: List[ScanResult] = field(default_factory=list)
    discovered_urls: List[str] = field(default_factory=list)
    discovered_post_forms: List[str] = field(default_factory=list)

    def to_junit(self, out_path: Optional[str] = None) -> str:
        return bsrep.export_junit_xml(self, out_path=out_path)

    def to_json(self, include_all_results: bool = True) -> str:
        data = asdict(self)
        if not include_all_results:
            data.pop("results")
        return json.dumps(data, indent=2)

    def to_csv(self) -> str:
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            ["url", "method", "mode", "payload", "vulnerable", "confirmed", "status_code",
             "response_time", "baseline_time", "delta", "timed_out",
             "true_similarity", "false_similarity", "noise_floor",
             "baseline_stddev", "effective_threshold", "body_length_delta", "status_diverged",
             "error", "tested_url"]
        )
        for r in self.results:
            writer.writerow(
                [r.url, r.method, r.mode, r.payload, r.vulnerable, r.confirmed, r.status_code,
                 r.response_time, r.baseline_time, r.delta, r.timed_out,
                 r.true_similarity, r.false_similarity, r.noise_floor,
                 r.baseline_stddev, r.effective_threshold, r.body_length_delta, r.status_diverged,
                 r.error or "", r.tested_url]
            )
        return buf.getvalue()

    def to_sarif(self, out_path: Optional[str] = None) -> Dict:
        return ext.export_sarif(self, out_path=out_path)

    def to_markdown(self, out_path: Optional[str] = None) -> str:
        return ext.export_markdown(self, out_path=out_path)

    def _render_attack_surface_html(self) -> str:
        if not self.discovered_urls and not self.discovered_post_forms:
            return ""
        parts = ['<div class="section-head"><div class="section-title"><span>🕷️</span> Discovered Attack Surface</div></div>']
        if self.discovered_urls:
            items = "".join(
                f'<li><a href="{ext.html.escape(u, quote=True)}" target="_blank" rel="noopener noreferrer" style="color:var(--accent);">{ext.html.escape(u, quote=True)}</a></li>'
                for u in self.discovered_urls
            )
            parts.append(f'<div class="poc-card" style="border-left-color:var(--accent);"><ol style="padding-left:1.3rem;font-family:monospace;font-size:0.83rem;">{items}</ol></div>')
        if self.discovered_post_forms:
            pitems = "".join(f'<li><code>{ext.html.escape(p, quote=True)}</code></li>' for p in self.discovered_post_forms)
            parts.append(f'<div class="poc-card" style="border-left-color:var(--yellow);"><div style="color:var(--yellow);font-weight:700;margin-bottom:0.4rem;">POST Forms Inventory [{len(self.discovered_post_forms)} — manual review only, never auto-submitted]</div><ol style="padding-left:1.3rem;font-family:monospace;font-size:0.83rem;">{pitems}</ol></div>')
        return "\n".join(parts)

    def to_html(self) -> str:
        table_rows = []
        poc_blocks = []
        for r in self.results:
            if not r.vulnerable:
                continue
            css = "confirmed" if r.confirmed else "unconfirmed"
            if r.mode == "boolean":
                evidence = (
                    f"TRUE~baseline={r.true_similarity} &nbsp;|&nbsp; "
                    f"FALSE~baseline={r.false_similarity} &nbsp;|&nbsp; noise floor={r.noise_floor}"
                )
            else:
                timeout_tag = " (timed out)" if r.timed_out else ""
                delta_txt = f" | delta={r.delta}s" if r.delta is not None else ""
                evidence = f"time={r.response_time}s | baseline={r.baseline_time}s{delta_txt}{timeout_tag}"

            safe_link = _html_escape(r.tested_url)
            safe_payload = _html_escape(r.payload)
            link_html = f'<a href="{safe_link}" target="_blank" rel="noopener noreferrer">open ↗</a>'
            badge_html = (
                '<span class="badge badge-conf">CONFIRMED</span>'
                if r.confirmed
                else '<span class="badge badge-unconf">SUSPECT</span>'
            )

            curl_cmd = ext.build_safe_curl_cmd(r.method, r.tested_url)
            safe_curl_display = _html_escape(curl_cmd)
            safe_curl_attr = ext.escape_html_attr(curl_cmd)

            table_rows.append(
                f"<tr class='row-{css}' data-status='{css}'>"
                f"<td class='cell-url'>{_html_escape(r.url)}</td>"
                f"<td><span class='method-tag'>{r.method}</span></td>"
                f"<td><span class='mode-tag'>{r.mode}</span></td>"
                f"<td><code class='payload-code'>{safe_payload}</code></td>"
                f"<td class='cell-evidence'>{evidence}</td>"
                f"<td>{badge_html}</td>"
                f"<td>{link_html}</td>"
                f"</tr>"
            )

            if r.confirmed:
                bool_svg = (
                    bsrep.render_boolean_svg(r.true_similarity or 0.0, r.false_similarity or 0.0, r.noise_floor or 0.0)
                    if r.mode == "boolean"
                    else ""
                )
                poc_blocks.append(f"""
<div class="poc-card">
  <div class="poc-head">
    <div class="poc-badge">CRITICAL // PROOF OF CONCEPT</div>
    <div class="poc-title">CONFIRMED {'BOOLEAN-BASED' if r.mode == 'boolean' else 'TIME-BASED'} SQLi</div>
    <button type="button" class="btn-copy-poc" data-curl="{safe_curl_attr}" onclick="copyFromAttr(this)">📋 Copy curl PoC</button>
  </div>
  <table class="poc-table">
    <tr><th>Target Endpoint</th><td><code>{_html_escape(r.url)}</code></td></tr>
    <tr><th>HTTP Method</th><td><span class='method-tag'>{r.method}</span></td></tr>
    <tr><th>Injected Payload</th><td><code class="payload-code">{safe_payload}</code></td></tr>
    <tr><th>Empirical Evidence</th><td class="evidence-val">{evidence}</td></tr>
    <tr><th>Replay URL</th><td class="poc-url"><a href="{safe_link}" target="_blank" rel="noopener noreferrer">{safe_link} ↗</a></td></tr>
    <tr><th>PoC Terminal Command</th><td><pre class="curl-pre"><code>{safe_curl_display}</code></pre></td></tr>
  </table>
  {bool_svg}
  <div class="poc-footer">
    <span>🛡️ <b>Triage Verification:</b> Automatically verified through interleaved A/B/A/B confirmation. Verify in Burp Suite / terminal before bug bounty submission.</span>
  </div>
</div>""")

        table_html = "\n".join(table_rows) if table_rows else "<tr><td colspan='7' class='empty-cell'>No vulnerabilities flagged during this scan session.</td></tr>"
        poc_html = "\n".join(poc_blocks) if poc_blocks else '<div class="empty-poc"><p>Zero confirmed vulnerabilities identified across all scanned targets.</p></div>'

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{self.tool} v{self.version} Security Assessment Report</title>
<style>
:root {{
  --bg: #090d16; --bg-card: #0f172a; --panel: #131d31; --border: #1e293b;
  --accent: #38bdf8; --accent-dim: #0284c7; --red: #f43f5e; --green: #10b981;
  --yellow: #f59e0b; --text: #e2e8f0; --muted: #94a3b8; --code-bg: #050811;
}}
* {{ box-sizing: border-box; margin: 0; padding: 0; }}
body {{
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Inter", monospace;
  background: var(--bg); color: var(--text); padding: 2rem 1.5rem; line-height: 1.6;
}}
.container {{ max-width: 1200px; margin: 0 auto; }}
.header {{
  display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap;
  padding-bottom: 1.5rem; border-bottom: 1px solid var(--border); gap: 1rem; margin-bottom: 2rem;
}}
.header-brand h1 {{
  font-size: 1.7rem; font-weight: 800; letter-spacing: -0.5px;
  background: linear-gradient(135deg, #ffffff 30%, var(--accent) 100%);
  -webkit-background-clip: text; -webkit-text-fill-color: transparent;
}}
.header-brand p {{ font-size: 0.88rem; color: var(--muted); margin-top: 4px; font-family: monospace; }}
.header-actions {{ display: flex; gap: 0.6rem; }}
.btn-action {{
  background: var(--panel); border: 1px solid var(--border); color: var(--text);
  padding: 6px 14px; border-radius: 6px; font-size: 0.82rem; cursor: pointer;
  font-family: monospace; transition: all 0.15s ease;
}}
.btn-action:hover {{ border-color: var(--accent); color: var(--accent); }}
.kpi-grid {{
  display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
  gap: 1rem; margin-bottom: 2rem;
}}
.kpi-card {{
  background: var(--bg-card); border: 1px solid var(--border); border-radius: 8px;
  padding: 1.2rem; transition: border-color 0.2s;
}}
.kpi-card:hover {{ border-color: rgba(56,189,248,0.4); }}
.kpi-val {{ font-size: 1.8rem; font-weight: 800; font-family: monospace; margin-top: 4px; }}
.kpi-val.conf {{ color: var(--red); }}
.kpi-val.flag {{ color: var(--yellow); }}
.kpi-val.total {{ color: var(--accent); }}
.kpi-lbl {{ font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.8px; color: var(--muted); }}
.section-head {{
  display: flex; justify-content: space-between; align-items: center;
  margin: 2.5rem 0 1.2rem; padding-bottom: 0.5rem; border-bottom: 1px solid var(--border);
}}
.section-title {{ font-size: 1.25rem; font-weight: 700; color: #f1f5f9; display: flex; align-items: center; gap: 8px; }}
.section-title span {{ color: var(--accent); }}
.poc-card {{
  background: var(--panel); border: 1px solid rgba(244,63,94,0.3); border-left: 4px solid var(--red);
  border-radius: 8px; padding: 1.3rem; margin-bottom: 1.5rem; box-shadow: 0 4px 20px rgba(0,0,0,0.4);
}}
.poc-head {{ display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px; margin-bottom: 1rem; }}
.poc-badge {{ background: rgba(244,63,94,0.15); color: var(--red); font-size: 0.75rem; font-weight: 700; padding: 3px 9px; border-radius: 4px; font-family: monospace; letter-spacing: 0.5px; }}
.poc-title {{ font-size: 1.05rem; font-weight: 700; color: #fff; flex: 1; margin-left: 6px; }}
.btn-copy-poc {{
  background: var(--bg); border: 1px solid var(--border); color: var(--accent);
  padding: 5px 12px; border-radius: 4px; font-size: 0.8rem; font-family: monospace; cursor: pointer; transition: 0.15s;
}}
.btn-copy-poc:hover {{ background: var(--accent); color: #000; font-weight: bold; }}
.poc-table {{ width: 100%; border-collapse: collapse; margin: 0.5rem 0; font-size: 0.88rem; }}
.poc-table th {{ width: 160px; text-align: left; padding: 8px 10px; color: var(--muted); font-weight: 600; border-bottom: 1px solid rgba(255,255,255,0.05); }}
.poc-table td {{ padding: 8px 10px; border-bottom: 1px solid rgba(255,255,255,0.05); word-break: break-all; }}
.poc-url a {{ color: var(--accent); text-decoration: none; }}
.poc-url a:hover {{ text-decoration: underline; }}
.curl-pre {{
  background: var(--code-bg); border: 1px solid var(--border); border-radius: 6px;
  padding: 8px 12px; overflow-x: auto; color: #38bdf8; font-family: monospace; font-size: 0.82rem;
}}
.poc-footer {{
  margin-top: 1rem; padding-top: 0.8rem; border-top: 1px dashed rgba(255,255,255,0.08);
  font-size: 0.82rem; color: #cbd5e1;
}}
.poc-footer b {{ color: var(--yellow); }}
.filter-bar {{ display: flex; gap: 8px; margin-bottom: 1rem; align-items: center; flex-wrap: wrap; }}
.filter-btn {{
  background: var(--bg-card); border: 1px solid var(--border); color: var(--muted);
  padding: 5px 12px; border-radius: 5px; font-size: 0.82rem; font-family: monospace; cursor: pointer;
}}
.filter-btn.active {{ border-color: var(--accent); color: var(--accent); background: rgba(56,189,248,0.1); }}
.search-input {{
  margin-left: auto; background: var(--bg-card); border: 1px solid var(--border); color: #fff;
  padding: 6px 12px; border-radius: 5px; font-size: 0.82rem; font-family: monospace; outline: none; min-width: 220px;
}}
.search-input:focus {{ border-color: var(--accent); }}
.results-table {{ width: 100%; border-collapse: collapse; background: var(--bg-card); border-radius: 8px; overflow: hidden; border: 1px solid var(--border); font-size: 0.86rem; }}
.results-table th {{ background: #0c1322; color: var(--accent); font-weight: 600; text-align: left; padding: 10px 14px; border-bottom: 1px solid var(--border); font-family: monospace; font-size: 0.8rem; }}
.results-table td {{ padding: 9px 14px; border-bottom: 1px solid rgba(255,255,255,0.04); vertical-align: middle; }}
.results-table tr.row-confirmed {{ background: rgba(244,63,94,0.05); }}
.results-table tr.row-unconfirmed {{ background: rgba(245,158,11,0.03); }}
.results-table tr:hover {{ background: rgba(255,255,255,0.03); }}
.cell-url {{ font-family: monospace; color: #cbd5e1; max-width: 260px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }}
.cell-evidence {{ font-family: monospace; font-size: 0.8rem; color: #94a3b8; }}
.method-tag {{ background: rgba(255,255,255,0.06); padding: 2px 7px; border-radius: 4px; font-weight: bold; font-size: 0.75rem; font-family: monospace; }}
.mode-tag {{ color: var(--muted); font-size: 0.78rem; text-transform: uppercase; font-family: monospace; }}
.payload-code {{ background: var(--code-bg); color: #fb7185; padding: 2px 6px; border-radius: 4px; font-size: 0.8rem; border: 1px solid rgba(255,255,255,0.05); }}
.badge {{ padding: 3px 8px; border-radius: 4px; font-size: 0.72rem; font-weight: 700; letter-spacing: 0.5px; font-family: monospace; }}
.badge-conf {{ background: rgba(244,63,94,0.2); color: #f43f5e; border: 1px solid rgba(244,63,94,0.4); }}
.badge-unconf {{ background: rgba(245,158,11,0.2); color: #f59e0b; border: 1px solid rgba(245,158,11,0.4); }}
.results-table a {{ color: var(--accent); text-decoration: none; }}
.results-table a:hover {{ text-decoration: underline; }}
.empty-cell, .empty-poc {{ padding: 2rem; text-align: center; color: var(--muted); font-style: italic; }}
@media print {{
  body {{ background: #fff; color: #000; }}
  .header-actions, .filter-bar, .btn-copy-poc {{ display: none !important; }}
  .poc-card, .results-table {{ border-color: #ccc; box-shadow: none; }}
}}
</style>
<script>
function copyFromAttr(btn) {{
  copyText(btn.getAttribute('data-curl') || '', btn);
}}
function copyText(text, btn) {{
  navigator.clipboard.writeText(text).then(() => {{
    const orig = btn.innerText;
    btn.innerText = "✓ Copied!";
    btn.style.color = "#10b981";
    setTimeout(() => {{ btn.innerText = orig; btn.style.color = ""; }}, 1800);
  }}).catch(() => {{
    prompt("Copy command:", text);
  }});
}}
function filterRows(status, btn) {{
  document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  document.querySelectorAll('.results-table tbody tr').forEach(row => {{
    row.style.display = (status === 'all' || row.dataset.status === status) ? '' : 'none';
  }});
}}
function searchTable(query) {{
  const q = query.toLowerCase();
  document.querySelectorAll('.results-table tbody tr').forEach(row => {{
    row.style.display = row.innerText.toLowerCase().includes(q) ? '' : 'none';
  }});
}}
</script>
</head>
<body>
<div class="container">
  <header class="header">
    <div class="header-brand">
      <h1>⚡ {self.tool} v{self.version} Security Assessment Report</h1>
      <p>Automated Time-Based &amp; Boolean-Based Blind SQL Injection Intelligence</p>
    </div>
    <div class="header-actions">
      <button type="button" class="btn-action" onclick="window.print()">🖨️ Print / PDF</button>
    </div>
  </header>

  <div class="kpi-grid">
    <div class="kpi-card">
      <div class="kpi-lbl">Total Scans Executed</div>
      <div class="kpi-val total">{self.total_tests}</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-lbl">Confirmed SQLi Flaws</div>
      <div class="kpi-val conf">{self.confirmed_vulnerabilities}</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-lbl">Flagged Suspect Hits</div>
      <div class="kpi-val flag">{self.vulnerabilities_found}</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-lbl">Execution Window</div>
      <div class="kpi-val" style="font-size: 0.95rem; color: var(--muted); margin-top: 8px;">
        {self.started_at}<br>to {self.finished_at}
      </div>
    </div>
  </div>

  {bsrep.render_latency_svg(self.results)}

  {self._render_attack_surface_html()}

  <div class="section-head">
    <div class="section-title"><span>🎯</span> PROOF OF CONCEPT — CONFIRMED FINDINGS</div>
  </div>
  {poc_html}

  <div class="section-head">
    <div class="section-title"><span>📋</span> Comprehensive Test Results</div>
  </div>

  <div class="filter-bar">
    <button type="button" class="filter-btn active" onclick="filterRows('all', this)">All Results</button>
    <button type="button" class="filter-btn" onclick="filterRows('confirmed', this)">Confirmed Only</button>
    <button type="button" class="filter-btn" onclick="filterRows('unconfirmed', this)">Suspect Only</button>
    <input type="text" class="search-input" placeholder="🔍 Search URLs, payloads..." oninput="searchTable(this.value)">
  </div>

  <table class="results-table">
    <thead>
      <tr>
        <th>Target URL</th>
        <th>Method</th>
        <th>Mode</th>
        <th>Injected Payload</th>
        <th>Empirical Evidence</th>
        <th>Verdict</th>
        <th>Action</th>
      </tr>
    </thead>
    <tbody>
      {table_html}
    </tbody>
  </table>
</div>
</body>
</html>"""
