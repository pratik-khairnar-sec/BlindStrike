"""
blindstrike_pkg.reporters — Advanced Reporting, SVG Charts, Diffs & Webhooks (Features #19-#24)
Pure Python 3.8+ stdlib + requests for optional outbound webhooks.
"""

from __future__ import annotations

import difflib
import html
import json
import threading
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional, Sequence, Tuple

import blindstrike_ext as ext


# --------------------------------------------------------------------------- #
# #19. JUnit XML Exporter (CI/CD pipeline integration)
# --------------------------------------------------------------------------- #
def export_junit_xml(report: Any, out_path: Optional[str] = None) -> str:
    """Export ScanReport findings as valid JUnit XML (confirmed hits mark testcases failed)."""
    failures = sum(1 for r in report.results if r.vulnerable and r.confirmed)
    suite = ET.Element("testsuite", {
        "name": f"{report.tool}-v{report.version}",
        "tests": str(len(report.results)),
        "failures": str(failures),
        "errors": "0",
    })
    for idx, r in enumerate(report.results, 1):
        tc = ET.SubElement(suite, "testcase", {
            "classname": f"blindstrike.{r.mode}",
            "name": f"{idx}:{r.method} {ext.redact_sensitive_text(r.url)[:100]}",
        })
        if r.vulnerable and r.confirmed:
            msg = ext.redact_sensitive_text(
                f"CONFIRMED {r.mode} SQLi | payload={r.payload} | time={r.response_time}s baseline={r.baseline_time}s"
            )
            fail = ET.SubElement(tc, "failure", {"type": "CWE-89", "message": msg[:300]})
            fail.text = msg
        elif r.vulnerable:
            ET.SubElement(tc, "system-out").text = ext.redact_sensitive_text(
                f"SUSPECT {r.mode} SQLi | payload={r.payload}"
            )
    xml_str = '<?xml version="1.0" encoding="utf-8"?>\n' + ET.tostring(suite, encoding="unicode") + "\n"
    if out_path:
        with open(out_path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(xml_str)
    return xml_str


# --------------------------------------------------------------------------- #
# #20. Streaming JSONL Writer (crash-safe, SIEM/jq ready)
# --------------------------------------------------------------------------- #
class JsonlStreamWriter:
    """Thread-safe line-by-line JSONL finding stream writer."""

    def __init__(self, path: str) -> None:
        self.path = path
        self._lock = threading.Lock()
        self._fh = open(path, "a", encoding="utf-8", newline="\n")

    def write(self, result_dict: Dict[str, Any]) -> None:
        safe = dict(result_dict)
        if "url" in safe and safe["url"]:
            safe["url"] = ext.redact_sensitive_text(str(safe["url"]))
        if "tested_url" in safe and safe["tested_url"]:
            safe["tested_url"] = ext.redact_sensitive_text(str(safe["tested_url"]))
        line = json.dumps(safe, ensure_ascii=False)
        with self._lock:
            self._fh.write(line + "\n")
            self._fh.flush()

    def close(self) -> None:
        with self._lock:
            if self._fh and not self._fh.closed:
                self._fh.close()

    def __enter__(self) -> "JsonlStreamWriter":
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()


# --------------------------------------------------------------------------- #
# #21. Zero-CDN Inline SVG Latency & Boolean Similarity Charts
# --------------------------------------------------------------------------- #
def render_latency_svg(results: Sequence[Any], width: int = 760, height: int = 180) -> str:
    """Render an offline inline SVG bar chart comparing probe vs baseline latency."""
    timed = [r for r in results if r.mode == "time" and r.response_time is not None][:24]
    if not timed:
        return ""
    max_t = max(max(float(r.response_time or 0.0), float(r.baseline_time or 0.0)) for r in timed) or 1.0
    pad_l, pad_r, pad_t, pad_b = 42, 16, 22, 26
    chart_w = max(100, width - pad_l - pad_r)
    chart_h = max(60, height - pad_t - pad_b)
    bar_w = max(4.0, (chart_w / len(timed)) * 0.65)
    step = chart_w / len(timed)
    bars: List[str] = []
    for i, r in enumerate(timed):
        x = pad_l + i * step + (step - bar_w) / 2.0
        val = float(r.response_time or 0.0)
        base = float(r.baseline_time or 0.0)
        bh = (val / max_t) * chart_h
        bbase = (base / max_t) * chart_h
        col = "#f43f5e" if (r.vulnerable and r.confirmed) else ("#f59e0b" if r.vulnerable else "#38bdf8")
        bars.append(
            f'<rect x="{x:.1f}" y="{pad_t + chart_h - bh:.1f}" width="{bar_w:.1f}" height="{max(1.0, bh):.1f}" rx="2" fill="{col}">'
            f'<title>{html.escape(r.url[:60])} | probe={val}s baseline={base}s</title></rect>'
        )
        if base > 0:
            by = pad_t + chart_h - bbase
            bars.append(f'<line x1="{x:.1f}" y1="{by:.1f}" x2="{x + bar_w:.1f}" y2="{by:.1f}" stroke="#10b981" stroke-width="2"/>')
    return (
        f'<svg viewBox="0 0 {width} {height}" width="100%" style="background:#050811;border:1px solid #1e293b;border-radius:8px;margin-bottom:1.2rem" '
        f'role="img" aria-label="Probe vs Baseline Latency Chart">'
        f'<text x="{pad_l}" y="15" fill="#94a3b8" font-size="11" font-family="monospace">Probe Latency (bars) vs Baseline (green tick) — max {max_t:.2f}s</text>'
        f'<text x="6" y="{pad_t + 8}" fill="#64748b" font-size="10" font-family="monospace">{max_t:.1f}s</text>'
        f'<text x="6" y="{pad_t + chart_h}" fill="#64748b" font-size="10" font-family="monospace">0.0s</text>'
        f'<line x1="{pad_l}" y1="{pad_t + chart_h}" x2="{width - pad_r}" y2="{pad_t + chart_h}" stroke="#334155"/>'
        + "".join(bars)
        + "</svg>"
    )


def render_boolean_svg(true_sim: float, false_sim: float, noise_floor: float, width: int = 420, height: int = 76) -> str:
    """Render an inline SVG comparison bar for boolean TRUE/FALSE/noise-floor similarity."""
    def _bw(v: float) -> float:
        return max(2.0, min(1.0, float(v or 0.0)) * (width - 130))
    return (
        f'<svg viewBox="0 0 {width} {height}" width="100%" style="max-width:460px;background:#050811;border-radius:6px;border:1px solid #1e293b">'
        f'<text x="8" y="20" fill="#94a3b8" font-size="10" font-family="monospace">TRUE  {true_sim:.3f}</text>'
        f'<rect x="98" y="10" width="{_bw(true_sim):.1f}" height="12" rx="3" fill="#10b981"/>'
        f'<text x="8" y="42" fill="#94a3b8" font-size="10" font-family="monospace">FALSE {false_sim:.3f}</text>'
        f'<rect x="98" y="32" width="{_bw(false_sim):.1f}" height="12" rx="3" fill="#f43f5e"/>'
        f'<text x="8" y="64" fill="#94a3b8" font-size="10" font-family="monospace">FLOOR {noise_floor:.3f}</text>'
        f'<rect x="98" y="54" width="{_bw(noise_floor):.1f}" height="12" rx="3" fill="#38bdf8"/>'
        f'</svg>'
    )


# --------------------------------------------------------------------------- #
# #22. Collapsible Side-by-Side / Unified Normalized Response Diff Viewer
# --------------------------------------------------------------------------- #
def render_diff_html(baseline_text: str, false_text: str, max_lines: int = 40) -> str:
    """Return an XSS-escaped collapsible HTML diff comparing baseline vs FALSE response."""
    b_lines = (baseline_text or "").splitlines()
    f_lines = (false_text or "").splitlines()
    diff = list(difflib.unified_diff(b_lines, f_lines, fromfile="baseline", tofile="false_probe", lineterm=""))[:max_lines]
    if not diff:
        return ""
    colored = []
    for ln in diff:
        esc = html.escape(ln)
        if ln.startswith("+") and not ln.startswith("+++"):
            colored.append(f'<div style="color:#fda4af;background:rgba(244,63,94,.12)">{esc}</div>')
        elif ln.startswith("-") and not ln.startswith("---"):
            colored.append(f'<div style="color:#6ee7b7;background:rgba(16,185,129,.12)">{esc}</div>')
        else:
            colored.append(f'<div style="color:#94a3b8">{esc}</div>')
    return (
        '<details style="margin-top:8px"><summary style="cursor:pointer;color:#38bdf8;font-family:monospace;font-size:0.8rem">'
        'View Normalized Response Diff (baseline vs FALSE)</summary>'
        '<pre style="background:#050811;border:1px solid #1e293b;border-radius:6px;padding:8px;overflow:auto;font-size:0.75rem;margin-top:6px">'
        + "".join(colored)
        + "</pre></details>"
    )


# --------------------------------------------------------------------------- #
# #23. Slack / Discord / Microsoft Teams Webhook Notifier (no cookies/headers!)
# --------------------------------------------------------------------------- #
def build_webhook_payload(report: Any, kind: str = "slack") -> Dict[str, Any]:
    """Build a platform-formatted webhook JSON body with zero cookies/auth headers by construction."""
    summary = (
        f"BlindStrike v{report.version} scan complete | "
        f"tests={report.total_tests} | flagged={report.vulnerabilities_found} | "
        f"confirmed={report.confirmed_vulnerabilities}"
    )
    flagged_preview = [ext.redact_sensitive_text(u) for u in (report.vulnerable_urls or [])[:5]]
    detail = "\n".join(f"- {u}" for u in flagged_preview) if flagged_preview else "No vulnerable targets flagged."
    k = kind.lower()
    if k == "discord":
        return {"content": f"**{summary}**\n{detail}"}
    if k == "teams":
        return {"title": f"BlindStrike v{report.version} Report", "text": f"{summary}\n\n{detail}"}
    # Slack default
    return {"text": f"*{summary}*\n{detail}"}


def send_webhook_notification(webhook_url: str, report: Any, kind: str = "slack", timeout: float = 10.0) -> bool:
    """Send summary notification to Slack, Discord, or Teams webhook. Never accepts cookies/headers."""
    if not webhook_url or not webhook_url.startswith(("http://", "https://")):
        return False
    import requests
    payload = build_webhook_payload(report, kind=kind)
    try:
        resp = requests.post(webhook_url, json=payload, timeout=timeout)
        return 200 <= resp.status_code < 300
    except requests.exceptions.RequestException:
        return False


# --------------------------------------------------------------------------- #
# #24. Scan Regression Diff Engine (--compare prev.json)
# --------------------------------------------------------------------------- #
def _finding_key(item: Dict[str, Any]) -> Tuple[str, str, str, str]:
    return (
        str(item.get("mode") or "time"),
        str(item.get("method") or "GET").upper(),
        str(item.get("url") or ""),
        str(item.get("payload") or ""),
    )


def compare_reports(prev_json_path: str, current_report: Any) -> Dict[str, Any]:
    """Compare current ScanReport against a previous JSON report into NEW / FIXED / PERSISTENT."""
    with open(prev_json_path, "r", encoding="utf-8") as fh:
        prev = json.load(fh)
    prev_vulns = {
        _finding_key(r): r for r in (prev.get("results") or []) if r.get("vulnerable")
    }
    cur_vulns = {
        _finding_key({"mode": r.mode, "method": r.method, "url": r.url, "payload": r.payload}): r
        for r in current_report.results if r.vulnerable
    }
    new_keys = sorted(set(cur_vulns) - set(prev_vulns))
    fixed_keys = sorted(set(prev_vulns) - set(cur_vulns))
    persistent_keys = sorted(set(cur_vulns) & set(prev_vulns))
    return {
        "previous_file": prev_json_path,
        "new_count": len(new_keys),
        "fixed_count": len(fixed_keys),
        "persistent_count": len(persistent_keys),
        "new": [{"mode": k[0], "method": k[1], "url": k[2], "payload": k[3]} for k in new_keys],
        "fixed": [{"mode": k[0], "method": k[1], "url": k[2], "payload": k[3]} for k in fixed_keys],
        "persistent": [{"mode": k[0], "method": k[1], "url": k[2], "payload": k[3]} for k in persistent_keys],
    }
