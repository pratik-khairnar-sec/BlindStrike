#!/usr/bin/env python3
"""
BlindStrike
===========
Time-Based Blind SQL Injection Testing Framework

By Pratik Khairnar

A time-based Blind SQL Injection testing tool for authorized security
assessments. Injects database-specific delay payloads into a target
request (URL query string, POST body, or a header) and flags a target
as potentially vulnerable when the response is delayed beyond a
configurable threshold, confirmed against a same-target baseline and a
repeat hit — the classic signature of a time-based blind SQLi flaw.

Legal / Ethical Notice
-----------------------
This tool is provided for authorized penetration testing, bug bounty
research under a valid program scope, and educational purposes only.
Running this tool against systems you do not own or do not have explicit
written authorization to test is illegal in most jurisdictions. The
author (Pratik Khairnar) assumes no liability for misuse.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import csv
import difflib
import json
import logging
import os
import random
import re
import statistics
import sys
import threading
import time
from dataclasses import dataclass, field, asdict
from datetime import datetime
from typing import Dict, List, Optional

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

import blindstrike_ext as ext
from blindstrike_pkg import (
    PluginRegistry,
    discovery as bsdisc,
    enterprise as bsent,
    importers as bsimp,
    reporters as bsrep,
    resilience as bsres,
    stats as bsstats,
)

__version__ = "8.0.0"
__author__ = "Pratik Khairnar"
__tool__ = "BlindStrike"

FUZZ_MARKER = "FUZZ"

# Persistent local config (Telegram credentials only) so they don't have to be
# retyped on every run. Lives outside the repo/cwd on purpose so it's never
# accidentally committed or shipped in a report; the wizard writes to it, CLI
# flags and env vars always take priority over it. File mode is restricted to
# the owner (0600) since it holds a bot token.
CONFIG_DIR = os.path.join(os.path.expanduser("~"), ".blindstrike")
CONFIG_PATH = os.path.join(CONFIG_DIR, "config.json")
ENV_TOKEN_VAR = "BLINDSTRIKE_TELEGRAM_TOKEN"
ENV_CHAT_ID_VAR = "BLINDSTRIKE_TELEGRAM_CHAT_ID"


def load_saved_config() -> Dict[str, str]:
    """Read the local ~/.blindstrike/config.json, if any. Never raises - a missing or
    corrupt file is treated as no saved config."""
    try:
        with open(CONFIG_PATH, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


_TELEGRAM_TOKEN_RE = re.compile(r"^\d{6,}:[A-Za-z0-9_-]{20,}$")


def _sanitize_telegram_creds(token: Optional[str], chat_id: Optional[str]) -> tuple:
    """Strip whitespace/newlines and a mistakenly-pasted 'bot' prefix from Telegram
    credentials before they're saved or used.

    A stray trailing newline or space - extremely easy to pick up from copy-pasting a
    token out of a terminal, a message, or a config file - gets silently percent-encoded
    into the request URL by requests/urllib3 rather than rejected, so BlindStrike would
    send a request for a bot token that doesn't actually exist. Telegram's API returns
    HTTP 404 Not Found for that case (as opposed to 401 Unauthorized for a well-formed
    but simply wrong token), which is exactly the failure this fixes.
    """
    if token:
        token = token.strip()
        if token.lower().startswith("bot"):
            token = token[3:]
    if chat_id:
        chat_id = chat_id.strip()
    return token, chat_id


def _telegram_token_looks_valid(token: str) -> bool:
    """Loose structural check (numeric bot ID + ':' + secret) so a clearly-malformed
    token is caught with a clear message before ever making a network call, rather than
    surfacing as an opaque HTTP 404 after the fact."""
    return bool(_TELEGRAM_TOKEN_RE.match(token or ""))


def save_telegram_config(token: str, chat_id: str) -> bool:
    """Persist Telegram credentials locally so future runs don't need --telegram-token/
    --telegram-chat-id or the env vars again. Returns True on success; failure (e.g. no
    write permission) is non-fatal - the scan itself never depends on this succeeding."""
    token, chat_id = _sanitize_telegram_creds(token, chat_id)
    try:
        os.makedirs(CONFIG_DIR, exist_ok=True)
        data = load_saved_config()
        data["telegram_token"] = token
        data["telegram_chat_id"] = chat_id
        with open(CONFIG_PATH, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
        try:
            os.chmod(CONFIG_PATH, 0o600)
        except OSError:
            pass
        return True
    except OSError:
        return False


def resolve_telegram_credentials(cli_token: Optional[str], cli_chat_id: Optional[str]) -> tuple:
    """Resolve Telegram token/chat_id with priority: CLI flags > environment variables
    > saved local config. Returns (token, chat_id, source) where source is one of
    'cli', 'env', 'saved', or None if nothing is configured anywhere.

    Every source is sanitized (whitespace/newline stripped, stray 'bot' prefix removed)
    before being returned - this also self-heals a bad value that was saved by an
    older, unsanitized version of this file.
    """
    if cli_token and cli_chat_id:
        return (*_sanitize_telegram_creds(cli_token, cli_chat_id), "cli")

    env_token, env_chat_id = os.environ.get(ENV_TOKEN_VAR), os.environ.get(ENV_CHAT_ID_VAR)
    if env_token and env_chat_id:
        return (*_sanitize_telegram_creds(env_token, env_chat_id), "env")

    saved = load_saved_config()
    saved_token, saved_chat_id = saved.get("telegram_token"), saved.get("telegram_chat_id")
    if saved_token and saved_chat_id:
        return (*_sanitize_telegram_creds(saved_token, saved_chat_id), "saved")

    return None, None, None


# --------------------------------------------------------------------------- #
# Terminal colors
# --------------------------------------------------------------------------- #
class Color:
    ENABLED = True
    BLUE = "\033[94m"
    GREEN = "\033[1;92m"
    YELLOW = "\033[93m"
    RED = "\033[91m"
    PURPLE = "\033[95m"
    CYAN = "\033[96m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RESET = "\033[0m"

    @staticmethod
    def disable():
        Color.ENABLED = False
        for attr in ("BLUE", "GREEN", "YELLOW", "RED", "PURPLE", "CYAN", "BOLD", "DIM", "RESET"):
            setattr(Color, attr, "")


_ANSI_RE = re.compile(r"\033\[[0-9;]*m")


def _resolve_payloads_dir() -> str:
    if os.path.isdir("payloads"):
        return "payloads"
    bundled = os.path.join(os.path.dirname(os.path.abspath(__file__)), "payloads")
    if os.path.isdir(bundled):
        return bundled
    shared = os.path.join(sys.prefix, "share", "blindstrike", "payloads")
    return shared if os.path.isdir(shared) else "payloads"


def _vis_len(text: str) -> int:
    return len(_ANSI_RE.sub("", text))


def _ui_palette() -> Dict[str, str]:
    if not Color.ENABLED:
        return {k: "" for k in ("M", "C", "G", "P", "Y", "R", "D", "W", "B", "RST")}
    return {
        "M": "\033[38;5;141m",
        "C": "\033[38;5;81m",
        "G": "\033[38;5;114m",
        "P": "\033[38;5;216m",
        "Y": "\033[38;5;221m",
        "R": "\033[38;5;203m",
        "D": "\033[38;5;244m",
        "W": "\033[38;5;255m",
        "B": "\033[1m",
        "RST": "\033[0m",
    }


_ASCII_UI_FALLBACK = str.maketrans({
    "╭": "+", "╮": "+", "╰": "+", "╯": "+", "─": "-", "│": "|",
    "✓": "OK", "●": "*", "○": "o", "·": "|", "—": "-",
})


def _ui_safe(text: str) -> str:
    enc = getattr(sys.stdout, "encoding", None) or "utf-8"
    try:
        text.encode(enc)
        return text
    except (UnicodeEncodeError, LookupError):
        return text.translate(_ASCII_UI_FALLBACK).encode(enc, errors="replace").decode(enc, errors="replace")


def _ui_box(title: str, lines: List[str], bcol_key: str = "C") -> None:
    pal = _ui_palette()
    bcol, rst = pal[bcol_key], pal["RST"]
    max_ln = max([_vis_len(ln) for ln in lines] + [_vis_len(title) + 4, 82])
    wbox = min(104, max(88, max_ln + 6))
    inner = wbox - 2
    t_clean = f" {title} " if title else ""
    pad_top = max(0, inner - _vis_len(t_clean) - 2)
    print(_ui_safe(f"  {bcol}╭──{t_clean}{'─' * pad_top}╮{rst}"))
    for ln in lines:
        pad = max(0, inner - _vis_len(ln) - 2)
        print(_ui_safe(f"  {bcol}│{rst}  {ln}{' ' * pad}{bcol}│{rst}"))
    print(_ui_safe(f"  {bcol}╰{'─' * inner}╯{rst}"))


BANNER = r"""
    ____  ___           __   _____ __       _ __
   / __ )/ (_)___  ____/ /  / ___// /______(_) /_____
  / __  / / / __ \/ __  /   \__ \/ __/ ___/ / //_/ _ \
 / /_/ / / / / / / /_/ /   ___/ / /_/ /  / / ,< /  __/
/_____/_/_/_/ /_/\__,_/   /____/\__/_/  /_/_/|_|\___/
"""


def build_logger(verbose: bool, log_file: Optional[str], stream: Any = None) -> logging.Logger:
    logger = logging.getLogger("blindstrike")
    logger.setLevel(logging.DEBUG if verbose else logging.INFO)
    logger.handlers.clear()

    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", "%H:%M:%S")

    stream_handler = logging.StreamHandler(stream if stream is not None else sys.stdout)
    stream_handler.setFormatter(fmt)
    logger.addHandler(stream_handler)

    if log_file:
        file_handler = logging.FileHandler(log_file, encoding="utf-8")
        file_handler.setFormatter(fmt)
        logger.addHandler(file_handler)

    return logger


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
    tool: str = __tool__
    version: str = __version__
    author: str = __author__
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
        import io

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

            # Build shell-safe curl command for instant PoC reproduction (XSS-safe data attr)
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
    <span>🛡️ <b>Triage Verification:</b> Automatically verified through independent repeat delay confirmation. Verify in Burp Suite / terminal before bug bounty submission.</span>
  </div>
</div>""")

        table_html = "\n".join(table_rows) if table_rows else "<tr><td colspan='7' class='empty-cell'>No vulnerabilities flagged during this scan session.</td></tr>"
        poc_html = "\n".join(poc_blocks) if poc_blocks else '<div class="empty-poc"><p>Zero confirmed vulnerabilities identified across all scanned targets.</p></div>'

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{__tool__} v{__version__} Security Assessment Report</title>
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
    if (status === 'all') {{
      row.style.display = '';
    }} else {{
      row.style.display = row.dataset.status === status ? '' : 'none';
    }}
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
      <h1>⚡ {__tool__} v{__version__} Security Assessment Report</h1>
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


def _html_escape(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


class BlindSQLi:
    """Core Blind SQL Injection testing engine."""

    USER_AGENTS = [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Edg/124.0.0.0",
        "Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) Gecko/20100101 Firefox/125.0",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:125.0) Gecko/20100101 Firefox/125.0",
        "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36",
        "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1",
    ]

    def __init__(
        self,
        logger: logging.Logger,
        threshold: float = 10.0,
        timeout: float = 20.0,
        random_ua: bool = True,
        method: str = "GET",
        data: Optional[str] = None,
        headers: Optional[Dict[str, str]] = None,
        header_name: Optional[str] = None,
        confirm: bool = True,
        baseline_samples: int = 2,
        retries: int = 1,
        insecure: bool = False,
        proxy: Optional[str] = None,
        mode: str = "time",
        stop_on_confirm: bool = False,
        telegram_token: Optional[str] = None,
        telegram_chat_id: Optional[str] = None,
        adaptive_baseline: bool = False,
        smart_normalize: bool = False,
        rate_limit: float = 0.0,
        delay: float = 0.0,
        jitter: float = 0.0,
        stop_target_on_confirm: bool = False,
        checkpoint: Optional[ext.CheckpointStore] = None,
        show_progress: bool = False,
    ):
        self.logger = logger
        self.threshold = threshold
        self.timeout = timeout
        self.random_ua = random_ua
        self.method = method.upper()
        self.data_template = data
        self.extra_headers = headers or {}
        self.header_name = header_name
        self.confirm = confirm
        self.baseline_samples = max(1, baseline_samples)
        self.insecure = insecure
        self.mode = mode
        self.stop_on_confirm = stop_on_confirm
        self.stop_target_on_confirm = stop_target_on_confirm
        self.adaptive_baseline = adaptive_baseline
        self.smart_normalize = smart_normalize
        self.rate_limiter = ext.RateLimiter(rate_limit=rate_limit, delay=delay, jitter=jitter)
        self.checkpoint = checkpoint
        self.show_progress = show_progress
        self._progress: Optional[ext.ProgressTracker] = None
        self.telegram_token = telegram_token
        self.telegram_chat_id = telegram_chat_id
        self.report = ScanReport(threshold_seconds=threshold)
        # Set once a confirmed finding is hit with --stop-on-confirm active. Checked by
        # run()'s dispatch loop (both sequential and threaded) so no further requests
        # are sent to the target once a real confirmed finding exists.
        self._stop_event = threading.Event()
        self._result_lock = threading.Lock()
        self._stopped_targets: set = set()
        self._baseline_cache: Dict[str, float] = {}
        self._baseline_stats_cache: Dict[str, Dict[str, float]] = {}
        self._baseline_raw_cache: Dict[str, List[float]] = {}
        self._baseline_status_cache: Dict[str, Optional[int]] = {}
        self._content_type_cache: Dict[str, str] = {}
        self._timing_phases_cache: Dict[str, Dict[str, Optional[float]]] = {}
        self._diff_snippets: Dict[str, str] = {}
        # v8.0.0 modular controls (all opt-in; default behavior unchanged)
        self.content_aware_diff: bool = False
        self.three_way_boolean: bool = False
        self.measure_phases: bool = False
        self.circuit_breaker: Optional[bsres.CircuitBreaker] = None
        self.honor_retry_after: bool = False
        self.drift_tracker: Optional[bsres.BaselineDriftTracker] = None
        self.csrf_refresher: Optional[bsres.CSRFTokenRefresher] = None
        self.redirect_trace: bool = False
        self.max_redirects: int = 5
        self.safety_budget: Optional[bsres.SafetyBudget] = None
        self.jsonl_writer: Optional[bsrep.JsonlStreamWriter] = None
        self.audit_logger: Optional[bsent.AuditLogger] = None
        self.live_tui: Optional[bsent.LiveTUI] = None
        self.plugin_registry: Optional[PluginRegistry] = None
        # Boolean mode baseline: a list of (status_code, body) pairs from clean control
        # requests per target, used to measure the page's own natural noise floor
        # (dynamic timestamps, CSRF tokens, ad slots, etc.) so real true/false content
        # differences can be told apart from a page that simply never renders twice
        # identically.
        self._content_baseline_cache: Dict[str, List[tuple]] = {}

        self.session = requests.Session()
        # read=0 is deliberate: a read timeout IS our detection signal for time-based
        # SQLi. If it were retried like a normal transient error, urllib3 exhausts the
        # retry budget and re-raises it wrapped as a generic ConnectionError instead of
        # requests.exceptions.Timeout - which made the scanner's own timeout-as-signal
        # handling silently fail to recognize it. Connect errors and 5xx responses are
        # still retried normally.
        retry_cfg = Retry(total=retries, connect=retries, status=retries, read=0,
                           backoff_factor=0.5, status_forcelist=[500, 502, 503, 504])
        adapter = HTTPAdapter(max_retries=retry_cfg)
        self.session.mount("http://", adapter)
        self.session.mount("https://", adapter)
        if proxy:
            self.session.proxies = {"http": proxy, "https": proxy}
        if insecure:
            self.session.verify = False
            try:
                import urllib3

                urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
            except Exception:
                pass

    def get_user_agent(self) -> str:
        return random.choice(self.USER_AGENTS) if self.random_ua else self.USER_AGENTS[0]

    @staticmethod
    def read_lines(path: str) -> List[str]:
        """Read a file and return a list of non-empty, stripped lines (ignoring '#' comments)."""
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            return [line.strip() for line in fh if line.strip() and not line.strip().startswith("#")]

    def _inject(self, url: str, payload: str) -> str:
        """Inject a payload at the FUZZ marker if present, else append it to the URL.

        The payload's '#' characters are percent-encoded to %23 first: urllib3/requests
        treats a raw '#' as the start of a URL fragment and silently drops it and
        everything after it before the request is ever sent. Several bundled MySQL/
        Postgres payloads end in '#' as a comment terminator, so without this they were
        being transmitted broken (truncated), causing false negatives on real targets.
        No other characters are touched, so already percent-encoded payloads
        (e.g. the %0d%0a-based ones) are not double-encoded.
        """
        safe_payload = payload.replace("#", "%23")
        if FUZZ_MARKER in url:
            return url.replace(FUZZ_MARKER, safe_payload)
        return f"{url}{safe_payload}"

    def _inject_data(self, payload: str, data_override: Optional[str] = None) -> Optional[str]:
        tmpl = self.data_template if data_override is None else data_override
        if tmpl is None:
            return None
        if FUZZ_MARKER in tmpl:
            return tmpl.replace(FUZZ_MARKER, payload)
        return tmpl + payload

    def _do_request(self, url: str, cookie: Optional[str], payload_data: Optional[str],
                     headers: Dict[str, str]) -> tuple:
        """Fire one request, return (elapsed_seconds, status_code, body_text, error_str).

        body_text is None on any error, and is only meaningfully used by boolean-mode
        content diffing - time-based mode callers simply ignore it.
        """
        if self.safety_budget is not None:
            ok_b, reason = self.safety_budget.check_and_consume()
            if not ok_b:
                self._stop_event.set()
                return 0.0, None, None, f"Budget stopped: {reason}"
        if self.circuit_breaker is not None and not self.circuit_breaker.allow(url):
            return 0.0, None, None, "Circuit breaker open for host"
        self.rate_limiter.wait(self._stop_event)
        if self.csrf_refresher is not None:
            headers = self.csrf_refresher.inject_header(headers)
        cookies = {"cookie": cookie} if cookie else None
        start = time.time()
        try:
            if self.redirect_trace:
                tr = bsres.fetch_with_redirect_trace(
                    self.session, self.method, url, headers=headers,
                    timeout=self.timeout, max_redirects=self.max_redirects,
                )
                elapsed = round(time.time() - start, 3)
                status = tr.get("final_status")
                body = tr.get("body")
                self._content_type_cache[url] = ""
                if self.audit_logger is not None:
                    self.audit_logger.log_event("request", self.method, url, status, elapsed, f"hops={len(tr.get('hops') or [])}")
                return elapsed, status, body, None
            resp = self.session.request(
                self.method,
                url,
                headers=headers,
                cookies=cookies,
                data=payload_data if self.method in ("POST", "PUT", "PATCH") else None,
                timeout=self.timeout,
            )
            elapsed = round(time.time() - start, 3)
            if self.csrf_refresher is not None:
                self.csrf_refresher.update_from_response(resp.text, dict(resp.headers))
            if self.honor_retry_after and resp.status_code in (429, 503):
                ra_wait = bsres.parse_retry_after(resp.headers.get("Retry-After"))
                if ra_wait > 0:
                    self._stop_event.wait(timeout=ra_wait)
            if self.circuit_breaker is not None:
                if resp.status_code in (429, 500, 502, 503, 504):
                    self.circuit_breaker.record_failure(url, status_code=resp.status_code)
                else:
                    self.circuit_breaker.record_success(url)
            self._content_type_cache[url] = str(resp.headers.get("Content-Type") or "")
            if self.audit_logger is not None:
                self.audit_logger.log_event("request", self.method, url, resp.status_code, elapsed)
            return elapsed, resp.status_code, resp.text, None
        except requests.exceptions.Timeout:
            elapsed = round(time.time() - start, 3)
            if self.circuit_breaker is not None:
                self.circuit_breaker.record_failure(url)
            if self.audit_logger is not None:
                self.audit_logger.log_event("timeout", self.method, url, None, elapsed)
            return elapsed, None, None, "Request timed out"
        except requests.exceptions.RequestException as exc:
            elapsed = round(time.time() - start, 3)
            msg = str(exc)
            if "read timed out" in msg.lower() or "readtimeouterror" in msg.lower():
                if self.circuit_breaker is not None:
                    self.circuit_breaker.record_failure(url)
                return elapsed, None, None, "Request timed out"
            if self.circuit_breaker is not None:
                self.circuit_breaker.record_failure(url)
            if self.safety_budget is not None:
                hit, _ = self.safety_budget.record_error()
                if hit:
                    self._stop_event.set()
            if self.audit_logger is not None:
                self.audit_logger.log_event("error", self.method, url, None, elapsed, msg[:120])
            return elapsed, None, None, msg

    def get_baseline(self, url: str, cookie: Optional[str], headers: Dict[str, str],
                     data_override: Optional[str] = None) -> float:
        """Measure normal (non-payload) response time for a target, cached per URL."""
        cache_key = url if data_override is None else f"{url}\x00{data_override}"
        if cache_key in self._baseline_cache:
            return self._baseline_cache[cache_key]

        samples = []
        active_tmpl = self.data_template if data_override is None else data_override
        control_data = self._inject_data("", data_override=data_override) if active_tmpl is not None else None
        control_url = self._inject(url, "") if FUZZ_MARKER in url else url
        for _ in range(self.baseline_samples):
            elapsed, st_code, _, err = self._do_request(control_url, cookie, control_data, headers)
            if err is None:
                samples.append(elapsed)
                if cache_key not in self._baseline_status_cache:
                    self._baseline_status_cache[cache_key] = st_code
        stats = ext.compute_timing_stats(samples)
        baseline = stats["median"]
        self._baseline_cache[cache_key] = baseline
        self._baseline_stats_cache[cache_key] = stats
        self._baseline_raw_cache[cache_key] = list(samples)
        if self.measure_phases and cache_key not in self._timing_phases_cache:
            self._timing_phases_cache[cache_key] = bsstats.measure_timing_phases(control_url, timeout=min(5.0, self.timeout))
        return baseline

    def get_content_baseline(self, url: str, cookie: Optional[str], headers: Dict[str, str],
                             data_override: Optional[str] = None) -> List[tuple]:
        """Fetch clean control responses (status, body) for boolean-mode diffing, cached
        per target. Also used to measure the page's own natural noise floor (dynamic
        content that differs between two identical requests) so real true/false
        differences aren't confused with a page that never renders twice the same.
        """
        cache_key = url if data_override is None else f"{url}\x00{data_override}"
        if cache_key in self._content_baseline_cache:
            return self._content_baseline_cache[cache_key]

        active_tmpl = self.data_template if data_override is None else data_override
        control_data = self._inject_data("", data_override=data_override) if active_tmpl is not None else None
        control_url = self._inject(url, "") if FUZZ_MARKER in url else url
        samples = []
        for _ in range(max(2, self.baseline_samples)):
            _, status, body, err = self._do_request(control_url, cookie, control_data, headers)
            if err is None and body is not None:
                samples.append((status, body))
        self._content_baseline_cache[cache_key] = samples
        return samples

    _DYNAMIC_TOKEN_RE = re.compile(r"\d+")

    @classmethod
    def _normalize(cls, body: str) -> str:
        """Collapse runs of digits to a single placeholder before diffing.

        Real pages routinely carry small per-request dynamic content - visitor
        counters, timestamps, CSRF tokens, cache-busting query params reflected in the
        page, ad-slot IDs - almost always numeric or hex-numeric. Left in, this noise
        dilutes the similarity ratio enough to hide a real boolean-based content
        difference underneath it (verified: on a realistic product-page vs
        empty-result-page pair, raw similarity separated true/false by only ~0.10 from
        the noise floor; after normalization the noise floor collapses to a clean 1.0
        and the genuine content difference remains fully intact).
        """
        return cls._DYNAMIC_TOKEN_RE.sub("#", body)

    @classmethod
    def _similarity(cls, a: str, b: str) -> float:
        """Content similarity in [0.0, 1.0] after stripping numeric noise. Uses the
        accurate ratio() rather than quick_ratio(): quick_ratio() is a fast upper-bound
        approximation that can overestimate similarity enough to mask a real
        boolean-based difference, and pages here are small enough (HTML fragments,
        not multi-MB files) that the extra cost is negligible."""
        if a is None or b is None:
            return 0.0
        return difflib.SequenceMatcher(None, cls._normalize(a), cls._normalize(b)).ratio()

    def _norm_for_mode(self, body: str, content_type: str = "") -> str:
        out = body
        if self.content_aware_diff:
            out = bsstats.normalize_by_content_type(out, content_type=content_type)
        elif self.smart_normalize:
            out = ext.smart_normalize(out)
        else:
            out = self._normalize(out)
        if self.plugin_registry is not None and self.plugin_registry.normalizers:
            out = self.plugin_registry.apply_normalizers(out)
        return out

    def _sim_for_mode(self, a: Optional[str], b: Optional[str], content_type: str = "") -> float:
        if a is None or b is None:
            return 0.0
        na = self._norm_for_mode(a, content_type=content_type)
        nb = self._norm_for_mode(b, content_type=content_type)
        if self.content_aware_diff:
            return bsstats.fast_similarity(na, nb)
        return difflib.SequenceMatcher(None, na, nb).ratio()

    def perform_boolean_request(self, url: str, true_payload: str, false_payload: str,
                                 cookie: Optional[str], data_override: Optional[str] = None) -> ScanResult:
        """Boolean-based detection: inject a TRUE and a FALSE condition and compare each
        response's content against a set of clean control responses. A target is flagged
        only if the TRUE response looks like normal page content while the FALSE response
        looks meaningfully different - and that gap exceeds the page's own natural noise
        floor (measured from two-or-more clean control requests), so dynamic content
        (timestamps, CSRF tokens, ad slots) doesn't produce false positives.
        """
        headers = {"User-Agent": self.get_user_agent(), **self.extra_headers}
        combined_payload = f"{true_payload}|||{false_payload}"

        control_samples = self.get_content_baseline(url, cookie, headers, data_override=data_override)
        if not control_samples:
            return ScanResult(
                url=url, payload=combined_payload, tested_url=url, method=self.method,
                vulnerable=False, confirmed=False, status_code=None, response_time=None,
                mode="boolean", error="Could not fetch a baseline control response",
            )
        baseline_status = control_samples[0][0]
        # Noise floor: how similar two clean requests already are to each other, absent
        # any payload at all. If the page is highly dynamic, this will be well below 1.0,
        # and the boolean thresholds below adapt accordingly instead of assuming a static page.
        if len(control_samples) >= 2:
            noise_floor = min(
                self._sim_for_mode(control_samples[i][1], control_samples[j][1])
                for i in range(len(control_samples))
                for j in range(i + 1, len(control_samples))
            )
        else:
            noise_floor = 1.0

        true_url = self._inject(url, true_payload)
        false_url = self._inject(url, false_payload)
        true_data = self._inject_data(true_payload, data_override=data_override)
        false_data = self._inject_data(false_payload, data_override=data_override)

        _, true_status, true_body, true_err = self._do_request(true_url, cookie, true_data, headers)
        _, false_status, false_body, false_err = self._do_request(false_url, cookie, false_data, headers)

        if true_err or false_err:
            return ScanResult(
                url=url, payload=combined_payload, tested_url=f"{true_url}  |||  {false_url}",
                method=self.method, vulnerable=False, confirmed=False,
                status_code=true_status, response_time=None, mode="boolean",
                error=(true_err or false_err),
            )

        true_sim = max(self._sim_for_mode(true_body, cs[1]) for cs in control_samples)
        false_sim = max(self._sim_for_mode(false_body, cs[1]) for cs in control_samples)
        len_delta = abs(len(true_body or "") - len(false_body or ""))

        # Guard against WAF/rate-limit challenge pages masquerading as SQL boolean divergence.
        rate_or_waf_false = false_status in (403, 406, 429, 503) or true_status in (429, 503)
        pair_gap = true_sim - false_sim

        # TRUE must look like the normal/control page (within the page's own noise floor,
        # plus a small tolerance), AND the FALSE condition must diverge meaningfully
        # beyond both the noise floor and the TRUE response (>= 0.12 separation).
        true_looks_normal = true_sim >= max(noise_floor - 0.03, 0.80)
        false_diverges = (false_sim <= max(noise_floor - 0.10, 0.0)) and (pair_gap >= 0.12)
        status_diverges = (
            (true_status != false_status)
            and (true_status == baseline_status)
            and (false_status not in (403, 406, 429, 503))
        )
        vulnerable = (not rate_or_waf_false) and true_looks_normal and (false_diverges or status_diverges)

        confirmed = False
        if vulnerable and self.confirm:
            _, true_status2, true_body2, true_err2 = self._do_request(true_url, cookie, true_data, headers)
            _, false_status2, false_body2, false_err2 = self._do_request(false_url, cookie, false_data, headers)
            if not true_err2 and not false_err2 and false_status2 not in (403, 406, 429, 503) and true_status2 not in (429, 503):
                true_sim2 = max(self._sim_for_mode(true_body2, cs[1]) for cs in control_samples)
                false_sim2 = max(self._sim_for_mode(false_body2, cs[1]) for cs in control_samples)
                true_ok2 = true_sim2 >= max(noise_floor - 0.03, 0.80)
                false_ok2 = (false_sim2 <= max(noise_floor - 0.10, 0.0)) and ((true_sim2 - false_sim2) >= 0.12)
                status_ok2 = (
                    (true_status2 != false_status2)
                    and (true_status2 == baseline_status)
                    and (false_status2 not in (403, 406, 429, 503))
                )
                confirmed = true_ok2 and (false_ok2 or status_ok2)

        return ScanResult(
            url=url, payload=combined_payload, tested_url=f"{true_url}  |||  {false_url}",
            method=self.method, vulnerable=vulnerable, confirmed=confirmed,
            status_code=true_status, response_time=None, mode="boolean",
            true_similarity=round(true_sim, 3), false_similarity=round(false_sim, 3),
            noise_floor=round(noise_floor, 3),
            body_length_delta=len_delta, status_diverged=bool(status_diverges),
        )

    def perform_request(self, url: str, payload: str, cookie: Optional[str],
                        data_override: Optional[str] = None) -> ScanResult:
        """Send one payload request, compare against baseline, and optionally re-confirm."""
        tested_url = self._inject(url, payload)
        payload_data = self._inject_data(payload, data_override=data_override)

        # Baseline MUST be measured with clean headers. Building the header-injection
        # payload before this point would mean the "control" request already carries
        # the delay-triggering value, making delta ~0 even on a truly vulnerable header.
        base_headers = {"User-Agent": self.get_user_agent(), **self.extra_headers}
        baseline = self.get_baseline(url, cookie, base_headers, data_override=data_override)
        cache_key = url if data_override is None else f"{url}\x00{data_override}"
        bstats = self._baseline_stats_cache.get(cache_key, {"median": baseline, "stddev": 0.0, "mad": 0.0})
        if self.adaptive_baseline:
            eff_threshold, eff_delta = ext.compute_adaptive_threshold(self.threshold, bstats)
        else:
            eff_threshold, eff_delta = self.threshold, self.threshold * 0.6

        headers = dict(base_headers)
        if self.header_name:
            headers[self.header_name] = payload

        elapsed, status, _, err = self._do_request(tested_url, cookie, payload_data, headers)
        timed_out = err == "Request timed out"

        # A genuine connection/HTTP error tells us nothing about timing - discard it.
        # A timeout is different: it means the response took at least --timeout to
        # arrive, which is itself consistent with (and often stronger evidence of) a
        # delay-based injection. Previously this was filed as a plain "error" and
        # silently dropped from vulnerabilities_found, causing false negatives whenever
        # the true delay exceeded --timeout.
        if err and not timed_out:
            return ScanResult(
                url=url, payload=payload, tested_url=tested_url, method=self.method,
                vulnerable=False, confirmed=False, status_code=None,
                response_time=elapsed, baseline_time=baseline, delta=None,
                timed_out=False, error=err,
                baseline_stddev=bstats.get("stddev"), effective_threshold=eff_threshold,
            )

        if status in (429, 503):
            return ScanResult(
                url=url, payload=payload, tested_url=tested_url, method=self.method,
                vulnerable=False, confirmed=False, status_code=status,
                response_time=elapsed, baseline_time=baseline, delta=None,
                timed_out=False, error=f"HTTP {status} rate-limit/tarpit ignored",
                baseline_stddev=bstats.get("stddev"), effective_threshold=eff_threshold,
            )

        raw_base_samples = self._baseline_raw_cache.get(cache_key) or []
        if timed_out:
            delta = None
            vulnerable = bool(raw_base_samples) and elapsed >= eff_threshold
        else:
            delta = round(elapsed - baseline, 3)
            vulnerable = elapsed >= eff_threshold and delta >= eff_delta

        # "confirmed" requires BOTH a reproduced delay AND a paired fresh clean control
        # request staying fast, eliminating Tor/network-jitter spike false positives.
        confirmed = False
        if vulnerable and self.confirm:
            elapsed2, status2, _, err2 = self._do_request(tested_url, cookie, payload_data, headers)
            timed_out2 = err2 == "Request timed out"
            active_tmpl = self.data_template if data_override is None else data_override
            ctrl_data = self._inject_data("", data_override=data_override) if active_tmpl is not None else None
            ctrl_url = self._inject(url, "") if FUZZ_MARKER in url else url
            ctrl_elapsed, _, _, ctrl_err = self._do_request(ctrl_url, cookie, ctrl_data, base_headers)
            ctrl_is_fast = (not ctrl_err) and (ctrl_elapsed < max(eff_threshold * 0.5, baseline + 2.0))
            if status2 in (429, 503) or not ctrl_is_fast:
                confirmed = False
            elif timed_out2:
                confirmed = True
            elif not err2:
                delta2 = round(elapsed2 - ctrl_elapsed, 3)
                confirmed = elapsed2 >= eff_threshold and delta2 >= eff_delta

        if self.drift_tracker is not None and not vulnerable and not err and status is not None:
            if self.drift_tracker.observe_and_should_rebaseline(
                cache_key, baseline, self._baseline_status_cache.get(cache_key), elapsed, status
            ):
                self._baseline_cache.pop(cache_key, None)

        pval = None
        raw_base = self._baseline_raw_cache.get(cache_key) or []
        if vulnerable and len(raw_base) >= 2:
            mw = bsstats.mann_whitney_u(raw_base, [elapsed])
            pval = mw.get("p_value")

        return ScanResult(
            url=url, payload=payload, tested_url=tested_url, method=self.method,
            vulnerable=vulnerable, confirmed=confirmed, status_code=status,
            response_time=elapsed, baseline_time=baseline, delta=delta,
            timed_out=timed_out, error=("Request timed out" if timed_out else None),
            baseline_stddev=bstats.get("stddev"), effective_threshold=eff_threshold,
            p_value=pval, timing_phases=self._timing_phases_cache.get(cache_key),
        )

    def _is_target_stopped(self, url: str) -> bool:
        with self._result_lock:
            return url in self._stopped_targets

    def _handle_result(self, result: ScanResult, save_checkpoint: bool = True, variant: str = "") -> None:
        with self._result_lock:
            self.report.total_tests += 1
            self.report.results.append(result)
            if save_checkpoint and self.checkpoint is not None:
                self.checkpoint.record(result.url, result.payload, asdict(result), variant=variant)
            if self.jsonl_writer is not None:
                self.jsonl_writer.write(asdict(result))
            if self.live_tui is not None:
                self.live_tui.record(result.url, result.response_time, result.vulnerable, result.confirmed)
            if self._progress is not None:
                self._progress.update(flagged=result.vulnerable, confirmed=result.confirmed)

            # A non-vulnerable error (connection failure, non-timeout exception) tells us
            # nothing - log and skip. A vulnerable result that happens to carry a timeout
            # note must still flow through to the vulnerable branch below.
            if result.error and not result.vulnerable:
                self.logger.debug(f"{Color.DIM}✗ Error: {result.tested_url} -> {result.error}{Color.RESET}")
                return

            if result.vulnerable:
                self.report.vulnerabilities_found += 1
                self.report.vulnerable_urls.append(result.tested_url)
                timeout_note = " [response exceeded --timeout]" if result.timed_out else ""

                if result.mode == "boolean":
                    evidence = (
                        f"true~baseline={result.true_similarity}, false~baseline={result.false_similarity}, "
                        f"noise_floor={result.noise_floor}"
                    )
                else:
                    delta_str = f", delta={result.delta}s" if result.delta is not None else ""
                    evidence = f"time={result.response_time}s, baseline={result.baseline_time}s{delta_str}"

                if result.confirmed:
                    self.report.confirmed_vulnerabilities += 1
                    label = "CONFIRMED Boolean-Based SQLi" if result.mode == "boolean" else "CONFIRMED SQLi"
                    self.logger.info(
                        f"{Color.GREEN}✓✓ {label}: {result.tested_url}{timeout_note} ({evidence}){Color.RESET}"
                    )
                    if self.telegram_token and self.telegram_chat_id:
                        send_telegram_confirmed_alert(
                            self.telegram_token, self.telegram_chat_id, result, self.logger
                        )
                    if self.stop_on_confirm:
                        self.logger.warning(
                            f"{Color.YELLOW}--stop-on-confirm is set - a confirmed finding was hit, "
                            f"halting further requests to this target.{Color.RESET}"
                        )
                        self._stop_event.set()
                    elif self.stop_target_on_confirm:
                        self._stopped_targets.add(result.url)
                        self.logger.info(
                            f"{Color.YELLOW}--stop-target-on-confirm: confirmed hit on {result.url}; "
                            f"skipping remaining payloads for this target only.{Color.RESET}"
                        )
                elif not self.confirm:
                    self.logger.info(
                        f"{Color.YELLOW}⚠ FLAGGED (confirmation disabled, verify manually): "
                        f"{result.tested_url}{timeout_note} ({evidence}){Color.RESET}"
                    )
                else:
                    self.logger.info(
                        f"{Color.YELLOW}✓ Possible SQLi (unconfirmed on retest): {result.tested_url}{timeout_note} "
                        f"({evidence}){Color.RESET}"
                    )
            else:
                self.logger.debug(
                    f"{Color.RED}✗ Not vulnerable: {result.tested_url} "
                    f"(status={result.status_code}, time={result.response_time}s, "
                    f"baseline={result.baseline_time}s){Color.RESET}"
                )

    def run(self, urls: List[str], payloads: List[str], cookie: Optional[str], threads: int,
            tasks: Optional[List[tuple]] = None) -> ScanReport:
        self.report.started_at = datetime.now().isoformat(timespec="seconds")
        work_items = tasks if tasks is not None else [(u, None) for u in urls]

        # Rehydrate prior results when resuming from a checkpoint
        if self.checkpoint is not None and self.checkpoint.results:
            valid_fields = set(ScanResult.__dataclass_fields__.keys())
            for rdict in self.checkpoint.results:
                filtered = {k: v for k, v in rdict.items() if k in valid_fields}
                try:
                    self._handle_result(ScanResult(**filtered), save_checkpoint=False)
                except TypeError:
                    continue

        remaining = [
            (url, data_ovr, payload)
            for (url, data_ovr) in work_items
            for payload in payloads
            if self.checkpoint is None or not self.checkpoint.is_done(url, payload, variant=(data_ovr or ""))
        ]
        self._progress = ext.ProgressTracker(len(remaining), enabled=self.show_progress)

        def dispatch(url: str, payload_line: str, data_ovr: Optional[str]) -> Optional[ScanResult]:
            if self._stop_event.is_set() or self._is_target_stopped(url):
                return None
            if self.mode == "boolean":
                true_payload, _, false_payload = payload_line.partition("|||")
                if data_ovr is None:
                    return self.perform_boolean_request(url, true_payload.strip(), false_payload.strip(), cookie)
                return self.perform_boolean_request(
                    url, true_payload.strip(), false_payload.strip(), cookie, data_override=data_ovr
                )
            if data_ovr is None:
                return self.perform_request(url, payload_line, cookie)
            return self.perform_request(url, payload_line, cookie, data_override=data_ovr)

        try:
            if threads <= 1:
                for url, data_ovr, payload in remaining:
                    if self._stop_event.is_set():
                        break
                    if self._is_target_stopped(url):
                        continue
                    result = dispatch(url, payload, data_ovr)
                    if result is not None:
                        self._handle_result(result, variant=(data_ovr or ""))
            else:
                with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as pool:
                    future_map = {
                        pool.submit(dispatch, url, payload, data_ovr): (data_ovr or "")
                        for (url, data_ovr, payload) in remaining
                    }
                    for future in concurrent.futures.as_completed(future_map):
                        if self._stop_event.is_set():
                            # A confirmed finding has already been hit; stop processing
                            # further results and cancel anything not yet started (some
                            # already-in-flight requests may still complete in the
                            # background and be discarded - that's an acceptable
                            # trade-off for "stop ASAP" rather than a hard socket-level
                            # abort).
                            for f in future_map:
                                f.cancel()
                            break
                        result = future.result()
                        if result is not None:
                            self._handle_result(result, variant=future_map[future])
        except KeyboardInterrupt:
            self.logger.warning(f"{Color.YELLOW}Scan interrupted by user.{Color.RESET}")
        finally:
            if self.checkpoint is not None:
                self.checkpoint.flush()

        self.report.finished_at = datetime.now().isoformat(timespec="seconds")
        return self.report

    def save_vulnerable_urls(self, filename: str) -> None:
        with open(filename, "w", encoding="utf-8") as fh:
            for url in self.report.vulnerable_urls:
                fh.write(f"{url}\n")


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="blindstrike.py",
        description=(
            f"{__tool__} - Blind SQL Injection Testing Framework (By {__author__})\n\n"
            "Time-based Blind SQL Injection scanner for authorized security "
            "assessments. Injects payloads into a URL, POST body, or header and "
            "flags a target as potentially vulnerable when the response is "
            "delayed beyond a configurable threshold, verified against a "
            "measured baseline and (by default) a repeat request."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  # Single URL, payload appended at the end (classic mode)\n"
            "  python blindstrike.py -u \"http://target.com/item?id=1\" -p payloads/mysql.txt\n\n"
            "  # Inject at an exact point using the FUZZ marker\n"
            "  python blindstrike.py -u \"http://target.com/item?id=1FUZZ&cat=2\" -p payloads/mysql.txt\n\n"
            "  # POST body injection\n"
            "  python blindstrike.py -u \"http://target.com/login\" -X POST "
            "-d \"user=admin&pass=FUZZ\" -p payloads/mysql.txt\n\n"
            "  # Inject via a header (e.g. testing X-Forwarded-For)\n"
            "  python blindstrike.py -u \"http://target.com/\" --header-name X-Forwarded-For "
            "-p payloads/mysql.txt\n\n"
            "  # List of URLs, 10 threads, save vulnerable URLs + JSON + HTML report\n"
            "  python blindstrike.py -l urls.txt -p payloads/generic.txt -t 10 "
            "-o vulnerable.txt --report report.json --html-report report.html\n\n"
            "  # Custom delay threshold and cookie, verbose output\n"
            "  python blindstrike.py -u \"http://target.com/search?q=test\" "
            "-p payloads/postgresql.txt --threshold 8 -c \"session=abc123\" -v\n\n"
            "  # No banner, no color, no confirmation retest (CI / pipe-friendly)\n"
            "  python blindstrike.py -u \"http://target.com/\" -p payloads/xor.txt --no-banner --no-color --no-confirm\n"
        ),
    )

    target_group = parser.add_mutually_exclusive_group(required=False)
    target_group.add_argument("-u", "--url", help="Single target URL to test. Use the literal FUZZ marker to pick the exact injection point.")
    target_group.add_argument("-l", "--list", dest="url_list", help="Path to a file containing target URLs (one per line).")

    parser.add_argument(
        "-p", "--payloads",
        help="Path to the payload file. For --mode time (default), one delay payload per "
             "line (e.g. payloads/mysql.txt). For --mode boolean, each line is "
             "'TRUE_PAYLOAD|||FALSE_PAYLOAD' (see payloads/boolean_generic.txt).",
    )
    parser.add_argument(
        "--mode", choices=["time", "boolean"], default="time",
        help="Detection mode. 'time' (default): classic time-based delay detection - "
             "unchanged, this is still the tool's core. 'boolean': for each payload line, "
             "sends a TRUE and a FALSE condition and flags the target if the TRUE response "
             "matches normal page content while the FALSE response diverges beyond the "
             "page's own measured noise floor.",
    )
    parser.add_argument("-c", "--cookie", default=None, help="Cookie to include with each request.")
    parser.add_argument("-X", "--method", default="GET", choices=["GET", "POST", "PUT", "PATCH", "DELETE"],
                         help="HTTP method to use. Default: GET.")
    parser.add_argument("-d", "--data", default=None,
                         help="Request body for POST/PUT/PATCH. Use FUZZ to mark the injection point, "
                              "otherwise the payload is appended to the body.")
    parser.add_argument("-H", "--header", action="append", default=[],
                         help="Extra header, format 'Name: value'. Repeatable.")
    parser.add_argument("--header-name", default=None,
                         help="Inject payloads into this header instead of the URL/body "
                              "(e.g. X-Forwarded-For, Referer, User-Agent).")
    parser.add_argument(
        "-t", "--threads", type=int, default=0,
        help="Number of concurrent threads (0-20). 0 or 1 = sequential. Default: 0.",
    )
    parser.add_argument(
        "--threshold", type=float, default=10.0,
        help="Response time (seconds) above which a target is flagged vulnerable. Default: 10.0.",
    )
    parser.add_argument(
        "--timeout", type=float, default=20.0,
        help="Per-request timeout in seconds. Should be higher than --threshold. Default: 20.0.",
    )
    parser.add_argument("--no-confirm", action="store_true",
                         help="Skip the automatic re-test of flagged hits before counting them confirmed.")
    parser.add_argument("--stop-on-confirm", action="store_true",
                         help="Stop sending further requests to the target(s) as soon as one CONFIRMED "
                              "finding is hit. Off by default (a full scripted scan still runs every "
                              "payload); the interactive wizard enables this by default.")
    parser.add_argument("--baseline-samples", type=int, default=2,
                         help="Number of control (no-payload) requests used to measure normal latency per target. Default: 2.")
    parser.add_argument("--retries", type=int, default=1,
                         help="HTTP-level retries on 5xx/connection errors per request. Default: 1.")
    parser.add_argument("--insecure", action="store_true", help="Disable TLS certificate verification.")
    parser.add_argument("--proxy", default=None, help="Route requests through a proxy, e.g. http://127.0.0.1:8080 (Burp).")
    parser.add_argument("-o", "--output", help="Save discovered vulnerable URLs to this file.")
    parser.add_argument("--report", help="Save a full JSON scan report to this file.")
    parser.add_argument("--csv-report", help="Save a full CSV scan report to this file.")
    parser.add_argument("--html-report", help="Save a styled HTML scan report to this file.")
    parser.add_argument("--sarif-report", help="Save a redacted SARIF 2.1.0 report (GitHub Code Scanning / DefectDojo).")
    parser.add_argument("--md-report", help="Save a triager-ready, redacted Markdown report.")
    parser.add_argument("--allow-scope", action="append", default=[],
                         help="Authorized host/wildcard/CIDR scope allow rule (repeatable, e.g. '*.example.com').")
    parser.add_argument("--deny-scope", action="append", default=[],
                         help="Scope deny rule taking precedence over allow rules (repeatable).")
    parser.add_argument("--scope-file", default=None,
                         help="File of scope rules (one per line; prefix with '!' for deny rules).")
    parser.add_argument("--adaptive-baseline", action="store_true",
                         help="Adjust timing thresholds dynamically using baseline stddev/MAD to curb jitter false positives.")
    parser.add_argument("--smart-normalize", action="store_true",
                         help="Strip UUIDs, ISO timestamps, CSRF hidden values, long hex strings & HTML comments in boolean mode.")
    parser.add_argument("--rate-limit", type=float, default=0.0,
                         help="Maximum requests per second globally across all threads (0 = unlimited).")
    parser.add_argument("--delay", type=float, default=0.0,
                         help="Fixed sleep delay (seconds) added before each request.")
    parser.add_argument("--jitter", type=float, default=0.0,
                         help="Random jitter [0, JITTER] seconds added to --delay before each request.")
    parser.add_argument("--auto-params", action="store_true",
                         help="Automatically expand multi-parameter query strings and POST form/JSON bodies with FUZZ.")
    parser.add_argument("--max-params", type=int, default=20,
                         help="Maximum parameters expanded per URL/body under --auto-params. Default: 20.")
    parser.add_argument("--stop-target-on-confirm", action="store_true",
                         help="Stop remaining payloads for a confirmed URL while continuing other targets in -l.")
    parser.add_argument("--checkpoint", default=None,
                         help="Path to atomic JSON checkpoint file to save scan progress.")
    parser.add_argument("--resume", action="store_true",
                         help="Resume an interrupted scan from --checkpoint (verifies target/payload signature).")
    parser.add_argument("--profile", default=None,
                         help="Load safe, credential-free defaults from ~/.blindstrike/profiles/<name>.json.")
    parser.add_argument("--save-profile", default=None,
                         help="Save current safe scan tuning options (never cookies/tokens) as a reusable profile.")
    parser.add_argument("--dry-run", action="store_true",
                         help="Print resolved scope, expanded targets & request estimate without sending any HTTP requests.")
    parser.add_argument("--no-progress", action="store_true",
                         help="Disable periodic progress/ETA status lines on stderr.")
    parser.add_argument("--doctor", action="store_true",
                         help="Check Python environment, dependencies, payload packs, profiles & Telegram token format.")
    parser.add_argument("--json", action="store_true",
                         help="Emit JSON output (for --doctor, --self-test, or --dry-run).")
    parser.add_argument("--self-test", action="store_true",
                         help="Run offline end-to-end verification against an ephemeral 127.0.0.1 mock server.")
    # v8.0.0 modular feature flags (#1-#29)
    parser.add_argument("-r", "--request", dest="request_file", default=None,
                         help="Import raw HTTP request file (Burp Suite / OWASP ZAP format).")
    parser.add_argument("--request-scheme", default="https", choices=["http", "https"],
                         help="URL scheme for -r/--request files when using relative paths. Default: https.")
    parser.add_argument("--from-har", default=None, help="Import parameterized targets from a .har capture file.")
    parser.add_argument("--from-openapi", default=None, help="Import endpoints from an OpenAPI 3.x / Swagger JSON spec.")
    parser.add_argument("--openapi-base-url", default="", help="Override server base URL for --from-openapi.")
    parser.add_argument("--nested-json", action="store_true", help="Expand nested JSON objects & arrays with FUZZ.")
    parser.add_argument("--expand-cookies", action="store_true", help="Expand non-protected cookie keys with FUZZ.")
    parser.add_argument("--expand-xml", action="store_true", help="Expand XML/SOAP leaf elements with FUZZ.")
    parser.add_argument("--junit-report", default=None, help="Export JUnit XML report for CI/CD pipelines.")
    parser.add_argument("--jsonl-report", default=None, help="Stream JSONL results line-by-line during scan.")
    parser.add_argument("--compare", default=None, help="Compare current findings against a previous JSON report.")
    parser.add_argument("--webhook-url", default=None, help="Slack/Discord/Teams webhook URL (no cookies/headers sent).")
    parser.add_argument("--webhook-kind", default="slack", choices=["slack", "discord", "teams"], help="Webhook format.")
    parser.add_argument("--verify-report", default=None, help="Re-verify confirmed findings from a saved JSON report.")
    parser.add_argument("--audit-log", default=None, help="Append SHA-256 hash-chained audit JSONL entries to path.")
    parser.add_argument("--verify-audit", default=None, help="Verify integrity of an existing --audit-log JSONL file.")
    parser.add_argument("--circuit-breaker", type=int, default=0, help="Trip host after N consecutive 429/5xx/errors (0=off).")
    parser.add_argument("--circuit-cooldown", type=float, default=30.0, help="Circuit breaker cooldown seconds.")
    parser.add_argument("--retry-after", action="store_true", help="Honor HTTP Retry-After headers on 429/503 responses.")
    parser.add_argument("--drift-rebaseline", action="store_true", help="Re-calibrate baseline when latency/status drifts.")
    parser.add_argument("--csrf-refresh", action="store_true", help="Auto-extract fresh CSRF tokens from responses.")
    parser.add_argument("--trace-redirects", action="store_true", help="Trace redirect hops & elapsed ms per hop.")
    parser.add_argument("--max-redirects", type=int, default=5, help="Maximum redirect hops when tracing. Default: 5.")
    parser.add_argument("--pool-size", type=int, default=0, help="HTTP connection pool size (0 = requests default).")
    parser.add_argument("--http2", action="store_true", help="Probe optional httpx HTTP/2 client availability.")
    parser.add_argument("--max-requests", type=int, default=0, help="Global hard cap on HTTP requests (0 = unlimited).")
    parser.add_argument("--max-duration", type=float, default=0.0, help="Global hard cap on scan duration seconds (0 = unlimited).")
    parser.add_argument("--max-errors", type=int, default=0, help="Global hard cap on non-timeout errors (0 = unlimited).")
    parser.add_argument("--content-aware", action="store_true", help="MIME-aware JSON/XML/HTML diffing + O(n) SimHash/Jaccard (>50KB).")
    parser.add_argument("--three-way", action="store_true", help="Enable three-way differential boolean control helper.")
    parser.add_argument("--timing-phases", action="store_true", help="Measure DNS/TCP/TLS timing breakdown per baseline target.")
    parser.add_argument("--tui", action="store_true", help="Enable live pure-stdlib ANSI dashboard (sparkline + RPS).")
    parser.add_argument("--plugin", action="append", default=[], help="Load custom Python plugin file (repeatable).")
    parser.add_argument("--plugin-out", default="plugin_reports", help="Output dir for registered plugin exporters.")
    # Unlimited same-origin passive BFS crawler (discovery)
    parser.add_argument("--crawl", action="store_true", help="Advanced GET-only same-origin BFS crawl (HTML + JS routes + sitemaps + POST inventory) within ScopeGuard.")
    parser.add_argument("--crawl-depth", type=int, default=-1, help="Max BFS link depth for --crawl (-1 = unlimited, 0 = seed only). Default: -1.")
    parser.add_argument("--max-pages", type=int, default=0, help="Max HTML pages fetched during --crawl (0 = unlimited). Default: 0.")
    parser.add_argument("--crawl-threads", type=int, default=4, help="Concurrent HTTP worker threads for --crawl (1..16). Default: 4.")
    parser.add_argument("--max-discovered", type=int, default=0, help="Cap discovered URLs/scripts per target (0 = unlimited). Default: 0.")
    parser.add_argument("--no-js-mine", action="store_true", help="Disable mining inline/external JS files for routes during --crawl.")
    parser.add_argument("--no-meta", action="store_true", help="Disable /robots.txt & /sitemap.xml discovery during --crawl.")
    parser.add_argument("--crawl-only", action="store_true", help="Run --crawl and report discovered endpoints without SQLi testing.")
    parser.add_argument("--dedup-params", action="store_true", help="Deduplicate crawled URLs sharing path and sorted query-param shape.")
    parser.add_argument("--only-params", action="store_true", help="Keep only parameterized endpoints after --crawl (skip bare paths).")
    parser.add_argument("--telegram-token", default=None,
                         help="Telegram bot token. When set with --telegram-chat-id (or via the "
                              "BLINDSTRIKE_TELEGRAM_TOKEN/BLINDSTRIKE_TELEGRAM_CHAT_ID env vars, or a "
                              "previously saved wizard config at ~/.blindstrike/config.json), an "
                              "immediate alert is sent for every CONFIRMED finding, plus a summary "
                              "with the report file(s) attached when the scan finishes.")
    parser.add_argument("--telegram-chat-id", default=None,
                         help="Telegram chat ID to notify. Requires --telegram-token (or the "
                              "equivalent env var / saved config).")
    parser.add_argument("--no-save-telegram", action="store_true",
                         help="Don't persist Telegram credentials entered interactively to "
                              "~/.blindstrike/config.json for future runs.")
    parser.add_argument("--log-file", help="Write logs to this file in addition to stdout.")
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable verbose output (show non-vulnerable results too).")
    parser.add_argument("--no-banner", action="store_true", help="Suppress the startup banner.")
    parser.add_argument("--no-color", action="store_true", help="Disable colored terminal output.")
    parser.add_argument(
        "--version", action="version",
        version=f"{__tool__} {__version__} - By {__author__}",
    )

    return parser


def print_banner():
    pal = _ui_palette()
    I, C, G, P, Y, D, W, B, RST = (
        pal["M"], pal["C"], pal["G"], pal["P"], pal["Y"], pal["D"], pal["W"], pal["B"], pal["RST"]
    )
    print(f"""
{I}{B}    ____  ___           __   {C}_____ __       _ __       {RST}
{I}{B}   / __ )/ (_)___  ____/ /  {C}/ ___// /______(_) /_____  {RST}
{I}{B}  / __  / / / __ \\/ __  /   {C}\\__ \\/ __/ ___/ / //_/ _ \\ {RST}
{C}{B} / /_/ / / / / / / /_/ /   {C}___/ / /_/ /  / / ,< /  __/ {RST}
{C}{B}/_____/_/_/_/ /_/\\__,_/   {C}/____/\\__/_/  /_/_/|_|\\___/  {RST}
  {W}{B}{__tool__} v{__version__}{RST}  {D}·{RST}  {G}Time-Based & Boolean Blind SQLi Framework{RST}
  {D}Author:{RST} {P}@pratikkhairnarsec{RST}  {D}·{RST}  {C}7 Payload Packs{RST}  {D}·{RST}  {W}39 Total Features · Windows & Kali{RST}
""")
    pdir = _resolve_payloads_dir()
    packs = 0
    try:
        packs = len([f for f in os.listdir(pdir) if f.endswith(".txt")])
    except OSError:
        pass
    tg_tok, tg_cid, _ = resolve_telegram_credentials(None, None)
    tg_ready = bool(tg_tok and tg_cid and _telegram_token_looks_valid(tg_tok))
    tg_txt = f"{G}● Ready{RST}" if tg_ready else f"{Y}○ Optional{RST}"
    env_txt = "Windows" if os.name == "nt" else "Kali / Linux"
    prof_n = len(ext.list_profiles(CONFIG_DIR))
    pack_txt = f"{G}✓ {packs} Packs Ready{RST}" if packs else f"{Y}○ Custom Path{RST}"
    _ui_box(
        f"{I}{B}{__tool__} v{__version__}{RST}",
        [
            f"{W}{B}Precision Blind SQL Injection Engine{RST}   {D}·{RST}   {pack_txt}",
            f"{D}Environment:{RST} {C}{env_txt}{RST}   {D}Telegram:{RST} {tg_txt}   {D}Profiles:{RST} {W}{prof_n}{RST}",
            f"{D}Quick Tools:{RST} {C}--help{RST} {D}·{RST} {C}--doctor{RST} {D}·{RST} {C}--self-test{RST} {D}·{RST} {C}--dry-run{RST}",
        ],
        bcol_key="M",
    )
    print()


def parse_headers(raw: List[str]) -> Dict[str, str]:
    headers = {}
    for item in raw:
        if ":" not in item:
            continue
        name, _, value = item.partition(":")
        headers[name.strip()] = value.strip()
    return headers


def _ask_yn(prompt: str, default: bool = True) -> bool:
    hint = "Y/n" if default else "y/N"
    while True:
        raw = input(f"{Color.PURPLE}{prompt} [{hint}]: {Color.RESET}").strip().lower()
        if raw == "":
            return default
        if raw in ("y", "yes"):
            return True
        if raw in ("n", "no"):
            return False
        print(f"{Color.DIM}Please answer y or n.{Color.RESET}")


def _ask_text(prompt: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    raw = input(f"{Color.CYAN}{prompt}{suffix}: {Color.RESET}").strip()
    return raw or default


def _ask_int(prompt: str, default: int) -> int:
    while True:
        raw = input(f"{Color.CYAN}{prompt} [{default}]: {Color.RESET}").strip()
        if raw == "":
            return default
        try:
            return int(raw)
        except ValueError:
            print(f"{Color.DIM}Please enter a whole number.{Color.RESET}")


def _ask_choice(prompt: str, options: List[str], default_index: int = 0) -> int:
    print(f"{Color.CYAN}{prompt}{Color.RESET}")
    for i, opt in enumerate(options, 1):
        marker = " (default)" if (i - 1) == default_index else ""
        print(f"  {Color.CYAN}{i}){Color.RESET} {opt}{Color.DIM}{marker}{Color.RESET}")
    while True:
        raw = input(f"{Color.CYAN}Choice [{default_index + 1}]: {Color.RESET}").strip()
        if raw == "":
            return default_index
        if raw.isdigit() and 1 <= int(raw) <= len(options):
            return int(raw) - 1
        print(f"{Color.DIM}Please enter a number between 1 and {len(options)}.{Color.RESET}")


def interactive_prompt() -> argparse.Namespace:
    """Modern ForensicForge-style guided wizard - runs whenever blindstrike.py is
    launched with no arguments. Every question is a short y/n or numbered choice so
    a full scan can be configured without remembering CLI flags.
    """
    pal = _ui_palette()
    C, M, G, D, W, B, RST = pal["C"], pal["M"], pal["G"], pal["D"], pal["W"], pal["B"], pal["RST"]

    _ui_box(
        f"{C}{B}STEP 1 :: TARGET URL OR LIST FILE{RST}",
        [
            f"{W}Enter a single target URL (mark exact injection spot with {C}{B}FUZZ{RST}{W}){RST}",
            f"{D}or provide the path to a URL list file (one URL per line, # comments allowed).{RST}",
        ],
        bcol_key="C",
    )
    print()
    target = _ask_text("  Target URL (or list path)")
    while not target:
        print(f"  {D}A target URL or file is required.{RST}")
        target = _ask_text("  Target URL (or list path)")
    print()

    _ui_box(
        f"{C}{B}STEP 2 :: DETECTION MODE{RST}",
        [
            f"{C}[ 1]{RST} {W}Time-Based{RST}     {D}(default — delay payloads like SLEEP()/WAITFOR){RST}",
            f"{C}[ 2]{RST} {W}Boolean-Based{RST}  {D}(content-diff — for injections without timing delay){RST}",
        ],
        bcol_key="C",
    )
    print()
    mode_idx = _ask_choice(
        "  Detection mode:",
        ["Time-based (default - delay payloads like SLEEP()/WAITFOR)",
         "Boolean-based (content-diff, for injections with no timing effect)"],
        default_index=0,
    )
    mode = "boolean" if mode_idx == 1 else "time"
    print()

    payloads_dir = _resolve_payloads_dir()
    default_payload_file = "boolean_generic.txt" if mode == "boolean" else "mysql.txt"
    available = []
    try:
        available = sorted(f for f in os.listdir(payloads_dir) if f.endswith(".txt"))
    except OSError:
        pass
    if available:
        pack_lines = []
        for idx, fn in enumerate(available, 1):
            tag = f" {G}(recommended){RST}" if fn == default_payload_file else ""
            pack_lines.append(f"{C}[{idx:>2}]{RST} {W}payloads/{fn}{RST}{tag}")
        _ui_box(f"{C}{B}STEP 3 :: SELECT PAYLOAD PACK{RST}", pack_lines, bcol_key="C")
        print()
        default_idx = available.index(default_payload_file) if default_payload_file in available else 0
        choice_idx = _ask_choice(
            "  Payload file:", [f"payloads/{f}" for f in available], default_index=default_idx
        )
        payloads = os.path.join(payloads_dir, available[choice_idx])
    else:
        payloads = _ask_text("  Path to payload file", default=os.path.join(payloads_dir, default_payload_file))
    print()

    _ui_box(
        f"{M}{B}STEP 4 :: SCAN OPTIONS & SAFETY{RST}",
        [
            f"{D}Configure concurrency, stop-on-confirm, cookies, reports & Telegram alerts.{RST}",
            f"{D}Press Enter to accept highlighted defaults.{RST}",
        ],
        bcol_key="M",
    )
    print()

    threads = _ask_int("  Concurrent threads (0 = sequential)", default=0)

    crawl = _ask_yn("  Crawl full website (same-origin BFS + JS routes + sitemaps)?", default=False)
    crawl_depth = -1
    max_pages = 0
    max_discovered = 0
    crawl_threads = 4
    no_js_mine = False
    no_meta = False
    dedup_params = False
    crawl_only = False
    only_params = False
    if crawl:
        cd_raw = _ask_text("  Crawl depth (-1 = unlimited, 0 = seed only)", default="-1")
        try:
            crawl_depth = int(cd_raw)
        except ValueError:
            crawl_depth = -1
        max_pages = _ask_int("  Max pages to crawl (0 = unlimited)", default=0)
        max_discovered = _ask_int("  Max discovered endpoints (0 = unlimited)", default=0)
        crawl_threads = max(1, min(16, _ask_int("  Crawl worker threads", default=4)))
        no_meta = not _ask_yn("  Include /robots.txt, /sitemap.xml & sitemap index?", default=True)
        no_js_mine = not _ask_yn("  Mine inline & external JS files for hidden routes?", default=True)
        dedup_params = _ask_yn("  Deduplicate duplicate parameter shapes?", default=True)
        crawl_only = _ask_yn("  Crawl only (list discovered URLs, skip SQLi scan)?", default=False)
        if not crawl_only:
            only_params = not _ask_yn("  Include ALL routes (bare pages too, not just ?params)?", default=True)

    stop_on_confirm = _ask_yn("  Stop scanning as soon as a CONFIRMED finding is hit?", default=True)

    want_cookie = _ask_yn("  Add a cookie for authenticated testing?", default=False)
    cookie = _ask_text("  Cookie value") if want_cookie else None

    want_reports = _ask_yn("  Save JSON + CSV + HTML reports to disk?", default=True)
    report_path = csv_path = html_path = None
    if want_reports:
        report_path = "blindstrike_report.json"
        csv_path = "blindstrike_report.csv"
        html_path = "blindstrike_report.html"

    telegram_token, telegram_chat_id, telegram_source = resolve_telegram_credentials(None, None)
    no_save_telegram = False
    if telegram_token and telegram_chat_id and not _telegram_token_looks_valid(telegram_token):
        print(f"{Color.YELLOW}Your saved Telegram token doesn't look valid (this usually causes a "
              f"404 from Telegram) - let's re-enter it.{Color.RESET}")
        telegram_token = telegram_chat_id = None
    if telegram_token and telegram_chat_id:
        if not _ask_yn(f"Send results to your saved Telegram bot ({telegram_source} credentials)?", default=True):
            telegram_token = telegram_chat_id = None
    elif _ask_yn("Send results to a Telegram bot? (you'll only need to enter this once)", default=False):
        telegram_token = _ask_text("Telegram bot token (from @BotFather)")
        telegram_chat_id = _ask_text("Telegram chat ID")
        telegram_token, telegram_chat_id = _sanitize_telegram_creds(telegram_token, telegram_chat_id)
        if not (telegram_token and telegram_chat_id):
            print(f"{Color.YELLOW}Both a token and chat ID are needed - skipping Telegram for this run.{Color.RESET}")
            telegram_token = telegram_chat_id = None
        elif not _telegram_token_looks_valid(telegram_token):
            print(f"{Color.YELLOW}That doesn't look like a valid bot token (expected 'digits:secret', "
                  f"e.g. 123456789:ABCdef...) - skipping Telegram for this run. Double-check you copied "
                  f"the whole token from @BotFather with no extra text.{Color.RESET}")
            telegram_token = telegram_chat_id = None

    verbose = _ask_yn("Verbose output (show non-vulnerable results too)?", default=False)

    print()

    ns = argparse.Namespace(
        url=None,
        url_list=None,
        payloads=payloads,
        mode=mode,
        cookie=cookie,
        method="GET",
        data=None,
        header=[],
        header_name=None,
        threads=threads,
        threshold=10.0,
        timeout=20.0,
        no_confirm=False,
        stop_on_confirm=stop_on_confirm,
        baseline_samples=2,
        retries=1,
        insecure=False,
        proxy=None,
        output=None,
        report=report_path,
        csv_report=csv_path,
        html_report=html_path,
        telegram_token=telegram_token,
        telegram_chat_id=telegram_chat_id,
        no_save_telegram=no_save_telegram,
        log_file=None,
        verbose=verbose,
        no_banner=False,
        no_color=False,
        crawl=crawl,
        crawl_depth=crawl_depth,
        max_pages=max_pages,
        crawl_threads=crawl_threads,
        max_discovered=max_discovered,
        no_js_mine=no_js_mine,
        no_meta=no_meta,
        crawl_only=crawl_only,
        dedup_params=dedup_params,
        only_params=only_params,
    )

    if os.path.isfile(target):
        ns.url_list = target
    else:
        ns.url = target

    return ns


def load_urls(args: argparse.Namespace, scanner: BlindSQLi, logger: logging.Logger) -> List[str]:
    if args.url:
        return [args.url]
    if args.url_list == "-":
        return bsimp.read_urls_from_stdin()
    if args.url_list:
        if not os.path.isfile(args.url_list):
            logger.error(f"{Color.RED}URL list file not found: {args.url_list}{Color.RESET}")
            return []
        return scanner.read_lines(args.url_list)
    if getattr(args, "from_har", None):
        return [t["url"] for t in bsimp.import_har_targets(args.from_har)]
    if getattr(args, "from_openapi", None):
        return [t["url"] for t in bsimp.import_openapi_targets(args.from_openapi, base_url_override=getattr(args, "openapi_base_url", ""))]
    return []


def _telegram_api_post(method: str, token: str, logger: logging.Logger, **kwargs):
    """Shared low-level POST to the Telegram Bot API. Returns the parsed JSON body on a
    successful (HTTP 200, ok:true) call, or None on any failure - network error, bad
    token, chat not started, etc. Never raises; every caller treats a Telegram failure
    as non-fatal to the scan itself, which has already completed by the time this runs.
    """
    try:
        resp = requests.post(f"https://api.telegram.org/bot{token}/{method}", timeout=20, **kwargs)
        body = resp.json() if resp.headers.get("content-type", "").startswith("application/json") else {}
        if resp.status_code == 200 and body.get("ok"):
            return body
        logger.warning(
            f"{Color.YELLOW}Telegram {method} failed: HTTP {resp.status_code} - {resp.text[:200]}{Color.RESET}"
        )
        return None
    except requests.exceptions.RequestException as exc:
        logger.warning(f"{Color.YELLOW}Telegram {method} failed: {exc}{Color.RESET}")
        return None


def send_telegram_confirmed_alert(token: str, chat_id: str, result: ScanResult,
                                   logger: logging.Logger) -> bool:
    """Fire an immediate, real-time alert the moment a finding is CONFIRMED - separate
    from (and ahead of) the end-of-scan summary, so a long scan doesn't sit on a real
    finding until it finishes.

    Privacy: this message is built ONLY from ScanResult's own fields (payload, injected
    URL, method, mode, timing/similarity evidence). ScanResult never carries cookies,
    Authorization headers, or any other request header - they are simply not part of
    this dataclass - so there is nothing sensitive to accidentally leak here by
    construction, not just by omission.
    """
    if result.mode == "boolean":
        evidence = (
            f"TRUE~baseline: `{result.true_similarity}`\n"
            f"FALSE~baseline: `{result.false_similarity}`\n"
            f"Noise floor: `{result.noise_floor}`"
        )
    else:
        timeout_note = " _(response exceeded --timeout)_" if result.timed_out else ""
        evidence = (
            f"Response time: `{result.response_time}s`{timeout_note}\n"
            f"Baseline: `{result.baseline_time}s`\n"
            f"Delta: `{result.delta}s`"
        )

    text = (
        f"🎯 *{__tool__} — CONFIRMED SQLi*\n\n"
        f"*Target:* `{result.url}`\n"
        f"*Method:* `{result.method}`  *Mode:* `{result.mode}`\n"
        f"*Payload:*\n`{result.payload}`\n\n"
        f"*Evidence:*\n{evidence}\n\n"
        f"*Request sent:*\n`{result.tested_url}`\n\n"
        f"⚠️ Verify manually before reporting. Confirmed via one automatic retest."
    )
    body = _telegram_api_post(
        "sendMessage", token, logger,
        data={"chat_id": chat_id, "text": text, "parse_mode": "Markdown"},
    )
    if body:
        logger.info(f"{Color.GREEN}Telegram alert sent for confirmed finding.{Color.RESET}")
        return True
    return False


def send_telegram_document(token: str, chat_id: str, file_path: str, caption: str,
                            logger: logging.Logger) -> bool:
    """Upload a report file (JSON/CSV/HTML) to the Telegram chat via sendDocument, so
    the actual report - not just a text summary - lands directly in the chat."""
    if not file_path or not os.path.isfile(file_path):
        return False
    try:
        with open(file_path, "rb") as fh:
            body = _telegram_api_post(
                "sendDocument", token, logger,
                data={"chat_id": chat_id, "caption": caption[:1024]},
                files={"document": (os.path.basename(file_path), fh)},
            )
    except OSError as exc:
        logger.warning(f"{Color.YELLOW}Could not read report file for Telegram upload: {exc}{Color.RESET}")
        return False
    if body:
        logger.info(f"{Color.GREEN}Sent {os.path.basename(file_path)} to Telegram.{Color.RESET}")
        return True
    return False


def send_telegram_notification(token: str, chat_id: str, report: ScanReport, mode: str,
                                targets: List[str], report_paths: Dict[str, str],
                                logger: logging.Logger) -> bool:
    """Send the end-of-scan summary to a Telegram chat, then upload any generated
    report files (JSON/CSV/HTML) as documents so the recipient has the full report,
    not just a text summary.

    Privacy: built only from the ScanReport summary counts, the target URL(s), and the
    report file paths/contents the user explicitly asked to save - never from
    cookies or headers, which this function never receives.
    """
    lines = [
        f"🛰 *{__tool__}* scan complete",
        f"Mode: `{mode}`",
    ]
    for t in targets[:3]:
        lines.append(f"Target: `{t}`")
    if len(targets) > 3:
        lines.append(f"...and {len(targets) - 3} more target(s)")
    lines += [
        f"Total tests: {report.total_tests}",
        f"Flagged: {report.vulnerabilities_found}",
        f"Confirmed: {report.confirmed_vulnerabilities}",
    ]
    if report.vulnerable_urls:
        shown = report.vulnerable_urls[:5]
        lines.append("")
        lines.append("Flagged targets:")
        lines.extend(f"- `{u}`" for u in shown)
        if len(report.vulnerable_urls) > len(shown):
            lines.append(f"...and {len(report.vulnerable_urls) - len(shown)} more (see the attached report).")
    if any(report_paths.values()):
        lines.append("")
        lines.append("Reports attached below.")
    text = "\n".join(lines)

    body = _telegram_api_post(
        "sendMessage", token, logger,
        data={"chat_id": chat_id, "text": text, "parse_mode": "Markdown"},
    )
    ok = bool(body)
    if ok:
        logger.info(f"{Color.GREEN}Telegram summary sent.{Color.RESET}")

    caption = f"{__tool__} report - {report.confirmed_vulnerabilities} confirmed / {report.vulnerabilities_found} flagged"
    for label, path in report_paths.items():
        if path:
            send_telegram_document(token, chat_id, path, f"{caption} ({label})", logger)

    return ok


def print_summary_table(report: ScanReport, mode: str) -> None:
    """Print a clean, bordered summary box at the end of a scan - colored green if a
    confirmed finding exists, yellow if something was flagged but unconfirmed, red if
    the scan came back clean."""
    if report.confirmed_vulnerabilities > 0:
        accent, verdict = Color.GREEN, "CONFIRMED VULNERABLE"
    elif report.vulnerabilities_found > 0:
        accent, verdict = Color.YELLOW, "FLAGGED - VERIFY MANUALLY"
    else:
        accent, verdict = Color.RED, "NO VULNERABILITIES FOUND"

    rows = [
        ("Mode", mode),
        ("Total tests", str(report.total_tests)),
        ("Flagged", str(report.vulnerabilities_found)),
        ("Confirmed", str(report.confirmed_vulnerabilities)),
        ("Verdict", verdict),
    ]
    label_w = max(len(r[0]) for r in rows)
    value_w = max(len(r[1]) for r in rows)
    inner_w = label_w + value_w + 3

    print()
    print(_ui_safe(f"  {accent}╭─ SCAN COMPLETE {'─' * max(0, inner_w - 14)}╮{Color.RESET}"))
    for label, value in rows:
        print(_ui_safe(f"  {accent}│{Color.RESET} {label.ljust(label_w)} : {value.ljust(value_w)} {accent}│{Color.RESET}"))
    print(_ui_safe(f"  {accent}╰{'─' * (inner_w + 2)}╯{Color.RESET}"))


def _apply_profile_defaults(parser: argparse.ArgumentParser, args: argparse.Namespace,
                            profile_data: Dict, argv: List[str]) -> argparse.Namespace:
    """Apply saved profile settings only for flags not explicitly passed on the CLI."""
    explicit_dests = set()
    for action in parser._actions:
        if any(tok == opt or tok.startswith(opt + "=") for tok in argv for opt in action.option_strings):
            explicit_dests.add(action.dest)
    for key, val in profile_data.items():
        if key not in explicit_dests and hasattr(args, key):
            setattr(args, key, val)
    return args


def main() -> int:
    parser = build_arg_parser()
    args = parser.parse_args()

    if args.no_color:
        Color.disable()

    if args.doctor:
        doc = ext.run_doctor(
            version=__version__,
            config_dir=CONFIG_DIR,
            config_path=CONFIG_PATH,
            token_validator=_telegram_token_looks_valid,
            payloads_dir=_resolve_payloads_dir(),
        )
        doc["httpx_http2_available"] = bsres.create_optional_httpx_client() is not None
        doc["v8_modules"] = ["stats", "resilience", "importers", "reporters", "enterprise", "plugins"]
        if args.json:
            print(json.dumps(doc, indent=2))
        else:
            print(f"{__tool__} v{__version__} Doctor | healthy={doc['healthy']}")
            print(f"  Python={doc['python']} requests={doc['requests_version']} urllib3={doc['urllib3_version']}")
            print(f"  Payloads OK={doc['payloads_ok']} ({len(doc['payload_packs'])} packs) | httpx_h2={doc['httpx_http2_available']}")
            print(f"  Telegram saved={doc['telegram_config_present']} valid_format={doc['telegram_token_format_valid']}")
            print(f"  Saved profiles: {', '.join(doc['saved_profiles']) or '(none)'}")
        return 0 if doc["healthy"] else 1

    if getattr(args, "verify_audit", None):
        vres = bsent.verify_audit_log(args.verify_audit)
        print(json.dumps(vres, indent=2))
        return 0 if vres.get("valid") else 1

    if getattr(args, "request_file", None):
        try:
            req_info = bsimp.load_raw_http_request_file(args.request_file, scheme=getattr(args, "request_scheme", "https"))
            args.method = req_info["method"]
            args.url = req_info["url"]
            if req_info["cookie"] and not args.cookie:
                args.cookie = req_info["cookie"]
            if req_info["data"] and not args.data:
                args.data = req_info["data"]
            extra_hdrs = [f"{k}: {v}" for k, v in req_info["headers"].items()]
            args.header = extra_hdrs + list(args.header or [])
        except (OSError, ValueError) as exc:
            print(f"{Color.RED}Raw request parse error: {exc}{Color.RESET}", file=sys.stderr)
            return 1

    if args.self_test:
        st_logger = logging.getLogger("blindstrike.selftest")
        st_logger.handlers.clear()
        st_logger.setLevel(logging.CRITICAL)
        st_logger.addHandler(logging.NullHandler())
        res = ext.run_self_test(BlindSQLi, st_logger)
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            print(f"{__tool__} v{__version__} Self-Test (127.0.0.1:{res['port']}) | passed={res['passed']}")
            for k, v in res["checks"].items():
                print(f"  [{'PASS' if v else 'FAIL'}] {k}")
        return 0 if res["passed"] else 1

    banner_shown = False
    if not args.url and not args.url_list and not args.payloads and len(sys.argv) == 1:
        if not args.no_banner:
            print_banner()
            banner_shown = True
        args = interactive_prompt()

    # Load optional credential-free profile before validation
    if getattr(args, "profile", None):
        try:
            pdata = ext.load_profile(args.profile, CONFIG_DIR)
            args = _apply_profile_defaults(parser, args, pdata, sys.argv[1:])
        except (FileNotFoundError, ValueError) as exc:
            print(f"{Color.RED}Profile error: {exc}{Color.RESET}", file=sys.stderr)
            return 1

    if getattr(args, "save_profile", None):
        try:
            ppath = ext.save_profile(args.save_profile, CONFIG_DIR, args)
            print(f"{Color.GREEN}Saved profile to {ppath} (credentials excluded).{Color.RESET}")
            if not args.url and not args.url_list and not args.payloads:
                return 0
        except (OSError, ValueError) as exc:
            print(f"{Color.RED}Failed to save profile: {exc}{Color.RESET}", file=sys.stderr)
            return 1

    if not banner_shown and not args.no_banner and not (getattr(args, "dry_run", False) and getattr(args, "json", False)):
        print_banner()

    logger = build_logger(args.verbose, args.log_file, stream=(sys.stderr if getattr(args, "json", False) else sys.stdout))

    if args.threads < 0 or args.threads > 20:
        logger.error(f"{Color.RED}--threads must be between 0 and 20.{Color.RESET}")
        return 1

    if not getattr(args, "crawl_only", False):
        if not args.payloads:
            logger.error(f"{Color.RED}No payload file specified. Use -p/--payloads.{Color.RESET}")
            return 1

        if not os.path.isfile(args.payloads):
            logger.error(f"{Color.RED}Payload file not found: {args.payloads}{Color.RESET}")
            return 1

    if args.timeout <= args.threshold:
        logger.warning(
            f"{Color.YELLOW}--timeout ({args.timeout}s) should be greater than --threshold "
            f"({args.threshold}s) or delayed responses will be cut off as timeouts.{Color.RESET}"
        )

    if args.data and args.method == "GET":
        logger.warning(
            f"{Color.YELLOW}--data was provided but --method is GET; the body will not be sent. "
            f"Use -X POST (or PUT/PATCH) to actually deliver it.{Color.RESET}"
        )

    telegram_token, telegram_chat_id, telegram_source = resolve_telegram_credentials(
        args.telegram_token, args.telegram_chat_id
    )
    if bool(args.telegram_token) != bool(args.telegram_chat_id):
        logger.warning(
            f"{Color.YELLOW}--telegram-token and --telegram-chat-id must both be set - "
            f"ignoring the one that was provided.{Color.RESET}"
        )
    if telegram_token and not _telegram_token_looks_valid(telegram_token):
        logger.warning(
            f"{Color.YELLOW}The Telegram token from {telegram_source} doesn't look like a valid "
            f"bot token (expected 'digits:secret', e.g. 123456789:ABCdef...). This is almost always "
            f"a stray space/newline picked up from copy-pasting it, or the word 'bot' pasted along "
            f"with the token - and causes Telegram's API to return 404. Skipping Telegram for this "
            f"run; re-run with a freshly copied --telegram-token to fix the saved value.{Color.RESET}"
        )
        telegram_token = telegram_chat_id = None
    elif telegram_token and telegram_source == "saved":
        logger.info(f"{Color.CYAN}Using saved Telegram credentials from {CONFIG_PATH}.{Color.RESET}")
    elif telegram_token and telegram_source == "cli" and not args.no_save_telegram:
        if save_telegram_config(telegram_token, telegram_chat_id):
            logger.info(f"{Color.CYAN}Telegram credentials saved to {CONFIG_PATH} for future runs "
                        f"(use --no-save-telegram to skip this).{Color.RESET}")

    scanner = BlindSQLi(
        logger=logger,
        threshold=args.threshold,
        timeout=args.timeout,
        method=args.method,
        data=args.data,
        headers=parse_headers(args.header),
        header_name=args.header_name,
        confirm=not args.no_confirm,
        baseline_samples=args.baseline_samples,
        retries=args.retries,
        insecure=args.insecure,
        proxy=args.proxy,
        mode=args.mode,
        stop_on_confirm=args.stop_on_confirm,
        telegram_token=telegram_token,
        telegram_chat_id=telegram_chat_id,
    )

    if getattr(args, "verify_report", None):
        v_out = bsent.verify_saved_report(args.verify_report, scanner, cookie=args.cookie)
        print(json.dumps(v_out, indent=2))
        return 0

    urls = load_urls(args, scanner, logger)
    if not urls:
        logger.error(f"{Color.RED}No valid target URL(s) provided. Use -u or -l.{Color.RESET}")
        return 1

    # Feature 1: Scope allow/deny filtering before any payload/baseline request
    allow_scope = getattr(args, "allow_scope", []) or []
    deny_scope = getattr(args, "deny_scope", []) or []
    scope_file = getattr(args, "scope_file", None)
    if scope_file:
        if not os.path.isfile(scope_file):
            logger.error(f"{Color.RED}Scope file not found: {scope_file}{Color.RESET}")
            return 1
        guard = ext.ScopeGuard.from_file(scope_file, extra_allow=allow_scope, extra_deny=deny_scope)
    else:
        guard = ext.ScopeGuard(allow=allow_scope, deny=deny_scope)
    raw_urls = list(urls)
    urls, blocked_urls = guard.filter_urls(urls)
    if blocked_urls:
        logger.warning(
            f"{Color.YELLOW}ScopeGuard blocked {len(blocked_urls)} out-of-scope target(s).{Color.RESET}"
        )
    if not urls:
        logger.error(f"{Color.RED}All targets were excluded by scope rules.{Color.RESET}")
        return 1

    # Unlimited same-origin passive BFS crawl (expands bare seed URLs within ScopeGuard)
    discovered_urls: List[str] = []
    discovered_post_forms: List[str] = []
    if getattr(args, "crawl", False) or getattr(args, "crawl_only", False):
        max_disc = max(0, int(getattr(args, "max_discovered", 0) or 0))
        crawl_depth = int(getattr(args, "crawl_depth", -1))
        max_pages = max(0, int(getattr(args, "max_pages", 0) or 0))
        crawl_threads = max(1, min(16, int(getattr(args, "crawl_threads", 4) or 4)))
        mine_js = not bool(getattr(args, "no_js_mine", False))
        include_meta = not bool(getattr(args, "no_meta", False))
        d_lbl = "unlimited" if crawl_depth < 0 else str(crawl_depth)
        p_lbl = "unlimited" if max_pages == 0 else str(max_pages)
        u_lbl = "unlimited" if max_disc == 0 else str(max_disc)
        logger.info(
            f"{Color.CYAN}[crawl] Starting same-origin BFS (depth={d_lbl}, max_pages={p_lbl}, "
            f"max_urls={u_lbl}, threads={crawl_threads}, js_mine={mine_js}, meta={include_meta}){Color.RESET}"
        )
        crawl_rl = ext.RateLimiter(
            rate_limit=getattr(args, "rate_limit", 0.0),
            delay=getattr(args, "delay", 0.0),
            jitter=getattr(args, "jitter", 0.0),
        )
        crawl_cb = (
            bsres.CircuitBreaker(failure_threshold=args.circuit_breaker, cooldown_seconds=getattr(args, "circuit_cooldown", 30.0))
            if getattr(args, "circuit_breaker", 0) > 0
            else None
        )
        crawl_sb = (
            bsres.SafetyBudget(
                max_requests=getattr(args, "max_requests", 0),
                max_duration=getattr(args, "max_duration", 0.0),
                max_errors=getattr(args, "max_errors", 0),
            )
            if (getattr(args, "max_requests", 0) > 0 or getattr(args, "max_duration", 0.0) > 0 or getattr(args, "max_errors", 0) > 0)
            else None
        )
        crawl_res = bsdisc.crawl_site(
            urls, scanner.session, scope_guard=guard,
            max_depth=crawl_depth, max_pages=max_pages, max_urls=max_disc,
            timeout=min(float(args.timeout or 8.0), 15.0),
            rate_limiter=crawl_rl, safety_budget=crawl_sb, circuit_breaker=crawl_cb,
            include_meta=include_meta, mine_js=mine_js, threads=crawl_threads,
            cookie=args.cookie, headers=parse_headers(args.header), logger=logger,
        )
        discovered_post_forms = list(crawl_res.get("post_forms", []))
        pool_eps = list(crawl_res.get("urls", []))
        if not getattr(args, "only_params", False):
            seen_p = set(pool_eps)
            for rt in crawl_res.get("all_routes", []):
                if rt not in seen_p:
                    seen_p.add(rt)
                    pool_eps.append(rt)
        if getattr(args, "dedup_params", False) and pool_eps:
            pool_eps, dropped_c = bsdisc.dedup_endpoints_by_signature(pool_eps)
            if dropped_c:
                logger.info(f"{Color.CYAN}[crawl] Collapsed {dropped_c} duplicate parameter-shape URL(s).{Color.RESET}")
        discovered_urls = pool_eps[:max_disc] if max_disc > 0 else pool_eps
        logger.info(
            f"{Color.GREEN}[crawl] Visited {len(crawl_res['pages_visited'])} page(s), "
            f"found {len(crawl_res['urls'])} param/form endpoint(s), {len(crawl_res.get('all_routes', []))} total route(s), "
            f"{len(discovered_post_forms)} POST form(s) [inventory only], {len(crawl_res.get('scripts', []))} JS file(s).{Color.RESET}"
        )
        for du in discovered_urls[:30]:
            logger.info(f"  [CRAWLED] {du}")
        if len(discovered_urls) > 30:
            logger.info(f"  ... (+{len(discovered_urls) - 30} more saved in report 'discovered_urls')")
        for pf in discovered_post_forms[:15]:
            logger.info(f"  [POST-FORM] {pf} (not auto-submitted)")

        if getattr(args, "crawl_only", False):
            now_iso = datetime.now().isoformat(timespec="seconds")
            crawl_report = ScanReport(
                started_at=now_iso, finished_at=now_iso, threshold_seconds=args.threshold,
                discovered_urls=discovered_urls, discovered_post_forms=discovered_post_forms,
            )
            if args.report:
                with open(args.report, "w", encoding="utf-8") as fh:
                    fh.write(crawl_report.to_json())
                logger.info(f"{Color.GREEN}Crawl JSON report saved to {args.report}{Color.RESET}")
            if args.html_report:
                with open(args.html_report, "w", encoding="utf-8") as fh:
                    fh.write(crawl_report.to_html())
                logger.info(f"{Color.GREEN}Crawl HTML report saved to {args.html_report}{Color.RESET}")
            if getattr(args, "json", False) and not args.report:
                print(crawl_report.to_json())
            return 0

        if discovered_urls:
            merged = list(urls)
            seen_u = set(merged)
            for du in discovered_urls:
                if du not in seen_u:
                    seen_u.add(du)
                    merged.append(du)
            if getattr(args, "only_params", False):
                merged = [u for u in merged if "?" in u or "=" in u.split("#", 1)[-1]]
            if getattr(args, "dedup_params", False):
                merged, _ = bsdisc.dedup_endpoints_by_signature(merged)
            urls = (merged[: max_disc + len(urls)] if max_disc > 0 else merged) or urls
            logger.info(f"{Color.CYAN}[crawl] Target queue expanded to {len(urls)} endpoint(s).{Color.RESET}")

    # Feature 5: Optional multi-parameter FUZZ expansion
    tasks = None
    if getattr(args, "auto_params", False):
        max_p = getattr(args, "max_params", 20)
        expanded_urls: List[str] = []
        for u in urls:
            expanded_urls.extend(ext.expand_url_params(u, fuzz_marker=FUZZ_MARKER, max_params=max_p))
        if args.data and FUZZ_MARKER not in args.data and args.method in ("POST", "PUT", "PATCH"):
            body_variants = ext.expand_body_params(args.data, fuzz_marker=FUZZ_MARKER, max_params=max_p)
            tasks = [(u, b) for u in expanded_urls for b in body_variants]
            urls = [u for u, _ in tasks]
        else:
            urls = expanded_urls
            tasks = [(u, None) for u in urls]

    try:
        payloads = scanner.read_lines(args.payloads)
    except OSError as exc:
        logger.error(f"{Color.RED}Could not read payload file: {exc}{Color.RESET}")
        return 1

    if not payloads:
        logger.error(f"{Color.RED}Payload file is empty: {args.payloads}{Color.RESET}")
        return 1

    if args.mode == "boolean":
        bad_lines = [p for p in payloads if "|||" not in p]
        if bad_lines:
            logger.error(
                f"{Color.RED}--mode boolean requires every payload line to be "
                f"'TRUE_PAYLOAD|||FALSE_PAYLOAD'. {len(bad_lines)} line(s) in "
                f"{args.payloads} don't contain the '|||' separator, e.g.: {bad_lines[0]!r}{Color.RESET}"
            )
            return 1

    # Feature #10/#11: nested JSON / XML / cookie expansion (runs BEFORE --dry-run & checkpoint signature!)
    if getattr(args, "nested_json", False) and args.data and FUZZ_MARKER not in args.data:
        nj = bsimp.expand_nested_json(args.data, fuzz_marker=FUZZ_MARKER, max_params=getattr(args, "max_params", 20))
        if nj:
            tasks = [(u, b) for u in urls for _, b in nj]
            urls = [u for u, _ in tasks]
    elif getattr(args, "expand_xml", False) and args.data and FUZZ_MARKER not in args.data:
        xv = bsimp.expand_xml_params(args.data, fuzz_marker=FUZZ_MARKER, max_params=getattr(args, "max_params", 20))
        if xv:
            tasks = [(u, b) for u in urls for _, b in xv]
            urls = [u for u, _ in tasks]
    elif getattr(args, "expand_cookies", False) and args.cookie:
        cv = bsimp.expand_cookie_params(args.cookie, fuzz_marker=FUZZ_MARKER)
        logger.info(f"{Color.CYAN}Cookie expansion identified {len(cv)} non-protected cookie parameter(s).{Color.RESET}")

    # Feature 10: Dry-run preview (zero network requests)
    if getattr(args, "dry_run", False):
        plan = ext.build_dry_run_plan(
            raw_urls=raw_urls,
            in_scope_urls=[u for u in raw_urls if u not in blocked_urls],
            blocked_urls=blocked_urls,
            expanded_urls=urls,
            payload_count=len(payloads),
            baseline_samples=args.baseline_samples,
            confirm=not args.no_confirm,
            rate_limit=getattr(args, "rate_limit", 0.0),
        )
        if getattr(args, "json", False):
            print(json.dumps(plan, indent=2))
        else:
            print(f"{Color.CYAN}DRY-RUN PLAN (zero HTTP requests sent){Color.RESET}")
            for k, v in plan.items():
                if not k.startswith("sample_"):
                    print(f"  {k}: {v}")
        return 0

    # Feature 6: Atomic checkpoint & signature-verified resume
    cp_store = None
    if getattr(args, "checkpoint", None):
        sig = ext.compute_scan_signature(
            urls=urls, payloads=payloads, mode=args.mode, method=args.method,
            threshold=args.threshold, header_name=args.header_name, data=args.data,
        )
        try:
            cp_store = ext.CheckpointStore(args.checkpoint, signature=sig, resume=bool(getattr(args, "resume", False)))
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            logger.error(f"{Color.RED}Checkpoint error: {exc}{Color.RESET}")
            return 1

    # Attach Wave-next & v8.0.0 runtime controls to scanner
    scanner.adaptive_baseline = bool(getattr(args, "adaptive_baseline", False))
    scanner.smart_normalize = bool(getattr(args, "smart_normalize", False))
    scanner.content_aware_diff = bool(getattr(args, "content_aware", False))
    scanner.three_way_boolean = bool(getattr(args, "three_way", False))
    scanner.measure_phases = bool(getattr(args, "timing_phases", False))
    scanner.honor_retry_after = bool(getattr(args, "retry_after", False))
    scanner.redirect_trace = bool(getattr(args, "trace_redirects", False))
    scanner.max_redirects = int(getattr(args, "max_redirects", 5))
    if getattr(args, "pool_size", 0) > 0:
        bsres.configure_session_pool(scanner.session, pool_size=args.pool_size)
    if getattr(args, "circuit_breaker", 0) > 0:
        scanner.circuit_breaker = bsres.CircuitBreaker(
            failure_threshold=args.circuit_breaker, cooldown_seconds=getattr(args, "circuit_cooldown", 30.0)
        )
    if getattr(args, "drift_rebaseline", False):
        scanner.drift_tracker = bsres.BaselineDriftTracker()
    if getattr(args, "csrf_refresh", False):
        scanner.csrf_refresher = bsres.CSRFTokenRefresher()
    if getattr(args, "max_requests", 0) > 0 or getattr(args, "max_duration", 0.0) > 0 or getattr(args, "max_errors", 0) > 0:
        scanner.safety_budget = bsres.SafetyBudget(
            max_requests=getattr(args, "max_requests", 0),
            max_duration=getattr(args, "max_duration", 0.0),
            max_errors=getattr(args, "max_errors", 0),
        )
    if getattr(args, "audit_log", None):
        scanner.audit_logger = bsent.AuditLogger(args.audit_log)
    if getattr(args, "jsonl_report", None):
        scanner.jsonl_writer = bsrep.JsonlStreamWriter(args.jsonl_report)
    if getattr(args, "plugin", None):
        reg = PluginRegistry()
        for pfile in args.plugin:
            reg.load_file(pfile)
        scanner.plugin_registry = reg
    if getattr(args, "tui", False):
        scanner.live_tui = bsent.LiveTUI(total=len(urls) * len(payloads), enabled=True)
    scanner.rate_limiter = ext.RateLimiter(
        rate_limit=getattr(args, "rate_limit", 0.0),
        delay=getattr(args, "delay", 0.0),
        jitter=getattr(args, "jitter", 0.0),
    )
    scanner.stop_target_on_confirm = bool(getattr(args, "stop_target_on_confirm", False))
    scanner.checkpoint = cp_store
    scanner.show_progress = not bool(getattr(args, "no_progress", False)) and not bool(getattr(args, "tui", False)) and sys.stderr.isatty()

    inject_point = "header:" + args.header_name if args.header_name else (
        "body(FUZZ)" if args.data and FUZZ_MARKER in args.data else
        "url(FUZZ)" if any(FUZZ_MARKER in u for u in urls) else "url(append)"
    )

    logger.info(
        f"{Color.PURPLE}Starting scan | mode={args.mode} | targets={len(urls)} | payloads={len(payloads)} "
        f"| method={args.method} | inject={inject_point} | threads={args.threads or 1} "
        f"| threshold={args.threshold}s | confirm={not args.no_confirm}{Color.RESET}"
    )

    report = scanner.run(urls=urls, payloads=payloads, cookie=args.cookie, threads=args.threads, tasks=tasks)
    report.discovered_urls = discovered_urls
    report.discovered_post_forms = discovered_post_forms

    print_summary_table(report, args.mode)

    if args.output:
        try:
            scanner.save_vulnerable_urls(args.output)
            logger.info(f"{Color.GREEN}Vulnerable URLs saved to {args.output}{Color.RESET}")
        except OSError as exc:
            logger.error(f"{Color.RED}Failed to save vulnerable URLs: {exc}{Color.RESET}")

    saved_reports: Dict[str, str] = {"json": "", "csv": "", "html": "", "sarif": "", "markdown": ""}

    if args.report:
        try:
            with open(args.report, "w", encoding="utf-8") as fh:
                fh.write(report.to_json())
            logger.info(f"{Color.GREEN}JSON report saved to {args.report}{Color.RESET}")
            saved_reports["json"] = args.report
        except OSError as exc:
            logger.error(f"{Color.RED}Failed to save JSON report: {exc}{Color.RESET}")

    if args.csv_report:
        try:
            with open(args.csv_report, "w", encoding="utf-8", newline="") as fh:
                fh.write(report.to_csv())
            logger.info(f"{Color.GREEN}CSV report saved to {args.csv_report}{Color.RESET}")
            saved_reports["csv"] = args.csv_report
        except OSError as exc:
            logger.error(f"{Color.RED}Failed to save CSV report: {exc}{Color.RESET}")

    if args.html_report:
        try:
            with open(args.html_report, "w", encoding="utf-8") as fh:
                fh.write(report.to_html())
            logger.info(f"{Color.GREEN}HTML report saved to {args.html_report}{Color.RESET}")
            saved_reports["html"] = args.html_report
        except OSError as exc:
            logger.error(f"{Color.RED}Failed to save HTML report: {exc}{Color.RESET}")

    if getattr(args, "sarif_report", None):
        try:
            report.to_sarif(out_path=args.sarif_report)
            logger.info(f"{Color.GREEN}SARIF report saved to {args.sarif_report}{Color.RESET}")
            saved_reports["sarif"] = args.sarif_report
        except OSError as exc:
            logger.error(f"{Color.RED}Failed to save SARIF report: {exc}{Color.RESET}")

    if getattr(args, "md_report", None):
        try:
            report.to_markdown(out_path=args.md_report)
            logger.info(f"{Color.GREEN}Markdown report saved to {args.md_report}{Color.RESET}")
            saved_reports["markdown"] = args.md_report
        except OSError as exc:
            logger.error(f"{Color.RED}Failed to save Markdown report: {exc}{Color.RESET}")

    if scanner.jsonl_writer is not None:
        scanner.jsonl_writer.close()

    if getattr(args, "junit_report", None):
        try:
            report.to_junit(out_path=args.junit_report)
            logger.info(f"{Color.GREEN}JUnit XML report saved to {args.junit_report}{Color.RESET}")
            saved_reports["junit"] = args.junit_report
        except OSError as exc:
            logger.error(f"{Color.RED}Failed to save JUnit report: {exc}{Color.RESET}")

    if getattr(args, "compare", None):
        try:
            cmp_res = bsrep.compare_reports(args.compare, report)
            logger.info(
                f"{Color.CYAN}Regression Diff: NEW={cmp_res['new_count']} "
                f"FIXED={cmp_res['fixed_count']} PERSISTENT={cmp_res['persistent_count']}{Color.RESET}"
            )
        except (OSError, ValueError) as exc:
            logger.error(f"{Color.RED}Failed to compare reports: {exc}{Color.RESET}")

    if scanner.plugin_registry is not None and scanner.plugin_registry.exporters:
        scanner.plugin_registry.run_exporters(report, getattr(args, "plugin_out", "plugin_reports"))

    if getattr(args, "webhook_url", None):
        ok_wh = bsrep.send_webhook_notification(
            args.webhook_url, report, kind=getattr(args, "webhook_kind", "slack")
        )
        logger.info(f"{Color.GREEN if ok_wh else Color.YELLOW}Webhook notification {'sent' if ok_wh else 'failed'}.{Color.RESET}")

    if telegram_token and telegram_chat_id:
        send_telegram_notification(telegram_token, telegram_chat_id, report, args.mode, urls, saved_reports, logger)

    print(f"{Color.CYAN}Thank you for using {__tool__} - By {__author__}.{Color.RESET}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print(f"\n{Color.YELLOW}Interrupted. Exiting.{Color.RESET}")
        sys.exit(130)
