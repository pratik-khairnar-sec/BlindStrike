#!/usr/bin/env python3
"""
BlindStrike Extension Suite (blindstrike_ext.py)
================================================
Modular, pure-stdlib (Python 3.8+) additive capabilities for BlindStrike:

  1. ScopeGuard          — Exact host, *.wildcard & IPv4/IPv6 CIDR allow/deny rules
  2. TimingStats         — Median / stddev / MAD adaptive baseline calculation
  3. RateLimiter         — Thread-safe global RPS limiter + fixed delay & jitter
  4. ParamExpander       — Safe multi-parameter URL query / form / JSON FUZZ expansion
  5. CheckpointStore     — Atomic JSON checkpoint & signature-verified resume engine
  6. SmartNormalize      — Volatile HTML/JSON token stripping (UUID/ISO/CSRF/hex/comments)
  7. ReportExporters     — Redacted SARIF 2.1.0 & triager-ready Markdown + safe curl PoC
  8. ProfileStore        — Reusable credential-free scan profiles (~/.blindstrike/profiles)
  9. Diagnostics         — --doctor environment/payload/config audit & loopback --self-test
 10. ProgressTracker     — Thread-safe progress & ETA reporter + dry-run planner

Zero external dependencies beyond Python's standard library.
Author: Pratik Khairnar (@pratik-khairnar-sec)
"""

from __future__ import annotations

import hashlib
import html
import http.server
import ipaddress
import json
import os
import random
import re
import shlex
import statistics
import sys
import threading
import time
import urllib.parse
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

# --------------------------------------------------------------------------- #
# Redaction Helpers (used by SARIF / Markdown / diagnostics)
# --------------------------------------------------------------------------- #
_REDACT_PATTERNS = [
    re.compile(r"(?i)(authorization\s*:\s*)(bearer\s+)?([^\s\"',;&]+)"),
    re.compile(r"(?i)((?:cookie|set-cookie|x-api-key|api[_-]?key|access[_-]?token|session(?:id)?)\s*[:=]\s*)([^\s\"',;&]+)"),
    re.compile(r"(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})"),
    re.compile(r"(\d{6,}:[A-Za-z0-9_-]{20,})"),
]


def redact_sensitive_text(text: str) -> str:
    """Deterministically mask tokens, cookies, API keys, and JWTs inside report text."""
    out = str(text or "")

    def _mask(raw: str) -> str:
        digest = hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:10]
        return f"<REDACTED:{digest}>"

    out = _REDACT_PATTERNS[0].sub(lambda m: f"{m.group(1)}{m.group(2) or ''}{_mask(m.group(3))}", out)
    out = _REDACT_PATTERNS[1].sub(lambda m: f"{m.group(1)}{_mask(m.group(2))}", out)
    out = _REDACT_PATTERNS[2].sub(lambda m: _mask(m.group(1)), out)
    out = _REDACT_PATTERNS[3].sub(lambda m: _mask(m.group(1)), out)
    return out


# --------------------------------------------------------------------------- #
# 1. Scope Guard (exact hosts, *.wildcards, IPv4/IPv6 CIDRs, allow/deny)
# --------------------------------------------------------------------------- #
class ScopeGuard:
    """Authorized target scope matcher. Deny rules always take precedence over allow rules."""

    def __init__(self, allow: Sequence[str] = (), deny: Sequence[str] = ()) -> None:
        self.allow_hosts: Set[str] = set()
        self.allow_wildcards: List[str] = []
        self.allow_nets: List[Any] = []
        self.deny_hosts: Set[str] = set()
        self.deny_wildcards: List[str] = []
        self.deny_nets: List[Any] = []
        for rule in allow:
            self._add_rule(rule, is_deny=False)
        for rule in deny:
            self._add_rule(rule, is_deny=True)

    @property
    def has_allow_rules(self) -> bool:
        return bool(self.allow_hosts or self.allow_wildcards or self.allow_nets)

    @property
    def is_configured(self) -> bool:
        return self.has_allow_rules or bool(self.deny_hosts or self.deny_wildcards or self.deny_nets)

    @classmethod
    def from_file(cls, path: str, extra_allow: Sequence[str] = (), extra_deny: Sequence[str] = ()) -> "ScopeGuard":
        allow: List[str] = list(extra_allow)
        deny: List[str] = list(extra_deny)
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                if s.startswith("!"):
                    deny.append(s[1:].strip())
                else:
                    allow.append(s)
        return cls(allow=allow, deny=deny)

    @staticmethod
    def _is_net_or_ip(value: str) -> bool:
        try:
            ipaddress.ip_network(value, strict=False)
            return "/" in value or ":" in value or bool(re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", value))
        except ValueError:
            return False

    @classmethod
    def _extract_host(cls, raw: str) -> str:
        t = str(raw or "").strip().lower()
        if not t:
            return ""
        if "://" in t:
            return (urllib.parse.urlsplit(t).hostname or "").strip(".")
        if "/" in t and not cls._is_net_or_ip(t):
            t = t.split("/", 1)[0]
        if t.startswith("[") and "]" in t:
            return t[1:t.index("]")]
        if t.count(":") == 1 and not cls._is_net_or_ip(t):
            t = t.split(":", 1)[0]
        return t.strip(".")

    def _add_rule(self, raw: str, is_deny: bool) -> None:
        s = str(raw or "").strip().lower()
        if not s or s.startswith("#"):
            return
        if "://" in s:
            s = urllib.parse.urlsplit(s).hostname or ""
        if not s:
            return
        if self._is_net_or_ip(s):
            net = ipaddress.ip_network(s, strict=False)
            (self.deny_nets if is_deny else self.allow_nets).append(net)
        elif s.startswith("*."):
            suffix = "." + s[2:].lstrip(".")
            if len(suffix) > 1:
                (self.deny_wildcards if is_deny else self.allow_wildcards).append(suffix)
        else:
            host = self._extract_host(s)
            if host:
                (self.deny_hosts if is_deny else self.allow_hosts).add(host)

    @staticmethod
    def _matches(host: str, hosts: Set[str], wildcards: List[str], nets: List[Any]) -> bool:
        if host in hosts:
            return True
        for suf in wildcards:
            if host.endswith(suf) or host == suf[1:]:
                return True
        try:
            ip = ipaddress.ip_address(host)
            return any(ip in n for n in nets)
        except ValueError:
            return False

    def is_in_scope(self, target: str) -> bool:
        host = self._extract_host(target)
        if not host:
            return False
        if self._matches(host, self.deny_hosts, self.deny_wildcards, self.deny_nets):
            return False
        if not self.has_allow_rules:
            return True
        return self._matches(host, self.allow_hosts, self.allow_wildcards, self.allow_nets)

    def filter_urls(self, urls: Sequence[str]) -> Tuple[List[str], List[str]]:
        if not self.is_configured:
            return list(urls), []
        allowed: List[str] = []
        blocked: List[str] = []
        for u in urls:
            (allowed if self.is_in_scope(u) else blocked).append(u)
        return allowed, blocked


# --------------------------------------------------------------------------- #
# 2. Adaptive Statistical Baseline
# --------------------------------------------------------------------------- #
def compute_timing_stats(samples: Sequence[float]) -> Dict[str, float]:
    """Compute robust latency statistics (median, mean, stddev, MAD) from control samples."""
    if not samples:
        return {"median": 0.0, "mean": 0.0, "stddev": 0.0, "mad": 0.0}
    vals = [float(x) for x in samples]
    med = float(statistics.median(vals))
    mean = float(statistics.mean(vals))
    stddev = float(statistics.pstdev(vals)) if len(vals) >= 2 else 0.0
    mad = float(statistics.median([abs(x - med) for x in vals]))
    return {
        "median": round(med, 3),
        "mean": round(mean, 3),
        "stddev": round(stddev, 3),
        "mad": round(mad, 3),
    }


def compute_adaptive_threshold(base_threshold: float, stats: Dict[str, float]) -> Tuple[float, float]:
    """Return (effective_total_threshold, effective_min_delta) accounting for baseline jitter.

    Uses the larger of the configured threshold and median + 3 * max(stddev, MAD*1.4826, 0.05)
    so noisy endpoints do not produce false positives from normal latency spikes while fast
    low-jitter endpoints remain sensitive to short verification delays.
    """
    med = float(stats.get("median", 0.0))
    spread = max(float(stats.get("stddev", 0.0)), float(stats.get("mad", 0.0)) * 1.4826, 0.05)
    eff_total = round(max(float(base_threshold), med + 3.0 * spread), 3)
    eff_delta = round(max(float(base_threshold) * 0.6, 3.0 * spread), 3)
    return eff_total, eff_delta


# --------------------------------------------------------------------------- #
# 3. Thread-Safe Rate Limiter + Jitter
# --------------------------------------------------------------------------- #
class RateLimiter:
    """Thread-safe global request pacing combining max RPS, fixed delay, and random jitter."""

    def __init__(self, rate_limit: float = 0.0, delay: float = 0.0, jitter: float = 0.0) -> None:
        self.rate_limit = max(0.0, float(rate_limit or 0.0))
        self.delay = max(0.0, float(delay or 0.0))
        self.jitter = max(0.0, float(jitter or 0.0))
        self._min_interval = (1.0 / self.rate_limit) if self.rate_limit > 0.0 else 0.0
        self._lock = threading.Lock()
        self._next_allowed = 0.0

    @property
    def is_active(self) -> bool:
        return self._min_interval > 0.0 or self.delay > 0.0 or self.jitter > 0.0

    def wait(self, stop_event: Optional[threading.Event] = None) -> None:
        if not self.is_active:
            return
        extra = self.delay + (random.uniform(0.0, self.jitter) if self.jitter > 0.0 else 0.0)
        sleep_for = 0.0
        with self._lock:
            now = time.monotonic()
            scheduled = max(now, self._next_allowed)
            self._next_allowed = scheduled + self._min_interval
            sleep_for = max(0.0, scheduled - now) + extra
        if sleep_for > 0.0:
            if stop_event is not None:
                stop_event.wait(timeout=sleep_for)
            else:
                time.sleep(sleep_for)


# --------------------------------------------------------------------------- #
# 4. Safe Multi-Parameter FUZZ Expansion
# --------------------------------------------------------------------------- #
def expand_url_params(url: str, fuzz_marker: str = "FUZZ", max_params: int = 20) -> List[str]:
    """Expand a multi-parameter query URL into one FUZZ-marked candidate per parameter.

    If FUZZ is already present, or there are no query parameters, returns [url] unchanged.
    """
    if fuzz_marker in url:
        return [url]
    parsed = urllib.parse.urlsplit(url)
    if not parsed.query:
        return [url]
    pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    if not pairs:
        return [url]
    cap = max(1, int(max_params))
    expanded: List[str] = []
    for idx in range(min(len(pairs), cap)):
        mutated = list(pairs)
        k, v = mutated[idx]
        mutated[idx] = (k, f"{v}{fuzz_marker}")
        encoded = urllib.parse.urlencode(mutated, doseq=True, safe=":")
        # Keep the literal FUZZ marker unencoded (urlencode leaves ASCII letters intact).
        expanded.append(urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path, encoded, "")))
    return expanded


def expand_body_params(data: Optional[str], fuzz_marker: str = "FUZZ", max_params: int = 20) -> List[str]:
    """Expand a form-urlencoded or flat JSON object body into one FUZZ candidate per key."""
    if not data:
        return []
    if fuzz_marker in data:
        return [data]
    cap = max(1, int(max_params))
    stripped = data.strip()
    if stripped.startswith("{") and stripped.endswith("}"):
        try:
            obj = json.loads(stripped)
            if isinstance(obj, dict) and obj:
                out: List[str] = []
                for k, v in list(obj.items())[:cap]:
                    if isinstance(v, (dict, list)):
                        continue
                    clone = dict(obj)
                    clone[k] = f"{'' if v is None else v}{fuzz_marker}"
                    out.append(json.dumps(clone))
                return out or [data]
        except ValueError:
            pass
    if "=" in data:
        pairs = urllib.parse.parse_qsl(data, keep_blank_values=True)
        if pairs:
            out = []
            for idx in range(min(len(pairs), cap)):
                mutated = list(pairs)
                k, v = mutated[idx]
                mutated[idx] = (k, f"{v}{fuzz_marker}")
                out.append(urllib.parse.urlencode(mutated, doseq=True))
            return out
    return [data]


# --------------------------------------------------------------------------- #
# 5. Atomic Checkpoint & Resume Store
# --------------------------------------------------------------------------- #
def compute_scan_signature(
    urls: Sequence[str],
    payloads: Sequence[str],
    mode: str,
    method: str,
    threshold: float,
    header_name: Optional[str] = None,
    data: Optional[str] = None,
) -> str:
    """Compute a stable SHA-256 fingerprint identifying a scan configuration."""
    h = hashlib.sha256()
    payload = {
        "urls": sorted(urls),
        "payloads": list(payloads),
        "mode": mode,
        "method": method.upper(),
        "threshold": round(float(threshold), 3),
        "header_name": header_name or "",
        "data": data or "",
    }
    h.update(json.dumps(payload, sort_keys=True).encode("utf-8"))
    return h.hexdigest()[:24]


def pair_key(url: str, payload: str, variant: str = "") -> str:
    """Stable short key for a (url, payload, body-variant) work item."""
    return hashlib.sha256(f"{url}\x00{variant}\x00{payload}".encode("utf-8")).hexdigest()[:20]


class CheckpointStore:
    """Thread-safe, atomic JSON checkpoint store supporting safe resume after interruption."""

    def __init__(self, path: str, signature: str, resume: bool = False, save_every: int = 10) -> None:
        self.path = path
        self.signature = signature
        self.save_every = max(1, int(save_every))
        self._lock = threading.Lock()
        self.done_keys: Set[str] = set()
        self.results: List[Dict[str, Any]] = []
        self._dirty_count = 0

        if resume and os.path.isfile(path):
            self._load()

    def _load(self) -> None:
        with open(self.path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        saved_sig = data.get("signature", "")
        if saved_sig != self.signature:
            raise ValueError(
                f"Checkpoint signature mismatch ({saved_sig} != {self.signature}). "
                f"Refusing to resume against changed targets/payloads/settings."
            )
        self.done_keys = set(data.get("done_keys", []))
        self.results = list(data.get("results", []))

    def is_done(self, url: str, payload: str, variant: str = "") -> bool:
        k = pair_key(url, payload, variant)
        with self._lock:
            return k in self.done_keys

    def record(self, url: str, payload: str, result_dict: Dict[str, Any], variant: str = "") -> None:
        k = pair_key(url, payload, variant)
        with self._lock:
            if k not in self.done_keys:
                self.done_keys.add(k)
                self.results.append(result_dict)
            self._dirty_count += 1
            if self._dirty_count >= self.save_every:
                self._flush_locked()

    def flush(self) -> None:
        with self._lock:
            self._flush_locked()

    def _flush_locked(self) -> None:
        parent = os.path.dirname(os.path.abspath(self.path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        tmp_path = f"{self.path}.tmp"
        doc = {
            "signature": self.signature,
            "updated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "done_count": len(self.done_keys),
            "done_keys": sorted(self.done_keys),
            "results": self.results,
        }
        with open(tmp_path, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(doc, fh)
        os.replace(tmp_path, self.path)
        self._dirty_count = 0


# --------------------------------------------------------------------------- #
# 6. Smart Boolean Response Normalizer
# --------------------------------------------------------------------------- #
_HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
_UUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
_ISO_TS_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b")
_CSRF_ATTR_RE = re.compile(
    r'(?i)(name=["\'](?:_?csrf(?:_?token)?|xsrf(?:_?token)?|nonce|authenticity_token|_token)["\'][^>]{0,120}?value=["\'])[^"\']*(["\'])'
)
_CSRF_REV_RE = re.compile(
    r'(?i)(value=["\'])[^"\']*(["\'][^>]{0,120}?name=["\'](?:_?csrf(?:_?token)?|xsrf(?:_?token)?|nonce|authenticity_token|_token)["\'])'
)
_LONG_HEX_RE = re.compile(r"\b[0-9a-fA-F]{24,}\b")
_DIGIT_RE = re.compile(r"\d+")
_WS_RE = re.compile(r"\s+")


def smart_normalize(body: str) -> str:
    """Strip HTML comments, UUIDs, ISO timestamps, CSRF hidden values, long hex & digits."""
    if not body:
        return ""
    text = _HTML_COMMENT_RE.sub(" ", body)
    text = _CSRF_ATTR_RE.sub(r"\1<CSRF>\2", text)
    text = _CSRF_REV_RE.sub(r"\1<CSRF>\2", text)
    text = _UUID_RE.sub("<UUID>", text)
    text = _ISO_TS_RE.sub("<TS>", text)
    text = _LONG_HEX_RE.sub("<HEX>", text)
    text = _DIGIT_RE.sub("#", text)
    return _WS_RE.sub(" ", text).strip()


# --------------------------------------------------------------------------- #
# 7. SARIF 2.1.0, Markdown & Shell-Safe PoC Exporters
# --------------------------------------------------------------------------- #
def build_safe_curl_cmd(method: str, tested_url: str, data: Optional[str] = None) -> str:
    """Construct a shell-safe, single-quote-proof curl reproduction command."""
    # For boolean pairs ("url1  |||  url2"), quote each URL explicitly.
    parts = ["curl", "-i", "-s"]
    if method.upper() != "GET":
        parts.extend(["-X", method.upper()])
    if "  |||  " in tested_url:
        t_url, _, f_url = tested_url.partition("  |||  ")
        t_cmd = " ".join(parts + [shlex.quote(t_url.strip())])
        f_cmd = " ".join(parts + [shlex.quote(f_url.strip())])
        return f"{t_cmd} && {f_cmd}"
    if data:
        parts.extend(["--data-raw", shlex.quote(data)])
    parts.append(shlex.quote(tested_url))
    return " ".join(parts)


def result_fingerprint(result: Any) -> str:
    key = f"{result.mode}|{result.method}|{result.url}|{result.payload}"
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:20]


def export_sarif(report: Any, out_path: Optional[str] = None) -> Dict[str, Any]:
    """Export ScanReport findings to valid SARIF 2.1.0 JSON (all sensitive tokens redacted)."""
    rules = [
        {
            "id": "BS-SQLI-TIME",
            "name": "TimeBasedBlindSQLi",
            "shortDescription": {"text": "Time-based blind SQL injection detected via baseline-calibrated delay."},
            "help": {"text": "Use parameterized queries / prepared statements and validate input types strictly."},
            "properties": {"tags": ["security", "CWE-89", "external/cwe/cwe-89", "sqli", "time-based"]},
        },
        {
            "id": "BS-SQLI-BOOLEAN",
            "name": "BooleanBasedBlindSQLi",
            "shortDescription": {"text": "Boolean-based blind SQL injection detected via noise-floor content diffing."},
            "help": {"text": "Use parameterized queries / prepared statements and avoid string concatenation in SQL."},
            "properties": {"tags": ["security", "CWE-89", "external/cwe/cwe-89", "sqli", "boolean-based"]},
        },
    ]
    sarif_results: List[Dict[str, Any]] = []
    for r in report.results:
        if not r.vulnerable:
            continue
        rule_id = "BS-SQLI-BOOLEAN" if r.mode == "boolean" else "BS-SQLI-TIME"
        level = "error" if r.confirmed else "warning"
        if r.mode == "boolean":
            ev = (
                f"true_sim={r.true_similarity}, false_sim={r.false_similarity}, "
                f"noise_floor={r.noise_floor}, len_delta={getattr(r, 'body_length_delta', None)}"
            )
        else:
            ev = (
                f"time={r.response_time}s, baseline={r.baseline_time}s, "
                f"delta={r.delta}s, stddev={getattr(r, 'baseline_stddev', None)}"
            )
        status_txt = "CONFIRMED" if r.confirmed else "SUSPECT"
        msg = redact_sensitive_text(f"[{status_txt}] {r.method} {r.url} | payload={r.payload} | {ev}")
        sarif_results.append({
            "ruleId": rule_id,
            "level": level,
            "message": {"text": msg},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": redact_sensitive_text(r.url)}}}],
            "partialFingerprints": {"blindstrike/v1": result_fingerprint(r)},
        })

    doc: Dict[str, Any] = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": report.tool,
                    "version": report.version,
                    "informationUri": "https://github.com/pratik-khairnar-sec/BlindStrike",
                    "rules": rules,
                }
            },
            "results": sarif_results,
        }],
    }
    if out_path:
        with open(out_path, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(doc, fh, indent=2)
    return doc


def export_markdown(report: Any, out_path: Optional[str] = None) -> str:
    """Export a triager-ready, redacted Markdown assessment report."""
    lines = [
        f"# {report.tool} v{report.version} — Blind SQLi Assessment Report",
        "",
        f"- **Author:** {report.author}",
        f"- **Window:** `{report.started_at}` to `{report.finished_at}`",
        f"- **Total Tests:** `{report.total_tests}`",
        f"- **Flagged Findings:** `{report.vulnerabilities_found}`",
        f"- **Confirmed Findings:** `{report.confirmed_vulnerabilities}`",
        "",
        "> **Privacy Note:** Sensitive credentials, tokens, and session identifiers are redacted automatically.",
        "",
        "## Summary Table",
        "",
        "| Status | Mode | Method | Target | Payload | Evidence |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    vuln_rows = [r for r in report.results if r.vulnerable]
    if not vuln_rows:
        lines.append("| CLEAN | — | — | No vulnerable endpoints flagged | — | — |")
    else:
        for r in vuln_rows:
            st = "CONFIRMED" if r.confirmed else "SUSPECT"
            if r.mode == "boolean":
                ev = f"true={r.true_similarity}, false={r.false_similarity}, floor={r.noise_floor}"
            else:
                ev = f"time={r.response_time}s, base={r.baseline_time}s, delta={r.delta}s"
            safe_u = redact_sensitive_text(r.url).replace("|", "\\|")
            safe_p = redact_sensitive_text(r.payload).replace("|", "\\|")
            lines.append(f"| **{st}** | `{r.mode}` | `{r.method}` | `{safe_u}` | `{safe_p}` | `{ev}` |")

    confirmed = [r for r in vuln_rows if r.confirmed]
    if confirmed:
        lines.extend(["", "## Confirmed Findings — Reproduction Steps", ""])
        for idx, r in enumerate(confirmed, 1):
            curl_cmd = redact_sensitive_text(build_safe_curl_cmd(r.method, r.tested_url))
            lines.extend([
                f"### {idx}. {r.mode.upper()} Blind SQLi — `{redact_sensitive_text(r.url)}`",
                "",
                f"- **Method:** `{r.method}`",
                f"- **CWE:** `CWE-89` (SQL Injection)",
                f"- **Payload:** `{redact_sensitive_text(r.payload)}`",
                f"- **Reproduction:**",
                "```bash",
                curl_cmd,
                "```",
                "- **Remediation:** Replace dynamic SQL string assembly with parameterized queries / prepared statements.",
                "",
            ])

    md = "\n".join(lines) + "\n"
    if out_path:
        with open(out_path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(md)
    return md


# --------------------------------------------------------------------------- #
# 8. Credential-Free Scan Profiles
# --------------------------------------------------------------------------- #
SAFE_PROFILE_KEYS = (
    "mode", "threshold", "timeout", "threads", "baseline_samples", "retries",
    "rate_limit", "delay", "jitter", "adaptive_baseline", "smart_normalize",
    "auto_params", "max_params", "stop_on_confirm", "stop_target_on_confirm",
    "allow_scope", "deny_scope",
)


def _profiles_dir(config_dir: str) -> str:
    return os.path.join(config_dir, "profiles")


def _sanitize_profile_name(name: str) -> str:
    clean = re.sub(r"[^A-Za-z0-9._-]+", "-", str(name or "").strip()).strip(".-")
    if not clean:
        raise ValueError("Profile name must contain at least one alphanumeric character.")
    return clean[:64]


def save_profile(name: str, config_dir: str, namespace: Any) -> str:
    """Save safe, credential-free scan settings to ~/.blindstrike/profiles/<name>.json."""
    pname = _sanitize_profile_name(name)
    pdir = _profiles_dir(config_dir)
    os.makedirs(pdir, exist_ok=True)
    path = os.path.join(pdir, f"{pname}.json")
    data: Dict[str, Any] = {}
    for k in SAFE_PROFILE_KEYS:
        if hasattr(namespace, k):
            data[k] = getattr(namespace, k)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(data, fh, indent=2)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return path


def load_profile(name: str, config_dir: str) -> Dict[str, Any]:
    """Load a saved credential-free profile dictionary."""
    pname = _sanitize_profile_name(name)
    path = os.path.join(_profiles_dir(config_dir), f"{pname}.json")
    if not os.path.isfile(path):
        raise FileNotFoundError(f"Profile not found: {path}")
    with open(path, "r", encoding="utf-8") as fh:
        raw = json.load(fh)
    if not isinstance(raw, dict):
        raise ValueError(f"Corrupt profile file: {path}")
    return {k: raw[k] for k in SAFE_PROFILE_KEYS if k in raw}


def list_profiles(config_dir: str) -> List[str]:
    pdir = _profiles_dir(config_dir)
    if not os.path.isdir(pdir):
        return []
    return sorted(f[:-5] for f in os.listdir(pdir) if f.endswith(".json"))


# --------------------------------------------------------------------------- #
# 9. Thread-Safe Progress Tracker & Dry-Run Planner
# --------------------------------------------------------------------------- #
class ProgressTracker:
    """Thread-safe scan progress & ETA reporter."""

    def __init__(self, total: int, enabled: bool = True, stream: Any = None, interval: float = 2.0) -> None:
        self.total = max(0, int(total))
        self.enabled = bool(enabled and self.total > 0)
        self.stream = stream if stream is not None else sys.stderr
        self.interval = max(0.2, float(interval))
        self._lock = threading.Lock()
        self._done = 0
        self._flagged = 0
        self._confirmed = 0
        self._start = time.monotonic()
        self._last_emit = 0.0

    def update(self, flagged: bool = False, confirmed: bool = False, force: bool = False) -> None:
        if not self.enabled:
            return
        with self._lock:
            self._done += 1
            if flagged:
                self._flagged += 1
            if confirmed:
                self._confirmed += 1
            now = time.monotonic()
            if not force and self._done < self.total and (now - self._last_emit) < self.interval:
                return
            self._last_emit = now
            elapsed = max(0.001, now - self._start)
            pct = min(100.0, (self._done / self.total) * 100.0)
            rate = self._done / elapsed
            eta = (self.total - self._done) / rate if rate > 0 else 0.0
            msg = (
                f"[PROGRESS] {self._done}/{self.total} ({pct:.1f}%) | "
                f"elapsed={elapsed:.1f}s eta={eta:.1f}s | "
                f"flagged={self._flagged} confirmed={self._confirmed}\n"
            )
            try:
                self.stream.write(msg)
                self.stream.flush()
            except OSError:
                pass


def build_dry_run_plan(
    raw_urls: Sequence[str],
    in_scope_urls: Sequence[str],
    blocked_urls: Sequence[str],
    expanded_urls: Sequence[str],
    payload_count: int,
    baseline_samples: int,
    confirm: bool,
    rate_limit: float = 0.0,
) -> Dict[str, Any]:
    """Summarize what a scan would execute without sending any network request."""
    base_reqs = len(expanded_urls) * max(1, int(baseline_samples))
    worst_payload_reqs = len(expanded_urls) * int(payload_count) * (2 if confirm else 1)
    est_total = base_reqs + worst_payload_reqs
    est_seconds = round(est_total / rate_limit, 1) if rate_limit > 0 else None
    return {
        "dry_run": True,
        "raw_targets": len(raw_urls),
        "in_scope_targets": len(in_scope_urls),
        "blocked_out_of_scope": len(blocked_urls),
        "expanded_targets": len(expanded_urls),
        "payloads": int(payload_count),
        "estimated_baseline_requests": base_reqs,
        "estimated_worst_case_requests": est_total,
        "estimated_min_seconds_at_rate_limit": est_seconds,
        "sample_targets": list(expanded_urls[:10]),
        "sample_blocked": list(blocked_urls[:10]),
    }


# --------------------------------------------------------------------------- #
# 10. Diagnostics (--doctor) & Loopback Verification (--self-test)
# --------------------------------------------------------------------------- #
def run_doctor(
    version: str,
    config_dir: str,
    config_path: str,
    token_validator: Callable[[str], bool],
    payloads_dir: str = "payloads",
) -> Dict[str, Any]:
    """Inspect runtime dependencies, payload packs, Telegram config format, and profiles."""
    req_ver = "missing"
    u3_ver = "missing"
    try:
        import requests as _rq
        req_ver = getattr(_rq, "__version__", "unknown")
    except Exception:
        pass
    try:
        import urllib3 as _u3
        u3_ver = getattr(_u3, "__version__", "unknown")
    except Exception:
        pass

    payload_info: Dict[str, Any] = {}
    payloads_ok = True
    if os.path.isdir(payloads_dir):
        for fn in sorted(os.listdir(payloads_dir)):
            if not fn.endswith(".txt"):
                continue
            fp = os.path.join(payloads_dir, fn)
            with open(fp, "r", encoding="utf-8", errors="ignore") as fh:
                lines = [ln.strip() for ln in fh if ln.strip() and not ln.strip().startswith("#")]
            bad_bool = sum(1 for ln in lines if "|||" not in ln) if fn.startswith("boolean_") else 0
            if bad_bool > 0 or not lines:
                payloads_ok = False
            payload_info[fn] = {"count": len(lines), "invalid_boolean_pairs": bad_bool}
    else:
        payloads_ok = False

    tg_saved = False
    tg_valid = False
    if os.path.isfile(config_path):
        try:
            with open(config_path, "r", encoding="utf-8") as fh:
                cfg = json.load(fh)
            tok = cfg.get("telegram_token")
            tg_saved = bool(tok and cfg.get("telegram_chat_id"))
            tg_valid = bool(tok and token_validator(str(tok).strip()))
        except Exception:
            tg_saved = False
            tg_valid = False

    ok = req_ver != "missing" and u3_ver != "missing" and payloads_ok
    return {
        "tool": "BlindStrike",
        "version": version,
        "python": sys.version.split()[0],
        "platform": sys.platform,
        "requests_version": req_ver,
        "urllib3_version": u3_ver,
        "payloads_dir": payloads_dir,
        "payloads_ok": payloads_ok,
        "payload_packs": payload_info,
        "telegram_config_present": tg_saved,
        "telegram_token_format_valid": tg_valid,
        "saved_profiles": list_profiles(config_dir),
        "healthy": ok,
        "ok": ok,
    }


def run_self_test(scanner_cls: Any, logger: Any) -> Dict[str, Any]:
    """Run an offline end-to-end verification against an ephemeral 127.0.0.1 loopback server."""
    counter = {"n": 0}

    class _MockHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            params = urllib.parse.parse_qs(parsed.query)
            val = (params.get("id") or [""])[0]
            counter["n"] += 1
            if parsed.path == "/time":
                if "BS_SELFTEST_DELAY" in val:
                    time.sleep(0.45)
                body = f"<html><body>item={val} ts=2026-12-26T00:00:00Z c={counter['n']}</body></html>"
            elif parsed.path == "/bool":
                if "BS_FALSE" in val:
                    body = f"<html><body>No results found ts=2026-12-26T00:00:01Z c={counter['n']}</body></html>"
                else:
                    body = (
                        f"<html><body><h1>Catalog Item Profile</h1>"
                        f"<p>Product description verified with full specs</p>"
                        f"<input name=\"csrf_token\" value=\"{counter['n']:024x}\"/>"
                        f"<span>{counter['n']}</span></body></html>"
                    )
            else:
                body = f"<html><body>OK id={counter['n']}</body></html>"
            raw = body.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        t_scanner = scanner_cls(
            logger=logger, threshold=0.35, timeout=3.0, baseline_samples=2,
            mode="time", confirm=True, retries=0,
        )
        t_rep = t_scanner.run([f"http://127.0.0.1:{port}/time?id=1"], ["BS_SELFTEST_DELAY"], None, 0)
        c_scanner = scanner_cls(
            logger=logger, threshold=0.35, timeout=3.0, baseline_samples=2,
            mode="time", confirm=True, retries=0,
        )
        c_rep = c_scanner.run([f"http://127.0.0.1:{port}/clean?id=1"], ["BS_SELFTEST_DELAY"], None, 0)

        b_scanner = scanner_cls(
            logger=logger, threshold=0.35, timeout=3.0, baseline_samples=2,
            mode="boolean", confirm=True, retries=0, smart_normalize=True,
        )
        b_rep = b_scanner.run([f"http://127.0.0.1:{port}/bool?id=1"], ["BS_TRUE|||BS_FALSE"], None, 0)
        bc_scanner = scanner_cls(
            logger=logger, threshold=0.35, timeout=3.0, baseline_samples=2,
            mode="boolean", confirm=True, retries=0, smart_normalize=True,
        )
        bc_rep = bc_scanner.run([f"http://127.0.0.1:{port}/clean?id=1"], ["BS_TRUE|||BS_FALSE"], None, 0)

        checks = {
            "time_detects_and_confirms": t_rep.confirmed_vulnerabilities == 1,
            "time_clean_zero_fp": c_rep.vulnerabilities_found == 0,
            "boolean_smart_normalize_confirms": b_rep.confirmed_vulnerabilities == 1,
            "boolean_clean_zero_fp": bc_rep.vulnerabilities_found == 0,
        }
        passed = all(checks.values())
        return {"port": port, "checks": checks, "passed": passed, "ok": passed}
    finally:
        server.shutdown()
        server.server_close()


def escape_html_attr(value: str) -> str:
    return html.escape(str(value or ""), quote=True)
