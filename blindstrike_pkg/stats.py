"""
blindstrike_pkg.stats — Statistical Rigor & Content-Aware Diffing (Features #1-#6)
Pure Python 3.8+ stdlib; zero scipy/numpy dependencies.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import math
import re
import socket
import ssl
import time
import urllib.parse
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

# --------------------------------------------------------------------------- #
# #1. Non-Parametric Mann-Whitney U & Welch's t-test (normal approx p-value)
# --------------------------------------------------------------------------- #
def _normal_sf(z: float) -> float:
    """One-sided upper-tail survival function P(Z >= z) using math.erfc."""
    return 0.5 * math.erfc(z / math.sqrt(2.0))


def welch_t_test(baseline: Sequence[float], probe: Sequence[float]) -> Dict[str, Any]:
    """One-sided Welch's t-test checking whether probe latencies exceed baseline."""
    b = [float(x) for x in baseline]
    p = [float(x) for x in probe]
    if len(b) < 2 or len(p) < 2:
        # Degenerate small sample fallback: report effect size only
        diff = (sum(p) / len(p) if p else 0.0) - (sum(b) / len(b) if b else 0.0)
        return {"t_stat": None, "p_value": None, "significant": False, "mean_diff": round(diff, 4)}
    mb = sum(b) / len(b)
    mp = sum(p) / len(p)
    vb = sum((x - mb) ** 2 for x in b) / (len(b) - 1)
    vp = sum((x - mp) ** 2 for x in p) / (len(p) - 1)
    se = math.sqrt((vb / len(b)) + (vp / len(p)))
    if se == 0.0:
        t_stat = float("inf") if mp > mb else 0.0
        p_val = 0.0 if mp > mb else 1.0
    else:
        t_stat = (mp - mb) / se
        p_val = _normal_sf(t_stat) if t_stat > 0 else 1.0
    return {
        "t_stat": round(t_stat, 4) if math.isfinite(t_stat) else 999.0,
        "p_value": round(p_val, 6),
        "significant": p_val < 0.05 and (mp > mb),
        "mean_diff": round(mp - mb, 4),
    }


def mann_whitney_u(baseline: Sequence[float], probe: Sequence[float]) -> Dict[str, Any]:
    """One-sided Mann-Whitney U test (tie-corrected normal approximation): probe > baseline."""
    b = [float(x) for x in baseline]
    p = [float(x) for x in probe]
    n1, n2 = len(p), len(b)
    if n1 == 0 or n2 == 0:
        return {"u_stat": 0.0, "z_score": 0.0, "p_value": 1.0, "significant": False}
    combined = [(val, 1) for val in p] + [(val, 0) for val in b]
    combined.sort(key=lambda x: x[0])
    # Assign average ranks for ties
    ranks = [0.0] * len(combined)
    tie_sum = 0.0
    i = 0
    n = len(combined)
    while i < n:
        j = i + 1
        while j < n and combined[j][0] == combined[i][0]:
            j += 1
        avg_rank = (i + 1 + j) / 2.0
        for k in range(i, j):
            ranks[k] = avg_rank
        t = j - i
        if t > 1:
            tie_sum += (t ** 3 - t)
        i = j
    r1 = sum(ranks[idx] for idx, (_, grp) in enumerate(combined) if grp == 1)
    u1 = r1 - (n1 * (n1 + 1)) / 2.0
    mu = (n1 * n2) / 2.0
    denom_corr = 1.0 - (tie_sum / (n * (n ** 2 - 1))) if n > 1 else 1.0
    sigma = math.sqrt(max(0.0, (n1 * n2 * (n + 1) / 12.0) * denom_corr))
    if sigma == 0.0:
        z = 0.0
        p_val = 1.0
    else:
        # Continuity correction toward mu
        z = (u1 - mu - 0.5) / sigma
        p_val = _normal_sf(z) if z > 0 else 1.0
    return {
        "u_stat": round(u1, 3),
        "z_score": round(z, 4),
        "p_value": round(p_val, 6),
        "significant": p_val < 0.05 and u1 > mu,
    }


# --------------------------------------------------------------------------- #
# #2. Proportionality / Linearity Check (curbs isolated network spikes)
# --------------------------------------------------------------------------- #
def verify_delay_linearity(
    baseline_sec: float,
    delay_t1_sec: float,
    delay_t2_sec: float,
    expected_ratio: float = 2.0,
    tolerance: float = 0.45,
) -> Dict[str, Any]:
    """Compare two measured delay deltas (e.g. control step T vs 2T) against expected ratio.

    Used strictly as a false-positive filter: genuine linear delay scales proportionally
    with the configured step ratio, whereas transient network spikes rarely do.
    """
    d1 = max(0.0, float(delay_t1_sec) - float(baseline_sec))
    d2 = max(0.0, float(delay_t2_sec) - float(baseline_sec))
    if d1 < 0.05:
        return {"linear": False, "ratio": 0.0, "delta_1": round(d1, 3), "delta_2": round(d2, 3)}
    ratio = d2 / d1
    low = expected_ratio * (1.0 - tolerance)
    high = expected_ratio * (1.0 + tolerance)
    return {
        "linear": low <= ratio <= high,
        "ratio": round(ratio, 3),
        "expected_ratio": expected_ratio,
        "delta_1": round(d1, 3),
        "delta_2": round(d2, 3),
    }


# --------------------------------------------------------------------------- #
# #3. Timing Phase Breakdown (DNS / TCP / TLS / TTFB / Total)
# --------------------------------------------------------------------------- #
def measure_timing_phases(url: str, timeout: float = 5.0) -> Dict[str, Optional[float]]:
    """Measure DNS, TCP connect, and TLS handshake latency (ms) separately from app TTFB."""
    parsed = urllib.parse.urlsplit(url)
    host = parsed.hostname
    if not host:
        return {"dns_ms": None, "tcp_ms": None, "tls_ms": None, "error": "invalid host"}
    is_tls = parsed.scheme.lower() == "https"
    port = parsed.port or (443 if is_tls else 80)

    t0 = time.perf_counter()
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        return {"dns_ms": None, "tcp_ms": None, "tls_ms": None, "error": str(exc)}
    dns_ms = (time.perf_counter() - t0) * 1000.0
    addr = infos[0][4]
    fam = infos[0][0]

    sock = socket.socket(fam, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    t1 = time.perf_counter()
    try:
        sock.connect(addr)
        tcp_ms = (time.perf_counter() - t1) * 1000.0
        tls_ms: Optional[float] = None
        if is_tls:
            ctx = ssl.create_default_context()
            t2 = time.perf_counter()
            with ctx.wrap_socket(sock, server_hostname=host):
                tls_ms = (time.perf_counter() - t2) * 1000.0
        else:
            sock.close()
        return {
            "dns_ms": round(dns_ms, 2),
            "tcp_ms": round(tcp_ms, 2),
            "tls_ms": round(tls_ms, 2) if tls_ms is not None else 0.0,
        }
    except OSError as exc:
        try:
            sock.close()
        except OSError:
            pass
        return {"dns_ms": round(dns_ms, 2), "tcp_ms": None, "tls_ms": None, "error": str(exc)}


def estimate_server_ttfb(total_elapsed_s: float, phases: Dict[str, Optional[float]]) -> float:
    """Subtract cached connection handshake overhead from total elapsed time (seconds)."""
    overhead_ms = float(phases.get("dns_ms") or 0.0) + float(phases.get("tcp_ms") or 0.0) + float(phases.get("tls_ms") or 0.0)
    return round(max(0.0, float(total_elapsed_s) - (overhead_ms / 1000.0)), 4)


# --------------------------------------------------------------------------- #
# #4. Content-Type-Aware Normalization (JSON / XML / HTML)
# --------------------------------------------------------------------------- #
DEFAULT_VOLATILE_JSON_KEYS: Set[str] = {
    "timestamp", "ts", "created_at", "updated_at", "request_id", "trace_id",
    "correlation_id", "nonce", "csrf", "csrf_token", "xsrf_token", "server_time",
    "date", "etag", "duration_ms", "elapsed_ms",
}
_HTML_TAG_RE = re.compile(r"<[^>]+>")
_HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
_WS_RE = re.compile(r"\s+")
_DIGIT_RE = re.compile(r"\d+")


def _strip_volatile_json(obj: Any, volatile_keys: Set[str]) -> Any:
    if isinstance(obj, dict):
        return {
            k: ("<VOLATILE>" if k.lower() in volatile_keys else _strip_volatile_json(v, volatile_keys))
            for k, v in sorted(obj.items(), key=lambda kv: kv[0])
        }
    if isinstance(obj, list):
        return [_strip_volatile_json(item, volatile_keys) for item in obj]
    return obj


def _canonical_xml(elem: ET.Element) -> str:
    attrs = " ".join(f"{k}=<V>" if k.lower() in ("id", "timestamp", "nonce") else f"{k}={v}" for k, v in sorted(elem.attrib.items()))
    txt = _DIGIT_RE.sub("#", (elem.text or "").strip())
    children = "".join(_canonical_xml(c) for c in elem)
    return f"<{elem.tag} {attrs}>{txt}{children}</{elem.tag}>"


def normalize_by_content_type(body: str, content_type: str = "", volatile_keys: Optional[Set[str]] = None) -> str:
    """Normalize JSON, XML, or HTML bodies according to MIME Content-Type."""
    if not body:
        return ""
    ct = (content_type or "").lower()
    vk = volatile_keys if volatile_keys is not None else DEFAULT_VOLATILE_JSON_KEYS

    if "json" in ct or (not ct and body.lstrip().startswith(("{", "["))):
        try:
            parsed = json.loads(body)
            cleaned = _strip_volatile_json(parsed, vk)
            return json.dumps(cleaned, sort_keys=True, separators=(",", ":"))
        except ValueError:
            pass

    if "xml" in ct or (not ct and body.lstrip().startswith("<?xml")):
        try:
            root = ET.fromstring(body)
            return _canonical_xml(root)
        except ET.ParseError:
            pass

    # HTML / generic fallback: strip comments, collapse digits & whitespace
    text = _HTML_COMMENT_RE.sub(" ", body)
    text = _DIGIT_RE.sub("#", text)
    return _WS_RE.sub(" ", text).strip()


# --------------------------------------------------------------------------- #
# #5. Fast O(n) Shingle Jaccard & 64-bit SimHash (for large >50 KB bodies)
# --------------------------------------------------------------------------- #
_TOKEN_RE = re.compile(r"[A-Za-z0-9_<>#]+")


def _shingles(text: str, k: int = 3) -> Set[str]:
    toks = _TOKEN_RE.findall(text.lower())
    if len(toks) < k:
        return set(toks)
    return {" ".join(toks[i:i + k]) for i in range(len(toks) - k + 1)}


def jaccard_similarity(a: str, b: str, k: int = 3) -> float:
    """O(n) word-shingle Jaccard similarity in [0.0, 1.0]."""
    sa, sb = _shingles(a, k=k), _shingles(b, k=k)
    if not sa and not sb:
        return 1.0
    if not sa or not sb:
        return 0.0
    return round(len(sa & sb) / len(sa | sb), 4)


def simhash64(text: str) -> int:
    """Compute a deterministic 64-bit SimHash fingerprint."""
    weights = [0] * 64
    for sh in _shingles(text, k=3):
        h = int.from_bytes(hashlib.blake2b(sh.encode("utf-8"), digest_size=8).digest(), "big")
        for bit in range(64):
            weights[bit] += 1 if (h >> bit) & 1 else -1
    out = 0
    for bit, w in enumerate(weights):
        if w >= 0:
            out |= (1 << bit)
    return out


def simhash_similarity(a: str, b: str) -> float:
    ha, hb = simhash64(a), simhash64(b)
    diff_bits = bin(ha ^ hb).count("1")
    return round(1.0 - (diff_bits / 64.0), 4)


def fast_similarity(a: str, b: str, large_threshold_bytes: int = 50_000) -> float:
    """Use exact SequenceMatcher on small bodies, O(n) Jaccard+SimHash blend on >50 KB bodies."""
    if a is None or b is None:
        return 0.0
    if max(len(a), len(b)) > large_threshold_bytes:
        return round((jaccard_similarity(a, b) + simhash_similarity(a, b)) / 2.0, 4)
    return round(difflib.SequenceMatcher(None, a, b).ratio(), 4)


# --------------------------------------------------------------------------- #
# #6. Three-Way Differential Boolean Evaluator (baseline / TRUE / FALSE / ERR)
# --------------------------------------------------------------------------- #
def evaluate_three_way_boolean(
    baseline_bodies: Sequence[str],
    true_body: str,
    false_body: str,
    error_control_body: Optional[str] = None,
    true_status: int = 200,
    false_status: int = 200,
    baseline_status: int = 200,
    error_status: Optional[int] = None,
    content_type: str = "",
) -> Dict[str, Any]:
    """Separate genuine boolean divergence from soft-200 error pages using an optional 3rd control."""
    norm_base = [normalize_by_content_type(b, content_type) for b in baseline_bodies]
    norm_t = normalize_by_content_type(true_body, content_type)
    norm_f = normalize_by_content_type(false_body, content_type)
    if len(norm_base) >= 2:
        noise_floor = min(fast_similarity(norm_base[i], norm_base[j]) for i in range(len(norm_base)) for j in range(i + 1, len(norm_base)))
    else:
        noise_floor = 1.0
    true_sim = max(fast_similarity(norm_t, nb) for nb in norm_base) if norm_base else 0.0
    false_sim = max(fast_similarity(norm_f, nb) for nb in norm_base) if norm_base else 0.0
    matches_error_page = False
    if error_control_body is not None:
        norm_e = normalize_by_content_type(error_control_body, content_type)
        err_sim_f = fast_similarity(norm_f, norm_e)
        if err_sim_f >= 0.90 and (error_status is None or false_status == error_status):
            matches_error_page = True
    true_normal = true_sim >= max(noise_floor - 0.03, 0.80)
    false_diff = false_sim <= max(noise_floor - 0.10, 0.0)
    status_diff = (true_status != false_status) and (true_status == baseline_status)
    signal = bool(true_normal and (false_diff or status_diff) and not matches_error_page)
    return {
        "signal": signal,
        "true_similarity": round(true_sim, 3),
        "false_similarity": round(false_sim, 3),
        "noise_floor": round(noise_floor, 3),
        "matches_error_page": matches_error_page,
        "status_diverged": bool(status_diff),
    }
