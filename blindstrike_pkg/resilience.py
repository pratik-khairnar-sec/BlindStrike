"""
blindstrike_pkg.resilience — Stability, Session & Safety Budgets (Features #13-#18, #25)
Pure Python 3.8+ stdlib + requests/urllib3 (optional httpx HTTP/2 fallback).
"""

from __future__ import annotations

import collections
import email.utils
import re
import threading
import time
import urllib.parse
from datetime import datetime, timezone
from typing import Any, Deque, Dict, List, Optional, Tuple


# --------------------------------------------------------------------------- #
# #13. Per-Host Circuit Breaker
# --------------------------------------------------------------------------- #
class CircuitBreaker:
    """Trips a host after N consecutive transient failures (429/503/errors) and cools down."""

    def __init__(self, failure_threshold: int = 5, cooldown_seconds: float = 30.0) -> None:
        self.failure_threshold = max(1, int(failure_threshold))
        self.cooldown_seconds = max(0.1, float(cooldown_seconds))
        self._lock = threading.Lock()
        self._failures: Dict[str, int] = {}
        self._open_until: Dict[str, float] = {}
        self.tripped_count: Dict[str, int] = {}

    @staticmethod
    def _host(url_or_host: str) -> str:
        s = str(url_or_host or "").strip().lower()
        if "://" in s:
            return urllib.parse.urlsplit(s).hostname or s
        return s

    def allow(self, url_or_host: str) -> bool:
        h = self._host(url_or_host)
        with self._lock:
            until = self._open_until.get(h, 0.0)
            if until <= 0.0:
                return True
            if time.monotonic() >= until:
                # Half-open: let one probe through
                self._open_until.pop(h, None)
                return True
            return False

    def record_success(self, url_or_host: str) -> None:
        h = self._host(url_or_host)
        with self._lock:
            self._failures[h] = 0
            self._open_until.pop(h, None)

    def record_failure(self, url_or_host: str, status_code: Optional[int] = None) -> bool:
        """Returns True if this failure tripped the circuit open."""
        if status_code is not None and status_code not in (429, 500, 502, 503, 504):
            return False
        h = self._host(url_or_host)
        with self._lock:
            cnt = self._failures.get(h, 0) + 1
            self._failures[h] = cnt
            if cnt >= self.failure_threshold:
                self._open_until[h] = time.monotonic() + self.cooldown_seconds
                self.tripped_count[h] = self.tripped_count.get(h, 0) + 1
                self._failures[h] = 0
                return True
            return False


# --------------------------------------------------------------------------- #
# #14. Retry-After Header Parser (delta-seconds & RFC-7231 HTTP-date)
# --------------------------------------------------------------------------- #
def parse_retry_after(header_value: Optional[str], max_wait: float = 60.0) -> float:
    """Parse HTTP Retry-After header into bounded sleep seconds."""
    if not header_value:
        return 0.0
    raw = str(header_value).strip()
    try:
        secs = float(raw)
        return max(0.0, min(secs, float(max_wait)))
    except ValueError:
        pass
    try:
        dt = email.utils.parsedate_to_datetime(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        delta = (dt - datetime.now(timezone.utc)).total_seconds()
        return max(0.0, min(delta, float(max_wait)))
    except (TypeError, ValueError, OverflowError):
        return 0.0


# --------------------------------------------------------------------------- #
# #15. Dynamic Baseline Drift Re-Calibration Detector
# --------------------------------------------------------------------------- #
class BaselineDriftTracker:
    """Tracks recent non-flagged latencies/statuses to detect server load or status drift."""

    def __init__(self, window_size: int = 8, drift_ratio: float = 2.0, min_abs_shift: float = 0.5) -> None:
        self.window_size = max(3, int(window_size))
        self.drift_ratio = max(1.2, float(drift_ratio))
        self.min_abs_shift = max(0.05, float(min_abs_shift))
        self._windows: Dict[str, Deque[Tuple[float, Optional[int]]]] = {}
        self._lock = threading.Lock()

    def observe_and_should_rebaseline(
        self, key: str, current_baseline: float, baseline_status: Optional[int],
        elapsed: float, status_code: Optional[int],
    ) -> bool:
        with self._lock:
            win = self._windows.setdefault(key, collections.deque(maxlen=self.window_size))
            win.append((float(elapsed), status_code))
            if len(win) < self.window_size:
                return False
            avg_lat = sum(x[0] for x in win) / len(win)
            lat_drifted = (avg_lat - current_baseline) >= self.min_abs_shift and (
                current_baseline <= 0.01 or (avg_lat / current_baseline) >= self.drift_ratio
            )
            status_mismatch_count = sum(1 for _, st in win if baseline_status is not None and st != baseline_status)
            status_drifted = status_mismatch_count >= (self.window_size // 2 + 1)
            if lat_drifted or status_drifted:
                win.clear()
                return True
            return False


# --------------------------------------------------------------------------- #
# #16. Automated CSRF Token Extractor / Refresher
# --------------------------------------------------------------------------- #
_CSRF_INPUT_PATTERNS = [
    re.compile(r'(?i)<input[^>]+name=["\'](_?csrf(?:_?token)?|xsrf(?:_?token)?|_token|authenticity_token)["\'][^>]*value=["\']([^"\']+)["\']'),
    re.compile(r'(?i)<input[^>]+value=["\']([^"\']+)["\'][^>]*name=["\'](_?csrf(?:_?token)?|xsrf(?:_?token)?|_token|authenticity_token)["\']'),
    re.compile(r'(?i)<meta[^>]+name=["\'](csrf-token|xsrf-token)["\'][^>]*content=["\']([^"\']+)["\']'),
]


class CSRFTokenRefresher:
    """Extracts fresh CSRF tokens from HTML/headers for stateful authorized sessions."""

    def __init__(self, header_name: str = "X-CSRF-Token", custom_regex: Optional[str] = None) -> None:
        self.header_name = header_name
        self.custom_re = re.compile(custom_regex) if custom_regex else None
        self.current_token: Optional[str] = None
        self._lock = threading.Lock()

    def update_from_response(self, body: Optional[str], headers: Optional[Dict[str, str]] = None) -> Optional[str]:
        found: Optional[str] = None
        if headers:
            for k, v in headers.items():
                if k.lower() in ("x-csrf-token", "x-xsrf-token") and v:
                    found = str(v).strip()
                    break
        if not found and body:
            if self.custom_re:
                m = self.custom_re.search(body)
                if m:
                    found = m.group(1) if m.groups() else m.group(0)
            else:
                for idx, pat in enumerate(_CSRF_INPUT_PATTERNS):
                    m = pat.search(body)
                    if m:
                        found = m.group(1) if idx == 1 else m.group(2)
                        break
        if found:
            with self._lock:
                self.current_token = found
        return found

    def inject_header(self, headers: Dict[str, str]) -> Dict[str, str]:
        with self._lock:
            if self.current_token:
                out = dict(headers)
                out[self.header_name] = self.current_token
                return out
        return headers


# --------------------------------------------------------------------------- #
# #17. Redirect Policy & Chain Timing Tracer
# --------------------------------------------------------------------------- #
def fetch_with_redirect_trace(
    session: Any,
    method: str,
    url: str,
    headers: Optional[Dict[str, str]] = None,
    timeout: float = 10.0,
    max_redirects: int = 5,
) -> Dict[str, Any]:
    """Perform a request tracing every redirect hop's status, location, and elapsed ms."""
    hops: List[Dict[str, Any]] = []
    cur_url = url
    visited = set()
    for hop_idx in range(max(0, max_redirects) + 1):
        t0 = time.perf_counter()
        resp = session.request(method, cur_url, headers=headers, timeout=timeout, allow_redirects=False)
        hop_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        loc = resp.headers.get("Location") or resp.headers.get("location")
        hops.append({"hop": hop_idx, "url": cur_url, "status": resp.status_code, "location": loc, "elapsed_ms": hop_ms})
        if resp.status_code in (301, 302, 303, 307, 308) and loc:
            nxt = urllib.parse.urljoin(cur_url, loc)
            if nxt in visited:
                return {"final_status": resp.status_code, "hops": hops, "loop_detected": True, "body": ""}
            visited.add(cur_url)
            cur_url = nxt
            continue
        return {"final_status": resp.status_code, "hops": hops, "loop_detected": False, "body": resp.text}
    return {"final_status": hops[-1]["status"] if hops else None, "hops": hops, "loop_detected": False, "max_exceeded": True, "body": ""}


# --------------------------------------------------------------------------- #
# #18. Connection Pool Tuning & Optional HTTP/2 Backend
# --------------------------------------------------------------------------- #
def configure_session_pool(session: Any, pool_size: int = 16, adapter_cls: Any = None) -> int:
    """Tune requests.Session connection pool size safely for concurrent scans."""
    size = max(1, min(int(pool_size), 128))
    if adapter_cls is None:
        from requests.adapters import HTTPAdapter
        adapter_cls = HTTPAdapter
    for scheme in ("http://", "https://"):
        existing = session.adapters.get(scheme)
        max_retries = getattr(existing, "max_retries", 0)
        session.mount(scheme, adapter_cls(pool_connections=size, pool_maxsize=size, max_retries=max_retries))
    return size


def create_optional_httpx_client(http2: bool = True, timeout: float = 15.0, verify: bool = True) -> Optional[Any]:
    """Return an httpx.Client(http2=True) when httpx is installed, else None (graceful fallback)."""
    try:
        import httpx  # type: ignore
        return httpx.Client(http2=http2, timeout=timeout, verify=verify)
    except Exception:
        return None


# --------------------------------------------------------------------------- #
# #25. Global Safety Budgets (--max-requests / --max-duration / --max-errors)
# --------------------------------------------------------------------------- #
class SafetyBudget:
    """Hard global stop caps ensuring scans never exceed authorized limits."""

    def __init__(self, max_requests: int = 0, max_duration: float = 0.0, max_errors: int = 0) -> None:
        self.max_requests = max(0, int(max_requests or 0))
        self.max_duration = max(0.0, float(max_duration or 0.0))
        self.max_errors = max(0, int(max_errors or 0))
        self._start = time.monotonic()
        self._lock = threading.Lock()
        self.requests_used = 0
        self.errors_seen = 0
        self.exceeded_reason: Optional[str] = None

    def check_and_consume(self) -> Tuple[bool, Optional[str]]:
        with self._lock:
            if self.exceeded_reason:
                return False, self.exceeded_reason
            if self.max_duration > 0 and (time.monotonic() - self._start) >= self.max_duration:
                self.exceeded_reason = f"max-duration ({self.max_duration}s) reached"
                return False, self.exceeded_reason
            if self.max_requests > 0 and self.requests_used >= self.max_requests:
                self.exceeded_reason = f"max-requests ({self.max_requests}) reached"
                return False, self.exceeded_reason
            self.requests_used += 1
            return True, None

    def record_error(self) -> Tuple[bool, Optional[str]]:
        with self._lock:
            self.errors_seen += 1
            if self.max_errors > 0 and self.errors_seen >= self.max_errors:
                self.exceeded_reason = f"max-errors ({self.max_errors}) reached"
                return True, self.exceeded_reason
            return False, None

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "requests_used": self.requests_used,
                "errors_seen": self.errors_seen,
                "elapsed_s": round(time.monotonic() - self._start, 2),
                "exceeded_reason": self.exceeded_reason,
            }
