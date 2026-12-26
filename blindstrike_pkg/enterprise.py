"""
blindstrike_pkg.enterprise — Audit Chain, Replay Verifier & Live TUI (Features #26-#28)
Pure Python 3.8+ stdlib.
"""

from __future__ import annotations

import collections
import hashlib
import json
import os
import sys
import threading
import time
from datetime import datetime, timezone
from typing import Any, Deque, Dict, List, Optional, Tuple

import blindstrike_ext as ext


# --------------------------------------------------------------------------- #
# #26. Tamper-Evident Hash-Chained JSONL Audit Log
# --------------------------------------------------------------------------- #
GENESIS_HASH = "0" * 64


class AuditLogger:
    """Append-only SHA-256 hash-chained JSONL audit log for authorized assessment records."""

    def __init__(self, path: str) -> None:
        self.path = path
        self._lock = threading.Lock()
        self._seq = 0
        self._prev_hash = GENESIS_HASH
        parent = os.path.dirname(os.path.abspath(path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        if os.path.isfile(path) and os.path.getsize(path) > 0:
            self._resume_chain()

    def _resume_chain(self) -> None:
        with open(self.path, "r", encoding="utf-8") as fh:
            last = ""
            for line in fh:
                if line.strip():
                    last = line
            if last:
                rec = json.loads(last)
                self._seq = int(rec.get("seq", 0))
                self._prev_hash = str(rec.get("entry_hash", GENESIS_HASH))

    @staticmethod
    def _compute_hash(payload: Dict[str, Any]) -> str:
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()

    def log_event(
        self, event: str, method: str, url: str,
        status_code: Optional[int] = None, elapsed_s: Optional[float] = None,
        note: str = "",
    ) -> Dict[str, Any]:
        with self._lock:
            self._seq += 1
            body: Dict[str, Any] = {
                "seq": self._seq,
                "ts_utc": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                "prev_hash": self._prev_hash,
                "event": event,
                "method": method.upper(),
                "url": ext.redact_sensitive_text(url),
                "status_code": status_code,
                "elapsed_s": elapsed_s,
                "note": ext.redact_sensitive_text(note),
            }
            entry_hash = self._compute_hash(body)
            body["entry_hash"] = entry_hash
            self._prev_hash = entry_hash
            with open(self.path, "a", encoding="utf-8", newline="\n") as fh:
                fh.write(json.dumps(body, separators=(",", ":")) + "\n")
            return body


def verify_audit_log(path: str) -> Dict[str, Any]:
    """Verify full SHA-256 chain integrity of an AuditLogger JSONL file."""
    prev = GENESIS_HASH
    count = 0
    with open(path, "r", encoding="utf-8") as fh:
        for line_no, raw in enumerate(fh, 1):
            if not raw.strip():
                continue
            rec = json.loads(raw)
            claimed_hash = rec.pop("entry_hash", "")
            if rec.get("prev_hash") != prev:
                return {"valid": False, "entries": count, "failed_line": line_no, "reason": "prev_hash mismatch"}
            expected = AuditLogger._compute_hash(rec)
            if claimed_hash != expected:
                return {"valid": False, "entries": count, "failed_line": line_no, "reason": "entry_hash tampered"}
            prev = claimed_hash
            count += 1
    return {"valid": True, "entries": count, "failed_line": None, "reason": "ok"}


# --------------------------------------------------------------------------- #
# #27. Saved Finding Replay Verifier (--verify-report prev.json)
# --------------------------------------------------------------------------- #
def verify_saved_report(prev_json_path: str, scanner: Any, cookie: Optional[str] = None) -> Dict[str, Any]:
    """Re-verify confirmed findings from an earlier JSON report against live targets."""
    with open(prev_json_path, "r", encoding="utf-8") as fh:
        prev = json.load(fh)
    confirmed_items = [r for r in (prev.get("results") or []) if r.get("vulnerable") and r.get("confirmed")]
    outcomes: List[Dict[str, Any]] = []
    still_vuln = 0
    fixed = 0
    inconclusive = 0

    for item in confirmed_items:
        url = str(item.get("url") or "")
        payload = str(item.get("payload") or "")
        mode = str(item.get("mode") or "time")
        old_mode = scanner.mode
        scanner.mode = mode
        try:
            if mode == "boolean" and "|||" in payload:
                tp, _, fp = payload.partition("|||")
                res = scanner.perform_boolean_request(url, tp.strip(), fp.strip(), cookie)
            else:
                res = scanner.perform_request(url, payload, cookie)
        finally:
            scanner.mode = old_mode
        if res.error and not res.vulnerable:
            status = "INCONCLUSIVE"
            inconclusive += 1
        elif res.confirmed:
            status = "STILL_VULNERABLE"
            still_vuln += 1
        else:
            status = "FIXED"
            fixed += 1
        outcomes.append({
            "url": url, "mode": mode, "payload": payload, "status": status,
            "response_time": res.response_time, "baseline_time": res.baseline_time,
        })

    return {
        "source_report": prev_json_path,
        "checked": len(confirmed_items),
        "still_vulnerable": still_vuln,
        "fixed": fixed,
        "inconclusive": inconclusive,
        "outcomes": outcomes,
    }


# --------------------------------------------------------------------------- #
# #28. Live Pure-Stdlib ANSI Terminal Dashboard (sparkline + RPS + hit log)
# --------------------------------------------------------------------------- #
_SPARK_BLOCKS = "▁▂▃▄▅▆▇█"


def render_sparkline(values: List[float], width: int = 24) -> str:
    if not values:
        return "·" * min(8, width)
    tail = values[-width:]
    hi = max(tail) or 1.0
    return "".join(_SPARK_BLOCKS[min(7, int((v / hi) * 7))] for v in tail)


class LiveTUI:
    """Thread-safe ANSI live status dashboard (zero curses/blessed dependencies)."""

    def __init__(self, total: int, enabled: bool = True, stream: Any = None) -> None:
        self.total = max(0, int(total))
        self.enabled = bool(enabled)
        self.stream = stream if stream is not None else sys.stderr
        self._lock = threading.Lock()
        self._start = time.monotonic()
        self._done = 0
        self._flagged = 0
        self._confirmed = 0
        self._active_url = ""
        self._latencies: Deque[float] = collections.deque(maxlen=30)
        self._hits: Deque[str] = collections.deque(maxlen=4)

    def render_frame(self) -> str:
        with self._lock:
            elapsed = max(0.001, time.monotonic() - self._start)
            rps = self._done / elapsed
            pct = (self._done / self.total * 100.0) if self.total else 0.0
            spark = render_sparkline(list(self._latencies), width=20)
            lines = [
                "  ╭── BlindStrike Live TUI ────────────────────────────────────────────────────╮",
                f"  │  Progress : {self._done}/{self.total} ({pct:5.1f}%)  RPS: {rps:5.2f}  Elapsed: {elapsed:6.1f}s".ljust(79) + "│",
                f"  │  Findings : flagged={self._flagged}  confirmed={self._confirmed}  Latency: {spark}".ljust(79) + "│",
                f"  │  Active   : {self._active_url[:62]}".ljust(79) + "│",
                "  ╰────────────────────────────────────────────────────────────────────────────╯",
            ]
            for h in self._hits:
                lines.append(f"    {h[:76]}")
            return "\n".join(lines) + "\n"

    def record(self, url: str, elapsed_s: Optional[float], flagged: bool, confirmed: bool) -> None:
        with self._lock:
            self._done += 1
            self._active_url = url
            if elapsed_s is not None:
                self._latencies.append(float(elapsed_s))
            if flagged:
                self._flagged += 1
            if confirmed:
                self._confirmed += 1
                self._hits.append(f"[CONFIRMED] {url[:60]}")
        if self.enabled:
            frame = self.render_frame()
            try:
                self.stream.write("\033[H\033[J" + frame)
                self.stream.flush()
            except OSError:
                pass
