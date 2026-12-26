"""
BlindStrike Modular Extension Package (blindstrike_pkg)
=====================================================
Pure-stdlib (Python 3.8+) modules providing 29 additive features for BlindStrike v8.0.0:
  - stats      : #1 Welch/Mann-Whitney, #2 Linearity, #3 Timing phases, #4 Content-type diff,
                 #5 SimHash/Jaccard fast similarity, #6 Three-way boolean control
  - resilience : #13 CircuitBreaker, #14 Retry-After, #15 BaselineDrift, #16 CSRFRefresh,
                 #17 Redirect trace, #18 Pool/HTTP2 hook, #25 SafetyBudget
  - importers  : #7 Raw HTTP (-r), #8 HAR, #9 OpenAPI/Swagger, #10 Nested JSON,
                 #11 Cookie/XML expansion, #12 Stdin (-l -)
  - reporters  : #19 JUnit XML, #20 Streaming JSONL, #21 Inline SVG charts,
                 #22 HTML diff viewer, #23 Slack/Discord/Teams webhook, #24 Regression diff
  - enterprise : #26 Hash-chained audit log, #27 Replay verifier, #28 Live TUI,
                 #29 PluginRegistry

Author: Pratik Khairnar (@pratik-khairnar-sec)
"""

from __future__ import annotations

import importlib.util
import os
from typing import Any, Callable, Dict, List

__all__ = [
    "PluginRegistry",
    "discovery",
    "report_models",
    "stats",
    "resilience",
    "importers",
    "reporters",
    "enterprise",
]


class PluginRegistry:
    """Feature #29: Dynamic plugin hook loader for custom normalizers and report exporters."""

    def __init__(self) -> None:
        self.normalizers: Dict[str, Callable[[str], str]] = {}
        self.exporters: Dict[str, Callable[[Any, str], Any]] = {}
        self.loaded_files: List[str] = []

    def register_normalizer(self, name: str, fn: Callable[[str], str]) -> None:
        if not callable(fn):
            raise TypeError(f"Normalizer '{name}' must be callable")
        self.normalizers[str(name)] = fn

    def register_exporter(self, name: str, fn: Callable[[Any, str], Any]) -> None:
        if not callable(fn):
            raise TypeError(f"Exporter '{name}' must be callable")
        self.exporters[str(name)] = fn

    def load_file(self, path: str) -> str:
        abs_p = os.path.abspath(path)
        if not os.path.isfile(abs_p):
            raise FileNotFoundError(f"Plugin file not found: {abs_p}")
        mod_name = f"blindstrike_user_plugin_{len(self.loaded_files)}"
        spec = importlib.util.spec_from_file_location(mod_name, abs_p)
        if spec is None or spec.loader is None:
            raise ImportError(f"Cannot load plugin spec: {abs_p}")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)  # type: ignore[union-attr]
        if hasattr(mod, "register") and callable(mod.register):
            mod.register(self)
        self.loaded_files.append(abs_p)
        return abs_p

    def apply_normalizers(self, body: str) -> str:
        out = body
        for fn in self.normalizers.values():
            out = fn(out)
        return out

    def run_exporters(self, report: Any, out_dir: str) -> List[str]:
        written: List[str] = []
        os.makedirs(out_dir, exist_ok=True)
        for name, fn in self.exporters.items():
            dest = os.path.join(out_dir, f"blindstrike_plugin_{name}")
            fn(report, dest)
            written.append(dest)
        return written
