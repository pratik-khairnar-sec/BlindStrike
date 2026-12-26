# Contributing to BlindStrike

Thanks for helping improve **BlindStrike**! Keep changes surgical, strictly backward-compatible, and well-tested.

## Architecture Overview

- `blindstrike.py` — Main CLI, `BlindSQLi` engine, `ScanResult`/`ScanReport`, rounded TUI wizard, Telegram integration.
- `blindstrike_ext.py` — v7.1.0 zero-dependency core extensions (`ScopeGuard`, adaptive baseline, `RateLimiter`, param expansion, atomic checkpoint/resume, smart boolean normalization, SARIF/MD exporters, profiles, `--doctor`, loopback `--self-test`).
- `blindstrike_pkg/` — v8.0.0 modular package (`stats`, `importers`, `resilience`, `reporters`, `enterprise`, `PluginRegistry`).
- `tests/` — Offline unit & loopback E2E suites (`test_blindstrike.py`, `test_blindstrike_ext.py`, `test_v8_features.py`).

## Compatibility Rules

1. **Python 3.8–3.14:** Always include `from __future__ import annotations` and use `typing.Dict`, `List`, `Optional`, `Tuple`, `Set` (no runtime `X | Y` unions).
2. **Zero New Required Dependencies:** Keep core features on pure stdlib + `requests`/`urllib3`. Optional libraries (`httpx`, `PyYAML`) must degrade gracefully.
3. **Cross-Platform Output:** Wrap Unicode box-drawing output through `_ui_safe()` so Windows `cp1252` consoles never throw `UnicodeEncodeError`.
4. **Zero Sensitive Leaks:** Never pass cookies or `Authorization` headers into notification/webhook helpers.
5. **No Reserved Ports:** Tests and self-tests must bind `127.0.0.1:0` (ephemeral port) — never hardcode port `8080`.
6. **Non-Destructive Defaults:** New detection/pacing flags must be opt-in so existing CLI invocations retain identical behavior.

## Local Verification Checklist

Before opening a pull request:

```bash
# 1. Strict compile check (zero SyntaxWarnings)
python -W error::SyntaxWarning -m py_compile blindstrike.py blindstrike_ext.py setup.py blindstrike_pkg/*.py tests/*.py

# 2. Full unit & regression test suite (77 tests)
python -m unittest discover -s tests -v

# 3. Runtime diagnostics & loopback self-test
python blindstrike.py --doctor --json
python blindstrike.py --self-test --json
```

## Pull Request Scope

- Add targeted regression tests in `tests/` for every bug fix or new feature.
- Update `docs/CLI_REFERENCE.md` and `CHANGELOG.md` when adding or changing CLI flags.
- Keep commits focused and descriptive (`feat:`, `fix:`, `docs:`, `test:`, `ci:`).
