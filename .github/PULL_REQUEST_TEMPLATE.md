## Summary

<!-- Describe what changed and why. Link any related issue. -->

## Type of Change

- [ ] Bug fix (`fix:`)
- [ ] Opt-in feature (`feat:`)
- [ ] Documentation (`docs:`)
- [ ] Tests / CI (`test:`, `ci:`)

## Checklist

- [ ] Preserves Python `3.8–3.14` compatibility (`from __future__ import annotations`, `typing.*` only)
- [ ] Zero new required runtime dependencies (core remains `requests` + `urllib3`)
- [ ] New Unicode console output wrapped with `_ui_safe()` (Windows `cp1252` safe)
- [ ] Notification/webhook paths exclude cookies, tokens, and custom headers
- [ ] Tests bind `127.0.0.1:0` only (no external targets, no port `8080`)
- [ ] Ran `python -W error::SyntaxWarning -m py_compile blindstrike.py blindstrike_ext.py setup.py blindstrike_pkg/*.py tests/*.py`
- [ ] Ran `python -m unittest discover -s tests -v`
- [ ] Updated `docs/CLI_REFERENCE.md` and `CHANGELOG.md` if CLI flags changed
