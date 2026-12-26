# Changelog

## v8.0.0

Major modular milestone adding **29 new zero-dependency features** organized in [`blindstrike_pkg/`](blindstrike_pkg/) (`stats`, `importers`, `resilience`, `reporters`, `enterprise`, `PluginRegistry`), preserving 100% of v7.0.0 and v7.1.0 flags, payloads, and behavior.

### Added
- **Statistical accuracy (`blindstrike_pkg/stats.py`, #1–#6)**: Welch's t-test & Mann-Whitney U (`p_value`), delay proportionality/linearity verifier, DNS/TCP/TLS timing phase breakdown (`--timing-phases`), MIME-aware JSON/XML/HTML normalization (`--content-aware`), O(n) SimHash/Jaccard fallback (>50 KB), and three-way boolean soft-error separation (`--three-way`).
- **Importers & expanders (`blindstrike_pkg/importers.py`, #7–#12)**: Raw HTTP request import (`-r`), HAR capture import (`--from-har`), OpenAPI/Swagger 3.x/2.0 import (`--from-openapi`), nested JSON/array expander (`--nested-json`), protected-aware cookie & XML/SOAP leaf expanders (`--expand-cookies`, `--expand-xml`), and stdin piping (`-l -`).
- **Resilience & safety budgets (`blindstrike_pkg/resilience.py`, #13–#18, #25)**: Per-host `CircuitBreaker` (`--circuit-breaker`), `Retry-After` honoring (`--retry-after`), dynamic baseline drift detector (`--drift-rebaseline`), CSRF token refresher (`--csrf-refresh`), redirect chain/loop tracer (`--trace-redirects`), connection pool tuning (`--pool-size`) + optional `httpx` HTTP/2 probe (`--http2`), and global hard safety budgets (`--max-requests`, `--max-duration`, `--max-errors`).
- **Reporting & alerts (`blindstrike_pkg/reporters.py`, #19–#24)**: JUnit XML (`--junit-report`), streaming JSONL (`--jsonl-report`), inline zero-CDN SVG latency & boolean similarity charts, collapsible HTML diff viewer, Slack/Discord/Teams webhooks (`--webhook-url`, zero cookies/headers), and report regression diffing (`--compare`).
- **Enterprise & extensibility (`blindstrike_pkg/enterprise.py` & `__init__.py`, #26–#29)**: SHA-256 hash-chained audit JSONL log (`--audit-log`, `--verify-audit`), saved-finding replay verifier (`--verify-report`), pure-stdlib ANSI Live TUI (`--tui`), and dynamic `PluginRegistry` (`--plugin`, `--plugin-out`).
- **Packaging & tests**: registered `blindstrike_pkg` in `pyproject.toml` and `setup.py`; expanded suite from 47 to **77 tests** (`tests/test_v8_features.py`).
- **Governance & docs**: added `assets/blindstrike-banner.svg`, `SECURITY.md`, `CONTRIBUTING.md`, `docs/ARCHITECTURE.md`, and source-generated `docs/CLI_REFERENCE.md` (`87` CLI flags).

### Added & Hardened (Post-v8.0.0 Architecture & A/B/A/B Timing Precision)
- **Modular report extraction (`blindstrike_pkg/report_models.py`)**: Extracted `ScanResult`, `ScanReport`, and `_html_escape` (`384` lines) out of `blindstrike.py` (`2,576` → `2,192` LOC) with full backward-compatible re-exports from `blindstrike.py`.
- **Monotonic timing & 2-round interleaved A/B/A/B confirmation (`blindstrike.py`)**: Switched `_do_request()` timing from wall-clock `time.time()` to monotonic `time.perf_counter()` (immune to WSL2/NTP clock jumps) and upgraded time-based confirmation to `[probe2, ctrl1, probe3, ctrl2]`, requiring both rounds to stay `>= eff_delta` above a fast, non-rate-limited fresh control.
- **Unified JSON schema (`blindstrike_ext.py`)**: Added top-level `"ok": bool` key alongside `"healthy"` (`--doctor --json`) and `"passed"` (`--self-test --json`).
- **Enhanced static SPA route mining & structured POST specs (`blindstrike_pkg/discovery.py`)**: Unescapes `\/` JSON slashes, parses router `path`/`route`/`pathname`/`page`/`to`/`href` literals, and emits `post_form_specs`.

### Removed (Repository Cleanup)
- Removed `Dockerfile`, `.dockerignore`, and `.github/workflows/publish-package.yml` (GHCR workflow) from the repository and added local Docker/lab ignore rules to `.gitignore` so container/lab files are never uploaded to GitHub.

### Added (Post-v8.0.0 Unlimited Crawler & False-Positive Hardening)
- **Unlimited same-origin BFS crawler (`blindstrike_pkg/discovery.py`)**: Added `--crawl`, `--crawl-only`, `--crawl-depth` (`-1` = unlimited), `--max-pages` (`0` = unlimited), `--crawl-threads` (`4`), `--max-discovered` (`0` = unlimited), `--no-js-mine`, `--no-meta`, `--dedup-params`, and `--only-params`, plus interactive crawl prompts in `STEP 4` of the wizard and Discovered Attack Surface / POST Forms Inventory rendering in HTML reports.
- **False-positive guards (`blindstrike.py`)**:
  - Boolean mode ignores WAF/rate-limit challenge statuses (`403`/`406`/`429`/`503`) and requires `true_sim - false_sim >= 0.12` on both initial probe and confirmation retest.
  - Time-based mode ignores `429`/`503` tarpit delays, requires non-empty baseline samples before counting timeouts as vulnerable, and runs a paired fresh clean control request during confirmation retests (`elapsed2 - ctrl_elapsed >= eff_delta`) to suppress Tor/network-jitter spikes.
- **JS comment stripping (`blindstrike_pkg/discovery.py`)**: Strips JS `//` and `/* ... */` comments before route mining.
- **Tests (`tests/test_v8_features.py`)**: Added `test_30_unlimited_bfs_crawler_and_cli_crawl_only` and `test_31_false_positive_guards_waf_and_paired_control`, plus updated `test_interactive_wizard_completes_without_nameerror` (**`79/79` passing** on WSL2 Kali).

### Fixed (v8.0.0 Post-Audit Hardening)
- **`interactive_prompt()` `NameError` (`50f8a00`)**: removed misplaced report-block lines accidentally duplicated inside the wizard during v8 wiring; added permanent `test_interactive_wizard_completes_without_nameerror` regression test.
- **`--adaptive-baseline` minimum spread floor (`50f8a00`)**: lowered minimum floor from `0.25s` to `0.05s` so fast local/LAN targets detect short verification delays while jittery targets remain protected by `median + 3 × spread`.
- **Pre-dry-run expansion & pure JSON stdout (`50f8a00`)**: moved `--nested-json` / `--expand-xml` / `--expand-cookies` ahead of `--dry-run` and checkpoint signature hashing; routed logger output to `sys.stderr` under `--json`.
- **Windows `cp1252` console compatibility (`3d97d7c`)**: added `_ui_safe()` ASCII fallback for rounded box-drawing glyphs (`╭─╮│╰╯`) and status symbols (`✓`, `●`, `○`, `·`) on legacy Windows encodings.
- **Verified against isolated local SQLite vulnerable web lab**: `20/20` real HTTP/TCP end-to-end checks passing.

## v7.1.0

10 additive, non-breaking upgrades packaged in a new zero-dependency stdlib module (`blindstrike_ext.py`), preserving 100% of v7.0.0 CLI flags, defaults, payload files, and behavior.

### Added
- **ScopeGuard** (`--allow-scope`, `--deny-scope`, `--scope-file`): exact host, `*.wildcard`, and IPv4/IPv6 CIDR filtering with deny-wins precedence prior to baseline/payload requests.
- **Adaptive statistical baseline** (`--adaptive-baseline`): computes baseline median, mean, stddev, and MAD; records `baseline_stddev` and `effective_threshold` in JSON/CSV reports.
- **Thread-safe rate limiter** (`--rate-limit`, `--delay`, `--jitter`): global RPS spacing across sequential and threaded workers, honoring stop events.
- **Per-target stop isolation** (`--stop-target-on-confirm`): halts remaining payloads only for the confirmed URL while continuing remaining targets in `-l`; added `_result_lock` for thread-safe report updates.
- **Multi-parameter auto-expansion** (`--auto-params`, `--max-params`): expands multi-parameter query strings and POST/PUT/PATCH form or flat JSON bodies into individual `FUZZ` candidates.
- **Atomic checkpoint & resume** (`--checkpoint`, `--resume`): SHA-256 scan signature verification, atomic `.tmp` + `os.replace` writes, variant-aware pair keys, and result rehydration on resume.
- **Smart boolean normalizer** (`--smart-normalize`): strips HTML comments, UUIDs, ISO-8601 timestamps, CSRF hidden values, and long hex tokens; records `body_length_delta` and `status_diverged`.
- **SARIF 2.1.0 & Markdown report exporters** (`--sarif-report`, `--md-report`): `CWE-89` tagged reports with deterministic fingerprints and automatic credential/token redaction.
- **Diagnostics & offline loopback self-test** (`--doctor`, `--self-test`, `--json`): checks Python deps, payload pack validity, saved profile list, and Telegram token format (masked), plus an ephemeral `127.0.0.1:0` E2E test verifying both engines with zero false positives.
- **Dry-run planner, credential-free profiles & live progress/ETA** (`--dry-run`, `--profile`, `--save-profile`, `--no-progress`).

### Fixed
- **HTML PoC Copy button quote/self-XSS hardening**: replaced inline JS-quoted `onclick="copyText(...)"` with `shlex.quote`-built commands stored inside HTML-escaped `data-curl` attributes (`copyFromAttr(this)`).
- **Backward-compatible `dispatch()`**: preserves exact original 3-arg / 4-arg call signatures for `perform_request` / `perform_boolean_request` when no body override is supplied.
- **Pure JSON `--dry-run --json`**: suppresses the ASCII startup banner automatically when both flags are combined.
- **CI/packaging parity**: added `blindstrike_ext` to `py_modules` in both `pyproject.toml` and `setup.py`; expanded suite from 30 to **47 tests** (`tests/test_blindstrike_ext.py`).

## v7.0.0

First stable major release — consolidates all 2.x work below under one version number, plus a real bug fix reported from live use against a real target.

### Fixed
- **Telegram `sendMessage`/`sendDocument` returning HTTP 404 Not Found.** Reproduced and confirmed the root cause: a trailing newline or space in a copy-pasted bot token (or the literal word "bot" pasted along with the token itself) was being silently percent-encoded into the request URL by `requests`/urllib3 rather than rejected outright - Telegram's API then correctly returns 404 for a bot token that, character-for-character, doesn't exist (as opposed to 401 Unauthorized, which is what a well-formed-but-wrong token returns). Verified with a live network call: before the fix, a dirty token produced a URL with an embedded newline; after the fix, the same input produces a clean URL and correctly surfaces the real failure mode (401 for a fake-but-valid-shaped token) instead of the confusing 404.
- Token and chat ID are now sanitized at every entry point - `--telegram-token`/`--telegram-chat-id`, the `BLINDSTRIKE_TELEGRAM_TOKEN`/`BLINDSTRIKE_TELEGRAM_CHAT_ID` env vars, the saved `~/.blindstrike/config.json`, and the wizard - and validated against the real Telegram token shape (`digits:secret`, 6+ digit bot ID, 20+ character secret) before any network call is made, with a clear, specific warning explaining the likely cause instead of an opaque HTTP error.
- A bad value already sitting in a saved config from before this fix self-heals automatically the next time it's read - no manual cleanup needed, though a genuinely wrong (not just malformed) token still needs re-entering with a fresh `--telegram-token`.
- Added 5 new regression tests reproducing the exact reported failure (trailing newline, stray `bot` prefix, format validation, and self-healing a dirty saved config) - all passing, bringing the suite to 30 tests total.

## v2.3.0

Focused on workflow/UX and Telegram depth on top of the v2.2.0 boolean-mode engine. No detection logic changed in this release; every item below was tested against a live local server or, for pure logic (config persistence, stop-event mechanics, message construction), covered by the new offline test suite.

### Added
- **Guided setup wizard** — launching `python blindstrike.py` with zero arguments now runs a step-by-step y/n and numbered-choice flow (target, mode, payload file picker, threads, stop-on-confirm, cookie, reports, Telegram) instead of a bare handful of text prompts. Verified end-to-end with piped stdin against a real local server across a full 528-payload MySQL scan, including correct JSON/CSV/HTML report file generation.
- **`--stop-on-confirm`** — halts further requests to the target the instant a finding is CONFIRMED. Implemented via a `threading.Event` checked in both the sequential and `ThreadPoolExecutor` dispatch loops (with `future.cancel()` for not-yet-started tasks in threaded mode). Verified: sequential mode stopped at 1/5 payloads; threaded mode (`-t 4`) stopped at 2/12 instead of running all 12.
- **Persistent Telegram config** (`~/.blindstrike/config.json`, mode `0600`) — credentials entered once via `--telegram-token`/`--telegram-chat-id` or the wizard are saved and reused automatically. Resolution priority: CLI flags > `BLINDSTRIKE_TELEGRAM_TOKEN`/`BLINDSTRIKE_TELEGRAM_CHAT_ID` env vars > saved config. `--no-save-telegram` opts out of persisting for a one-off run. Verified: save/reload round-trip, correct priority ordering, correct file permissions.
- **Real-time confirmed-finding Telegram alerts**, separate from and ahead of the end-of-scan summary. Verified to fire exactly once per confirmed result with correct target/payload/evidence.
- **Report files uploaded to Telegram** via `sendDocument`, alongside the existing text summary (which now also lists the actual target(s), not just counts). Verified: correct number of API calls, correct documents attached, unrequested formats correctly skipped.
- **No-sensitive-data guarantee for Telegram** — `send_telegram_confirmed_alert` and `send_telegram_notification` don't accept cookies or headers as parameters at all, so there's nothing to leak by construction, not just by omission. Verified via `inspect.signature` and a text-content check for `cookie`/`authorization`/`bearer`/`session=` substrings.
- **Bordered terminal summary table**, colored green/yellow/red by verdict (CONFIRMED VULNERABLE / FLAGGED - VERIFY MANUALLY / NO VULNERABILITIES FOUND).
- **HTML report overhaul** — dark theme, every request link opens in a new tab (`target="_blank"`), and a dedicated "Proof of Concept" block per confirmed finding (target, payload, evidence, full request, manual-verification reminder) in addition to the existing results table.
- **`tests/test_blindstrike.py`** — 25 offline unit tests (no network), all passing: URL/`#` encoding, boolean-mode normalization and noise-floor separation, Telegram config persistence/priority, stop-on-confirm (both dispatch modes), JSON/CSV/HTML report generation, and the Telegram no-leak guarantee.

### Fixed (incidental, found while wiring the above)
- `_do_request`'s signature grew a fourth return value in the v2.2.0 boolean-mode work; verifying the full regression suite here re-confirmed all call sites are correctly unpacking it - no regression, but re-verified as part of this release's testing pass.

## v2.2.0

New capability, on top of the v2.1.x correctness fixes — the time-based engine (default `--mode time`) is completely unchanged and remains the tool's core.

### Added
- **Boolean-based detection mode (`--mode boolean`).** Time-based detection only sees payloads with a timing side effect; a boolean-only injection point (no `SLEEP()`/`WAITFOR` in the payload) correctly reports "not vulnerable" in time mode because there's genuinely nothing to time. Boolean mode closes this gap: for each `TRUE_PAYLOAD|||FALSE_PAYLOAD` payload line, both conditions are requested and their response *content* is compared against a measured baseline.
- **Noise-floor-aware, normalized content diffing.** Baseline is now 2+ clean control responses per target; before any comparison, numeric runs (counters, timestamps, tokens, cache-busting values) are collapsed to a single placeholder in every response body. Verified empirically: on a realistic product-page-vs-empty-result-page pair with a random per-request counter, raw `difflib` similarity separated a genuine boolean difference from normal page noise by only ~0.09 (too thin to threshold reliably); after normalization the noise floor collapsed to a clean `1.0` while the genuine content difference remained fully intact at `0.777`.
- **`payloads/boolean_generic.txt`** — 12 generic TRUE/FALSE payload pairs covering common quote/comment styles, ready to use with `--mode boolean`.
- **Boolean-mode confirmation retest**, mirroring time-mode's confirm/no-confirm semantics and honest labeling (no overclaiming under `--no-confirm`, consistent with the v2.1.1 fix).
- **Telegram scan notifications** (`--telegram-token` / `--telegram-chat-id`) via the real Bot API `sendMessage` endpoint - sends a short summary (totals, flagged/confirmed counts, up to 5 flagged URLs) when a scan finishes. Verified: request construction and response parsing are correct (checked against the real API's URL format and a mocked well-formed response for the success path; a real call with an invalid token correctly received and handled a genuine HTTP 403 on the failure path). A live end-to-end send with a real bot token has not been performed in this environment (outbound network here is allowlisted) - do one test send before relying on it.
- New `ScanResult` fields for boolean mode (`mode`, `true_similarity`, `false_similarity`, `noise_floor`), included in JSON/CSV reports and shown in the HTML report's per-mode evidence column.
- `--mode` CLI flag (`time`, default, or `boolean`); payload file validation rejects `--mode boolean` files missing the `|||` separator with a clear error instead of failing confusingly mid-scan.

### Fixed (incidental, found while building the above)
- `_do_request`'s return signature changed internally to also carry the response body (needed for boolean diffing); the two existing time-mode call sites were still unpacking the old 3-value signature and were updated to match. Caught immediately by the existing regression suite before this build was considered done.

## v2.1.1

A correctness/hardening pass — no new features, no removed functionality. Every item below was reproduced against a live test server before being fixed, and re-verified after.

### Fixed
- **URL truncation on `#`-terminated payloads.** `requests`/urllib3 treats a raw `#` as the start of a URL fragment and silently drops it and everything after it before the request is sent. 29 payloads across `mysql.txt`, `generic.txt`, and `postgresql.txt` use `#` as a SQL comment terminator and were being transmitted broken, causing false negatives on genuinely vulnerable targets. Payload `#` characters are now percent-encoded to `%23` before being placed in the URL (query string or `FUZZ` position only — header and body injection were unaffected and are left untouched). Already percent-encoded payloads are not double-encoded.
- **Contaminated baseline in `--header-name` mode.** The payload was being written into the request header *before* the baseline (control) measurement, so the "clean" baseline request already carried the delay-triggering value. This made `delta` collapse to ~0 regardless of whether the target was actually vulnerable, so header-based injection could never be confirmed. Baseline is now always measured with unmodified headers before the payload header is added.
- **`--no-confirm` mislabeling flagged hits as `CONFIRMED`.** With confirmation disabled, every flagged hit was previously logged as `✓✓ CONFIRMED SQLi` and counted in `confirmed_vulnerabilities`, despite zero retest having occurred. Results are now reported as `FLAGGED (confirmation disabled, verify manually)` and are not counted as confirmed unless a retest actually reproduced the delay.
- **Timeouts silently discarded instead of treated as a signal.** If the true delay exceeded `--timeout`, the request raised a timeout exception and was filed as a generic error, dropped entirely from `vulnerabilities_found`. A response that never returns within `--timeout` is at least as strong a timing signal as one that returns slowly, so it's now flagged (and can still be confirmed via retest), with an explicit `[response exceeded --timeout]` note in the log and a `timed_out` field in the JSON/CSV report for transparency.
- **Retry adapter masking real timeouts.** The `urllib3.Retry` object wraps even a single read-timeout failure in `MaxRetryError` → `requests.exceptions.ConnectionError`, regardless of the configured retry budget, so a real timeout did not reliably surface as `requests.exceptions.Timeout`. Timeout detection now also matches on the underlying error message so it's recognized correctly either way.

### Added
- `timed_out: bool` field on each result, included in JSON/CSV reports.
- Warning when `-d/--data` is supplied but `-X/--method` is left at the default `GET` (the body would otherwise be silently dropped with no error).

## v2.1.0

### Changed
- Rebranded the tool from **Blind-SQLi** to **BlindStrike**, authored by **Pratik Khairnar**. All CLI text, the banner, module docstrings, JSON/CSV/HTML report metadata, README, and LICENSE now reflect the new name and author.
- Main script renamed from `blind_sqli.py` to `blindstrike.py`.
- No scan logic, detection behavior, or CLI flags changed — this is a naming/branding update only, layered on top of the v2.0.0 upgrade below.

## v2.0.0

### Added
- Baseline measurement per target (median of `--baseline-samples` control requests) used to score hits by *delta* over normal latency, not raw time alone.
- Automatic confirmation retest for flagged hits (`--no-confirm` to disable); results distinguish `CONFIRMED` from unconfirmed.
- `FUZZ` injection marker for precise placement in the URL, POST/PUT body, or a header value.
- `-X/--method` for POST/PUT/PATCH/DELETE, and `-d/--data` for request bodies.
- `--header-name` to fuzz an arbitrary HTTP header (e.g. `X-Forwarded-For`).
- `-H/--header` to attach arbitrary extra headers (repeatable).
- `--proxy` to route traffic through Burp Suite or another intercepting proxy.
- `--insecure` to skip TLS verification for lab targets with self-signed certs.
- `--retries` for HTTP-level retry/backoff on 5xx and connection errors via `urllib3.Retry`.
- CSV report export (`--csv-report`) and a styled, self-contained HTML report (`--html-report`).
- `#`-comment support in URL list and payload files.
- Persistent `requests.Session` reused across all requests for connection pooling.
- Refreshed User-Agent pool.

### Changed
- `ScanResult` now includes `method`, `confirmed`, `baseline_time`, and `delta` fields.
- `ScanReport` tracks `confirmed_vulnerabilities` separately from raw `vulnerabilities_found`.
- CLI summary output distinguishes flagged-but-unconfirmed hits from confirmed ones.
- Version bumped to 2.0.0.

### Compatibility
- All v1.0.0 CLI flags and behavior are preserved; new flags are additive and default to the old append-to-URL, GET-only behavior when unused.

## v1.0.0

- Initial release: time-based Blind SQLi detection across MySQL, MSSQL, PostgreSQL, Oracle, generic, and XOR payload sets, single/bulk URL scanning, multi-threading, JSON reporting, cookie support, and an interactive fallback mode.
