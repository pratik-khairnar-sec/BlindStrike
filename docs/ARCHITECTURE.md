# BlindStrike v8.0.0 — Architecture & Execution Pipeline

BlindStrike separates its **core detection engine**, **v7.1.0 operational extensions**, and **v8.0.0 modular package** while requiring only `requests` and `urllib3`.

## Package Layout

```text
BlindStrike/
├── blindstrike.py              # CLI, BlindSQLi engine, ScanReport, wizard & Telegram
├── blindstrike_ext.py          # v7.1.0 stdlib extensions (10 modules)
├── blindstrike_pkg/            # v8.0.0 modular package (29 modules)
│   ├── __init__.py             # PluginRegistry (#29)
│   ├── stats.py                # Statistical tests, timing phases & diffing (#1–#6)
│   ├── importers.py            # Raw HTTP, HAR, OpenAPI, JSON/XML/Cookie, stdin (#7–#12)
│   ├── resilience.py           # Circuit breaker, Retry-After, drift, CSRF, budgets (#13–#18, #25)
│   ├── reporters.py            # JUnit, JSONL, inline SVG, diff viewer, webhooks, compare (#19–#24)
│   └── enterprise.py           # Hash-chained audit log, replay verifier, Live TUI (#26–#28)
├── payloads/                   # 7 packs (1,381 payloads total)
├── docs/                       # Architecture, CLI Reference & GitHub Pages demo
├── assets/                     # Vector banner & real screenshots
└── tests/                      # 77 offline & loopback regression tests
```

## Execution Pipeline

```mermaid
flowchart TD
    IN["Inputs: -u | -l | -l - | -r | --from-har | --from-openapi"] --> PROF["Apply Credential-Free --profile"]
    PROF --> SCOPE["ScopeGuard (--allow-scope / --deny-scope / --scope-file)"]
    SCOPE --> EXP["Parameter Expansion (--auto-params / --nested-json / --expand-xml / --expand-cookies)"]
    EXP --> DRY{"--dry-run?"}
    DRY -->|"Yes"| PLAN["Print JSON/Text Plan & Exit 0 (0 HTTP requests)"]
    DRY -->|"No"| CP["CheckpointStore (--checkpoint / --resume, SHA-256 signature verified)"]
    CP --> GUARD["SafetyBudget + CircuitBreaker + RateLimiter + CSRFTokenRefresher"]
    GUARD --> BASE["Baseline Calibration (Median / StdDev / MAD + Optional DNS/TCP/TLS Phases)"]
    BASE --> MODE{"Engine Mode"}
    MODE -->|"--mode time"| TIME["Time-Based Engine + Delta + Mann-Whitney U p-value"]
    MODE -->|"--mode boolean"| BOOL["Boolean Engine + Smart/MIME Normalize + Fast SimHash/Jaccard (>50 KB)"]
    TIME --> CONF["Independent Confirmation Retest (unless --no-confirm)"]
    BOOL --> CONF
    CONF --> OUT["Outputs: Terminal Box / Live TUI / Audit Chain / JSONL Stream"]
    OUT --> EXP2["Exporters: JSON, CSV, HTML (SVG + data-curl), SARIF 2.1.0, Markdown, JUnit XML"]
    EXP2 --> NOTIFY["Optional Alerts: Telegram / Slack / Discord / Teams (No Cookies/Headers)"]
```

## Thread Safety & Determinism

- **`_result_lock`** guards `ScanReport` counters, `_stopped_targets` (for `--stop-target-on-confirm`), checkpoint recording, JSONL streaming, and Live TUI updates.
- **`RateLimiter`**, **`CircuitBreaker`**, **`BaselineDriftTracker`**, **`CSRFTokenRefresher`**, **`SafetyBudget`**, and **`AuditLogger`** each isolate mutable state with dedicated `threading.Lock` instances.
- **`CheckpointStore`** writes `.tmp` then atomically replaces the target file (`os.replace`) and refuses resume if the SHA-256 scan signature differs.
- **Backward Compatibility:** `dispatch()` invokes `perform_request(url, payload, cookie)` and `perform_boolean_request(url, true_p, false_p, cookie)` using the original positional signatures when no body override is active.

## Privacy & Output Hygiene

- `--json` routes logger output to `sys.stderr` so `stdout` stays machine-parseable JSON even with saved Telegram config.
- `AuditLogger`, `JsonlStreamWriter`, `export_sarif`, `export_markdown`, and `export_junit_xml` redact credentials/tokens deterministically before persistence.
- Telegram and webhook functions structurally exclude cookie and header parameters from their signatures.
