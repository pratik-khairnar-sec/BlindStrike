<p align="center">
  <img src="assets/blindstrike-banner.svg" alt="BlindStrike v8.0.0 — Time-Based & Boolean Blind SQL Injection Assessment Framework" width="100%">
</p>

<p align="center">
  <a href="https://github.com/pratik-khairnar-sec/BlindStrike/actions/workflows/ci.yml"><img src="https://github.com/pratik-khairnar-sec/BlindStrike/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI Status"></a>
  <a href="https://github.com/pratik-khairnar-sec/BlindStrike/releases/tag/v8.0.0"><img src="https://img.shields.io/badge/Release-v8.0.0--Stable-00E5C3?style=flat-square&logo=github" alt="Release v8.0.0"></a>
  <img src="https://img.shields.io/badge/Python-3.8%E2%80%933.14-38BDF8?style=flat-square&logo=python&logoColor=white" alt="Python 3.8-3.14">
  <img src="https://img.shields.io/badge/Features-39_Modular-A78BFA?style=flat-square" alt="39 Modular Features">
  <img src="https://img.shields.io/badge/CLI_Flags-97-38BDF8?style=flat-square" alt="97 CLI Flags">
  <img src="https://img.shields.io/badge/Deps-requests_%26_urllib3-10B981?style=flat-square" alt="Lightweight Dependencies">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-64748B?style=flat-square" alt="MIT License"></a>
</p>

<p align="center">
  <a href="https://pratik-khairnar-sec.github.io/BlindStrike/"><img src="https://img.shields.io/badge/Live_Docs_%26_Demo-GitHub_Pages-00E5C3?style=for-the-badge&logo=googlechrome&logoColor=06090F" alt="Live Demo"></a>
  <a href="docs/ARCHITECTURE.md"><img src="https://img.shields.io/badge/Architecture-Pipeline_Guide-8B5CF6?style=for-the-badge" alt="Architecture"></a>
  <a href="docs/CLI_REFERENCE.md"><img src="https://img.shields.io/badge/CLI_Reference-97_Flags-38BDF8?style=for-the-badge" alt="CLI Reference"></a>
  <a href="SECURITY.md"><img src="https://img.shields.io/badge/Security-Policy-10B981?style=for-the-badge" alt="Security Policy"></a>
</p>

> **BlindStrike v8.0.0** is a lightweight, precision-engineered framework for authorized **Time-Based** and **Boolean-Based Blind SQL Injection** assessment. Built on just two runtime dependencies (`requests` and `urllib3`), it combines empirical baseline calibration, adaptive jitter defense, scope guardrails, atomic resume checkpoints, hash-chained audit logging, and 7 triager-ready report exporters (including redacted `SARIF 2.1.0`, JUnit XML, and inline-SVG HTML reports).

---

## Navigation

- [Highlights (v8.0.0)](#highlights-v800)
- [Quick Start](#quick-start)
- [Feature Architecture (39 Modules)](#feature-architecture-39-modules)
- [Core Workflows](#core-workflows)
- [Payload Packs (1,381 Payloads)](#payload-packs-1381-payloads)
- [Reporting & Interactive UI](#reporting--interactive-ui)
- [Verified Testing & CI Matrix](#verified-testing--ci-matrix)
- [Known Limitations](#known-limitations)
- [Tool Comparison](#tool-comparison)
- [Documentation & Governance](#documentation--governance)
- [Legal & Author](#legal--author)

---

## Highlights (v8.0.0)

- **39 modular features, zero bloat:** `10` core operational modules in [`blindstrike_ext.py`](blindstrike_ext.py) + `29` modular v8 engines in [`blindstrike_pkg/`](blindstrike_pkg/) — all pure Python 3.8+ stdlib alongside `requests`/`urllib3`.
- **False-positive resistant detection:** Multi-sample control baseline (median + optional stddev/MAD `--adaptive-baseline`), monotonic `time.perf_counter()` elapsed timing, Mann-Whitney U `p-value`, DNS/TCP/TLS timing phase breakdown, MIME-aware JSON/XML/HTML normalization, fast O(n) SimHash/Jaccard (`>50 KB`), WAF/rate-limit (`403`/`406`/`429`/`503`) boolean/tarpit guards, minimum `0.12` true/false similarity gap, and **2-round interleaved A/B/A/B confirmation** (`[probe2, ctrl1, probe3, ctrl2]`).
- **Unlimited same-origin passive BFS crawler:** `--crawl` / `--crawl-only` (`--crawl-depth -1`, `--max-pages 0`, `--max-discovered 0`, `--crawl-threads 4`) extracts HTML links, `<iframe>`/`<frame>`, `<meta refresh>`, `button[formaction]`, `data-*` route attrs, hash SPA routes, GET `<form>`, comment-stripped inline/external JS routes, `/robots.txt` & recursive `<sitemapindex>`, and passively inventories `POST` forms without submitting them.
- **Enterprise safety & governance:** `ScopeGuard` (exact / `*.wildcard` / IPv4 & IPv6 CIDR, deny-wins), `--dry-run --json` planner, thread-safe `--rate-limit` / `--delay` / `--jitter`, `--max-requests` / `--max-duration` / `--max-errors` hard caps, per-host `--circuit-breaker`, `--retry-after`, and SHA-256 hash-chained `--audit-log` (`--verify-audit`).
- **Interoperability:** Raw HTTP requests (`-r`), `.har` captures (`--from-har`), OpenAPI/Swagger JSON (`--from-openapi`), nested JSON/XML/cookie expansion, stdin piping (`-l -`), and dynamic Python plugins (`--plugin`).
- **Privacy by construction:** Telegram and Slack/Discord/Teams webhook helpers structurally exclude cookies and headers; saved profiles exclude secrets; `SARIF`, Markdown, JUnit, JSONL, and audit logs redact tokens deterministically.
- **Cross-platform tactical UI:** Violet-to-cyan slant banner, rounded step wizard cards, live pure-stdlib ANSI dashboard (`--tui`), and automatic ASCII fallback on Windows `cp1252` consoles.

---

## Quick Start

```bash
git clone https://github.com/pratik-khairnar-sec/BlindStrike.git
cd BlindStrike
pip install .
```

Verify runtime health and run the offline loopback self-test (`127.0.0.1:0` — never uses port `8080`):

```bash
blindstrike --version
blindstrike --doctor
blindstrike --self-test
```

Launch the interactive rounded-box wizard (works from **any** working directory):

```bash
blindstrike
```

---

## Feature Architecture (39 Modules)

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the full Mermaid execution pipeline, threading guarantees, and privacy boundaries.

| Layer | File / Module | Included Capabilities |
| :--- | :--- | :--- |
| **Core Engine** | [`blindstrike.py`](blindstrike.py) | Time-based & boolean engines, `FUZZ` marker, header/body/query injection, `%23` URL-fragment fix, baseline median + confirm retest, rounded wizard, persistent sanitized Telegram config (`0600`), `_ui_safe()` Windows fallback |
| **v7.1 Extensions (10)** | [`blindstrike_ext.py`](blindstrike_ext.py) | `ScopeGuard`, adaptive stddev/MAD baseline, global `RateLimiter`, per-target stop isolation, `--auto-params`, atomic SHA-256 `CheckpointStore`, smart boolean normalizer, `SARIF 2.1.0` & Markdown exporters, credential-free profiles, `--doctor` / `--self-test` / `--dry-run` / progress ETA |
| **Stats (6)** | [`blindstrike_pkg/stats.py`](blindstrike_pkg/stats.py) | `#1` Welch's t-test & Mann-Whitney U · `#2` Delay linearity checker · `#3` DNS/TCP/TLS timing phases · `#4` MIME-aware JSON/XML/HTML normalization · `#5` Fast SimHash/Jaccard (`>50 KB`) · `#6` Three-way boolean soft-error separation |
| **Importers (6)** | [`blindstrike_pkg/importers.py`](blindstrike_pkg/importers.py) | `#7` Raw HTTP (`-r`) · `#8` HAR importer · `#9` OpenAPI/Swagger 3.x/2.0 · `#10` Nested JSON/array expander · `#11` Protected-aware cookie & XML/SOAP expanders · `#12` Stdin pipe (`-l -`) |
| **Resilience (7)** | [`blindstrike_pkg/resilience.py`](blindstrike_pkg/resilience.py) | `#13` Per-host circuit breaker · `#14` `Retry-After` parser · `#15` Dynamic baseline drift re-calibration · `#16` CSRF token auto-refresher · `#17` Redirect hop/loop tracer · `#18` Connection pool tuning & optional `httpx` HTTP/2 probe · `#25` Global safety budgets |
| **Reporters (6)** | [`blindstrike_pkg/reporters.py`](blindstrike_pkg/reporters.py) | `#19` JUnit XML · `#20` Streaming JSONL · `#21` Zero-CDN inline SVG latency & boolean charts · `#22` Collapsible HTML normalized diff viewer · `#23` Slack/Discord/Teams webhooks · `#24` Regression diff (`NEW`/`FIXED`/`PERSISTENT`) |
| **Enterprise (4)** | [`blindstrike_pkg/enterprise.py`](blindstrike_pkg/enterprise.py) & [`__init__.py`](blindstrike_pkg/__init__.py) | `#26` Tamper-evident SHA-256 audit log (`--verify-audit`) · `#27` Saved finding replay verifier (`--verify-report`) · `#28` Pure-stdlib ANSI Live TUI (`--tui`) · `#29` Dynamic `PluginRegistry` (`--plugin`) |
| **Discovery** | [`blindstrike_pkg/discovery.py`](blindstrike_pkg/discovery.py) | Unlimited GET-only same-origin BFS crawler (`--crawl`, `--crawl-only`, `--crawl-depth`, `--max-pages`, `--crawl-threads`, `--max-discovered`, `--dedup-params`, `--only-params`), comment-stripped SPA/JS route mining (`\/` unescape + router literals), recursive sitemaps & structured `post_form_specs` inventory |
| **Report Models** | [`blindstrike_pkg/report_models.py`](blindstrike_pkg/report_models.py) | Extracted `ScanResult`, `ScanReport` & multi-format exporters (re-exported by `blindstrike.py` for full backward compatibility) |

---

## Core Workflows

```bash
# 1. Safe scoped dry-run with automatic parameter expansion (0 HTTP requests)
blindstrike -l targets.txt -p payloads/generic.txt \
  --allow-scope "*.example.com" --deny-scope admin.example.com \
  --auto-params --dry-run --json

# 2. Unix pipeline (httpx/katana -> BlindStrike) with safety caps & full reporting
cat urls.txt | blindstrike -l - -p payloads/generic.txt \
  --rate-limit 3 --jitter 0.2 --max-requests 200 --max-duration 120 \
  --circuit-breaker 5 --retry-after --adaptive-baseline --timing-phases \
  --stop-target-on-confirm --audit-log audit.jsonl --jsonl-report stream.jsonl \
  --sarif-report out.sarif --junit-report ci.xml --md-report out.md --html-report out.html

# 3. Boolean mode with smart + MIME-aware normalization
blindstrike -u "https://target.example/item?id=1FUZZ" -p payloads/boolean_generic.txt \
  --mode boolean --smart-normalize --content-aware --html-report bool_report.html

# 4. Raw Burp/ZAP request import + nested JSON expansion
blindstrike -r request.txt --nested-json -p payloads/mysql.txt --dry-run --json

# 5. Checkpoint / resume interrupted list scan
blindstrike -l targets.txt -p payloads/postgresql.txt --checkpoint scan.cp.json --resume

# 6. Audit integrity verification, replay check & regression comparison
blindstrike --verify-audit audit.jsonl
blindstrike --verify-report previous.json -p payloads/generic.txt
blindstrike -u "https://target.example/item?id=1" -p payloads/generic.txt --compare previous.json
```

> Defaults in source: `--threshold 10.0`, `--timeout 20.0`, `--baseline-samples 2`, `--threads 0` (sequential, max `20`), `--retries 1`. All **`97` exact flags** are documented in [`docs/CLI_REFERENCE.md`](docs/CLI_REFERENCE.md).

---

## Payload Packs (`1,381` Payloads)

| File | Target / Mode | Payloads | Notes |
| :--- | :--- | ---: | :--- |
| [`payloads/mysql.txt`](payloads/mysql.txt) | MySQL / MariaDB (`time`) | `528` | `SLEEP()`, `BENCHMARK()`, arithmetic & comment styles |
| [`payloads/oracle.txt`](payloads/oracle.txt) | Oracle Database (`time`) | `427` | `DBMS_LOCK.SLEEP()`, heavy joins & delays |
| [`payloads/postgresql.txt`](payloads/postgresql.txt) | PostgreSQL (`time`) | `184` | `pg_sleep()`, regex/cast delays |
| [`payloads/mssql.txt`](payloads/mssql.txt) | Microsoft SQL Server (`time`) | `146` | `WAITFOR DELAY` & stacked variants |
| [`payloads/generic.txt`](payloads/generic.txt) | Multi-RDBMS (`time`) | `43` | Cross-engine triage set |
| [`payloads/xor.txt`](payloads/xor.txt) | Bitwise XOR (`time`) | `41` | Arithmetic/XOR timing checks |
| [`payloads/boolean_generic.txt`](payloads/boolean_generic.txt) | Universal (`boolean`) | `12` | `TRUE\|\|\|FALSE` pairs |

---

## Reporting & Interactive UI

<p align="center">
  <img src="assets/screenshots/blindstrike_dashboard.png" alt="BlindStrike Tactical Dashboard" width="850">
</p>

<p align="center">
  <img src="assets/screenshots/blindstrike_terminal_dashboard.jpg" alt="BlindStrike Terminal Execution and HTML Report" width="850">
</p>

| Exporter | CLI Flag | Key Features |
| :--- | :--- | :--- |
| **JSON** | `--report` | Full structured telemetry incl. `p_value`, `baseline_stddev`, `effective_threshold`, `body_length_delta`, `timing_phases` |
| **CSV** | `--csv-report` | Spreadsheet-ready tabular export |
| **HTML** | `--html-report` | Dark dashboard, inline zero-CDN SVG latency & boolean similarity charts, KPI cards, filters, print CSS, XSS-safe `data-curl` (`shlex.quote`) copy button |
| **SARIF 2.1.0** | `--sarif-report` | `CWE-89` rules, deterministic fingerprints, redacted evidence (GitHub Code Scanning / DefectDojo) |
| **Markdown** | `--md-report` | Triager-ready executive table + redacted reproduction blocks |
| **JUnit XML** | `--junit-report` | Native CI/CD pass/fail integration |
| **JSONL Stream** | `--jsonl-report` | Crash-safe, line-by-line redacted stream for `jq` / SIEM |

---

## Verified Testing & CI Matrix

| Verification Layer | Environment | Measured Result |
| :--- | :--- | :--- |
| **Unit & Regression Suite** | WSL2 Kali (Python `3.14.11`) | **`79/79 PASS`** (`0` skipped, `0` failed) |
| **Unit & Regression Suite** | Windows (default & `cp1252`, Python `3.14.7`) | **`76 PASS, 1 POSIX-only skip`** (`0` failed) |
| **Local SQLite Vulnerable Web Lab E2E** | WSL2 Kali (`127.0.0.1:0`, isolated `HOME`) | **`20/20 PASS`** (wizard, all 7 reports, real SQLite boolean SQLi w/ CSRF & comments, webhook, plugin, audit chain, replay, compare, resume, `-r`, `-l -`, `--auto-params`, circuit breaker, redirects, JSON/XML/cookie expansion) |
| **GitHub Actions CI (`8` Jobs)** | `ubuntu-latest` (`3.10–3.12`) + `windows-latest` (`3.8–3.12`) | **All `8/8` passing** (`pip install .`, `--version`, `--doctor --json`, `--self-test --json`, `unittest discover`) |

> **Honesty Note:** Ubuntu `26.04` runners no longer ship prebuilt Python `3.8`/`3.9` tarballs in `actions/setup-python@v5`, so `3.8` and `3.9` are verified continuously on `windows-latest` while `3.10–3.12` run on both OSes.

---

## Known Limitations

- **Detection scope:** BlindStrike focuses on **identifying and verifying** time-based and boolean-based blind SQLi. It intentionally does **not** perform database dumping, data extraction, or OS command execution.
- **YAML OpenAPI specs:** JSON OpenAPI 3.x / Swagger 2.0 specs work with zero extra dependencies; YAML specs require optional `PyYAML`.
- **Optional HTTP/2 probe:** `--http2` detects installed `httpx`; core request transport uses `requests`/`urllib3`.
- **Module-level helpers:** Delay linearity (`#2`), three-way boolean error separation (`#6`), and HTTP/2 client creation (`#18`) are implemented, unit-tested, and exported via `blindstrike_pkg` for custom scripts/plugins.
- **Testing scope:** Automated E2E runs target isolated local `127.0.0.1:0` servers only; always verify findings manually in Burp Suite before reporting.

---

## Tool Comparison

| Capability | BlindStrike v8.0.0 | SQLMap | Ghauri | Manual curl |
| :--- | :---: | :---: | :---: | :---: |
| Baseline Calibration + Adaptive StdDev/MAD | ✅ Built-in | ⚠️ Manual | ⚠️ Basic | ❌ |
| Automated Confirmation Retest | ✅ Built-in | ⚠️ Partial | ❌ | ❌ |
| ScopeGuard (Wildcard / CIDR / Deny-Wins) | ✅ Built-in | ❌ | ❌ | ❌ |
| Hard Safety Budgets & Circuit Breaker | ✅ Built-in | ❌ | ❌ | ❌ |
| Hash-Chained Audit Log (`--verify-audit`) | ✅ Built-in | ❌ | ❌ | ❌ |
| `SARIF 2.1.0` + JUnit + SVG HTML + MD + JSONL | ✅ 7 Exporters | ❌ | ❌ | ❌ |
| Offline Loopback `--self-test` & `--doctor` | ✅ Built-in | ❌ | ❌ | ❌ |
| Runtime Dependencies | `2` (`requests`, `urllib3`) | Large codebase | Python pkg | Preinstalled |
| Automated DB Extraction | ❌ (By design) | ✅ Full | ✅ Full | ❌ |

---

## Documentation & Governance

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — Mermaid execution pipeline, package layout, thread-safety & privacy boundaries
- [`docs/CLI_REFERENCE.md`](docs/CLI_REFERENCE.md) — Source-generated reference of all `97` CLI flags
- [`CHANGELOG.md`](CHANGELOG.md) — Complete release history (`v1.0.0` → `v8.0.0`)
- [`SECURITY.md`](SECURITY.md) — Authorized-use policy, redaction guarantees & vulnerability disclosure
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — Compatibility guidelines, PR checklist & test commands
- [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) — Community standards & reporting channel
- [`LEGAL_NOTICE.md`](LEGAL_NOTICE.md) — Authorized-use notice & scope boundaries (separate from standard MIT [`LICENSE`](LICENSE))

---

## Legal & Author

> [!CAUTION]
> **BlindStrike is intended strictly for authorized security assessments, penetration testing, and bug bounty research with explicit written scope permission.** Unauthorized testing violates laws including the CFAA, UK Computer Misuse Act, and Indian IT Act. The author assumes zero liability for misuse.

Created and maintained by **Pratik Sanjay Khairnar (`@pratikkhairnarsec`)**
- GitHub: [pratik-khairnar-sec](https://github.com/pratik-khairnar-sec) · Repository: [BlindStrike](https://github.com/pratik-khairnar-sec/BlindStrike) · Live Docs: [pratik-khairnar-sec.github.io/BlindStrike](https://pratik-khairnar-sec.github.io/BlindStrike/)
- Companion Tools: [ForensicForge](https://github.com/pratik-khairnar-sec/ForensicForge) · [ReconForge](https://github.com/pratik-khairnar-sec/ReconForge)
