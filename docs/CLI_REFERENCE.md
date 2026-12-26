# BlindStrike v8.0.0 — Complete CLI Reference

> Auto-generated directly from `blindstrike.build_arg_parser()` (`97` flags total) — zero manual drift.

| Flag(s) | Default | Choices | Description |
| :--- | :--- | :--- | :--- |
| `-h`, `--help` | — | — | show this help message and exit |
| `-u`, `--url` | `None` | — | Single target URL to test. Use the literal FUZZ marker to pick the exact injection point. |
| `-l`, `--list` | `None` | — | Path to a file containing target URLs (one per line). |
| `-p`, `--payloads` | `None` | — | Path to the payload file. For --mode time (default), one delay payload per line (e.g. payloads/mysql.txt). For --mode boolean, each line is 'TRUE_PAYLOAD\|\|\|FALSE_PAYLOAD' (see payloads/boolean_generic.txt). |
| `--mode` | `'time'` | `time`, `boolean` | Detection mode. 'time' (default): classic time-based delay detection - unchanged, this is still the tool's core. 'boolean': for each payload line, sends a TRUE and a FALSE condition and flags the target if the TRUE response matches normal page content while the FALSE response diverges beyond the page's own measured noise floor. |
| `-c`, `--cookie` | `None` | — | Cookie to include with each request. |
| `-X`, `--method` | `'GET'` | `GET`, `POST`, `PUT`, `PATCH`, `DELETE` | HTTP method to use. Default: GET. |
| `-d`, `--data` | `None` | — | Request body for POST/PUT/PATCH. Use FUZZ to mark the injection point, otherwise the payload is appended to the body. |
| `-H`, `--header` | `[]` | — | Extra header, format 'Name: value'. Repeatable. |
| `--header-name` | `None` | — | Inject payloads into this header instead of the URL/body (e.g. X-Forwarded-For, Referer, User-Agent). |
| `-t`, `--threads` | `0` | — | Number of concurrent threads (0-20). 0 or 1 = sequential. Default: 0. |
| `--threshold` | `10.0` | — | Response time (seconds) above which a target is flagged vulnerable. Default: 10.0. |
| `--timeout` | `20.0` | — | Per-request timeout in seconds. Should be higher than --threshold. Default: 20.0. |
| `--no-confirm` | `False` | — | Skip the automatic re-test of flagged hits before counting them confirmed. |
| `--stop-on-confirm` | `False` | — | Stop sending further requests to the target(s) as soon as one CONFIRMED finding is hit. Off by default (a full scripted scan still runs every payload); the interactive wizard enables this by default. |
| `--baseline-samples` | `2` | — | Number of control (no-payload) requests used to measure normal latency per target. Default: 2. |
| `--retries` | `1` | — | HTTP-level retries on 5xx/connection errors per request. Default: 1. |
| `--insecure` | `False` | — | Disable TLS certificate verification. |
| `--proxy` | `None` | — | Route requests through a proxy, e.g. http://127.0.0.1:8080 (Burp). |
| `-o`, `--output` | `None` | — | Save discovered vulnerable URLs to this file. |
| `--report` | `None` | — | Save a full JSON scan report to this file. |
| `--csv-report` | `None` | — | Save a full CSV scan report to this file. |
| `--html-report` | `None` | — | Save a styled HTML scan report to this file. |
| `--sarif-report` | `None` | — | Save a redacted SARIF 2.1.0 report (GitHub Code Scanning / DefectDojo). |
| `--md-report` | `None` | — | Save a triager-ready, redacted Markdown report. |
| `--allow-scope` | `[]` | — | Authorized host/wildcard/CIDR scope allow rule (repeatable, e.g. '*.example.com'). |
| `--deny-scope` | `[]` | — | Scope deny rule taking precedence over allow rules (repeatable). |
| `--scope-file` | `None` | — | File of scope rules (one per line; prefix with '!' for deny rules). |
| `--adaptive-baseline` | `False` | — | Adjust timing thresholds dynamically using baseline stddev/MAD to curb jitter false positives. |
| `--smart-normalize` | `False` | — | Strip UUIDs, ISO timestamps, CSRF hidden values, long hex strings & HTML comments in boolean mode. |
| `--rate-limit` | `0.0` | — | Maximum requests per second globally across all threads (0 = unlimited). |
| `--delay` | `0.0` | — | Fixed sleep delay (seconds) added before each request. |
| `--jitter` | `0.0` | — | Random jitter [0, JITTER] seconds added to --delay before each request. |
| `--auto-params` | `False` | — | Automatically expand multi-parameter query strings and POST form/JSON bodies with FUZZ. |
| `--max-params` | `20` | — | Maximum parameters expanded per URL/body under --auto-params. Default: 20. |
| `--stop-target-on-confirm` | `False` | — | Stop remaining payloads for a confirmed URL while continuing other targets in -l. |
| `--checkpoint` | `None` | — | Path to atomic JSON checkpoint file to save scan progress. |
| `--resume` | `False` | — | Resume an interrupted scan from --checkpoint (verifies target/payload signature). |
| `--profile` | `None` | — | Load safe, credential-free defaults from ~/.blindstrike/profiles/<name>.json. |
| `--save-profile` | `None` | — | Save current safe scan tuning options (never cookies/tokens) as a reusable profile. |
| `--dry-run` | `False` | — | Print resolved scope, expanded targets & request estimate without sending any HTTP requests. |
| `--no-progress` | `False` | — | Disable periodic progress/ETA status lines on stderr. |
| `--doctor` | `False` | — | Check Python environment, dependencies, payload packs, profiles & Telegram token format. |
| `--json` | `False` | — | Emit JSON output (for --doctor, --self-test, or --dry-run). |
| `--self-test` | `False` | — | Run offline end-to-end verification against an ephemeral 127.0.0.1 mock server. |
| `-r`, `--request` | `None` | — | Import raw HTTP request file (Burp Suite / OWASP ZAP format). |
| `--request-scheme` | `'https'` | `http`, `https` | URL scheme for -r/--request files when using relative paths. Default: https. |
| `--from-har` | `None` | — | Import parameterized targets from a .har capture file. |
| `--from-openapi` | `None` | — | Import endpoints from an OpenAPI 3.x / Swagger JSON spec. |
| `--openapi-base-url` | `''` | — | Override server base URL for --from-openapi. |
| `--nested-json` | `False` | — | Expand nested JSON objects & arrays with FUZZ. |
| `--expand-cookies` | `False` | — | Expand non-protected cookie keys with FUZZ. |
| `--expand-xml` | `False` | — | Expand XML/SOAP leaf elements with FUZZ. |
| `--junit-report` | `None` | — | Export JUnit XML report for CI/CD pipelines. |
| `--jsonl-report` | `None` | — | Stream JSONL results line-by-line during scan. |
| `--compare` | `None` | — | Compare current findings against a previous JSON report. |
| `--webhook-url` | `None` | — | Slack/Discord/Teams webhook URL (no cookies/headers sent). |
| `--webhook-kind` | `'slack'` | `slack`, `discord`, `teams` | Webhook format. |
| `--verify-report` | `None` | — | Re-verify confirmed findings from a saved JSON report. |
| `--audit-log` | `None` | — | Append SHA-256 hash-chained audit JSONL entries to path. |
| `--verify-audit` | `None` | — | Verify integrity of an existing --audit-log JSONL file. |
| `--circuit-breaker` | `0` | — | Trip host after N consecutive 429/5xx/errors (0=off). |
| `--circuit-cooldown` | `30.0` | — | Circuit breaker cooldown seconds. |
| `--retry-after` | `False` | — | Honor HTTP Retry-After headers on 429/503 responses. |
| `--drift-rebaseline` | `False` | — | Re-calibrate baseline when latency/status drifts. |
| `--csrf-refresh` | `False` | — | Auto-extract fresh CSRF tokens from responses. |
| `--trace-redirects` | `False` | — | Trace redirect hops & elapsed ms per hop. |
| `--max-redirects` | `5` | — | Maximum redirect hops when tracing. Default: 5. |
| `--pool-size` | `0` | — | HTTP connection pool size (0 = requests default). |
| `--http2` | `False` | — | Probe optional httpx HTTP/2 client availability. |
| `--max-requests` | `0` | — | Global hard cap on HTTP requests (0 = unlimited). |
| `--max-duration` | `0.0` | — | Global hard cap on scan duration seconds (0 = unlimited). |
| `--max-errors` | `0` | — | Global hard cap on non-timeout errors (0 = unlimited). |
| `--content-aware` | `False` | — | MIME-aware JSON/XML/HTML diffing + O(n) SimHash/Jaccard (>50KB). |
| `--three-way` | `False` | — | Enable three-way differential boolean control helper. |
| `--timing-phases` | `False` | — | Measure DNS/TCP/TLS timing breakdown per baseline target. |
| `--tui` | `False` | — | Enable live pure-stdlib ANSI dashboard (sparkline + RPS). |
| `--plugin` | `[]` | — | Load custom Python plugin file (repeatable). |
| `--plugin-out` | `'plugin_reports'` | — | Output dir for registered plugin exporters. |
| `--crawl` | `False` | — | Advanced GET-only same-origin BFS crawl (HTML + JS routes + sitemaps + POST inventory) within ScopeGuard. |
| `--crawl-depth` | `-1` | — | Max BFS link depth for --crawl (-1 = unlimited, 0 = seed only). Default: -1. |
| `--max-pages` | `0` | — | Max HTML pages fetched during --crawl (0 = unlimited). Default: 0. |
| `--crawl-threads` | `4` | — | Concurrent HTTP worker threads for --crawl (1..16). Default: 4. |
| `--max-discovered` | `0` | — | Cap discovered URLs/scripts per target (0 = unlimited). Default: 0. |
| `--no-js-mine` | `False` | — | Disable mining inline/external JS files for routes during --crawl. |
| `--no-meta` | `False` | — | Disable /robots.txt & /sitemap.xml discovery during --crawl. |
| `--crawl-only` | `False` | — | Run --crawl and report discovered endpoints without SQLi testing. |
| `--dedup-params` | `False` | — | Deduplicate crawled URLs sharing path and sorted query-param shape. |
| `--only-params` | `False` | — | Keep only parameterized endpoints after --crawl (skip bare paths). |
| `--telegram-token` | `None` | — | Telegram bot token. When set with --telegram-chat-id (or via the BLINDSTRIKE_TELEGRAM_TOKEN/BLINDSTRIKE_TELEGRAM_CHAT_ID env vars, or a previously saved wizard config at ~/.blindstrike/config.json), an immediate alert is sent for every CONFIRMED finding, plus a summary with the report file(s) attached when the scan finishes. |
| `--telegram-chat-id` | `None` | — | Telegram chat ID to notify. Requires --telegram-token (or the equivalent env var / saved config). |
| `--no-save-telegram` | `False` | — | Don't persist Telegram credentials entered interactively to ~/.blindstrike/config.json for future runs. |
| `--log-file` | `None` | — | Write logs to this file in addition to stdout. |
| `-v`, `--verbose` | `False` | — | Enable verbose output (show non-vulnerable results too). |
| `--no-banner` | `False` | — | Suppress the startup banner. |
| `--no-color` | `False` | — | Disable colored terminal output. |
| `--version` | `'==SUPPRESS=='` | — | show program's version number and exit |
