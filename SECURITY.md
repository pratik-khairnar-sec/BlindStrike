# Security Policy

## Authorized Use Only

BlindStrike is built strictly for **authorized security assessments**, **bug bounty programs with explicit written scope**, and **isolated local lab education**. Do not run this tool against systems you do not own or lack written permission to test.

Use built-in safety controls on every real engagement:
- `--allow-scope` / `--deny-scope` / `--scope-file` to restrict targets before any request is sent.
- `--dry-run --json` to verify expanded targets and worst-case request counts with zero traffic.
- `--rate-limit`, `--max-requests`, `--max-duration`, and `--circuit-breaker` to stay within program limits.

## Privacy & Redaction Guarantees

- **Telegram & Webhook Notifications:** `send_telegram_confirmed_alert`, `send_telegram_notification`, and `send_webhook_notification` do **not** accept cookies, `Authorization` headers, or custom headers by signature.
- **Credential-Free Profiles:** `~/.blindstrike/profiles/*.json` explicitly strips `cookie`, `header`, `telegram_token`, and `telegram_chat_id`.
- **Report Redaction:** `SARIF 2.1.0`, Markdown, JUnit XML, streaming JSONL, and tamper-evident audit logs redact bearer tokens, cookies, API keys, JWTs, and Telegram bot tokens deterministically (`<REDACTED:sha256>`).
- **Local Config Permissions:** `~/.blindstrike/config.json` and saved profiles use `0600` permissions on POSIX systems.
- **HTML Report Safety:** Copy-to-clipboard PoC commands use `shlex.quote` stored inside HTML-escaped `data-curl` attributes (`copyFromAttr(this)`) rather than inline JS-quoted strings.

## Reporting a Vulnerability in BlindStrike

If you discover a security bug (e.g., secret leakage, report XSS, command injection in PoC generation, or scope-guard bypass):

1. **Do not** open a public issue with exploit details.
2. Report privately via **GitHub Security Advisories** (`Security` tab → `Report a vulnerability`) or email `pratik.khairnar.sec@gmail.com`.
3. Include affected version (`blindstrike --version`), reproduction steps, and impact.

Target acknowledgment window: **72 hours**.

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `8.0.x` | ✅ Active |
| `7.x` | Security fixes only |
| `< 7.0` | ❌ Upgrade to `8.0.0` |
