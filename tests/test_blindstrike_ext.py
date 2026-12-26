"""
Offline unit & loopback E2E tests for BlindStrike v7.1.0 extensions (blindstrike_ext.py).
Covers all 10 additive features with zero external network dependencies.
"""
import argparse
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import blindstrike  # noqa: E402
import blindstrike_ext as ext  # noqa: E402


class TestScopeGuard(unittest.TestCase):
    def test_exact_wildcard_cidr_and_deny_precedence(self):
        sg = ext.ScopeGuard(
            allow=["*.example.com", "10.0.0.0/24", "exact.test"],
            deny=["admin.example.com", "10.0.0.99"],
        )
        self.assertTrue(sg.is_in_scope("https://api.example.com/v1?id=1"))
        self.assertTrue(sg.is_in_scope("https://example.com/"))
        self.assertTrue(sg.is_in_scope("http://10.0.0.42/item"))
        self.assertTrue(sg.is_in_scope("https://exact.test/login"))
        self.assertFalse(sg.is_in_scope("https://admin.example.com/panel"))
        self.assertFalse(sg.is_in_scope("http://10.0.0.99/admin"))
        self.assertFalse(sg.is_in_scope("https://evil.org/"))

    def test_scope_file_with_comments_and_deny(self):
        with tempfile.TemporaryDirectory() as td:
            sf = os.path.join(td, "scope.txt")
            with open(sf, "w", encoding="utf-8") as fh:
                fh.write("# Authorized program scope\n*.target.test\n!billing.target.test\n")
            sg = ext.ScopeGuard.from_file(sf)
            allowed, blocked = sg.filter_urls([
                "https://shop.target.test/a",
                "https://billing.target.test/pay",
                "https://other.test/",
            ])
            self.assertEqual(allowed, ["https://shop.target.test/a"])
            self.assertEqual(len(blocked), 2)


class TestAdaptiveBaseline(unittest.TestCase):
    def test_jittery_baseline_raises_effective_threshold(self):
        stats = ext.compute_timing_stats([0.5, 2.0, 4.5, 1.0])
        self.assertGreater(stats["stddev"], 1.0)
        eff_total, eff_delta = ext.compute_adaptive_threshold(5.0, stats)
        self.assertGreater(eff_total, 5.0)
        self.assertGreater(eff_delta, 3.0)

    def test_stable_baseline_keeps_configured_threshold(self):
        stats = ext.compute_timing_stats([0.05, 0.06, 0.05, 0.05])
        eff_total, eff_delta = ext.compute_adaptive_threshold(5.0, stats)
        self.assertEqual(eff_total, 5.0)
        self.assertEqual(eff_delta, 3.0)


class TestRateLimiter(unittest.TestCase):
    def test_rate_limiter_enforces_spacing(self):
        rl = ext.RateLimiter(rate_limit=20.0)  # 0.05s interval
        t0 = time.monotonic()
        rl.wait()
        rl.wait()
        rl.wait()
        elapsed = time.monotonic() - t0
        self.assertGreaterEqual(elapsed, 0.08)


class TestParamExpansion(unittest.TestCase):
    def test_expand_query_params_preserves_siblings(self):
        out = ext.expand_url_params("https://example.com/search?q=shoe&sort=asc&page=2")
        self.assertEqual(len(out), 3)
        self.assertIn("q=shoeFUZZ", out[0])
        self.assertIn("sort=asc", out[0])
        self.assertIn("sort=ascFUZZ", out[1])
        self.assertIn("page=2FUZZ", out[2])

    def test_existing_fuzz_marker_not_reexpanded(self):
        u = "https://example.com/x?a=1FUZZ&b=2"
        self.assertEqual(ext.expand_url_params(u), [u])

    def test_expand_json_and_form_body(self):
        j = ext.expand_body_params('{"user":"alice","id":7,"nested":{"k":1}}')
        self.assertEqual(len(j), 2)
        self.assertIn('"user": "aliceFUZZ"', j[0])
        f = ext.expand_body_params("a=1&b=2")
        self.assertEqual(f, ["a=1FUZZ&b=2", "a=1&b=2FUZZ"])


class TestStopTargetIsolation(unittest.TestCase):
    def test_stop_target_on_confirm_continues_other_urls(self):
        scanner = blindstrike.BlindSQLi(
            logger=blindstrike.build_logger(False, None),
            stop_target_on_confirm=True,
            stop_on_confirm=False,
        )
        calls = []

        def fake_req(url, payload, cookie, data_override=None):
            calls.append((url, payload))
            is_vuln = "a.test" in url and payload == "p1"
            return blindstrike.ScanResult(
                url=url, payload=payload, tested_url=url, method="GET",
                vulnerable=is_vuln, confirmed=is_vuln, status_code=200,
                response_time=4.0 if is_vuln else 0.1, baseline_time=0.1, delta=3.9 if is_vuln else 0.0,
            )

        with mock.patch.object(scanner, "perform_request", side_effect=fake_req):
            rep = scanner.run(
                urls=["http://a.test/?id=1", "http://b.test/?id=1"],
                payloads=["p1", "p2", "p3"],
                cookie=None, threads=0,
            )
        a_calls = [c for c in calls if "a.test" in c[0]]
        b_calls = [c for c in calls if "b.test" in c[0]]
        self.assertEqual(len(a_calls), 1, "a.test must stop after p1 confirmed")
        self.assertEqual(len(b_calls), 3, "b.test must continue all payloads")
        self.assertEqual(rep.confirmed_vulnerabilities, 1)


class TestCheckpointResume(unittest.TestCase):
    def test_atomic_save_resume_and_signature_mismatch(self):
        with tempfile.TemporaryDirectory() as td:
            cp_path = os.path.join(td, "scan.cp.json")
            urls = ["http://x.test/?id=1"]
            payloads = ["p1", "p2", "p3"]
            sig = ext.compute_scan_signature(urls, payloads, "time", "GET", 5.0)
            store = ext.CheckpointStore(cp_path, signature=sig, resume=False, save_every=1)
            r1 = blindstrike.ScanResult(
                url=urls[0], payload="p1", tested_url=urls[0], method="GET",
                vulnerable=True, confirmed=True, status_code=200, response_time=6.0,
                baseline_time=0.1, delta=5.9,
            )
            store.record(urls[0], "p1", r1.__dict__)
            store.flush()

            # Resumed scanner must skip p1 and rehydrate it into the final report
            resumed = ext.CheckpointStore(cp_path, signature=sig, resume=True)
            scanner = blindstrike.BlindSQLi(logger=blindstrike.build_logger(False, None), checkpoint=resumed)
            ran = []

            def fake_req(url, payload, cookie, data_override=None):
                ran.append(payload)
                return blindstrike.ScanResult(
                    url=url, payload=payload, tested_url=url, method="GET",
                    vulnerable=False, confirmed=False, status_code=200, response_time=0.1,
                )

            with mock.patch.object(scanner, "perform_request", side_effect=fake_req):
                rep = scanner.run(urls=urls, payloads=payloads, cookie=None, threads=0)
            self.assertEqual(ran, ["p2", "p3"])
            self.assertEqual(rep.total_tests, 3)
            self.assertEqual(rep.confirmed_vulnerabilities, 1)

            # Signature mismatch must refuse resume
            with self.assertRaises(ValueError):
                ext.CheckpointStore(cp_path, signature="deadbeefdeadbeef", resume=True)


class TestSmartNormalize(unittest.TestCase):
    def test_strips_uuid_iso_csrf_hex_and_comments(self):
        a = (
            '<!-- build 123 -->'
            '<input name="csrf_token" value="aaaabbbbccccddddeeeeffff1111"/>'
            '<div>123e4567-e89b-12d3-a456-426614174000 2026-12-26T10:15:30Z '
            'abcdef0123456789abcdef0123456789 count=42</div>'
        )
        b = (
            '<!-- build 999 -->'
            '<input name="csrf_token" value="9999888877776666555544443333"/>'
            '<div>987e6543-e21b-12d3-a456-426614174999 2026-12-26T11:20:45+05:30 '
            'fedcba9876543210fedcba9876543210 count=777</div>'
        )
        self.assertEqual(ext.smart_normalize(a), ext.smart_normalize(b))


class TestReportsAndHtmlSafety(unittest.TestCase):
    def _report_with_quotes_and_secret(self):
        rep = blindstrike.ScanReport(started_at="2026-12-26T00:00:00", finished_at="2026-12-26T00:01:00")
        rep.total_tests = 1
        rep.vulnerabilities_found = 1
        rep.confirmed_vulnerabilities = 1
        rep.results.append(blindstrike.ScanResult(
            url="https://api.example.com/item?id=1&access_token=SUPERSECRETTOKEN999",
            payload="' OR 1=1-- \"<script>alert(1)</script>",
            tested_url="https://api.example.com/item?id=1' OR 1=1-- \"<script>alert(1)</script>",
            method="GET", vulnerable=True, confirmed=True, status_code=200,
            response_time=5.5, baseline_time=0.1, delta=5.4, baseline_stddev=0.05,
        ))
        return rep

    def test_sarif_and_markdown_redact_tokens(self):
        rep = self._report_with_quotes_and_secret()
        with tempfile.TemporaryDirectory() as td:
            sp = os.path.join(td, "r.sarif")
            mp = os.path.join(td, "r.md")
            doc = rep.to_sarif(sp)
            md = rep.to_markdown(mp)
            self.assertEqual(doc["version"], "2.1.0")
            self.assertEqual(doc["runs"][0]["results"][0]["level"], "error")
            self.assertNotIn("SUPERSECRETTOKEN999", json.dumps(doc))
            self.assertNotIn("SUPERSECRETTOKEN999", md)
            self.assertIn("CWE-89", md)

    def test_html_poc_uses_safe_data_curl_attribute(self):
        html_out = self._report_with_quotes_and_secret().to_html()
        self.assertIn("data-curl=", html_out)
        self.assertIn("copyFromAttr(this)", html_out)
        self.assertNotIn("<script>alert(1)</script>", html_out)


class TestProfilesProgressAndDryRun(unittest.TestCase):
    def test_profile_excludes_credentials(self):
        with tempfile.TemporaryDirectory() as td:
            ns = argparse.Namespace(
                mode="boolean", threshold=4.0, timeout=12.0, threads=5,
                cookie="session=SECRET", header=["Authorization: Bearer X"],
                telegram_token="123456789:ABCDEF", telegram_chat_id="99",
                smart_normalize=True, adaptive_baseline=True,
                allow_scope=["*.example.com"], deny_scope=[],
            )
            path = ext.save_profile("bounty-safe", td, ns)
            with open(path, "r", encoding="utf-8") as fh:
                raw = fh.read()
            self.assertNotIn("SECRET", raw)
            self.assertNotIn("telegram_token", raw)
            loaded = ext.load_profile("bounty-safe", td)
            self.assertEqual(loaded["mode"], "boolean")
            self.assertEqual(loaded["threads"], 5)
            self.assertEqual(ext.list_profiles(td), ["bounty-safe"])

    def test_progress_tracker_and_dry_run_plan(self):
        buf = io.StringIO()
        pt = ext.ProgressTracker(total=2, enabled=True, stream=buf, interval=0.2)
        pt.update(flagged=True, confirmed=True, force=True)
        self.assertIn("1/2 (50.0%)", buf.getvalue())
        plan = ext.build_dry_run_plan(
            raw_urls=["https://a.test/?x=1&y=2", "https://out.org/"],
            in_scope_urls=["https://a.test/?x=1&y=2"],
            blocked_urls=["https://out.org/"],
            expanded_urls=["https://a.test/?x=1FUZZ&y=2", "https://a.test/?x=1&y=2FUZZ"],
            payload_count=5, baseline_samples=2, confirm=True, rate_limit=2.0,
        )
        self.assertEqual(plan["blocked_out_of_scope"], 1)
        self.assertEqual(plan["estimated_worst_case_requests"], 24)


class TestDoctorAndSelfTestCLI(unittest.TestCase):
    def test_doctor_and_self_test_end_to_end(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        script = os.path.join(root, "blindstrike.py")
        d = subprocess.run([sys.executable, script, "--doctor", "--json"], cwd=root, capture_output=True, text=True)
        self.assertEqual(d.returncode, 0, d.stderr)
        djson = json.loads(d.stdout)
        self.assertTrue(djson["healthy"])
        self.assertTrue(djson["payloads_ok"])

        st = subprocess.run([sys.executable, script, "--self-test", "--json"], cwd=root, capture_output=True, text=True)
        self.assertEqual(st.returncode, 0, st.stderr)
        sjson = json.loads(st.stdout)
        self.assertTrue(sjson["passed"])
        self.assertNotEqual(sjson["port"], 8080)

    def test_dry_run_cli_zero_requests(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        script = os.path.join(root, "blindstrike.py")
        r = subprocess.run(
            [sys.executable, script, "-u", "https://example.invalid/item?id=1&sort=asc",
             "-p", "payloads/generic.txt", "--auto-params", "--dry-run", "--json", "--no-banner"],
            cwd=root, capture_output=True, text=True,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        # Extract JSON block (after any banner/info log lines)
        start = r.stdout.index("{")
        plan = json.loads(r.stdout[start:])
        self.assertTrue(plan["dry_run"])
        self.assertEqual(plan["expanded_targets"], 2)


if __name__ == "__main__":
    unittest.main()
