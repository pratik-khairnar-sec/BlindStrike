"""
Comprehensive offline unit & loopback E2E test suite covering ALL 29 BlindStrike v8.0.0
features in blindstrike_pkg (stats, resilience, importers, reporters, enterprise, plugins).
Zero external network access required; never binds port 8080.
"""
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import blindstrike  # noqa: E402
from blindstrike_pkg import (  # noqa: E402
    PluginRegistry,
    enterprise as bsent,
    importers as bsimp,
    reporters as bsrep,
    resilience as bsres,
    stats as bsstats,
)


class TestStatsFeatures1To6(unittest.TestCase):
    def test_01_welch_and_mann_whitney_significance(self):
        base = [0.05, 0.06, 0.05, 0.07, 0.06]
        probe = [3.1, 3.0, 3.2, 3.05, 3.15]
        wt = bsstats.welch_t_test(base, probe)
        mw = bsstats.mann_whitney_u(base, probe)
        self.assertTrue(wt["significant"])
        self.assertLess(wt["p_value"], 0.01)
        self.assertTrue(mw["significant"])
        self.assertLess(mw["p_value"], 0.01)
        # Same distribution must NOT be significant
        self.assertFalse(bsstats.mann_whitney_u(base, base)["significant"])

    def test_02_verify_delay_linearity(self):
        ok = bsstats.verify_delay_linearity(0.1, 1.1, 2.1, expected_ratio=2.0)
        bad = bsstats.verify_delay_linearity(0.1, 1.1, 1.1, expected_ratio=2.0)
        self.assertTrue(ok["linear"])
        self.assertFalse(bad["linear"])

    def test_03_timing_phases_loopback(self):
        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                return
            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")
        srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            ph = bsstats.measure_timing_phases(f"http://127.0.0.1:{port}/", timeout=3.0)
            self.assertIsNotNone(ph["dns_ms"])
            self.assertIsNotNone(ph["tcp_ms"])
            self.assertEqual(ph["tls_ms"], 0.0)
            self.assertGreaterEqual(bsstats.estimate_server_ttfb(1.0, ph), 0.0)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_04_content_type_aware_normalization(self):
        j1 = '{"b":2,"a":1,"request_id":"aaa","updated_at":"2026-01-01"}'
        j2 = '{"updated_at":"2026-12-26","a":1,"request_id":"zzz","b":2}'
        self.assertEqual(
            bsstats.normalize_by_content_type(j1, "application/json"),
            bsstats.normalize_by_content_type(j2, "application/json"),
        )
        x1 = '<?xml version="1.0"?><item id="1" nonce="aa"><val>42</val></item>'
        x2 = '<?xml version="1.0"?><item id="9" nonce="zz"><val>999</val></item>'
        self.assertEqual(
            bsstats.normalize_by_content_type(x1, "application/xml"),
            bsstats.normalize_by_content_type(x2, "application/xml"),
        )

    def test_05_fast_similarity_large_body(self):
        big_a = " ".join(f"word{i % 200}" for i in range(15000))
        big_b = big_a + " extra_unique_block"
        big_c = " ".join(f"other{i}" for i in range(15000))
        self.assertGreater(len(big_a), 50000)
        self.assertGreater(bsstats.fast_similarity(big_a, big_b), 0.85)
        self.assertLess(bsstats.fast_similarity(big_a, big_c), 0.40)

    def test_06_three_way_boolean_filters_soft_error_page(self):
        base = ["<html><h1>Product</h1><p>Full details price 10</p></html>"] * 2
        err_page = "<html><h1>Error</h1><p>Syntax failure happened</p></html>"
        r_soft = bsstats.evaluate_three_way_boolean(base, base[0], err_page, error_control_body=err_page)
        self.assertTrue(r_soft["matches_error_page"])
        self.assertFalse(r_soft["signal"])
        r_real = bsstats.evaluate_three_way_boolean(
            base, base[0], "<html><h1>Empty</h1><p>No matches</p></html>", error_control_body=err_page
        )
        self.assertTrue(r_real["signal"])


class TestImportersFeatures7To12(unittest.TestCase):
    def test_07_raw_http_request_parser(self):
        raw = "POST /api/login?next=home HTTP/1.1\r\nHost: app.example\r\nContent-Type: application/json\r\nCookie: sid=123\r\n\r\n{\"u\":\"admin\"}"
        parsed = bsimp.parse_raw_http_request(raw, scheme="https")
        self.assertEqual(parsed["method"], "POST")
        self.assertEqual(parsed["url"], "https://app.example/api/login?next=home")
        self.assertEqual(parsed["cookie"], "sid=123")
        self.assertEqual(parsed["data"], '{"u":"admin"}')

    def test_08_har_importer_skips_static_and_dedups(self):
        har = {
            "log": {
                "entries": [
                    {"request": {"method": "GET", "url": "https://a.test/app.js?v=1"}},
                    {"request": {"method": "GET", "url": "https://a.test/item?id=1"}},
                    {"request": {"method": "GET", "url": "https://a.test/item?id=1"}},
                    {"request": {"method": "POST", "url": "https://a.test/search", "postData": {"text": "q=hi"}}},
                ]
            }
        }
        with tempfile.TemporaryDirectory() as td:
            hp = os.path.join(td, "cap.har")
            with open(hp, "w", encoding="utf-8") as fh:
                json.dump(har, fh)
            out = bsimp.import_har_targets(hp)
            self.assertEqual(len(out), 2)

    def test_09_openapi_importer(self):
        spec = {
            "openapi": "3.0.3",
            "servers": [{"url": "https://api.example"}],
            "paths": {
                "/users/{id}": {
                    "get": {"parameters": [{"name": "id", "in": "path"}, {"name": "filter", "in": "query"}]},
                    "post": {"requestBody": {"content": {"application/json": {"schema": {"properties": {"name": {"type": "string"}, "age": {"type": "integer"}}}}}}},
                }
            },
        }
        with tempfile.TemporaryDirectory() as td:
            sp = os.path.join(td, "spec.json")
            with open(sp, "w", encoding="utf-8") as fh:
                json.dump(spec, fh)
            out = bsimp.import_openapi_targets(sp)
            self.assertEqual(len(out), 3)
            self.assertTrue(any("filter=1FUZZ" in t["url"] for t in out))

    def test_10_nested_json_expander(self):
        out = bsimp.expand_nested_json('{"user":{"profile":{"id":7}},"items":[{"sku":"abc"}]}')
        labels = [lbl for lbl, _ in out]
        self.assertEqual(labels, ["user.profile.id", "items[0].sku"])

    def test_11_cookie_and_xml_expanders(self):
        ck = bsimp.expand_cookie_params("session=XYZ; lang=en; theme=dark")
        self.assertEqual([k for k, _ in ck], ["lang", "theme"])
        xm = bsimp.expand_xml_params("<soap><user>alice</user><id>9</id></soap>")
        self.assertEqual(len(xm), 2)
        self.assertIn("aliceFUZZ", xm[0][1])

    def test_12_stdin_reader(self):
        buf = io.StringIO("# comment\nhttps://a.test/?x=1\n\nhttps://b.test/?y=2\n")
        self.assertEqual(bsimp.read_urls_from_stdin(buf), ["https://a.test/?x=1", "https://b.test/?y=2"])


class TestResilienceFeatures13To18And25(unittest.TestCase):
    def test_13_circuit_breaker_trips_and_recovers(self):
        cb = bsres.CircuitBreaker(failure_threshold=2, cooldown_seconds=0.15)
        self.assertTrue(cb.allow("https://x.test/a"))
        self.assertFalse(cb.record_failure("https://x.test/a", status_code=503))
        self.assertTrue(cb.record_failure("https://x.test/a", status_code=429))
        self.assertFalse(cb.allow("https://x.test/a"))
        time.sleep(0.2)
        self.assertTrue(cb.allow("https://x.test/a"))
        cb.record_success("https://x.test/a")
        self.assertTrue(cb.allow("https://x.test/a"))

    def test_14_retry_after_parser(self):
        self.assertEqual(bsres.parse_retry_after("7"), 7.0)
        self.assertEqual(bsres.parse_retry_after("999", max_wait=30.0), 30.0)
        self.assertEqual(bsres.parse_retry_after(None), 0.0)

    def test_15_baseline_drift_detector(self):
        dt = bsres.BaselineDriftTracker(window_size=4, drift_ratio=2.0, min_abs_shift=0.3)
        self.assertFalse(dt.observe_and_should_rebaseline("k", 0.1, 200, 1.0, 200))
        self.assertFalse(dt.observe_and_should_rebaseline("k", 0.1, 200, 1.0, 200))
        self.assertFalse(dt.observe_and_should_rebaseline("k", 0.1, 200, 1.0, 200))
        self.assertTrue(dt.observe_and_should_rebaseline("k", 0.1, 200, 1.0, 200))

    def test_16_csrf_token_refresher(self):
        cr = bsres.CSRFTokenRefresher()
        tok = cr.update_from_response('<input name="csrf_token" value="TOK123456" />')
        self.assertEqual(tok, "TOK123456")
        hdrs = cr.inject_header({"User-Agent": "x"})
        self.assertEqual(hdrs["X-CSRF-Token"], "TOK123456")

    def test_17_redirect_chain_tracer_loopback(self):
        import requests
        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                return
            def do_GET(self):
                if self.path == "/r1":
                    self.send_response(302)
                    self.send_header("Location", "/final")
                    self.end_headers()
                else:
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"done")
        srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            res = bsres.fetch_with_redirect_trace(requests.Session(), "GET", f"http://127.0.0.1:{port}/r1", timeout=3.0)
            self.assertEqual(res["final_status"], 200)
            self.assertEqual(len(res["hops"]), 2)
            self.assertFalse(res["loop_detected"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_18_pool_tuning_and_optional_httpx(self):
        import requests
        sess = requests.Session()
        self.assertEqual(bsres.configure_session_pool(sess, pool_size=32), 32)
        # Optional httpx helper must never crash even if httpx isn't installed
        client = bsres.create_optional_httpx_client()
        if client is not None:
            client.close()

    def test_25_safety_budget_caps(self):
        b = bsres.SafetyBudget(max_requests=2, max_errors=1)
        self.assertTrue(b.check_and_consume()[0])
        self.assertTrue(b.check_and_consume()[0])
        ok, reason = b.check_and_consume()
        self.assertFalse(ok)
        self.assertIn("max-requests", reason)


class TestReportersFeatures19To24(unittest.TestCase):
    def _sample(self):
        rep = blindstrike.ScanReport(started_at="2026-12-26T00:00:00", finished_at="2026-12-26T00:00:10")
        rep.total_tests = 2
        rep.vulnerabilities_found = 1
        rep.confirmed_vulnerabilities = 1
        rep.results = [
            blindstrike.ScanResult(
                url="https://a.test/item?id=1&access_token=MYSECRET123", payload="'--",
                tested_url="https://a.test/item?id=1'--", method="GET", vulnerable=True, confirmed=True,
                status_code=200, response_time=5.2, baseline_time=0.1, delta=5.1,
            ),
            blindstrike.ScanResult(
                url="https://a.test/bool?id=1", payload="t|||f", tested_url="u1  |||  u2",
                method="GET", vulnerable=True, confirmed=True, status_code=200, response_time=None,
                mode="boolean", true_similarity=0.99, false_similarity=0.61, noise_floor=0.98,
            ),
        ]
        rep.vulnerable_urls = [rep.results[0].tested_url]
        return rep

    def test_19_junit_xml_export(self):
        xml_str = bsrep.export_junit_xml(self._sample())
        self.assertIn('failures="2"', xml_str)
        self.assertNotIn("MYSECRET123", xml_str)

    def test_20_streaming_jsonl_writer(self):
        with tempfile.TemporaryDirectory() as td:
            jp = os.path.join(td, "stream.jsonl")
            with bsrep.JsonlStreamWriter(jp) as w:
                w.write({"url": "https://a.test/?access_token=HIDDEN999", "ok": True})
            with open(jp, "r", encoding="utf-8") as fh:
                txt = fh.read()
            self.assertNotIn("HIDDEN999", txt)
            self.assertTrue(json.loads(txt.strip())["ok"])

    def test_21_and_22_svg_charts_and_diff_viewer(self):
        rep = self._sample()
        self.assertIn("<svg", bsrep.render_latency_svg(rep.results))
        self.assertIn("<svg", bsrep.render_boolean_svg(0.99, 0.61, 0.98))
        diff_html = bsrep.render_diff_html("a\nb\n<script>x</script>", "a\nc\n")
        self.assertIn("<details", diff_html)
        self.assertNotIn("<script>x</script>", diff_html)
        # Integrated in full HTML report
        full_html = rep.to_html()
        self.assertIn("<svg", full_html)

    def test_23_webhook_payload_and_mock_send(self):
        rep = self._sample()
        self.assertIn("text", bsrep.build_webhook_payload(rep, "slack"))
        self.assertIn("content", bsrep.build_webhook_payload(rep, "discord"))
        self.assertIn("title", bsrep.build_webhook_payload(rep, "teams"))
        with mock.patch("requests.post") as mp:
            mp.return_value = mock.Mock(status_code=204)
            self.assertTrue(bsrep.send_webhook_notification("https://hooks.example/x", rep, kind="discord"))

    def test_24_compare_reports_regression_diff(self):
        rep = self._sample()
        with tempfile.TemporaryDirectory() as td:
            prev_p = os.path.join(td, "prev.json")
            with open(prev_p, "w", encoding="utf-8") as fh:
                json.dump({"results": [{"mode": "time", "method": "GET", "url": "https://old.test/", "payload": "p", "vulnerable": True},
                                       {"mode": "time", "method": "GET", "url": rep.results[0].url, "payload": "'--", "vulnerable": True}]}, fh)
            cmp_res = bsrep.compare_reports(prev_p, rep)
            self.assertEqual(cmp_res["new_count"], 1)
            self.assertEqual(cmp_res["fixed_count"], 1)
            self.assertEqual(cmp_res["persistent_count"], 1)


class TestEnterpriseFeatures26To29(unittest.TestCase):
    def test_26_tamper_evident_audit_log_chain(self):
        with tempfile.TemporaryDirectory() as td:
            ap = os.path.join(td, "audit.jsonl")
            al = bsent.AuditLogger(ap)
            al.log_event("request", "GET", "https://a.test/?access_token=SECRET1", 200, 0.12)
            al.log_event("finding", "GET", "https://a.test/x", 200, 5.2)
            self.assertTrue(bsent.verify_audit_log(ap)["valid"])
            # Tamper with line 1 -> must fail verification
            with open(ap, "r", encoding="utf-8") as fh:
                lines = fh.readlines()
            self.assertNotIn("SECRET1", "".join(lines))
            lines[0] = lines[0].replace("200", "404", 1)
            with open(ap, "w", encoding="utf-8") as fh:
                fh.writelines(lines)
            self.assertFalse(bsent.verify_audit_log(ap)["valid"])

    def test_27_verify_saved_report_replay(self):
        with tempfile.TemporaryDirectory() as td:
            rp = os.path.join(td, "prev.json")
            with open(rp, "w", encoding="utf-8") as fh:
                json.dump({"results": [{"url": "https://a.test/?id=1", "payload": "p1", "mode": "time", "vulnerable": True, "confirmed": True}]}, fh)
            scanner = blindstrike.BlindSQLi(logger=blindstrike.build_logger(False, None))
            fake_res = blindstrike.ScanResult(
                url="https://a.test/?id=1", payload="p1", tested_url="u", method="GET",
                vulnerable=False, confirmed=False, status_code=200, response_time=0.05, baseline_time=0.05,
            )
            with mock.patch.object(scanner, "perform_request", return_value=fake_res):
                res = bsent.verify_saved_report(rp, scanner)
            self.assertEqual(res["fixed"], 1)
            self.assertEqual(res["outcomes"][0]["status"], "FIXED")

    def test_28_live_tui_frame_and_sparkline(self):
        buf = io.StringIO()
        tui = bsent.LiveTUI(total=10, enabled=False, stream=buf)
        tui.record("https://a.test/?id=1", 0.5, True, True)
        frame = tui.render_frame()
        self.assertIn("BlindStrike Live TUI", frame)
        self.assertIn("confirmed=1", frame)
        self.assertGreaterEqual(len(bsent.render_sparkline([0.1, 0.5, 1.0])), 3)

    def test_29_plugin_registry_normalizer_and_exporter(self):
        with tempfile.TemporaryDirectory() as td:
            pf = os.path.join(td, "my_plugin.py")
            with open(pf, "w", encoding="utf-8") as fh:
                fh.write(
                    "def _exp(rep, dest):\n"
                    "    with open(dest + '.txt', 'w', encoding='utf-8') as out:\n"
                    "        out.write(str(rep.total_tests))\n"
                    "def register(reg):\n"
                    "    reg.register_normalizer('strip_foo', lambda s: s.replace('FOO', ''))\n"
                    "    reg.register_exporter('txt', _exp)\n"
                )
            reg = PluginRegistry()
            reg.load_file(pf)
            self.assertEqual(reg.apply_normalizers("helloFOOworld"), "helloworld")
            rep = blindstrike.ScanReport(total_tests=42)
            written = reg.run_exporters(rep, os.path.join(td, "out"))
            self.assertEqual(len(written), 1)
            with open(written[0] + ".txt", "r", encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "42")


class TestV8CLIIntegration(unittest.TestCase):
    def test_doctor_reports_v8_modules_and_verify_audit_cli(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        script = os.path.join(root, "blindstrike.py")
        d = subprocess.run([sys.executable, script, "--doctor", "--json"], cwd=root, capture_output=True, text=True)
        self.assertEqual(d.returncode, 0, d.stderr)
        dj = json.loads(d.stdout)
        self.assertEqual(dj["version"], "8.0.0")
        self.assertIn("enterprise", dj["v8_modules"])

        with tempfile.TemporaryDirectory() as td:
            ap = os.path.join(td, "a.jsonl")
            al = bsent.AuditLogger(ap)
            al.log_event("start", "GET", "https://a.test/", 200, 0.1)
            v = subprocess.run([sys.executable, script, "--verify-audit", ap], cwd=root, capture_output=True, text=True)
            self.assertEqual(v.returncode, 0, v.stderr)
            self.assertTrue(json.loads(v.stdout)["valid"])

    def test_interactive_wizard_completes_without_nameerror(self):
        """Regression test: interactive_prompt() must execute cleanly with zero NameError."""
        with tempfile.TemporaryDirectory() as td:
            orig_dir, orig_path = blindstrike.CONFIG_DIR, blindstrike.CONFIG_PATH
            blindstrike.CONFIG_DIR = td
            blindstrike.CONFIG_PATH = os.path.join(td, "config.json")
            try:
                answers = iter(["http://127.0.0.1:9/?id=1", "1", "2", "0", "y", "n", "n", "n", "n"])
                with mock.patch("builtins.input", side_effect=lambda *a, **k: next(answers)):
                    ns = blindstrike.interactive_prompt()
                self.assertEqual(ns.url, "http://127.0.0.1:9/?id=1")
                self.assertEqual(ns.mode, "time")
                self.assertTrue(ns.stop_on_confirm)
            finally:
                blindstrike.CONFIG_DIR, blindstrike.CONFIG_PATH = orig_dir, orig_path


if __name__ == "__main__":
    unittest.main()
