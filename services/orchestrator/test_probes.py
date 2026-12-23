"""Deterministic loopback tests for grounded route discovery, upgraded probes,
and honest orchestration reporting (no live LLM or external network)."""
from __future__ import annotations

import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

import discovery
import llm
import main
import tools

SPA_HTML = (
    "<!doctype html><html><head><title>Demo SPA</title></head>"
    "<body><app-root></app-root><script src=\"/main.js\"></script></body></html>"
)
JS_BUNDLE = """
const routes = ['/api/Products', '/rest/products/search', '/api/Feedbacks'];
"""
OPENAPI_DOC = {
    "openapi": "3.0.0",
    "paths": {
        "/api/Users/{id}": {"get": {"parameters": []}},
        "/rest/products/search": {"get": {"parameters": [{"in": "query", "name": "q"}]}},
    },
}


class _FixtureHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):  # noqa: A002
        return

    def _send(self, code: int, body: str, ctype: str, extra_headers: dict[str, str] | None = None):
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Feature-Policy", "payment 'self'")
        self.send_header("X-Recruiting", "/#/jobs")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):  # noqa: N802
        path_only, _, query = self.path.partition("?")
        if path_only == "/":
            self._send(200, SPA_HTML, "text/html; charset=UTF-8", {"Set-Cookie": "sid=abc123; Path=/"})
        elif path_only == "/main.js":
            self._send(200, JS_BUNDLE, "application/javascript")
        elif path_only == "/openapi.json":
            self._send(200, json.dumps(OPENAPI_DOC), "application/json")
        elif path_only == "/rest/admin/application-version":
            self._send(200, json.dumps({"version": "20.3.0"}), "application/json")
        elif path_only == "/rest/admin/application-configuration":
            self._send(200, json.dumps({"config": {"server": {"port": 3000}}}), "application/json")
        elif path_only == "/ftp":
            self._send(200, "<html><title>listing directory /ftp</title><a href='a.md'>a.md</a></html>", "text/html")
        elif path_only == "/api/Products":
            self._send(200, json.dumps({"data": [{"id": 1, "name": "Apple"}]}), "application/json")
        elif path_only == "/api/Protected":
            self._send(401, json.dumps({"error": "unauthorized"}), "application/json")
        elif path_only == "/rest/products/search":
            if "%27" in query or "'" in query:
                self._send(500, json.dumps({"error": "SQLITE_ERROR: near \"'\": syntax error"}), "application/json")
            else:
                self._send(200, json.dumps({"data": []}), "application/json")
        elif path_only.startswith("/api/Users/"):
            if "%27" in path_only or "'" in path_only:
                self._send(500, "SequelizeDatabaseError", "text/plain")
            else:
                self._send(200, json.dumps({"id": 1}), "application/json")
        elif path_only in {"/.env", "/.git/HEAD", "/metrics"}:
            # Simulate SPA fallback returning 200 HTML for unknown routes (must NOT be flagged!)
            self._send(200, SPA_HTML, "text/html; charset=UTF-8")
        elif path_only == "/api/does-not-exist":
            self._send(200, SPA_HTML, "text/html; charset=UTF-8")
        else:
            self._send(404, json.dumps({"error": "not found"}), "application/json")


class ProbeAndDiscoveryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _FixtureHandler)
        cls.port = cls.server.server_address[1]
        cls.base_url = f"http://127.0.0.1:{cls.port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_discovery_tags_provenance_and_parses_openapi_and_js(self):
        result = discovery.discover_routes(
            self.base_url,
            "Check /rest/admin/application-version and /api/Products",
        )
        eps = {(e["method"], e["path"]): e for e in result["endpoints"]}
        self.assertIn(("GET", "/rest/products/search"), eps)
        self.assertEqual(eps[("GET", "/rest/products/search")]["provenance"], "openapi")
        self.assertEqual(eps[("GET", "/rest/products/search")]["queryParams"], ["q"])
        self.assertIn(("GET", "/api/Feedbacks"), eps)
        self.assertEqual(eps[("GET", "/api/Feedbacks")]["provenance"], "http_observed")
        self.assertIn(("GET", "/rest/admin/application-version"), eps)
        self.assertEqual(result["diagnostics"]["openapiSpecs"], ["/openapi.json"])
        self.assertEqual(result["diagnostics"]["jsBundlesScanned"], 1)

    def test_security_headers_probe_catches_real_issues_without_xfo_masking_csp(self):
        out = tools.security_headers_probe(self.base_url, paths=["/api/Products"])
        self.assertEqual(out["status"], "finding")
        issue_types = {f["evidence"]["issueType"] for f in out["findings"]}
        self.assertIn("missing_csp", issue_types)
        self.assertIn("wildcard_cors", issue_types)
        self.assertIn("missing_referrer_policy", issue_types)
        self.assertIn("missing_permissions_policy", issue_types)
        self.assertIn("insecure_cookie_flags", issue_types)
        self.assertIn("non_standard_header", issue_types)
        # HSTS must NOT be flagged over plain HTTP localhost.
        self.assertNotIn("missing_hsts", issue_types)
        # Cookie values must never leak into evidence.
        self.assertNotIn("abc123", json.dumps(out))

    def test_auth_probe_suppresses_spa_fallback_and_classifies_version_as_info(self):
        ver = tools.auth_probe({"method": "GET", "path": "/rest/admin/application-version", "provenance": "user_scope"}, self.base_url)
        self.assertEqual(ver["status"], "finding")
        self.assertEqual(ver["findings"][0]["severity"], "info")
        self.assertEqual(ver["findings"][0]["evidence"]["issueType"], "version_disclosure")

        spa = tools.auth_probe({"method": "GET", "path": "/api/does-not-exist", "provenance": "http_observed"}, self.base_url)
        self.assertEqual(spa["status"], "not_applicable")
        self.assertTrue(spa["evidence"]["spaFallback"])

        protected = tools.auth_probe({"method": "GET", "path": "/api/Protected"}, self.base_url)
        self.assertEqual(protected["status"], "clean")

        health = tools.auth_probe({"method": "GET", "path": "/health"}, self.base_url)
        self.assertEqual(health["status"], "not_applicable")

        post_ep = tools.auth_probe({"method": "POST", "path": "/api/Products"}, self.base_url)
        self.assertEqual(post_ep["status"], "not_applicable")

    def test_sqli_probe_skips_parameterless_and_detects_query_and_path_errors(self):
        no_param = tools.sqli_probe({"method": "GET", "path": "/rest/admin/application-version"}, self.base_url)
        self.assertEqual(no_param["status"], "not_applicable")

        q_hit = tools.sqli_probe({"method": "GET", "path": "/rest/products/search", "queryParams": ["q"]}, self.base_url)
        self.assertEqual(q_hit["status"], "finding")
        self.assertEqual(q_hit["findings"][0]["severity"], "high")
        self.assertIn("SQLITE_ERROR", q_hit["findings"][0]["summary"])

        p_hit = tools.sqli_probe({"method": "GET", "path": "/api/Users/{id}"}, self.base_url)
        self.assertEqual(p_hit["status"], "finding")
        self.assertEqual(p_hit["findings"][0]["severity"], "high")

    def test_sensitive_exposure_probe_catches_real_and_ignores_spa_fallback(self):
        out = tools.sensitive_exposure_probe(self.base_url)
        self.assertEqual(out["status"], "finding")
        endpoints = {f["endpoint"] for f in out["findings"]}
        self.assertIn("/ftp", endpoints)
        self.assertIn("/rest/admin/application-configuration", endpoints)
        self.assertIn("/openapi.json", endpoints)
        # SPA fallbacks must NOT be flagged as exposed secrets/metrics.
        self.assertNotIn("/.env", endpoints)
        self.assertNotIn("/.git/HEAD", endpoints)
        self.assertNotIn("/metrics", endpoints)
        # Ensure config values are redacted (only key names stored).
        self.assertNotIn("3000", json.dumps([f for f in out["findings"] if f["endpoint"] == "/rest/admin/application-configuration"]))

    def test_find_issues_logs_skipped_outcomes_and_persists_findings_with_evidence(self):
        logged_steps = []
        recorded_findings = []
        activity_events = []

        with (
            mock.patch("llm.plan_scope_investigation", return_value=(["auth_probe", "sqli_probe", "security_headers_probe"], "mock")),
            mock.patch("agent_memory.log_step", side_effect=lambda *a, **kw: logged_steps.append((a, kw)) or {"ok": True}),
            mock.patch("harness.log_event", side_effect=lambda *a, **kw: activity_events.append((a, kw))),
            mock.patch("harness.record_finding", side_effect=lambda *a, **kw: recorded_findings.append((a, kw))),
        ):
            rc = main.find_issues(
                None,
                "Check /rest/admin/application-version and /api/Products",
                target_url=self.base_url,
                run_id="arun_test",
                session_id="ases_test",
            )

        self.assertEqual(rc, 0)
        # Must record skipped outcomes honestly (e.g., sqli_probe on parameterless routes).
        skipped_calls = [kw for _, kw in logged_steps if kw.get("status") == "skipped"]
        self.assertTrue(skipped_calls, "Expected at least one skipped probe outcome")
        # Must pass run_id and session_id + evidence when recording findings.
        self.assertTrue(recorded_findings)
        for _, kw in recorded_findings:
            self.assertEqual(kw.get("run_id"), "arun_test")
            self.assertEqual(kw.get("session_id"), "ases_test")
            self.assertTrue(kw.get("evidence"))
        # Summary must report unavailable tool groups in standalone mode.
        last_summary = logged_steps[-1][1]["outputSummary"]
        self.assertIn("skipped outcome(s)", last_summary)
        self.assertIn("unavailable in this mode", last_summary)


class PrecisionFixesAndNewProbesTests(unittest.TestCase):
    """Deterministic loopback tests for precision fixes and the 5 new defensive probes."""

    @staticmethod
    def _start_server(handler_cls):
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        return server, f"http://127.0.0.1:{server.server_address[1]}"

    @staticmethod
    def _stop_server(server):
        server.shutdown()
        server.server_close()

    def test_discovery_skips_js_concat_prefix_fragments_but_keeps_authoritative_routes(self):
        js_with_fragments = """
        const a = "/rest/track-order/" + id;
        const b = '/rest/admin/' + path;
        const c = "/rest/user" + suffix;
        const d = "/rest/web3".concat(action);
        const e = ["/rest/products/", id].join("");
        const f = "/rest/real/endpoint";
        const g = `/rest/template/` + x;
        const h = "/rest/admin/settings";
        """

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                return

            def do_GET(self):  # noqa: N802
                if self.path == "/":
                    body = '<!doctype html><html><script src="/bundle.js"></script></html>'.encode()
                    ctype = "text/html"
                elif self.path == "/bundle.js":
                    body = js_with_fragments.encode()
                    ctype = "application/javascript"
                else:
                    body = b"{}"
                    self.send_response(404)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server, base_url = self._start_server(Handler)
        try:
            # Without user_scope/openapi/ast_graph, all fragments are excluded.
            res = discovery.discover_routes(base_url, "Inspect API endpoints")
            paths = {e["path"] for e in res["endpoints"]}
            self.assertIn("/rest/real/endpoint", paths)
            self.assertIn("/rest/admin/settings", paths)
            for frag in ("/rest/track-order", "/rest/admin", "/rest/user", "/rest/web3", "/rest/products", "/rest/template"):
                self.assertNotIn(frag, paths, f"Prefix fragment {frag} should have been skipped")

            # If a path IS explicitly provided in user_scope, it must still be kept.
            res_scoped = discovery.discover_routes(base_url, "Explicitly check /rest/admin")
            scoped_eps = {e["path"]: e["provenance"] for e in res_scoped["endpoints"]}
            self.assertEqual(scoped_eps.get("/rest/admin"), "user_scope")
        finally:
            self._stop_server(server)

    def test_auth_probe_ignores_empty_anonymous_guest_json(self):
        responses = {
            "/rest/user/whoami": (200, {"user": {}}),
            "/rest/empty-obj": (200, {}),
            "/rest/empty-arr": (200, []),
            "/rest/empty-data": (200, {"data": []}),
            "/rest/empty-envelope": (200, {"status": "success", "data": []}),
            "/rest/zero-balance": (200, {"balance": 0}),
            "/rest/real-data": (200, {"data": [{"id": 1, "email": "a@b.test"}]}),
        }

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                return

            def do_GET(self):  # noqa: N802
                if self.path in responses:
                    code, obj = responses[self.path]
                    body = json.dumps(obj).encode()
                else:
                    code, body = 404, b'{"error":"not found"}'
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server, base_url = self._start_server(Handler)
        try:
            for p in ("/rest/user/whoami", "/rest/empty-obj", "/rest/empty-arr", "/rest/empty-data", "/rest/empty-envelope"):
                out = tools.auth_probe({"method": "GET", "path": p}, base_url)
                self.assertEqual(out["status"], "clean", f"Expected clean for {p}, got {out}")
                self.assertEqual(out["reason"], "anonymous/empty guest response")
                self.assertTrue(out["evidence"].get("emptyGuestResponse"))

            # Numeric 0 and real objects must NOT be suppressed as empty guest responses.
            bal = tools.auth_probe({"method": "GET", "path": "/rest/zero-balance"}, base_url)
            self.assertEqual(bal["status"], "finding")
            real = tools.auth_probe({"method": "GET", "path": "/rest/real-data"}, base_url)
            self.assertEqual(real["status"], "finding")
        finally:
            self._stop_server(server)

    def test_cors_probe_detects_reflection_null_and_credentialed_wildcard(self):
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                return

            def do_GET(self):  # noqa: N802
                origin = self.headers.get("Origin", "")
                self.send_response(200)
                if self.path == "/api/reflect":
                    self.send_header("Access-Control-Allow-Origin", origin)
                    self.send_header("Access-Control-Allow-Credentials", "true")
                elif self.path == "/api/null":
                    if origin == "null":
                        self.send_header("Access-Control-Allow-Origin", "null")
                elif self.path == "/api/wild-creds":
                    self.send_header("Access-Control-Allow-Origin", "*")
                    self.send_header("Access-Control-Allow-Credentials", "true")
                elif self.path == "/api/clean":
                    self.send_header("Access-Control-Allow-Origin", "https://trusted.example")
                elif self.path == "/api/spa":
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Access-Control-Allow-Origin", origin)
                    self.end_headers()
                    self.wfile.write(SPA_HTML.encode())
                    return
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"ok":true}')

        server, base_url = self._start_server(Handler)
        try:
            ref = tools.cors_probe(base_url, paths=["/api/reflect"])
            self.assertEqual(ref["status"], "finding")
            issues = {f["evidence"]["issueType"]: f["severity"] for f in ref["findings"]}
            self.assertEqual(issues.get("reflected_origin_with_credentials"), "high")
            self.assertEqual(issues.get("null_origin_with_credentials"), "high")

            nul = tools.cors_probe(base_url, paths=["/api/null"])
            self.assertEqual(nul["status"], "finding")
            self.assertEqual(nul["findings"][0]["evidence"]["issueType"], "null_origin_allowed")
            self.assertEqual(nul["findings"][0]["severity"], "medium")

            wc = tools.cors_probe(base_url, paths=["/api/wild-creds"])
            self.assertEqual(wc["status"], "finding")
            self.assertEqual(wc["findings"][0]["evidence"]["issueType"], "wildcard_cors_with_credentials")
            self.assertEqual(wc["findings"][0]["severity"], "high")

            clean = tools.cors_probe(base_url, paths=["/api/clean", "/api/spa"])
            self.assertEqual(clean["status"], "clean")
        finally:
            self._stop_server(server)

    def test_http_methods_probe_flags_trace_and_unexpected_writes(self):
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                return

            def do_OPTIONS(self):  # noqa: N802
                self.send_response(204)
                if self.path == "/":
                    self.send_header("Allow", "GET, HEAD, OPTIONS")
                elif self.path == "/api/trace":
                    self.send_header("Allow", "GET, HEAD, OPTIONS, TRACE")
                elif self.path == "/rest/products/search":
                    self.send_header("Access-Control-Allow-Methods", "GET, PUT, DELETE")
                elif self.path == "/api/safe":
                    self.send_header("Allow", "GET, HEAD, OPTIONS")
                self.end_headers()

        server, base_url = self._start_server(Handler)
        try:
            trace = tools.http_methods_probe(base_url, paths=["/api/trace", "/rest/products/search"])
            self.assertEqual(trace["status"], "finding")
            by_type = {f["evidence"]["issueType"]: f for f in trace["findings"]}
            self.assertIn("risky_http_method_advertised", by_type)
            self.assertEqual(by_type["risky_http_method_advertised"]["severity"], "medium")
            self.assertIn("unsafe_method_advertised", by_type)
            self.assertEqual(by_type["unsafe_method_advertised"]["severity"], "low")

            clean = tools.http_methods_probe(base_url, paths=["/api/safe"])
            self.assertEqual(clean["status"], "clean")
        finally:
            self._stop_server(server)

    def test_graphql_introspection_probe_exposed_disabled_and_spa_fallback(self):
        class ExposedHandler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                return

            def do_POST(self):  # noqa: N802
                if self.path == "/graphql":
                    body = json.dumps({
                        "data": {
                            "__schema": {
                                "types": [
                                    {"name": "__Schema"},
                                    {"name": "SecretInternalUser"},
                                    {"name": "Query"},
                                ]
                            }
                        }
                    }).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self.send_response(404)
                    self.end_headers()

        class DisabledHandler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                return

            def do_POST(self):  # noqa: N802
                body = json.dumps({"errors": [{"message": "introspection is disabled"}]}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        class SpaFallbackHandler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                return

            def do_POST(self):  # noqa: N802
                body = SPA_HTML.encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        s1, url1 = self._start_server(ExposedHandler)
        s2, url2 = self._start_server(DisabledHandler)
        s3, url3 = self._start_server(SpaFallbackHandler)
        try:
            hit = tools.graphql_introspection_probe(url1)
            self.assertEqual(hit["status"], "finding")
            self.assertEqual(hit["findings"][0]["evidence"]["typeCount"], 3)
            self.assertEqual(hit["findings"][0]["evidence"]["customTypeCount"], 2)
            # Must NOT dump raw type names!
            self.assertNotIn("SecretInternalUser", json.dumps(hit))

            disabled = tools.graphql_introspection_probe(url2)
            self.assertEqual(disabled["status"], "clean")

            absent = tools.graphql_introspection_probe(url3)
            self.assertEqual(absent["status"], "not_applicable")
        finally:
            self._stop_server(s1)
            self._stop_server(s2)
            self._stop_server(s3)

    def test_client_security_probe_detects_missing_sri_sourcemap_debug_and_clean(self):
        vuln_html = (
            '<!doctype html><html><head>'
            '<link rel="stylesheet" href="https://cdn.example.test/style.css">'
            '</head><body>'
            '<script src="https://cdn.example.test/lib.js"></script>'
            '<script src="/app.js"></script>'
            '</body></html>'
        )
        vuln_js = 'const cfg = {"debug": true}; // TODO: remove debug flag\n//# sourceMappingURL=app.js.map\n'
        vuln_map = json.dumps({"version": 3, "mappings": "AAAA,SAAS", "sourcesContent": ["const secretCode = 1;"]})

        clean_html = (
            '<!doctype html><html><head>'
            '<link rel="stylesheet" href="https://cdn.example.test/style.css" integrity="sha384-abc">'
            '</head><body>'
            '<script src="https://cdn.example.test/lib.js" integrity="sha384-def"></script>'
            '<script src="/clean.js"></script>'
            '</body></html>'
        )
        clean_js = "console.log('ready');\n"

        class VulnHandler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                return

            def do_GET(self):  # noqa: N802
                if self.path == "/":
                    code, ctype, body = 200, "text/html", vuln_html.encode()
                elif self.path == "/app.js":
                    code, ctype, body = 200, "application/javascript", vuln_js.encode()
                elif self.path == "/app.js.map":
                    code, ctype, body = 200, "application/json", vuln_map.encode()
                else:
                    code, ctype, body = 404, "text/plain", b"not found"
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        class CleanHandler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                return

            def do_GET(self):  # noqa: N802
                if self.path == "/":
                    code, ctype, body = 200, "text/html", clean_html.encode()
                elif self.path == "/clean.js":
                    code, ctype, body = 200, "application/javascript", clean_js.encode()
                else:
                    # Simulate SPA fallback on .map request (must NOT be flagged!)
                    code, ctype, body = 200, "text/html", clean_html.encode()
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        s_vuln, url_vuln = self._start_server(VulnHandler)
        s_clean, url_clean = self._start_server(CleanHandler)
        try:
            out = tools.client_security_probe(url_vuln)
            self.assertEqual(out["status"], "finding")
            issue_types = {f["evidence"]["issueType"] for f in out["findings"]}
            self.assertIn("missing_sri", issue_types)
            self.assertIn("exposed_source_map", issue_types)
            self.assertIn("client_debug_or_todo_marker", issue_types)
            # Never dump raw source map contents or TODO comments!
            serialized = json.dumps(out)
            self.assertNotIn("secretCode", serialized)
            self.assertNotIn("AAAA,SAAS", serialized)
            self.assertNotIn("remove debug flag", serialized)

            clean = tools.client_security_probe(url_clean)
            self.assertEqual(clean["status"], "clean")
        finally:
            self._stop_server(s_vuln)
            self._stop_server(s_clean)

    def test_error_handling_probe_flags_stack_and_path_leaks_and_ignores_clean_or_spa(self):
        class LeakyHandler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                return

            def do_GET(self):  # noqa: N802
                if self.path.startswith("/api/"):
                    body = b"Error: boom\n    at Object.handle (/usr/src/app/node_modules/express/router.js:12:3)\n"
                    self.send_response(500)
                    self.send_header("Content-Type", "text/plain")
                else:
                    body = b"C:\\Users\\admin\\app\\server.js failed under Express"
                    self.send_response(404)
                    self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        class CleanHandler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                return

            def do_GET(self):  # noqa: N802
                if self.path.startswith("/api/"):
                    body = b'{"error":"not found"}'
                    self.send_response(404)
                    self.send_header("Content-Type", "application/json")
                else:
                    body = SPA_HTML.encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        s_leak, url_leak = self._start_server(LeakyHandler)
        s_clean, url_clean = self._start_server(CleanHandler)
        try:
            leaky = tools.error_handling_probe(url_leak)
            self.assertEqual(leaky["status"], "finding")
            self.assertEqual(leaky["findings"][0]["severity"], "medium")
            self.assertEqual(leaky["findings"][0]["evidence"]["issueType"], "verbose_error_disclosure")
            # Raw paths/usernames must NOT be dumped into findings.
            self.assertNotIn("admin", json.dumps(leaky))
            self.assertNotIn("router.js:12:3", json.dumps(leaky))

            clean = tools.error_handling_probe(url_clean)
            self.assertEqual(clean["status"], "clean")
            self.assertEqual(clean["evidence"]["spaFallbackCount"], 1)
        finally:
            self._stop_server(s_leak)
            self._stop_server(s_clean)

    def test_new_tools_registered_in_tools_menu_and_find_issues(self):
        expected = (
            "cors_probe",
            "http_methods_probe",
            "graphql_introspection_probe",
            "client_security_probe",
            "error_handling_probe",
        )
        for name in expected:
            self.assertIn(name, tools.TOOLS)
            self.assertIn(name, llm.FULL_ARSENAL_MENU)

        class EmptyHandler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                return

            def do_GET(self):  # noqa: N802
                self.send_response(404)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"error":"not found"}')

            def do_OPTIONS(self):  # noqa: N802
                self.send_response(204)
                self.send_header("Allow", "GET, HEAD, OPTIONS")
                self.end_headers()

            def do_POST(self):  # noqa: N802
                self.send_response(404)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"error":"not found"}')

        server, base_url = self._start_server(EmptyHandler)
        logged_steps = []
        try:
            with (
                mock.patch("llm.plan_scope_investigation", return_value=(list(expected), "mock")),
                mock.patch("agent_memory.log_step", side_effect=lambda *a, **kw: logged_steps.append(kw) or {"ok": True}),
                mock.patch("harness.log_event"),
                mock.patch("harness.record_finding"),
            ):
                rc = main.find_issues(
                    None,
                    "Defensive web posture check",
                    target_url=base_url,
                    run_id="arun_new_tools",
                    session_id="ases_new_tools",
                )
            self.assertEqual(rc, 0)
            ran_tools = {kw.get("tool") for kw in logged_steps if kw.get("tool")}
            for name in expected:
                self.assertIn(name, ran_tools)
        finally:
            self._stop_server(server)


if __name__ == "__main__":
    unittest.main()
