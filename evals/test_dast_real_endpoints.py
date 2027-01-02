#!/usr/bin/env python3
"""Gate 1 (TDD Red) deterministic DAST tests using loopback-only 127.0.0.1:0 mock server."""

from __future__ import annotations

import http.server
import sys
import threading
import unittest
from pathlib import Path
from typing import Callable
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from evals import dast_real_endpoints as dast

PROTECTED_GET_ROUTES = (
    "/api/v1/rag/documents",
    "/api/v1/l3/actions",
    "/api/v1/devices",
    "/api/v1/audit/epochs",
)
PROTECTED_POST_ROUTES = ("/api/v1/ws/ticket",)


def _make_handler(cfg: dict[str, object]) -> type[http.server.BaseHTTPRequestHandler]:
    class MockNukaReleaseHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def _send_security_headers(self) -> None:
            if not cfg.get("omit_nosniff"):
                self.send_header("X-Content-Type-Options", "nosniff")
            if not cfg.get("omit_no_store"):
                self.send_header("Cache-Control", "no-store")
            if not cfg.get("omit_referrer"):
                self.send_header("Referrer-Policy", "no-referrer")
            if cfg.get("emit_set_cookie"):
                self.send_header("Set-Cookie", "sid=leaked; Path=/")
            if cfg.get("emit_cors"):
                self.send_header("Access-Control-Allow-Origin", "https://evil.example.invalid")

        def _reply(self, status: int, body: bytes = b"", content_type: str = "application/json") -> None:
            self.send_response(status)
            self._send_security_headers()
            if body:
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if body:
                self.wfile.write(body)

        def do_OPTIONS(self) -> None:  # noqa: N802
            self.send_response(204)
            self._send_security_headers()
            if cfg.get("emit_cors_on_options"):
                self.send_header("Access-Control-Allow-Origin", "https://evil.example.invalid")
            self.end_headers()

        def do_POST(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path == "/test/agent-turn":
                status = int(cfg.get("agent_turn_status", 404))
                self._reply(status, b'{"error":"not_found"}')
                return
            if path == "/v1/chat/completions":
                status = int(cfg.get("chat_completions_status", 404))
                self._reply(status, b'{"error":"not_found"}')
                return
            if path in PROTECTED_POST_ROUTES:
                status = int(cfg.get("protected_status", 401))
                self._reply(status, b'{"error":"unauthorized"}')
                return
            self._reply(404, b'{"error":"not_found"}')

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path == "/healthz":
                self._reply(int(cfg.get("healthz_status", 200)), b'{"status":"ok"}')
                return
            if path == "/readyz":
                self._reply(int(cfg.get("readyz_status", 200)), b'{"status":"ready"}')
                return
            if path == "/metrics":
                body = bytes(cfg.get("metrics_body", b"nuka_up 1\n# EOF\n"))
                self._reply(200, body, content_type="text/plain; version=0.0.4")
                return
            if path == "/api/v1/ws":
                status = int(cfg.get("ws_status", 401))
                self._reply(status, b'{"error":"unauthorized"}')
                return
            if path in PROTECTED_GET_ROUTES:
                if path == "/api/v1/l3/actions" and cfg.get("l3_actions_unauth_200"):
                    self._reply(200, b"[]")
                    return
                status = int(cfg.get("protected_status", 401))
                self._reply(status, b'{"error":"unauthorized"}')
                return
            self._reply(404, b'{"error":"not_found"}')

    return MockNukaReleaseHandler


def _start_mock(cfg: dict[str, object]) -> tuple[str, Callable[[], None]]:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(cfg))
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    def stop() -> None:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)

    return f"http://127.0.0.1:{port}", stop


class TestDastRealEndpoints(unittest.TestCase):
    def test_hardened_release_mock_passes_all_checks_exit_0(self) -> None:
        base_url, stop = _start_mock({})
        try:
            rc = dast.run_dast(base_url, base_url, None, None, None)
            self.assertEqual(rc, 0)
        finally:
            stop()

    def test_option_a_cli_loopback_http_and_mtls_args_supported(self) -> None:
        base_url, stop = _start_mock({})
        try:
            old_argv = sys.argv
            try:
                sys.argv = [
                    "dast_real_endpoints.py",
                    "--base-url",
                    base_url,
                    "--health-url",
                    base_url,
                ]
                self.assertEqual(dast.main(), 0)
            finally:
                sys.argv = old_argv
        finally:
            stop()

    def test_eval_harness_exposed_200_fails_closed(self) -> None:
        for cfg, label in (
            ({"agent_turn_status": 200}, "/test/agent-turn 200"),
            ({"chat_completions_status": 200}, "/v1/chat/completions 200"),
        ):
            base_url, stop = _start_mock(cfg)
            try:
                with self.subTest(label=label):
                    self.assertNotEqual(dast.run_dast(base_url, base_url, None, None, None), 0)
            finally:
                stop()

    def test_missing_or_unsafe_security_headers_fail_closed(self) -> None:
        cases = (
            ({"omit_nosniff": True}, "missing nosniff"),
            ({"omit_no_store": True}, "missing no-store"),
            ({"omit_referrer": True}, "missing referrer-policy"),
            ({"emit_set_cookie": True}, "set-cookie present"),
            ({"emit_cors": True}, "cors header present"),
            ({"emit_cors_on_options": True}, "cors header on OPTIONS preflight"),
        )
        for cfg, label in cases:
            base_url, stop = _start_mock(cfg)
            try:
                with self.subTest(label=label):
                    self.assertNotEqual(dast.run_dast(base_url, base_url, None, None, None), 0)
            finally:
                stop()

    def test_unauthenticated_protected_routes_and_ws_fail_closed(self) -> None:
        cases = (
            ({"l3_actions_unauth_200": True}, "/api/v1/l3/actions 200 without auth"),
            ({"protected_status": 200}, "protected /api/v1/* returns 200 without auth"),
            ({"ws_status": 200}, "/api/v1/ws?ticket=fake returns 200"),
        )
        for cfg, label in cases:
            base_url, stop = _start_mock(cfg)
            try:
                with self.subTest(label=label):
                    self.assertNotEqual(dast.run_dast(base_url, base_url, None, None, None), 0)
            finally:
                stop()

    def test_metrics_missing_eof_or_leaking_pii_and_readyz_503_fail_closed(self) -> None:
        cases = (
            ({"metrics_body": b"nuka_up 1\n"}, "/metrics missing # EOF"),
            ({"metrics_body": b'nuka_user{email="victim@example.org"} 1\n# EOF\n'}, "/metrics leaking PII"),
            ({"readyz_status": 503}, "/readyz returning 503"),
        )
        for cfg, label in cases:
            base_url, stop = _start_mock(cfg)
            try:
                with self.subTest(label=label):
                    self.assertNotEqual(dast.run_dast(base_url, base_url, None, None, None), 0)
            finally:
                stop()

    def test_non_loopback_base_url_rejected_fail_closed(self) -> None:
        for bad_url in (
            "http://192.0.2.10:8445",
            "https://example.com",
            "http://0.0.0.0:8445",
        ):
            with (
                self.subTest(base_url=bad_url),
                mock.patch("http.client.HTTPConnection", side_effect=AssertionError("network call attempted")) as http_mock,
                mock.patch("http.client.HTTPSConnection", side_effect=AssertionError("network call attempted")) as https_mock,
            ):
                rc = dast.run_dast(bad_url, None, None, None, None)
                self.assertNotEqual(rc, 0)
                http_mock.assert_not_called()
                https_mock.assert_not_called()

    def test_partial_mtls_client_cert_or_key_fails_closed_exit_2(self) -> None:
        with (
            mock.patch("http.client.HTTPConnection", side_effect=AssertionError("network call attempted")) as http_mock,
            mock.patch("http.client.HTTPSConnection", side_effect=AssertionError("network call attempted")) as https_mock,
        ):
            self.assertEqual(dast.run_dast("https://127.0.0.1:8444", None, None, Path("client.crt"), None), 2)
            self.assertEqual(dast.run_dast("https://127.0.0.1:8444", None, None, None, Path("client.key")), 2)
            http_mock.assert_not_called()
            https_mock.assert_not_called()


if __name__ == "__main__":
    unittest.main()
