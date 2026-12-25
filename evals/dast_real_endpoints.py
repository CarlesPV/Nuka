#!/usr/bin/env python3
"""DAST validator for Nuka v5.4.0 release endpoints (:8443 and optional mTLS :8444).

Checks:
  - eval-harness routes (/test/agent-turn, /v1/chat/completions) return 404 in release.
  - Security headers present: X-Content-Type-Options: nosniff,
    Cache-Control containing no-store, Referrer-Policy: no-referrer.
  - No Set-Cookie headers emitted.
  - CORS disabled (no Access-Control-Allow-Origin: * or reflection of evil Origin).
  - Optional TLS client cert/CA verification for mTLS endpoints.
"""

from __future__ import annotations

import argparse
import http.client
import ssl
import sys
from pathlib import Path
from urllib.parse import urlparse


def _make_ssl_context(ca_cert: Path | None, client_cert: Path | None, client_key: Path | None) -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=str(ca_cert) if ca_cert else None)
    if client_cert and client_key:
        ctx.load_cert_chain(certfile=str(client_cert), keyfile=str(client_key))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    return ctx


def _request(
    base_url: str,
    method: str,
    path: str,
    headers: dict[str, str],
    ssl_ctx: ssl.SSLContext | None,
    timeout: float = 5.0,
) -> tuple[int, dict[str, str], bytes]:
    parsed = urlparse(base_url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    if parsed.scheme == "https":
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(
            host, port, timeout=timeout, context=ssl_ctx
        )
    elif parsed.scheme == "http":
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
    else:
        raise ValueError(f"Unsupported URL scheme: {parsed.scheme}")
    try:
        conn.request(method, path, headers=headers)
        resp = conn.getresponse()
        body = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, body
    finally:
        conn.close()


def check_security_headers(label: str, headers: dict[str, str]) -> list[str]:
    errors: list[str] = []
    if headers.get("x-content-type-options", "").lower() != "nosniff":
        errors.append(f"{label}: missing/invalid X-Content-Type-Options (expected 'nosniff')")
    cache_ctrl = headers.get("cache-control", "").lower()
    if "no-store" not in cache_ctrl:
        errors.append(f"{label}: missing 'no-store' in Cache-Control ({cache_ctrl!r})")
    if headers.get("referrer-policy", "").lower() != "no-referrer":
        errors.append(f"{label}: missing/invalid Referrer-Policy (expected 'no-referrer')")
    if "set-cookie" in headers:
        errors.append(f"{label}: unexpected Set-Cookie header emitted")
    acao = headers.get("access-control-allow-origin", "")
    if acao:
        errors.append(f"{label}: CORS header Access-Control-Allow-Origin should be disabled (got {acao!r})")
    return errors


def run_dast(
    base_url: str,
    health_url: str | None,
    ca_cert: Path | None,
    client_cert: Path | None,
    client_key: Path | None,
) -> int:
    errors: list[str] = []
    ssl_ctx = _make_ssl_context(ca_cert, client_cert, client_key) if base_url.startswith("https://") else None
    evil_origin = "https://evil.example.invalid"

    for path in ("/test/agent-turn", "/v1/chat/completions"):
        try:
            status, headers, _ = _request(
                base_url,
                "POST",
                path,
                headers={"Content-Type": "application/json", "Origin": evil_origin},
                ssl_ctx=ssl_ctx,
            )
        except Exception as exc:
            errors.append(f"POST {path}: request failed: {exc}")
            continue
        if status != 404:
            errors.append(f"POST {path}: expected HTTP 404 in release build, got {status}")
        else:
            print(f"OK: POST {path} -> 404 (eval-harness disabled)")
        errors.extend(check_security_headers(f"POST {path}", headers))

    if health_url:
        h_ctx = _make_ssl_context(ca_cert, client_cert, client_key) if health_url.startswith("https://") else None
        try:
            status, headers, _ = _request(
                health_url,
                "GET",
                "/healthz",
                headers={"Origin": evil_origin},
                ssl_ctx=h_ctx,
            )
            if status != 200:
                errors.append(f"GET {health_url}/healthz: expected 200, got {status}")
            else:
                print(f"OK: GET {health_url}/healthz -> 200")
            errors.extend(check_security_headers("GET /healthz", headers))
        except Exception as exc:
            errors.append(f"GET {health_url}/healthz: request failed: {exc}")

    if errors:
        for err in errors:
            sys.stderr.write(f"FAIL: {err}\n")
        return 1
    print("PASS: DAST release endpoint checks succeeded.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="https://127.0.0.1:8443")
    parser.add_argument("--health-url", default=None, help="Optional :8445 health probe URL")
    parser.add_argument("--ca-cert", type=Path, default=None)
    parser.add_argument("--client-cert", type=Path, default=None)
    parser.add_argument("--client-key", type=Path, default=None)
    args = parser.parse_args()
    return run_dast(args.base_url, args.health_url, args.ca_cert, args.client_cert, args.client_key)


if __name__ == "__main__":
    raise SystemExit(main())
