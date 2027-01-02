#!/usr/bin/env python3
"""DAST validator for Nuka v5.4.0 release endpoints.

Supports Option A loopback HTTP (e.g. http://127.0.0.1:8445 for F1B) and
HTTPS/mTLS (--ca-cert/--client-cert/--client-key for :8443/:8444 in F3+).

Enforces:
  - Strict loopback-only host validation BEFORE opening any socket (127.0.0.1, ::1, localhost).
  - Bounded response reads (<= 1 MiB) and zero redirect following.
  - eval-harness routes (/test/agent-turn, /v1/chat/completions) return 404 in release.
  - /healthz and /readyz return 200; /metrics returns 200, ends with '# EOF\\n', and leaks zero PII/secrets.
  - Unauthenticated and invalid-PASETO requests return 401 across protected /api/v1/* routes.
  - GET /api/v1/ws?ticket=fake returns 401.
  - OPTIONS preflight with evil Origin emits zero Access-Control-Allow-Origin.
  - Security headers present: X-Content-Type-Options: nosniff, Cache-Control containing no-store,
    Referrer-Policy: no-referrer, zero Set-Cookie, zero Access-Control-Allow-Origin, and HSTS on https://.
"""

from __future__ import annotations

import argparse
import http.client
import re
import ssl
import sys
from pathlib import Path
from urllib.parse import urlparse

MAX_RESPONSE_BYTES = 1024 * 1024
ALLOWED_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
PROTECTED_GET_ROUTES = (
    "/api/v1/rag/documents",
    "/api/v1/l3/actions",
    "/api/v1/devices",
    "/api/v1/audit/epochs",
)
PROTECTED_POST_ROUTES = ("/api/v1/ws/ticket",)
INVALID_PASETO_HEADER = "Bearer v4.public.EXAMPLE_invalid_dast_token"
_METRICS_SECRET_RE = re.compile(
    r"(?:v4\.public\.|NUKA_CANARY|Authorization:|-----BEGIN\s+[A-Z ]*PRIVATE KEY-----)",
    re.IGNORECASE,
)


def _validate_loopback_url(url: str, label: str) -> tuple[str, str, int]:
    """Validate URL is http/https and strictly targets a loopback host before any socket open."""
    if not isinstance(url, str) or not url.strip():
        raise ValueError(f"{label}: URL must be a non-empty string")
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"{label}: unsupported URL scheme {parsed.scheme!r} (expected http or https)")
    host = (parsed.hostname or "").lower()
    if host not in ALLOWED_LOOPBACK_HOSTS:
        raise ValueError(
            f"{label}: non-loopback host {parsed.hostname!r} rejected fail-closed "
            f"(allowed: {sorted(ALLOWED_LOOPBACK_HOSTS)})"
        )
    if parsed.username or parsed.password:
        raise ValueError(f"{label}: embedded credentials in URL are forbidden")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return parsed.scheme, host, port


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
    scheme, host, port = _validate_loopback_url(base_url, "request")
    if scheme == "https":
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(
            host, port, timeout=timeout, context=ssl_ctx
        )
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request(method, path, headers=headers)
        resp = conn.getresponse()
        body = resp.read(MAX_RESPONSE_BYTES + 1)
        if len(body) > MAX_RESPONSE_BYTES:
            raise ValueError(f"response body from {method} {path} exceeded {MAX_RESPONSE_BYTES} bytes")
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, body
    finally:
        conn.close()


def check_security_headers(label: str, headers: dict[str, str], *, require_hsts: bool = False) -> list[str]:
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
    if require_hsts:
        hsts = headers.get("strict-transport-security", "").lower()
        if "max-age=" not in hsts:
            errors.append(f"{label}: missing/invalid Strict-Transport-Security header on HTTPS endpoint ({hsts!r})")
    return errors


def _check_metrics_body(body: bytes) -> list[str]:
    errors: list[str] = []
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError as exc:
        return [f"GET /metrics: non-UTF-8 response body: {exc}"]
    if not text.endswith("# EOF\n"):
        errors.append("GET /metrics: OpenMetrics response must end with '# EOF\\n'")
    if "@" in text:
        errors.append("GET /metrics: potential email/PII character '@' leaked in metrics output")
    if _METRICS_SECRET_RE.search(text):
        errors.append("GET /metrics: potential secret/token pattern leaked in metrics output")
    return errors


def run_dast(
    base_url: str,
    health_url: str | None,
    ca_cert: Path | None,
    client_cert: Path | None,
    client_key: Path | None,
) -> int:
    # Strict loopback-only validation BEFORE opening any connection.
    if (client_cert is None) != (client_key is None):
        sys.stderr.write(
            "FAIL-CLOSED: both --client-cert and --client-key must be supplied together for mTLS.\n"
        )
        return 2

    try:
        base_scheme, _, _ = _validate_loopback_url(base_url, "base-url")
        health_scheme = ""
        if health_url is not None:
            health_scheme, _, _ = _validate_loopback_url(health_url, "health-url")
    except ValueError as exc:
        sys.stderr.write(f"FAIL-CLOSED: {exc}\n")
        return 2

    errors: list[str] = []
    base_is_https = base_scheme == "https"
    ssl_ctx = _make_ssl_context(ca_cert, client_cert, client_key) if base_is_https else None
    evil_origin = "https://evil.example.invalid"

    # 1. eval-harness routes must be absent (404) in release.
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
        errors.extend(check_security_headers(f"POST {path}", headers, require_hsts=base_is_https))

    # 2. Protected /api/v1/* routes must return 401 when unauthenticated and with invalid PASETO.
    auth_probes = (
        ("unauth", {}),
        ("invalid-paseto", {"Authorization": INVALID_PASETO_HEADER}),
    )
    for route_method, routes in (("GET", PROTECTED_GET_ROUTES), ("POST", PROTECTED_POST_ROUTES)):
        for path in routes:
            for probe_label, extra_hdrs in auth_probes:
                hdrs = {"Origin": evil_origin, **extra_hdrs}
                if route_method == "POST":
                    hdrs["Content-Type"] = "application/json"
                try:
                    status, headers, _ = _request(base_url, route_method, path, headers=hdrs, ssl_ctx=ssl_ctx)
                except Exception as exc:
                    errors.append(f"{route_method} {path} ({probe_label}): request failed: {exc}")
                    continue
                if status != 401:
                    errors.append(
                        f"{route_method} {path} ({probe_label}): expected HTTP 401, got {status}"
                    )
                else:
                    print(f"OK: {route_method} {path} ({probe_label}) -> 401")
                errors.extend(
                    check_security_headers(
                        f"{route_method} {path} ({probe_label})",
                        headers,
                        require_hsts=base_is_https,
                    )
                )

    # 3. WebSocket upgrade with forged ticket must return 401.
    try:
        status, headers, _ = _request(
            base_url,
            "GET",
            "/api/v1/ws?ticket=fake",
            headers={"Origin": evil_origin},
            ssl_ctx=ssl_ctx,
        )
        if status != 401:
            errors.append(f"GET /api/v1/ws?ticket=fake: expected HTTP 401, got {status}")
        else:
            print("OK: GET /api/v1/ws?ticket=fake -> 401")
        errors.extend(
            check_security_headers("GET /api/v1/ws?ticket=fake", headers, require_hsts=base_is_https)
        )
    except Exception as exc:
        errors.append(f"GET /api/v1/ws?ticket=fake: request failed: {exc}")

    # 4. OPTIONS preflight with evil Origin must emit zero Access-Control-Allow-Origin.
    try:
        status, headers, _ = _request(
            base_url,
            "OPTIONS",
            "/api/v1/rag/documents",
            headers={
                "Origin": evil_origin,
                "Access-Control-Request-Method": "GET",
            },
            ssl_ctx=ssl_ctx,
        )
        if headers.get("access-control-allow-origin", ""):
            errors.append(
                f"OPTIONS /api/v1/rag/documents: CORS header must be absent "
                f"(got {headers.get('access-control-allow-origin')!r})"
            )
        else:
            print(f"OK: OPTIONS /api/v1/rag/documents -> {status} (zero CORS reflection)")
        errors.extend(
            check_security_headers("OPTIONS /api/v1/rag/documents", headers, require_hsts=base_is_https)
        )
    except Exception as exc:
        errors.append(f"OPTIONS /api/v1/rag/documents: request failed: {exc}")

    # 5. Loopback health, readiness, and OpenMetrics checks.
    if health_url:
        h_is_https = health_scheme == "https"
        h_ctx = _make_ssl_context(ca_cert, client_cert, client_key) if h_is_https else None
        for probe_path in ("/healthz", "/readyz"):
            try:
                status, headers, _ = _request(
                    health_url,
                    "GET",
                    probe_path,
                    headers={"Origin": evil_origin},
                    ssl_ctx=h_ctx,
                )
                if status != 200:
                    errors.append(f"GET {health_url}{probe_path}: expected 200, got {status}")
                else:
                    print(f"OK: GET {health_url}{probe_path} -> 200")
                errors.extend(
                    check_security_headers(f"GET {probe_path}", headers, require_hsts=h_is_https)
                )
            except Exception as exc:
                errors.append(f"GET {health_url}{probe_path}: request failed: {exc}")

        try:
            status, headers, body = _request(
                health_url,
                "GET",
                "/metrics",
                headers={"Origin": evil_origin},
                ssl_ctx=h_ctx,
            )
            if status != 200:
                errors.append(f"GET {health_url}/metrics: expected 200, got {status}")
            else:
                print(f"OK: GET {health_url}/metrics -> 200")
                errors.extend(_check_metrics_body(body))
            errors.extend(
                check_security_headers("GET /metrics", headers, require_hsts=h_is_https)
            )
        except Exception as exc:
            errors.append(f"GET {health_url}/metrics: request failed: {exc}")

    if errors:
        for err in errors:
            sys.stderr.write(f"FAIL: {err}\n")
        return 1
    print("PASS: DAST release endpoint checks succeeded.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="https://127.0.0.1:8443")
    parser.add_argument("--health-url", default=None, help="Optional :8445 loopback health/metrics probe URL")
    parser.add_argument("--ca-cert", type=Path, default=None)
    parser.add_argument("--client-cert", type=Path, default=None)
    parser.add_argument("--client-key", type=Path, default=None)
    args = parser.parse_args()
    return run_dast(args.base_url, args.health_url, args.ca_cert, args.client_cert, args.client_key)


if __name__ == "__main__":
    raise SystemExit(main())
