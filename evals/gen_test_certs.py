#!/usr/bin/env python3
"""Generate ephemeral self-signed TLS/mTLS certificates for local DAST (:8443 / :8444).

Uses the system `openssl` CLI (zero runtime Python crypto dependency in Phase 0).
Generated certificates are strictly QA-only and MUST stay outside Git (e.g. evals/reports/certs/).
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path


def _run_openssl(args: list[str]) -> None:
    cmd = ["openssl", *args]
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"openssl failed ({res.returncode}): {res.stderr.strip()}")


def _chmod_owner_only(path: Path) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def generate_ephemeral_mtls_certs(out_dir: Path, days: int = 1) -> dict[str, Path]:
    if shutil.which("openssl") is None:
        raise RuntimeError("openssl binary not found on PATH.")
    if days < 1 or days > 7:
        raise ValueError("Ephemeral QA certificates must have validity between 1 and 7 days.")

    out_dir.mkdir(parents=True, exist_ok=True)
    ca_key = out_dir / "ca.key"
    ca_crt = out_dir / "ca.crt"
    srv_key = out_dir / "server.key"
    srv_csr = out_dir / "server.csr"
    srv_ext = out_dir / "server.ext"
    srv_crt = out_dir / "server.crt"
    cli_key = out_dir / "client.key"
    cli_csr = out_dir / "client.csr"
    cli_ext = out_dir / "client.ext"
    cli_crt = out_dir / "client.crt"

    # ECDSA P-256 ephemeral QA CA.
    _run_openssl(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(ca_key)])
    _run_openssl(
        [
            "req", "-x509", "-new", "-nodes",
            "-key", str(ca_key),
            "-sha256", "-days", str(days),
            "-subj", "/CN=Nuka-QA-Ephemeral-CA/O=Nuka-DAST-Only",
            "-out", str(ca_crt),
        ]
    )

    # Server leaf certificate for 127.0.0.1 / localhost (:8443 and :8444).
    _run_openssl(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(srv_key)])
    _run_openssl(
        [
            "req", "-new",
            "-key", str(srv_key),
            "-subj", "/CN=127.0.0.1/O=Nuka-DAST-Only",
            "-out", str(srv_csr),
        ]
    )
    srv_ext.write_text(
        "\n".join(
            [
                "basicConstraints=CA:FALSE",
                "keyUsage=critical,digitalSignature,keyEncipherment",
                "extendedKeyUsage=serverAuth",
                "subjectAltName=IP:127.0.0.1,DNS:localhost",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    _run_openssl(
        [
            "x509", "-req",
            "-in", str(srv_csr),
            "-CA", str(ca_crt),
            "-CAkey", str(ca_key),
            "-CAcreateserial",
            "-out", str(srv_crt),
            "-days", str(days),
            "-sha256",
            "-extfile", str(srv_ext),
        ]
    )

    # Client leaf certificate for mTLS :8444.
    _run_openssl(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(cli_key)])
    _run_openssl(
        [
            "req", "-new",
            "-key", str(cli_key),
            "-subj", "/CN=nuka-hub-dast-client/O=Nuka-DAST-Only",
            "-out", str(cli_csr),
        ]
    )
    cli_ext.write_text(
        "\n".join(
            [
                "basicConstraints=CA:FALSE",
                "keyUsage=critical,digitalSignature",
                "extendedKeyUsage=clientAuth",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    _run_openssl(
        [
            "x509", "-req",
            "-in", str(cli_csr),
            "-CA", str(ca_crt),
            "-CAkey", str(ca_key),
            "-CAcreateserial",
            "-out", str(cli_crt),
            "-days", str(days),
            "-sha256",
            "-extfile", str(cli_ext),
        ]
    )

    for tmp_file in (srv_csr, srv_ext, cli_csr, cli_ext, out_dir / "ca.srl"):
        if tmp_file.exists():
            tmp_file.unlink()
    for key_file in (ca_key, srv_key, cli_key):
        _chmod_owner_only(key_file)

    return {
        "ca_cert": ca_crt,
        "ca_key": ca_key,
        "server_cert": srv_crt,
        "server_key": srv_key,
        "client_cert": cli_crt,
        "client_key": cli_key,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=Path, default=Path("evals/reports/certs"))
    parser.add_argument("--days", type=int, default=1)
    args = parser.parse_args()
    try:
        paths = generate_ephemeral_mtls_certs(args.out_dir, args.days)
    except Exception as exc:
        sys.stderr.write(f"FAIL: {exc}\n")
        return 1
    for name, path in paths.items():
        print(f"{name}={path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
