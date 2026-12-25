"""Phase 0 UDS IPC stub for ``workers/doc_ingest_worker_py``.

Runtime isolation contract (F1B+ on ``dev-*`` and ``prod-worker-gpu``; zero on ``prod-hub-linux``):
- Run with ``PYTHONDONTWRITEBYTECODE=1`` and ``HF_HUB_OFFLINE=1``.
- Transport: Unix Domain Socket ``nuka-doc-ingest.sock`` (no network egress).
- Sandbox: bounded ``tmpfs`` (``size=4G,noexec,nosuid,nodev``), max 500 MB per file,
  ``max_tasks_per_child = 1`` in B2B.
- Auth: ephemeral CSPRNG session token delivered via protected ``0600`` file or pipe,
  never via ``argv`` or environment variables.
"""

from __future__ import annotations

import hmac
import json
from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel, ConfigDict


class WorkerHealthResponse(BaseModel):
    """Health/capability payload returned over the UDS IPC channel."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    worker: str = "doc_ingest_worker_py"
    version: str = "5.4.0"
    phase: str = "phase0-stub"
    status: str = "ok"
    offline_mode: bool = True
    max_file_bytes: int = 500 * 1024 * 1024
    max_tasks_per_child: int = 1
    trace_id: str | None = None


class IpcRequest(BaseModel):
    """Minimal Phase 0 IPC request envelope."""

    model_config = ConfigDict(extra="forbid")

    op: str
    trace_id: str | None = None
    session_token: str | None = None


@dataclass(frozen=True, slots=True)
class WorkerConfig:
    """Configuration for the isolated document ingestion worker."""

    socket_path: str = "/run/nuka/nuka-doc-ingest.sock"
    max_file_bytes: int = 500 * 1024 * 1024
    max_tasks_per_child: int = 1
    offline_required: bool = True
    expected_token: bytes | None = None


def verify_session_token(provided: str | None, expected: bytes | None) -> bool:
    """Fail-closed constant-time session token check."""
    if not expected or provided is None:
        return False
    return hmac.compare_digest(provided.encode("utf-8"), expected)


def handle_request(raw_payload: bytes, config: WorkerConfig) -> dict[str, Any]:
    """Handle one Phase 0 JSON IPC message with zero network or parser side effects."""
    request = IpcRequest.model_validate_json(raw_payload)
    if not verify_session_token(request.session_token, config.expected_token):
        return {
            "status": "error",
            "error": "unauthorized",
            "trace_id": request.trace_id,
        }

    if request.op == "health":
        response = WorkerHealthResponse(
            offline_mode=config.offline_required,
            max_file_bytes=config.max_file_bytes,
            max_tasks_per_child=config.max_tasks_per_child,
            trace_id=request.trace_id,
        )
        return response.model_dump()

    return {
        "status": "error",
        "error": f"unsupported_op:{request.op}",
        "trace_id": request.trace_id,
    }


def encode_response(payload: dict[str, Any]) -> bytes:
    """Serialize a response dict to compact UTF-8 JSON."""
    return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")


def main() -> int:
    """CLI entry point stub."""
    config = WorkerConfig()
    response = WorkerHealthResponse(
        offline_mode=config.offline_required,
        max_file_bytes=config.max_file_bytes,
        max_tasks_per_child=config.max_tasks_per_child,
    )
    print(encode_response(response.model_dump()).decode("utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
