"""Phase 0 UDS IPC stub for ``workers/rag_ner_worker_py``.

Runtime isolation contract (F1B+ under bwrap + AppArmor + seccomp + cgroup v2):
- Run with ``PYTHONDONTWRITEBYTECODE=1`` and ``HF_HUB_OFFLINE=1``.
- Transport: Unix Domain Socket ``nuka-rag-ner.sock`` (no TCP/network egress).
- Auth: ephemeral CSPRNG session token delivered via protected ``0600`` file or pipe,
  never via ``argv`` or environment variables.
- Models (lazy-loaded CPU-only ONNX INT8, zero torch):
  - ``Qwen3-Embedding-0.6B`` (MRL 768d + L2 renorm)
  - ``BAAI/bge-reranker-v2-m3``
  - F2: ``fastino/gliner2-privacy-filter-PII-multi`` (offline ONNX export)
"""

from __future__ import annotations

import hmac
import json
import os
from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class WorkerHealthResponse(BaseModel):
    """Health/capability payload returned over the UDS IPC channel."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    worker: str = "rag_ner_worker_py"
    version: str = "5.4.0"
    phase: str = "phase0-stub"
    status: str = "ok"
    offline_mode: bool = True
    torch_loaded: bool = False
    models_loaded: list[str] = Field(default_factory=list)
    trace_id: str | None = None


class IpcRequest(BaseModel):
    """Minimal Phase 0 IPC request envelope."""

    model_config = ConfigDict(extra="forbid")

    op: str
    trace_id: str | None = None
    session_token: str | None = None


@dataclass(frozen=True, slots=True)
class WorkerConfig:
    """Configuration for the isolated RAG/NER UDS worker."""

    socket_path: str = "/run/nuka/nuka-rag-ner.sock"
    offline_required: bool = True
    expected_token: bytes | None = None


def verify_environment_contract() -> dict[str, bool]:
    """Report whether the recommended offline/bytecode env flags are set."""
    return {
        "no_bytecode": os.environ.get("PYTHONDONTWRITEBYTECODE") == "1",
        "hf_offline": os.environ.get("HF_HUB_OFFLINE") == "1",
    }


def verify_session_token(provided: str | None, expected: bytes | None) -> bool:
    """Fail-closed constant-time session token check."""
    if not expected or provided is None:
        return False
    return hmac.compare_digest(provided.encode("utf-8"), expected)


def handle_request(raw_payload: bytes, config: WorkerConfig) -> dict[str, Any]:
    """Handle one Phase 0 JSON IPC message with zero network or model I/O."""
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
    """CLI entry point stub.

    Full UDS listener loop is wired in F1B alongside ``bwrap``/AppArmor profiles.
    """
    config = WorkerConfig()
    response = WorkerHealthResponse(
        offline_mode=config.offline_required,
        trace_id=None,
    )
    print(encode_response(response.model_dump()).decode("utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
