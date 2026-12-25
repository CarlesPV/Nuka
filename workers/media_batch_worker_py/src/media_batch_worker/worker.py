"""Phase 0 ephemeral stdio/pipe IPC stub for ``workers/media_batch_worker_py``.

Runtime isolation and privacy contract (F2+):
- Run with ``PYTHONDONTWRITEBYTECODE=1`` and ``HF_HUB_OFFLINE=1``.
- Transport: ephemeral ``stdin``/``stdout`` pipe; process terminates via ``exit()`` after 1 job.
- Privacy default: ``diarization_enabled = False`` until DPIA Art. 9 clears biometric processing.
- Zero persisted speaker embeddings; zero-fill numpy/ctypes buffers prior to exit.
"""

from __future__ import annotations

import ctypes
import json
import sys
from dataclasses import dataclass
from typing import Any

import numpy as np
import numpy.typing as npt
from pydantic import BaseModel, ConfigDict


class WorkerHealthResponse(BaseModel):
    """Health/capability payload returned over stdio."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    worker: str = "media_batch_worker_py"
    version: str = "5.4.0"
    phase: str = "phase0-stub"
    status: str = "ok"
    offline_mode: bool = True
    diarization_enabled: bool = False
    trace_id: str | None = None


class JobRequest(BaseModel):
    """Minimal Phase 0 ephemeral stdio job envelope."""

    model_config = ConfigDict(extra="forbid")

    op: str
    trace_id: str | None = None
    diarize: bool = False


@dataclass(frozen=True, slots=True)
class WorkerConfig:
    """Configuration for the ephemeral batch media worker."""

    diarization_enabled: bool = False
    offline_required: bool = True


def zero_fill_array(buf: npt.NDArray[Any]) -> None:
    """Overwrite a writable NumPy buffer in place with zeros."""
    if not buf.flags.writeable:
        raise ValueError("buffer must be writable to zero-fill")
    buf.fill(0)


def zero_fill_bytearray(buf: bytearray) -> None:
    """Overwrite a mutable bytearray in place with zeros via ctypes.memset."""
    if not buf:
        return
    c_buf = (ctypes.c_char * len(buf)).from_buffer(buf)
    ctypes.memset(ctypes.addressof(c_buf), 0, len(buf))


def handle_request(raw_payload: bytes, config: WorkerConfig) -> dict[str, Any]:
    """Process a single Phase 0 job request with fail-closed diarization gating."""
    request = JobRequest.model_validate_json(raw_payload)
    if request.op == "health":
        return WorkerHealthResponse(
            offline_mode=config.offline_required,
            diarization_enabled=config.diarization_enabled,
            trace_id=request.trace_id,
        ).model_dump()

    if request.op == "diarize":
        if not (config.diarization_enabled and request.diarize):
            return {
                "status": "error",
                "error": "diarization_disabled",
                "trace_id": request.trace_id,
            }
        # Phase 0 stub: allocate and immediately zero-fill an ephemeral buffer.
        scratch = np.zeros(0, dtype=np.float32)
        zero_fill_array(scratch)
        return {
            "status": "ok",
            "segments": [],
            "embeddings_persisted": False,
            "trace_id": request.trace_id,
        }

    return {
        "status": "error",
        "error": f"unsupported_op:{request.op}",
        "trace_id": request.trace_id,
    }


def main() -> int:
    """Ephemeral stdio entry point: handle at most one line and exit."""
    config = WorkerConfig(diarization_enabled=False)
    scratch = bytearray()
    try:
        line = sys.stdin.readline().strip()
        if not line:
            resp = WorkerHealthResponse(
                offline_mode=config.offline_required,
                diarization_enabled=config.diarization_enabled,
            ).model_dump()
        else:
            scratch = bytearray(line.encode("utf-8"))
            resp = handle_request(bytes(scratch), config)
        sys.stdout.write(json.dumps(resp, separators=(",", ":"), sort_keys=True) + "\n")
        sys.stdout.flush()
        return 0
    finally:
        zero_fill_bytearray(scratch)


if __name__ == "__main__":
    raise SystemExit(main())
