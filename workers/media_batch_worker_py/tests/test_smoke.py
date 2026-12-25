"""Phase 0 deterministic smoke tests for ``media_batch_worker_py``."""

from __future__ import annotations

import json

import numpy as np

from media_batch_worker import __version__
from media_batch_worker.worker import (
    WorkerConfig,
    handle_request,
    zero_fill_array,
    zero_fill_bytearray,
)


def test_package_imports_and_default_off() -> None:
    assert __version__ == "5.4.0"
    cfg = WorkerConfig()
    assert cfg.diarization_enabled is False


def test_health_request_returns_ok() -> None:
    raw = json.dumps({"op": "health", "trace_id": "tr-med-001"}).encode("utf-8")
    resp = handle_request(raw, WorkerConfig())
    assert resp["status"] == "ok"
    assert resp["worker"] == "media_batch_worker_py"
    assert resp["diarization_enabled"] is False


def test_diarize_blocked_by_default() -> None:
    raw = json.dumps({"op": "diarize", "diarize": True}).encode("utf-8")
    resp = handle_request(raw, WorkerConfig(diarization_enabled=False))
    assert resp["status"] == "error"
    assert resp["error"] == "diarization_disabled"


def test_zero_fill_helpers() -> None:
    arr = np.array([1.5, -2.5, 3.0], dtype=np.float32)
    zero_fill_array(arr)
    assert np.all(arr == 0.0)

    raw = bytearray(b"ephemeral-secret-bytes")
    zero_fill_bytearray(raw)
    assert raw == bytearray(len(raw))
