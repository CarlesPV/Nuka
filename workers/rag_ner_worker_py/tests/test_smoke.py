"""Phase 0 deterministic smoke tests for ``rag_ner_worker_py``."""

from __future__ import annotations

import json

import numpy as np
import onnxruntime as ort
import pytest

from rag_ner_worker import __version__
from rag_ner_worker.server import (
    WorkerConfig,
    encode_response,
    handle_request,
    verify_environment_contract,
)


def test_package_imports_and_version() -> None:
    assert __version__ == "5.4.0"
    assert ort.__version__
    vec = np.array([1.0, 2.0, 3.0], dtype=np.float32)
    assert vec.shape == (3,)


def test_health_request_returns_ok() -> None:
    config = WorkerConfig(expected_token=b"test-token-value")
    raw = json.dumps(
        {"op": "health", "trace_id": "tr-001", "session_token": "test-token-value"}
    ).encode("utf-8")
    resp = handle_request(raw, config)
    assert resp["status"] == "ok"
    assert resp["worker"] == "rag_ner_worker_py"
    assert resp["torch_loaded"] is False
    assert resp["trace_id"] == "tr-001"
    encoded = encode_response(resp)
    assert json.loads(encoded)["status"] == "ok"


def test_invalid_token_rejected() -> None:
    config = WorkerConfig(expected_token=b"expected")
    raw = json.dumps({"op": "health", "session_token": "wrong"}).encode("utf-8")
    resp = handle_request(raw, config)
    assert resp["status"] == "error"
    assert resp["error"] == "unauthorized"


def test_missing_expected_token_fails_closed() -> None:
    config = WorkerConfig()
    raw = json.dumps({"op": "health", "session_token": "anything"}).encode("utf-8")
    resp = handle_request(raw, config)
    assert resp["status"] == "error"
    assert resp["error"] == "unauthorized"


def test_unsupported_op_rejected() -> None:
    config = WorkerConfig(expected_token=b"test-token-value")
    raw = json.dumps({"op": "network_fetch", "session_token": "test-token-value"}).encode("utf-8")
    resp = handle_request(raw, config)
    assert resp["status"] == "error"
    assert resp["error"] == "unsupported_op:network_fetch"


def test_environment_contract_flags(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PYTHONDONTWRITEBYTECODE", "1")
    monkeypatch.setenv("HF_HUB_OFFLINE", "1")
    flags = verify_environment_contract()
    assert flags == {"no_bytecode": True, "hf_offline": True}
