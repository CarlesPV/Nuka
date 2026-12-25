"""Phase 0 deterministic smoke tests for ``doc_ingest_worker_py``."""

from __future__ import annotations

import json

import charset_normalizer

from doc_ingest_worker import __version__
from doc_ingest_worker.server import WorkerConfig, handle_request


def test_package_imports_and_version() -> None:
    assert __version__ == "5.4.0"
    assert charset_normalizer.__version__


def test_health_request_returns_ok() -> None:
    config = WorkerConfig(expected_token=b"doc-token")
    raw = json.dumps(
        {"op": "health", "trace_id": "tr-doc-001", "session_token": "doc-token"}
    ).encode("utf-8")
    resp = handle_request(raw, config)
    assert resp["status"] == "ok"
    assert resp["worker"] == "doc_ingest_worker_py"
    assert resp["max_tasks_per_child"] == 1
    assert resp["max_file_bytes"] == 500 * 1024 * 1024


def test_invalid_token_rejected() -> None:
    config = WorkerConfig(expected_token=b"doc-token")
    raw = json.dumps({"op": "health", "session_token": "bad"}).encode("utf-8")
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
    config = WorkerConfig(expected_token=b"doc-token")
    raw = json.dumps({"op": "fetch_url", "session_token": "doc-token"}).encode("utf-8")
    resp = handle_request(raw, config)
    assert resp["status"] == "error"
    assert resp["error"] == "unsupported_op:fetch_url"
