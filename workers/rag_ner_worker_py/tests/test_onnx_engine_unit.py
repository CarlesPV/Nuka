"""Unit tests for ONNX backends and edge-case branches in ``rag_ner_worker``.

Uses mocked ``onnxruntime.InferenceSession`` objects (zero network, zero model downloads)
to verify MRL 768d slicing, masked mean pooling, L2 normalization, sigmoid clamping,
vocab encoding, and fail-closed validation paths.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import socket
import threading
from pathlib import Path
from typing import Any
from unittest.mock import patch

import numpy as np
import pytest

from rag_ner_worker.onnx_engine import (
    EMBEDDING_DIM,
    DeterministicHashEmbeddingBackend,
    DeterministicOverlapRerankBackend,
    LazyModelManager,
    OnnxEmbeddingBackend,
    OnnxRerankBackend,
    _encode_text,
    _load_simple_vocab,
    _sigmoid_clamped,
    verify_artifact_sha256,
)
from rag_ner_worker.server import (
    MAX_FRAME_BYTES,
    RagUdsServer,
    WorkerConfig,
    handle_request,
    load_session_token_strict,
)


class _FakeInput:
    def __init__(self, name: str) -> None:
        self.name = name


class _FakeSession:
    """Minimal fake matching ``onnxruntime.InferenceSession`` interface."""

    def __init__(self, input_names: list[str], output: np.ndarray[Any, Any]) -> None:
        self._inputs = [_FakeInput(name) for name in input_names]
        self._output = output
        self.last_feed: dict[str, Any] = {}

    def get_inputs(self) -> list[_FakeInput]:
        return self._inputs

    def run(self, _output_names: Any, feed: dict[str, Any]) -> list[np.ndarray[Any, Any]]:
        self.last_feed = feed
        return [self._output]


def _make_pinned_fixture(tmp_path: Path, artifact_id: str) -> tuple[Path, Path]:
    model_bytes = f"model-fixture-{artifact_id}".encode()
    model_path = tmp_path / f"{artifact_id}.onnx"
    model_path.write_bytes(model_bytes)
    lock_path = tmp_path / "models.lock.json"
    lock_path.write_text(
        json.dumps(
            {
                "schema_version": "5.4.0",
                "artifacts": [
                    {
                        "id": artifact_id,
                        "path": f"models/{artifact_id}.onnx",
                        "sha256": hashlib.sha256(model_bytes).hexdigest(),
                        "format": "onnx",
                        "license": "Apache-2.0",
                        "phase": "F1B",
                        "status": "pinned",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    return lock_path, model_path


def _token(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()[:32]


def test_verify_artifact_sha256_edge_cases(tmp_path: Path) -> None:
    model_path = tmp_path / "m.onnx"
    model_path.write_bytes(b"abc")
    bad_lock = tmp_path / "bad.json"

    bad_lock.write_text("[]", encoding="utf-8")
    with pytest.raises(ValueError):
        verify_artifact_sha256(bad_lock, "x", model_path)

    bad_lock.write_text(json.dumps({"artifacts": "not-a-list"}), encoding="utf-8")
    with pytest.raises(ValueError):
        verify_artifact_sha256(bad_lock, "x", model_path)

    bad_lock.write_text(
        json.dumps({"artifacts": [{"id": "x", "sha256": 123, "status": "pinned"}]}),
        encoding="utf-8",
    )
    with pytest.raises(ValueError):
        verify_artifact_sha256(bad_lock, "x", model_path)

    subdir = tmp_path / "dir_as_model"
    subdir.mkdir()
    good_lock, _ = _make_pinned_fixture(tmp_path, "dir-art")
    with pytest.raises(ValueError):
        verify_artifact_sha256(good_lock, "dir-art", subdir)


def test_vocab_loading_and_encoding(tmp_path: Path) -> None:
    assert _load_simple_vocab(None) is None
    assert _load_simple_vocab(tmp_path / "missing.json") is None

    bad_tok = tmp_path / "bad_tok.json"
    bad_tok.write_text("[]", encoding="utf-8")
    assert _load_simple_vocab(bad_tok) is None

    bad_tok.write_text(json.dumps({"model": "x"}), encoding="utf-8")
    assert _load_simple_vocab(bad_tok) is None

    bad_tok.write_text(json.dumps({"model": {"vocab": "x"}}), encoding="utf-8")
    assert _load_simple_vocab(bad_tok) is None

    good_tok = tmp_path / "tokenizer.json"
    good_tok.write_text(
        json.dumps({"model": {"vocab": {"<unk>": 0, "nuka": 5, "vault": 9, "bad": True}}}),
        encoding="utf-8",
    )
    vocab = _load_simple_vocab(good_tok)
    assert vocab == {"<unk>": 0, "nuka": 5, "vault": 9}
    assert _encode_text("Nuka secret vault", vocab, 8) == [5, 0, 9]
    assert _encode_text("", vocab, 8) == [0]
    assert _encode_text("ab", None, 8) == [98, 99]
    assert _encode_text("", None, 8) == [0]


def test_onnx_embedding_backend_3d_2d_and_errors(tmp_path: Path) -> None:
    lock_path, model_path = _make_pinned_fixture(tmp_path, "emb-art")
    tok_path = tmp_path / "tokenizer.json"
    tok_path.write_text(
        json.dumps({"model": {"vocab": {"<unk>": 0, "hello": 2}}}),
        encoding="utf-8",
    )

    with pytest.raises(ValueError):
        OnnxEmbeddingBackend(model_path, lock_path, "emb-art", max_length=0)

    # 3D hidden state (B=2, L=3, D=800) -> mean-pooled, MRL sliced to 768, L2-normalized.
    hidden = np.ones((2, 3, 800), dtype=np.float32)
    hidden[1, 0, :] = 2.0
    fake_3d = _FakeSession(["input_ids", "attention_mask", "token_type_ids"], hidden)
    with patch("onnxruntime.InferenceSession", return_value=fake_3d):
        backend = OnnxEmbeddingBackend(
            model_path,
            lock_path,
            "emb-art",
            tokenizer_path=tok_path,
        )
        vecs = backend.embed(["hello", "world"])
    assert len(vecs) == 2
    assert len(vecs[0]) == EMBEDDING_DIM
    assert "token_type_ids" in fake_3d.last_feed
    assert math.isclose(math.sqrt(sum(v * v for v in vecs[0])), 1.0, rel_tol=1e-5)

    # 2D pooled output (B=1, D=768).
    pooled = np.full((1, EMBEDDING_DIM), 0.5, dtype=np.float32)
    fake_2d = _FakeSession(["input_ids"], pooled)
    with patch("onnxruntime.InferenceSession", return_value=fake_2d):
        backend = OnnxEmbeddingBackend(model_path, lock_path, "emb-art")
        vecs_2d = backend.embed(["single"])
    assert len(vecs_2d) == 1
    assert len(vecs_2d[0]) == EMBEDDING_DIM

    # Invalid output rank.
    fake_1d = _FakeSession(["input_ids"], np.ones((4,), dtype=np.float32))
    with patch("onnxruntime.InferenceSession", return_value=fake_1d):
        backend = OnnxEmbeddingBackend(model_path, lock_path, "emb-art")
        with pytest.raises(ValueError):
            backend.embed(["x"])

    # Too narrow embedding dim.
    fake_narrow = _FakeSession(["input_ids"], np.ones((1, 128), dtype=np.float32))
    with patch("onnxruntime.InferenceSession", return_value=fake_narrow):
        backend = OnnxEmbeddingBackend(model_path, lock_path, "emb-art")
        with pytest.raises(ValueError):
            backend.embed(["x"])

    # Non-finite and zero-norm rows.
    nan_out = np.full((1, EMBEDDING_DIM), np.nan, dtype=np.float32)
    with patch("onnxruntime.InferenceSession", return_value=_FakeSession(["input_ids"], nan_out)):
        backend = OnnxEmbeddingBackend(model_path, lock_path, "emb-art")
        with pytest.raises(ValueError):
            backend.embed(["x"])

    zero_out = np.zeros((1, EMBEDDING_DIM), dtype=np.float32)
    with patch("onnxruntime.InferenceSession", return_value=_FakeSession(["input_ids"], zero_out)):
        backend = OnnxEmbeddingBackend(model_path, lock_path, "emb-art")
        with pytest.raises(ValueError):
            backend.embed(["x"])


def test_onnx_rerank_backend_and_sigmoid(tmp_path: Path) -> None:
    assert _sigmoid_clamped(0.0) == 0.5
    assert 0.99 < _sigmoid_clamped(10.0) <= 1.0
    assert 0.0 <= _sigmoid_clamped(-10.0) < 0.01
    with pytest.raises(ValueError):
        _sigmoid_clamped(float("nan"))

    lock_path, model_path = _make_pinned_fixture(tmp_path, "rr-art")
    with pytest.raises(ValueError):
        OnnxRerankBackend(model_path, lock_path, "rr-art", max_length=0)

    logits = np.array([[-3.0], [4.0]], dtype=np.float32)
    fake_rr = _FakeSession(["input_ids", "attention_mask", "token_type_ids"], logits)
    with patch("onnxruntime.InferenceSession", return_value=fake_rr):
        backend = OnnxRerankBackend(model_path, lock_path, "rr-art")
        scores = backend.score("query", ["bad doc", "good doc"])
    assert len(scores) == 2
    assert 0.0 <= scores[0] < scores[1] <= 1.0
    assert "token_type_ids" in fake_rr.last_feed


def test_deterministic_backends_empty_inputs_and_manager_validation() -> None:
    emb_backend = DeterministicHashEmbeddingBackend()
    empty_vecs = emb_backend.embed(["   "])
    assert len(empty_vecs[0]) == EMBEDDING_DIM

    rr_backend = DeterministicOverlapRerankBackend()
    assert rr_backend.score("!!!", ["a", "b"]) == [0.0, 0.0]

    with pytest.raises(ValueError):
        LazyModelManager(lambda: emb_backend, lambda: rr_backend, idle_ttl_secs=0.0)

    manager = LazyModelManager(lambda: emb_backend, lambda: rr_backend)
    with pytest.raises(ValueError):
        manager.embed(["   "])
    with pytest.raises(ValueError):
        manager.rerank("  ", ["cand"])
    with pytest.raises(ValueError):
        manager.unload("unknown")

    class _BadEmb:
        def embed(self, _texts: list[str]) -> list[list[float]]:
            return [[0.0] * 10]

    class _BadEmbCount:
        def embed(self, _texts: list[str]) -> list[list[float]]:
            return []

    class _BadEmbNan:
        def embed(self, _texts: list[str]) -> list[list[float]]:
            return [[float("nan")] * EMBEDDING_DIM]

    class _BadRerank:
        def score(self, _query: str, _candidates: list[str]) -> list[float]:
            return [1.5]

    class _BadRerankCount:
        def score(self, _query: str, _candidates: list[str]) -> list[float]:
            return []

    with pytest.raises(ValueError):
        LazyModelManager(lambda: _BadEmb(), lambda: rr_backend).embed(["hi"])
    with pytest.raises(ValueError):
        LazyModelManager(lambda: _BadEmbCount(), lambda: rr_backend).embed(["hi"])
    with pytest.raises(ValueError):
        LazyModelManager(lambda: _BadEmbNan(), lambda: rr_backend).embed(["hi"])
    with pytest.raises(ValueError):
        LazyModelManager(lambda: emb_backend, lambda: _BadRerank()).rerank("q", ["c"])
    with pytest.raises(ValueError):
        LazyModelManager(lambda: emb_backend, lambda: _BadRerankCount()).rerank("q", ["c"])


def test_server_single_text_interop_and_error_paths(tmp_path: Path) -> None:
    tok = _token("server-edge")
    cfg = WorkerConfig(expected_token=tok.encode("ascii"))
    manager = LazyModelManager(
        DeterministicHashEmbeddingBackend,
        DeterministicOverlapRerankBackend,
    )

    # Single-trailing-CRLF token file is accepted cleanly.
    tok_file = tmp_path / "t.tok"
    tok_file.write_bytes(tok.encode("ascii") + b"\r\n")
    os.chmod(tok_file, 0o600)
    assert load_session_token_strict(tok_file) == tok.encode("ascii")

    # Single-trailing-LF token file is accepted cleanly.
    tok_lf = tmp_path / "t_lf.tok"
    tok_lf.write_bytes(tok.encode("ascii") + b"\n")
    os.chmod(tok_lf, 0o600)
    assert load_session_token_strict(tok_lf) == tok.encode("ascii")

    # Single `text` request matches Rust RagWorkerUdsClient contract.
    single_resp = handle_request(
        json.dumps({"op": "embed", "session_token": tok, "text": "hello"}).encode("utf-8"),
        cfg,
        manager,
    )
    assert single_resp["status"] == "ok"
    assert len(single_resp["embedding"]) == EMBEDDING_DIM
    assert len(single_resp["embeddings"]) == 1

    # Conflicting / missing fields and missing manager fail closed.
    for payload in [
        {"op": "embed", "session_token": tok, "text": "a", "texts": ["b"]},
        {"op": "embed", "session_token": tok},
        {"op": "rerank", "session_token": tok, "query": "a"},
        {"op": "embed", "session_token": tok, "texts": []},
        {"op": "rerank", "session_token": tok, "query": "a", "candidates": []},
        {"op": "unload", "session_token": tok, "model": "bad"},
    ]:
        err_resp = handle_request(json.dumps(payload).encode("utf-8"), cfg, manager)
        assert err_resp["status"] == "error"

    for op in ("embed", "rerank", "unload"):
        err_resp = handle_request(
            json.dumps({"op": op, "session_token": tok}).encode("utf-8"),
            cfg,
            None,
        )
        assert err_resp["error"] == "manager_unavailable"


def test_uds_server_rejects_regular_file_and_oversized_frame(tmp_path: Path) -> None:
    tok = _token("uds-edge")
    regular = tmp_path / "not_a_socket"
    regular.write_text("keep", encoding="utf-8")
    manager = LazyModelManager(
        DeterministicHashEmbeddingBackend,
        DeterministicOverlapRerankBackend,
    )
    bad_cfg = WorkerConfig(socket_path=str(regular), expected_token=tok.encode("ascii"))
    with pytest.raises(ValueError):
        RagUdsServer(bad_cfg, manager).serve_requests(max_requests=1)
    assert regular.read_text(encoding="utf-8") == "keep"

    # Send an oversized frame over a live UDS connection.
    import tempfile

    with tempfile.TemporaryDirectory(prefix="nk-ov-") as raw_dir:
        sock_path = Path(raw_dir) / "rag.sock"
        cfg = WorkerConfig(socket_path=str(sock_path), expected_token=tok.encode("ascii"))
        server = RagUdsServer(cfg, manager)
        thread = threading.Thread(target=server.serve_requests, kwargs={"max_requests": 1})
        thread.start()

        for _ in range(500):
            if sock_path.exists():
                break
            os.sched_yield()

        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(2.0)
            client.connect(str(sock_path))
            client.sendall(b"x" * (MAX_FRAME_BYTES + 16))
            data = client.recv(4096)
        thread.join(timeout=5.0)
        assert json.loads(data.decode("utf-8"))["error"] == "frame_too_large"


def test_uds_server_survives_client_disconnect_and_hides_backend_errors() -> None:
    import tempfile

    tok = _token("uds-resilience")
    manager = LazyModelManager(
        DeterministicHashEmbeddingBackend,
        DeterministicOverlapRerankBackend,
    )

    with tempfile.TemporaryDirectory(prefix="nk-dc-") as raw_dir:
        sock_path = Path(raw_dir) / "rag.sock"
        cfg = WorkerConfig(socket_path=str(sock_path), expected_token=tok.encode("ascii"))
        server = RagUdsServer(cfg, manager)
        thread = threading.Thread(target=server.serve_requests, kwargs={"max_requests": 2})
        thread.start()

        # Client 1 connects and immediately closes without sending data.
        # Retry briefly while the server transitions from bind() to listen().
        connected = False
        for _ in range(500):
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as drop_client:
                    drop_client.settimeout(2.0)
                    drop_client.connect(str(sock_path))
                connected = True
                break
            except (FileNotFoundError, ConnectionRefusedError):
                os.sched_yield()
        assert connected, "failed to connect drop_client to UDS server"

        # Client 2 sends a valid health request and must still succeed.
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as ok_client:
            ok_client.settimeout(2.0)
            ok_client.connect(str(sock_path))
            ok_client.sendall(
                json.dumps({"op": "health", "session_token": tok, "trace_id": "tr-ok"}).encode(
                    "utf-8"
                )
                + b"\n"
            )
            data = ok_client.recv(4096)
        thread.join(timeout=5.0)
        parsed = json.loads(data.decode("utf-8"))
        assert parsed["status"] == "ok"
        assert parsed["trace_id"] == "tr-ok"

    # Unexpected backend runtime errors must return generic internal_error.
    class _CrashingEmb:
        def embed(self, _texts: list[str]) -> list[list[float]]:
            raise RuntimeError("secret backend failure detail")

    crashing_manager = LazyModelManager(
        lambda: _CrashingEmb(),
        DeterministicOverlapRerankBackend,
    )
    crash_resp = handle_request(
        json.dumps(
            {
                "op": "embed",
                "session_token": tok,
                "text": "boom",
                "trace_id": "tr-err",
            }
        ).encode("utf-8"),
        WorkerConfig(expected_token=tok.encode("ascii")),
        crashing_manager,
    )
    assert crash_resp == {
        "status": "error",
        "error": "internal_error",
        "trace_id": "tr-err",
    }
