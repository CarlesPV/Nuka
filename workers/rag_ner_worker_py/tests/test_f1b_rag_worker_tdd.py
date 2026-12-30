"""Gate 1 (TDD Red) deterministic tests for F1B Step 1 ``workers/rag_ner_worker_py``.

Verifies the Gate 0 public contracts for:
- ``rag_ner_worker.server.load_session_token_strict``
- ``rag_ner_worker.onnx_engine.verify_artifact_sha256``
- ``rag_ner_worker.onnx_engine.DeterministicHashEmbeddingBackend``
- ``rag_ner_worker.onnx_engine.DeterministicOverlapRerankBackend``
- ``rag_ner_worker.onnx_engine.LazyModelManager``
- ``rag_ner_worker.server.handle_request`` (F1B ops, auth, bounds, extra=forbid)
- ``rag_ner_worker.server.RagUdsServer`` (symlink guard, 0600 bind, framed UDS IPC)

Zero network calls, zero wall-clock sleeps, and deterministic injected clocks only.
"""

from __future__ import annotations

import hashlib
import importlib
import json
import math
import os
import socket
import stat
import tempfile
import threading
from collections.abc import Generator
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from rag_ner_worker.server import WorkerConfig, handle_request

_EXPECTED_DIM = 768
_EXPECTED_MAX_FRAME_BYTES = 4 * 1024 * 1024
_ZERO_SHA256 = "0" * 64


class _FakeClock:
    """Deterministic monotonic clock fake for idle TTL eviction tests."""

    def __init__(self, initial: float = 0.0) -> None:
        self._now = initial

    def __call__(self) -> float:
        return self._now

    def advance(self, seconds: float) -> None:
        assert seconds >= 0.0
        self._now += seconds


class _CountingEmbeddingBackend:
    """Wraps an embedding backend and records load/call counts."""

    def __init__(self, inner: Any) -> None:
        self._inner = inner
        self.calls: int = 0

    def embed(self, texts: list[str]) -> list[list[float]]:
        self.calls += 1
        result: list[list[float]] = self._inner.embed(texts)
        return result


class _CountingRerankBackend:
    """Wraps a reranker backend and records load/call counts."""

    def __init__(self, inner: Any) -> None:
        self._inner = inner
        self.calls: int = 0

    def score(self, query: str, candidates: list[str]) -> list[float]:
        self.calls += 1
        result: list[float] = self._inner.score(query, candidates)
        return result


def _onnx_engine() -> Any:
    return importlib.import_module("rag_ner_worker.onnx_engine")


def _server_mod() -> Any:
    return importlib.import_module("rag_ner_worker.server")


def _make_runtime_secret(label: str) -> str:
    """Generate a deterministic test credential string without static secret literals."""
    return hashlib.sha256(label.encode("utf-8")).hexdigest()[:32]


def _make_secret_file(directory: Path, name: str, content: bytes, mode: int = 0o600) -> Path:
    path = directory / name
    path.write_bytes(content)
    os.chmod(path, mode)
    return path


def _write_models_lock(
    directory: Path,
    artifacts: list[dict[str, str]],
) -> Path:
    lock_path = directory / "models.lock.json"
    payload = {
        "schema_version": "5.4.0",
        "artifacts": artifacts,
    }
    lock_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return lock_path


def _make_lazy_manager(
    clock: _FakeClock | None = None,
    idle_ttl_secs: float = 900.0,
) -> tuple[Any, dict[str, int]]:
    engine = _onnx_engine()
    counts: dict[str, int] = {"embedding_loads": 0, "rerank_loads": 0}
    selected_clock = clock if clock is not None else _FakeClock()

    def build_embedding() -> Any:
        counts["embedding_loads"] += 1
        return _CountingEmbeddingBackend(engine.DeterministicHashEmbeddingBackend())

    def build_rerank() -> Any:
        counts["rerank_loads"] += 1
        return _CountingRerankBackend(engine.DeterministicOverlapRerankBackend())

    manager = engine.LazyModelManager(
        embedding_factory=build_embedding,
        rerank_factory=build_rerank,
        idle_ttl_secs=idle_ttl_secs,
        monotonic_clock=selected_clock,
    )
    return manager, counts


def _l2_norm(vec: list[float]) -> float:
    return math.sqrt(sum(v * v for v in vec))


@pytest.fixture
def short_sock_dir() -> Generator[Path]:
    """Provide a short temporary directory so AF_UNIX sun_path stays well under 108 bytes."""
    with tempfile.TemporaryDirectory(prefix="nk-f1b-") as raw_dir:
        yield Path(raw_dir)


# ---------------------------------------------------------------------------
# 1. load_session_token_strict
# ---------------------------------------------------------------------------


def test_load_session_token_strict_accepts_regular_0600_file(tmp_path: Path) -> None:
    load_fn = _server_mod().load_session_token_strict
    secret = _make_runtime_secret("f1b-valid-token").encode("ascii")
    tok_path = _make_secret_file(tmp_path, "session.tok", secret, mode=0o600)

    loaded = load_fn(tok_path)
    assert loaded == secret


def test_load_session_token_strict_rejects_symlink(tmp_path: Path) -> None:
    load_fn = _server_mod().load_session_token_strict
    secret = _make_runtime_secret("f1b-symlink-target").encode("ascii")
    target = _make_secret_file(tmp_path, "target.tok", secret, mode=0o600)
    link = tmp_path / "link.tok"
    os.symlink(target, link)

    with pytest.raises((OSError, ValueError)):
        load_fn(link)


@pytest.mark.parametrize("bad_mode", [0o644, 0o640, 0o604, 0o666])
def test_load_session_token_strict_rejects_insecure_permissions(
    tmp_path: Path,
    bad_mode: int,
) -> None:
    load_fn = _server_mod().load_session_token_strict
    secret = _make_runtime_secret("f1b-perm-check").encode("ascii")
    tok_path = _make_secret_file(tmp_path, "bad_mode.tok", secret, mode=bad_mode)

    with pytest.raises((PermissionError, OSError, ValueError)):
        load_fn(tok_path)


@pytest.mark.parametrize(
    "bad_bytes",
    [
        b"",
        b"   \t\n  ",
        b"tok\x00withnul",
        b"tok\x1bwithctrl",
        b"tok\rwithcr",
        b"tok\nwithlf",
        b"a" * 4097,
    ],
)
def test_load_session_token_strict_rejects_invalid_contents(
    tmp_path: Path,
    bad_bytes: bytes,
) -> None:
    load_fn = _server_mod().load_session_token_strict
    tok_path = _make_secret_file(tmp_path, "invalid.tok", bad_bytes, mode=0o600)

    with pytest.raises((OSError, ValueError)):
        load_fn(tok_path)


def test_load_session_token_strict_rejects_directory(tmp_path: Path) -> None:
    load_fn = _server_mod().load_session_token_strict
    subdir = tmp_path / "tokdir"
    subdir.mkdir(mode=0o600)

    with pytest.raises((OSError, ValueError)):
        load_fn(subdir)


# ---------------------------------------------------------------------------
# 2. verify_artifact_sha256
# ---------------------------------------------------------------------------


def test_verify_artifact_sha256_accepts_pinned_matching_file(tmp_path: Path) -> None:
    verify_fn = _onnx_engine().verify_artifact_sha256
    model_bytes = b"deterministic-onnx-fixture-bytes-v1"
    expected_sha = hashlib.sha256(model_bytes).hexdigest()
    model_path = tmp_path / "embed.onnx"
    model_path.write_bytes(model_bytes)

    lock_path = _write_models_lock(
        tmp_path,
        [
            {
                "id": "qwen3-embedding-0.6b-onnx",
                "path": "models/onnx/qwen3_embedding_0.6b.onnx",
                "sha256": expected_sha,
                "format": "onnx",
                "license": "Apache-2.0",
                "phase": "F1B",
                "status": "pinned",
                "notes": "test fixture",
            }
        ],
    )

    digest = verify_fn(lock_path, "qwen3-embedding-0.6b-onnx", model_path)
    assert digest == expected_sha


def test_verify_artifact_sha256_rejects_unknown_id(tmp_path: Path) -> None:
    verify_fn = _onnx_engine().verify_artifact_sha256
    model_path = tmp_path / "embed.onnx"
    model_path.write_bytes(b"data")
    lock_path = _write_models_lock(tmp_path, [])

    with pytest.raises((KeyError, ValueError)):
        verify_fn(lock_path, "nonexistent-artifact", model_path)


def test_verify_artifact_sha256_pending_status_gating(tmp_path: Path) -> None:
    verify_fn = _onnx_engine().verify_artifact_sha256
    model_bytes = b"pending-onnx-bytes"
    expected_sha = hashlib.sha256(model_bytes).hexdigest()
    model_path = tmp_path / "pending.onnx"
    model_path.write_bytes(model_bytes)
    lock_path = _write_models_lock(
        tmp_path,
        [
            {
                "id": "bge-reranker-v2-m3-int8-onnx",
                "path": "models/onnx/bge_reranker_v2_m3_int8.onnx",
                "sha256": expected_sha,
                "format": "onnx",
                "license": "Apache-2.0",
                "phase": "F1B",
                "status": "pending_download",
                "notes": "pending fixture",
            }
        ],
    )

    with pytest.raises(ValueError):
        verify_fn(lock_path, "bge-reranker-v2-m3-int8-onnx", model_path, allow_pending=False)

    digest = verify_fn(lock_path, "bge-reranker-v2-m3-int8-onnx", model_path, allow_pending=True)
    assert digest == expected_sha


@pytest.mark.parametrize("allow_pending", [False, True])
def test_verify_artifact_sha256_rejects_all_zero_hash(
    tmp_path: Path,
    allow_pending: bool,
) -> None:
    verify_fn = _onnx_engine().verify_artifact_sha256
    model_path = tmp_path / "zero.onnx"
    model_path.write_bytes(b"content")
    lock_path = _write_models_lock(
        tmp_path,
        [
            {
                "id": "qwen3-embedding-0.6b-onnx",
                "path": "models/onnx/qwen3_embedding_0.6b.onnx",
                "sha256": _ZERO_SHA256,
                "format": "onnx",
                "license": "Apache-2.0",
                "phase": "F1B",
                "status": "pending_download",
                "notes": "zero hash placeholder",
            }
        ],
    )

    with pytest.raises(ValueError):
        verify_fn(
            lock_path,
            "qwen3-embedding-0.6b-onnx",
            model_path,
            allow_pending=allow_pending,
        )


def test_verify_artifact_sha256_rejects_hash_mismatch(tmp_path: Path) -> None:
    verify_fn = _onnx_engine().verify_artifact_sha256
    original_bytes = b"authentic-model-weights"
    model_path = tmp_path / "tampered.onnx"
    model_path.write_bytes(b"tampered!-model-weights")
    lock_path = _write_models_lock(
        tmp_path,
        [
            {
                "id": "qwen3-embedding-0.6b-onnx",
                "path": "models/onnx/qwen3_embedding_0.6b.onnx",
                "sha256": hashlib.sha256(original_bytes).hexdigest(),
                "format": "onnx",
                "license": "Apache-2.0",
                "phase": "F1B",
                "status": "pinned",
                "notes": "pinned fixture",
            }
        ],
    )

    with pytest.raises(ValueError):
        verify_fn(lock_path, "qwen3-embedding-0.6b-onnx", model_path)


# ---------------------------------------------------------------------------
# 3. DeterministicHashEmbeddingBackend & DeterministicOverlapRerankBackend
# ---------------------------------------------------------------------------


def test_deterministic_hash_embedding_backend_shape_norm_and_repeatability() -> None:
    backend_cls = _onnx_engine().DeterministicHashEmbeddingBackend
    backend_a = backend_cls()
    backend_b = backend_cls()

    texts = ["Nuka encrypted local vault", "Weather forecast for Valencia"]
    vecs_a = backend_a.embed(texts)
    vecs_b = backend_b.embed(texts)

    assert len(vecs_a) == 2
    assert vecs_a == vecs_b
    assert vecs_a[0] != vecs_a[1]

    for vec in vecs_a:
        assert len(vec) == _EXPECTED_DIM
        assert all(isinstance(v, float) and math.isfinite(v) for v in vec)
        assert math.isclose(_l2_norm(vec), 1.0, rel_tol=1e-5, abs_tol=1e-5)


def test_deterministic_overlap_rerank_backend_calibration_and_ranking() -> None:
    backend_cls = _onnx_engine().DeterministicOverlapRerankBackend
    backend = backend_cls()

    query = "encrypted hybrid rag sqlcipher vector search"
    candidates = [
        "Banana bread baking recipe with cinnamon and walnuts",
        "Encrypted hybrid RAG using SQLCipher and sqlite-vec vector search",
        "Local traffic schedule for regional commuter trains",
    ]

    scores_first = backend.score(query, candidates)
    scores_second = backend.score(query, candidates)

    assert len(scores_first) == len(candidates)
    assert scores_first == scores_second
    assert all(isinstance(s, float) and math.isfinite(s) and 0.0 <= s <= 1.0 for s in scores_first)
    assert scores_first[1] > scores_first[0]
    assert scores_first[1] > scores_first[2]


# ---------------------------------------------------------------------------
# 4. LazyModelManager
# ---------------------------------------------------------------------------


def test_lazy_model_manager_lazy_loads_and_reuses_models() -> None:
    clock = _FakeClock(100.0)
    manager, counts = _make_lazy_manager(clock=clock, idle_ttl_secs=900.0)

    assert manager.loaded_models() == []
    assert counts == {"embedding_loads": 0, "rerank_loads": 0}

    emb = manager.embed(["hello nuka"])
    assert len(emb) == 1
    assert len(emb[0]) == _EXPECTED_DIM
    assert manager.loaded_models() == ["embedding"]
    assert counts == {"embedding_loads": 1, "rerank_loads": 0}

    # Reuses already-loaded embedding model without reloading.
    manager.embed(["second call"])
    assert counts == {"embedding_loads": 1, "rerank_loads": 0}

    scores = manager.rerank("hello", ["hello world", "unrelated text"])
    assert len(scores) == 2
    assert set(manager.loaded_models()) == {"embedding", "reranker"}
    assert counts == {"embedding_loads": 1, "rerank_loads": 1}


def test_lazy_model_manager_evict_idle_and_explicit_unload() -> None:
    clock = _FakeClock(0.0)
    manager, _counts = _make_lazy_manager(clock=clock, idle_ttl_secs=900.0)

    manager.embed(["doc one"])
    clock.advance(500.0)
    manager.rerank("doc", ["doc one", "other"])
    assert set(manager.loaded_models()) == {"embedding", "reranker"}

    # Before TTL for both models: nothing evicted.
    clock.advance(399.0)
    manager.evict_idle()
    assert set(manager.loaded_models()) == {"embedding", "reranker"}

    # At t=901: embedding (last used t=0) expires; reranker (last used t=500) stays.
    clock.advance(2.0)
    manager.evict_idle()
    assert manager.loaded_models() == ["reranker"]

    # Past TTL for reranker as well: all evicted.
    clock.advance(500.0)
    manager.evict_idle()
    assert manager.loaded_models() == []

    # Selective unload("embedding") vs unload(None).
    manager.embed(["doc two"])
    manager.rerank("doc", ["doc two"])
    assert set(manager.loaded_models()) == {"embedding", "reranker"}

    manager.unload("embedding")
    assert manager.loaded_models() == ["reranker"]

    manager.embed(["doc three"])
    assert set(manager.loaded_models()) == {"embedding", "reranker"}

    manager.unload(None)
    assert manager.loaded_models() == []


def test_lazy_model_manager_enforces_batch_bounds() -> None:
    manager, _counts = _make_lazy_manager()

    with pytest.raises(ValueError):
        manager.embed([])

    with pytest.raises(ValueError):
        manager.embed([f"item-{i}" for i in range(65)])

    with pytest.raises(ValueError):
        manager.rerank("query", [])

    with pytest.raises(ValueError):
        manager.rerank("query", [f"cand-{i}" for i in range(17)])


# ---------------------------------------------------------------------------
# 5. handle_request (F1B IPC contract)
# ---------------------------------------------------------------------------


def _build_config(token: str) -> WorkerConfig:
    return WorkerConfig(expected_token=token.encode("ascii"), offline_required=True)


def test_handle_request_health_f1b_fields() -> None:
    tok = _make_runtime_secret("f1b-ipc-health")
    config = _build_config(tok)
    manager, _counts = _make_lazy_manager(idle_ttl_secs=900.0)

    raw = json.dumps({"op": "health", "trace_id": "tr-f1b-1", "session_token": tok}).encode(
        "utf-8"
    )
    resp = handle_request(raw, config, manager)

    assert resp["status"] == "ok"
    assert resp["phase"] == "f1b"
    assert resp["torch_loaded"] is False
    assert resp["offline_mode"] is True
    assert resp["models_loaded"] == []
    assert resp["idle_ttl_secs"] == 900.0
    assert resp["trace_id"] == "tr-f1b-1"


def test_handle_request_embed_rerank_and_unload() -> None:
    tok = _make_runtime_secret("f1b-ipc-ops")
    config = _build_config(tok)
    manager, _counts = _make_lazy_manager()

    embed_raw = json.dumps(
        {
            "op": "embed",
            "trace_id": "tr-emb-1",
            "session_token": tok,
            "texts": ["local first assistant", "encrypted vault"],
        }
    ).encode("utf-8")
    embed_resp = handle_request(embed_raw, config, manager)

    assert embed_resp["status"] == "ok"
    assert embed_resp["dim"] == _EXPECTED_DIM
    assert embed_resp["trace_id"] == "tr-emb-1"
    embeddings: list[list[float]] = embed_resp["embeddings"]
    assert len(embeddings) == 2
    for vec in embeddings:
        assert len(vec) == _EXPECTED_DIM
        assert math.isclose(_l2_norm(vec), 1.0, rel_tol=1e-5, abs_tol=1e-5)

    rerank_raw = json.dumps(
        {
            "op": "rerank",
            "trace_id": "tr-rr-1",
            "session_token": tok,
            "query": "encrypted vault backup",
            "candidates": ["sports news", "encrypted vault backup guide"],
        }
    ).encode("utf-8")
    rerank_resp = handle_request(rerank_raw, config, manager)

    assert rerank_resp["status"] == "ok"
    assert rerank_resp["trace_id"] == "tr-rr-1"
    scores: list[float] = rerank_resp["scores"]
    assert len(scores) == 2
    assert all(0.0 <= s <= 1.0 for s in scores)
    assert scores[1] > scores[0]

    unload_emb_raw = json.dumps(
        {
            "op": "unload",
            "trace_id": "tr-ul-1",
            "session_token": tok,
            "model": "embedding",
        }
    ).encode("utf-8")
    unload_emb_resp = handle_request(unload_emb_raw, config, manager)

    assert unload_emb_resp["status"] == "ok"
    assert unload_emb_resp["trace_id"] == "tr-ul-1"
    assert "unloaded" in unload_emb_resp
    assert unload_emb_resp["models_loaded"] == ["reranker"]

    unload_all_raw = json.dumps(
        {
            "op": "unload",
            "trace_id": "tr-ul-2",
            "session_token": tok,
        }
    ).encode("utf-8")
    unload_all_resp = handle_request(unload_all_raw, config, manager)

    assert unload_all_resp["status"] == "ok"
    assert unload_all_resp["trace_id"] == "tr-ul-2"
    assert unload_all_resp["models_loaded"] == []


@pytest.mark.parametrize(
    "bad_token",
    [None, _make_runtime_secret("wrong-token")],
)
def test_handle_request_unauthorized_never_loads_models(bad_token: str | None) -> None:
    tok = _make_runtime_secret("f1b-real-token")
    config = _build_config(tok)
    manager, counts = _make_lazy_manager()

    payload: dict[str, Any] = {
        "op": "embed",
        "trace_id": "tr-unauth",
        "texts": ["must not load"],
    }
    if bad_token is not None:
        payload["session_token"] = bad_token

    resp = handle_request(json.dumps(payload).encode("utf-8"), config, manager)
    assert resp["status"] == "error"
    assert resp["error"] == "unauthorized"
    assert manager.loaded_models() == []
    assert counts == {"embedding_loads": 0, "rerank_loads": 0}


def test_handle_request_rejects_extra_unknown_fields() -> None:
    tok = _make_runtime_secret("f1b-extra-field")
    config = _build_config(tok)
    manager, counts = _make_lazy_manager()

    raw = json.dumps(
        {
            "op": "embed",
            "trace_id": "tr-extra",
            "session_token": tok,
            "texts": ["hello"],
            "unexpected_field": True,
        }
    ).encode("utf-8")

    try:
        resp = handle_request(raw, config, manager)
    except ValidationError:
        rejected = True
    else:
        rejected = resp.get("status") == "error"

    assert rejected is True
    assert manager.loaded_models() == []
    assert counts == {"embedding_loads": 0, "rerank_loads": 0}


def test_handle_request_rejects_oversized_payload() -> None:
    server_mod = _server_mod()
    max_frame_bytes: int = server_mod.MAX_FRAME_BYTES
    assert max_frame_bytes == _EXPECTED_MAX_FRAME_BYTES

    tok = _make_runtime_secret("f1b-oversized")
    config = _build_config(tok)
    manager, counts = _make_lazy_manager()

    oversized = b" " * (max_frame_bytes + 1)
    resp = handle_request(oversized, config, manager)

    assert resp["status"] == "error"
    assert "error" in resp
    assert manager.loaded_models() == []
    assert counts == {"embedding_loads": 0, "rerank_loads": 0}


# ---------------------------------------------------------------------------
# 6. RagUdsServer
# ---------------------------------------------------------------------------


def _uds_roundtrip(sock_path: Path, payload: dict[str, Any]) -> dict[str, Any]:
    raw_line = json.dumps(payload, separators=(",", ":")).encode("utf-8") + b"\n"
    last_err: OSError | None = None
    for _ in range(500):
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                client.settimeout(2.0)
                client.connect(str(sock_path))
                client.sendall(raw_line)
                buf = bytearray()
                while not buf.endswith(b"\n"):
                    chunk = client.recv(65536)
                    if not chunk:
                        break
                    buf.extend(chunk)
            decoded: dict[str, Any] = json.loads(buf.decode("utf-8"))
            return decoded
        except (FileNotFoundError, ConnectionRefusedError) as exc:
            last_err = exc
            if hasattr(os, "sched_yield"):
                os.sched_yield()
    raise AssertionError(f"Could not connect to UDS {sock_path}: {last_err}")


def test_rag_uds_server_rejects_existing_symlink(short_sock_dir: Path) -> None:
    server_cls = _server_mod().RagUdsServer
    tok = _make_runtime_secret("f1b-uds-symlink")
    target = short_sock_dir / "victim.txt"
    target.write_text("keep", encoding="utf-8")
    sock_link = short_sock_dir / "rag.sock"
    os.symlink(target, sock_link)

    config = WorkerConfig(socket_path=str(sock_link), expected_token=tok.encode("ascii"))
    manager, _counts = _make_lazy_manager()

    with pytest.raises((OSError, ValueError)):
        server = server_cls(config, manager)
        server.serve_requests(max_requests=1)

    assert target.read_text(encoding="utf-8") == "keep"


def test_rag_uds_server_binds_0600_serves_framed_ipc_and_cleans_up(
    short_sock_dir: Path,
) -> None:
    server_cls = _server_mod().RagUdsServer
    tok = _make_runtime_secret("f1b-uds-roundtrip")
    sock_path = short_sock_dir / "rag.sock"
    config = WorkerConfig(socket_path=str(sock_path), expected_token=tok.encode("ascii"))
    manager, _counts = _make_lazy_manager()

    server = server_cls(config, manager)
    errors: list[BaseException] = []

    def run_server() -> None:
        try:
            server.serve_requests(max_requests=4)
        except BaseException as exc:  # pragma: no cover - surfaced by join assert
            errors.append(exc)

    thread = threading.Thread(target=run_server, daemon=True)
    thread.start()

    # Wait briefly for socket creation if bind happens inside serve_requests.
    for _ in range(500):
        if sock_path.exists():
            break
        if hasattr(os, "sched_yield"):
            os.sched_yield()

    assert sock_path.exists()
    assert stat.S_IMODE(os.stat(sock_path).st_mode) == 0o600

    health = _uds_roundtrip(
        sock_path,
        {"op": "health", "trace_id": "u-1", "session_token": tok},
    )
    assert health["status"] == "ok"
    assert health["phase"] == "f1b"

    emb = _uds_roundtrip(
        sock_path,
        {"op": "embed", "trace_id": "u-2", "session_token": tok, "texts": ["uds test"]},
    )
    assert emb["status"] == "ok"
    assert emb["dim"] == _EXPECTED_DIM
    assert len(emb["embeddings"]) == 1

    rr = _uds_roundtrip(
        sock_path,
        {
            "op": "rerank",
            "trace_id": "u-3",
            "session_token": tok,
            "query": "uds test",
            "candidates": ["unrelated", "uds test document"],
        },
    )
    assert rr["status"] == "ok"
    assert rr["scores"][1] > rr["scores"][0]

    ul = _uds_roundtrip(
        sock_path,
        {"op": "unload", "trace_id": "u-4", "session_token": tok},
    )
    assert ul["status"] == "ok"
    assert ul["models_loaded"] == []

    thread.join(timeout=5.0)
    assert not thread.is_alive()
    assert errors == []
    assert not sock_path.exists()
