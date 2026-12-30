"""F1B Step 1 UDS IPC server for ``workers/rag_ner_worker_py``.

Runtime isolation contract (F1B+ under bwrap + AppArmor + seccomp + cgroup v2):
- Run with ``PYTHONDONTWRITEBYTECODE=1`` and ``HF_HUB_OFFLINE=1``.
- Transport: Unix Domain Socket ``nuka-rag-ner.sock`` (no TCP/network egress, mode ``0600``).
- Auth: ephemeral CSPRNG session token delivered via protected ``0600`` regular file,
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
import socket
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from rag_ner_worker.onnx_engine import (
    DEFAULT_IDLE_TTL_SECS,
    EMBEDDING_DIM,
    LazyModelManager,
)

MAX_FRAME_BYTES = 4 * 1024 * 1024
MAX_TOKEN_FILE_BYTES = 4096
DEFAULT_SOCKET_TIMEOUT_SECS = 5.0


class WorkerHealthResponse(BaseModel):
    """Health/capability payload returned over the UDS IPC channel."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    worker: str = "rag_ner_worker_py"
    version: str = "5.4.0"
    phase: str = "f1b"
    status: str = "ok"
    offline_mode: bool = True
    torch_loaded: bool = False
    idle_ttl_secs: float = DEFAULT_IDLE_TTL_SECS
    models_loaded: list[str] = Field(default_factory=list)
    trace_id: str | None = None


class IpcRequest(BaseModel):
    """Strict F1B IPC request envelope rejecting unknown fields."""

    model_config = ConfigDict(extra="forbid")

    op: str
    trace_id: str | None = None
    session_token: str | None = None
    text: str | None = None
    texts: list[str] | None = None
    query: str | None = None
    candidates: list[str] | None = None
    model: str | None = None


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


def load_session_token_strict(path: Path) -> bytes:
    """Load an ephemeral session token from a regular ``0600`` file without following symlinks."""
    flags = os.O_RDONLY | os.O_NOFOLLOW
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"session token path must be a regular file: {path}")
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            raise PermissionError(f"session token file must be owned by current user: {path}")
        if (st.st_mode & 0o7777) != 0o600:
            raise PermissionError(f"session token file must have exact mode 0600: {path}")
        if st.st_size <= 0 or st.st_size > MAX_TOKEN_FILE_BYTES:
            raise ValueError(f"session token file size out of range: {st.st_size}")
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            raw = handle.read(MAX_TOKEN_FILE_BYTES + 1)
    finally:
        if fd >= 0:
            os.close(fd)

    if len(raw) == 0 or len(raw) > MAX_TOKEN_FILE_BYTES:
        raise ValueError("session token length out of range")

    if raw.endswith(b"\r\n"):
        raw = raw[:-2]
    elif raw.endswith(b"\n"):
        raw = raw[:-1]

    if not raw or not raw.strip():
        raise ValueError("session token must not be empty or whitespace-only")
    if any(byte < 0x20 or byte == 0x7F for byte in raw):
        raise ValueError("session token must not contain control characters")

    raw.decode("utf-8")
    return raw


def verify_session_token(provided: str | None, expected: bytes | None) -> bool:
    """Fail-closed constant-time session token check."""
    if not expected or provided is None:
        return False
    return hmac.compare_digest(provided.encode("utf-8"), expected)


def _error_response(error: str, trace_id: str | None = None) -> dict[str, Any]:
    return {
        "status": "error",
        "error": error,
        "trace_id": trace_id,
    }


def _handle_embed(
    request: IpcRequest,
    manager: LazyModelManager | None,
) -> dict[str, Any]:
    if manager is None:
        return _error_response("manager_unavailable", request.trace_id)
    if request.text is not None and request.texts is not None:
        return _error_response("invalid_embed_request", request.trace_id)
    if request.text is not None:
        batch = [request.text]
    elif request.texts is not None:
        batch = request.texts
    else:
        return _error_response("invalid_embed_request", request.trace_id)

    try:
        embeddings = manager.embed(batch)
    except ValueError as exc:
        return _error_response(str(exc), request.trace_id)

    payload: dict[str, Any] = {
        "status": "ok",
        "dim": EMBEDDING_DIM,
        "embeddings": embeddings,
        "trace_id": request.trace_id,
    }
    if request.text is not None or len(embeddings) == 1:
        payload["embedding"] = embeddings[0]
    return payload


def _handle_rerank(
    request: IpcRequest,
    manager: LazyModelManager | None,
) -> dict[str, Any]:
    if manager is None:
        return _error_response("manager_unavailable", request.trace_id)
    if request.query is None or request.candidates is None:
        return _error_response("invalid_rerank_request", request.trace_id)

    try:
        scores = manager.rerank(request.query, request.candidates)
    except ValueError as exc:
        return _error_response(str(exc), request.trace_id)

    return {
        "status": "ok",
        "scores": scores,
        "trace_id": request.trace_id,
    }


def _handle_unload(
    request: IpcRequest,
    manager: LazyModelManager | None,
) -> dict[str, Any]:
    if manager is None:
        return _error_response("manager_unavailable", request.trace_id)

    try:
        unloaded = manager.unload(request.model)
    except ValueError as exc:
        return _error_response(str(exc), request.trace_id)

    return {
        "status": "ok",
        "unloaded": unloaded,
        "models_loaded": manager.loaded_models(),
        "trace_id": request.trace_id,
    }


def handle_request(
    raw_payload: bytes,
    config: WorkerConfig,
    manager: LazyModelManager | None = None,
) -> dict[str, Any]:
    """Handle one framed JSON IPC message with fail-closed auth and bounded payloads."""
    if len(raw_payload) > MAX_FRAME_BYTES:
        return _error_response("frame_too_large")

    try:
        request = IpcRequest.model_validate_json(raw_payload)
    except ValidationError:
        return _error_response("invalid_request")

    if not verify_session_token(request.session_token, config.expected_token):
        return _error_response("unauthorized", request.trace_id)

    try:
        if request.op == "health":
            response = WorkerHealthResponse(
                offline_mode=config.offline_required,
                idle_ttl_secs=(
                    manager.idle_ttl_secs if manager is not None else DEFAULT_IDLE_TTL_SECS
                ),
                models_loaded=manager.loaded_models() if manager is not None else [],
                trace_id=request.trace_id,
            )
            return response.model_dump()

        if request.op == "embed":
            return _handle_embed(request, manager)

        if request.op == "rerank":
            return _handle_rerank(request, manager)

        if request.op == "unload":
            return _handle_unload(request, manager)
    except Exception:
        return _error_response("internal_error", request.trace_id)

    return _error_response(f"unsupported_op:{request.op}", request.trace_id)


def encode_response(payload: dict[str, Any]) -> bytes:
    """Serialize a response dict to compact UTF-8 JSON."""
    return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")


class RagUdsServer:
    """Synchronous framed newline-delimited JSON server over a ``0600`` Unix Domain Socket."""

    def __init__(
        self,
        config: WorkerConfig,
        manager: LazyModelManager,
        *,
        socket_timeout_secs: float = DEFAULT_SOCKET_TIMEOUT_SECS,
    ) -> None:
        if os.path.islink(config.socket_path):
            raise ValueError(f"socket path must not be a symlink: {config.socket_path}")
        self.config = config
        self.manager = manager
        self.socket_timeout_secs = socket_timeout_secs

    def _bind_socket(self) -> socket.socket:
        sock_path = Path(self.config.socket_path)
        if os.path.islink(sock_path):
            raise ValueError(f"socket path must not be a symlink: {sock_path}")
        if sock_path.exists():
            st = os.lstat(sock_path)
            if not stat.S_ISSOCK(st.st_mode):
                raise ValueError(f"existing path is not a Unix socket: {sock_path}")
            os.unlink(sock_path)

        server_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            old_umask = os.umask(0o177)
            try:
                server_sock.bind(str(sock_path))
            finally:
                os.umask(old_umask)
            os.chmod(sock_path, 0o600)
            server_sock.listen(8)
        except Exception:
            server_sock.close()
            raise
        return server_sock

    @staticmethod
    def _read_frame(conn: socket.socket) -> bytes:
        buf = bytearray()
        while True:
            remaining = MAX_FRAME_BYTES + 1 - len(buf)
            if remaining <= 0:
                return bytes(buf[: MAX_FRAME_BYTES + 1])
            chunk = conn.recv(min(65536, remaining))
            if not chunk:
                break
            newline_idx = chunk.find(b"\n")
            if newline_idx >= 0:
                buf.extend(chunk[:newline_idx])
                break
            buf.extend(chunk)
        if buf.endswith(b"\r"):
            del buf[-1]
        return bytes(buf)

    @staticmethod
    def _cleanup_socket_path(sock_path: Path) -> None:
        if os.path.islink(sock_path):
            return
        try:
            st = os.lstat(sock_path)
        except FileNotFoundError:
            return
        if stat.S_ISSOCK(st.st_mode):
            os.unlink(sock_path)

    def serve_requests(self, max_requests: int | None = None) -> int:
        """Bind the UDS socket, serve framed IPC requests, and clean up on exit."""
        sock_path = Path(self.config.socket_path)
        server_sock = self._bind_socket()
        handled = 0
        try:
            while max_requests is None or handled < max_requests:
                conn, _ = server_sock.accept()
                try:
                    conn.settimeout(self.socket_timeout_secs)
                    raw_frame = self._read_frame(conn)
                    response = handle_request(raw_frame, self.config, self.manager)
                    conn.sendall(encode_response(response) + b"\n")
                except (TimeoutError, OSError):
                    pass
                finally:
                    conn.close()
                handled += 1
        finally:
            server_sock.close()
            self._cleanup_socket_path(sock_path)
        return handled


def main() -> int:
    """CLI entry point reporting worker health JSON."""
    config = WorkerConfig()
    response = WorkerHealthResponse(
        offline_mode=config.offline_required,
        trace_id=None,
    )
    print(encode_response(response.model_dump()).decode("utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
