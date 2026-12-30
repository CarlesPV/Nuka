"""CPU-only ONNX inference engine and deterministic offline backends for ``rag_ner_worker_py``.

Security and determinism invariants:
- Zero ``torch``, zero ``pickle``, zero network egress.
- Real ONNX backends verify artifact SHA-256 against ``models.lock.json`` via constant-time
  comparison before opening ``onnxruntime.InferenceSession(..., ["CPUExecutionProvider"])``.
- All-zero placeholder digests are always rejected even when ``allow_pending=True``.
- ``LazyModelManager`` loads models on demand, enforces batch bounds, validates finite outputs,
  and supports idle TTL eviction using an injected monotonic clock.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import re
import stat
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, Protocol

import numpy as np

EMBEDDING_DIM = 768
MAX_EMBED_BATCH = 64
MAX_RERANK_CANDIDATES = 16
MAX_DETERMINISTIC_TEXT_CHARS = 65_536
DEFAULT_IDLE_TTL_SECS = 900.0

_ZERO_SHA256 = "0" * 64
_HASH_CHUNK_BYTES = 65536
_VALID_MODEL_NAMES = frozenset({"embedding", "reranker"})
_HEX_RE = re.compile(r"^[0-9a-f]{64}\Z")
_WORD_RE = re.compile(r"[^\W_]+", flags=re.UNICODE)


class EmbeddingBackend(Protocol):
    """Protocol for 768-dimensional L2-normalized embedding backends."""

    def embed(self, texts: list[str]) -> list[list[float]]:
        """Embed a batch of texts into finite 768-dim L2-normalized vectors."""
        ...


class RerankBackend(Protocol):
    """Protocol for cross-encoder reranking backends."""

    def score(self, query: str, candidates: list[str]) -> list[float]:
        """Score each candidate relative to query in ``[0.0, 1.0]``."""
        ...


def _hash_file_nofollow(path: Path) -> str:
    """Compute SHA-256 hex digest of a regular file without following symlinks."""
    flags = os.O_RDONLY | os.O_NOFOLLOW
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"model path must be a regular file: {path}")
        digest = hashlib.sha256()
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            while True:
                chunk = handle.read(_HASH_CHUNK_BYTES)
                if not chunk:
                    break
                digest.update(chunk)
        return digest.hexdigest()
    finally:
        if fd >= 0:
            os.close(fd)


def verify_artifact_sha256(
    lock_path: Path,
    artifact_id: str,
    model_path: Path,
    *,
    allow_pending: bool = False,
) -> str:
    """Verify ``model_path`` SHA-256 against ``models.lock.json`` in constant time.

    Rejects missing artifact IDs, malformed or all-zero digests (always), non-pinned
    entries (unless ``allow_pending=True``), symlinks, and digest mismatches.
    """
    raw_lock = json.loads(lock_path.read_text(encoding="utf-8"))
    if not isinstance(raw_lock, dict):
        raise ValueError("models.lock.json root must be a JSON object")

    artifacts = raw_lock.get("artifacts")
    if not isinstance(artifacts, list):
        raise ValueError("models.lock.json must contain an 'artifacts' list")

    entry: dict[str, Any] | None = None
    for item in artifacts:
        if isinstance(item, dict) and item.get("id") == artifact_id:
            entry = item
            break

    if entry is None:
        raise ValueError(f"artifact not found in models.lock.json: {artifact_id}")

    expected_raw = entry.get("sha256")
    if not isinstance(expected_raw, str):
        raise ValueError(f"artifact {artifact_id} has invalid sha256 field")

    expected = expected_raw.lower()
    if not _HEX_RE.match(expected) or expected == _ZERO_SHA256:
        raise ValueError(f"artifact {artifact_id} has invalid or all-zero sha256")

    status = entry.get("status")
    if status != "pinned" and not allow_pending:
        raise ValueError(f"artifact {artifact_id} is not pinned (status={status!r})")

    actual = _hash_file_nofollow(model_path)
    if not hmac.compare_digest(actual, expected):
        raise ValueError(f"sha256 mismatch for artifact {artifact_id}")

    return actual


def _load_simple_vocab(tokenizer_path: Path | None) -> dict[str, int] | None:
    """Load a token-to-id mapping from a HuggingFace ``tokenizer.json`` if available."""
    if tokenizer_path is None or not tokenizer_path.is_file():
        return None
    raw = json.loads(tokenizer_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        return None
    model = raw.get("model")
    if not isinstance(model, dict):
        return None
    vocab = model.get("vocab")
    if not isinstance(vocab, dict):
        return None
    parsed: dict[str, int] = {}
    for token, idx in vocab.items():
        if isinstance(token, str) and isinstance(idx, int) and not isinstance(idx, bool):
            parsed[token] = idx
    return parsed if parsed else None


def _encode_text(text: str, vocab: dict[str, int] | None, max_length: int) -> list[int]:
    """Encode text into bounded integer token IDs using stdlib only."""
    if vocab is not None:
        unk_id = vocab.get("<unk>", vocab.get("[UNK]", 1))
        tokens = _WORD_RE.findall(text.casefold())
        ids = [vocab.get(tok, unk_id) for tok in tokens[:max_length]]
        return ids if ids else [unk_id]

    encoded = text.encode("utf-8")[:max_length]
    return [min(byte + 1, 255) for byte in encoded] or [0]


def _pad_batch(rows: list[list[int]]) -> tuple[np.ndarray[Any, Any], np.ndarray[Any, Any]]:
    """Right-pad token ID rows and build the matching int64 attention mask."""
    width = max(len(row) for row in rows)
    input_ids = np.zeros((len(rows), width), dtype=np.int64)
    attention_mask = np.zeros((len(rows), width), dtype=np.int64)
    for idx, row in enumerate(rows):
        length = len(row)
        input_ids[idx, :length] = row
        attention_mask[idx, :length] = 1
    return input_ids, attention_mask


def _l2_normalize_row(row: np.ndarray[Any, Any]) -> list[float]:
    """Check finiteness and L2-normalize a single float64 embedding vector."""
    if not bool(np.all(np.isfinite(row))):
        raise ValueError("embedding contains non-finite values")
    norm = float(np.linalg.norm(row))
    if not math.isfinite(norm) or norm == 0.0:
        raise ValueError("embedding vector has zero or non-finite norm")
    normalized = row / norm
    return [float(x) for x in normalized.tolist()]


def _sigmoid_clamped(logit: float) -> float:
    """Numerically stable sigmoid clamped to ``[0.0, 1.0]``."""
    if not math.isfinite(logit):
        raise ValueError("reranker produced non-finite logit")
    if logit >= 0.0:
        exp_val = math.exp(-logit)
        prob = 1.0 / (1.0 + exp_val)
    else:
        exp_val = math.exp(logit)
        prob = exp_val / (1.0 + exp_val)
    return min(1.0, max(0.0, prob))


class OnnxEmbeddingBackend:
    """CPU-only ONNX Runtime embedding backend with MRL 768-dim slice and L2 normalization."""

    def __init__(
        self,
        model_path: Path,
        lock_path: Path,
        artifact_id: str,
        *,
        tokenizer_path: Path | None = None,
        max_length: int = 256,
        allow_pending: bool = False,
    ) -> None:
        if max_length <= 0:
            raise ValueError("max_length must be positive")
        self.verified_sha256 = verify_artifact_sha256(
            lock_path,
            artifact_id,
            model_path,
            allow_pending=allow_pending,
        )
        import onnxruntime as ort  # type: ignore[import-untyped]

        self._session = ort.InferenceSession(
            str(model_path),
            providers=["CPUExecutionProvider"],
        )
        self._input_names = {inp.name for inp in self._session.get_inputs()}
        self._vocab = _load_simple_vocab(tokenizer_path)
        self._max_length = max_length

    def embed(self, texts: list[str]) -> list[list[float]]:
        """Run CPU-only ONNX embedding inference, slice to 768d, and L2-normalize."""
        rows = [_encode_text(text, self._vocab, self._max_length) for text in texts]
        input_ids, attention_mask = _pad_batch(rows)
        feed: dict[str, Any] = {"input_ids": input_ids}
        if "attention_mask" in self._input_names:
            feed["attention_mask"] = attention_mask
        if "token_type_ids" in self._input_names:
            feed["token_type_ids"] = np.zeros_like(input_ids)

        raw_out = np.asarray(self._session.run(None, feed)[0], dtype=np.float64)
        if raw_out.ndim == 3:
            mask = attention_mask[:, :, None].astype(np.float64)
            denom = np.maximum(mask.sum(axis=1), 1.0)
            pooled = (raw_out * mask).sum(axis=1) / denom
        elif raw_out.ndim == 2:
            pooled = raw_out
        else:
            raise ValueError(f"unexpected embedding output rank: {raw_out.ndim}")

        if pooled.shape[1] < EMBEDDING_DIM:
            raise ValueError(
                f"embedding output width {pooled.shape[1]} is smaller than {EMBEDDING_DIM}"
            )
        sliced = pooled[:, :EMBEDDING_DIM]
        return [_l2_normalize_row(sliced[idx]) for idx in range(sliced.shape[0])]


class OnnxRerankBackend:
    """CPU-only ONNX Runtime cross-encoder reranker producing calibrated ``[0.0, 1.0]`` scores."""

    def __init__(
        self,
        model_path: Path,
        lock_path: Path,
        artifact_id: str,
        *,
        tokenizer_path: Path | None = None,
        max_length: int = 256,
        allow_pending: bool = False,
    ) -> None:
        if max_length <= 0:
            raise ValueError("max_length must be positive")
        self.verified_sha256 = verify_artifact_sha256(
            lock_path,
            artifact_id,
            model_path,
            allow_pending=allow_pending,
        )
        import onnxruntime as ort

        self._session = ort.InferenceSession(
            str(model_path),
            providers=["CPUExecutionProvider"],
        )
        self._input_names = {inp.name for inp in self._session.get_inputs()}
        self._vocab = _load_simple_vocab(tokenizer_path)
        self._max_length = max_length

    def score(self, query: str, candidates: list[str]) -> list[float]:
        """Score ``(query, candidate)`` pairs via CPU-only ONNX Runtime and sigmoid."""
        half_len = max(1, self._max_length // 2)
        q_ids = _encode_text(query, self._vocab, half_len)
        rows: list[list[int]] = []
        token_types: list[list[int]] = []
        for candidate in candidates:
            c_ids = _encode_text(candidate, self._vocab, self._max_length - len(q_ids))
            rows.append(q_ids + c_ids)
            token_types.append([0] * len(q_ids) + [1] * len(c_ids))

        input_ids, attention_mask = _pad_batch(rows)
        feed: dict[str, Any] = {"input_ids": input_ids}
        if "attention_mask" in self._input_names:
            feed["attention_mask"] = attention_mask
        if "token_type_ids" in self._input_names:
            tt_arr = np.zeros_like(input_ids)
            for idx, tt_row in enumerate(token_types):
                tt_arr[idx, : len(tt_row)] = tt_row
            feed["token_type_ids"] = tt_arr

        raw_out = np.asarray(self._session.run(None, feed)[0], dtype=np.float64)
        logits = raw_out.reshape(len(candidates), -1)[:, 0]
        return [_sigmoid_clamped(float(logit)) for logit in logits.tolist()]


def _tokenize_words(text: str) -> list[str]:
    return _WORD_RE.findall(text.casefold())


def _char_ngrams(text: str, n: int = 3) -> set[str]:
    compact = " ".join(_tokenize_words(text))
    if not compact:
        return set()
    if len(compact) < n:
        return {compact}
    return {compact[idx : idx + n] for idx in range(len(compact) - n + 1)}


class DeterministicHashEmbeddingBackend:
    """Pure-NumPy deterministic offline 768-dim signed feature-hashing embedding backend."""

    def embed(self, texts: list[str]) -> list[list[float]]:
        """Return deterministic L2-normalized 768-dim vectors for each input text."""
        results: list[list[float]] = []
        for text in texts:
            bounded = text[:MAX_DETERMINISTIC_TEXT_CHARS]
            vec = np.zeros(EMBEDDING_DIM, dtype=np.float64)
            features = _tokenize_words(bounded)
            features.extend(_char_ngrams(bounded, 3))
            if not features:
                features = [bounded.encode("utf-8").hex()]

            for feat in features:
                digest = hashlib.blake2b(feat.encode("utf-8"), digest_size=8).digest()
                raw_int = int.from_bytes(digest, "little")
                bucket = raw_int % EMBEDDING_DIM
                sign = 1.0 if ((raw_int >> 32) & 1) == 0 else -1.0
                vec[bucket] += sign

            if float(np.linalg.norm(vec)) == 0.0:
                vec[0] = 1.0
            results.append(_l2_normalize_row(vec))
        return results


class DeterministicOverlapRerankBackend:
    """Pure-stdlib deterministic lexical + character 3-gram overlap reranker."""

    def score(self, query: str, candidates: list[str]) -> list[float]:
        """Return calibrated ``[0.0, 1.0]`` overlap scores matching query relevance."""
        bounded_query = query[:MAX_DETERMINISTIC_TEXT_CHARS]
        q_words = set(_tokenize_words(bounded_query))
        q_grams = _char_ngrams(bounded_query, 3)
        if not q_words and not q_grams:
            return [0.0 for _ in candidates]

        scores: list[float] = []
        for candidate in candidates:
            bounded_candidate = candidate[:MAX_DETERMINISTIC_TEXT_CHARS]
            c_words = set(_tokenize_words(bounded_candidate))
            c_grams = _char_ngrams(bounded_candidate, 3)
            word_recall = len(q_words & c_words) / len(q_words) if q_words else 0.0
            gram_recall = len(q_grams & c_grams) / len(q_grams) if q_grams else 0.0
            union_size = len(q_words | c_words)
            jaccard = len(q_words & c_words) / union_size if union_size > 0 else 0.0
            combined = 0.55 * word_recall + 0.30 * gram_recall + 0.15 * jaccard
            scores.append(float(min(1.0, max(0.0, combined))))
        return scores


def _validate_embedding_batch(
    vectors: list[list[float]],
    expected_count: int,
) -> list[list[float]]:
    if len(vectors) != expected_count:
        raise ValueError(f"expected {expected_count} embeddings, got {len(vectors)}")
    validated: list[list[float]] = []
    for vec in vectors:
        if len(vec) != EMBEDDING_DIM:
            raise ValueError(f"embedding dimension must be {EMBEDDING_DIM}, got {len(vec)}")
        row: list[float] = []
        for value in vec:
            val_f = float(value)
            if not math.isfinite(val_f):
                raise ValueError("embedding contains non-finite value")
            row.append(val_f)
        validated.append(row)
    return validated


def _validate_rerank_scores(scores: list[float], expected_count: int) -> list[float]:
    if len(scores) != expected_count:
        raise ValueError(f"expected {expected_count} rerank scores, got {len(scores)}")
    validated: list[float] = []
    for score in scores:
        val_f = float(score)
        if not math.isfinite(val_f) or not (0.0 <= val_f <= 1.0):
            raise ValueError(f"rerank score out of [0.0, 1.0]: {val_f}")
        validated.append(val_f)
    return validated


class LazyModelManager:
    """Thread-safe lazy loader with deterministic idle TTL eviction and explicit unload."""

    def __init__(
        self,
        embedding_factory: Callable[[], EmbeddingBackend],
        rerank_factory: Callable[[], RerankBackend],
        idle_ttl_secs: float = DEFAULT_IDLE_TTL_SECS,
        monotonic_clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if not math.isfinite(idle_ttl_secs) or idle_ttl_secs <= 0.0:
            raise ValueError("idle_ttl_secs must be positive and finite")
        self._embedding_factory = embedding_factory
        self._rerank_factory = rerank_factory
        self._idle_ttl_secs = float(idle_ttl_secs)
        self._clock = monotonic_clock
        self._lock = threading.Lock()
        self._embedding: EmbeddingBackend | None = None
        self._reranker: RerankBackend | None = None
        self._last_used: dict[str, float] = {}

    @property
    def idle_ttl_secs(self) -> float:
        """Configured idle eviction TTL in seconds."""
        return self._idle_ttl_secs

    def loaded_models(self) -> list[str]:
        """Return sorted names of currently loaded models."""
        with self._lock:
            return sorted(self._last_used.keys())

    def embed(self, texts: list[str]) -> list[list[float]]:
        """Validate bounds, lazy-load the embedding backend, and return 768-dim vectors."""
        if not texts or len(texts) > MAX_EMBED_BATCH:
            raise ValueError(f"embed batch size must be in 1..={MAX_EMBED_BATCH}, got {len(texts)}")
        if any(not text.strip() for text in texts):
            raise ValueError("embed input texts must not be empty or whitespace-only")

        with self._lock:
            if self._embedding is None:
                self._embedding = self._embedding_factory()
            backend = self._embedding
            self._last_used["embedding"] = self._clock()

        vectors = backend.embed(texts)
        return _validate_embedding_batch(vectors, len(texts))

    def rerank(self, query: str, candidates: list[str]) -> list[float]:
        """Validate bounds, lazy-load the reranker backend, and return ``[0.0, 1.0]`` scores."""
        if not query.strip():
            raise ValueError("rerank query must not be empty or whitespace-only")
        if not candidates or len(candidates) > MAX_RERANK_CANDIDATES:
            raise ValueError(
                f"rerank candidate count must be in 1..={MAX_RERANK_CANDIDATES}, "
                f"got {len(candidates)}"
            )

        with self._lock:
            if self._reranker is None:
                self._reranker = self._rerank_factory()
            backend = self._reranker
            self._last_used["reranker"] = self._clock()

        scores = backend.score(query, candidates)
        return _validate_rerank_scores(scores, len(candidates))

    def evict_idle(self) -> list[str]:
        """Evict models idle for at least ``idle_ttl_secs`` and return sorted evicted names."""
        with self._lock:
            now = self._clock()
            evicted: list[str] = []
            for name, last in list(self._last_used.items()):
                if now - last >= self._idle_ttl_secs:
                    self._drop_model_locked(name)
                    evicted.append(name)
            return sorted(evicted)

    def unload(self, model: str | None = None) -> list[str]:
        """Explicitly unload one named model or all loaded models when ``model`` is ``None``."""
        if model is not None and model not in _VALID_MODEL_NAMES:
            raise ValueError(f"unknown model: {model}")

        with self._lock:
            targets = list(self._last_used.keys()) if model is None else [model]
            unloaded: list[str] = []
            for name in targets:
                if name in self._last_used:
                    self._drop_model_locked(name)
                    unloaded.append(name)
            return sorted(unloaded)

    def _drop_model_locked(self, name: str) -> None:
        if name == "embedding":
            self._embedding = None
        elif name == "reranker":
            self._reranker = None
        self._last_used.pop(name, None)


__all__ = [
    "DEFAULT_IDLE_TTL_SECS",
    "EMBEDDING_DIM",
    "MAX_DETERMINISTIC_TEXT_CHARS",
    "MAX_EMBED_BATCH",
    "MAX_RERANK_CANDIDATES",
    "DeterministicHashEmbeddingBackend",
    "DeterministicOverlapRerankBackend",
    "EmbeddingBackend",
    "LazyModelManager",
    "OnnxEmbeddingBackend",
    "OnnxRerankBackend",
    "RerankBackend",
    "verify_artifact_sha256",
]
