# Module: `rag_ner_worker_py` (`workers/rag_ner_worker_py`)

- **Status:** `G4-PASS` (`69` tests, `97%` coverage)
- **Owner Skill:** `nuka-ai-python-voice`
- **Phase:** `F1B` Step 1 (RAG UDS IPC + ONNX engine); `F2` (GLiNER2 PII NER)
- **Requirements:** `RF-13, RNF-04, RNF-08, RNF-16, RLEG-03`
- **ADRs:** `ADR-003`

## Responsibility
Isolated CPU-only ONNX worker for RAG embeddings (`Qwen3-Embedding-0.6B` MRL `768d`), Stage-2 reranking (`bge-reranker-v2-m3` INT8), and bilingual ES/EN PII NER (`GLiNER2` ONNX) over UDS IPC.

## Key Interfaces & Entry Points
- `workers/rag_ner_worker_py/src/rag_ner_worker/server.py`: `RagUdsServer` (`umask(0o177)`, `0600` socket, `load_session_token_strict` w/ `O_NOFOLLOW`, `verify_session_token`, `MAX_FRAME_BYTES = 4 MiB`, `DEFAULT_SOCKET_TIMEOUT_SECS = 5.0`, `WorkerHealthResponse`, `IpcRequest`, `WorkerConfig`, `handle_request` for `embed`/`rerank`/`unload`)
- `workers/rag_ner_worker_py/src/rag_ner_worker/onnx_engine.py`: `LazyModelManager` (`DEFAULT_IDLE_TTL_SECS = 900.0`), `verify_artifact_sha256` (`O_NOFOLLOW`), `OnnxEmbeddingBackend` (`EMBEDDING_DIM = 768`, `MAX_EMBED_BATCH = 64`), `OnnxRerankBackend` (`MAX_RERANK_CANDIDATES = 16`), `DeterministicHashEmbeddingBackend`, `DeterministicOverlapRerankBackend`
- `workers/rag_ner_worker_py/pyproject.toml`: `numpy`, `onnxruntime`, `pydantic`

## Dependencies & Forbidden Imports
- Allowed: `numpy`, `onnxruntime`, `pydantic` (Python `>=3.13,<3.15`)
- Forbidden: `torch`/PyTorch, `soundfile`, `PyMuPDF`, `EasyOCR`, `chardet`, network access

## Invariants Enforced
- Zero PyTorch, zero outbound network, strict `mypy` + `ruff` (`S` security rules)
- `umask(0o177)`, `0600` UDS mode, `O_NOFOLLOW` session token & model artifact SHA-256 verification, strict 4 MiB framing

## Tests & Gates
- Suites: `workers/rag_ner_worker_py/tests/test_smoke.py`, `workers/rag_ner_worker_py/tests/test_f1b_rag_worker_tdd.py`, `workers/rag_ner_worker_py/tests/test_onnx_engine_unit.py`
- Gate 3A/3B: re-audit `PASS` (`0 Critical / 0 High / 0 Medium`)
- Gate 4: `69` tests passing, `97%` coverage (target `>= 80%`)
