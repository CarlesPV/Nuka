# Module: `rag_ner_worker_py` (`workers/rag_ner_worker_py`)

- **Status:** `PRE-CODE` (smoke scaffold)
- **Owner Skill:** `nuka-ai-python-voice`
- **Phase:** `F1B` (RAG), `F2` (GLiNER2 PII NER)
- **Requirements:** `RF-13, RLEG-03`
- **ADRs:** `ADR-003`

## Responsibility
Isolated CPU-only ONNX worker for RAG embeddings (`Qwen3-Embedding-0.6B` MRL `768d`), Stage-2 reranking (`bge-reranker-v2-m3` INT8), and bilingual ES/EN PII NER (`GLiNER2` ONNX) over UDS IPC.

## Key Interfaces & Entry Points
- `workers/rag_ner_worker_py/src/rag_ner_worker/server.py`: UDS server scaffold
- `workers/rag_ner_worker_py/pyproject.toml`: `numpy`, `onnxruntime`, `pydantic`

## Dependencies & Forbidden Imports
- Allowed: `numpy`, `onnxruntime`, `pydantic` (Python `>=3.13,<3.15`)
- Forbidden: `torch`/PyTorch, `soundfile`, `PyMuPDF`, `EasyOCR`, `chardet`, network access

## Invariants Enforced
- Zero PyTorch, zero outbound network, strict `mypy` + `ruff` (`S` security rules)

## Tests & Gates
- Smoke: `workers/rag_ner_worker_py/tests/test_smoke.py`
- Coverage target: `>= 80%`
