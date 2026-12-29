# Module: `doc_ingest_worker_py` (`workers/doc_ingest_worker_py`)

- **Status:** `PRE-CODE` (clean Day-1 Spike fallback base activated)
- **Owner Skill:** `nuka-ai-python-voice`
- **Phase:** `F3`
- **Requirements:** `RF-08`
- **ADRs:** `ADR-003`

## Responsibility
Isolated document ingestion and OCR worker over UDS IPC (`CER <= 5%`). Runs clean fallback stack after Day-1 Spike excluded `docling-slim` FFmpeg/LGPL/CVE transitive dependencies.

## Key Interfaces & Entry Points
- `workers/doc_ingest_worker_py/src/doc_ingest_worker/server.py`: UDS server scaffold
- `workers/doc_ingest_worker_py/pyproject.toml`: `charset-normalizer`, `numpy`, `onnxruntime`, `pyclipper`, `pydantic`, `pypdfium2`

## Dependencies & Forbidden Imports
- Allowed: `pypdfium2`, `onnxruntime`, `charset-normalizer`, `numpy`, `pyclipper`, `pydantic`
- Forbidden: `torch`, `opencv-python*` (FFmpeg libs), `scipy` (LGPL `libquadmath*.so`), `shapely` (LGPL-2.1 `libgeos*.so`), `pillow==13.0.0` (`CVE-2026-137940`), `PyMuPDF`, `EasyOCR`, `chardet`

## Invariants Enforced
- 0 CVEs, 0 LGPL, 0 FFmpeg, 0 PyTorch (verified in `docs/codebase/SPIKE_LOG.md`)
- Strict `mypy` + `ruff` + `verify_py_licenses.py`

## Tests & Gates
- Smoke: `workers/doc_ingest_worker_py/tests/test_smoke.py`
- Coverage target: `>= 80%`
