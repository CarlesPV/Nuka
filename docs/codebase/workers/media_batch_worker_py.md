# Module: `media_batch_worker_py` (`workers/media_batch_worker_py`)

- **Status:** `PRE-CODE` (smoke scaffold)
- **Owner Skill:** `nuka-ai-python-voice`
- **Phase:** `F2` / `F3`
- **Requirements:** `RF-07, RLEG-07, RLEG-08`
- **ADRs:** `ADR-003`

## Responsibility
Ephemeral CPU-only batch meeting diarization worker (`stdio`/pipe IPC). Zero persisted voice embeddings; diarization defaults to OFF (`tenants.diarization_enabled = 0`) pending DPIA Art. 9.

## Key Interfaces & Entry Points
- `workers/media_batch_worker_py/src/media_batch_worker/worker.py`: worker scaffold
- `workers/media_batch_worker_py/pyproject.toml`: `numpy`, `pydantic`

## Dependencies & Forbidden Imports
- Allowed: `numpy`, `pydantic` (`Python >=3.13,<3.15`)
- Forbidden: `torch`, `torchcodec`, `soundfile`/`libsndfile`, `libav*`/`libswresample`, network access

## Invariants Enforced
- Zero persisted biometric embeddings
- Non-biometric fallback permanently available

## Tests & Gates
- Smoke: `workers/media_batch_worker_py/tests/test_smoke.py`
- Coverage target: `>= 80%`
