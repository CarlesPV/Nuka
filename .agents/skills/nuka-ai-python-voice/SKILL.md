---
name: nuka-ai-python-voice
description: Configures local LLM inference (`llama-server` Router Mode), isolated Python `uv` workers, RAG/NER/OCR/diarization models, and the offline STT/TTS voice pipeline for Nuka v5.4.0. Use when implementing or reviewing `llama_presets*.ini`, `models.lock.json`, `workers/*`, `whisper.cpp`, `bins/nuka-tts-worker`, `AudioSeal`, or VRAM/RAM budgets.
---

# Nuka AI, Python Workers, and Voice Skill

Domain owner for local inference orchestration, the 3 isolated Python workers, and the symmetric ES/EN voice pipeline under Nuka v5.4.0.

## Scope & Boundaries

**Owns:**
- `llama-server` Router Mode (`--models-max 1 --api-key-file`), 4 INI presets, `ContextBudget`, `<think>` stripping, and optional `tier:cloud_byo` (F2 *Should*, default OFF).
- 3 isolated Python workers (`uv` + `uv.lock` + separate `.venv`s): `workers/rag_ner_worker_py`, `workers/doc_ingest_worker_py`, `workers/media_batch_worker_py`.
- Voice pipeline: `whisper.cpp` (`whisper-small` CPU PTT, `whisper-large-v3-turbo` batch), `symphonia =0.6.1` + `rubato`, `bins/nuka-tts-worker` (`ort`, `kokoro-v1.0.onnx`, `CMUdict`, ES G2P), F3 `microWakeWord`, F4.0 `Meta AudioSeal` + `c2pa`, and `LanguagePack` ISO 639-1.

**Does NOT own (delegate to peer skills):**
- Rust server core, Axum/WSS API, MCP bus, or `SafeHttpClient` (`nuka-rust-core`).
- SQLCipher dual-DB schema, HKDF keys, BIP-39, or `STREAM` AEAD (`nuka-crypto-storage`).
- `bwrap`, AppArmor, `seccomp`, cgroup v2, CI pipelines, or `systemd` (`nuka-devsecops-infra`).
- Air-gap red-teaming, Promptfoo/Garak/PyRIT, or DeepEval gates (`nuka-ai-redteam-evals`).
- Client-side `Silero VAD` FFI and Flutter audio capture (`nuka-flutter-client`).

## Mandatory Workflow & Gate Responsibilities

1. **Gate 0 Contract:** Verify hardware preset (`dev-win-rtx3060ti`, `dev-laptop-8845hs`, `prod-hybrid`), model license (`Apache-2.0`/`MIT`/`BSD`), and `models.lock.json` entries before implementation.
2. **Gate 1 TDD Red:** Author deterministic tests (mocked IPC, 0 network) covering `<think>` stripping, `action=erase` KV isolation, `cloud_byo` fail-closed `'und'` blocking, and G2P ES golden phrases (`>= 150`).
3. **Gate 2 Implementation:** Enforce `0 bytes ort` in `nuka-server`/`nuka-adapters-ai`/`nuka-gpu-gateway`, `0 reqwest` in `bins/nuka-tts-worker`, no-network worker IPC (`UDS`/`stdio` token via `0600` file/pipe/`stdin`, never `argv`/`env`), and `0 torch` / `0 pickle` rules.
4. **Gate 3 & 4 Handoff:** Hand Python lockfiles and license scans to `nuka-compliance-licensing` and model/prompt changes to `nuka-ai-redteam-evals`. Run the verification script below.

## Progressive Disclosure References

- [Models, Presets, and VRAM/RAM Budgets](./references/models-vram-budgets.md): `llama-server` Router Mode, 4 INI files, Day-1 SSM *Gated DeltaNet* leak probe (`Gemma 4 E4B` fallback), MoE/B2B presets, `ContextBudget`, `<think>` strip, `tier:cloud_byo`.
- [Python `uv` Worker Isolation](./references/python-uv-isolation.md): 3 `.venv` workers, UDS/`stdio` IPC, cgroup limits, `MPL-2.0` allowlist, banned packages, `pickletools.genops()` 0-5 rule.
- [Voice STT/TTS Pipeline](./references/voice-stt-tts-pipeline.md): `whisper.cpp`, `symphonia =0.6.1` + `rubato`, `bins/nuka-tts-worker`, `kokoro-v1.0.onnx` + `CMUdict` + ES G2P, `microWakeWord`, `AudioSeal`, `LanguagePack`.
- [verify_models_lock_and_venvs.py](./scripts/verify_models_lock_and_venvs.py): Validates `models.lock.json` schema/digests and checks worker `pyproject.toml`/`uv.lock` hygiene against banned Python dependencies (handles pre-code state cleanly).

## Verification Checklist

- [ ] Run `python .agents/skills/nuka-ai-python-voice/scripts/verify_models_lock_and_venvs.py --repo-root .` with exit code `0`.
- [ ] Confirm `llama-server` uses `--models-max 1 --api-key-file` and 1 resident preset `[qwen3.5-4b]` in `config/llama_presets.ini`.
- [ ] Confirm 100% `<think>...</think>` stripping before DB persistence or UI delivery.
- [ ] Confirm Day-1 Spike checks SSM/Gated DeltaNet zeroing after `POST /slots/{i}?action=erase` (fallback: `Gemma 4 E4B IQ4_XS`).
- [ ] Confirm zero banned deps (`torch`, `torchcodec`, `soundfile`, `chardet`, `PyMuPDF`, `EasyOCR`, `openWakeWord`, `espeak-ng`, `libav*`) and zero unsafe pickle extensions.
- [ ] Confirm `nuka-server <= 192 MiB RSS` idle (`0 bytes ort`) and `0 reqwest` in `bins/nuka-tts-worker`.
