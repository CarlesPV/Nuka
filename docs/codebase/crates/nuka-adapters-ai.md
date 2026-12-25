# Module: `nuka-adapters-ai` (`core/nuka-adapters-ai`)

- **Status:** `PRE-CODE` (scaffold)
- **Owner Skill:** `nuka-ai-python-voice`
- **Phase:** `F1A` (expanded F1C-core, F2, F3)
- **Requirements:** `RF-01, RF-02, RF-05, RF-06, RF-07, RF-08`
- **ADRs:** `ADR-003`

## Responsibility
Local AI adapter bridging `llama-server` Router Mode, `models.lock.json` verification, UDS IPC to Python workers and `nuka-tts-worker`, mTLS `:8444` GPU gateway client, `whisper.cpp`, and `symphonia =0.6.1` + `rubato` audio decode.

## Key Interfaces & Entry Points
- `core/nuka-adapters-ai/src/lib.rs`: scaffold placeholder

## Dependencies & Forbidden Imports
- Allowed: `nuka-domain`, `nuka-ports`, `nuka-infra-common` (`crypto`, `http-client`), `symphonia =0.6.1` (`default-features = false`), `rubato`
- Forbidden: `ort`, `aws-lc-*`

## Invariants Enforced
- `0 ort` linkage (ONNX TTS isolated to `bins/nuka-tts-worker`)
- `symphonia` pinned `=0.6.1` exact `MPL-2.0` allowlist (`symphonia-common@0.6.1`)

## Tests & Gates
- Unit/integration: pending F1A
- Coverage target: `>= 75%`
