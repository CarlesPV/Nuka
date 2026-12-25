# Module: `nuka-tts-worker` (`bins/nuka-tts-worker`)

- **Status:** `PRE-CODE` (scaffold; sole `ort` crate)
- **Owner Skill:** `nuka-ai-python-voice`
- **Phase:** `F1C-core` (expanded F1D, `AudioSeal` + C2PA F4.0)
- **Requirements:** `RF-06, RLEG-09`
- **ADRs:** `ADR-003`

## Responsibility
Isolated local TTS worker binary running `kokoro-v1.0.onnx` (and `AudioSeal` in F4.0) over UDS IPC. **Only crate in the entire workspace permitted to link `ort`/`ort-sys`.**

## Key Interfaces & Entry Points
- `bins/nuka-tts-worker/src/main.rs`: scaffold binary
- `bins/nuka-tts-worker/Cargo.toml`: `ort = "=2.0.0-rc.15"` (`default-features = false, features = ["std", "ndarray", "load-dynamic"]`)

## Dependencies & Forbidden Imports
- Allowed: `nuka-domain`, `nuka-ports`, `rubato`, `ort`, (`nuka-infra-common/c2pa` in F4.0 only)
- Forbidden: `reqwest`, `bip39`, `aws-lc-*`, `espeak-ng`

## Invariants Enforced
- Isolated ONNX runtime (`0 ort` in `nuka-server` and `nuka-adapters-ai`)
- Zero network egress (`0 reqwest`) and zero seed access (`0 bip39`)

## Tests & Gates
- Unit/benchmark: pending F1C-core
- Coverage target: `>= 75%`
