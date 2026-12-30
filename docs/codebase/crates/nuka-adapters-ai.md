# Module: `nuka-adapters-ai` (`core/nuka-adapters-ai`)

- **Status:** `G4-PASS` (`36` tests, `75.47%` line coverage, incl. live `bwrap --seccomp` + UDS client tests)
- **Owner Skill:** `nuka-ai-python-voice`
- **Phase:** `F1B` Step 1 (`sandbox.rs` Linux `bwrap --seccomp` + `rag_worker_client.rs` UDS IPC; expanded F1C-core, F2, F3)
- **Requirements:** `RF-01, RF-02, RF-04, RF-05, RF-06, RF-07, RF-08, RF-13, RNF-04, RNF-08, RNF-10, RNF-15`
- **ADRs:** `ADR-003`

## Responsibility
Local AI adapter bridging `llama-server` Router Mode (loopback-only HTTP, `.no_proxy()`, `cache_prompt: false`, `POST /tokenize`, fail-closed `POST /slots/{i}?action=erase` with `body_model`), `SyncLlamaProvider` implementing `nuka_ports::LlmProvider`, `models.lock.json` + `prompts/*.txt` SHA-256 verification, `0600`+`O_NOFOLLOW` API key loading, and `llama_presets*.ini` validation. Future phases expand UDS IPC to Python workers and `nuka-tts-worker`, mTLS `:8444` GPU gateway client, `whisper.cpp`, and `symphonia =0.6.1` + `rubato` audio decode.

## Key Interfaces & Entry Points
- `core/nuka-adapters-ai/src/lib.rs`: crate root (`#![deny(unsafe_code)]`), re-exports
- `core/nuka-adapters-ai/src/api_key.rs`: `0600` (`mode & 0o7777`) + `O_NOFOLLOW` API key file loader (`ApiKeySecret::into_zeroizing()`)
- `core/nuka-adapters-ai/src/error.rs`: typed adapter error enum
- `core/nuka-adapters-ai/src/llama_client.rs`: loopback-only `async` `LlamaRouterClient` (`cache_prompt: false`, `.no_proxy()`, `tokenize_count` via `POST /tokenize` closing `G3-MED-02`, fail-closed `erase_slot`, `<think>` stripping, VLM `tools=[]`/`RAG=0`) and `SyncLlamaProvider` implementing `nuka_ports::LlmProvider`
- `core/nuka-adapters-ai/src/models_lock.rs`: single-open `O_NOFOLLOW` `models.lock.json` & pinned `prompts/*.txt` SHA-256 verifier
- `core/nuka-adapters-ai/src/preset_config.rs`: `config/llama_presets*.ini` validator (`[qwen3.5-4b]` `ctx-size = 8192`, `image-max-tokens = 1024`)
- `core/nuka-adapters-ai/src/sandbox.rs`: `LinuxBwrapSandboxRunner` (`bwrap --unshare-all --unshare-net --clearenv --cap-drop ALL`), `SandboxProfile`, `SandboxResourceLimits`, `SandboxExecutableSpec`, `SeccompMode`, `SeccompArch`, `compile_seccomp_bpf` (x32 ABI denylist `0x4000_0000` + `socketpair`/`io_uring_*`)
- `core/nuka-adapters-ai/src/rag_worker_client.rs`: `RagWorkerUdsConfig`, `RagWorkerHealth`, `RagWorkerUdsClient` (`0600`+`O_NOFOLLOW` UDS IPC, 4 MiB response cap, 768d embedding & max-16 rerank validation)

## Dependencies & Forbidden Imports
- Allowed: `nuka-domain`, `nuka-ports`, `nuka-infra-common` (`crypto`, `http-client`), `symphonia =0.6.1` (`default-features = false`), `rubato`
- Forbidden: `ort`, `aws-lc-*`

## Invariants Enforced
- `#![deny(unsafe_code)]`
- `0 ort` linkage (ONNX TTS isolated to `bins/nuka-tts-worker`)
- `0 aws-lc-*` linkage
- `symphonia` pinned `=0.6.1` exact `MPL-2.0` allowlist (`symphonia-common@0.6.1`)
- Loopback-only HTTP with `.no_proxy()`, `cache_prompt: false`, fail-closed `POST /slots/{i}?action=erase` (`body_model`)
- Single-open `O_NOFOLLOW` verification for `models.lock.json` and `prompts/*.txt` SHA-256 digests

## Tests & Gates
- Unit/integration: `core/nuka-adapters-ai/tests/f1a_step1_llama_and_lock_tdd.rs`, `core/nuka-adapters-ai/tests/f1b_step1_rag_client_and_sandbox_tdd.rs` (incl. live `bwrap --seccomp` + UDS client)
- Gate 3A/3B: re-audit `PASS` (`0 Critical / 0 High / 0 Medium`)
- Test count & measured coverage: `36` tests passing, `75.47%` line coverage (target `>= 75%`)
