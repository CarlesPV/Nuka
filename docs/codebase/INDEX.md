# Nuka v5.4.0 Codebase Index

Single-screen AI-first map of the live Phase 1A Step 1 monorepo on `feat/f1a-step1-llm-router` (branched from `develop` @ `602e3f0`; `feat/f0-openmetrics` merged & deleted).
Source of truth: `docs/01_Documento_Base.md`, `docs/02_Documento_de_Requisitos.md`, `docs/03_Documento_de_Arquitectura.md`, `docs/04_Ingenieria_Seguridad_y_QA.md`.

## Phase & Spike Summary

- **Spec Version:** `v5.4.0` (62 requirements: 27 `RF`, 18 `RNF`, 13 `RLEG`, 4 `RHW`)
- **Current Phase:** `F1A` Step 1 (`nuka-adapters-ai`, `ContextBudget`, Router L0-L1, pinned `prompts/`, Playbook B generator) Gates 0-5 `PASS` on `feat/f1a-step1-llm-router` (branched from `develop` @ `602e3f0`; uncommitted pending user review); Day-1 Spike 5/5 gates `PASS`
- **Toolchain:** Rust `1.100.1` (`edition = "2024"`, MSRV `1.92`, `global-min-publish-age = "7 days"`), CPython `3.14.4` (`uv`), Flutter `3.38.2` (CI pinned; `>=3.38.0`) / Dart `>=3.10.0`
- **Day-1 Spike Status:** SQLCipher+`sqlite-vec` `PASS` (upstream CVE note), LLM/SSM Canary `PASS` (`Qwen3.5-4B` CUDA `4137 MiB` `-c 4096` / `4253 MiB` `-c 8192`, `canary_leaked=false`, `erase_ok_mode=body_model`), `docling-slim` `FALLBACK_ACTIVATED`, `models.lock.json` `PASS_SPIKE_PINNED` (`28` entries w/ `8` pinned incl. `5` `prompts/*.txt`), WSL2 Sandbox `PASS` -> see [SPIKE_LOG.md](./SPIKE_LOG.md)
- **CI 4-Tier Setup:** `.github/workflows/ci.yml` + `justfile` + `deny.toml` (`18/18` `cargo-deny 0.22.3` PASS, `utoipa 6.0.0` `MIT OR Apache-2.0`, `contracts/openapi.v1.json` frozen with additive `/metrics` OpenMetrics, release `nuka-server` idle `VmRSS = 16.69 MiB <= 192 MiB`, `just ci-pre-push` exit `0` with `199/199` workspace Rust tests + `2/2` nightly + `26` OpenAPI diff tests + `11` router golden validator tests + `28` Python parity/worker tests + `16` Flutter tests, `0 aws-lc-*`, `0` new external crates in `Cargo.lock`, `0` leaks via `gitleaks`)
- **Operational Memory (Tier-2):** Live local coordination state in gitignored `.agents/state/` (`STATUS.md`, `state.json`, `events.jsonl`) managed by `.agents/scripts/project_memory.py` (`8/8` tests) + `SessionStart`/`PostToolUse`/`Stop` hooks (`nuka-project-memory` skill)

## Core Registry Docs

| File | Purpose |
|---|---|
| [INVARIANTS.md](./INVARIANTS.md) | Non-negotiable security, crypto, license, clock, and hygiene invariants |
| [TRACEABILITY.md](./TRACEABILITY.md) | 62-requirement matrix (`RF-01`..`RF-27`, `RNF-01`..`RNF-18`, `RLEG-01`..`RLEG-13`, `RHW-01`..`RHW-04`) |
| [SPIKE_LOG.md](./SPIKE_LOG.md) | Empirical 2026-12-25 Day-1 Spike measurements on `dev-laptop-8845hs` and `dev-win-rtx3060ti` |
| [CHANGE_LOG.md](./CHANGE_LOG.md) | Reverse-chronological Gate 5 sync log |

## 15 Rust Crates (`core/`, `packs/`, `bins/`)

| Crate | Path | Status | Card |
|---|---|---|---|
| `nuka-domain` | `core/nuka-domain/` | `G4-PASS` (8 pure modules, Barrier 1, Markdown AST, PII scrubber, L0-L3, RFC 7396, `RevocationCache::with_checked_read_guard`; 44 tests, `92.99%` cov) | [crates/nuka-domain.md](./crates/nuka-domain.md) |
| `nuka-ports` | `core/nuka-ports/` | `G4-PASS` (24 exact traits incl. required `LlmProvider::erase_slot` + 24 fakes incl. erase tracking; 4 tests, `83.23%` cov) | [crates/nuka-ports.md](./crates/nuka-ports.md) |
| `nuka-infra-common` | `core/nuka-infra-common/` | `G4-PASS` (`crypto` + `http-client`, direct `PASETO v4.public`, `SafeHttpClient` 6 profiles, `RedactingJsonLayer`, `NuktLedger` exact append-only API; 44 tests, `83.67%` cov) | [crates/nuka-infra-common.md](./crates/nuka-infra-common.md) |
| `nuka-application` | `core/nuka-application/` | `G4-PASS` (`#![forbid(unsafe_code)]`, `context_budget.rs`, `router.rs` L0-L1 + 1-retry local `enable_thinking` + `<untrusted_data_<nonce>>`; 25 tests, `95.96%` cov) | [crates/nuka-application.md](./crates/nuka-application.md) |
| `nuka-adapters-sqlcipher` | `core/nuka-adapters-sqlcipher/` | `G4-PASS` (21+2/6+2 DDL, `vec0`+FTS5, `audit.rs`, `admin_ops.rs` incl. `collect_storage_metrics`, `reencrypt.rs` blind-index HMAC re-index, `DualStoragePool`; 41 normal + 2 nightly tests, `87.37%` cov) | [crates/nuka-adapters-sqlcipher.md](./crates/nuka-adapters-sqlcipher.md) |
| `nuka-adapters-ai` | `core/nuka-adapters-ai/` | `G4-PASS` (`#![deny(unsafe_code)]`, `llama_client.rs` loopback/`.no_proxy()`/`cache_prompt: false`/`erase_slot`, `api_key.rs` `0600`+`O_NOFOLLOW`, `models_lock.rs`, `preset_config.rs`; `0 ort`, `0 aws-lc-*`, 22 tests, `77.36%` cov) | [crates/nuka-adapters-ai.md](./crates/nuka-adapters-ai.md) |
| `nuka-adapters-mcp` | `core/nuka-adapters-mcp/` | `PRE-CODE` (scaffold) | [crates/nuka-adapters-mcp.md](./crates/nuka-adapters-mcp.md) |
| `nuka-adapters-push` | `core/nuka-adapters-push/` | `PRE-CODE` (scaffold) | [crates/nuka-adapters-push.md](./crates/nuka-adapters-push.md) |
| `nuka-server` | `core/nuka-server/` | `G4-PASS` (`lib.rs`+`main.rs`, 9 `admin` subcommands + `export openapi`, OpenAPI 3.1 freeze, `/healthz`, `/readyz`, OpenMetrics `:8445 /metrics`, loopback `serve`, `RLIMIT_CORE = 0`, 3 SKU builds; `89.15%` cov, `16.69 MiB` idle RSS) | [crates/nuka-server.md](./crates/nuka-server.md) |
| `pack-personal` | `packs/pack-personal/` | `PRE-CODE` (scaffold) | [crates/pack-personal.md](./crates/pack-personal.md) |
| `pack-search` | `packs/pack-search/` | `PRE-CODE` (scaffold) | [crates/pack-search.md](./crates/pack-search.md) |
| `pack-domotics` | `packs/pack-domotics/` | `PRE-CODE` (scaffold; excl. B2B) | [crates/pack-domotics.md](./crates/pack-domotics.md) |
| `pack-corporate` | `packs/pack-corporate/` | `PRE-CODE` (scaffold; B2B only) | [crates/pack-corporate.md](./crates/pack-corporate.md) |
| `nuka-tts-worker` | `bins/nuka-tts-worker/` | `PRE-CODE` (sole `ort` crate) | [crates/nuka-tts-worker.md](./crates/nuka-tts-worker.md) |
| `nuka-gpu-gateway` | `bins/nuka-gpu-gateway/` | `PRE-CODE` (scaffold) | [crates/nuka-gpu-gateway.md](./crates/nuka-gpu-gateway.md) |

## 3 Python Workers (`workers/`, `uv`)

| Worker | Path | Status | Card |
|---|---|---|---|
| `rag_ner_worker_py` | `workers/rag_ner_worker_py/` | `PRE-CODE` (smoke scaffold) | [workers/rag_ner_worker_py.md](./workers/rag_ner_worker_py.md) |
| `doc_ingest_worker_py` | `workers/doc_ingest_worker_py/` | `PRE-CODE` (clean fallback base) | [workers/doc_ingest_worker_py.md](./workers/doc_ingest_worker_py.md) |
| `media_batch_worker_py` | `workers/media_batch_worker_py/` | `PRE-CODE` (smoke scaffold) | [workers/media_batch_worker_py.md](./workers/media_batch_worker_py.md) |

## Flutter Client (`client_flutter/lib/`)

| Unit | Path | Status | Card |
|---|---|---|---|
| `core` | `client_flutter/lib/core/` | `IMPL` (tokens, theme, `FLAG_SECURE`, mascot state, `api_v1_models.dart`, 16 Flutter tests) | [flutter/core.md](./flutter/core.md) |
| `nuka_mascot` | `client_flutter/lib/features/nuka_mascot/` | `PRE-CODE` (UI scaffold) | [flutter/nuka_mascot.md](./flutter/nuka_mascot.md) |
| `assistant_chat` | `client_flutter/lib/features/assistant_chat/` | `PRE-CODE` (UI scaffold) | [flutter/assistant_chat.md](./flutter/assistant_chat.md) |
| `approvals_inbox` | `client_flutter/lib/features/approvals_inbox/` | `PRE-CODE` (UI scaffold) | [flutter/approvals_inbox.md](./flutter/approvals_inbox.md) |
| `memory_manager` | `client_flutter/lib/features/memory_manager/` | `PRE-CODE` (UI scaffold) | [flutter/memory_manager.md](./flutter/memory_manager.md) |
| `modular_packs` | `client_flutter/lib/features/modular_packs/` | `PRE-CODE` (UI scaffold) | [flutter/modular_packs.md](./flutter/modular_packs.md) |
| `system_audit` | `client_flutter/lib/features/system_audit/` | `PRE-CODE` (UI scaffold) | [flutter/system_audit.md](./flutter/system_audit.md) |
