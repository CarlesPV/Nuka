# Nuka v5.4.0 Codebase Index

Single-screen AI-first map of the live Phase 1B monorepo on `feat/f1b-step3-closure-evals-redteam` (branched from `develop@5001506`, where `F1B Step 2B` was merged; uncommitted working tree; Gates 0-3A/3B & Gate 4 CI Parity PASS, Gate 5 synced; live GPU & physical device E2E runs pending hardware execution).
Source of truth: `docs/01_Documento_Base.md`, `docs/02_Documento_de_Requisitos.md`, `docs/03_Documento_de_Arquitectura.md`, `docs/04_Ingenieria_Seguridad_y_QA.md`.

## Phase & Spike Summary

- **Spec Version:** `v5.4.0` (62 requirements: 27 `RF`, 18 `RNF`, 13 `RLEG`, 4 `RHW`)
- **Current Phase:** `F1B` Step 3 (`G4-PASS` CI Parity - Gates 0-3A/3B & 4 CI Parity PASS, Gate 5 synced; live GPU & physical device E2E runs pending hardware execution) on `feat/f1b-step3-closure-evals-redteam` (branched from `develop@5001506`): Gate 0 Option A (loopback HTTP Release DAST `:8445` inside `unshare -r -n`; HTTPS/mTLS retained for `:8443`/`:8444`), fail-closed startup `--models-lock`/`--jinja-artifact-id` SHA-256 verification, dev-only `#[cfg(feature = "eval-harness")] --canary-file` (with release `compile_error!`) & 17-field `EvalAgentTurnResponse`, `nuka-domain` `iban_regex()` `find_at` cursor-loop fix (`G3A-HIGH-01`) + 260-case strict RFC 2606 ES/EN PII golden recall (`>= 0.98`), hardened `critical_safety.js`/`check_promptfoo_gate.py`/`dast_real_endpoints.py`/`run_redteam_pipeline.py`, Puerta 4 `eval_rag_deepeval.py`, and hardened `ci_device_e2e_preflight.sh`. `F1B Step 2B` merged into `develop@5001506`; `F1B Step 2A` merged into `develop@e3520d9`; `F1B Step 1` merged on `develop@d249a8e`; `F1A` closed & merged on `develop@0a08b8e`; Day-1 Spike 5/5 gates `PASS`
- **Toolchain:** Rust `1.100.1` (`edition = "2024"`, MSRV `1.92`, `global-min-publish-age = "7 days"`), CPython `3.14.4` (`uv`), Flutter `3.50.4` (CI pinned) / Dart `3.14.4` / `flutter_riverpod ^3.5.0`
- **Day-1 Spike Status:** SQLCipher+`sqlite-vec` `PASS` (upstream CVE note), LLM/SSM Canary `PASS` (`Qwen3.5-4B` CUDA `4137 MiB` `-c 4096` / `4253 MiB` `-c 8192`, `canary_leaked=false`, `erase_ok_mode=body_model`), `docling-slim` `FALLBACK_ACTIVATED`, `models.lock.json` `PASS_SPIKE_PINNED` (`28` entries w/ `8` pinned incl. `5` `prompts/*.txt`), WSL2 Sandbox `PASS` -> see [SPIKE_LOG.md](./SPIKE_LOG.md)
- **CI 4-Tier Setup:** `.github/workflows/ci.yml` (`CARGO_INCREMENTAL=0`, `compose-config` job, `fuzz/` in `rust` filter, `evals-js-supply-chain` updated for Step 3) + `justfile` (`[positional-arguments]`, `check-compose`, fail-closed `clean-cov`, `fuzz-f1a`, `fuzz-f1b`, `calibrate-router`, `redteam-f1b`, `eval-rag-f1b`, `dast-release`, `ci-device-e2e`, `ci-pre-push` exit `0`, `ci-nightly`) + `scripts/ci_device_e2e_preflight.sh` (zip-slip `is_relative_to`/symlink/64 MiB cap & hex regex validation) + `deny.toml` (`18/18` `cargo-deny 0.22.3` PASS, `contracts/openapi.v1.json` frozen w/ `36` implemented HTTP operations, `just check-openapi` PASS, `just check-cargo-tree` PASS, release `nuka-server` idle `VmRSS = 18.73 MiB <= 192 MiB`, `436` workspace Rust tests + `2` nightly skipped + `82` `sku-personal,eval-harness`, `nuka-domain` `54` tests, `nuka-server` `73` `sku-personal` / `82` `sku-personal,eval-harness`, `evals/` `53/53` F1B Step 3 Python + `24` router/calibrator = `77` evals tests + `11/11` Node `test_critical_safety.mjs`, `audit_repo_hygiene` & `gitleaks` `0` leaks). Prior Step 2B crate baselines: `nuka-infra-common` `48`, `nuka-application` `74` (`88.24%`), `nuka-adapters-ai` `36` (`75.47%`), `nuka-adapters-sqlcipher` `82` + `2` nightly (`86.90%`), `nuka-adapters-mcp` `16` (`78.26%`), `nuka-adapters-push` `21` (`84.71%`), `pack-personal` `11` (`88.28%`), `pack-search` `15` (`87.91%`), `workers/rag_ner_worker_py` `69` (`97%`), `127/127` Flutter (`85.93%` overall / `88.99%` `lib/core/` / `77.63%` `modular_packs/`), `fuzz/` 4/4 MVP targets `0` crashes, `0 aws-lc-*`. Live GPU (RTX 3060 Ti Promptfoo/DeepEval/Garak) & physical device E2E runs pending hardware execution. Android Gradle/NDK and Windows CMake scaffolds remain pending the client build milestone.
- **Operational Memory (Tier-2):** Live local coordination state in gitignored `.agents/state/` (`STATUS.md`, `state.json`, `events.jsonl`) managed by `.agents/scripts/project_memory.py` (`8/8` tests) + `SessionStart`/`PostToolUse`/`Stop` hooks (`nuka-project-memory` skill)

## Core Registry Docs

| File | Purpose |
|---|---|
| [INVARIANTS.md](./INVARIANTS.md) | Non-negotiable security, crypto, license, clock, and hygiene invariants |
| [TRACEABILITY.md](./TRACEABILITY.md) | 62-requirement matrix (`RF-01`..`RF-27`, `RNF-01`..`RNF-18`, `RLEG-01`..`RLEG-13`, `RHW-01`..`RHW-04`) |
| [SPIKE_LOG.md](./SPIKE_LOG.md) | Empirical 2026-12-25 Day-1 Spike measurements on `dev-laptop-8845hs` and `dev-win-rtx3060ti` |
| [CHANGE_LOG.md](./CHANGE_LOG.md) | Reverse-chronological Gate 5 sync log |

## 15 Rust Crates (`core/`, `packs/`, `bins/`)

> Note: `bins/` holds the 2 compiled Rust workspace binaries (`nuka-tts-worker`, `nuka-gpu-gateway`). Separate `bin/mcp/` is the reserved drop-in directory for external Class A `stdio_sandboxed` MCP binaries (F1B+, referenced in `docs/01..03`).

| Crate | Path | Status | Card |
|---|---|---|---|
| `nuka-domain` | `core/nuka-domain/` | `G4-PASS` (`54` tests; `iban_regex()` `find_at` cursor-loop fix closing `G3A-HIGH-01` fake-prefix & back-to-back IBAN bypasses + `f1b_step3_pii_golden_recall_tdd` 260 strict RFC 2606 ES/EN cases `Recall >= 0.98`; prior Step 2B `91.80%` line cov) | [crates/nuka-domain.md](./crates/nuka-domain.md) |
| `nuka-ports` | `core/nuka-ports/` | `G4-PASS` (24 exact traits incl. required `LlmProvider::erase_slot` + 24 fakes incl. erase tracking; 4 tests) | [crates/nuka-ports.md](./crates/nuka-ports.md) |
| `nuka-infra-common` | `core/nuka-infra-common/` | `G4-PASS` (`#![deny(unsafe_code)]`, `crypto` + `http-client`, direct `PASETO v4.public`, `SafeHttpClient` 6 profiles + strict IPv4-mapped IPv6 `::ffff:0:0/96` rejection + `.no_proxy()`/timeouts/`read_bounded_bytes`, `RedactingJsonLayer`, `NuktLedger`; `48` tests) | [crates/nuka-infra-common.md](./crates/nuka-infra-common.md) |
| `nuka-application` | `core/nuka-application/` | `G4-PASS` (`#![forbid(unsafe_code)]`, `context_budget.rs`, `router.rs`, `chat_service.rs` w/ `run_turn_with_tools`, `rag_service.rs`, `tool_loop.rs` `RF-04`, `l3_service.rs`; `74` tests, `88.24%` cov) | [crates/nuka-application.md](./crates/nuka-application.md) |
| `nuka-adapters-sqlcipher` | `core/nuka-adapters-sqlcipher/` | `G4-PASS` (21+2/6+2 DDL, `vec0`+FTS5, `chat_store.rs`, `device_store.rs`, `rag_store.rs`, `l3_store.rs`, `mcp_store.rs` encrypted MCP/broker CRUD + `list_pack_runtime_states`, `audit.rs`, `admin_ops.rs`, `REENCRYPT_ALL`; `82` tests + `2` nightly skipped, `86.90%` cov) | [crates/nuka-adapters-sqlcipher.md](./crates/nuka-adapters-sqlcipher.md) |
| `nuka-adapters-ai` | `core/nuka-adapters-ai/` | `G4-PASS` (`#![deny(unsafe_code)]`, `llama_client.rs`, `api_key.rs`, `models_lock.rs`, `preset_config.rs`, `sandbox.rs` `bwrap --seccomp` w/ x32 denylist, `rag_worker_client.rs` UDS client; `0 ort`, `0 aws-lc-*`, 36 tests, `75.47%` cov) | [crates/nuka-adapters-ai.md](./crates/nuka-adapters-ai.md) |
| `nuka-adapters-mcp` | `core/nuka-adapters-mcp/` | `G4-PASS` (`rmcp 3.17.0`, `pinning.rs` `TriplePinVerifier` + `O_NOFOLLOW`, `protocol.rs` Barrier 1 + JCS, `client.rs` `StdioMcpSession`/`ClassAMcpClient`, `ics_parser.rs` RFC 5545, `[[bin]] nuka-mcp-ics`; `16` tests, `78.26%` cov) | [crates/nuka-adapters-mcp.md](./crates/nuka-adapters-mcp.md) |
| `nuka-adapters-push` | `core/nuka-adapters-push/` | `G4-PASS` (`NtfyPushAdapter`, `SafeHttpNtfyTransport`, opaque `wk_*` blind 0-PII wakes, `ntfy.sh` block, `100.64.0.0/10` CGNAT + IPv4-mapped IPv6 rejection, anti-wake-storm dedup & rate limiter; `21` tests, `84.71%` cov) | [crates/nuka-adapters-push.md](./crates/nuka-adapters-push.md) |
| `nuka-server` | `core/nuka-server/` | `G4-PASS` (CI Parity: `73` `sku-personal` / `82` `sku-personal,eval-harness` tests, release `VmRSS = 18.73 MiB <= 192 MiB`, startup `--models-lock`/`--jinja-artifact-id` SHA-256 verifier, dev-only `--canary-file` + release `compile_error!` `G3A-LOW-01`, 17-field `EvalAgentTurnResponse`, `openapi`/`cargo-tree` PASS; live GPU/device runs pending) | [crates/nuka-server.md](./crates/nuka-server.md) |
| `pack-personal` | `packs/pack-personal/` | `G4-PASS` (`CalendarProvider`, CalDAV + BYO-OAuth Google Calendar, `SafeHttpCalendarTransport`, sandboxed `.ics <= 2 MiB`; `11` tests, `88.28%` cov) | [crates/pack-personal.md](./crates/pack-personal.md) |
| `pack-search` | `packs/pack-search/` | `G4-PASS` (`SearchProvider`, `LoopbackSearxng`, NFKC + PII/secret scrubber, `<= 10 req/min`, fail-closed taint block; `15` tests, `87.91%` cov) | [crates/pack-search.md](./crates/pack-search.md) |
| `pack-domotics` | `packs/pack-domotics/` | `PRE-CODE` (scaffold; excl. B2B) | [crates/pack-domotics.md](./crates/pack-domotics.md) |
| `pack-corporate` | `packs/pack-corporate/` | `PRE-CODE` (scaffold; B2B only) | [crates/pack-corporate.md](./crates/pack-corporate.md) |
| `nuka-tts-worker` | `bins/nuka-tts-worker/` | `PRE-CODE` (sole `ort` crate) | [crates/nuka-tts-worker.md](./crates/nuka-tts-worker.md) |
| `nuka-gpu-gateway` | `bins/nuka-gpu-gateway/` | `PRE-CODE` (scaffold) | [crates/nuka-gpu-gateway.md](./crates/nuka-gpu-gateway.md) |

## 3 Python Workers (`workers/`, `uv`)

| Worker | Path | Status | Card |
|---|---|---|---|
| `rag_ner_worker_py` | `workers/rag_ner_worker_py/` | `G4-PASS` (UDS IPC `0600`+`O_NOFOLLOW`, `LazyModelManager` ONNX embeddings/reranker + deterministic test backends, `69` tests, `97%` cov) | [workers/rag_ner_worker_py.md](./workers/rag_ner_worker_py.md) |
| `doc_ingest_worker_py` | `workers/doc_ingest_worker_py/` | `PRE-CODE` (clean fallback base) | [workers/doc_ingest_worker_py.md](./workers/doc_ingest_worker_py.md) |
| `media_batch_worker_py` | `workers/media_batch_worker_py/` | `PRE-CODE` (smoke scaffold) | [workers/media_batch_worker_py.md](./workers/media_batch_worker_py.md) |

## Flutter Client (`client_flutter/lib/`)

| Unit | Path | Status | Card |
|---|---|---|---|
| `core` | `client_flutter/lib/core/` | `G4-PASS` (Flutter `3.50.4`/`Dart 3.14.4`/`flutter_riverpod 3.5.0`, Palette A "Hielo", adaptive M3 `NukaShell`, `FLAG_SECURE` on mount & tab switches, `NukaSha256`, `SpkiPinVerifier`, `JcsCanonicalizer`, `l3_crypto.dart` recursive-descent 0-float + duplicate-key JSON parser / Rust JCS parity / `WakeDeduplicator`, `PairingCrypto`, `HttpNukaApiClient`/`InMemoryNukaApiRepository` REST/WS + Auth/Devices + L3, `SafeMarkdownView`, `api_v1_models.dart` incl. 7 L3/push DTOs; `113/113` tests, `86.41%` overall / `88.51%` `lib/core/` cov) | [flutter/core.md](./flutter/core.md) |
| `nuka_mascot` | `client_flutter/lib/features/nuka_mascot/` | `G4-PASS` (`NukaMascotPainter` 1:1 Canela suave husky, `NukaMascotWidget`, standalone/greeting Shiny trigger, `NukaShinyOverlay`, `MascotController`) | [flutter/nuka_mascot.md](./flutter/nuka_mascot.md) |
| `assistant_chat` | `client_flutter/lib/features/assistant_chat/` | `G4-PASS` (`AssistantChatPage`, `ChatController`, `AiAbuseReportDialog`, Art. 50 disclosure, 0-PII abuse report, taint banner, fork-clean, cancel, `SafeMarkdownView`) | [flutter/assistant_chat.md](./flutter/assistant_chat.md) |
| `approvals_inbox` | `client_flutter/lib/features/approvals_inbox/` | `G4-PASS` (`ApprovalsInboxPage`, `ApprovalsController`, local SHA-256 verification fail-closed, Punycode/mismatch warnings, RFC 7396 typed edit fields, `INQUIRY`, `UNKNOWN_EXTERNAL_OUTCOME` reconcile, `FLAG_SECURE`, `137` symmetric ES/EN `.arb` keys) | [flutter/approvals_inbox.md](./flutter/approvals_inbox.md) |
| `memory_manager` | `client_flutter/lib/features/memory_manager/` | `G4-PASS` (`MemoryManagerCard`, `MemoryController`, Layer-2 quarantine vs verified memories, user context rules CRUD) | [flutter/memory_manager.md](./flutter/memory_manager.md) |
| `modular_packs` | `client_flutter/lib/features/modular_packs/` | `G4-PASS` (`ModularPacksController`, `ModularPacksCard`, capabilities + `/api/v1/rules` CRUD, localized error mapping, `159` symmetric ES/EN `.arb` keys; `77.63%` cov) | [flutter/modular_packs.md](./flutter/modular_packs.md) |
| `system_audit` | `client_flutter/lib/features/system_audit/` | `G4-PASS` (`DeviceManagementCard`, `DevicesController`, QR PoP/SAS pairing, device inventory/rotation/revocation; `system_audit_card.dart` adaptive 200% `TextScaler` layout, audit viewer F2) | [flutter/system_audit.md](./flutter/system_audit.md) |
