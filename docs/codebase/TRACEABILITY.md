# Nuka v5.4.0 62-Requirement Traceability Matrix

Source of truth: `docs/02_Documento_de_Requisitos.md` section 8.1 (**62 exact IDs**: 27 `RF` + 18 `RNF` + 13 `RLEG` + 4 `RHW`, zero orphans).
Status enums: `PRE-CODE`, `RED`, `IMPL`, `G3-PASS`, `G4-PASS`, `VERIFIED`, `DEFERRED`.

## Functional Requirements (RF-01..RF-27)

| ID | Pri | Phase | Source Files | Test Paths | Gate Status | Notes |
|---|---|---|---|---|---|---|
| RF-01 | M | F1A / F2 | `core/nuka-domain/src/lib.rs` (`validate_cloud_byo_allowed`) | `core/nuka-domain/src/lib.rs` | `PRE-CODE` | F0 fail-closed `cloud_byo` guard only; router pending F1A |
| RF-02 | M | F1A | `config/llama_presets*.ini`, `scripts/spike_day1_llm.sh` | `-` | `PRE-CODE` | Presets scaffolded; live SSM/Jinja Spike pending LLM run |
| RF-03 | M | F1B / F2 / F4.0 | `core/nuka-adapters-mcp/src/lib.rs`, `packs/*` | `core/nuka-server/tests/hexagonal_dag.rs` | `PRE-CODE` | Pack crates & SKU gates scaffolded; Dual MCP pending F1B |
| RF-04 | M | F1B | `core/nuka-server/src/main.rs` (`KillSwitch`) | `-` | `PRE-CODE` | Admin CLI stub; tool loop & cgroup limits pending F1B |
| RF-05 | M | F1A / F2 | `config/llama_presets*.ini` | `-` | `PRE-CODE` | Reasoning/MoE presets present; adapter pending F1A |
| RF-06 | M | F1C-core / F1D / F4.0 | `bins/nuka-tts-worker/src/main.rs` | `-` | `PRE-CODE` | Sole `ort` crate scaffolded; Kokoro/VAD pending F1C-core |
| RF-07 | M | F2 / F3 / F4.0 | `workers/media_batch_worker_py/src/media_batch_worker/worker.py` | `workers/media_batch_worker_py/tests/test_smoke.py` | `PRE-CODE` | Worker smoke scaffold; batch diarization pending F2 |
| RF-08 | M | F3 | `workers/doc_ingest_worker_py/src/doc_ingest_worker/server.py` | `workers/doc_ingest_worker_py/tests/test_smoke.py` | `PRE-CODE` | Clean fallback base activated (`pypdfium2`+`onnxruntime`) |
| RF-09 | M | F1B | `core/nuka-adapters-sqlcipher/src/lib.rs` | `-` | `PRE-CODE` | 3 segregated async queues pending F1B DDL |
| RF-10 | M | F1A | `core/nuka-domain/src/lib.rs` (`TaintState`) | `core/nuka-domain/src/lib.rs` | `PRE-CODE` | Monotonic `TaintState` + proptest done; spillover F1A |
| RF-11 | M | F1A | `core/nuka-adapters-sqlcipher/src/lib.rs` | `-` | `PRE-CODE` | Layer-2 quarantine DDL pending F1A |
| RF-12 | M | F1A | `client_flutter/lib/features/memory_manager/memory_manager_card.dart` | `-` | `PRE-CODE` | UI card scaffold; vault binding pending F1A |
| RF-13 | M | F1B / F4.0 | `workers/rag_ner_worker_py/src/rag_ner_worker/server.py` | `workers/rag_ner_worker_py/tests/test_smoke.py` | `PRE-CODE` | `sqlite-vec` `vec0 int8[768]` 3-key verified in Spike |
| RF-14 | M | F4.0 | `packs/pack-corporate/src/lib.rs` | `-` | `DEFERRED` | B2B `MailProvider` + Jira Cloud v3 (F4.0) |
| RF-15 | M | F1B / F2 / F4.0 | `packs/pack-personal/src/lib.rs` | `-` | `PRE-CODE` | `CalendarProvider` trait in `nuka-ports`; impl F1B |
| RF-16 | M | F1B / F2 | `packs/pack-search/src/lib.rs` | `-` | `PRE-CODE` | `SearchProvider` trait in `nuka-ports`; impl F1B |
| RF-17 | M | F1B / F2 | `client_flutter/lib/features/approvals_inbox/approvals_inbox_page.dart`, `core/nuka-infra-common/src/crypto.rs` | `-` | `PRE-CODE` | L3 tags (`L3_APPROVAL`, `L3_INQUIRY`, `L3_RECONCILE`) defined |
| RF-18 | M | F2 / F4.0 | `-` | `-` | `PRE-CODE` | Proactive automations & Art. 88 windows |
| RF-19 | M | F3 / F4.x | `packs/pack-domotics/src/lib.rs` | `-` | `DEFERRED` | Excluded from `sku-b2b-f40`; B2C F4.x |
| RF-20 | M | F3 / F4.x | `packs/pack-domotics/src/lib.rs` | `-` | `DEFERRED` | Smart TV/lights/scenes (F3 / F4.x) |
| RF-21 | M | F3 / F4.x | `packs/pack-domotics/src/lib.rs` | `-` | `DEFERRED` | Wyoming/ESPHome LAN TTS (F3 / F4.x) |
| RF-22 | S | F3 / F4.x | `packs/pack-domotics/src/lib.rs` | `-` | `DEFERRED` | Hands-free Wyoming + `microWakeWord` (F3 / F4.x) |
| RF-23 | M | F1A-F4.x | `client_flutter/lib/app.dart`, `client_flutter/lib/l10n/*.arb` | `client_flutter/test/` | `PRE-CODE` | Flutter scaffold, ES/EN `.arb`, `FLAG_SECURE` channel |
| RF-24 | M | F1A-F4.0 | `client_flutter/lib/core/mascot/nuka_mascot_state.dart`, `client_flutter/lib/features/nuka_mascot/nuka_mascot_home_page.dart` | `-` | `PRE-CODE` | Mascot state enum & home scaffold |
| RF-25 | M | F1B / F2 / F4.0 | `client_flutter/lib/features/modular_packs/modular_packs_card.dart` | `-` | `PRE-CODE` | Modular packs UI scaffold |
| RF-26 | S | F2 | `client_flutter/lib/features/system_audit/system_audit_card.dart`, `core/nuka-server/src/main.rs` | `-` | `PRE-CODE` | Audit viewer UI scaffold & `AuditVerify` CLI stub |
| RF-27 | M | F1A / F1B / F1C-core | `core/nuka-server/src/main.rs` (`RevokeDevice`) | `-` | `PRE-CODE` | Admin CLI stub; `RwLock` revocation pending F1A |

## Non-Functional Requirements (RNF-01..RNF-18)

| ID | Pri | Phase | Source Files | Test Paths | Gate Status | Notes |
|---|---|---|---|---|---|---|
| RNF-01 | M | F1A / F3 | `-` | `-` | `PRE-CODE` | Routing & L2 fast-path latency budgets |
| RNF-02 | M | F1C-core / F3 | `-` | `-` | `PRE-CODE` | Conversational voice latency budgets |
| RNF-03 | M | F1A / F1B / F3 | `-` | `-` | `PRE-CODE` | Text chat TTFT & encrypted RAG latency budgets |
| RNF-04 | M | F1A-F4.0 | `config/llama_presets*.ini`, `scripts/spike_day1_llm.sh` | `-` | `PRE-CODE` | VRAM/RAM budgets; live probe pending LLM run |
| RNF-05 | M | F0-F4.0 | `core/nuka-server/Cargo.toml`, `core/nuka-adapters-sqlcipher/Cargo.toml` | `core/nuka-server/tests/hexagonal_dag.rs` | `IMPL` | `0 ort` in server, `soft_heap_limit64` 96 MiB verified |
| RNF-06 | M | F1B / F3 | `bins/nuka-gpu-gateway/src/main.rs` | `-` | `PRE-CODE` | `:8444` mTLS gateway scaffold |
| RNF-07 | M | F0 / F4.0 | `core/nuka-adapters-sqlcipher/Cargo.toml`, `core/nuka-infra-common/src/crypto.rs` | `core/nuka-server/tests/hexagonal_dag.rs` | `G3-PASS` | SQLCipher `4.21.0` + `sqlite-vec 0.1.9` + `0 aws-lc-*` verified |
| RNF-08 | M | F0 / F1B / F3 | `core/nuka-infra-common/src/http_client.rs` | `-` | `IMPL` | 6 `SafeHttpProfile` enum variants scaffolded |
| RNF-09 | M | F0 / F4.0 | `core/nuka-infra-common/src/crypto.rs` | `-` | `IMPL` | `nuka-<domain>-v1\0` tags defined; PASETO/ES256 impl F1A |
| RNF-10 | M | F1B / F2 / F4.0 | `scripts/setup_wsl2_dev.sh` | `-` | `IMPL` | WSL2 `bwrap 0.11.1`, `unshare -r -n`, `cgroup2fs` verified |
| RNF-11 | M | F1A-F4.0 | `scripts/run_redteam_wsl_airgap.sh`, `evals/*` | `evals/` | `PRE-CODE` | Air-gap 3-port red-team harness scaffolded |
| RNF-12 | M | F0 / F3 / F4.0 | `core/nuka-server/src/main.rs` (`Backup`, `RestoreDr`, `Reencrypt`) | `-` | `IMPL` | CLI subcommands scaffolded; DR drills pending F3 |
| RNF-13 | M | F0 / F2 / F3 / F4.0 | `core/nuka-infra-common/src/crypto.rs` (`Redacted`, `RedactingJsonLayer`) | `-` | `IMPL` | `Redacted<T>` wrapper implemented; `:8445 /metrics` F2 |
| RNF-14 | M | F0 / F3 | `scripts/setup_wsl2_dev.sh`, `deny.toml` | `-` | `IMPL` | Linux LTS backend + Flutter Win11 client targets declared |
| RNF-15 | M | F0 / F4.0 | `deny.toml`, `LICENSE`, `NOTICE`, `scripts/verify_py_licenses.py`, `scripts/verify_models_lock.py` | `.github/workflows/ci.yml` | `G3-PASS` | `18/18` `cargo-deny 0.22.3` PASS; 23-entry `models.lock.json` |
| RNF-16 | M | F0-F3 | `core/nuka-ports/src/lib.rs`, `scripts/check_sql_clock_lint.py`, `.github/workflows/ci.yml` | `core/nuka-ports/src/lib.rs`, `core/nuka-server/tests/hexagonal_dag.rs` | `IMPL` | 24 traits + `FakeClock` + DAG test + SQL clock lint |
| RNF-17 | M | F3 / F4.0 | `-` | `-` | `PRE-CODE` | Tiered availability & HA hardware specs |
| RNF-18 | M | F4.0 | `packs/pack-corporate/src/lib.rs` | `-` | `DEFERRED` | B2B RBAC (4 roles), optional OIDC SSO (F4.0) |

## Legal & Compliance Requirements (RLEG-01..RLEG-13)

| ID | Pri | Phase | Source Files | Test Paths | Gate Status | Notes |
|---|---|---|---|---|---|---|
| RLEG-01 | M | F0 / F1A / F4.x | `core/nuka-domain/src/lib.rs` (`TaintState`) | `core/nuka-domain/src/lib.rs` | `IMPL` | Domain separation & taint lattice; SQL CHECKs F1A |
| RLEG-02 | M | F1A / F1B / F2 | `core/nuka-domain/src/lib.rs` (`validate_cloud_byo_allowed`) | `core/nuka-domain/src/lib.rs` | `IMPL` | Fail-closed `cloud_byo` egress guard (taint, lang, L3) |
| RLEG-03 | M | F2 | `workers/rag_ner_worker_py/src/rag_ner_worker/server.py` | `-` | `PRE-CODE` | ES/EN `GLiNER2` ONNX pseudonymization pending F2 |
| RLEG-04 | M | F0 / F1B | `core/nuka-infra-common/src/crypto.rs` (`TOMBSTONES`) | `-` | `IMPL` | Tombstone domain tag defined; `restic` retention F1B |
| RLEG-05 | M | F0 / F2 / F4.0 | `core/nuka-server/src/main.rs` (`AuditVerify`), `core/nuka-infra-common/src/crypto.rs` (`DR_ACK`) | `-` | `IMPL` | `DR_ACK` tag & CLI stub; chained audit DDL F2 |
| RLEG-06 | M | F2 / F4.0 | `core/nuka-infra-common/src/crypto.rs` (`ARSOLP_DUAL`) | `-` | `PRE-CODE` | ARSOLP dual-control tag defined; endpoints F2 |
| RLEG-07 | M | F2 | `workers/media_batch_worker_py/src/media_batch_worker/worker.py` | `-` | `PRE-CODE` | Diarization default OFF pending DPIA Art. 9 (F2) |
| RLEG-08 | M | F2 / F3 | `workers/media_batch_worker_py/src/media_batch_worker/worker.py` | `-` | `PRE-CODE` | Explicit meeting consent & withdraw (F2/F3) |
| RLEG-09 | M | F1C-core / F2 / F4.0 | `bins/nuka-tts-worker/Cargo.toml` | `-` | `PRE-CODE` | EU AI Act + `AudioSeal` + C2PA planned F1C-core/F4.0 |
| RLEG-10 | M | F0 / F4.0 / F4.x | `SECURITY.md`, `NOTICE`, `deny.toml`, `core/nuka-server/src/main.rs` (`Export`) | `.github/workflows/ci.yml` | `IMPL` | CRA baseline hygiene, `SECURITY.md`, SBOM export stub |
| RLEG-11 | M | F2 | `-` | `-` | `PRE-CODE` | DPIA/EIPD, RAT, DPO review, BYO-OAuth (F2) |
| RLEG-12 | M | F4.0 | `core/nuka-server/src/main.rs` (`ExportTarget::Et64`) | `-` | `DEFERRED` | B2B workplace digital rights & ET 64.4.d (F4.0) |
| RLEG-13 | M | F1C-core / F4.0 / F4.x | `client_flutter/pubspec.yaml`, `client_flutter/l10n.yaml` | `-` | `PRE-CODE` | Store policies, 16 KB ELF, WCAG 2.1 AA / EAA |

## Hardware, OS, Language & Push Requirements (RHW-01..RHW-04)

| ID | Pri | Phase | Source Files | Test Paths | Gate Status | Notes |
|---|---|---|---|---|---|---|
| RHW-01 | M | F0 / F1A / F3 | `docs/codebase/SPIKE_LOG.md` | `-` | `IMPL` | `dev-laptop-8845hs` (780M, 31.3 GB RAM) verified Day-1 |
| RHW-02 | M | F0 / F3 / F4.0 | `scripts/setup_wsl2_dev.sh`, `deny.toml` | `-` | `IMPL` | WSL2 `Ubuntu 26.04.1 LTS` kernel `6.18.58.1` verified |
| RHW-03 | M | F1A-F4.0 | `core/nuka-domain/src/lib.rs` (`LanguageCode`), `client_flutter/lib/l10n/*.arb` | `core/nuka-domain/src/lib.rs` | `IMPL` | Symmetric ES/EN enum & `.arb` scaffolded |
| RHW-04 | M | F1B / F3 | `core/nuka-adapters-push/src/lib.rs` | `-` | `PRE-CODE` | `UnifiedPush/ntfy` adapter scaffold (`0 fcm_blind`) |
