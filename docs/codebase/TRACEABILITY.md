# Nuka v5.4.0 62-Requirement Traceability Matrix

Source of truth: `docs/02_Documento_de_Requisitos.md` section 8.1 (**62 exact IDs**: 27 `RF` + 18 `RNF` + 13 `RLEG` + 4 `RHW`, zero orphans).
Status enums: `PRE-CODE`, `RED`, `IMPL`, `G3-PASS`, `G4-PASS`, `VERIFIED`, `DEFERRED`.

## Functional Requirements (RF-01..RF-27)

| ID | Pri | Phase | Source Files | Test Paths | Gate Status | Notes |
|---|---|---|---|---|---|---|
| RF-01 | M | F1A / F2 | `core/nuka-domain/src/lib.rs` (`validate_cloud_byo_allowed`), `core/nuka-domain/src/autonomy.rs` (`validate_cloud_byo_policy`) | `core/nuka-domain/src/lib.rs`, `core/nuka-domain/tests/step3_domain_tdd.rs` | `IMPL` | Step 3 fail-closed `cloud_byo` policy done; router pending F1A |
| RF-02 | M | F1A | `config/llama_presets*.ini`, `scripts/spike_day1_llm.sh` | `-` | `PRE-CODE` | Presets scaffolded; live SSM/Jinja Spike pending LLM run |
| RF-03 | M | F1B / F2 / F4.0 | `core/nuka-adapters-mcp/src/lib.rs`, `packs/*` | `core/nuka-server/tests/hexagonal_dag.rs` | `PRE-CODE` | Pack crates & SKU gates scaffolded; Dual MCP pending F1B |
| RF-04 | M | F1B | `core/nuka-server/src/admin.rs` (`KillSwitch`), `core/nuka-adapters-sqlcipher/src/admin_ops.rs` (`kill_switch_freeze`) | `core/nuka-server/tests/step5_admin_and_dr_http_tdd.rs` | `IMPL` | Step 5 `kill_switch_freeze` across all 5 action/async tables operational; tool loop & cgroup limits F1B |
| RF-05 | M | F1A / F2 | `config/llama_presets*.ini` | `-` | `PRE-CODE` | Reasoning/MoE presets present; adapter pending F1A |
| RF-06 | M | F1C-core / F1D / F4.0 | `bins/nuka-tts-worker/src/main.rs` | `-` | `PRE-CODE` | Sole `ort` crate scaffolded; Kokoro/VAD pending F1C-core |
| RF-07 | M | F2 / F3 / F4.0 | `workers/media_batch_worker_py/src/media_batch_worker/worker.py` | `workers/media_batch_worker_py/tests/test_smoke.py` | `PRE-CODE` | Worker smoke scaffold; batch diarization pending F2 |
| RF-08 | M | F3 | `workers/doc_ingest_worker_py/src/doc_ingest_worker/server.py` | `workers/doc_ingest_worker_py/tests/test_smoke.py` | `PRE-CODE` | Clean fallback base activated (`pypdfium2`+`onnxruntime`) |
| RF-09 | M | F1B | `core/nuka-adapters-sqlcipher/src/pool.rs`, `core/nuka-adapters-sqlcipher/src/repositories.rs` | `core/nuka-adapters-sqlcipher/tests/step4_pool_rekey_dr_tdd.rs`, `core/nuka-adapters-sqlcipher/tests/step4_pool_repos_errors_tdd.rs` | `G4-PASS` | Step 4 bounded 2-queue writer actor (`high_priority` > `low_priority <= 50 chunks/tx`), `RwLock` barrier & `Drop` deadlock fix done |
| RF-10 | M | F1A | `core/nuka-domain/src/lib.rs` (`TaintState`, `ConversationTaintModel`), `core/nuka-domain/src/barrier1.rs` | `core/nuka-domain/src/lib.rs`, `core/nuka-domain/tests/step3_domain_tdd.rs` | `IMPL` | Step 3 monotonic taint, spillover, fork-clean & Barrier 1 done; DB wiring F1A |
| RF-11 | M | F1A | `core/nuka-adapters-sqlcipher/migrations/0001_vault_schema.sql`, `core/nuka-adapters-sqlcipher/migrations/0001_ephemeral_schema.sql`, `core/nuka-adapters-sqlcipher/src/repositories.rs` | `core/nuka-adapters-sqlcipher/tests/step4_schema_invariants_tdd.rs`, `core/nuka-adapters-sqlcipher/tests/step4_reencrypt_nukt_ports_tdd.rs`, `core/nuka-adapters-sqlcipher/tests/step4_pool_repos_errors_tdd.rs` | `G4-PASS` | Step 4 dual SQLCipher 21+2 / 6+2 DDL, quarantine & spillover recovery done |
| RF-12 | M | F1A | `client_flutter/lib/features/memory_manager/memory_manager_card.dart` | `-` | `PRE-CODE` | UI card scaffold; vault binding pending F1A |
| RF-13 | M | F1B / F4.0 | `core/nuka-adapters-sqlcipher/src/vector_fts.rs`, `workers/rag_ner_worker_py/src/rag_ner_worker/server.py` | `core/nuka-adapters-sqlcipher/tests/step4_forensic_vec_fts_tdd.rs`, `workers/rag_ner_worker_py/tests/test_smoke.py` | `G4-PASS` | Step 4 `vec0 int8[768]` 3-key + FTS5 + in-place forensic rebuild done; NER worker F1B |
| RF-14 | M | F4.0 | `packs/pack-corporate/src/lib.rs` | `-` | `DEFERRED` | B2B `MailProvider` + Jira Cloud v3 (F4.0) |
| RF-15 | M | F1B / F2 / F4.0 | `packs/pack-personal/src/lib.rs`, `core/nuka-ports/src/lib.rs` (`CalendarProvider`), `core/nuka-ports/src/fakes.rs` | `core/nuka-ports/tests/step3_ports_fakes_tdd.rs` | `PRE-CODE` | `CalendarProvider` trait + fake done in Step 3; adapter impl F1B |
| RF-16 | M | F1B / F2 | `packs/pack-search/src/lib.rs`, `core/nuka-ports/src/lib.rs` (`SearchProvider`), `core/nuka-ports/src/fakes.rs` | `core/nuka-ports/tests/step3_ports_fakes_tdd.rs` | `PRE-CODE` | `SearchProvider` trait + fake done in Step 3; adapter impl F1B |
| RF-17 | M | F1B / F2 | `core/nuka-domain/src/autonomy.rs` (`L3ActionMachine`, `validate_approve_edited_patch`), `core/nuka-infra-common/src/crypto/signing.rs`, `client_flutter/lib/features/approvals_inbox/approvals_inbox_page.dart` | `core/nuka-domain/tests/step3_domain_tdd.rs`, `core/nuka-infra-common/tests/step3_crypto_tdd.rs` | `IMPL` | Step 3 L3 state machine, RFC 7396 & ES256 low-S done; inbox/DB F1B |
| RF-18 | M | F2 / F4.0 | `-` | `-` | `PRE-CODE` | Proactive automations & Art. 88 windows |
| RF-19 | M | F3 / F4.x | `packs/pack-domotics/src/lib.rs` | `-` | `DEFERRED` | Excluded from `sku-b2b-f40`; B2C F4.x |
| RF-20 | M | F3 / F4.x | `packs/pack-domotics/src/lib.rs` | `-` | `DEFERRED` | Smart TV/lights/scenes (F3 / F4.x) |
| RF-21 | M | F3 / F4.x | `packs/pack-domotics/src/lib.rs` | `-` | `DEFERRED` | Wyoming/ESPHome LAN TTS (F3 / F4.x) |
| RF-22 | S | F3 / F4.x | `packs/pack-domotics/src/lib.rs` | `-` | `DEFERRED` | Hands-free Wyoming + `microWakeWord` (F3 / F4.x) |
| RF-23 | M | F1A-F4.x | `client_flutter/lib/app.dart`, `client_flutter/lib/l10n/*.arb` | `client_flutter/test/` | `PRE-CODE` | Flutter scaffold, ES/EN `.arb`, `FLAG_SECURE` channel |
| RF-24 | M | F1A-F4.0 | `client_flutter/lib/core/mascot/nuka_mascot_state.dart`, `client_flutter/lib/features/nuka_mascot/nuka_mascot_home_page.dart` | `-` | `PRE-CODE` | Mascot state enum & home scaffold |
| RF-25 | M | F1B / F2 / F4.0 | `client_flutter/lib/features/modular_packs/modular_packs_card.dart` | `-` | `PRE-CODE` | Modular packs UI scaffold |
| RF-26 | S | F2 | `core/nuka-server/src/admin.rs` (`AuditVerify`), `core/nuka-server/src/http/audit.rs`, `core/nuka-adapters-sqlcipher/src/audit.rs`, `client_flutter/lib/features/system_audit/system_audit_card.dart` | `core/nuka-adapters-sqlcipher/tests/step5_audit_dr_nightly_tdd.rs`, `core/nuka-server/tests/step5_admin_and_dr_http_tdd.rs` | `IMPL` | Step 5 chained audit verify, cursor-paginated `GET /api/v1/audit/epochs` & DR endpoints done; Flutter UI F2 |
| RF-27 | M | F1A / F1B / F1C-core | `core/nuka-domain/src/revocation.rs` (`RevocationCache::with_checked_read_guard`), `core/nuka-adapters-sqlcipher/src/admin_ops.rs`, `core/nuka-server/src/admin.rs` (`RevokeDevice`, `ImportCrl`) | `core/nuka-domain/tests/step3_domain_tdd.rs`, `core/nuka-server/tests/step5_admin_and_dr_http_tdd.rs` | `IMPL` | Step 5 single-lock TOCTOU-free `RevocationCache` + `revoke_device_bip39` + `import_crl_bundle` wired |

## Non-Functional Requirements (RNF-01..RNF-18)

| ID | Pri | Phase | Source Files | Test Paths | Gate Status | Notes |
|---|---|---|---|---|---|---|
| RNF-01 | M | F1A / F3 | `-` | `-` | `PRE-CODE` | Routing & L2 fast-path latency budgets |
| RNF-02 | M | F1C-core / F3 | `-` | `-` | `PRE-CODE` | Conversational voice latency budgets |
| RNF-03 | M | F1A / F1B / F3 | `-` | `-` | `PRE-CODE` | Text chat TTFT & encrypted RAG latency budgets |
| RNF-04 | M | F1A-F4.0 | `config/llama_presets*.ini`, `scripts/spike_day1_llm.sh` | `-` | `PRE-CODE` | VRAM/RAM budgets; live probe pending LLM run |
| RNF-05 | M | F0-F4.0 | `core/nuka-server/Cargo.toml`, `core/nuka-adapters-sqlcipher/src/ffi.rs`, `core/nuka-adapters-sqlcipher/src/pragmas.rs` | `core/nuka-server/tests/hexagonal_dag.rs`, `core/nuka-adapters-sqlcipher/tests/step4_schema_invariants_tdd.rs` | `G4-PASS` | `0 ort` in server, `soft_heap_limit64` 96 MiB & 4-role `72,000 KiB` budget enforced |
| RNF-06 | M | F1B / F3 | `bins/nuka-gpu-gateway/src/main.rs` | `-` | `PRE-CODE` | `:8444` mTLS gateway scaffold |
| RNF-07 | M | F0 / F4.0 | `core/nuka-adapters-sqlcipher/src/rekey.rs`, `core/nuka-adapters-sqlcipher/src/reencrypt.rs`, `core/nuka-adapters-sqlcipher/src/vault_header.rs`, `core/nuka-infra-common/src/crypto/kdf.rs`, `core/nuka-infra-common/src/crypto/aead.rs`, `core/nuka-infra-common/src/crypto/stream.rs` | `core/nuka-server/tests/hexagonal_dag.rs`, `core/nuka-infra-common/tests/step3_crypto_tdd.rs`, `core/nuka-adapters-sqlcipher/tests/step4_pool_rekey_dr_tdd.rs`, `core/nuka-adapters-sqlcipher/tests/step4_reencrypt_nukt_ports_tdd.rs` | `G4-PASS` | Step 4 dual SQLCipher, 4-epoch header, `rekey`, `REENCRYPT_ALL`, SQLCipher `4.21.0` + `sqlite-vec 0.1.9` + `0 aws-lc-*` done |
| RNF-08 | M | F0 / F1B / F3 | `core/nuka-infra-common/src/http_client.rs` (`SafeHttpClient`, `SafeHttpProfile`) | `core/nuka-infra-common/tests/step3_http_client_tdd.rs` | `G4-PASS` | Step 3 6 SSRF profiles, HTTPS-only strict, redirect checks & tests done; runtime callers F1B |
| RNF-09 | M | F0 / F4.0 | `core/nuka-infra-common/src/crypto/mod.rs`, `core/nuka-infra-common/src/crypto/signing.rs`, `core/nuka-infra-common/src/crypto/paseto.rs`, `core/nuka-infra-common/src/crypto/x509_crl.rs`, `core/nuka-domain/src/jcs.rs` | `core/nuka-infra-common/tests/step3_crypto_tdd.rs`, `core/nuka-domain/tests/step3_domain_tdd.rs` | `G4-PASS` | Step 3 `nuka-<domain>-v1\0`, ES256 low-S, direct `PASETO v4.public` (`ed25519-dalek 3.0`), TUF 2-of-3 CRL done |
| RNF-10 | M | F1B / F2 / F4.0 | `scripts/setup_wsl2_dev.sh` | `-` | `IMPL` | WSL2 `bwrap 0.11.1`, `unshare -r -n`, `cgroup2fs` verified |
| RNF-11 | M | F1A-F4.0 | `scripts/run_redteam_wsl_airgap.sh`, `evals/*` | `evals/` | `PRE-CODE` | Air-gap 3-port red-team harness scaffolded |
| RNF-12 | M | F0 / F3 / F4.0 | `core/nuka-adapters-sqlcipher/src/pool.rs`, `core/nuka-adapters-sqlcipher/src/rekey.rs`, `core/nuka-adapters-sqlcipher/src/reencrypt.rs`, `core/nuka-adapters-sqlcipher/src/admin_ops.rs`, `core/nuka-server/src/admin.rs` (`Backup`, `RestoreDr`, `Reencrypt`) | `core/nuka-adapters-sqlcipher/tests/step4_pool_rekey_dr_tdd.rs`, `core/nuka-adapters-sqlcipher/tests/step4_reencrypt_nukt_ports_tdd.rs`, `core/nuka-adapters-sqlcipher/tests/step5_audit_dr_nightly_tdd.rs`, `core/nuka-server/tests/step5_admin_and_dr_http_tdd.rs` | `G4-PASS` | Step 5 all 9 `nuka-server admin` subcommands, `restic` `.key` exclusion, blind-index re-indexing & nightly stress tests PASS |
| RNF-13 | M | F0 / F2 / F3 / F4.0 | `core/nuka-infra-common/src/crypto/redaction.rs` (`Redacted`, `RedactingJsonLayer`), `core/nuka-server/src/main.rs` (`RLIMIT_CORE = 0`), `core/nuka-server/src/seed.rs`, `core/nuka-domain/src/barrier1.rs` | `core/nuka-infra-common/tests/step3_crypto_tdd.rs`, `core/nuka-domain/tests/step3_domain_tdd.rs`, `core/nuka-server/tests/step5_admin_and_dr_http_tdd.rs` | `IMPL` | Step 5 `RLIMIT_CORE = 0`, `RedactingJsonLayer`, `0600`+`O_NOFOLLOW` seed input done; `:8445 /metrics` F2 |
| RNF-14 | M | F0 / F3 | `scripts/setup_wsl2_dev.sh`, `deny.toml` | `-` | `IMPL` | Linux LTS backend + Flutter Win11 client targets declared |
| RNF-15 | M | F0 / F4.0 | `deny.toml`, `LICENSE`, `NOTICE`, `scripts/verify_py_licenses.py`, `scripts/verify_models_lock.py` | `.github/workflows/ci.yml` | `G3-PASS` | `18/18` `cargo-deny 0.22.3` PASS; 23-entry `models.lock.json` |
| RNF-16 | M | F0-F3 | `core/nuka-ports/src/lib.rs`, `core/nuka-ports/src/fakes.rs`, `scripts/check_sql_clock_lint.py`, `.github/workflows/ci.yml` | `core/nuka-ports/src/lib.rs`, `core/nuka-ports/tests/step3_ports_fakes_tdd.rs`, `core/nuka-server/tests/hexagonal_dag.rs` | `G4-PASS` | Step 3 24 traits + 24 deterministic fakes (`89.01%` cov) + DAG test + SQL clock lint (`.venv` pruned) |
| RNF-17 | M | F3 / F4.0 | `-` | `-` | `PRE-CODE` | Tiered availability & HA hardware specs |
| RNF-18 | M | F4.0 | `packs/pack-corporate/src/lib.rs` | `-` | `DEFERRED` | B2B RBAC (4 roles), optional OIDC SSO (F4.0) |

## Legal & Compliance Requirements (RLEG-01..RLEG-13)

| ID | Pri | Phase | Source Files | Test Paths | Gate Status | Notes |
|---|---|---|---|---|---|---|
| RLEG-01 | M | F0 / F1A / F4.x | `core/nuka-domain/src/lib.rs` (`TaintState`, `ConversationTaintModel`, `DataClassification`), `core/nuka-domain/src/barrier1.rs` | `core/nuka-domain/src/lib.rs`, `core/nuka-domain/tests/step3_domain_tdd.rs` | `IMPL` | Step 3 domain separation, taint lattice & anti-downgrade done; SQL CHECKs F1A |
| RLEG-02 | M | F1A / F1B / F2 | `core/nuka-domain/src/lib.rs` (`validate_cloud_byo_allowed`), `core/nuka-domain/src/autonomy.rs` (`validate_cloud_byo_policy`), `core/nuka-domain/src/pii.rs` | `core/nuka-domain/src/lib.rs`, `core/nuka-domain/tests/step3_domain_tdd.rs` | `IMPL` | Step 3 fail-closed `cloud_byo` egress guard & deterministic ES/EN PII scrubber done; router F1A |
| RLEG-03 | M | F2 | `core/nuka-domain/src/pii.rs`, `workers/rag_ner_worker_py/src/rag_ner_worker/server.py` | `core/nuka-domain/tests/step3_domain_tdd.rs` | `PRE-CODE` | Step 3 deterministic ES/EN checksum scrubber done; `GLiNER2` ONNX worker pending F2 |
| RLEG-04 | M | F0 / F1B | `core/nuka-infra-common/src/crypto/nukt.rs` (`NuktLedger`, `NuktManifest`), `core/nuka-adapters-sqlcipher/src/nukt_store.rs` (`NuktFileStore`) | `core/nuka-infra-common/tests/step3_crypto_tdd.rs`, `core/nuka-adapters-sqlcipher/tests/step4_reencrypt_nukt_ports_tdd.rs` | `G4-PASS` | Step 4 `NuktFileStore`, exact append-only `from_verified_bytes`, anti-truncation watermark & 7-table Art. 17 replay done |
| RLEG-05 | M | F0 / F2 / F4.0 | `core/nuka-adapters-sqlcipher/src/audit.rs`, `core/nuka-adapters-sqlcipher/src/repositories.rs`, `core/nuka-server/src/admin.rs` (`AuditVerify`), `core/nuka-server/src/http/audit.rs`, `core/nuka-infra-common/src/crypto/signing.rs` (`DR_ACK`) | `core/nuka-infra-common/tests/step3_crypto_tdd.rs`, `core/nuka-adapters-sqlcipher/tests/step5_audit_dr_nightly_tdd.rs`, `core/nuka-server/tests/step5_admin_and_dr_http_tdd.rs` | `G4-PASS` | Step 5 chained audit verify, `AUDIT_CKPT`, `dr-challenge`/`dr-ack` (`ES256` low-S `nuka-dr-ack-v1\0`) & `restore_dr_vault` PASS |
| RLEG-06 | M | F2 / F4.0 | `core/nuka-infra-common/src/crypto/mod.rs` (`ARSOLP_DUAL`), `core/nuka-infra-common/src/crypto/signing.rs` (`verify_dual_domain_jcs_es256`) | `core/nuka-infra-common/tests/step3_crypto_tdd.rs` | `IMPL` | Step 3 `ARSOLP_DUAL` tag & dual ES256 verifier done; endpoints F2 |
| RLEG-07 | M | F2 | `workers/media_batch_worker_py/src/media_batch_worker/worker.py` | `-` | `PRE-CODE` | Diarization default OFF pending DPIA Art. 9 (F2) |
| RLEG-08 | M | F2 / F3 | `workers/media_batch_worker_py/src/media_batch_worker/worker.py` | `-` | `PRE-CODE` | Explicit meeting consent & withdraw (F2/F3) |
| RLEG-09 | M | F1C-core / F2 / F4.0 | `bins/nuka-tts-worker/Cargo.toml` | `-` | `PRE-CODE` | EU AI Act + `AudioSeal` + C2PA planned F1C-core/F4.0 |
| RLEG-10 | M | F0 / F4.0 / F4.x | `SECURITY.md`, `NOTICE`, `deny.toml`, `core/nuka-server/src/admin.rs` (`Export`, `sbom-info`) | `core/nuka-server/tests/step5_admin_and_dr_http_tdd.rs`, `.github/workflows/ci.yml` | `IMPL` | CRA baseline hygiene, `SECURITY.md`, accurate `sbom-info` (`symphonia-common =0.6.1`) |
| RLEG-11 | M | F2 | `-` | `-` | `PRE-CODE` | DPIA/EIPD, RAT, DPO review, BYO-OAuth (F2) |
| RLEG-12 | M | F4.0 | `core/nuka-server/src/admin.rs` (`ExportTarget::Et64`) | `core/nuka-server/tests/step5_admin_and_dr_http_tdd.rs` | `IMPL` | Step 5 ET 64.4.d EU AI Act `Reg. (UE) 2026/1744` + RGPD Art. 22 bilingual ES/EN export implemented; full B2B pack F4.0 |
| RLEG-13 | M | F1C-core / F4.0 / F4.x | `client_flutter/pubspec.yaml`, `client_flutter/l10n.yaml` | `-` | `PRE-CODE` | Store policies, 16 KB ELF, WCAG 2.1 AA / EAA |

## Hardware, OS, Language & Push Requirements (RHW-01..RHW-04)

| ID | Pri | Phase | Source Files | Test Paths | Gate Status | Notes |
|---|---|---|---|---|---|---|
| RHW-01 | M | F0 / F1A / F3 | `docs/codebase/SPIKE_LOG.md` | `-` | `IMPL` | `dev-laptop-8845hs` (780M, 31.3 GB RAM) verified Day-1 |
| RHW-02 | M | F0 / F3 / F4.0 | `scripts/setup_wsl2_dev.sh`, `deny.toml` | `-` | `IMPL` | WSL2 `Ubuntu 26.04.1 LTS` kernel `6.18.58.1` verified |
| RHW-03 | M | F1A-F4.0 | `core/nuka-domain/src/lib.rs` (`LanguageCode`), `core/nuka-domain/src/language.rs` (`LanguagePack`), `client_flutter/lib/l10n/*.arb` | `core/nuka-domain/src/lib.rs`, `core/nuka-domain/tests/step3_domain_tdd.rs` | `IMPL` | Symmetric ES/EN enum, `LanguagePack` & `.arb` scaffolded |
| RHW-04 | M | F1B / F3 | `core/nuka-adapters-push/src/lib.rs` | `-` | `PRE-CODE` | `UnifiedPush/ntfy` adapter scaffold (`0 fcm_blind`) |
