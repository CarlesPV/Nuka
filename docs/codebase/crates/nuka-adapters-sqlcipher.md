# Module: `nuka-adapters-sqlcipher` (`core/nuka-adapters-sqlcipher`)

- **Status:** `G4-PASS` (`66` tests + `2` nightly skipped, `85.49%` line cov)
- **Owner Skill:** `nuka-crypto-storage`
- **Phase:** `F1B` Step 1 (`rag_store.rs` encrypted hybrid RAG + `write_low_priority_sync`; plus `F1A` `device_store.rs` and `chat_store.rs`)
- **Requirements:** `RF-09, RF-10, RF-11, RF-12, RF-13, RF-27, RNF-03, RNF-05, RNF-07, RNF-12, RNF-16, RLEG-04, RLEG-05, RLEG-09`
- **ADRs:** `ADR-002`

## Responsibility
Dual encrypted SQLCipher storage adapter (`nuka_vault.db` + `nuka_ephemeral.db`), `FTS5` (`secure-delete=1`), `sqlite-vec 0.1.9` `INT8[768]` vector store with 3 `PARTITION KEY`s, crash-safe copy-to-temp `rekey`, resumable `REENCRYPT_ALL` (Runbook 2), `NUKT` Art. 17 tombstone ledger file store, bounded 2-queue writer actor (`DualStoragePool`), and 4 `nuka-ports` repository implementations.

## Key Interfaces & Entry Points
- `core/nuka-adapters-sqlcipher/Cargo.toml`: 0 new crates, 0 `reqwest`/`ort`/`aws-lc-*`/`chrono`; features `bundled-sqlcipher-vendored-openssl`, `fts5`, `sqlite-vec`, exclusive `ci-system-sqlite`
- `core/nuka-adapters-sqlcipher/migrations/0001_vault_schema.sql`: 21 tables + 2 virtual tables (`vec_rag_chunks` with 3 `PARTITION KEY`s `tenant_id`, `namespace`, `owner_user_id`), 15 triggers, 22 indexes, `auto_vacuum = INCREMENTAL`, `user_version = 1`, FTS5 `secure-delete=1`, 0 SQL clock functions
- `core/nuka-adapters-sqlcipher/migrations/0001_ephemeral_schema.sql`: 6 tables + 2 virtual tables (`ephem_vec_rag_chunks` with 3 `PARTITION KEY`s), 4 triggers, 12 indexes, 0 cross-DB FKs, `expires_at NOT NULL`, FTS5 `secure-delete=1`, 0 SQL clock functions
- `core/nuka-adapters-sqlcipher/src/lib.rs`: `#![deny(unsafe_code)]`, module exports
- `core/nuka-adapters-sqlcipher/src/error.rs`: adapter error types
- `core/nuka-adapters-sqlcipher/src/ffi.rs`: sole `#[allow(unsafe_code)]` module for `sqlite3_auto_extension`/`sqlite3_vec_init`, `sqlite3_soft_heap_limit64(96 MiB)`, `statvfs`
- `core/nuka-adapters-sqlcipher/src/pragmas.rs`: 4-role `72,000 KiB` (`70.3 MiB`) budget, `cipher_page_size = 16384`, `query_only` readers, `jiff` RFC 3339 UTC via `Clock`
- `core/nuka-adapters-sqlcipher/src/migrations.rs`: idempotent `user_version = 1`, skew check, startup integrity + spillover recovery + orphan `consent_record_id` check
- `core/nuka-adapters-sqlcipher/src/vault_header.rs`: 4-epoch AAD `nuka-vault-hdr-v1\0`, `0600` atomic write + `fsync`
- `core/nuka-adapters-sqlcipher/src/vector_fts.rs`: `quantize_f32_to_i8_768`, `rowid = rowid_id` anchoring, 3-key `vec0` + FTS5 search, allowlisted `integrity-check`, atomic in-place `BEGIN IMMEDIATE` `vec0` forensic rebuild with `Zeroizing<Vec<u8>>` + `wal_checkpoint(TRUNCATE)` (`busy == 0`) + `incremental_vacuum(200)`
- `core/nuka-adapters-sqlcipher/src/nukt_store.rs`: `NuktFileStore` implementing `nuka_ports::TombstoneLedger`, `0600` atomic writes, exact append-only `from_verified_bytes`, anti-truncation watermark, Art. 17 replay across 7 `subject_links` tables preserving per-record `blind_key_version`
- `core/nuka-adapters-sqlcipher/src/rekey.rs`: crash-safe copy-to-temp `sqlcipher_export` rekey, `0600`, orphan `-wal`/`-shm` cleanup, `{epoch, epoch+1}` `SQLITE_NOTADB` boot probe, BIP-39 DR `probe_dr_sqlcipher_epoch` (`1..=4096`), ephemeral 24h `rekey` + crash recreate
- `core/nuka-adapters-sqlcipher/src/reencrypt.rs`: Runbook 2 resumable `REENCRYPT_ALL` with `DiskSpaceProvider` budget (`>= 1.25*vault + 2*max_blob + 512 MiB`), independent CSPRNG `AEAD_DEK`, constant-time `old_seed != new_seed` + checkpoint `new_seed_fingerprint` (`O_NOFOLLOW`/non-symlink & `0600`), `NUKB` resumable blob rotation, automatic blind-index HMAC re-indexing for decryptable tables (`action_message_queue.sender_or_target_hmac`, `user_context_rules.target_hmac`) to `blind_key_version + 1` (`blind_indexes_reindexed` in `ReencryptReport`), `BLIND_INDEX_LOOKUP_ONLY <= 3 yr` for irreversible HMACs, old `AEAD_DEK` purge, unconditional ephemeral recreate, `NUKT` rotation with watermark, `KEY_ROTATION` seal sentinel `0`
- `core/nuka-adapters-sqlcipher/src/audit.rs`: serialized `append_typed_audit_event`, `verify_audit_chain` (`audit_key_epoch` monotonicity + seal-to-entry binding + post-`KEY_ROTATION` & `RETENTION_PURGE` continuity), cursor-paginated `list_audit_epoch_seals`, `insert_dr_restore_seal` (`<= restored_epoch_id + 16`), `sign_latest_audit_checkpoint` / `verify_audit_checkpoint` with `tags::AUDIT_CKPT`
- `core/nuka-adapters-sqlcipher/src/admin_ops.rs`: `init_vault_tenant`, `revoke_device_bip39`, `import_crl_bundle` (never downgrading already-`REVOKED` devices), `kill_switch_freeze` across all 5 action/async tables per DDL CHECKs, `restore_dr_vault` (validating NUKT + audit before header/ephemeral rewrite), `load_revocation_cache`, `lookup_device_for_dr_ack` (`host_spki_confirmed` + `revoked_at IS NULL`), `StorageMetricsSnapshot` and `collect_storage_metrics(pool, tenant_id)` aggregating all 5 vault + ephemeral queues (`action_message_queue`, `ephem_action_message_queue`, `async_jobs_and_outbox`, `vault_confidential_jobs`, `ephem_async_jobs`) with pre-seeded canonical statuses (incl. `UNKNOWN_EXTERNAL_OUTCOME`, `DEAD_LETTER`) and `COALESCE(MAX(id), 0)` from `security_audit_logs` strictly scoped by `tenant_id = ?1`
- `core/nuka-adapters-sqlcipher/src/pool.rs`: `DualStoragePool` `RwLock` barrier + bounded 2-queue `mpsc` writer actor (`high_priority` > `low_priority <= 50 chunks/tx`), `write_low_priority_sync`, lock-free `pending_writer_queue_depth(&self) -> usize`, `Online Backup API` (`0600` + `integrity_check` + `fsync`), persistent `0600` sibling `.key` for ephemeral across clean restarts, `rekey_ephemeral` error recovery, `Drop` full-queue shutdown deadlock fix (`Option<mpsc::Sender>` dropped before `join`), fail-closed missing header
- `core/nuka-adapters-sqlcipher/src/repositories.rs`: `SqlCipherVaultRepo`, `SqlCipherEphemeralRepo`, `SqlCipherVectorStore`, `SqlCipherAuditRepo` implementing remaining 4 `nuka-ports` traits, 12-month `retain_until`, length-prefixed audit HMAC chain, `ScopedUserCtx`-enforced taint spillover & Art. 17 erasure
- `core/nuka-adapters-sqlcipher/src/chat_store.rs`: `conversations`/`messages` + 2-phase atomic `TERCEROS` Taint Spillover (`72 h` ephemeral chat TTL per Unified Retention Table) + `CONFIDENTIAL` vault freeze + chronological vault/ephemeral merge + `fork_clean_conversation` (0 inherited context/title/summary) + Layer 2 `user_profile_memories` quarantine (`is_tainted = 0`) + `user_context_rules` (`OWNER`/`ADMIN` corporate floor, 0 caller PK oracle) + `record_ai_abuse_report` (0-PII `note_present`/`note_sha256`, closed category allowlist, `trace_id` validation)
- `core/nuka-adapters-sqlcipher/src/device_store.rs`: `register_pending_device`, `confirm_device_sas_and_create_session` (`MAX_ACTIVE_SESSIONS_PER_DEVICE = 3`), `fail_pending_device_sas`, `lookup_session_by_refresh_hash`, `rotate_refresh_session` (opaque refresh rotation + family reuse revocation), `revoke_token_family`, `list_devices_paginated`, `get_user_role_and_active`, `get_device_with_user_role`, `rotate_device_pubkey`, `revoke_device_api`
- `core/nuka-adapters-sqlcipher/src/rag_store.rs`: `RAG_LOW_PRIORITY_BATCH_SIZE` (`<= 50 chunks/tx`), `IngestDocumentInput`, `IngestChunkPrepared`, `DocumentSummaryRecord`, `DecryptedRagChunkRecord`, `HybridSearchHits`, `sanitize_fts5_query`, `ingest_document_encrypted`, `list_documents_scoped`, `hybrid_search_encrypted` (3-key `vec0` + FTS5), `delete_document_forensic`

## Dependencies & Forbidden Imports
- Allowed: `nuka-domain`, `nuka-ports`, `nuka-infra-common` (`crypto`), `rusqlite 0.44.0`, `sqlite-vec 0.1.9`, `jiff`, `zeroize`, `subtle`, `tokio`
- Forbidden: `reqwest`, `ort`, `aws-lc-*`, `chrono`

## Invariants Enforced
- `SQLCipher 4.21.0 community` / `SQLite 3.54.1` (tracking `sqlcipher-src 422.0.0` / `blk-89a688`)
- `soft_heap_limit64 = 96 MiB`, `cipher_page_size = 16384`, `auto_vacuum = INCREMENTAL`, `temp_store = 2`, `secure-delete = 1`, 0 SQL clock functions
- `vec0 int8[768]` 3 `PARTITION KEY`s (`tenant_id`, `namespace`, `owner_user_id`); `sqlite-vec 0.1.9` lacks `xRename` (upstream issue #43), so forensic rebuild uses in-place `BEGIN IMMEDIATE ... COMMIT` with `Zeroizing<Vec<u8>>` RAM staging (0 plaintext disk exposure)
- `#![deny(unsafe_code)]` crate-wide; `ffi.rs` is the sole `#[allow(unsafe_code)]` module; 0 production `unwrap`/`expect`
- `nuka_ephemeral.db.key` excluded alongside `nuka_ephemeral.db*` in `nuka-server/src/admin.rs` `restic` backups; blind-index HMAC re-indexing handled directly inside `reencrypt.rs`

## Tests & Gates
- 9 integration TDD suites (`core/nuka-adapters-sqlcipher/tests/` + `common/mod.rs`): `step4_schema_invariants_tdd.rs`, `step4_forensic_vec_fts_tdd.rs`, `step4_pool_rekey_dr_tdd.rs`, `step4_reencrypt_nukt_ports_tdd.rs`, `step4_pool_repos_errors_tdd.rs`, `step5_audit_dr_nightly_tdd.rs` (incl. `#[ignore]` section 2.2 #3 `nightly_concurrency_stress_10s_backup_checkpoint_and_rekey` and #5 `nightly_heavy_reencrypt_all_multi_blob_and_resume`), `step6_metrics_storage_tdd.rs` (`3/3` tests), `f1a_auth_devices_tdd.rs`, `f1b_step1_rag_store_tdd.rs`, plus `error.rs` unit test
- Gate 3A/3B audits: re-audit `PASS` (`0 Critical / 0 High / 0 Medium`; `18/18` `cargo-deny` PASS; `gitleaks` 0 leaks; 0 forbidden chars; SQL clock lint clean)
- Gate 4: `66` tests passing + `2` nightly section 2.2 stress tests skipped in normal run (`85.49%` line cov, target `>= 75%`); both `bundled-sqlcipher-vendored-openssl,fts5,sqlite-vec` and `ci-system-sqlite` clean
