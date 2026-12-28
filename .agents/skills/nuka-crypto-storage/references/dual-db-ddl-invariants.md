# Dual SQLCipher Storage and DDL Invariants (`nuka-crypto-storage`)

## Engine and Linkage Pins

- `rusqlite 0.44.0` (`bundled-sqlcipher-vendored-openssl`, `fts5` no-op marker; built-in), currently bundled **`SQLCipher 4.21.0 community` / `SQLite 3.54.1`** (tracked by **`blk-89a688`**, target **`4.22.0` stable / `SQLite >= 3.55.0`** patching `CVE-2026-119374` `fts5DoSecureDelete()`, avoid pre-GA `5.0.0-rc.1`). `sqlcipher-src` requires scoped SPDX exception `["blessing", "WTFPL"]` in `deny.toml` (`libtomcrypt` unused under `vendored-openssl`).
- **`sqlite-vec 0.1.9` stable** registered via `sqlite3_auto_extension(sqlite3_vec_init)` (`INT8[768]`, cosine metric, 3-key `PARTITION KEY (tenant_id, owner_user_id, namespace)` verified). Note: **`xRename = 0`** (does not support `ALTER TABLE ... RENAME TO`).
- **`ci-system-sqlite` feature:** Lives **exclusively** in `nuka-adapters-sqlcipher` for optional `< 30 s` domain checks. Real SQLCipher runs on every GH Actions Linux `ubuntu:26.04` PR/merge and local `ci-pre-push`.
- **Single-tenant B2B (F4.0):** 1 `nuka-server` process = 1 SME (`5-25` staff, `3-8` concurrent). `tenant_id` stays in DDL and HKDF salt; no multi-company LRU pool in RAM.
- **Bans:** `0 aws-lc-*`, `0 reqwest`, `0 ort`.

## Strict Schema Separation (Zero Cross-DB Foreign Keys)

### `nuka_vault.db` (`0001_vault_schema.sql` - 21 Tables + 2 Virtual)

Stores `PERSONAL`, `INTERNAL`, and `CONFIDENTIAL` (`CHECK (data_classification != 'TERCEROS')`). Included in `restic` backups (`14 d` personal / `30 d` B2B).

1. `tenants` (`default_language`, `diarization_enabled DEFAULT 0`, `crl_max_age_days DEFAULT 30`, `crl_policy_sig_es256`, `auth_epoch`, `audit_key_epoch`, `blind_key_version`)
2. `users` (`UNIQUE(tenant_id, id)`, `UNIQUE(tenant_id, username_hmac, blind_key_version)`, multi-`OWNER`)
3. `tenant_keys` (`AEAD_DEK`, `BLIND_INDEX_ACTIVE`, `BLIND_INDEX_LOOKUP_ONLY` with `expires_at > created_at`)
4. `devices` (`pairing_state`, `platform` incl. gated `ios`/`macos`, `hardware_attestation_tier`, `crl_verification_status`, `push_provider` incl. `apns_blind`)
5. `sessions` (Refresh TTL `30 d`, `auth_epoch`)
6. `conversations` (`UNIQUE(tenant_id, user_id, id)`, `CHECK(data_classification != 'CONFIDENTIAL' OR is_tainted = 1)`)
7. `messages` (incl. `spillover_state` with `'ABORTED_CRASH'`)
8. `user_profile_memories` (Layer-2, `CHECK(is_tainted = 0)`, `confidence_bps INTEGER`)
9. `documents`
10. `rag_chunks_meta` (6-column composite FK incl. `is_tainted`, citation metadata `page_number`/`section_path_enc`/`char_start`/`char_end`/`embedding_model_version`)
11. `mcp_servers_registry` (Class A `stdio_sandboxed`, Class B `streamable_http_broker`)
12. `user_context_rules`
13. `meeting_consent_records` (`consent_mode` opt-in, **no `ON DELETE CASCADE` / no FK to `tenants`** for 3-yr LOPDGDD Art. 78 retention)
14. `action_message_queue` (`wake_id UNIQUE`, `editable_fields_json '{}'`, `inquiry_response_*`, `EXECUTING_L3` lease, `UNKNOWN_EXTERNAL_OUTCOME`, `RECONCILED_NOT_EXECUTED`, 4 `reconciled_*` cols, `cloud_byo` CHECK)
15. `async_jobs_and_outbox` (`is_tainted = 0`, incl. `'DEAD_LETTER'`)
16. `audit_epoch_seals` (`PRIMARY KEY (tenant_id, epoch_id)`, sentinel int `0`, **no FK to `tenants`**)
17. `security_audit_logs` (`epoch_id` explicit, no `DEFAULT 1`, FK to `audit_epoch_seals`)
18. `l3_broker_credentials` (`ScopedUserCtx`, unreachable from MCP)
19. `rgpd_erasure_tombstones` (**no FK to `tenants`**)
20. `subject_links`
21. `vault_confidential_jobs` (`CONFIDENTIAL` deferred jobs, incl. `'DEAD_LETTER'`)
- Virtual 1: `vec_rag_chunks` (`vec0`, `INT8[768]`)
- Virtual 2: `fts_rag_chunks` (`fts5`, `tokenize = 'unicode61 remove_diacritics 2'`)

### `nuka_ephemeral.db` (`0001_ephemeral_schema.sql` - 6 Tables + 2 Virtual)

Stores **100% `TERCEROS`** with `expires_at NOT NULL` (defaults: `72 h` conversations/chunks, `48 h` resolved actions, `7 d` pending). **Both `nuka_ephemeral.db*` AND `nuka_ephemeral.db.key`** are excluded from long backups. **Zero FKs to `nuka_vault.db`.**

1. `ephem_conversations`
2. `ephem_messages`
3. `ephem_documents`
4. `ephem_rag_chunks_meta` (citation metadata)
5. `ephem_action_message_queue` (same L3/`INQUIRY`/`reconcile` invariants; `llm.escalate_cloud_byo` banned)
6. `ephem_async_jobs` (`CHECK(job_category != 'MEETING_BATCH' OR consent_record_id IS NOT NULL)`, incl. `'DEAD_LETTER'`)
- Virtual 1: `ephem_vec_rag_chunks` (`vec0`, `INT8[768]`)
- Virtual 2: `ephem_fts_rag_chunks` (`fts5`, `tokenize = 'unicode61 remove_diacritics 2'`)

## Mandatory SQL Triggers

- **Last-Owner Protection:** `trg_users_keep_last_owner_update`, `trg_users_keep_last_owner_delete`.
- **Monotonic Taint / Anti-Downgrade:** `trg_conversations_no_taint_downgrade`, `trg_messages_no_taint_downgrade`, `trg_documents_no_taint_downgrade`, `trg_documents_no_classification_downgrade`, `trg_action_queue_no_taint_downgrade`.
- **RAG Immutability & Monotonic Cascade:** `trg_rag_chunks_no_update` (allows only `is_tainted 0->1` and/or `PERSONAL->INTERNAL/CONFIDENTIAL`, `INTERNAL->CONFIDENTIAL` cascade), `trg_ephem_rag_chunks_no_update`, `trg_rag_chunks_after_delete`, `trg_ephem_rag_chunks_after_delete`.
- **L3 Reconciliation Guard:** `trg_action_queue_reconcile_from_unknown`, `trg_ephem_action_queue_reconcile_from_unknown`.
- **Composite Delete Hygiene:** `trg_conversations_before_delete`, `trg_ephem_conversations_before_delete`.
- **Audit Immutability:** `trg_audit_epoch_seals_no_update`, `trg_audit_epoch_seals_no_delete`, `trg_security_audit_logs_no_update`, `trg_security_audit_logs_delete_only_purged` (requires `RETENTION_PURGE` seal with `epoch_id > OLD.epoch_id`, `last_purged_audit_id >= OLD.id`, and `OLD.retain_until <= sealed_at`).

## Exact `after_connect` PRAGMA Order and Memory Budget

```sql
-- 1. ALWAYS FIRST: 256-bit raw hex key
PRAGMA key = "x'<64_hex_chars>'";
PRAGMA cipher_page_size = 16384;
-- Initial creation / *.rekey.tmp before export:
PRAGMA auto_vacuum = INCREMENTAL;
PRAGMA user_version = 1;
-- Every connection:
PRAGMA journal_mode = WAL;
PRAGMA temp_store = MEMORY;
PRAGMA synchronous = FULL;        -- Use NORMAL only for nuka_ephemeral.db
PRAGMA foreign_keys = ON;
PRAGMA recursive_triggers = ON;
PRAGMA secure_delete = ON;
PRAGMA busy_timeout = 5000;
PRAGMA cache_size = -8000;        -- Per-connection budget below
```

- **Closed Cache Budget (`72,000 KiB = 70.3 MiB <= 72 MiB`):**
  - `vault_writer`: `-8000` (`7.81 MiB`, `synchronous = FULL`, `mpsc` 2-queue actor: `high_priority` vs `low_priority` `<= 50` chunks/tx)
  - `vault_interactive_reader`: `-8000` (`7.81 MiB`)
  - `vault_rag_reader`: `-40000` (`39.06 MiB`)
  - `ephemeral`: `-16000` (`15.63 MiB`, `synchronous = NORMAL`)
- **Soft Heap Limit (FFI per Rust process):** `sqlite3_soft_heap_limit64(100663296)` (**`96 MiB`**), plus `PRAGMA shrink_memory` after 10 min idle (`nuka-server <= 192 MiB RSS`).
- **FTS5 Secure Delete & Integrity:** Immediately after creating each FTS5 table run `INSERT INTO fts_rag_chunks(fts_rag_chunks, rank) VALUES('secure-delete', 1);`. Always insert explicit `rowid = rag_chunks_meta.rowid_id`. Verify at startup with `INSERT INTO fts_rag_chunks(fts_rag_chunks) VALUES('integrity-check');`.
- **Atomic `vec0` Purge (Art. 17 / Ephemeral Sweep, `xRename = 0` safe):** Because `sqlite-vec 0.1.9` defines `xRename = 0`, `ALTER TABLE ... RENAME TO` fails. Inside `BEGIN IMMEDIATE` with drained readers: `DROP TRIGGER trg_*_rag_chunks_after_delete` -> snapshot surviving rows/embeddings into `Zeroizing<Vec<u8>>` -> `DROP TABLE vec_rag_chunks` -> recreate `vec_rag_chunks` -> re-insert surviving rows via `vec_int8(...)` -> recreate trigger -> `PRAGMA wal_checkpoint(TRUNCATE)` (`busy == 0`) -> `PRAGMA incremental_vacuum(200)`.
- **Scoped Queries:** Every `nuka-adapters-sqlcipher` query requires `ScopedUserCtx { tenant_id, owner_user_id }` (zero `DEFAULT 'owner_default'`).
- **Zero SQL Clock Functions:** Never use `CURRENT_TIMESTAMP`, `CURRENT_DATE`, `CURRENT_TIME`, `datetime('now')`, `date('now')`, `time('now')`, `strftime(...,'now')`, `julianday('now')`, or `unixepoch()`. Inject UTC RFC 3339 from `trait Clock`.
