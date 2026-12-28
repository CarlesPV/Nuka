# Fuzzing, Mutation Testing, SQLCipher Stress, and Contract Diffs (Nuka v5.4.0)

Source of truth: `docs/04_Ingenieria_Seguridad_y_QA.md` sections 2.1 (item 4) and 2.2; `RNF-11`, `RNF-16`.

## 1. Rust Fuzzing (`cargo-fuzz` on WSL2 ext4 Native)

- **Environment Requirement:** Run strictly inside **WSL2 `Ubuntu 26.04 LTS` native ext4** (NEVER on `/mnt/c` NTFS). Disable LSan if the WSL2 kernel rejects it (`ASAN_OPTIONS=detect_leaks=0`).
- **Toolchain:** Pinned **`nightly-2026-12-01`** (`ASan` / `UBSan`).
- **Seed Corpus:** Versioned under `evals/fuzz_corpus/`.
- **Duration Budgets:** **`>= 60 s/target`** nightly; **`>= 15 min/target`** during F1D crypto hardening closeout.

### 4 MVP + 2 Binary F1D Targets (Total: 6 Targets)

| Phase Closeout | Target Name | Coverage Focus |
|---|---|---|
| **F1A (3 targets)** | `fuzz_jcs_canonicalizer` | RFC 8785 JCS verifier, strict `float` rejection, canonical key ordering, nesting/DoS bounds. |
| **F1A** | `fuzz_barrier1_unicode` | Idempotent loop (fixpoint), NFKC scoping, Unicode Tags, Variation Selectors (`U+FE00..U+FE0F`, `U+E0100..U+E01EF`), Bidi, zero-width, ChatML/Qwen3.5/Gemma 4, delimiter collision. |
| **F1A** | `fuzz_markdown_ast` | `pulldown-cmark` AST sanitizer: raw HTML, `<object|embed|iframe|svg|link>`, `[ref]`, `//`, generic `data:`, `javascript:`, `file://`, `mailto:body= >= 256 B`, spoofed links. |
| **F1B (1 target -> 4 MVP)** | `fuzz_mcp_ics_parser` | Composite parser for `rmcp` MCP events/manifests (incl. `tools/list_changed`) and RFC 5545 `.ics` invites (zero remote auto-fetch). |
| **F1D-hardening (2 binary -> 6 total)** | `fuzz_stream_header` | AEAD `STREAM` (`NUKB`) header & chunk decoder: HKDF `key_version`, full header AAD binding, truncation, `is_final` flag tampering. |
| **F1D-hardening** | `fuzz_es256_der` | ASN.1 DER `ES256` low-S normalizer/verifier: CNG 64 B P1363 conversion, high-S rejection, non-canonical DER rejection. |

## 2. Mutation Testing (`cargo-mutants`, F1D+)

- **Target Crates:** `nuka-domain` (pure domain logic: tainting, L0-L3, AST policies, JCS rules), expanding to crypto (`nuka-infra-common::crypto`) and router (`nuka-application::router`) invariants.
- **Schedule:** Enabled from **F1D-hardening** in `just ci-nightly`.
- **Gate Threshold:** **`>= 75%` killed mutants** (caught by unit/`proptest` assertions).
- **Action on Miss:** Any surviving mutant on taint monotonicity, L0-L3 authorization, or JCS validation requires a new Gate 1 test before merging.

## 3. Python Lightweight Fuzzing (`Hypothesis`, F2 / F3)

| Phase | Worker | Malformed Inputs Tested | Pass Criteria |
|---|---|---|---|
| **F2** | `media_batch_worker_py` (`sherpa-onnx`) | Truncated/corrupt audio headers, extreme sample rates, zero-length/oversized pipes | Controlled exceptions, `0` segfaults/crashes, `0` FS/network escape, RAM/timeout respected |
| **F3** | `doc_ingest_worker_py` (`docling-slim` / fallback) | Malformed/truncated PDF, DOCX, and image inputs | Controlled exceptions, `0` segfaults/crashes, `tmpfs 4G` bound respected, `0` network escape |

## 4. Mandatory 5 Real SQLCipher Tests & Nightly Stress

Executed on real **`SQLCipher 4.21.0 / SQLite 3.54.1` (`blk-89a688`, target `4.22.0 / 3.55.0`) / `sqlite-vec 0.1.9` (`xRename = 0`)** (`bundled-sqlcipher-vendored-openssl`):

1. **Forensic Purge (PR/merge):** `auto_vacuum = 2 (INCREMENTAL)`, `temp_store = MEMORY`, `sqlite3_soft_heap_limit64(96 MiB)`, `PRAGMA shrink_memory`, `FTS5 integrity-check`, `AFTER DELETE` trigger -> in-place `BEGIN IMMEDIATE` + `Zeroizing<Vec<u8>>` `vec0` (`vec_int8`) rebuild (`xRename = 0`), `secure_delete = ON`, `wal_checkpoint(TRUNCATE)` (`busy == 0`), `incremental_vacuum(200)` on both DBs, monotonic `ON UPDATE CASCADE`, and **zero binary sentinel occurrences** in `.db`, `-wal`, `-shm`, `-journal`, and temp files.
2. **Dual-DB Integrity (PR/merge):** `21+6` tables, `audit_epoch_seals PK(tenant_id, epoch_id)` with Tenant #2 `GENESIS` integer sentinel `0` (`last_purged_audit_id = 0`), composite FKs (`owner_user_id`, `is_tainted`), `trg_users_keep_last_owner_*`, `trg_rag_chunks_no_update`, `DEAD_LETTER` in 3 async queues, `inquiry_response_*` separate from `decision`, `RECONCILED_NOT_EXECUTED` transition from `UNKNOWN_EXTERNAL_OUTCOME`, `diarization_enabled = 0`.
3. **10 s Concurrency Stress (`ci-nightly`):** Concurrent `high_priority` writes (`synchronous = FULL`), `vault_interactive_reader (-8000)`, `low_priority` RAG batches (`<= 50` chunks/tx), `vault_rag_reader (-40000)`, interleaved with `Online Backup API` (`restic`), `wal_checkpoint(TRUNCATE)`, and crash-safe copy-to-temp `rekey` (`cipher_page_size = 16384`, `-wal`/`-shm` cleanup, simulated crash recovered by startup probe `{epoch, epoch+1}`). Pass: **`0 SQLITE_BUSY`, `0 SQLITE_NOTADB`, `0 deadlocks`, `p95 high_priority <= 50 ms`**.
4. **Full BIP-39 DR (PR/merge or nightly):** NFKD Seed 512 b -> HKDF DEK (`--max-epoch` 128..4096), `vault_header.json` 4-epoch AAD, `STREAM` header AAD/truncation, `RETENTION_PURGE` (`OLD.retain_until <= sealed_at`), Art. 17 erase over 7 `subject_links` tables, `restic` restore + `tombstones_ledger.enc` (`NUKT`) replay + `dr-challenge`/`dr-ack` (`<= restored_epoch_id + 16`).
5. **Runbook 2 `REENCRYPT_ALL` Recovery (`ci-nightly`):** Rotate BIP-39 Seed, verify free disk `>= 1.25x vault + 2x max_blob + 512 MiB`, copy-to-temp `rekey`, resumable `nuka-server admin reencrypt {start|resume}`, unconditional recreation of `nuka_ephemeral.db`, `blind_key_version + 1` preserving `BLIND_INDEX_LOOKUP_ONLY` (`<= 3 y`), re-encrypt `NUKT`, confirm old Seed fails to decrypt active DB and new snapshot, trigger Runbook 5 audit event.

## 5. Multi-Language Contract Verification (`openapi-diff`)

- Source contract: **OpenAPI 3.1** generated by `utoipa 6.0.0` (`nuka-server admin export openapi` -> `contracts/openapi.v1.json`).
- Verify zero unapproved breaking changes via **`scripts/check_openapi_diff.py`** (`openapi-diff`) on every API change in `just ci-pre-push` and PR CI.
- Cross-check generated/consumed schemas against Python **Pydantic** models (workers/evals) and **Dart** DTOs (`client_flutter/`).
- Enforce integer contract version `"v": 1` and `additionalProperties: false` on sensitive payloads (no `float` inside JCS-signed objects).
