# Key Rotation (`rekey`), `REENCRYPT_ALL`, `NUKT`, and Audit DR Recovery

## Crash-Safe Copy-to-Temp `rekey` (`{epoch, epoch+1}` Probe)

1. Acquire write barrier (`RwLock`) and **physically drop all reader connections**.
2. Run `PRAGMA wal_checkpoint(TRUNCATE)` (`busy == 0`).
3. Create `*.rekey.tmp` with explicit **`PRAGMA cipher_page_size = 16384`** and new `sqlcipher_dek = HKDF(sqlcipher_vault_kek, tenant_salt, "nuka-sqlcipher-dek-v1\0" || u32_be(epoch + 1))`.
4. Run `PRAGMA integrity_check` and `fsync` on both `*.rekey.tmp` and `vault_header.json.tmp` (new 4-epoch AAD).
5. **Delete orphan `-wal`/`-shm` files** from the previous DB.
6. Atomically `rename` `nuka_vault.db`, then `rename` `vault_header.json`, then `fsync` the parent directory.
7. Overwrite/delete the previous copy and reopen the connection pool.
8. **Startup Crash Probe:** If opening `nuka_vault.db` with `vault_header.sqlcipher_key_epoch` returns `SQLITE_NOTADB`, automatically probe `epoch + 1`. If `epoch + 1` opens and passes `PRAGMA integrity_check`, atomically repair `vault_header.json` before serving traffic.
9. **Ephemeral 24 h `rekey`:** Same copy-to-temp pattern with a fresh CSPRNG 256-bit key stored via `open_strict_0600` in `nuka_ephemeral.db.key` (both `nuka_ephemeral.db*` and `nuka_ephemeral.db.key` excluded from backups); on crash mid-rekey, startup destroys and recreates `nuka_ephemeral.db` clean.

## `REENCRYPT_ALL` Workflow (Runbook 2 - BIP-39 Exposure)

Triggered via `nuka-server admin reencrypt {start|resume}` (synchronous, resumable with transactional checkpointing):

- **Mandatory Pre-Flight Disk Budget Check:** Require free space **`>= 1.25 * vault_size + 2 * max_blob_size + 512 MiB`** before swapping files.
- Steps:
  1. Generate a new 24-word BIP-39 seed offline; advance `auth_epoch`, `audit_key_epoch`, `sqlcipher_key_epoch`, `tenants.active_key_version`, and `blind_key_version`.
  2. Copy-to-temp `rekey` on `nuka_vault.db` + update `vault_header.json` (4-epoch AAD).
  3. Wrap new DEKs in `tenant_keys` under new `app_aead_kek` (decoupled from `sqlcipher_key_epoch`).
  4. Batch re-encrypt all `*_enc` columns, re-encrypt `STREAM` (`NUKB`) blobs in a temp dir with fresh per-blob `blob_key` (`key_version`), rebuild `vec0` (`vec_int8`) and `FTS5`, and **unconditionally destroy/recreate `nuka_ephemeral.db`** with a fresh CSPRNG key.
  5. Re-index encrypted tables to `blind_key_version + 1`; keep prior blind-index keys as `BLIND_INDEX_LOOKUP_ONLY` (`expires_at <= 3 yr`) for `meeting_consent_records` and `rgpd_erasure_tombstones`.
  6. Re-encrypt `tombstones_ledger.enc` (`NUKT`), purge reachable pre-compromise `restic` snapshots, emit `audit_epoch_seals` row with `seal_reason = 'KEY_ROTATION'` (sentinel `0`), and re-pair client devices (SAS + OTP).
  7. **Cryptographic Honesty:** Rotation protects active data and future snapshots only; it cannot undo offline pre-compromise copies or offline dictionary risk on `BLIND_INDEX_LOOKUP_ONLY` -> trigger Runbook 5 (RGPD Arts. 12.3/33/34).

## `tombstones_ledger.enc` Binary Format (`NUKT`, Big-Endian)

Stored outside the snapshot directory, duplicated offline in the Recovery Kit, and mirrored opaquely in Flutter Keystore/DPAPI (restorable via `POST /api/v1/rgpd/tombstones/restore`; client never holds `app_aead_kek`).

- **Header:** `magic("NUKT") || ver(u16_be=1) || tenant_id_len(u32_be) || tenant_id`
- **Append-Only Length-Prefixed Records:** Each record uses a **fresh 12 B CSPRNG nonce**, AES-256-GCM encrypted with **`app_aead_kek`**, carrying `blind_key_version(u32_be)` + `record_seq(u64_be)` + `prev_record_sha256(32B)` in:
  `AAD = "nuka-tombstones-v1\0" || lp(tenant_id) || u64_be(record_seq) || prev_record_sha256`
- **Anti-Truncation Manifest:** Signed by `server_ed25519_audit`, pinning `(record_count, head_hash)`. Startup and DR fail closed if the file falls short of the last watermark.

## `audit_epoch_seals` and DR Recovery Epoch (`dr-challenge` / `dr-ack`)

- **Table Keying:** `PRIMARY KEY (tenant_id, epoch_id)` (monotonic `COALESCE(MAX, 0) + 1` per tenant in `BEGIN IMMEDIATE`; no global `AUTOINCREMENT`), `UNIQUE (tenant_id, prev_seal_hash)` anti-fork, no FK to `tenants`.
- **Sentinel Rule:**
  - `seal_reason = 'RETENTION_PURGE'` -> `last_purged_audit_id > 0`.
  - `seal_reason IN ('GENESIS','DR_RESTORE','KEY_ROTATION')` -> **integer sentinel `last_purged_audit_id = 0`** (never text UUID) and `last_purged_entry_mac = '0' * 64`.
- **DR Key Probe (Missing `vault_header.json`):** `nuka-server admin restore-dr --max-epoch <128..4096>` (default `128`) derives `sqlcipher_dek` for `epoch = 1..max_epoch` from BIP-39 NFKD seed + `tenant_id` and rebuilds `vault_header.json`. Verify no orphaned cross-DB `ephem_async_jobs.consent_record_id` references on startup.
- **Two-Step `DR_RECOVERY_EPOCH` Reconciliation:**
  1. Read-only `GET /api/v1/audit/epochs`.
  2. `POST /api/v1/audit/dr-challenge` with `client_prev_known_epoch`: server enforces **`client_prev_known_epoch <= restored_epoch_id + 16`** and issues single-use `dr_challenge_nonce` (RAM store, TTL `5 min`).
  3. `POST /api/v1/audit/dr-ack` with `ES256` DER low-S signature over `SHA-256("nuka-dr-ack-v1\0" || RFC8785_JCS(...))`, sealing `DR_RESTORE` at `new_epoch_id = MAX(restored_epoch_id, client_prev_known_epoch) + 1` with integer sentinel `0`.
