//! Runbook 2 `REENCRYPT_ALL` pipeline: constant-time seed checks, pre-flight disk budget check,
//! resumable phase checkpointing bound to `new_seed_fingerprint`, copy-to-temp vault rekey,
//! independent CSPRNG `AEAD_DEK` wrapping + `BLIND_INDEX_LOOKUP_ONLY` (<= 3 yr),
//! batch `*_enc` column re-encryption, crash-resumable atomic `NUKB` STREAM blob rotation,
//! old `AEAD_DEK` purge, `vec0`/`FTS5` rebuild, unconditional ephemeral DB recreation,
//! `NUKT` ledger re-encryption, and `KEY_ROTATION` seal.

use std::collections::BTreeMap;
use std::path::Path;

use jiff::SignedDuration;
use nuka_infra_common::crypto::aead::{
    AadColumnContext, DekWrapContext, VaultHeaderEpochs, decrypt_column_aead, encrypt_column_aead,
    unwrap_dek, wrap_dek,
};
use nuka_infra_common::crypto::kdf::{
    derive_app_aead_kek, derive_blind_index_key, derive_server_ed25519_audit_seed,
    derive_sqlcipher_dek, derive_sqlcipher_vault_kek, hmac_sha256,
};
use nuka_infra_common::crypto::signing::sign_domain_jcs_ed25519;
use nuka_infra_common::crypto::stream::{
    NUKB_DEFAULT_CHUNK_SIZE, NukbHeader, stream_decrypt, stream_encrypt,
};
use nuka_infra_common::crypto::tags;
use nuka_ports::Clock;
use ring::rand::{SecureRandom, SystemRandom};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::audit::{compute_seal_hash_hex, parse_audit_key_epoch};
use crate::error::StorageError;
use crate::nukt_store::NuktFileStore;
use crate::pool::ephemeral_key_path;
use crate::pragmas::{
    ConnectionRole, apply_after_connect_pragmas, format_rfc3339_from_millis, format_rfc3339_utc,
};
use crate::rekey::{
    RekeyFaultInjection, open_or_recreate_ephemeral, rekey_vault_with_epochs,
    remove_wal_shm_sidecars,
};
use crate::vault_header::{
    VaultHeaderFile, fsync_parent_dir, open_vault_header_file, read_vault_header_file,
    write_bytes_atomic_0600,
};
#[cfg(feature = "sqlite-vec")]
use crate::vector_fts::purge_vault_vec0_atomic;
use crate::vector_fts::verify_fts5_integrity;

const MIB_512: u64 = 512 * 1024 * 1024;
const THREE_YEARS_SECS: i64 = 3 * 365 * 86_400;
const ZERO_MAC_64: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Abstraction for querying available free disk space (injectable fake for deterministic tests).
pub trait DiskSpaceProvider: Send + Sync {
    fn free_bytes(&self, path: &Path) -> Result<u64, StorageError>;
}

/// Real OS disk-space provider backed by `libc::statvfs` via `crate::ffi`.
pub struct OsDiskSpaceProvider;

impl DiskSpaceProvider for OsDiskSpaceProvider {
    fn free_bytes(&self, path: &Path) -> Result<u64, StorageError> {
        crate::ffi::statvfs_free_bytes(path)
    }
}

/// Checkpointed phases of the Runbook 2 `REENCRYPT_ALL` workflow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ReencryptPhase {
    PreFlightCheck,
    RekeyVaultDb,
    WrapNewTenantKeys,
    ReencryptColumns,
    ReencryptStreamBlobs,
    RebuildVirtualTables,
    RecreateEphemeralDb,
    ReencryptNuktLedger,
    EmitKeyRotationSeal,
    Completed,
}

/// Durable resumable checkpoint saved between phases, bound to `new_seed_fingerprint`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReencryptCheckpoint {
    pub tenant_id: String,
    pub last_completed_phase: ReencryptPhase,
    pub new_epochs: VaultHeaderEpochs,
    pub new_key_version: u32,
    pub new_seed_fingerprint: [u8; 32],
    pub updated_at: String,
}

/// Fault injection for deterministic crash-and-resume testing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ReencryptFaultInjection {
    #[default]
    None,
    StopAfterPhase(ReencryptPhase),
}

/// Input parameters for `run_reencrypt_all`.
pub struct ReencryptRequest<'a> {
    pub vault_path: &'a Path,
    pub header_path: &'a Path,
    pub ephemeral_path: &'a Path,
    pub blobs_dir: &'a Path,
    pub nukt_ledger_path: &'a Path,
    pub nukt_manifest_path: &'a Path,
    pub checkpoint_path: &'a Path,
    pub tenant_id: &'a str,
    pub old_seed_512: &'a [u8; 64],
    pub new_seed_512: &'a [u8; 64],
    pub min_nukt_record_count: u64,
    pub clock: &'a dyn Clock,
    pub disk_space: &'a dyn DiskSpaceProvider,
    pub fault: ReencryptFaultInjection,
}

/// Summary report returned upon completion of `run_reencrypt_all`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReencryptReport {
    pub new_header: VaultHeaderFile,
    pub new_key_version: u32,
    pub columns_reencrypted: usize,
    pub blind_indexes_reindexed: usize,
    pub blobs_reencrypted: usize,
    pub ephemeral_recreated: bool,
    pub nukt_reencrypted: bool,
    pub seal_epoch_id: i64,
    pub offline_dictionary_warning_emitted: bool,
    pub runbook5_trigger_required: bool,
}

/// Computes exact required free disk space for `REENCRYPT_ALL`:
/// `>= 1.25 * vault_size + 2 * max_blob_size + 512 MiB` using integer math only.
pub fn required_reencrypt_free_bytes(vault_size: u64, max_blob_size: u64) -> u64 {
    vault_size
        .saturating_add(vault_size.div_ceil(4))
        .saturating_add(max_blob_size.saturating_mul(2))
        .saturating_add(MIB_512)
}

fn random_bytes<const N: usize>(rng: &SystemRandom) -> Result<[u8; N], StorageError> {
    let mut out = [0u8; N];
    rng.fill(&mut out)
        .map_err(|_| StorageError::Reencrypt("CSPRNG failure during REENCRYPT_ALL".to_owned()))?;
    Ok(out)
}

fn seed_fingerprint(seed_512: &[u8; 64]) -> [u8; 32] {
    Sha256::digest(seed_512).into()
}

fn save_checkpoint(path: &Path, cp: &ReencryptCheckpoint) -> Result<(), StorageError> {
    let json = serde_json::to_vec_pretty(cp)?;
    write_bytes_atomic_0600(path, &json)
}

fn check_fault(fault: ReencryptFaultInjection, phase: ReencryptPhase) -> Result<(), StorageError> {
    if matches!(fault, ReencryptFaultInjection::StopAfterPhase(target) if target == phase) {
        return Err(StorageError::Reencrypt(format!(
            "fault injection: stopped after phase {phase:?}"
        )));
    }
    Ok(())
}

fn read_regular_file_nofollow(path: &Path, require_0600: bool) -> Result<Vec<u8>, StorageError> {
    use std::io::Read;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts.open(path).map_err(|e| {
        StorageError::Reencrypt(format!(
            "failed to open {:?} without following symlinks: {e}",
            path.file_name()
        ))
    })?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(StorageError::Reencrypt(format!(
            "refusing non-regular file {:?}",
            path.file_name()
        )));
    }
    #[cfg(unix)]
    if require_0600 {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode != 0o600 {
            return Err(StorageError::Reencrypt(format!(
                "checkpoint file {:?} must have mode 0600 (got {mode:04o})",
                path.file_name()
            )));
        }
    }
    #[cfg(not(unix))]
    let _ = require_0600;

    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn max_blob_size_in_dir(dir: &Path) -> Result<u64, StorageError> {
    if !dir.exists() {
        return Ok(0);
    }
    let mut max_sz = 0u64;
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let p = entry.path();
        let meta = std::fs::symlink_metadata(&p)?;
        if meta.file_type().is_symlink() {
            return Err(StorageError::Reencrypt(format!(
                "refusing symlink blob entry {:?}",
                p.file_name()
            )));
        }
        if meta.file_type().is_file() && p.extension().and_then(|e| e.to_str()) == Some("nukb") {
            max_sz = max_sz.max(meta.len());
        }
    }
    Ok(max_sz)
}

fn load_tenant_aead_deks(
    conn: &Connection,
    tenant_id: &str,
    app_aead_kek: &[u8; 32],
    max_exclusive_kv: u32,
) -> Result<BTreeMap<u32, Zeroizing<[u8; 32]>>, StorageError> {
    let rows: Vec<(u32, Vec<u8>)> = {
        let mut stmt = conn.prepare(
            "SELECT key_version, wrapped_dek_enc FROM tenant_keys
             WHERE tenant_id = ?1 AND key_purpose = 'AEAD_DEK' AND key_version < ?2;",
        )?;
        stmt.query_map(params![tenant_id, i64::from(max_exclusive_kv)], |r| {
            let kv: i64 = r.get(0)?;
            let wrapped: Vec<u8> = r.get(1)?;
            Ok((kv.max(1) as u32, wrapped))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?
    };
    let mut map = BTreeMap::new();
    for (kv, wrapped) in rows {
        let ctx = DekWrapContext {
            tenant_id: tenant_id.to_owned(),
            key_version: kv,
            key_purpose: "AEAD_DEK".to_owned(),
        };
        let dek = Zeroizing::new(unwrap_dek(app_aead_kek, &ctx, &wrapped)?);
        map.insert(kv, dek);
    }
    Ok(map)
}

fn load_specific_aead_dek(
    conn: &Connection,
    tenant_id: &str,
    app_aead_kek: &[u8; 32],
    key_version: u32,
) -> Result<Option<Zeroizing<[u8; 32]>>, StorageError> {
    let wrapped: Option<Vec<u8>> = conn
        .query_row(
            "SELECT wrapped_dek_enc FROM tenant_keys
             WHERE tenant_id = ?1 AND key_purpose = 'AEAD_DEK' AND key_version = ?2;",
            params![tenant_id, i64::from(key_version)],
            |r| r.get(0),
        )
        .optional()?;
    match wrapped {
        Some(ct) => {
            let ctx = DekWrapContext {
                tenant_id: tenant_id.to_owned(),
                key_version,
                key_purpose: "AEAD_DEK".to_owned(),
            };
            Ok(Some(Zeroizing::new(unwrap_dek(app_aead_kek, &ctx, &ct)?)))
        }
        None => Ok(None),
    }
}

struct EncryptedRow {
    row_id: String,
    key_version: u32,
    columns: Vec<Option<Vec<u8>>>,
}

#[allow(clippy::too_many_arguments)]
fn reencrypt_table_columns(
    conn: &Connection,
    tenant_id: &str,
    table: &str,
    pk_col: &str,
    enc_cols: &[&str],
    old_deks: &BTreeMap<u32, Zeroizing<[u8; 32]>>,
    new_aead_dek: &[u8; 32],
    new_key_version: u32,
    rng: &SystemRandom,
) -> Result<usize, StorageError> {
    let col_list = enc_cols.join(", ");
    let tenant_filter = if table == "tenants" {
        "id"
    } else {
        "tenant_id"
    };
    let select_sql = format!(
        "SELECT {pk_col}, key_version, {col_list} FROM {table}
         WHERE key_version < ?1 AND {tenant_filter} = ?2;"
    );
    let rows: Vec<EncryptedRow> = {
        let mut stmt = conn.prepare(&select_sql)?;
        let iter = stmt.query_map(params![i64::from(new_key_version), tenant_id], |r| {
            let row_id: String = r.get(0)?;
            let kv_i64: i64 = r.get(1)?;
            let mut columns = Vec::with_capacity(enc_cols.len());
            for i in 0..enc_cols.len() {
                columns.push(r.get::<_, Option<Vec<u8>>>(2 + i)?);
            }
            Ok(EncryptedRow {
                row_id,
                key_version: kv_i64.max(1) as u32,
                columns,
            })
        })?;
        iter.collect::<rusqlite::Result<Vec<_>>>()?
    };

    let mut count = 0usize;
    let is_rag_chunks = table == "rag_chunks_meta";
    if is_rag_chunks && !rows.is_empty() {
        conn.execute_batch("DROP TRIGGER IF EXISTS trg_rag_chunks_no_update;")?;
    }

    let update_res: Result<(), StorageError> = (|| {
        for row in rows {
            let old_dek = old_deks.get(&row.key_version).ok_or_else(|| {
                StorageError::Reencrypt(format!(
                    "missing AEAD_DEK key_version {} for {table}.{}",
                    row.key_version, row.row_id
                ))
            })?;
            let mut new_vals: Vec<Option<Vec<u8>>> = Vec::with_capacity(row.columns.len());
            for (col, maybe_ct) in enc_cols.iter().zip(row.columns) {
                if let Some(ct) = maybe_ct {
                    let old_ctx = AadColumnContext {
                        tenant_id: tenant_id.to_owned(),
                        table: table.to_owned(),
                        row_id: row.row_id.clone(),
                        column: (*col).to_owned(),
                        key_version: row.key_version,
                    };
                    let pt = Zeroizing::new(decrypt_column_aead(old_dek, &old_ctx, &ct)?);
                    let new_ctx = AadColumnContext {
                        tenant_id: tenant_id.to_owned(),
                        table: table.to_owned(),
                        row_id: row.row_id.clone(),
                        column: (*col).to_owned(),
                        key_version: new_key_version,
                    };
                    let nonce = random_bytes::<12>(rng)?;
                    let sealed = encrypt_column_aead(new_aead_dek, &nonce, &new_ctx, &pt)?;
                    new_vals.push(Some(sealed));
                    count += 1;
                } else {
                    new_vals.push(None);
                }
            }

            let set_clauses: Vec<String> = enc_cols
                .iter()
                .enumerate()
                .map(|(idx, col)| format!("{col} = ?{}", idx + 1))
                .collect();
            let kv_idx = enc_cols.len() + 1;
            let pk_idx = enc_cols.len() + 2;
            let tnt_idx = enc_cols.len() + 3;
            let update_sql = format!(
                "UPDATE {table} SET {}, key_version = ?{kv_idx}
                 WHERE {pk_col} = ?{pk_idx} AND {tenant_filter} = ?{tnt_idx};",
                set_clauses.join(", ")
            );
            let mut sql_params: Vec<rusqlite::types::Value> = new_vals
                .into_iter()
                .map(|v| match v {
                    Some(bytes) => rusqlite::types::Value::Blob(bytes),
                    None => rusqlite::types::Value::Null,
                })
                .collect();
            sql_params.push(rusqlite::types::Value::Integer(i64::from(new_key_version)));
            sql_params.push(rusqlite::types::Value::Text(row.row_id));
            sql_params.push(rusqlite::types::Value::Text(tenant_id.to_owned()));
            conn.execute(&update_sql, rusqlite::params_from_iter(sql_params))?;
        }
        Ok(())
    })();

    if is_rag_chunks
        && !conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='trigger' AND name='trg_rag_chunks_no_update';",
                [],
                |r| r.get::<_, i64>(0),
            )
            .map(|c| c == 1)
            .unwrap_or(false)
    {
        recreate_rag_chunks_no_update_trigger(conn)?;
    }
    update_res?;
    Ok(count)
}

fn recreate_rag_chunks_no_update_trigger(conn: &Connection) -> Result<(), StorageError> {
    conn.execute_batch(
        "CREATE TRIGGER trg_rag_chunks_no_update
         BEFORE UPDATE ON rag_chunks_meta
         WHEN NOT (
             (
                 (OLD.is_tainted = 0 AND NEW.is_tainted = 1)
                 OR (OLD.is_tainted = NEW.is_tainted)
             )
             AND (
                 (OLD.data_classification = NEW.data_classification)
                 OR (OLD.data_classification = 'PERSONAL' AND NEW.data_classification IN ('INTERNAL','CONFIDENTIAL'))
                 OR (OLD.data_classification = 'INTERNAL' AND NEW.data_classification = 'CONFIDENTIAL')
             )
             AND (OLD.is_tainted != NEW.is_tainted OR OLD.data_classification != NEW.data_classification)
             AND OLD.rowid_id = NEW.rowid_id AND OLD.chunk_id = NEW.chunk_id
             AND OLD.document_id = NEW.document_id AND OLD.tenant_id = NEW.tenant_id
             AND OLD.owner_user_id = NEW.owner_user_id AND OLD.namespace = NEW.namespace
             AND OLD.key_version = NEW.key_version
             AND OLD.chunk_index = NEW.chunk_index
             AND COALESCE(OLD.page_number, -1) = COALESCE(NEW.page_number, -1)
             AND COALESCE(OLD.section_path_enc, X'') = COALESCE(NEW.section_path_enc, X'')
             AND COALESCE(OLD.char_start, -1) = COALESCE(NEW.char_start, -1)
             AND COALESCE(OLD.char_end, -1) = COALESCE(NEW.char_end, -1)
             AND OLD.content_enc = NEW.content_enc
             AND OLD.embedding_model = NEW.embedding_model
             AND OLD.embedding_model_version = NEW.embedding_model_version
             AND COALESCE(OLD.expires_at, '') = COALESCE(NEW.expires_at, '')
             AND OLD.created_at = NEW.created_at
         )
         BEGIN
             SELECT RAISE(ABORT, 'rag_chunks_meta_immutable_use_delete_insert');
         END;",
    )?;
    Ok(())
}

fn reencrypt_all_columns(
    conn: &Connection,
    tenant_id: &str,
    old_deks: &BTreeMap<u32, Zeroizing<[u8; 32]>>,
    new_aead_dek: &[u8; 32],
    new_key_version: u32,
    rng: &SystemRandom,
) -> Result<usize, StorageError> {
    let specs: &[(&str, &str, &[&str])] = &[
        ("tenants", "id", &["display_name_enc"]),
        ("users", "id", &["display_name_enc"]),
        ("devices", "id", &["device_name_enc", "push_endpoint_enc"]),
        (
            "conversations",
            "id",
            &["title_enc", "compacted_summary_enc"],
        ),
        ("messages", "id", &["content_enc"]),
        ("user_profile_memories", "id", &["fact_summary_enc"]),
        ("documents", "id", &["filename_enc", "blob_path_enc"]),
        (
            "rag_chunks_meta",
            "chunk_id",
            &["section_path_enc", "content_enc"],
        ),
        ("mcp_servers_registry", "id", &["endpoint_or_cmd_enc"]),
        (
            "user_context_rules",
            "id",
            &["target_label_enc", "custom_instructions_enc"],
        ),
        (
            "action_message_queue",
            "id",
            &[
                "sender_or_target_enc",
                "canonical_args_enc",
                "payload_input_enc",
                "proposed_action_enc",
                "ai_inquiry_enc",
                "inquiry_response_enc",
                "signed_resolution_jcs_enc",
            ],
        ),
        ("async_jobs_and_outbox", "id", &["payload_enc"]),
        ("l3_broker_credentials", "id", &["credentials_enc"]),
        ("vault_confidential_jobs", "id", &["payload_enc"]),
    ];

    let mut total = 0usize;
    let tx = conn.unchecked_transaction()?;
    for (table, pk_col, enc_cols) in specs {
        total += reencrypt_table_columns(
            &tx,
            tenant_id,
            table,
            pk_col,
            enc_cols,
            old_deks,
            new_aead_dek,
            new_key_version,
            rng,
        )?;
    }
    tx.commit()?;
    Ok(total)
}

fn reindex_decryptable_blind_indexes(
    conn: &Connection,
    tenant_id: &str,
    new_aead_dek: &[u8; 32],
    new_blind_key: &[u8; 32],
    new_key_version: u32,
    new_blind_key_version: u32,
) -> Result<usize, StorageError> {
    let mut reindexed = 0usize;
    let tx = conn.unchecked_transaction()?;

    // 1. action_message_queue.sender_or_target_hmac (from decrypted sender_or_target_enc).
    let act_rows: Vec<(String, u32, Vec<u8>)> = {
        let mut stmt = tx.prepare(
            "SELECT id, key_version, sender_or_target_enc
             FROM action_message_queue
             WHERE tenant_id = ?1
               AND blind_key_version < ?2
               AND sender_or_target_hmac NOT LIKE 'REDACTED:%';",
        )?;
        stmt.query_map(params![tenant_id, i64::from(new_blind_key_version)], |r| {
            Ok((r.get(0)?, r.get::<_, i64>(1)?.max(1) as u32, r.get(2)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?
    };
    for (row_id, kv, ct) in act_rows {
        let ctx = AadColumnContext {
            tenant_id: tenant_id.to_owned(),
            table: "action_message_queue".to_owned(),
            row_id: row_id.clone(),
            column: "sender_or_target_enc".to_owned(),
            key_version: kv.max(new_key_version),
        };
        let pt = Zeroizing::new(decrypt_column_aead(new_aead_dek, &ctx, &ct)?);
        let raw_str = std::str::from_utf8(&pt).map_err(|_| {
            StorageError::Reencrypt(format!(
                "non-UTF-8 sender_or_target_enc in action_message_queue.{row_id}"
            ))
        })?;
        let normalized = raw_str.trim().to_ascii_lowercase();
        let new_hmac = hex::encode(hmac_sha256(new_blind_key, normalized.as_bytes())?);
        tx.execute(
            "UPDATE action_message_queue
             SET sender_or_target_hmac = ?1, blind_key_version = ?2
             WHERE tenant_id = ?3 AND id = ?4;",
            params![
                new_hmac,
                i64::from(new_blind_key_version),
                tenant_id,
                row_id
            ],
        )?;
        reindexed += 1;
    }

    // 2. user_context_rules.target_hmac (from decrypted target_label_enc).
    let rule_rows: Vec<(String, u32, Vec<u8>)> = {
        let mut stmt = tx.prepare(
            "SELECT id, key_version, target_label_enc
             FROM user_context_rules
             WHERE tenant_id = ?1
               AND target_hmac IS NOT NULL
               AND target_label_enc IS NOT NULL
               AND blind_key_version < ?2;",
        )?;
        stmt.query_map(params![tenant_id, i64::from(new_blind_key_version)], |r| {
            Ok((r.get(0)?, r.get::<_, i64>(1)?.max(1) as u32, r.get(2)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?
    };
    for (row_id, kv, ct) in rule_rows {
        let ctx = AadColumnContext {
            tenant_id: tenant_id.to_owned(),
            table: "user_context_rules".to_owned(),
            row_id: row_id.clone(),
            column: "target_label_enc".to_owned(),
            key_version: kv.max(new_key_version),
        };
        let pt = Zeroizing::new(decrypt_column_aead(new_aead_dek, &ctx, &ct)?);
        let raw_str = std::str::from_utf8(&pt).map_err(|_| {
            StorageError::Reencrypt(format!(
                "non-UTF-8 target_label_enc in user_context_rules.{row_id}"
            ))
        })?;
        let normalized = raw_str.trim().to_ascii_lowercase();
        let new_hmac = hex::encode(hmac_sha256(new_blind_key, normalized.as_bytes())?);
        tx.execute(
            "UPDATE user_context_rules
             SET target_hmac = ?1, blind_key_version = ?2
             WHERE tenant_id = ?3 AND id = ?4;",
            params![
                new_hmac,
                i64::from(new_blind_key_version),
                tenant_id,
                row_id
            ],
        )?;
        reindexed += 1;
    }

    tx.commit()?;
    Ok(reindexed)
}

struct TempDirGuard {
    path: std::path::PathBuf,
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn reencrypt_stream_blobs_dir(
    blobs_dir: &Path,
    tenant_id: &str,
    old_deks: &BTreeMap<u32, Zeroizing<[u8; 32]>>,
    new_aead_dek: &[u8; 32],
    new_key_version: u32,
    rng: &SystemRandom,
) -> Result<usize, StorageError> {
    if !blobs_dir.exists() {
        return Ok(0);
    }
    let tmp_dir = blobs_dir.with_file_name(format!(
        "{}.reencrypt.tmp",
        blobs_dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("blobs")
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir)?;
    let _guard = TempDirGuard {
        path: tmp_dir.clone(),
    };

    let mut count = 0usize;
    for entry in std::fs::read_dir(blobs_dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = std::fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            return Err(StorageError::Reencrypt(format!(
                "refusing symlink blob entry {:?}",
                path.file_name()
            )));
        }
        if !meta.file_type().is_file() || path.extension().and_then(|e| e.to_str()) != Some("nukb")
        {
            continue;
        }
        let encoded = read_regular_file_nofollow(&path, false)?;
        if encoded.len() < 10 || &encoded[0..4] != b"NUKB" {
            return Err(StorageError::Reencrypt(format!(
                "invalid NUKB header in blob {:?}",
                path.file_name()
            )));
        }
        let blob_kv = u32::from_be_bytes([encoded[6], encoded[7], encoded[8], encoded[9]]);
        // Crash-resumable: skip blobs already rotated to `new_key_version`.
        if blob_kv == new_key_version {
            continue;
        }
        let old_dek = old_deks.get(&blob_kv).ok_or_else(|| {
            StorageError::Reencrypt(format!(
                "missing AEAD_DEK key_version {blob_kv} for NUKB blob"
            ))
        })?;
        let (_hdr, pt) = stream_decrypt(old_dek, tenant_id, &encoded)?;
        let pt_z = Zeroizing::new(pt);
        let new_hdr = NukbHeader {
            key_version: new_key_version,
            blob_id: random_bytes::<16>(rng)?,
            nonce_prefix: random_bytes::<4>(rng)?,
            chunk_size: NUKB_DEFAULT_CHUNK_SIZE,
        };
        let new_enc = stream_encrypt(new_aead_dek, tenant_id, &new_hdr, &pt_z)?;
        let tmp_file = tmp_dir.join(entry.file_name());
        write_bytes_atomic_0600(&tmp_file, &new_enc)?;
        std::fs::rename(&tmp_file, &path)?;
        fsync_parent_dir(&path)?;
        count += 1;
    }

    Ok(count)
}

/// Executes the Runbook 2 resumable `REENCRYPT_ALL` workflow.
pub fn run_reencrypt_all(req: &ReencryptRequest<'_>) -> Result<ReencryptReport, StorageError> {
    if bool::from(req.old_seed_512.ct_eq(req.new_seed_512)) {
        return Err(StorageError::InvalidArgument(
            "new_seed_512 must differ from compromised old_seed_512".to_owned(),
        ));
    }

    #[cfg(feature = "sqlite-vec")]
    crate::ffi::register_sqlite_vec_extension()?;

    let rng = SystemRandom::new();
    let now = format_rfc3339_utc(req.clock)?;
    let three_years_later = format_rfc3339_from_millis(
        req.clock
            .now_unix_millis()
            .saturating_add(SignedDuration::from_secs(THREE_YEARS_SECS).as_millis() as i64),
    )?;

    let old_vault_kek =
        Zeroizing::new(derive_sqlcipher_vault_kek(req.old_seed_512, req.tenant_id)?);
    let old_app_kek = Zeroizing::new(derive_app_aead_kek(req.old_seed_512, req.tenant_id)?);
    let new_vault_kek =
        Zeroizing::new(derive_sqlcipher_vault_kek(req.new_seed_512, req.tenant_id)?);
    let new_app_kek = Zeroizing::new(derive_app_aead_kek(req.new_seed_512, req.tenant_id)?);
    let expected_fp = seed_fingerprint(req.new_seed_512);

    // Load checkpoint if resuming an interrupted rotation (reject symlinks & loose perms).
    let resuming = match std::fs::symlink_metadata(req.checkpoint_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(StorageError::Reencrypt(
                    "refusing symlink checkpoint file".to_owned(),
                ));
            }
            true
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(e.into()),
    };
    let mut checkpoint = if resuming {
        let bytes = read_regular_file_nofollow(req.checkpoint_path, true)?;
        let cp: ReencryptCheckpoint = serde_json::from_slice(&bytes)?;
        if cp.tenant_id != req.tenant_id {
            return Err(StorageError::Reencrypt(
                "checkpoint tenant_id mismatch".to_owned(),
            ));
        }
        if !bool::from(cp.new_seed_fingerprint.ct_eq(&expected_fp)) {
            return Err(StorageError::Reencrypt(
                "resume seed fingerprint does not match checkpoint new_seed_512".to_owned(),
            ));
        }
        cp
    } else {
        let cur_header = read_vault_header_file(req.header_path)?;
        let cur_epochs = cur_header.epochs();
        let old_sql_dek = Zeroizing::new(derive_sqlcipher_dek(
            &old_vault_kek,
            req.tenant_id,
            cur_epochs.sqlcipher_key_epoch,
        )?);
        let probe_conn = Connection::open(req.vault_path)?;
        apply_after_connect_pragmas(
            &probe_conn,
            &old_sql_dek,
            ConnectionRole::VaultWriter,
            false,
        )?;
        let cur_active_kv: u32 = probe_conn
            .query_row(
                "SELECT active_key_version FROM tenants WHERE id = ?1;",
                params![req.tenant_id],
                |r| r.get::<_, i64>(0),
            )?
            .max(1) as u32;
        drop(probe_conn);

        let new_epochs = VaultHeaderEpochs {
            sqlcipher_key_epoch: cur_epochs.sqlcipher_key_epoch.saturating_add(1),
            auth_epoch: cur_epochs.auth_epoch.saturating_add(1),
            audit_key_epoch: cur_epochs.audit_key_epoch.saturating_add(1),
            blind_key_version: cur_epochs.blind_key_version.saturating_add(1),
        };
        let new_key_version = cur_active_kv
            .checked_add(1)
            .ok_or_else(|| StorageError::Reencrypt("active_key_version overflow".to_owned()))?;
        ReencryptCheckpoint {
            tenant_id: req.tenant_id.to_owned(),
            last_completed_phase: ReencryptPhase::PreFlightCheck,
            new_epochs,
            new_key_version,
            new_seed_fingerprint: expected_fp,
            updated_at: now.clone(),
        }
    };

    let old_audit_epoch = checkpoint
        .new_epochs
        .audit_key_epoch
        .saturating_sub(1)
        .max(1);
    let old_blind_ver = checkpoint
        .new_epochs
        .blind_key_version
        .saturating_sub(1)
        .max(1);
    let new_sqlcipher_dek = Zeroizing::new(derive_sqlcipher_dek(
        &new_vault_kek,
        req.tenant_id,
        checkpoint.new_epochs.sqlcipher_key_epoch,
    )?);
    let old_audit_seed = Zeroizing::new(derive_server_ed25519_audit_seed(
        req.old_seed_512,
        req.tenant_id,
        old_audit_epoch,
    )?);
    let new_audit_seed = Zeroizing::new(derive_server_ed25519_audit_seed(
        req.new_seed_512,
        req.tenant_id,
        checkpoint.new_epochs.audit_key_epoch,
    )?);

    // Phase 1: PreFlightCheck.
    if !resuming {
        let vault_size = std::fs::metadata(req.vault_path)?.len();
        let max_blob = max_blob_size_in_dir(req.blobs_dir)?;
        let required_bytes = required_reencrypt_free_bytes(vault_size, max_blob);
        let available_bytes = req.disk_space.free_bytes(req.vault_path)?;
        if available_bytes < required_bytes {
            return Err(StorageError::InsufficientDiskSpace {
                required_bytes,
                available_bytes,
            });
        }
        checkpoint.last_completed_phase = ReencryptPhase::PreFlightCheck;
        checkpoint.updated_at = now.clone();
        save_checkpoint(req.checkpoint_path, &checkpoint)?;
        check_fault(req.fault, ReencryptPhase::PreFlightCheck)?;
    }

    // Phase 2: RekeyVaultDb (idempotent if header+DB were already rotated before checkpoint write).
    if checkpoint.last_completed_phase < ReencryptPhase::RekeyVaultDb {
        let cur_header = read_vault_header_file(req.header_path)?;
        let already_rekeyed = cur_header.epochs() == checkpoint.new_epochs
            && open_vault_header_file(&new_vault_kek, &cur_header, None)
                .map(|dek| bool::from(dek.ct_eq(&*new_sqlcipher_dek)))
                .unwrap_or(false)
            && Connection::open(req.vault_path).ok().is_some_and(|probe| {
                apply_after_connect_pragmas(
                    &probe,
                    &new_sqlcipher_dek,
                    ConnectionRole::VaultWriter,
                    false,
                )
                .is_ok()
            });
        if !already_rekeyed {
            rekey_vault_with_epochs(
                req.vault_path,
                req.header_path,
                &old_vault_kek,
                &cur_header,
                &new_vault_kek,
                checkpoint.new_epochs,
                req.clock,
                RekeyFaultInjection::None,
            )?;
        }
        checkpoint.last_completed_phase = ReencryptPhase::RekeyVaultDb;
        checkpoint.updated_at = now.clone();
        save_checkpoint(req.checkpoint_path, &checkpoint)?;
        check_fault(req.fault, ReencryptPhase::RekeyVaultDb)?;
    }

    // Open vault with the new SQLCipher DEK for subsequent DB phases.
    let conn = Connection::open(req.vault_path)?;
    apply_after_connect_pragmas(
        &conn,
        &new_sqlcipher_dek,
        ConnectionRole::VaultWriter,
        false,
    )?;

    // Phase 3: WrapNewTenantKeys (independent CSPRNG AEAD_DEK != sqlcipher_dek) + BLIND_INDEX_LOOKUP_ONLY.
    let new_aead_dek: Zeroizing<[u8; 32]> = if checkpoint.last_completed_phase
        < ReencryptPhase::WrapNewTenantKeys
    {
        let mut candidate = Zeroizing::new(random_bytes::<32>(&rng)?);
        while bool::from(candidate.ct_eq(&*new_sqlcipher_dek)) {
            candidate = Zeroizing::new(random_bytes::<32>(&rng)?);
        }
        let tx = conn.unchecked_transaction()?;
        let wrapped_dek = wrap_dek(
            &new_app_kek,
            &random_bytes::<12>(&rng)?,
            &DekWrapContext {
                tenant_id: req.tenant_id.to_owned(),
                key_version: checkpoint.new_key_version,
                key_purpose: "AEAD_DEK".to_owned(),
            },
            &candidate,
        )?;
        tx.execute(
                "INSERT INTO tenant_keys(
                    tenant_id, key_version, key_purpose, wrapped_dek_enc, kdf_params_json, created_at
                ) VALUES (?1, ?2, 'AEAD_DEK', ?3, '{\"alg\":\"csprng-256\"}', ?4);",
                params![
                    req.tenant_id,
                    i64::from(checkpoint.new_key_version),
                    wrapped_dek,
                    now
                ],
            )?;

        // Retire prior BLIND_INDEX_ACTIVE row(s).
        tx.execute(
                "UPDATE tenant_keys SET retired_at = ?1
                 WHERE tenant_id = ?2 AND key_purpose = 'BLIND_INDEX_ACTIVE' AND retired_at IS NULL;",
                params![now, req.tenant_id],
            )?;

        let old_blind_key = Zeroizing::new(derive_blind_index_key(
            req.old_seed_512,
            req.tenant_id,
            old_blind_ver,
        )?);
        let wrapped_old_blind = wrap_dek(
            &new_app_kek,
            &random_bytes::<12>(&rng)?,
            &DekWrapContext {
                tenant_id: req.tenant_id.to_owned(),
                key_version: old_blind_ver,
                key_purpose: "BLIND_INDEX_LOOKUP_ONLY".to_owned(),
            },
            &old_blind_key,
        )?;
        tx.execute(
                "INSERT OR IGNORE INTO tenant_keys(
                    tenant_id, key_version, key_purpose, wrapped_dek_enc, kdf_params_json,
                    expires_at, created_at, retired_at
                ) VALUES (?1, ?2, 'BLIND_INDEX_LOOKUP_ONLY', ?3, '{\"alg\":\"hkdf-sha256\"}', ?4, ?5, ?5);",
                params![
                    req.tenant_id,
                    i64::from(old_blind_ver),
                    wrapped_old_blind,
                    three_years_later,
                    now
                ],
            )?;

        let new_blind_key = Zeroizing::new(derive_blind_index_key(
            req.new_seed_512,
            req.tenant_id,
            checkpoint.new_epochs.blind_key_version,
        )?);
        let wrapped_new_blind = wrap_dek(
            &new_app_kek,
            &random_bytes::<12>(&rng)?,
            &DekWrapContext {
                tenant_id: req.tenant_id.to_owned(),
                key_version: checkpoint.new_epochs.blind_key_version,
                key_purpose: "BLIND_INDEX_ACTIVE".to_owned(),
            },
            &new_blind_key,
        )?;
        tx.execute(
                "INSERT OR IGNORE INTO tenant_keys(
                    tenant_id, key_version, key_purpose, wrapped_dek_enc, kdf_params_json, created_at
                ) VALUES (?1, ?2, 'BLIND_INDEX_ACTIVE', ?3, '{\"alg\":\"hkdf-sha256\"}', ?4);",
                params![
                    req.tenant_id,
                    i64::from(checkpoint.new_epochs.blind_key_version),
                    wrapped_new_blind,
                    now
                ],
            )?;

        tx.execute(
                "UPDATE tenants
                 SET active_key_version = ?1, auth_epoch = ?2, audit_key_epoch = ?3, blind_key_version = ?4
                 WHERE id = ?5;",
                params![
                    i64::from(checkpoint.new_key_version),
                    i64::from(checkpoint.new_epochs.auth_epoch),
                    i64::from(checkpoint.new_epochs.audit_key_epoch),
                    i64::from(checkpoint.new_epochs.blind_key_version),
                    req.tenant_id
                ],
            )?;
        tx.commit()?;

        checkpoint.last_completed_phase = ReencryptPhase::WrapNewTenantKeys;
        checkpoint.updated_at = now.clone();
        save_checkpoint(req.checkpoint_path, &checkpoint)?;
        check_fault(req.fault, ReencryptPhase::WrapNewTenantKeys)?;
        candidate
    } else {
        load_specific_aead_dek(
            &conn,
            req.tenant_id,
            &new_app_kek,
            checkpoint.new_key_version,
        )?
        .ok_or_else(|| {
            StorageError::Reencrypt("new AEAD_DEK missing from tenant_keys on resume".to_owned())
        })?
    };

    let old_aead_deks = if checkpoint.last_completed_phase < ReencryptPhase::ReencryptStreamBlobs {
        load_tenant_aead_deks(
            &conn,
            req.tenant_id,
            &old_app_kek,
            checkpoint.new_key_version,
        )?
    } else {
        BTreeMap::new()
    };

    // Phase 4: ReencryptColumns.
    let mut columns_reencrypted = 0usize;
    let mut blind_indexes_reindexed = 0usize;
    if checkpoint.last_completed_phase < ReencryptPhase::ReencryptColumns {
        columns_reencrypted = reencrypt_all_columns(
            &conn,
            req.tenant_id,
            &old_aead_deks,
            &new_aead_dek,
            checkpoint.new_key_version,
            &rng,
        )?;
        let new_blind_key = Zeroizing::new(derive_blind_index_key(
            req.new_seed_512,
            req.tenant_id,
            checkpoint.new_epochs.blind_key_version,
        )?);
        blind_indexes_reindexed = reindex_decryptable_blind_indexes(
            &conn,
            req.tenant_id,
            &new_aead_dek,
            &new_blind_key,
            checkpoint.new_key_version,
            checkpoint.new_epochs.blind_key_version,
        )?;
        checkpoint.last_completed_phase = ReencryptPhase::ReencryptColumns;
        checkpoint.updated_at = now.clone();
        save_checkpoint(req.checkpoint_path, &checkpoint)?;
        check_fault(req.fault, ReencryptPhase::ReencryptColumns)?;
    }

    // Phase 5: ReencryptStreamBlobs + purge compromised old AEAD_DEK rows.
    let mut blobs_reencrypted = 0usize;
    if checkpoint.last_completed_phase < ReencryptPhase::ReencryptStreamBlobs {
        blobs_reencrypted = reencrypt_stream_blobs_dir(
            req.blobs_dir,
            req.tenant_id,
            &old_aead_deks,
            &new_aead_dek,
            checkpoint.new_key_version,
            &rng,
        )?;
        // Purge compromised old AEAD_DEK rows wrapped under old_app_kek.
        conn.execute(
            "DELETE FROM tenant_keys
             WHERE tenant_id = ?1 AND key_purpose = 'AEAD_DEK' AND key_version < ?2;",
            params![req.tenant_id, i64::from(checkpoint.new_key_version)],
        )?;
        checkpoint.last_completed_phase = ReencryptPhase::ReencryptStreamBlobs;
        checkpoint.updated_at = now.clone();
        save_checkpoint(req.checkpoint_path, &checkpoint)?;
        check_fault(req.fault, ReencryptPhase::ReencryptStreamBlobs)?;
    }

    // Phase 6: RebuildVirtualTables.
    if checkpoint.last_completed_phase < ReencryptPhase::RebuildVirtualTables {
        #[cfg(feature = "sqlite-vec")]
        let _ = purge_vault_vec0_atomic(&conn)?;
        verify_fts5_integrity(&conn, "fts_rag_chunks")?;
        checkpoint.last_completed_phase = ReencryptPhase::RebuildVirtualTables;
        checkpoint.updated_at = now.clone();
        save_checkpoint(req.checkpoint_path, &checkpoint)?;
        check_fault(req.fault, ReencryptPhase::RebuildVirtualTables)?;
    }

    // Phase 7: RecreateEphemeralDb unconditionally with fresh CSPRNG key & rotate `.key`.
    let mut ephemeral_recreated = false;
    if checkpoint.last_completed_phase < ReencryptPhase::RecreateEphemeralDb {
        let ephem_key_file = ephemeral_key_path(req.ephemeral_path);
        remove_wal_shm_sidecars(req.ephemeral_path);
        let _ = std::fs::remove_file(req.ephemeral_path);
        let _ = std::fs::remove_file(&ephem_key_file);
        let fresh_ephem_key = Zeroizing::new(random_bytes::<32>(&rng)?);
        let (ephem_conn, recreated) =
            open_or_recreate_ephemeral(req.ephemeral_path, &fresh_ephem_key)?;
        drop(ephem_conn);
        write_bytes_atomic_0600(&ephem_key_file, &fresh_ephem_key[..])?;
        ephemeral_recreated = recreated;
        checkpoint.last_completed_phase = ReencryptPhase::RecreateEphemeralDb;
        checkpoint.updated_at = now.clone();
        save_checkpoint(req.checkpoint_path, &checkpoint)?;
        check_fault(req.fault, ReencryptPhase::RecreateEphemeralDb)?;
    }

    // Phase 8: ReencryptNuktLedger (enforcing caller anti-truncation watermark).
    let mut nukt_reencrypted = false;
    if checkpoint.last_completed_phase < ReencryptPhase::ReencryptNuktLedger {
        if req.nukt_ledger_path.exists() && req.nukt_manifest_path.exists() {
            let store = NuktFileStore::create_or_open(
                req.nukt_ledger_path.to_path_buf(),
                req.nukt_manifest_path.to_path_buf(),
                req.tenant_id,
                *old_app_kek,
                *old_audit_seed,
                old_blind_ver,
                req.min_nukt_record_count,
            )?;
            store.reencrypt_ledger(
                *new_app_kek,
                *new_audit_seed,
                checkpoint.new_epochs.blind_key_version,
            )?;
            nukt_reencrypted = true;
        } else if req.min_nukt_record_count > 0 {
            return Err(StorageError::Integrity(format!(
                "NUKT ledger missing with required watermark {}",
                req.min_nukt_record_count
            )));
        }
        checkpoint.last_completed_phase = ReencryptPhase::ReencryptNuktLedger;
        checkpoint.updated_at = now.clone();
        save_checkpoint(req.checkpoint_path, &checkpoint)?;
        check_fault(req.fault, ReencryptPhase::ReencryptNuktLedger)?;
    }

    // Phase 9: EmitKeyRotationSeal with integer sentinel 0 and '0'*64.
    let seal_epoch_id = if checkpoint.last_completed_phase < ReencryptPhase::EmitKeyRotationSeal {
        conn.execute_batch("BEGIN IMMEDIATE;")?;
        let res: Result<i64, StorageError> = (|| {
            if let Some(existing_epoch_id) = conn
                .query_row(
                    "SELECT epoch_id FROM audit_epoch_seals
                     WHERE tenant_id = ?1 AND seal_reason = 'KEY_ROTATION' AND audit_key_epoch = ?2
                     ORDER BY epoch_id DESC LIMIT 1;",
                    params![
                        req.tenant_id,
                        i64::from(checkpoint.new_epochs.audit_key_epoch)
                    ],
                    |r| r.get::<_, i64>(0),
                )
                .optional()?
            {
                return Ok(existing_epoch_id);
            }
            let (next_epoch, prev_seal_hash): (i64, String) = {
                let row: Option<(i64, String, String, i64, String, i64, String)> = conn
                    .query_row(
                        "SELECT epoch_id, seal_reason, prev_seal_hash, last_purged_audit_id,
                                last_purged_entry_mac, audit_key_epoch, sealed_at
                         FROM audit_epoch_seals
                         WHERE tenant_id = ?1
                         ORDER BY epoch_id DESC LIMIT 1;",
                        params![req.tenant_id],
                        |r| {
                            Ok((
                                r.get(0)?,
                                r.get(1)?,
                                r.get(2)?,
                                r.get(3)?,
                                r.get(4)?,
                                r.get(5)?,
                                r.get(6)?,
                            ))
                        },
                    )
                    .optional()?;
                match row {
                    Some((ep, reason, prev, lp_id, lp_mac, raw_a_ep, ts)) => {
                        let a_ep = parse_audit_key_epoch(raw_a_ep)?;
                        (
                            ep + 1,
                            compute_seal_hash_hex(
                                req.tenant_id,
                                ep,
                                &reason,
                                &prev,
                                lp_id,
                                &lp_mac,
                                a_ep,
                                &ts,
                            ),
                        )
                    }
                    None => (1, "GENESIS".to_owned()),
                }
            };
            let seal_doc = serde_json::json!({
                "tenant_id": req.tenant_id,
                "epoch_id": next_epoch,
                "seal_reason": "KEY_ROTATION",
                "prev_seal_hash": prev_seal_hash,
                "last_purged_audit_id": 0,
                "last_purged_entry_mac": ZERO_MAC_64,
                "audit_key_epoch": checkpoint.new_epochs.audit_key_epoch,
                "sealed_at": now,
            });
            let sig = sign_domain_jcs_ed25519(&new_audit_seed, tags::AUDIT_SEAL, &seal_doc)?;
            conn.execute(
                "INSERT INTO audit_epoch_seals(
                    tenant_id, epoch_id, seal_reason, prev_seal_hash,
                    last_purged_audit_id, last_purged_entry_mac, audit_key_epoch,
                    sealed_at, server_sig_ed25519
                ) VALUES (?1, ?2, 'KEY_ROTATION', ?3, 0, ?4, ?5, ?6, ?7);",
                params![
                    req.tenant_id,
                    next_epoch,
                    prev_seal_hash,
                    ZERO_MAC_64,
                    i64::from(checkpoint.new_epochs.audit_key_epoch),
                    now,
                    &sig[..]
                ],
            )?;
            Ok(next_epoch)
        })();
        match res {
            Ok(epoch_id) => {
                conn.execute_batch("COMMIT;")?;
                epoch_id
            }
            Err(err) => {
                let _ = conn.execute_batch("ROLLBACK;");
                return Err(err);
            }
        }
    } else {
        conn.query_row(
            "SELECT COALESCE(MAX(epoch_id), 1) FROM audit_epoch_seals WHERE tenant_id = ?1;",
            params![req.tenant_id],
            |r| r.get(0),
        )?
    };

    drop(conn);
    let _ = std::fs::remove_file(req.checkpoint_path);

    let new_header = read_vault_header_file(req.header_path)?;
    tracing::warn!(
        tenant_id = %req.tenant_id,
        "REENCRYPT_ALL complete: prior offline copies and BLIND_INDEX_LOOKUP_ONLY keys retain offline dictionary risk; trigger Runbook 5 (RGPD Arts. 12.3/33/34)"
    );

    Ok(ReencryptReport {
        new_header,
        new_key_version: checkpoint.new_key_version,
        columns_reencrypted,
        blind_indexes_reindexed,
        blobs_reencrypted,
        ephemeral_recreated,
        nukt_reencrypted,
        seal_epoch_id,
        offline_dictionary_warning_emitted: true,
        runbook5_trigger_required: true,
    })
}
