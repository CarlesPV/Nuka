//! Scoped repository adapters implementing the 4 remaining `nuka-ports` traits
//! (`VaultRepository`, `EphemeralRepository`, `VectorStore`, `AuditLogRepository`)
//! plus typed domain helper operations (tenant/owner creation, audit epoch seals,
//! atomic taint spillover, and Art. 17 erasure).

use std::sync::Arc;

use nuka_domain::{DomainError, ScopedUserCtx};
use nuka_infra_common::crypto::kdf::hmac_sha256;
use nuka_infra_common::crypto::signing::sign_domain_jcs_ed25519;
use nuka_infra_common::crypto::tags;
use nuka_ports::{AuditLogRepository, Clock, EphemeralRepository, VaultRepository, VectorStore};
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::StorageError;
use crate::nukt_store::erase_subject_in_tx;
use crate::pool::DualStoragePool;
use crate::pragmas::{format_rfc3339_from_millis, format_rfc3339_utc};
#[cfg(feature = "sqlite-vec")]
use crate::vector_fts::purge_vault_vec0_atomic;
use crate::vector_fts::{quantize_f32_to_i8_768, search_vault_vec};

const ZERO_MAC_64: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const AUDIT_RETENTION_MILLIS_12M: i64 = 365 * 86_400_000;

fn append_lp(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = bytes.len() as u32;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

/// `nuka-ports::VaultRepository` implementation backed by `DualStoragePool`.
pub struct SqlCipherVaultRepo {
    pool: Arc<DualStoragePool>,
}

impl SqlCipherVaultRepo {
    pub fn new(pool: Arc<DualStoragePool>) -> Self {
        Self { pool }
    }
}

impl VaultRepository for SqlCipherVaultRepo {
    fn get_encrypted_record(
        &self,
        ctx: &ScopedUserCtx,
        record_id: &str,
    ) -> Result<Option<Vec<u8>>, DomainError> {
        let tenant = ctx.tenant_id().as_str();
        let owner = ctx.owner_user_id().as_str();
        self.pool
            .read_vault_interactive(|conn| {
                let doc: Option<Vec<u8>> = conn
                    .query_row(
                        "SELECT filename_enc FROM documents
                         WHERE id = ?1 AND tenant_id = ?2 AND owner_user_id = ?3;",
                        params![record_id, tenant, owner],
                        |r| r.get(0),
                    )
                    .optional()?;
                if doc.is_some() {
                    return Ok(doc);
                }
                let msg: Option<Vec<u8>> = conn
                    .query_row(
                        "SELECT m.content_enc FROM messages m
                         JOIN conversations c ON c.tenant_id = m.tenant_id AND c.id = m.conversation_id
                         WHERE m.id = ?1 AND m.tenant_id = ?2 AND c.user_id = ?3;",
                        params![record_id, tenant, owner],
                        |r| r.get(0),
                    )
                    .optional()?;
                Ok(msg)
            })
            .map_err(Into::into)
    }
}

/// `nuka-ports::EphemeralRepository` implementation backed by `DualStoragePool`.
pub struct SqlCipherEphemeralRepo {
    pool: Arc<DualStoragePool>,
}

impl SqlCipherEphemeralRepo {
    pub fn new(pool: Arc<DualStoragePool>) -> Self {
        Self { pool }
    }
}

impl EphemeralRepository for SqlCipherEphemeralRepo {
    fn get_ephemeral_record(
        &self,
        ctx: &ScopedUserCtx,
        record_id: &str,
    ) -> Result<Option<Vec<u8>>, DomainError> {
        let tenant = ctx.tenant_id().as_str();
        let owner = ctx.owner_user_id().as_str();
        self.pool
            .with_ephemeral(|conn| {
                let doc: Option<Vec<u8>> = conn
                    .query_row(
                        "SELECT filename_enc FROM ephem_documents
                         WHERE id = ?1 AND tenant_id = ?2 AND owner_user_id = ?3;",
                        params![record_id, tenant, owner],
                        |r| r.get(0),
                    )
                    .optional()?;
                if doc.is_some() {
                    return Ok(doc);
                }
                let msg: Option<Vec<u8>> = conn
                    .query_row(
                        "SELECT m.content_enc FROM ephem_messages m
                         JOIN ephem_conversations c ON c.tenant_id = m.tenant_id AND c.id = m.conversation_id
                         WHERE m.id = ?1 AND m.tenant_id = ?2 AND c.user_id = ?3;",
                        params![record_id, tenant, owner],
                        |r| r.get(0),
                    )
                    .optional()?;
                Ok(msg)
            })
            .map_err(Into::into)
    }
}

/// `nuka-ports::VectorStore` implementation backed by `vec_rag_chunks` (`INT8[768]`, 3 `PARTITION KEY`s).
pub struct SqlCipherVectorStore {
    pool: Arc<DualStoragePool>,
    namespace: String,
}

impl SqlCipherVectorStore {
    pub fn new(pool: Arc<DualStoragePool>, namespace: impl Into<String>) -> Self {
        Self {
            pool,
            namespace: namespace.into(),
        }
    }
}

impl VectorStore for SqlCipherVectorStore {
    fn search(
        &self,
        ctx: &ScopedUserCtx,
        embedding: &[f32],
        top_k: usize,
    ) -> Result<Vec<String>, DomainError> {
        let quantized = quantize_f32_to_i8_768(embedding).map_err(DomainError::from)?;
        self.pool
            .read_vault_rag(|conn| {
                let hits = search_vault_vec(conn, ctx, &self.namespace, &quantized, top_k)?;
                Ok(hits.into_iter().map(|h| h.chunk_id).collect())
            })
            .map_err(Into::into)
    }
}

/// `nuka-ports::AuditLogRepository` implementation appending HMAC-chained entries to `security_audit_logs`.
pub struct SqlCipherAuditRepo {
    pool: Arc<DualStoragePool>,
    audit_hmac_key: Zeroizing<[u8; 32]>,
    clock: Arc<dyn Clock>,
}

impl SqlCipherAuditRepo {
    pub fn new(
        pool: Arc<DualStoragePool>,
        audit_hmac_key: [u8; 32],
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            pool,
            audit_hmac_key: Zeroizing::new(audit_hmac_key),
            clock,
        }
    }
}

impl AuditLogRepository for SqlCipherAuditRepo {
    fn append_event(&self, ctx: &ScopedUserCtx, event_json: &str) -> Result<u64, DomainError> {
        let tenant = ctx.tenant_id().as_str().to_owned();
        let event = event_json.to_owned();
        let event_type = "PORT_EVENT".to_owned();
        let hmac_key = *self.audit_hmac_key;
        let now_millis = self.clock.now_unix_millis();
        let now = format_rfc3339_utc(self.clock.as_ref()).map_err(DomainError::from)?;
        let retain_until =
            format_rfc3339_from_millis(now_millis.saturating_add(AUDIT_RETENTION_MILLIS_12M))
                .map_err(DomainError::from)?;

        self.pool
            .write_high_priority_sync(move |conn| {
                conn.execute_batch("BEGIN IMMEDIATE;")?;
                let res: Result<u64, StorageError> = (|| {
                    let (epoch_id, audit_key_epoch): (i64, i64) = conn.query_row(
                        "SELECT epoch_id, audit_key_epoch FROM audit_epoch_seals
                         WHERE tenant_id = ?1 ORDER BY epoch_id DESC LIMIT 1;",
                        params![tenant],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )?;
                    let prev_mac: String = conn
                        .query_row(
                            "SELECT entry_mac FROM security_audit_logs
                             WHERE tenant_id = ?1 ORDER BY id DESC LIMIT 1;",
                            params![tenant],
                            |r| r.get(0),
                        )
                        .optional()?
                        .unwrap_or_else(|| ZERO_MAC_64.to_owned());

                    let mut mac_input = Vec::new();
                    append_lp(&mut mac_input, tenant.as_bytes());
                    mac_input.extend_from_slice(&(epoch_id.max(0) as u64).to_be_bytes());
                    mac_input.extend_from_slice(&(audit_key_epoch.max(0) as u32).to_be_bytes());
                    append_lp(&mut mac_input, event_type.as_bytes());
                    append_lp(&mut mac_input, prev_mac.as_bytes());
                    append_lp(&mut mac_input, now.as_bytes());
                    append_lp(&mut mac_input, event.as_bytes());
                    let entry_mac = hex::encode(hmac_sha256(&hmac_key, &mac_input)?);

                    conn.execute(
                        "INSERT INTO security_audit_logs(
                            tenant_id, epoch_id, audit_key_epoch, event_type,
                            technical_metadata_json, prev_mac, entry_mac, timestamp, retain_until
                        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9);",
                        params![
                            tenant,
                            epoch_id,
                            audit_key_epoch,
                            event_type,
                            event,
                            prev_mac,
                            entry_mac,
                            now,
                            retain_until
                        ],
                    )?;
                    Ok(conn.last_insert_rowid().max(0) as u64)
                })();
                match res {
                    Ok(seq) => {
                        conn.execute_batch("COMMIT;")?;
                        Ok(seq)
                    }
                    Err(e) => {
                        let _ = conn.execute_batch("ROLLBACK;");
                        Err(e)
                    }
                }
            })
            .map_err(Into::into)
    }
}

/// Inserts a tenant, its initial wrapped `AEAD_DEK`, and its first `OWNER` user atomically.
#[allow(clippy::too_many_arguments)]
pub fn create_tenant_and_owner(
    conn: &Connection,
    tenant_id: &str,
    tenant_name_enc: &[u8],
    wrapped_dek_enc: &[u8],
    owner_user_id: &str,
    owner_username_hmac: &str,
    owner_name_enc: &[u8],
    created_at: &str,
) -> Result<(), StorageError> {
    let tx = conn.unchecked_transaction()?;
    tx.execute(
        "INSERT INTO tenants(id, display_name_enc, created_at) VALUES (?1, ?2, ?3);",
        params![tenant_id, tenant_name_enc, created_at],
    )?;
    tx.execute(
        "INSERT INTO tenant_keys(tenant_id, key_version, key_purpose, wrapped_dek_enc, kdf_params_json, created_at)
         VALUES (?1, 1, 'AEAD_DEK', ?2, '{\"alg\":\"hkdf-sha256\"}', ?3);",
        params![tenant_id, wrapped_dek_enc, created_at],
    )?;
    tx.execute(
        "INSERT INTO users(id, tenant_id, username_hmac, display_name_enc, role, active, created_at)
         VALUES (?1, ?2, ?3, ?4, 'OWNER', 1, ?5);",
        params![
            owner_user_id,
            tenant_id,
            owner_username_hmac,
            owner_name_enc,
            created_at
        ],
    )?;
    tx.commit()?;
    Ok(())
}

/// Inserts an append-only `audit_epoch_seals` row with monotonic per-tenant `epoch_id`.
/// Enforces integer sentinel `0` + `'0'*64` for `GENESIS`/`DR_RESTORE`/`KEY_ROTATION`.
#[allow(clippy::too_many_arguments)]
pub fn insert_audit_epoch_seal(
    conn: &Connection,
    tenant_id: &str,
    seal_reason: &str,
    last_purged_audit_id: i64,
    last_purged_entry_mac: &str,
    audit_key_epoch: u32,
    sealed_at: &str,
    audit_ed25519_seed: &[u8; 32],
) -> Result<i64, StorageError> {
    if seal_reason != "RETENTION_PURGE"
        && (last_purged_audit_id != 0 || last_purged_entry_mac != ZERO_MAC_64)
    {
        return Err(StorageError::InvalidArgument(
            "non-purge audit seal requires integer sentinel 0 and 64-zero MAC".to_owned(),
        ));
    }
    conn.execute_batch("BEGIN IMMEDIATE;")?;
    let res: Result<i64, StorageError> = (|| {
        let prev_row: Option<(i64, String, String, i64, String, i64, String)> = conn
            .query_row(
                "SELECT epoch_id, seal_reason, prev_seal_hash, last_purged_audit_id,
                        last_purged_entry_mac, audit_key_epoch, sealed_at
                 FROM audit_epoch_seals WHERE tenant_id = ?1 ORDER BY epoch_id DESC LIMIT 1;",
                params![tenant_id],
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
        let (epoch_id, prev_seal_hash) = match prev_row {
            Some((ep, reason, prev, lp_id, lp_mac, a_ep, ts)) => {
                let canon =
                    format!("{tenant_id}|{ep}|{reason}|{prev}|{lp_id}|{lp_mac}|{a_ep}|{ts}");
                (ep + 1, hex::encode(Sha256::digest(canon.as_bytes())))
            }
            None => (1, "GENESIS".to_owned()),
        };
        let doc = serde_json::json!({
            "tenant_id": tenant_id,
            "epoch_id": epoch_id,
            "seal_reason": seal_reason,
            "prev_seal_hash": prev_seal_hash,
            "last_purged_audit_id": last_purged_audit_id,
            "last_purged_entry_mac": last_purged_entry_mac,
            "audit_key_epoch": audit_key_epoch,
            "sealed_at": sealed_at,
        });
        let sig = sign_domain_jcs_ed25519(audit_ed25519_seed, tags::AUDIT_SEAL, &doc)?;
        conn.execute(
            "INSERT INTO audit_epoch_seals(
                tenant_id, epoch_id, seal_reason, prev_seal_hash,
                last_purged_audit_id, last_purged_entry_mac, audit_key_epoch,
                sealed_at, server_sig_ed25519
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9);",
            params![
                tenant_id,
                epoch_id,
                seal_reason,
                prev_seal_hash,
                last_purged_audit_id,
                last_purged_entry_mac,
                i64::from(audit_key_epoch),
                sealed_at,
                &sig[..]
            ],
        )?;
        Ok(epoch_id)
    })();
    match res {
        Ok(ep) => {
            conn.execute_batch("COMMIT;")?;
            Ok(ep)
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    }
}

/// Phase 1 of atomic fail-closed Taint Spillover: marks vault conversation tainted and inserts
/// a `system_marker` row with `spillover_state = 'PENDING'` inside `nuka_vault.db`.
/// Verifies caller ownership (`updated == 1`) before inserting the marker.
#[allow(clippy::too_many_arguments)]
pub fn begin_taint_spillover(
    vault_conn: &Connection,
    ctx: &ScopedUserCtx,
    conversation_id: &str,
    marker_message_id: &str,
    marker_content_enc: &[u8],
    key_version: u32,
    created_at: &str,
) -> Result<(), StorageError> {
    let tx = vault_conn.unchecked_transaction()?;
    let updated = tx.execute(
        "UPDATE conversations SET is_tainted = 1, updated_at = ?1
         WHERE tenant_id = ?2 AND user_id = ?3 AND id = ?4;",
        params![
            created_at,
            ctx.tenant_id().as_str(),
            ctx.owner_user_id().as_str(),
            conversation_id
        ],
    )?;
    if updated != 1 {
        return Err(StorageError::Domain(DomainError::Forbidden(format!(
            "conversation `{conversation_id}` not found or not owned by caller"
        ))));
    }
    tx.execute(
        "INSERT INTO messages(
            id, tenant_id, conversation_id, role, spillover_state,
            data_classification, is_tainted, key_version, content_enc, created_at
        ) VALUES (?1, ?2, ?3, 'system_marker', 'PENDING', 'PERSONAL', 1, ?4, ?5, ?6);",
        params![
            marker_message_id,
            ctx.tenant_id().as_str(),
            conversation_id,
            i64::from(key_version),
            marker_content_enc,
            created_at
        ],
    )?;
    tx.commit()?;
    Ok(())
}

/// Phase 2 of atomic fail-closed Taint Spillover: verifies `(tenant_id, user_id)` ownership on
/// `ephem_conversations` and `messages`, upserts the `TAINT_SPILLOVER` mirror into
/// `nuka_ephemeral.db`, and transitions the vault marker to `spillover_state = 'COMMITTED'`.
#[allow(clippy::too_many_arguments)]
pub fn complete_taint_spillover(
    vault_conn: &Connection,
    ephem_conn: &Connection,
    ctx: &ScopedUserCtx,
    conversation_id: &str,
    marker_message_id: &str,
    ephem_message_id: &str,
    ephem_content_enc: &[u8],
    key_version: u32,
    created_at: &str,
    expires_at: &str,
) -> Result<(), StorageError> {
    let tenant = ctx.tenant_id().as_str();
    let owner = ctx.owner_user_id().as_str();

    // Verify ownership if conversation already exists in ephemeral.
    let existing_owner: Option<(String, String)> = ephem_conn
        .query_row(
            "SELECT tenant_id, user_id FROM ephem_conversations WHERE id = ?1;",
            params![conversation_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    if let Some((et, eu)) = existing_owner
        && (et != tenant || eu != owner)
    {
        return Err(StorageError::Domain(DomainError::Forbidden(format!(
            "ephemeral conversation `{conversation_id}` owned by different tenant/user"
        ))));
    }

    // Verify ownership of the vault conversation and marker before writing ephemeral mirror.
    let vault_owner_ok: i64 = vault_conn.query_row(
        "SELECT COUNT(*) FROM conversations WHERE tenant_id = ?1 AND user_id = ?2 AND id = ?3;",
        params![tenant, owner, conversation_id],
        |r| r.get(0),
    )?;
    if vault_owner_ok != 1 {
        return Err(StorageError::Domain(DomainError::Forbidden(format!(
            "vault conversation `{conversation_id}` not found or not owned by caller"
        ))));
    }

    ephem_conn.execute(
        "INSERT INTO ephem_conversations(
            id, tenant_id, user_id, origin_type, key_version, expires_at, created_at, updated_at
        ) VALUES (?1, ?2, ?3, 'TAINT_SPILLOVER', ?4, ?5, ?6, ?6)
        ON CONFLICT(id) DO UPDATE SET updated_at = excluded.updated_at;",
        params![
            conversation_id,
            tenant,
            owner,
            i64::from(key_version),
            expires_at,
            created_at
        ],
    )?;
    ephem_conn.execute(
        "INSERT INTO ephem_messages(
            id, conversation_id, tenant_id, role, content_enc, key_version, expires_at, created_at
        ) VALUES (?1, ?2, ?3, 'user', ?4, ?5, ?6, ?7);",
        params![
            ephem_message_id,
            conversation_id,
            tenant,
            ephem_content_enc,
            i64::from(key_version),
            expires_at,
            created_at
        ],
    )?;
    let updated = vault_conn.execute(
        "UPDATE messages SET spillover_state = 'COMMITTED', is_tainted = 1
         WHERE tenant_id = ?1 AND conversation_id = ?2 AND id = ?3;",
        params![tenant, conversation_id, marker_message_id],
    )?;
    if updated != 1 {
        return Err(StorageError::Domain(DomainError::Forbidden(format!(
            "spillover marker `{marker_message_id}` not found in conversation `{conversation_id}`"
        ))));
    }
    Ok(())
}

/// Executes an Art. 17 RGPD erasure across all 7 `subject_links` tables, records a tombstone in
/// `rgpd_erasure_tombstones`, and runs forensic atomic `vec0` rebuild if documents were deleted.
pub fn erase_subject_art17(
    conn: &Connection,
    tenant_id: &str,
    subject_hmac: &str,
    blind_key_version: u32,
    erased_at: &str,
    retain_until: &str,
) -> Result<usize, StorageError> {
    let mut docs_deleted = false;
    let tx = conn.unchecked_transaction()?;
    let deleted = erase_subject_in_tx(
        &tx,
        tenant_id,
        subject_hmac,
        blind_key_version,
        erased_at,
        retain_until,
        &mut docs_deleted,
    )?;
    tx.commit()?;
    if docs_deleted {
        #[cfg(feature = "sqlite-vec")]
        let _ = purge_vault_vec0_atomic(conn)?;
    }
    Ok(deleted)
}
