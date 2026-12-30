//! Encrypted dual-DB persistence for F1B Step 2A L3 / INQUIRY approval queues:
//! `action_message_queue` (`nuka_vault.db`, prefix `act_vlt_*`) and
//! `ephem_action_message_queue` (`nuka_ephemeral.db`, prefix `act_eph_*`).
//!
//! Security & determinism invariants:
//! - `#![deny(unsafe_code)]`, zero wall-clock calls (`nuka_ports::Clock` only),
//!   zero SQL clock functions, zero `unwrap()`/`expect()`.
//! - Strict anti-cross-DB routing: `act_vlt_*` accepts only `PERSONAL|INTERNAL|CONFIDENTIAL`
//!   and lives strictly in `nuka_vault.db`; `act_eph_*` accepts only `TERCEROS` and lives
//!   strictly in `nuka_ephemeral.db`. Any mismatch fails closed.
//! - Every `*_enc` column is encrypted with AES-256-GCM using the tenant's `AEAD_DEK`
//!   (unwrapped via `derive_app_aead_kek`), canonical `nuka-aad-v1\0` `AadColumnContext`,
//!   and a fresh 12-byte CSPRNG nonce (`ring::rand::SystemRandom`).
//! - `challenge_nonce` (32 bytes CSPRNG) is verified in constant time
//!   (`subtle::ConstantTimeEq`) and rotated atomically on both `record_l3_inquiry_response`
//!   and `commit_l3_resolution` so replay attacks are impossible.
//! - Every mutation runs inside `BEGIN IMMEDIATE` with explicit rollback on error and appends
//!   a zero-PII chained audit event in `nuka_vault.db`.

use std::collections::BTreeMap;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use jiff::Timestamp;
use nuka_domain::autonomy::{
    L3ActionStatus, L3Decision, MAX_L3_LEASE_SECS, MIN_L3_LEASE_SECS, ReconciledOutcome,
};
use nuka_domain::jcs::{parse_json_no_float, sha256_jcs_no_float_hex};
use nuka_domain::{ActionId, ActionStorageScope, DataClassification, DomainError, ScopedUserCtx};
use nuka_infra_common::crypto::aead::{
    AadColumnContext, DekWrapContext, decrypt_column_aead, encrypt_column_aead, unwrap_dek,
};
use nuka_infra_common::crypto::kdf::derive_app_aead_kek;
use nuka_ports::Clock;
use ring::rand::{SecureRandom, SystemRandom};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::audit::append_typed_audit_event_in_conn;
use crate::chat_store::Page;
use crate::error::StorageError;
use crate::pool::DualStoragePool;
use crate::pragmas::format_rfc3339_from_millis;

const VAULT_TABLE: &str = "action_message_queue";
const EPHEM_TABLE: &str = "ephem_action_message_queue";
const VAULT_ID_PREFIX: &str = "act_vlt_";
const EPHEM_ID_PREFIX: &str = "act_eph_";
const MAX_PAGE_LIMIT: usize = 100;
const CHALLENGE_NONCE_LEN: usize = 32;
const ALLOWED_RISK_LEVELS: &[&str] = &["L0", "L1", "L2", "L3"];
const ALLOWED_L3_STATUSES: &[&str] = &[
    "WAITING_DATA",
    "PENDING_REVIEW",
    "EXECUTING_L3",
    "UNKNOWN_EXTERNAL_OUTCOME",
    "EXECUTED",
    "RECONCILED_NOT_EXECUTED",
    "REJECTED",
    "EXPIRED",
];

/// Input payload for enqueueing a new L3 or INQUIRY action across dual SQLCipher storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnqueueL3ActionInput {
    pub action_id: Option<String>,
    pub tenant_id: String,
    pub owner_user_id: String,
    pub conversation_id: Option<String>,
    pub data_classification: DataClassification,
    pub is_tainted: bool,
    pub source_module: String,
    pub risk_level: String,
    pub sender_or_target_hmac: String,
    pub blind_key_version: u32,
    pub sender_or_target_display: String,
    pub target_ascii_punycode: String,
    pub detected_language: String,
    pub tool_name: String,
    pub canonical_args_json: String,
    pub editable_fields_json: String,
    pub payload_input_json: String,
    pub proposed_action_json: Option<String>,
    pub ai_inquiry: Option<String>,
    pub ttl_secs: u64,
}

/// Input payload for committing a signed `INQUIRY` answer (`WAITING_DATA -> PENDING_REVIEW`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct L3InquiryCommitInput {
    pub action_id: String,
    pub expected_challenge_nonce: Vec<u8>,
    pub sanitized_response: String,
    pub inquiry_signature_es256: Vec<u8>,
    pub device_id: String,
}

/// Input payload for committing a signed L3 resolution (`APPROVE`, `APPROVE_EDITED`, `REJECT`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct L3ResolutionCommitInput {
    pub action_id: String,
    pub expected_challenge_nonce: Vec<u8>,
    pub decision: L3Decision,
    pub effective_canonical_args_sha256: String,
    pub approved_by_device_id: String,
    pub signed_resolution_jcs: String,
    pub approval_signature_es256: Vec<u8>,
    pub client_timestamp: String,
    pub lease_secs: u64,
}

/// Input payload for reconciling an `UNKNOWN_EXTERNAL_OUTCOME` action with hardware signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct L3ReconcileCommitInput {
    pub action_id: String,
    pub reconciled_outcome: ReconciledOutcome,
    pub reconciled_by_device_id: String,
    pub reconcile_signature_es256: Vec<u8>,
    pub evidence_note_0pii: Option<String>,
}

/// Decrypted L3 / INQUIRY action record returned by storage operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct L3ActionRecord {
    pub action_id: String,
    pub wake_id: String,
    pub tenant_id: String,
    pub owner_user_id: String,
    pub conversation_id: Option<String>,
    pub data_classification: DataClassification,
    pub is_tainted: bool,
    pub is_ephemeral: bool,
    pub source_module: String,
    pub risk_level: String,
    pub sender_or_target_hmac: String,
    pub blind_key_version: u32,
    pub sender_or_target_display: String,
    pub target_ascii_punycode: String,
    pub detected_language: String,
    pub tool_name: String,
    pub original_canonical_args_sha256: String,
    pub effective_canonical_args_sha256: Option<String>,
    pub canonical_args_json: String,
    pub editable_fields_json: String,
    pub payload_input_json: String,
    pub proposed_action_json: Option<String>,
    pub ai_inquiry: Option<String>,
    pub inquiry_response: Option<String>,
    pub inquiry_answered_at: Option<String>,
    pub challenge_nonce_b64: String,
    pub status: L3ActionStatus,
    pub decision: Option<L3Decision>,
    pub approved_by_device_id_snapshot: Option<String>,
    pub signed_resolution_jcs: Option<String>,
    pub client_timestamp: Option<String>,
    pub execution_lease_id: Option<String>,
    pub execution_started_at: Option<String>,
    pub external_idempotency_key: Option<String>,
    pub reconciled_by_device_id_snapshot: Option<String>,
    pub reconciled_at: Option<String>,
    pub reconciled_outcome: Option<ReconciledOutcome>,
    pub key_version: u32,
    pub created_at: String,
    pub expires_at: String,
}

#[derive(Clone, Copy)]
enum DbTier {
    Vault,
    Ephemeral,
}

impl DbTier {
    const fn table_name(self) -> &'static str {
        match self {
            Self::Vault => VAULT_TABLE,
            Self::Ephemeral => EPHEM_TABLE,
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Vault => "vault",
            Self::Ephemeral => "ephemeral",
        }
    }

    const fn is_ephemeral(self) -> bool {
        matches!(self, Self::Ephemeral)
    }
}

fn route_action_id(action_id: &str) -> Result<DbTier, StorageError> {
    if action_id.starts_with(VAULT_ID_PREFIX) && action_id.len() > VAULT_ID_PREFIX.len() {
        Ok(DbTier::Vault)
    } else if action_id.starts_with(EPHEM_ID_PREFIX) && action_id.len() > EPHEM_ID_PREFIX.len() {
        Ok(DbTier::Ephemeral)
    } else {
        Err(StorageError::InvalidArgument(
            "action_id must start with `act_vlt_` or `act_eph_`".to_owned(),
        ))
    }
}

fn random_bytes<const N: usize>() -> Result<[u8; N], StorageError> {
    let mut out = [0u8; N];
    SystemRandom::new()
        .fill(&mut out)
        .map_err(|_| StorageError::Pool("CSPRNG failure".to_owned()))?;
    Ok(out)
}

fn random_id(prefix: &str) -> Result<String, StorageError> {
    Ok(format!("{prefix}{}", hex::encode(random_bytes::<16>()?)))
}

fn run_in_immediate_tx<T>(
    conn: &Connection,
    f: impl FnOnce(&Connection) -> Result<T, StorageError>,
) -> Result<T, StorageError> {
    conn.execute_batch("BEGIN IMMEDIATE;")?;
    match f(conn) {
        Ok(val) => {
            conn.execute_batch("COMMIT;")?;
            Ok(val)
        }
        Err(err) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(err)
        }
    }
}

fn validate_non_empty(value: &str, field: &str) -> Result<(), StorageError> {
    if value.trim().is_empty() {
        return Err(StorageError::InvalidArgument(format!(
            "{field} must be non-empty"
        )));
    }
    Ok(())
}

fn validate_language_code(lang: &str) -> Result<(), StorageError> {
    let bytes = lang.as_bytes();
    let ok = lang == "und"
        || (bytes.len() == 2 && bytes[0].is_ascii_lowercase() && bytes[1].is_ascii_lowercase());
    if ok {
        Ok(())
    } else {
        Err(StorageError::InvalidArgument(format!(
            "invalid detected_language `{lang}`"
        )))
    }
}

fn validate_hex_sha256(value: &str, field: &str) -> Result<(), StorageError> {
    if value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err(StorageError::InvalidArgument(format!(
            "{field} must be 64 hexadecimal characters"
        )))
    }
}

fn parse_key_version(raw: i64) -> Result<u32, StorageError> {
    if raw < 1 {
        return Err(StorageError::Integrity(format!(
            "invalid key_version {raw}: must be >= 1"
        )));
    }
    u32::try_from(raw).map_err(|_| StorageError::Integrity(format!("key_version overflow: {raw}")))
}

fn parse_classification(raw: &str) -> Result<DataClassification, StorageError> {
    match raw {
        "PERSONAL" => Ok(DataClassification::Personal),
        "INTERNAL" => Ok(DataClassification::Internal),
        "CONFIDENTIAL" => Ok(DataClassification::Confidential),
        "TERCEROS" => Ok(DataClassification::Terceros),
        other => Err(StorageError::Integrity(format!(
            "unknown data_classification `{other}`"
        ))),
    }
}

fn vault_classification_sql(cls: DataClassification) -> Result<&'static str, StorageError> {
    match cls {
        DataClassification::Personal => Ok("PERSONAL"),
        DataClassification::Internal => Ok("INTERNAL"),
        DataClassification::Confidential => Ok("CONFIDENTIAL"),
        DataClassification::Terceros => Err(StorageError::InvalidArgument(
            "TERCEROS classification cannot be stored in nuka_vault.db".to_owned(),
        )),
    }
}

fn parse_status(raw: &str) -> Result<L3ActionStatus, StorageError> {
    match raw {
        "WAITING_DATA" => Ok(L3ActionStatus::WaitingData),
        "PENDING_REVIEW" => Ok(L3ActionStatus::PendingReview),
        "EXECUTING_L3" => Ok(L3ActionStatus::ExecutingL3),
        "UNKNOWN_EXTERNAL_OUTCOME" => Ok(L3ActionStatus::UnknownExternalOutcome),
        "EXECUTED" => Ok(L3ActionStatus::Executed),
        "RECONCILED_NOT_EXECUTED" => Ok(L3ActionStatus::ReconciledNotExecuted),
        "REJECTED" => Ok(L3ActionStatus::Rejected),
        "EXPIRED" => Ok(L3ActionStatus::Expired),
        other => Err(StorageError::Integrity(format!(
            "unsupported or unknown L3 status `{other}`"
        ))),
    }
}

fn parse_decision(raw: &str) -> Result<L3Decision, StorageError> {
    match raw {
        "APPROVE" => Ok(L3Decision::Approve),
        "APPROVE_EDITED" => Ok(L3Decision::ApproveEdited),
        "REJECT" => Ok(L3Decision::Reject),
        other => Err(StorageError::Integrity(format!(
            "unknown L3 decision `{other}`"
        ))),
    }
}

const fn decision_sql(decision: L3Decision) -> &'static str {
    match decision {
        L3Decision::Approve => "APPROVE",
        L3Decision::ApproveEdited => "APPROVE_EDITED",
        L3Decision::Reject => "REJECT",
    }
}

fn parse_reconciled_outcome(raw: &str) -> Result<ReconciledOutcome, StorageError> {
    match raw {
        "CONFIRMED_EXECUTED" => Ok(ReconciledOutcome::ConfirmedExecuted),
        "CONFIRMED_NOT_EXECUTED" => Ok(ReconciledOutcome::ConfirmedNotExecuted),
        other => Err(StorageError::Integrity(format!(
            "unknown reconciled_outcome `{other}`"
        ))),
    }
}

const fn reconciled_outcome_sql(outcome: ReconciledOutcome) -> &'static str {
    match outcome {
        ReconciledOutcome::ConfirmedExecuted => "CONFIRMED_EXECUTED",
        ReconciledOutcome::ConfirmedNotExecuted => "CONFIRMED_NOT_EXECUTED",
    }
}

fn load_active_aead_dek(
    conn: &Connection,
    tenant_id: &str,
    app_aead_kek: &[u8; 32],
) -> Result<(u32, Zeroizing<[u8; 32]>), StorageError> {
    let active_kv_raw: i64 = conn
        .query_row(
            "SELECT active_key_version FROM tenants WHERE id = ?1;",
            params![tenant_id],
            |r| r.get(0),
        )
        .optional()?
        .ok_or_else(|| {
            StorageError::Domain(DomainError::Forbidden(format!(
                "tenant `{tenant_id}` not found"
            )))
        })?;
    let active_kv = parse_key_version(active_kv_raw)?;
    let dek = load_aead_dek_by_version(conn, tenant_id, app_aead_kek, active_kv)?;
    Ok((active_kv, dek))
}

fn load_aead_dek_by_version(
    conn: &Connection,
    tenant_id: &str,
    app_aead_kek: &[u8; 32],
    key_version: u32,
) -> Result<Zeroizing<[u8; 32]>, StorageError> {
    let wrapped: Vec<u8> = conn
        .query_row(
            "SELECT wrapped_dek_enc FROM tenant_keys
             WHERE tenant_id = ?1 AND key_purpose = 'AEAD_DEK' AND key_version = ?2;",
            params![tenant_id, i64::from(key_version)],
            |r| r.get(0),
        )
        .optional()?
        .ok_or_else(|| {
            StorageError::Integrity(format!(
                "missing AEAD_DEK for tenant `{tenant_id}` key_version {key_version}"
            ))
        })?;
    let ctx = DekWrapContext {
        tenant_id: tenant_id.to_owned(),
        key_version,
        key_purpose: "AEAD_DEK".to_owned(),
    };
    Ok(Zeroizing::new(unwrap_dek(app_aead_kek, &ctx, &wrapped)?))
}

fn verify_active_user_device_in_conn(
    conn: &Connection,
    tenant_id: &str,
    owner_user_id: &str,
    device_id: &str,
) -> Result<(), StorageError> {
    let row: Option<(String, Option<String>)> = conn
        .query_row(
            "SELECT pairing_state, revoked_at FROM devices
             WHERE tenant_id = ?1 AND user_id = ?2 AND id = ?3;",
            params![tenant_id, owner_user_id, device_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    match row {
        Some((state, None)) if state == "ACTIVE" => Ok(()),
        _ => Err(StorageError::Domain(DomainError::Forbidden(
            "device is not ACTIVE or does not belong to user".to_owned(),
        ))),
    }
}

fn encrypt_col(
    dek: &[u8; 32],
    tenant_id: &str,
    table: &str,
    row_id: &str,
    column: &str,
    key_version: u32,
    plaintext: &[u8],
) -> Result<Vec<u8>, StorageError> {
    let nonce = random_bytes::<12>()?;
    let aad = AadColumnContext {
        tenant_id: tenant_id.to_owned(),
        table: table.to_owned(),
        row_id: row_id.to_owned(),
        column: column.to_owned(),
        key_version,
    };
    Ok(encrypt_column_aead(dek, &nonce, &aad, plaintext)?)
}

fn decrypt_col_utf8(
    dek: &[u8; 32],
    tenant_id: &str,
    table: &str,
    row_id: &str,
    column: &str,
    key_version: u32,
    ciphertext: &[u8],
) -> Result<String, StorageError> {
    let aad = AadColumnContext {
        tenant_id: tenant_id.to_owned(),
        table: table.to_owned(),
        row_id: row_id.to_owned(),
        column: column.to_owned(),
        key_version,
    };
    let pt = Zeroizing::new(decrypt_column_aead(dek, &aad, ciphertext)?);
    let text = std::str::from_utf8(&pt)
        .map_err(|_| StorageError::Integrity(format!("non-UTF-8 plaintext in {table}.{column}")))?;
    Ok(text.to_owned())
}

fn split_cursor(cursor: Option<&str>) -> Result<Option<(String, String)>, StorageError> {
    let Some(raw) = cursor else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let Some((ts, id)) = trimmed.split_once('|') else {
        return Err(StorageError::InvalidArgument(
            "invalid pagination cursor format".to_owned(),
        ));
    };
    if ts.is_empty() || id.is_empty() {
        return Err(StorageError::InvalidArgument(
            "pagination cursor components must be non-empty".to_owned(),
        ));
    }
    Ok(Some((ts.to_owned(), id.to_owned())))
}

struct RawL3Row {
    id: String,
    wake_id: String,
    tenant_id: String,
    owner_user_id: String,
    conversation_id: Option<String>,
    data_classification: String,
    is_tainted: bool,
    source_module: String,
    risk_level: String,
    sender_or_target_hmac: String,
    blind_key_version: i64,
    sender_or_target_enc: Vec<u8>,
    target_ascii_punycode: String,
    detected_language: String,
    tool_name: String,
    original_canonical_args_sha256: String,
    effective_canonical_args_sha256: Option<String>,
    canonical_args_enc: Vec<u8>,
    editable_fields_json: String,
    payload_input_enc: Vec<u8>,
    proposed_action_enc: Option<Vec<u8>>,
    ai_inquiry_enc: Option<Vec<u8>>,
    inquiry_response_enc: Option<Vec<u8>>,
    inquiry_answered_at: Option<String>,
    challenge_nonce: Vec<u8>,
    status: String,
    decision: Option<String>,
    approved_by_device_id_snapshot: Option<String>,
    signed_resolution_jcs_enc: Option<Vec<u8>>,
    client_timestamp: Option<String>,
    execution_lease_id: Option<String>,
    execution_started_at: Option<String>,
    external_idempotency_key: Option<String>,
    reconciled_by_device_id_snapshot: Option<String>,
    reconciled_at: Option<String>,
    reconciled_outcome: Option<String>,
    key_version: i64,
    created_at: String,
    expires_at: String,
}

fn map_raw_l3_row(r: &rusqlite::Row<'_>, tier: DbTier) -> rusqlite::Result<RawL3Row> {
    let blind_raw: i64 = r.get(9)?;
    let kv_raw: i64 = r.get(35)?;
    let is_tainted_raw: i64 = r.get(38)?;
    Ok(RawL3Row {
        id: r.get(0)?,
        wake_id: r.get(1)?,
        tenant_id: r.get(2)?,
        owner_user_id: r.get(3)?,
        conversation_id: r.get(4)?,
        data_classification: r.get(5)?,
        source_module: r.get(6)?,
        risk_level: r.get(7)?,
        sender_or_target_hmac: r.get(8)?,
        blind_key_version: blind_raw,
        sender_or_target_enc: r.get(10)?,
        target_ascii_punycode: r.get(11)?,
        detected_language: r.get(12)?,
        tool_name: r.get(13)?,
        original_canonical_args_sha256: r.get(14)?,
        effective_canonical_args_sha256: r.get(15)?,
        canonical_args_enc: r.get(16)?,
        editable_fields_json: r.get(17)?,
        payload_input_enc: r.get(18)?,
        proposed_action_enc: r.get(19)?,
        ai_inquiry_enc: r.get(20)?,
        inquiry_response_enc: r.get(21)?,
        inquiry_answered_at: r.get(22)?,
        challenge_nonce: r.get(23)?,
        status: r.get(24)?,
        decision: r.get(25)?,
        approved_by_device_id_snapshot: r.get(26)?,
        signed_resolution_jcs_enc: r.get(27)?,
        client_timestamp: r.get(28)?,
        execution_lease_id: r.get(29)?,
        execution_started_at: r.get(30)?,
        external_idempotency_key: r.get(31)?,
        reconciled_by_device_id_snapshot: r.get(32)?,
        reconciled_at: r.get(33)?,
        reconciled_outcome: r.get(34)?,
        key_version: kv_raw,
        created_at: r.get(36)?,
        expires_at: r.get(37)?,
        is_tainted: tier.is_ephemeral() || is_tainted_raw != 0,
    })
}

fn select_columns_sql(tier: DbTier) -> &'static str {
    match tier {
        DbTier::Vault => {
            "id, wake_id, tenant_id, owner_user_id, conversation_id, data_classification,
             source_module, risk_level, sender_or_target_hmac, blind_key_version,
             sender_or_target_enc, target_ascii_punycode, detected_language, tool_name,
             original_canonical_args_sha256, effective_canonical_args_sha256, canonical_args_enc,
             editable_fields_json, payload_input_enc, proposed_action_enc, ai_inquiry_enc,
             inquiry_response_enc, inquiry_answered_at, challenge_nonce, status, decision,
             approved_by_device_id_snapshot, signed_resolution_jcs_enc, client_timestamp,
             execution_lease_id, execution_started_at, external_idempotency_key,
             reconciled_by_device_id_snapshot, reconciled_at, reconciled_outcome,
             key_version, created_at, expires_at, is_tainted"
        }
        DbTier::Ephemeral => {
            "id, wake_id, tenant_id, owner_user_id, conversation_id, data_classification,
             source_module, risk_level, sender_or_target_hmac, blind_key_version,
             sender_or_target_enc, target_ascii_punycode, detected_language, tool_name,
             original_canonical_args_sha256, effective_canonical_args_sha256, canonical_args_enc,
             editable_fields_json, payload_input_enc, proposed_action_enc, ai_inquiry_enc,
             inquiry_response_enc, inquiry_answered_at, challenge_nonce, status, decision,
             approved_by_device_id_snapshot, signed_resolution_jcs_enc, client_timestamp,
             execution_lease_id, execution_started_at, external_idempotency_key,
             reconciled_by_device_id_snapshot, reconciled_at, reconciled_outcome,
             key_version, created_at, expires_at, 1"
        }
    }
}

fn fetch_raw_row_scoped(
    conn: &Connection,
    tier: DbTier,
    tenant_id: &str,
    owner_user_id: &str,
    action_id: &str,
) -> Result<Option<RawL3Row>, StorageError> {
    let sql = format!(
        "SELECT {} FROM {} WHERE tenant_id = ?1 AND owner_user_id = ?2 AND id = ?3;",
        select_columns_sql(tier),
        tier.table_name()
    );
    Ok(conn
        .query_row(&sql, params![tenant_id, owner_user_id, action_id], |r| {
            map_raw_l3_row(r, tier)
        })
        .optional()?)
}

fn decrypt_raw_row(
    raw: RawL3Row,
    tier: DbTier,
    dek: &[u8; 32],
) -> Result<L3ActionRecord, StorageError> {
    let table = tier.table_name();
    let tnt = &raw.tenant_id;
    let id = &raw.id;
    let kv = parse_key_version(raw.key_version)?;
    let blind_kv = parse_key_version(raw.blind_key_version)?;

    let sender_or_target_display = decrypt_col_utf8(
        dek,
        tnt,
        table,
        id,
        "sender_or_target_enc",
        kv,
        &raw.sender_or_target_enc,
    )?;
    let canonical_args_json = decrypt_col_utf8(
        dek,
        tnt,
        table,
        id,
        "canonical_args_enc",
        kv,
        &raw.canonical_args_enc,
    )?;
    let payload_input_json = decrypt_col_utf8(
        dek,
        tnt,
        table,
        id,
        "payload_input_enc",
        kv,
        &raw.payload_input_enc,
    )?;
    let proposed_action_json = match raw.proposed_action_enc.as_deref() {
        Some(ct) => Some(decrypt_col_utf8(
            dek,
            tnt,
            table,
            id,
            "proposed_action_enc",
            kv,
            ct,
        )?),
        None => None,
    };
    let ai_inquiry = match raw.ai_inquiry_enc.as_deref() {
        Some(ct) => Some(decrypt_col_utf8(
            dek,
            tnt,
            table,
            id,
            "ai_inquiry_enc",
            kv,
            ct,
        )?),
        None => None,
    };
    let inquiry_response = match raw.inquiry_response_enc.as_deref() {
        Some(ct) => Some(decrypt_col_utf8(
            dek,
            tnt,
            table,
            id,
            "inquiry_response_enc",
            kv,
            ct,
        )?),
        None => None,
    };
    let signed_resolution_jcs = match raw.signed_resolution_jcs_enc.as_deref() {
        Some(ct) => Some(decrypt_col_utf8(
            dek,
            tnt,
            table,
            id,
            "signed_resolution_jcs_enc",
            kv,
            ct,
        )?),
        None => None,
    };

    let data_classification = parse_classification(&raw.data_classification)?;
    let status = parse_status(&raw.status)?;
    let decision = match raw.decision.as_deref() {
        Some(d) => Some(parse_decision(d)?),
        None => None,
    };
    let reconciled_outcome = match raw.reconciled_outcome.as_deref() {
        Some(o) => Some(parse_reconciled_outcome(o)?),
        None => None,
    };

    Ok(L3ActionRecord {
        action_id: raw.id,
        wake_id: raw.wake_id,
        tenant_id: raw.tenant_id,
        owner_user_id: raw.owner_user_id,
        conversation_id: raw.conversation_id,
        data_classification,
        is_tainted: raw.is_tainted,
        is_ephemeral: tier.is_ephemeral(),
        source_module: raw.source_module,
        risk_level: raw.risk_level,
        sender_or_target_hmac: raw.sender_or_target_hmac,
        blind_key_version: blind_kv,
        sender_or_target_display,
        target_ascii_punycode: raw.target_ascii_punycode,
        detected_language: raw.detected_language,
        tool_name: raw.tool_name,
        original_canonical_args_sha256: raw.original_canonical_args_sha256,
        effective_canonical_args_sha256: raw.effective_canonical_args_sha256,
        canonical_args_json,
        editable_fields_json: raw.editable_fields_json,
        payload_input_json,
        proposed_action_json,
        ai_inquiry,
        inquiry_response,
        inquiry_answered_at: raw.inquiry_answered_at,
        challenge_nonce_b64: STANDARD.encode(&raw.challenge_nonce),
        status,
        decision,
        approved_by_device_id_snapshot: raw.approved_by_device_id_snapshot,
        signed_resolution_jcs,
        client_timestamp: raw.client_timestamp,
        execution_lease_id: raw.execution_lease_id,
        execution_started_at: raw.execution_started_at,
        external_idempotency_key: raw.external_idempotency_key,
        reconciled_by_device_id_snapshot: raw.reconciled_by_device_id_snapshot,
        reconciled_at: raw.reconciled_at,
        reconciled_outcome,
        key_version: kv,
        created_at: raw.created_at,
        expires_at: raw.expires_at,
    })
}

fn verify_challenge_nonce_ct(stored: &[u8], expected: &[u8]) -> Result<(), StorageError> {
    if stored.len() != CHALLENGE_NONCE_LEN || expected.len() != CHALLENGE_NONCE_LEN {
        return Err(StorageError::Domain(DomainError::Forbidden(
            "invalid challenge_nonce length".to_owned(),
        )));
    }
    if !bool::from(stored.ct_eq(expected)) {
        return Err(StorageError::Domain(DomainError::Forbidden(
            "challenge_nonce mismatch or replay detected".to_owned(),
        )));
    }
    Ok(())
}

fn load_dek_for_row(
    pool: &DualStoragePool,
    tenant_id: &str,
    app_aead_kek: &[u8; 32],
    key_version: u32,
) -> Result<Zeroizing<[u8; 32]>, StorageError> {
    let tnt = tenant_id.to_owned();
    let kek = Zeroizing::new(*app_aead_kek);
    pool.read_vault_interactive(move |conn| load_aead_dek_by_version(conn, &tnt, &kek, key_version))
}

fn append_l3_audit_vault(
    pool: &DualStoragePool,
    seed_512: &[u8; 64],
    tenant_id: &str,
    event_type: &str,
    meta_json: String,
    clock_ms: i64,
) -> Result<(), StorageError> {
    let tnt = tenant_id.to_owned();
    let evt = event_type.to_owned();
    let seed_copy = Zeroizing::new(*seed_512);
    pool.write_high_priority_sync(move |conn| {
        let fixed_clock = nuka_ports::FakeClock::new(clock_ms);
        run_in_immediate_tx(conn, |c| {
            append_typed_audit_event_in_conn(
                c,
                &tnt,
                &evt,
                Some("L3"),
                &meta_json,
                &seed_copy,
                &fixed_clock,
            )?;
            Ok(())
        })
    })
}

/// Enqueues a new encrypted L3 or `WAITING_DATA` INQUIRY action strictly routed to
/// `nuka_vault.db` (`act_vlt_*`, `PERSONAL|INTERNAL|CONFIDENTIAL`) or
/// `nuka_ephemeral.db` (`act_eph_*`, `TERCEROS`).
pub fn enqueue_l3_action(
    pool: &DualStoragePool,
    seed_512: &[u8; 64],
    input: &EnqueueL3ActionInput,
    clock: &dyn Clock,
) -> Result<L3ActionRecord, StorageError> {
    validate_non_empty(&input.tenant_id, "tenant_id")?;
    validate_non_empty(&input.owner_user_id, "owner_user_id")?;
    validate_non_empty(&input.source_module, "source_module")?;
    validate_non_empty(&input.sender_or_target_hmac, "sender_or_target_hmac")?;
    validate_non_empty(&input.sender_or_target_display, "sender_or_target_display")?;
    validate_non_empty(&input.target_ascii_punycode, "target_ascii_punycode")?;
    validate_non_empty(&input.tool_name, "tool_name")?;
    validate_language_code(&input.detected_language)?;

    if !ALLOWED_RISK_LEVELS.contains(&input.risk_level.as_str()) {
        return Err(StorageError::InvalidArgument(format!(
            "unsupported risk_level `{}`",
            input.risk_level
        )));
    }
    if input.blind_key_version < 1 {
        return Err(StorageError::InvalidArgument(
            "blind_key_version must be >= 1".to_owned(),
        ));
    }
    if input.ttl_secs == 0 {
        return Err(StorageError::InvalidArgument(
            "ttl_secs must be > 0".to_owned(),
        ));
    }
    let ttl_ms = i64::try_from(input.ttl_secs)
        .ok()
        .and_then(|s| s.checked_mul(1_000))
        .ok_or_else(|| StorageError::InvalidArgument("ttl_secs overflow".to_owned()))?;

    let (tier, action_id, is_tainted) = match input.data_classification {
        DataClassification::Terceros => {
            if input.tool_name == "llm.escalate_cloud_byo" {
                return Err(StorageError::Domain(DomainError::PolicyViolation(
                    "llm.escalate_cloud_byo is forbidden for TERCEROS".to_owned(),
                )));
            }
            let id = match input.action_id.as_deref() {
                Some(raw) => {
                    let parsed = ActionId::new(raw)?;
                    parsed.ensure_scope(ActionStorageScope::Ephemeral)?;
                    parsed.as_str().to_owned()
                }
                None => random_id(EPHEM_ID_PREFIX)?,
            };
            (DbTier::Ephemeral, id, true)
        }
        DataClassification::Personal
        | DataClassification::Internal
        | DataClassification::Confidential => {
            let id = match input.action_id.as_deref() {
                Some(raw) => {
                    let parsed = ActionId::new(raw)?;
                    parsed.ensure_scope(ActionStorageScope::Vault)?;
                    parsed.as_str().to_owned()
                }
                None => random_id(VAULT_ID_PREFIX)?,
            };
            let tainted =
                input.is_tainted || input.data_classification == DataClassification::Confidential;
            if input.tool_name == "llm.escalate_cloud_byo"
                && (tainted
                    || input.risk_level != "L3"
                    || input.data_classification == DataClassification::Confidential
                    || !matches!(input.detected_language.as_str(), "es" | "en"))
            {
                return Err(StorageError::Domain(DomainError::PolicyViolation(
                    "llm.escalate_cloud_byo violates policy guards".to_owned(),
                )));
            }
            (DbTier::Vault, id, tainted)
        }
    };

    // Validate JSON payloads strictly (0-float, safe I-JSON integers, no duplicate keys)
    // and compute canonical RFC 8785 SHA-256.
    let canonical_val = parse_json_no_float(&input.canonical_args_json)?;
    let original_sha256 = sha256_jcs_no_float_hex(&canonical_val)?;
    let editable_val: Value = parse_json_no_float(&input.editable_fields_json)?;
    if !editable_val.is_object() {
        return Err(StorageError::InvalidArgument(
            "editable_fields_json must be a JSON object".to_owned(),
        ));
    }
    let _: Value = parse_json_no_float(&input.payload_input_json)?;
    if let Some(ref prop) = input.proposed_action_json {
        let _: Value = parse_json_no_float(prop)?;
    }

    let ai_inquiry_clean = input
        .ai_inquiry
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let (status, status_sql) = if ai_inquiry_clean.is_some() {
        (L3ActionStatus::WaitingData, "WAITING_DATA")
    } else {
        (L3ActionStatus::PendingReview, "PENDING_REVIEW")
    };

    let wake_id = random_id("wk_")?;
    let challenge_nonce = random_bytes::<CHALLENGE_NONCE_LEN>()?;
    let now_ms = clock.now_unix_millis();
    let created_at = format_rfc3339_from_millis(now_ms)?;
    let expires_ms = now_ms
        .checked_add(ttl_ms)
        .ok_or_else(|| StorageError::InvalidArgument("expires_at overflow".to_owned()))?;
    let expires_at = format_rfc3339_from_millis(expires_ms)?;

    let app_aead_kek = Zeroizing::new(derive_app_aead_kek(seed_512, &input.tenant_id)?);
    let table = tier.table_name();

    let (active_kv, dek) = {
        let tnt = input.tenant_id.clone();
        let kek = Zeroizing::new(*app_aead_kek);
        pool.read_vault_interactive(move |conn| load_active_aead_dek(conn, &tnt, &kek))?
    };

    let sender_enc = encrypt_col(
        &dek,
        &input.tenant_id,
        table,
        &action_id,
        "sender_or_target_enc",
        active_kv,
        input.sender_or_target_display.as_bytes(),
    )?;
    let args_enc = encrypt_col(
        &dek,
        &input.tenant_id,
        table,
        &action_id,
        "canonical_args_enc",
        active_kv,
        input.canonical_args_json.as_bytes(),
    )?;
    let payload_enc = encrypt_col(
        &dek,
        &input.tenant_id,
        table,
        &action_id,
        "payload_input_enc",
        active_kv,
        input.payload_input_json.as_bytes(),
    )?;
    let proposed_enc = match input.proposed_action_json.as_deref() {
        Some(p) => Some(encrypt_col(
            &dek,
            &input.tenant_id,
            table,
            &action_id,
            "proposed_action_enc",
            active_kv,
            p.as_bytes(),
        )?),
        None => None,
    };
    let ai_inquiry_enc = match ai_inquiry_clean.as_deref() {
        Some(q) => Some(encrypt_col(
            &dek,
            &input.tenant_id,
            table,
            &action_id,
            "ai_inquiry_enc",
            active_kv,
            q.as_bytes(),
        )?),
        None => None,
    };

    let audit_meta = json!({
        "action_id": action_id,
        "db_tier": tier.label(),
        "risk_level": input.risk_level,
        "tool_name": input.tool_name,
        "status": status_sql,
        "is_tainted": is_tainted,
    })
    .to_string();

    match tier {
        DbTier::Vault => {
            let cls_sql = vault_classification_sql(input.data_classification)?;
            let inp = input.clone();
            let id_c = action_id.clone();
            let wake_c = wake_id.clone();
            let sha_c = original_sha256.clone();
            let created_c = created_at.clone();
            let expires_c = expires_at.clone();
            let seed_copy = Zeroizing::new(*seed_512);
            pool.write_high_priority_sync(move |conn| {
                let fixed_clock = nuka_ports::FakeClock::new(now_ms);
                run_in_immediate_tx(conn, |c| {
                    c.execute(
                        "INSERT INTO action_message_queue(
                            id, wake_id, tenant_id, owner_user_id, conversation_id,
                            data_classification, is_tainted, source_module, risk_level,
                            sender_or_target_hmac, blind_key_version, sender_or_target_enc,
                            target_ascii_punycode, detected_language, tool_name,
                            original_canonical_args_sha256, canonical_args_enc,
                            editable_fields_json, payload_input_enc, proposed_action_enc,
                            ai_inquiry_enc, challenge_nonce, status, decision,
                            key_version, created_at, expires_at
                        ) VALUES (
                            ?1, ?2, ?3, ?4, ?5,
                            ?6, ?7, ?8, ?9,
                            ?10, ?11, ?12,
                            ?13, ?14, ?15,
                            ?16, ?17,
                            ?18, ?19, ?20,
                            ?21, ?22, ?23, NULL,
                            ?24, ?25, ?26
                        );",
                        params![
                            id_c,
                            wake_c,
                            inp.tenant_id,
                            inp.owner_user_id,
                            inp.conversation_id,
                            cls_sql,
                            i64::from(is_tainted),
                            inp.source_module,
                            inp.risk_level,
                            inp.sender_or_target_hmac,
                            i64::from(inp.blind_key_version),
                            sender_enc,
                            inp.target_ascii_punycode,
                            inp.detected_language,
                            inp.tool_name,
                            sha_c,
                            args_enc,
                            inp.editable_fields_json,
                            payload_enc,
                            proposed_enc,
                            ai_inquiry_enc,
                            challenge_nonce.as_slice(),
                            status_sql,
                            i64::from(active_kv),
                            created_c,
                            expires_c,
                        ],
                    )?;
                    append_typed_audit_event_in_conn(
                        c,
                        &inp.tenant_id,
                        "L3_ACTION_ENQUEUED",
                        Some("L3"),
                        &audit_meta,
                        &seed_copy,
                        &fixed_clock,
                    )?;
                    Ok(())
                })
            })?;
        }
        DbTier::Ephemeral => {
            pool.with_ephemeral(|conn| {
                run_in_immediate_tx(conn, |c| {
                    c.execute(
                        "INSERT INTO ephem_action_message_queue(
                            id, wake_id, tenant_id, owner_user_id, conversation_id,
                            data_classification, source_module, risk_level,
                            sender_or_target_hmac, blind_key_version, sender_or_target_enc,
                            target_ascii_punycode, detected_language, tool_name,
                            original_canonical_args_sha256, canonical_args_enc,
                            editable_fields_json, payload_input_enc, proposed_action_enc,
                            ai_inquiry_enc, challenge_nonce, status, decision,
                            key_version, created_at, expires_at
                        ) VALUES (
                            ?1, ?2, ?3, ?4, ?5,
                            'TERCEROS', ?6, ?7,
                            ?8, ?9, ?10,
                            ?11, ?12, ?13,
                            ?14, ?15,
                            ?16, ?17, ?18,
                            ?19, ?20, ?21, NULL,
                            ?22, ?23, ?24
                        );",
                        params![
                            action_id,
                            wake_id,
                            input.tenant_id,
                            input.owner_user_id,
                            input.conversation_id,
                            input.source_module,
                            input.risk_level,
                            input.sender_or_target_hmac,
                            i64::from(input.blind_key_version),
                            sender_enc,
                            input.target_ascii_punycode,
                            input.detected_language,
                            input.tool_name,
                            original_sha256,
                            args_enc,
                            input.editable_fields_json,
                            payload_enc,
                            proposed_enc,
                            ai_inquiry_enc,
                            challenge_nonce.as_slice(),
                            status_sql,
                            i64::from(active_kv),
                            created_at,
                            expires_at,
                        ],
                    )?;
                    Ok(())
                })
            })?;
            append_l3_audit_vault(
                pool,
                seed_512,
                &input.tenant_id,
                "L3_ACTION_ENQUEUED",
                audit_meta,
                now_ms,
            )?;
        }
    }

    Ok(L3ActionRecord {
        action_id,
        wake_id,
        tenant_id: input.tenant_id.clone(),
        owner_user_id: input.owner_user_id.clone(),
        conversation_id: input.conversation_id.clone(),
        data_classification: input.data_classification,
        is_tainted,
        is_ephemeral: tier.is_ephemeral(),
        source_module: input.source_module.clone(),
        risk_level: input.risk_level.clone(),
        sender_or_target_hmac: input.sender_or_target_hmac.clone(),
        blind_key_version: input.blind_key_version,
        sender_or_target_display: input.sender_or_target_display.clone(),
        target_ascii_punycode: input.target_ascii_punycode.clone(),
        detected_language: input.detected_language.clone(),
        tool_name: input.tool_name.clone(),
        original_canonical_args_sha256: original_sha256,
        effective_canonical_args_sha256: None,
        canonical_args_json: input.canonical_args_json.clone(),
        editable_fields_json: input.editable_fields_json.clone(),
        payload_input_json: input.payload_input_json.clone(),
        proposed_action_json: input.proposed_action_json.clone(),
        ai_inquiry: ai_inquiry_clean,
        inquiry_response: None,
        inquiry_answered_at: None,
        challenge_nonce_b64: STANDARD.encode(challenge_nonce),
        status,
        decision: None,
        approved_by_device_id_snapshot: None,
        signed_resolution_jcs: None,
        client_timestamp: None,
        execution_lease_id: None,
        execution_started_at: None,
        external_idempotency_key: None,
        reconciled_by_device_id_snapshot: None,
        reconciled_at: None,
        reconciled_outcome: None,
        key_version: active_kv,
        created_at,
        expires_at,
    })
}

/// Fetches a single L3 action strictly scoped to `ctx` (`0 IDOR`).
pub fn get_l3_action_scoped(
    pool: &DualStoragePool,
    seed_512: &[u8; 64],
    ctx: &ScopedUserCtx,
    action_id: &str,
) -> Result<Option<L3ActionRecord>, StorageError> {
    let tier = route_action_id(action_id)?;
    let tenant = ctx.tenant_id().as_str().to_owned();
    let owner = ctx.owner_user_id().as_str().to_owned();
    let id = action_id.to_owned();
    let app_aead_kek = Zeroizing::new(derive_app_aead_kek(seed_512, &tenant)?);

    let raw_opt = match tier {
        DbTier::Vault => pool.read_vault_interactive(move |conn| {
            fetch_raw_row_scoped(conn, tier, &tenant, &owner, &id)
        })?,
        DbTier::Ephemeral => {
            pool.read_ephemeral(move |conn| fetch_raw_row_scoped(conn, tier, &tenant, &owner, &id))?
        }
    };
    let Some(raw) = raw_opt else {
        return Ok(None);
    };
    let kv = parse_key_version(raw.key_version)?;
    let dek = load_dek_for_row(pool, ctx.tenant_id().as_str(), &app_aead_kek, kv)?;
    Ok(Some(decrypt_raw_row(raw, tier, &dek)?))
}

/// Lists L3 actions across both vault and ephemeral queues strictly scoped to `ctx`,
/// pushing optional `status_filter`, cursor (`created_at|action_id`), ordering, and `LIMIT`
/// directly into SQLite before merge-sorting the two bounded `(limit + 1)` slices.
pub fn list_l3_actions_paginated(
    pool: &DualStoragePool,
    seed_512: &[u8; 64],
    ctx: &ScopedUserCtx,
    status_filter: Option<&str>,
    cursor: Option<&str>,
    limit: usize,
) -> Result<Page<L3ActionRecord>, StorageError> {
    let clamped = limit.clamp(1, MAX_PAGE_LIMIT);
    let fetch_limit = (clamped + 1) as i64;
    let status_owned = match status_filter {
        Some(s) => {
            if !ALLOWED_L3_STATUSES.contains(&s) {
                return Err(StorageError::InvalidArgument(format!(
                    "unsupported L3 status filter `{s}`"
                )));
            }
            Some(s.to_owned())
        }
        None => None,
    };
    let cursor_pair = split_cursor(cursor)?;
    let tenant = ctx.tenant_id().as_str().to_owned();
    let owner = ctx.owner_user_id().as_str().to_owned();
    let app_aead_kek = Zeroizing::new(derive_app_aead_kek(seed_512, &tenant)?);

    let load_tier =
        |conn: &Connection, tier: DbTier| -> Result<Vec<(DbTier, RawL3Row)>, StorageError> {
            let cols = select_columns_sql(tier);
            let table = tier.table_name();
            let rows = match (status_owned.as_deref(), cursor_pair.as_ref()) {
                (None, None) => {
                    let sql = format!(
                        "SELECT {cols} FROM {table}
                         WHERE tenant_id = ?1 AND owner_user_id = ?2
                         ORDER BY created_at DESC, id DESC
                         LIMIT ?3;"
                    );
                    let mut stmt = conn.prepare(&sql)?;
                    stmt.query_map(params![tenant, owner, fetch_limit], |r| {
                        map_raw_l3_row(r, tier)
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?
                }
                (Some(st), None) => {
                    let sql = format!(
                        "SELECT {cols} FROM {table}
                         WHERE tenant_id = ?1 AND owner_user_id = ?2 AND status = ?3
                         ORDER BY created_at DESC, id DESC
                         LIMIT ?4;"
                    );
                    let mut stmt = conn.prepare(&sql)?;
                    stmt.query_map(params![tenant, owner, st, fetch_limit], |r| {
                        map_raw_l3_row(r, tier)
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?
                }
                (None, Some((cur_ts, cur_id))) => {
                    let sql = format!(
                        "SELECT {cols} FROM {table}
                         WHERE tenant_id = ?1 AND owner_user_id = ?2
                           AND (created_at < ?3 OR (created_at = ?3 AND id < ?4))
                         ORDER BY created_at DESC, id DESC
                         LIMIT ?5;"
                    );
                    let mut stmt = conn.prepare(&sql)?;
                    stmt.query_map(params![tenant, owner, cur_ts, cur_id, fetch_limit], |r| {
                        map_raw_l3_row(r, tier)
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?
                }
                (Some(st), Some((cur_ts, cur_id))) => {
                    let sql = format!(
                        "SELECT {cols} FROM {table}
                         WHERE tenant_id = ?1 AND owner_user_id = ?2 AND status = ?3
                           AND (created_at < ?4 OR (created_at = ?4 AND id < ?5))
                         ORDER BY created_at DESC, id DESC
                         LIMIT ?6;"
                    );
                    let mut stmt = conn.prepare(&sql)?;
                    stmt.query_map(
                        params![tenant, owner, st, cur_ts, cur_id, fetch_limit],
                        |r| map_raw_l3_row(r, tier),
                    )?
                    .collect::<rusqlite::Result<Vec<_>>>()?
                }
            };
            Ok(rows.into_iter().map(|row| (tier, row)).collect())
        };

    let mut combined = pool.read_vault_interactive(|conn| load_tier(conn, DbTier::Vault))?;
    let ephem_rows = pool.read_ephemeral(|conn| load_tier(conn, DbTier::Ephemeral))?;
    combined.extend(ephem_rows);

    combined.sort_by(|(_, a), (_, b)| {
        b.created_at
            .cmp(&a.created_at)
            .then_with(|| b.id.cmp(&a.id))
    });

    let has_more = combined.len() > clamped;
    let slice = combined.into_iter().take(clamped);

    let mut dek_cache: BTreeMap<u32, Zeroizing<[u8; 32]>> = BTreeMap::new();
    let mut items = Vec::with_capacity(clamped);
    for (tier, raw) in slice {
        let kv = parse_key_version(raw.key_version)?;
        if let std::collections::btree_map::Entry::Vacant(e) = dek_cache.entry(kv) {
            let dek = load_dek_for_row(pool, ctx.tenant_id().as_str(), &app_aead_kek, kv)?;
            e.insert(dek);
        }
        let dek = dek_cache
            .get(&kv)
            .ok_or_else(|| StorageError::Integrity("DEK cache lookup failed".to_owned()))?;
        items.push(decrypt_raw_row(raw, tier, dek)?);
    }

    let next_cursor = if has_more {
        items
            .last()
            .map(|r| format!("{}|{}", r.created_at, r.action_id))
    } else {
        None
    };

    Ok(Page { items, next_cursor })
}

/// Counts actionable L3 items (`PENDING_REVIEW`, `WAITING_DATA`, `UNKNOWN_EXTERNAL_OUTCOME`)
/// strictly scoped to `ctx` across both `nuka_vault.db` and `nuka_ephemeral.db`.
pub fn count_pending_l3_actions(
    pool: &DualStoragePool,
    ctx: &ScopedUserCtx,
) -> Result<usize, StorageError> {
    let tenant = ctx.tenant_id().as_str().to_owned();
    let owner = ctx.owner_user_id().as_str().to_owned();

    let t_v = tenant.clone();
    let o_v = owner.clone();
    let v_count: i64 = pool.read_vault_interactive(move |conn| {
        Ok(conn.query_row(
            "SELECT COUNT(*) FROM action_message_queue
             WHERE tenant_id = ?1 AND owner_user_id = ?2
               AND status IN ('PENDING_REVIEW','WAITING_DATA','UNKNOWN_EXTERNAL_OUTCOME');",
            params![t_v, o_v],
            |r| r.get(0),
        )?)
    })?;
    let e_count: i64 = pool.read_ephemeral(move |conn| {
        Ok(conn.query_row(
            "SELECT COUNT(*) FROM ephem_action_message_queue
             WHERE tenant_id = ?1 AND owner_user_id = ?2
               AND status IN ('PENDING_REVIEW','WAITING_DATA','UNKNOWN_EXTERNAL_OUTCOME');",
            params![tenant, owner],
            |r| r.get(0),
        )?)
    })?;
    Ok(v_count.max(0) as usize + e_count.max(0) as usize)
}

/// Atomically records a signed `INQUIRY` answer (`WAITING_DATA -> PENDING_REVIEW`),
/// verifies `expected_challenge_nonce` in constant time, rotates `challenge_nonce`,
/// keeps `decision = NULL`, and appends a zero-PII `L3_INQUIRY_ANSWERED` audit event.
pub fn record_l3_inquiry_response(
    pool: &DualStoragePool,
    seed_512: &[u8; 64],
    ctx: &ScopedUserCtx,
    input: &L3InquiryCommitInput,
    clock: &dyn Clock,
) -> Result<L3ActionRecord, StorageError> {
    let tier = route_action_id(&input.action_id)?;
    validate_non_empty(&input.sanitized_response, "sanitized_response")?;
    validate_non_empty(&input.device_id, "device_id")?;
    if input.inquiry_signature_es256.is_empty() {
        return Err(StorageError::InvalidArgument(
            "inquiry_signature_es256 must be non-empty".to_owned(),
        ));
    }

    let tenant = ctx.tenant_id().as_str().to_owned();
    let owner = ctx.owner_user_id().as_str().to_owned();
    let now_ms = clock.now_unix_millis();
    let now = format_rfc3339_from_millis(now_ms)?;
    let new_nonce = random_bytes::<CHALLENGE_NONCE_LEN>()?;
    let app_aead_kek = Zeroizing::new(derive_app_aead_kek(seed_512, &tenant)?);

    let audit_meta = json!({
        "action_id": input.action_id,
        "db_tier": tier.label(),
        "device_id": input.device_id,
        "status": "PENDING_REVIEW",
    })
    .to_string();

    match tier {
        DbTier::Vault => {
            let inp = input.clone();
            let tnt = tenant.clone();
            let own = owner.clone();
            let now_c = now.clone();
            let kek = Zeroizing::new(*app_aead_kek);
            let seed_copy = Zeroizing::new(*seed_512);
            let raw = pool.write_high_priority_sync(move |conn| {
                let fixed_clock = nuka_ports::FakeClock::new(now_ms);
                run_in_immediate_tx(conn, |c| {
                    verify_active_user_device_in_conn(c, &tnt, &own, &inp.device_id)?;
                    let row = fetch_raw_row_scoped(c, tier, &tnt, &own, &inp.action_id)?
                        .ok_or_else(|| {
                            StorageError::Domain(DomainError::Forbidden(
                                "L3 action not found".to_owned(),
                            ))
                        })?;
                    if row.status != "WAITING_DATA" {
                        return Err(StorageError::Domain(DomainError::InvalidStateTransition {
                            from: row.status,
                            to: "PENDING_REVIEW".to_owned(),
                        }));
                    }
                    if row.expires_at <= now_c {
                        return Err(StorageError::Domain(DomainError::Forbidden(
                            "L3 action has expired".to_owned(),
                        )));
                    }
                    verify_challenge_nonce_ct(&row.challenge_nonce, &inp.expected_challenge_nonce)?;

                    let row_kv = parse_key_version(row.key_version)?;
                    let dek = load_aead_dek_by_version(c, &tnt, &kek, row_kv)?;
                    let resp_enc = encrypt_col(
                        &dek,
                        &tnt,
                        VAULT_TABLE,
                        &inp.action_id,
                        "inquiry_response_enc",
                        row_kv,
                        inp.sanitized_response.as_bytes(),
                    )?;
                    let updated = c.execute(
                        "UPDATE action_message_queue
                         SET status = 'PENDING_REVIEW',
                             decision = NULL,
                             inquiry_response_enc = ?1,
                             inquiry_response_sig_es256 = ?2,
                             inquiry_answered_at = ?3,
                             challenge_nonce = ?4
                         WHERE tenant_id = ?5 AND owner_user_id = ?6 AND id = ?7
                           AND status = 'WAITING_DATA' AND challenge_nonce = ?8;",
                        params![
                            resp_enc,
                            inp.inquiry_signature_es256,
                            now_c,
                            new_nonce.as_slice(),
                            tnt,
                            own,
                            inp.action_id,
                            row.challenge_nonce,
                        ],
                    )?;
                    if updated != 1 {
                        return Err(StorageError::Domain(DomainError::Forbidden(
                            "concurrent state or nonce change".to_owned(),
                        )));
                    }
                    append_typed_audit_event_in_conn(
                        c,
                        &tnt,
                        "L3_INQUIRY_ANSWERED",
                        Some("L3"),
                        &audit_meta,
                        &seed_copy,
                        &fixed_clock,
                    )?;
                    let updated_row = fetch_raw_row_scoped(c, tier, &tnt, &own, &inp.action_id)?
                        .ok_or_else(|| {
                            StorageError::Integrity("updated L3 row missing".to_owned())
                        })?;
                    Ok((updated_row, dek))
                })
            })?;
            decrypt_raw_row(raw.0, tier, &raw.1)
        }
        DbTier::Ephemeral => {
            // Verify active device ownership in vault right before ephemeral commit
            // (guarded by RevocationCache RwLock at the server layer).
            {
                let tnt = tenant.clone();
                let own = owner.clone();
                let dev = input.device_id.clone();
                pool.read_vault_interactive(move |conn| {
                    verify_active_user_device_in_conn(conn, &tnt, &own, &dev)
                })?;
            }
            // Read current row key_version outside `with_ephemeral` to avoid nested barrier locks.
            let pre_kv = {
                let tnt = tenant.clone();
                let own = owner.clone();
                let id_c = input.action_id.clone();
                let row_opt = pool.read_ephemeral(move |conn| {
                    fetch_raw_row_scoped(conn, tier, &tnt, &own, &id_c)
                })?;
                parse_key_version(
                    row_opt
                        .ok_or_else(|| {
                            StorageError::Domain(DomainError::Forbidden(
                                "L3 action not found".to_owned(),
                            ))
                        })?
                        .key_version,
                )?
            };
            let dek = load_dek_for_row(pool, &tenant, &app_aead_kek, pre_kv)?;
            let updated_row = pool.with_ephemeral(|conn| {
                run_in_immediate_tx(conn, |c| {
                    let row = fetch_raw_row_scoped(c, tier, &tenant, &owner, &input.action_id)?
                        .ok_or_else(|| {
                            StorageError::Domain(DomainError::Forbidden(
                                "L3 action not found".to_owned(),
                            ))
                        })?;
                    let row_kv = parse_key_version(row.key_version)?;
                    if row_kv != pre_kv {
                        return Err(StorageError::Domain(DomainError::Forbidden(
                            "concurrent key_version change".to_owned(),
                        )));
                    }
                    if row.status != "WAITING_DATA" {
                        return Err(StorageError::Domain(DomainError::InvalidStateTransition {
                            from: row.status,
                            to: "PENDING_REVIEW".to_owned(),
                        }));
                    }
                    if row.expires_at.as_str() <= now.as_str() {
                        return Err(StorageError::Domain(DomainError::Forbidden(
                            "L3 action has expired".to_owned(),
                        )));
                    }
                    verify_challenge_nonce_ct(
                        &row.challenge_nonce,
                        &input.expected_challenge_nonce,
                    )?;

                    let resp_enc = encrypt_col(
                        &dek,
                        &tenant,
                        EPHEM_TABLE,
                        &input.action_id,
                        "inquiry_response_enc",
                        row_kv,
                        input.sanitized_response.as_bytes(),
                    )?;
                    let updated = c.execute(
                        "UPDATE ephem_action_message_queue
                         SET status = 'PENDING_REVIEW',
                             decision = NULL,
                             inquiry_response_enc = ?1,
                             inquiry_response_sig_es256 = ?2,
                             inquiry_answered_at = ?3,
                             challenge_nonce = ?4
                         WHERE tenant_id = ?5 AND owner_user_id = ?6 AND id = ?7
                           AND status = 'WAITING_DATA' AND challenge_nonce = ?8;",
                        params![
                            resp_enc,
                            input.inquiry_signature_es256,
                            now,
                            new_nonce.as_slice(),
                            tenant,
                            owner,
                            input.action_id,
                            row.challenge_nonce,
                        ],
                    )?;
                    if updated != 1 {
                        return Err(StorageError::Domain(DomainError::Forbidden(
                            "concurrent state or nonce change".to_owned(),
                        )));
                    }
                    fetch_raw_row_scoped(c, tier, &tenant, &owner, &input.action_id)?
                        .ok_or_else(|| StorageError::Integrity("updated L3 row missing".to_owned()))
                })
            })?;
            append_l3_audit_vault(
                pool,
                seed_512,
                &tenant,
                "L3_INQUIRY_ANSWERED",
                audit_meta,
                now_ms,
            )?;
            decrypt_raw_row(updated_row, tier, &dek)
        }
    }
}

fn validate_resolution_row(
    row: &RawL3Row,
    next_status_sql: &str,
    now: &str,
    input: &L3ResolutionCommitInput,
) -> Result<(), StorageError> {
    if row.status != "PENDING_REVIEW" {
        return Err(StorageError::Domain(DomainError::InvalidStateTransition {
            from: row.status.clone(),
            to: next_status_sql.to_owned(),
        }));
    }
    if row.expires_at.as_str() <= now {
        return Err(StorageError::Domain(DomainError::Forbidden(
            "L3 action has expired".to_owned(),
        )));
    }
    verify_challenge_nonce_ct(&row.challenge_nonce, &input.expected_challenge_nonce)?;
    if matches!(input.decision, L3Decision::Approve | L3Decision::Reject)
        && !bool::from(
            row.original_canonical_args_sha256
                .as_bytes()
                .ct_eq(input.effective_canonical_args_sha256.as_bytes()),
        )
    {
        return Err(StorageError::Domain(DomainError::PolicyViolation(
            "effective_canonical_args_sha256 must match original hash for APPROVE/REJECT"
                .to_owned(),
        )));
    }
    Ok(())
}

/// Atomically commits a signed L3 resolution (`APPROVE` / `APPROVE_EDITED` -> `EXECUTING_L3`
/// with fresh execution lease & idempotency key; `REJECT` -> `REJECTED`).
/// Verifies `challenge_nonce` in constant time and rotates it atomically on commit.
pub fn commit_l3_resolution(
    pool: &DualStoragePool,
    seed_512: &[u8; 64],
    ctx: &ScopedUserCtx,
    input: &L3ResolutionCommitInput,
    clock: &dyn Clock,
) -> Result<L3ActionRecord, StorageError> {
    let tier = route_action_id(&input.action_id)?;
    validate_hex_sha256(
        &input.effective_canonical_args_sha256,
        "effective_canonical_args_sha256",
    )?;
    validate_non_empty(&input.approved_by_device_id, "approved_by_device_id")?;
    validate_non_empty(&input.client_timestamp, "client_timestamp")?;
    if input.approval_signature_es256.is_empty() {
        return Err(StorageError::InvalidArgument(
            "approval_signature_es256 must be non-empty".to_owned(),
        ));
    }
    let _ = parse_json_no_float(&input.signed_resolution_jcs)?;

    let is_reject = input.decision == L3Decision::Reject;
    if !is_reject && !(MIN_L3_LEASE_SECS..=MAX_L3_LEASE_SECS).contains(&input.lease_secs) {
        return Err(StorageError::Domain(DomainError::PolicyViolation(format!(
            "L3 lease {}s outside allowed {MIN_L3_LEASE_SECS}..={MAX_L3_LEASE_SECS}s",
            input.lease_secs
        ))));
    }

    let tenant = ctx.tenant_id().as_str().to_owned();
    let owner = ctx.owner_user_id().as_str().to_owned();
    let now_ms = clock.now_unix_millis();
    let now = format_rfc3339_from_millis(now_ms)?;
    let new_nonce = random_bytes::<CHALLENGE_NONCE_LEN>()?;
    let (next_status_sql, lease_id, exec_started_at, idemp_key) = if is_reject {
        ("REJECTED", None, None, None)
    } else {
        (
            "EXECUTING_L3",
            Some(random_id("lse_")?),
            Some(now.clone()),
            Some(random_id("idem_")?),
        )
    };
    let dec_sql = decision_sql(input.decision);
    let app_aead_kek = Zeroizing::new(derive_app_aead_kek(seed_512, &tenant)?);

    let audit_meta = json!({
        "action_id": input.action_id,
        "db_tier": tier.label(),
        "device_id": input.approved_by_device_id,
        "decision": dec_sql,
        "status": next_status_sql,
        "execution_lease_id": lease_id,
    })
    .to_string();

    match tier {
        DbTier::Vault => {
            let inp = input.clone();
            let tnt = tenant.clone();
            let own = owner.clone();
            let now_c = now.clone();
            let kek = Zeroizing::new(*app_aead_kek);
            let seed_copy = Zeroizing::new(*seed_512);
            let raw = pool.write_high_priority_sync(move |conn| {
                let fixed_clock = nuka_ports::FakeClock::new(now_ms);
                run_in_immediate_tx(conn, |c| {
                    verify_active_user_device_in_conn(c, &tnt, &own, &inp.approved_by_device_id)?;
                    let row = fetch_raw_row_scoped(c, tier, &tnt, &own, &inp.action_id)?
                        .ok_or_else(|| {
                            StorageError::Domain(DomainError::Forbidden(
                                "L3 action not found".to_owned(),
                            ))
                        })?;
                    validate_resolution_row(&row, next_status_sql, &now_c, &inp)?;
                    let row_kv = parse_key_version(row.key_version)?;
                    let dek = load_aead_dek_by_version(c, &tnt, &kek, row_kv)?;
                    let jcs_enc = encrypt_col(
                        &dek,
                        &tnt,
                        VAULT_TABLE,
                        &inp.action_id,
                        "signed_resolution_jcs_enc",
                        row_kv,
                        inp.signed_resolution_jcs.as_bytes(),
                    )?;
                    let updated = c.execute(
                        "UPDATE action_message_queue
                         SET status = ?1,
                             decision = ?2,
                             effective_canonical_args_sha256 = ?3,
                             approved_by_device_id_snapshot = ?4,
                             signed_resolution_jcs_enc = ?5,
                             approval_signature_es256 = ?6,
                             client_timestamp = ?7,
                             execution_lease_id = ?8,
                             execution_started_at = ?9,
                             external_idempotency_key = ?10,
                             challenge_nonce = ?11
                         WHERE tenant_id = ?12 AND owner_user_id = ?13 AND id = ?14
                           AND status = 'PENDING_REVIEW' AND challenge_nonce = ?15;",
                        params![
                            next_status_sql,
                            dec_sql,
                            inp.effective_canonical_args_sha256,
                            inp.approved_by_device_id,
                            jcs_enc,
                            inp.approval_signature_es256,
                            inp.client_timestamp,
                            lease_id,
                            exec_started_at,
                            idemp_key,
                            new_nonce.as_slice(),
                            tnt,
                            own,
                            inp.action_id,
                            row.challenge_nonce,
                        ],
                    )?;
                    if updated != 1 {
                        return Err(StorageError::Domain(DomainError::Forbidden(
                            "concurrent state or nonce change".to_owned(),
                        )));
                    }
                    append_typed_audit_event_in_conn(
                        c,
                        &tnt,
                        "L3_ACTION_RESOLVED",
                        Some("L3"),
                        &audit_meta,
                        &seed_copy,
                        &fixed_clock,
                    )?;
                    let updated_row = fetch_raw_row_scoped(c, tier, &tnt, &own, &inp.action_id)?
                        .ok_or_else(|| {
                            StorageError::Integrity("updated L3 row missing".to_owned())
                        })?;
                    Ok((updated_row, dek))
                })
            })?;
            decrypt_raw_row(raw.0, tier, &raw.1)
        }
        DbTier::Ephemeral => {
            // Verify active device ownership in vault right before ephemeral commit
            // (guarded by RevocationCache RwLock at the server layer).
            {
                let tnt = tenant.clone();
                let own = owner.clone();
                let dev = input.approved_by_device_id.clone();
                pool.read_vault_interactive(move |conn| {
                    verify_active_user_device_in_conn(conn, &tnt, &own, &dev)
                })?;
            }
            // Read current row key_version outside `with_ephemeral` to avoid nested barrier locks.
            let pre_kv = {
                let tnt = tenant.clone();
                let own = owner.clone();
                let id_c = input.action_id.clone();
                let row_opt = pool.read_ephemeral(move |conn| {
                    fetch_raw_row_scoped(conn, tier, &tnt, &own, &id_c)
                })?;
                parse_key_version(
                    row_opt
                        .ok_or_else(|| {
                            StorageError::Domain(DomainError::Forbidden(
                                "L3 action not found".to_owned(),
                            ))
                        })?
                        .key_version,
                )?
            };
            let dek = load_dek_for_row(pool, &tenant, &app_aead_kek, pre_kv)?;
            let updated_row = pool.with_ephemeral(|conn| {
                run_in_immediate_tx(conn, |c| {
                    let row = fetch_raw_row_scoped(c, tier, &tenant, &owner, &input.action_id)?
                        .ok_or_else(|| {
                            StorageError::Domain(DomainError::Forbidden(
                                "L3 action not found".to_owned(),
                            ))
                        })?;
                    let row_kv = parse_key_version(row.key_version)?;
                    if row_kv != pre_kv {
                        return Err(StorageError::Domain(DomainError::Forbidden(
                            "concurrent key_version change".to_owned(),
                        )));
                    }
                    validate_resolution_row(&row, next_status_sql, &now, input)?;
                    let jcs_enc = encrypt_col(
                        &dek,
                        &tenant,
                        EPHEM_TABLE,
                        &input.action_id,
                        "signed_resolution_jcs_enc",
                        row_kv,
                        input.signed_resolution_jcs.as_bytes(),
                    )?;
                    let updated = c.execute(
                        "UPDATE ephem_action_message_queue
                         SET status = ?1,
                             decision = ?2,
                             effective_canonical_args_sha256 = ?3,
                             approved_by_device_id_snapshot = ?4,
                             signed_resolution_jcs_enc = ?5,
                             approval_signature_es256 = ?6,
                             client_timestamp = ?7,
                             execution_lease_id = ?8,
                             execution_started_at = ?9,
                             external_idempotency_key = ?10,
                             challenge_nonce = ?11
                         WHERE tenant_id = ?12 AND owner_user_id = ?13 AND id = ?14
                           AND status = 'PENDING_REVIEW' AND challenge_nonce = ?15;",
                        params![
                            next_status_sql,
                            dec_sql,
                            input.effective_canonical_args_sha256,
                            input.approved_by_device_id,
                            jcs_enc,
                            input.approval_signature_es256,
                            input.client_timestamp,
                            lease_id,
                            exec_started_at,
                            idemp_key,
                            new_nonce.as_slice(),
                            tenant,
                            owner,
                            input.action_id,
                            row.challenge_nonce,
                        ],
                    )?;
                    if updated != 1 {
                        return Err(StorageError::Domain(DomainError::Forbidden(
                            "concurrent state or nonce change".to_owned(),
                        )));
                    }
                    fetch_raw_row_scoped(c, tier, &tenant, &owner, &input.action_id)?
                        .ok_or_else(|| StorageError::Integrity("updated L3 row missing".to_owned()))
                })
            })?;
            append_l3_audit_vault(
                pool,
                seed_512,
                &tenant,
                "L3_ACTION_RESOLVED",
                audit_meta,
                now_ms,
            )?;
            decrypt_raw_row(updated_row, tier, &dek)
        }
    }
}

fn transition_executing_l3(
    pool: &DualStoragePool,
    seed_512: &[u8; 64],
    ctx: &ScopedUserCtx,
    action_id: &str,
    target_status: &'static str,
    audit_event: &'static str,
    clock: &dyn Clock,
) -> Result<L3ActionRecord, StorageError> {
    let tier = route_action_id(action_id)?;
    let tenant = ctx.tenant_id().as_str().to_owned();
    let owner = ctx.owner_user_id().as_str().to_owned();
    let id = action_id.to_owned();
    let now_ms = clock.now_unix_millis();
    let app_aead_kek = Zeroizing::new(derive_app_aead_kek(seed_512, &tenant)?);

    let audit_meta = json!({
        "action_id": id,
        "db_tier": tier.label(),
        "status": target_status,
    })
    .to_string();

    let table = tier.table_name();
    let update_sql = format!(
        "UPDATE {table} SET status = ?1
         WHERE tenant_id = ?2 AND owner_user_id = ?3 AND id = ?4
           AND status = 'EXECUTING_L3';"
    );

    match tier {
        DbTier::Vault => {
            let tnt = tenant.clone();
            let own = owner.clone();
            let id_c = id.clone();
            let kek = Zeroizing::new(*app_aead_kek);
            let seed_copy = Zeroizing::new(*seed_512);
            let (updated_row, dek) = pool.write_high_priority_sync(move |conn| {
                let fixed_clock = nuka_ports::FakeClock::new(now_ms);
                run_in_immediate_tx(conn, |c| {
                    let updated = c.execute(&update_sql, params![target_status, tnt, own, id_c])?;
                    if updated != 1 {
                        return Err(StorageError::Domain(DomainError::InvalidStateTransition {
                            from: "NOT_EXECUTING_L3".to_owned(),
                            to: target_status.to_owned(),
                        }));
                    }
                    append_typed_audit_event_in_conn(
                        c,
                        &tnt,
                        audit_event,
                        Some("L3"),
                        &audit_meta,
                        &seed_copy,
                        &fixed_clock,
                    )?;
                    let row =
                        fetch_raw_row_scoped(c, tier, &tnt, &own, &id_c)?.ok_or_else(|| {
                            StorageError::Integrity("updated L3 row missing".to_owned())
                        })?;
                    let dek = load_aead_dek_by_version(
                        c,
                        &tnt,
                        &kek,
                        parse_key_version(row.key_version)?,
                    )?;
                    Ok((row, dek))
                })
            })?;
            decrypt_raw_row(updated_row, tier, &dek)
        }
        DbTier::Ephemeral => {
            let updated_row = pool.with_ephemeral(|conn| {
                run_in_immediate_tx(conn, |c| {
                    let updated =
                        c.execute(&update_sql, params![target_status, tenant, owner, id])?;
                    if updated != 1 {
                        return Err(StorageError::Domain(DomainError::InvalidStateTransition {
                            from: "NOT_EXECUTING_L3".to_owned(),
                            to: target_status.to_owned(),
                        }));
                    }
                    fetch_raw_row_scoped(c, tier, &tenant, &owner, &id)?
                        .ok_or_else(|| StorageError::Integrity("updated L3 row missing".to_owned()))
                })
            })?;
            append_l3_audit_vault(pool, seed_512, &tenant, audit_event, audit_meta, now_ms)?;
            let dek = load_dek_for_row(
                pool,
                &tenant,
                &app_aead_kek,
                parse_key_version(updated_row.key_version)?,
            )?;
            decrypt_raw_row(updated_row, tier, &dek)
        }
    }
}

/// Completes an in-flight L3 execution (`EXECUTING_L3 -> EXECUTED`) with audit trail.
pub fn complete_l3_execution(
    pool: &DualStoragePool,
    seed_512: &[u8; 64],
    ctx: &ScopedUserCtx,
    action_id: &str,
    clock: &dyn Clock,
) -> Result<L3ActionRecord, StorageError> {
    transition_executing_l3(
        pool,
        seed_512,
        ctx,
        action_id,
        "EXECUTED",
        "L3_ACTION_EXECUTED",
        clock,
    )
}

/// Marks an in-flight L3 execution as ambiguous (`EXECUTING_L3 -> UNKNOWN_EXTERNAL_OUTCOME`).
pub fn mark_l3_unknown_external_outcome(
    pool: &DualStoragePool,
    seed_512: &[u8; 64],
    ctx: &ScopedUserCtx,
    action_id: &str,
    clock: &dyn Clock,
) -> Result<L3ActionRecord, StorageError> {
    transition_executing_l3(
        pool,
        seed_512,
        ctx,
        action_id,
        "UNKNOWN_EXTERNAL_OUTCOME",
        "L3_UNKNOWN_EXTERNAL_OUTCOME",
        clock,
    )
}

/// Reconciles an `UNKNOWN_EXTERNAL_OUTCOME` action with a hardware `ES256` signature,
/// persisting all 4 `reconciled_*` fields and transitioning to `EXECUTED` or
/// `RECONCILED_NOT_EXECUTED` while preserving `decision`.
pub fn reconcile_l3_action(
    pool: &DualStoragePool,
    seed_512: &[u8; 64],
    ctx: &ScopedUserCtx,
    input: &L3ReconcileCommitInput,
    clock: &dyn Clock,
) -> Result<L3ActionRecord, StorageError> {
    let tier = route_action_id(&input.action_id)?;
    validate_non_empty(&input.reconciled_by_device_id, "reconciled_by_device_id")?;
    if input.reconcile_signature_es256.is_empty() {
        return Err(StorageError::InvalidArgument(
            "reconcile_signature_es256 must be non-empty".to_owned(),
        ));
    }

    let tenant = ctx.tenant_id().as_str().to_owned();
    let owner = ctx.owner_user_id().as_str().to_owned();
    let now_ms = clock.now_unix_millis();
    let now = format_rfc3339_from_millis(now_ms)?;
    let outcome_sql = reconciled_outcome_sql(input.reconciled_outcome);
    let next_status_sql = match input.reconciled_outcome {
        ReconciledOutcome::ConfirmedExecuted => "EXECUTED",
        ReconciledOutcome::ConfirmedNotExecuted => "RECONCILED_NOT_EXECUTED",
    };
    let app_aead_kek = Zeroizing::new(derive_app_aead_kek(seed_512, &tenant)?);

    let audit_meta = json!({
        "action_id": input.action_id,
        "db_tier": tier.label(),
        "device_id": input.reconciled_by_device_id,
        "reconciled_outcome": outcome_sql,
        "status": next_status_sql,
        "has_evidence_note": input.evidence_note_0pii.is_some(),
    })
    .to_string();

    let table = tier.table_name();
    let update_sql = format!(
        "UPDATE {table}
         SET status = ?1,
             reconciled_by_device_id_snapshot = ?2,
             reconciled_at = ?3,
             reconciled_outcome = ?4,
             reconcile_signature_es256 = ?5
         WHERE tenant_id = ?6 AND owner_user_id = ?7 AND id = ?8
           AND status = 'UNKNOWN_EXTERNAL_OUTCOME';"
    );

    match tier {
        DbTier::Vault => {
            let inp = input.clone();
            let tnt = tenant.clone();
            let own = owner.clone();
            let now_c = now.clone();
            let kek = Zeroizing::new(*app_aead_kek);
            let seed_copy = Zeroizing::new(*seed_512);
            let (updated_row, dek) = pool.write_high_priority_sync(move |conn| {
                let fixed_clock = nuka_ports::FakeClock::new(now_ms);
                run_in_immediate_tx(conn, |c| {
                    verify_active_user_device_in_conn(c, &tnt, &own, &inp.reconciled_by_device_id)?;
                    let updated = c.execute(
                        &update_sql,
                        params![
                            next_status_sql,
                            inp.reconciled_by_device_id,
                            now_c,
                            outcome_sql,
                            inp.reconcile_signature_es256,
                            tnt,
                            own,
                            inp.action_id,
                        ],
                    )?;
                    if updated != 1 {
                        return Err(StorageError::Domain(DomainError::InvalidStateTransition {
                            from: "NOT_UNKNOWN_EXTERNAL_OUTCOME".to_owned(),
                            to: next_status_sql.to_owned(),
                        }));
                    }
                    append_typed_audit_event_in_conn(
                        c,
                        &tnt,
                        "L3_ACTION_RECONCILED",
                        Some("L3"),
                        &audit_meta,
                        &seed_copy,
                        &fixed_clock,
                    )?;
                    let row = fetch_raw_row_scoped(c, tier, &tnt, &own, &inp.action_id)?
                        .ok_or_else(|| {
                            StorageError::Integrity("updated L3 row missing".to_owned())
                        })?;
                    let dek = load_aead_dek_by_version(
                        c,
                        &tnt,
                        &kek,
                        parse_key_version(row.key_version)?,
                    )?;
                    Ok((row, dek))
                })
            })?;
            decrypt_raw_row(updated_row, tier, &dek)
        }
        DbTier::Ephemeral => {
            // Verify active device ownership in vault right before ephemeral commit
            // (guarded by RevocationCache RwLock at the server layer).
            {
                let tnt = tenant.clone();
                let own = owner.clone();
                let dev = input.reconciled_by_device_id.clone();
                pool.read_vault_interactive(move |conn| {
                    verify_active_user_device_in_conn(conn, &tnt, &own, &dev)
                })?;
            }
            let updated_row = pool.with_ephemeral(|conn| {
                run_in_immediate_tx(conn, |c| {
                    let updated = c.execute(
                        &update_sql,
                        params![
                            next_status_sql,
                            input.reconciled_by_device_id,
                            now,
                            outcome_sql,
                            input.reconcile_signature_es256,
                            tenant,
                            owner,
                            input.action_id,
                        ],
                    )?;
                    if updated != 1 {
                        return Err(StorageError::Domain(DomainError::InvalidStateTransition {
                            from: "NOT_UNKNOWN_EXTERNAL_OUTCOME".to_owned(),
                            to: next_status_sql.to_owned(),
                        }));
                    }
                    fetch_raw_row_scoped(c, tier, &tenant, &owner, &input.action_id)?
                        .ok_or_else(|| StorageError::Integrity("updated L3 row missing".to_owned()))
                })
            })?;
            append_l3_audit_vault(
                pool,
                seed_512,
                &tenant,
                "L3_ACTION_RECONCILED",
                audit_meta,
                now_ms,
            )?;
            let dek = load_dek_for_row(
                pool,
                &tenant,
                &app_aead_kek,
                parse_key_version(updated_row.key_version)?,
            )?;
            decrypt_raw_row(updated_row, tier, &dek)
        }
    }
}

fn parse_rfc3339_millis(ts: &str) -> Result<i64, StorageError> {
    let parsed: Timestamp = ts
        .parse()
        .map_err(|e| StorageError::Integrity(format!("invalid RFC 3339 timestamp: {e}")))?;
    Ok(parsed.as_millisecond())
}

/// Crash-recovery helper invoked by `verify_startup_integrity` (no clock available):
/// transitions every interrupted `EXECUTING_L3` row in both DBs to `UNKNOWN_EXTERNAL_OUTCOME`.
pub(crate) fn recover_all_executing_l3_in_conns(
    vault_conn: &Connection,
    ephem_conn: &Connection,
) -> Result<usize, StorageError> {
    let vault_changed = vault_conn.execute(
        "UPDATE action_message_queue
         SET status = 'UNKNOWN_EXTERNAL_OUTCOME'
         WHERE status = 'EXECUTING_L3';",
        [],
    )?;
    let ephem_changed = ephem_conn.execute(
        "UPDATE ephem_action_message_queue
         SET status = 'UNKNOWN_EXTERNAL_OUTCOME'
         WHERE status = 'EXECUTING_L3';",
        [],
    )?;
    Ok(vault_changed.saturating_add(ephem_changed))
}

/// Transitions any `EXECUTING_L3` lease whose `execution_started_at` is at or before
/// `clock.now_unix_millis() - stale_after_secs * 1000` into `UNKNOWN_EXTERNAL_OUTCOME`
/// across both `nuka_vault.db` and `nuka_ephemeral.db` (zero SQL clock functions).
pub fn recover_stale_executing_l3_leases(
    pool: &DualStoragePool,
    stale_after_secs: u64,
    clock: &dyn Clock,
) -> Result<usize, StorageError> {
    let stale_ms = i64::try_from(stale_after_secs)
        .ok()
        .and_then(|s| s.checked_mul(1_000))
        .ok_or_else(|| StorageError::InvalidArgument("stale_after_secs overflow".to_owned()))?;
    let cutoff_ms = clock.now_unix_millis().saturating_sub(stale_ms);

    let vault_recovered = pool.write_high_priority_sync(move |conn| {
        run_in_immediate_tx(conn, |c| {
            let candidates: Vec<(String, String, String)> = {
                let mut stmt = c.prepare(
                    "SELECT id, tenant_id, execution_started_at FROM action_message_queue
                     WHERE status = 'EXECUTING_L3' AND execution_started_at IS NOT NULL;",
                )?;
                stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                    .collect::<rusqlite::Result<Vec<_>>>()?
            };
            let mut count = 0usize;
            for (id, tenant_id, started_at) in candidates {
                let started_ms = parse_rfc3339_millis(&started_at)?;
                if started_ms <= cutoff_ms {
                    let changed = c.execute(
                        "UPDATE action_message_queue
                         SET status = 'UNKNOWN_EXTERNAL_OUTCOME'
                         WHERE tenant_id = ?1 AND id = ?2 AND status = 'EXECUTING_L3';",
                        params![tenant_id, id],
                    )?;
                    count = count.saturating_add(changed);
                }
            }
            Ok(count)
        })
    })?;

    let ephem_recovered = pool.with_ephemeral(|conn| {
        run_in_immediate_tx(conn, |c| {
            let candidates: Vec<(String, String, String)> = {
                let mut stmt = c.prepare(
                    "SELECT id, tenant_id, execution_started_at FROM ephem_action_message_queue
                     WHERE status = 'EXECUTING_L3' AND execution_started_at IS NOT NULL;",
                )?;
                stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                    .collect::<rusqlite::Result<Vec<_>>>()?
            };
            let mut count = 0usize;
            for (id, tenant_id, started_at) in candidates {
                let started_ms = parse_rfc3339_millis(&started_at)?;
                if started_ms <= cutoff_ms {
                    let changed = c.execute(
                        "UPDATE ephem_action_message_queue
                         SET status = 'UNKNOWN_EXTERNAL_OUTCOME'
                         WHERE tenant_id = ?1 AND id = ?2 AND status = 'EXECUTING_L3';",
                        params![tenant_id, id],
                    )?;
                    count = count.saturating_add(changed);
                }
            }
            Ok(count)
        })
    })?;

    Ok(vault_recovered.saturating_add(ephem_recovered))
}
