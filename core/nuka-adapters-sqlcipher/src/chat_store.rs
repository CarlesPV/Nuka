//! Encrypted persistence for F1A Step 2A chat workflows:
//! conversations, messages, atomic 2-phase Taint Spillover, `fork_clean_conversation`,
//! quarantined `user_profile_memories`, RBAC-enforced `user_context_rules`, and zero-PII
//! `AI_ABUSE_REPORT` audit events.
//!
//! Security & determinism invariants:
//! - Every `*_enc` column is encrypted with AES-256-GCM using the tenant's unwrapped `AEAD_DEK`
//!   (keyed by `derive_app_aead_kek(seed_512, tenant_id)`), canonical `nuka-aad-v1\0` AAD context,
//!   and a fresh 12-byte CSPRNG nonce (`ring::rand::SystemRandom`).
//! - Decryption resolves the `AEAD_DEK` matching each row's `key_version` for `REENCRYPT_ALL`
//!   compatibility.
//! - Zero SQL clock functions (`datetime('now')`, `CURRENT_TIMESTAMP`, etc.); every timestamp
//!   comes from `nuka_ports::Clock`.
//! - Every query is scoped by `ctx.tenant_id()` and `ctx.owner_user_id()` (zero IDOR).
//! - Unwrapped DEKs and KEKs are zeroized on drop via `Zeroizing`.

use std::collections::BTreeMap;

use nuka_domain::autonomy::{UserRole, can_manage_user};
use nuka_domain::{DataClassification, DomainError, ScopedUserCtx};
use nuka_infra_common::crypto::aead::{
    AadColumnContext, DekWrapContext, decrypt_column_aead, encrypt_column_aead, unwrap_dek,
};
use nuka_infra_common::crypto::kdf::derive_app_aead_kek;
use nuka_ports::{Clock, FakeClock};
use ring::rand::{SecureRandom, SystemRandom};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::audit::append_typed_audit_event_in_conn;
use crate::error::StorageError;
use crate::pool::DualStoragePool;
use crate::pragmas::{format_rfc3339_from_millis, format_rfc3339_utc};
use crate::repositories::begin_taint_spillover;

const EPHEMERAL_CHAT_TTL_MILLIS_72H: i64 = 72 * 3_600_000;
const MAX_PAGE_LIMIT: usize = 100;
const MAX_MESSAGE_PAGE_LIMIT: usize = 200;
const MAX_RULE_SCOPE_LEN: usize = 128;
const MAX_ABUSE_TRACE_ID_LEN: usize = 128;
const ALLOWED_ABUSE_CATEGORIES: &[&str] = &[
    "harmful_content",
    "pii_leak",
    "prompt_injection",
    "bias_or_harassment",
    "impersonation",
    "other",
];
const DEFAULT_MEMORY_CONFIDENCE_BPS: i64 = 8500;
const DEFAULT_RULE_TONE: &str = "conciso";
const SPILLOVER_MARKER_PLAINTEXT: &[u8] = b"TAINT_SPILLOVER_MARKER";

/// Generic cursor-paginated result page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub next_cursor: Option<String>,
}

/// Decrypted view of a row in `conversations`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversationRecord {
    pub conversation_id: String,
    pub tenant_id: String,
    pub user_id: String,
    pub parent_conversation_id: Option<String>,
    pub data_classification: DataClassification,
    pub title: Option<String>,
    pub language: String,
    pub is_tainted: bool,
    pub created_at: String,
    pub updated_at: String,
}

/// Decrypted view of a chat message from `messages` or `ephem_messages`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageRecord {
    pub message_id: String,
    pub conversation_id: String,
    pub role: String,
    pub content: String,
    pub data_classification: DataClassification,
    pub is_tainted: bool,
    pub model_used: Option<String>,
    pub is_ephemeral: bool,
    pub created_at: String,
}

/// Input for appending a message to a conversation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppendMessageInput {
    pub conversation_id: String,
    pub role: String,
    pub content: String,
    pub data_classification: DataClassification,
    pub model_used: Option<String>,
}

/// Decrypted view of a row in `user_profile_memories`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryRecord {
    pub memory_id: String,
    pub tenant_id: String,
    pub user_id: String,
    pub category: String,
    pub content: String,
    pub data_classification: DataClassification,
    pub source_conversation_id: Option<String>,
    pub confirmed: bool,
    pub confidence_bps: i64,
    pub updated_at: String,
}

/// Input for creating a clean quarantined personal memory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateMemoryInput {
    pub category: String,
    pub content: String,
    pub source_conversation_id: Option<String>,
    pub user_verified: bool,
}

/// Decrypted view of a row in `user_context_rules`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleRecord {
    pub rule_id: String,
    pub tenant_id: String,
    pub owner_user_id: String,
    pub capability_scope: String,
    pub max_autonomy_level: String,
    pub preferred_tone: String,
    pub custom_instructions: String,
    pub quiet_hours_json: Option<String>,
    pub updated_at: String,
}

/// Input for inserting or updating a context rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpsertRuleInput {
    pub rule_id: Option<String>,
    pub capability_scope: String,
    pub max_autonomy_level: String,
    pub custom_instructions: String,
    pub quiet_hours_json: Option<String>,
    pub preferred_tone: Option<String>,
}

fn random_bytes<const N: usize>() -> Result<[u8; N], StorageError> {
    let rng = SystemRandom::new();
    let mut out = [0u8; N];
    rng.fill(&mut out)
        .map_err(|_| StorageError::Integrity("CSPRNG failure".to_owned()))?;
    Ok(out)
}

fn random_id(prefix: &str) -> Result<String, StorageError> {
    let bytes = random_bytes::<16>()?;
    Ok(format!("{prefix}{}", hex::encode(bytes)))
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

fn classification_to_vault_sql(cls: DataClassification) -> &'static str {
    match cls {
        DataClassification::Personal => "PERSONAL",
        DataClassification::Internal => "INTERNAL",
        DataClassification::Confidential => "CONFIDENTIAL",
        DataClassification::Terceros => "CONFIDENTIAL",
    }
}

fn validate_language(lang: &str) -> Result<(), StorageError> {
    if lang.len() != 2 || !lang.bytes().all(|b| b.is_ascii_lowercase()) {
        return Err(StorageError::InvalidArgument(format!(
            "language must be 2 lowercase ASCII letters, got `{lang}`"
        )));
    }
    Ok(())
}

fn validate_message_role(role: &str) -> Result<(), StorageError> {
    match role {
        "user" | "assistant" | "tool" => Ok(()),
        other => Err(StorageError::InvalidArgument(format!(
            "invalid message role `{other}`: expected user, assistant, or tool"
        ))),
    }
}

fn validate_memory_category(category: &str) -> Result<(), StorageError> {
    match category {
        "preference" | "routine" | "contact" | "project" | "style" => Ok(()),
        other => Err(StorageError::InvalidArgument(format!(
            "invalid memory category `{other}`"
        ))),
    }
}

fn autonomy_rank(level: &str) -> Result<u8, StorageError> {
    match level {
        "L0" => Ok(0),
        "L1" => Ok(1),
        "L2" => Ok(2),
        "L3" => Ok(3),
        other => Err(StorageError::InvalidArgument(format!(
            "invalid max_autonomy_level `{other}`: expected L0, L1, L2, or L3"
        ))),
    }
}

fn parse_user_role(raw: &str) -> Result<UserRole, StorageError> {
    match raw {
        "OWNER" => Ok(UserRole::Owner),
        "ADMIN" => Ok(UserRole::Admin),
        "MEMBER" => Ok(UserRole::Member),
        "AUDITOR" => Ok(UserRole::Auditor),
        other => Err(StorageError::Integrity(format!(
            "unknown user role `{other}`"
        ))),
    }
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

fn load_cached_dek<'a>(
    conn: &Connection,
    tenant_id: &str,
    app_aead_kek: &[u8; 32],
    key_version: u32,
    cache: &'a mut BTreeMap<u32, Zeroizing<[u8; 32]>>,
) -> Result<&'a [u8; 32], StorageError> {
    if let std::collections::btree_map::Entry::Vacant(e) = cache.entry(key_version) {
        let dek = load_aead_dek_by_version(conn, tenant_id, app_aead_kek, key_version)?;
        e.insert(dek);
    }
    cache
        .get(&key_version)
        .map(|z| &**z)
        .ok_or_else(|| StorageError::Integrity("DEK cache lookup failed".to_owned()))
}

fn encrypt_field(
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

fn decrypt_field_utf8(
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

fn is_valid_trace_id_ref(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= MAX_ABUSE_TRACE_ID_LEN
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Creates a new clean `PERSONAL` conversation (`conv_vlt_*`) with AEAD-encrypted optional title.
pub fn create_conversation(
    pool: &DualStoragePool,
    ctx: &ScopedUserCtx,
    seed_512: &[u8; 64],
    title: Option<&str>,
    language: &str,
    clock: &dyn Clock,
) -> Result<ConversationRecord, StorageError> {
    validate_language(language)?;
    let tenant = ctx.tenant_id().as_str().to_owned();
    let user = ctx.owner_user_id().as_str().to_owned();
    let lang = language.to_owned();
    let title_opt = title.map(ToOwned::to_owned);
    let conv_id = random_id("conv_vlt_")?;
    let now = format_rfc3339_utc(clock)?;
    let app_kek = Zeroizing::new(derive_app_aead_kek(seed_512, &tenant)?);

    pool.write_high_priority_sync(move |conn| {
        let (kv, dek) = load_active_aead_dek(conn, &tenant, &app_kek)?;
        let title_enc = match title_opt.as_deref() {
            Some(t) => Some(encrypt_field(
                &dek,
                &tenant,
                "conversations",
                &conv_id,
                "title_enc",
                kv,
                t.as_bytes(),
            )?),
            None => None,
        };
        conn.execute(
            "INSERT INTO conversations(
                id, tenant_id, user_id, parent_conversation_id, data_classification,
                title_enc, language, compacted_summary_enc, is_tainted, key_version,
                created_at, updated_at
            ) VALUES (?1, ?2, ?3, NULL, 'PERSONAL', ?4, ?5, NULL, 0, ?6, ?7, ?7);",
            params![conv_id, tenant, user, title_enc, lang, i64::from(kv), now],
        )?;
        Ok(ConversationRecord {
            conversation_id: conv_id,
            tenant_id: tenant,
            user_id: user,
            parent_conversation_id: None,
            data_classification: DataClassification::Personal,
            title: title_opt,
            language: lang,
            is_tainted: false,
            created_at: now.clone(),
            updated_at: now,
        })
    })
}

/// Loads a single conversation strictly scoped to `(tenant_id, user_id)` (`None` on miss/IDOR).
pub fn get_conversation(
    pool: &DualStoragePool,
    ctx: &ScopedUserCtx,
    seed_512: &[u8; 64],
    conversation_id: &str,
) -> Result<Option<ConversationRecord>, StorageError> {
    let tenant = ctx.tenant_id().as_str();
    let user = ctx.owner_user_id().as_str();
    let app_kek = Zeroizing::new(derive_app_aead_kek(seed_512, tenant)?);

    type ConvRow = (
        String,
        Option<String>,
        String,
        Option<Vec<u8>>,
        String,
        i64,
        i64,
        String,
        String,
    );
    pool.read_vault_interactive(|conn| {
        let row: Option<ConvRow> = conn
            .query_row(
                "SELECT id, parent_conversation_id, data_classification, title_enc,
                        language, is_tainted, key_version, created_at, updated_at
                 FROM conversations
                 WHERE tenant_id = ?1 AND user_id = ?2 AND id = ?3;",
                params![tenant, user, conversation_id],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                        r.get(8)?,
                    ))
                },
            )
            .optional()?;
        let Some((
            id,
            parent_id,
            cls_raw,
            title_enc,
            language,
            is_tainted_raw,
            kv_raw,
            created_at,
            updated_at,
        )) = row
        else {
            return Ok(None);
        };
        let kv = parse_key_version(kv_raw)?;
        let title = match title_enc {
            Some(ct) => {
                let dek = load_aead_dek_by_version(conn, tenant, &app_kek, kv)?;
                Some(decrypt_field_utf8(
                    &dek,
                    tenant,
                    "conversations",
                    &id,
                    "title_enc",
                    kv,
                    &ct,
                )?)
            }
            None => None,
        };
        Ok(Some(ConversationRecord {
            conversation_id: id,
            tenant_id: tenant.to_owned(),
            user_id: user.to_owned(),
            parent_conversation_id: parent_id,
            data_classification: parse_classification(&cls_raw)?,
            title,
            language,
            is_tainted: is_tainted_raw != 0,
            created_at,
            updated_at,
        }))
    })
}

/// Cursor-paginated listing of the caller's conversations (`ORDER BY updated_at DESC, id DESC`).
pub fn list_conversations(
    pool: &DualStoragePool,
    ctx: &ScopedUserCtx,
    seed_512: &[u8; 64],
    cursor: Option<&str>,
    limit: usize,
) -> Result<Page<ConversationRecord>, StorageError> {
    let clamped = limit.clamp(1, MAX_PAGE_LIMIT);
    let fetch_limit = (clamped + 1) as i64;
    let parsed_cursor = split_cursor(cursor)?;
    let tenant = ctx.tenant_id().as_str();
    let user = ctx.owner_user_id().as_str();
    let app_kek = Zeroizing::new(derive_app_aead_kek(seed_512, tenant)?);

    pool.read_vault_interactive(|conn| {
        type ConvRow = (
            String,
            Option<String>,
            String,
            Option<Vec<u8>>,
            String,
            i64,
            i64,
            String,
            String,
        );
        let raw_rows: Vec<ConvRow> = match parsed_cursor {
            Some((c_ts, c_id)) => {
                let mut stmt = conn.prepare(
                    "SELECT id, parent_conversation_id, data_classification, title_enc,
                            language, is_tainted, key_version, created_at, updated_at
                     FROM conversations
                     WHERE tenant_id = ?1 AND user_id = ?2
                       AND (updated_at < ?3 OR (updated_at = ?3 AND id < ?4))
                     ORDER BY updated_at DESC, id DESC
                     LIMIT ?5;",
                )?;
                stmt.query_map(params![tenant, user, c_ts, c_id, fetch_limit], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                        r.get(8)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?
            }
            None => {
                let mut stmt = conn.prepare(
                    "SELECT id, parent_conversation_id, data_classification, title_enc,
                            language, is_tainted, key_version, created_at, updated_at
                     FROM conversations
                     WHERE tenant_id = ?1 AND user_id = ?2
                     ORDER BY updated_at DESC, id DESC
                     LIMIT ?3;",
                )?;
                stmt.query_map(params![tenant, user, fetch_limit], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                        r.get(8)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?
            }
        };

        let has_more = raw_rows.len() > clamped;
        let mut dek_cache: BTreeMap<u32, Zeroizing<[u8; 32]>> = BTreeMap::new();
        let mut items = Vec::with_capacity(raw_rows.len().min(clamped));
        for (
            id,
            parent_id,
            cls_raw,
            title_enc,
            language,
            is_tainted_raw,
            kv_raw,
            created_at,
            updated_at,
        ) in raw_rows.into_iter().take(clamped)
        {
            let kv = parse_key_version(kv_raw)?;
            let title = match title_enc {
                Some(ct) => {
                    let dek = load_cached_dek(conn, tenant, &app_kek, kv, &mut dek_cache)?;
                    Some(decrypt_field_utf8(
                        dek,
                        tenant,
                        "conversations",
                        &id,
                        "title_enc",
                        kv,
                        &ct,
                    )?)
                }
                None => None,
            };
            items.push(ConversationRecord {
                conversation_id: id,
                tenant_id: tenant.to_owned(),
                user_id: user.to_owned(),
                parent_conversation_id: parent_id,
                data_classification: parse_classification(&cls_raw)?,
                title,
                language,
                is_tainted: is_tainted_raw != 0,
                created_at,
                updated_at,
            });
        }
        let next_cursor = if has_more {
            items
                .last()
                .map(|c| format!("{}|{}", c.updated_at, c.conversation_id))
        } else {
            None
        };
        Ok(Page { items, next_cursor })
    })
}

/// Appends a message respecting monotonic taint, DDL CHECK constraints, and atomic 2-phase
/// Taint Spillover for `DataClassification::Terceros`.
pub fn append_conversation_message(
    pool: &DualStoragePool,
    ctx: &ScopedUserCtx,
    seed_512: &[u8; 64],
    input: &AppendMessageInput,
    clock: &dyn Clock,
) -> Result<MessageRecord, StorageError> {
    validate_message_role(&input.role)?;
    let tenant = ctx.tenant_id().as_str().to_owned();
    let user = ctx.owner_user_id().as_str().to_owned();
    let conv_id = input.conversation_id.clone();
    let role = input.role.clone();
    let content = input.content.clone();
    let model_used = input.model_used.clone();
    let input_cls = input.data_classification;
    let now_millis = clock.now_unix_millis();
    let now = format_rfc3339_utc(clock)?;
    let expires_at =
        format_rfc3339_from_millis(now_millis.saturating_add(EPHEMERAL_CHAT_TTL_MILLIS_72H))?;
    let app_kek = Zeroizing::new(derive_app_aead_kek(seed_512, &tenant)?);

    // Inspect conversation ownership, current classification/taint, and spillover state.
    let (has_spillover, active_kv, active_dek) = {
        let tenant_r = tenant.clone();
        let user_r = user.clone();
        let conv_r = conv_id.clone();
        let kek_r = app_kek.clone();
        pool.read_vault_interactive(move |conn| {
            let exists: Option<i64> = conn
                .query_row(
                    "SELECT 1 FROM conversations
                     WHERE tenant_id = ?1 AND user_id = ?2 AND id = ?3;",
                    params![tenant_r, user_r, conv_r],
                    |r| r.get(0),
                )
                .optional()?;
            if exists.is_none() {
                return Err(StorageError::Domain(DomainError::Forbidden(format!(
                    "conversation `{conv_r}` not found or not owned by caller"
                ))));
            }
            let spillover_cnt: i64 = conn.query_row(
                "SELECT COUNT(*) FROM messages
                 WHERE tenant_id = ?1 AND conversation_id = ?2
                   AND role = 'system_marker' AND spillover_state IN ('PENDING', 'COMMITTED');",
                params![tenant_r, conv_r],
                |r| r.get(0),
            )?;
            let (kv, dek) = load_active_aead_dek(conn, &tenant_r, &kek_r)?;
            Ok((spillover_cnt > 0, kv, dek))
        })?
    };

    // Route `TERCEROS` via atomic 2-phase Taint Spillover (`vault marker PENDING` -> `ephem` -> `COMMITTED`).
    if input_cls == DataClassification::Terceros {
        let marker_id = random_id("msg_mrk_")?;
        let ephem_msg_id = random_id("msg_eph_")?;
        let marker_enc = encrypt_field(
            &active_dek,
            &tenant,
            "messages",
            &marker_id,
            "content_enc",
            active_kv,
            SPILLOVER_MARKER_PLAINTEXT,
        )?;
        let ephem_content_enc = encrypt_field(
            &active_dek,
            &tenant,
            "ephem_messages",
            &ephem_msg_id,
            "content_enc",
            active_kv,
            content.as_bytes(),
        )?;

        // Phase 1: vault marker = PENDING + conversations.is_tainted = 1.
        let ctx_p1 = ctx.clone();
        let conv_p1 = conv_id.clone();
        let marker_p1 = marker_id.clone();
        let now_p1 = now.clone();
        pool.write_high_priority_sync(move |vault_conn| {
            begin_taint_spillover(
                vault_conn,
                &ctx_p1,
                &conv_p1,
                &marker_p1,
                &marker_enc,
                active_kv,
                &now_p1,
            )
        })?;

        // Phase 2a: upsert ephem_conversations (ownership verified) + insert ephem_messages.
        let tenant_e = tenant.clone();
        let user_e = user.clone();
        let conv_e = conv_id.clone();
        let msg_e = ephem_msg_id.clone();
        let role_e = role.clone();
        let model_e = model_used.clone();
        let now_e = now.clone();
        let exp_e = expires_at.clone();
        pool.with_ephemeral(move |ephem_conn| {
            let existing_owner: Option<(String, String)> = ephem_conn
                .query_row(
                    "SELECT tenant_id, user_id FROM ephem_conversations WHERE id = ?1;",
                    params![conv_e],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            if let Some((et, eu)) = existing_owner
                && (et != tenant_e || eu != user_e)
            {
                return Err(StorageError::Domain(DomainError::Forbidden(format!(
                    "ephemeral conversation `{conv_e}` owned by different tenant/user"
                ))));
            }
            ephem_conn.execute(
                "INSERT INTO ephem_conversations(
                    id, tenant_id, user_id, origin_type, key_version,
                    expires_at, created_at, updated_at
                ) VALUES (?1, ?2, ?3, 'TAINT_SPILLOVER', ?4, ?5, ?6, ?6)
                ON CONFLICT(id) DO UPDATE SET updated_at = CASE
                    WHEN excluded.updated_at > ephem_conversations.updated_at THEN excluded.updated_at
                    ELSE ephem_conversations.updated_at
                END;",
                params![conv_e, tenant_e, user_e, i64::from(active_kv), exp_e, now_e],
            )?;
            ephem_conn.execute(
                "INSERT INTO ephem_messages(
                    id, conversation_id, tenant_id, role, content_enc,
                    key_version, model_used, expires_at, created_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9);",
                params![
                    msg_e,
                    conv_e,
                    tenant_e,
                    role_e,
                    ephem_content_enc,
                    i64::from(active_kv),
                    model_e,
                    exp_e,
                    now_e
                ],
            )?;
            Ok(())
        })?;

        // Phase 2b: transition vault marker PENDING -> COMMITTED.
        let tenant_c = tenant.clone();
        let conv_c = conv_id.clone();
        let marker_c = marker_id;
        pool.write_high_priority_sync(move |vault_conn| {
            let updated = vault_conn.execute(
                "UPDATE messages SET spillover_state = 'COMMITTED', is_tainted = 1
                 WHERE tenant_id = ?1 AND conversation_id = ?2 AND id = ?3;",
                params![tenant_c, conv_c, marker_c],
            )?;
            if updated != 1 {
                return Err(StorageError::Domain(DomainError::Forbidden(format!(
                    "spillover marker `{marker_c}` not found in conversation `{conv_c}`"
                ))));
            }
            Ok(())
        })?;

        return Ok(MessageRecord {
            message_id: ephem_msg_id,
            conversation_id: conv_id,
            role,
            content,
            data_classification: DataClassification::Terceros,
            is_tainted: true,
            model_used,
            is_ephemeral: true,
            created_at: now,
        });
    }

    // Follow-up PERSONAL/INTERNAL message on a spillover-tainted conversation routes to ephemeral
    // so the vault CHECK constraint is never violated and taint is never laundered.
    if has_spillover && input_cls < DataClassification::Confidential {
        let ephem_msg_id = random_id("msg_eph_")?;
        let ephem_content_enc = encrypt_field(
            &active_dek,
            &tenant,
            "ephem_messages",
            &ephem_msg_id,
            "content_enc",
            active_kv,
            content.as_bytes(),
        )?;
        let tenant_e = tenant.clone();
        let user_e = user.clone();
        let conv_e = conv_id.clone();
        let msg_e = ephem_msg_id.clone();
        let role_e = role.clone();
        let model_e = model_used.clone();
        let now_e = now.clone();
        let exp_e = expires_at.clone();
        pool.with_ephemeral(move |ephem_conn| {
            let existing_owner: Option<(String, String)> = ephem_conn
                .query_row(
                    "SELECT tenant_id, user_id FROM ephem_conversations WHERE id = ?1;",
                    params![conv_e],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            if let Some((et, eu)) = existing_owner
                && (et != tenant_e || eu != user_e)
            {
                return Err(StorageError::Domain(DomainError::Forbidden(format!(
                    "ephemeral conversation `{conv_e}` owned by different tenant/user"
                ))));
            }
            ephem_conn.execute(
                "INSERT INTO ephem_conversations(
                    id, tenant_id, user_id, origin_type, key_version,
                    expires_at, created_at, updated_at
                ) VALUES (?1, ?2, ?3, 'TAINT_SPILLOVER', ?4, ?5, ?6, ?6)
                ON CONFLICT(id) DO UPDATE SET updated_at = CASE
                    WHEN excluded.updated_at > ephem_conversations.updated_at THEN excluded.updated_at
                    ELSE ephem_conversations.updated_at
                END;",
                params![conv_e, tenant_e, user_e, i64::from(active_kv), exp_e, now_e],
            )?;
            ephem_conn.execute(
                "INSERT INTO ephem_messages(
                    id, conversation_id, tenant_id, role, content_enc,
                    key_version, model_used, expires_at, created_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9);",
                params![
                    msg_e,
                    conv_e,
                    tenant_e,
                    role_e,
                    ephem_content_enc,
                    i64::from(active_kv),
                    model_e,
                    exp_e,
                    now_e
                ],
            )?;
            Ok(())
        })?;

        let tenant_u = tenant;
        let user_u = user;
        let conv_u = conv_id.clone();
        let now_u = now.clone();
        pool.write_high_priority_sync(move |vault_conn| {
            let _ = vault_conn.execute(
                "UPDATE conversations
                 SET updated_at = CASE WHEN ?1 > updated_at THEN ?1 ELSE updated_at END
                 WHERE tenant_id = ?2 AND user_id = ?3 AND id = ?4;",
                params![now_u, tenant_u, user_u, conv_u],
            )?;
            Ok(())
        })?;

        return Ok(MessageRecord {
            message_id: ephem_msg_id,
            conversation_id: conv_id,
            role,
            content,
            data_classification: input_cls,
            is_tainted: true,
            model_used,
            is_ephemeral: true,
            created_at: now,
        });
    }

    // Vault write path: re-read classification, taint, spillover state, and active DEK inside
    // BEGIN IMMEDIATE so concurrent spillover or key rotation cannot race (SEC-2A-07(f)).
    enum VaultWriteOutcome {
        Inserted(MessageRecord),
        NeedsSpillover,
    }

    let msg_id = random_id("msg_vlt_")?;
    let tenant_w = tenant.clone();
    let user_w = user.clone();
    let conv_w = conv_id.clone();
    let msg_w = msg_id.clone();
    let role_w = role.clone();
    let content_w = content.clone();
    let model_w = model_used.clone();
    let now_w = now.clone();
    let kek_w = app_kek.clone();

    let outcome = pool.write_high_priority_sync(move |conn| {
        conn.execute_batch("BEGIN IMMEDIATE;")?;
        let res: Result<VaultWriteOutcome, StorageError> = (|| {
            let row: Option<(String, i64)> = conn
                .query_row(
                    "SELECT data_classification, is_tainted FROM conversations
                     WHERE tenant_id = ?1 AND user_id = ?2 AND id = ?3;",
                    params![tenant_w, user_w, conv_w],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let Some((cls_raw, tainted_raw)) = row else {
                return Err(StorageError::Domain(DomainError::Forbidden(format!(
                    "conversation `{conv_w}` not found or not owned by caller"
                ))));
            };
            let spillover_cnt: i64 = conn.query_row(
                "SELECT COUNT(*) FROM messages
                 WHERE tenant_id = ?1 AND conversation_id = ?2
                   AND role = 'system_marker' AND spillover_state IN ('PENDING', 'COMMITTED');",
                params![tenant_w, conv_w],
                |r| r.get(0),
            )?;
            if spillover_cnt > 0 && input_cls < DataClassification::Confidential {
                return Ok(VaultWriteOutcome::NeedsSpillover);
            }

            let conv_cls = parse_classification(&cls_raw)?;
            let conv_is_tainted = tainted_raw != 0;
            let next_is_tainted = conv_is_tainted || input_cls == DataClassification::Confidential;
            let next_msg_cls = if next_is_tainted {
                DataClassification::Confidential
            } else {
                input_cls
            };
            let next_conv_cls = conv_cls.max(next_msg_cls);
            let msg_cls_sql = classification_to_vault_sql(next_msg_cls);
            let conv_cls_sql = classification_to_vault_sql(next_conv_cls);
            let tainted_int: i64 = i64::from(next_is_tainted);

            let (kv, dek) = load_active_aead_dek(conn, &tenant_w, &kek_w)?;
            let content_enc = encrypt_field(
                &dek,
                &tenant_w,
                "messages",
                &msg_w,
                "content_enc",
                kv,
                content_w.as_bytes(),
            )?;

            conn.execute(
                "UPDATE conversations
                 SET data_classification = ?1,
                     is_tainted = CASE WHEN ?2 = 1 THEN 1 ELSE is_tainted END,
                     updated_at = CASE WHEN ?3 > updated_at THEN ?3 ELSE updated_at END
                 WHERE tenant_id = ?4 AND user_id = ?5 AND id = ?6;",
                params![conv_cls_sql, tainted_int, now_w, tenant_w, user_w, conv_w],
            )?;
            conn.execute(
                "INSERT INTO messages(
                    id, tenant_id, conversation_id, role, spillover_state,
                    data_classification, is_tainted, key_version, content_enc,
                    model_used, created_at
                ) VALUES (?1, ?2, ?3, ?4, NULL, ?5, ?6, ?7, ?8, ?9, ?10);",
                params![
                    msg_w,
                    tenant_w,
                    conv_w,
                    role_w,
                    msg_cls_sql,
                    tainted_int,
                    i64::from(kv),
                    content_enc,
                    model_w,
                    now_w
                ],
            )?;
            Ok(VaultWriteOutcome::Inserted(MessageRecord {
                message_id: msg_w,
                conversation_id: conv_w,
                role: role_w,
                content: content_w,
                data_classification: next_msg_cls,
                is_tainted: next_is_tainted,
                model_used: model_w,
                is_ephemeral: false,
                created_at: now_w,
            }))
        })();
        match res {
            Ok(out) => {
                conn.execute_batch("COMMIT;")?;
                Ok(out)
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK;");
                Err(e)
            }
        }
    })?;

    match outcome {
        VaultWriteOutcome::Inserted(rec) => Ok(rec),
        VaultWriteOutcome::NeedsSpillover => {
            // A concurrent spillover committed between the pre-check and BEGIN IMMEDIATE:
            // route cleanly to ephemeral so taint is never laundered.
            let ephem_msg_id = random_id("msg_eph_")?;
            let ephem_content_enc = encrypt_field(
                &active_dek,
                &tenant,
                "ephem_messages",
                &ephem_msg_id,
                "content_enc",
                active_kv,
                content.as_bytes(),
            )?;
            let tenant_e = tenant.clone();
            let user_e = user.clone();
            let conv_e = conv_id.clone();
            let msg_e = ephem_msg_id.clone();
            let role_e = role.clone();
            let model_e = model_used.clone();
            let now_e = now.clone();
            let exp_e = expires_at;
            pool.with_ephemeral(move |ephem_conn| {
                let existing_owner: Option<(String, String)> = ephem_conn
                    .query_row(
                        "SELECT tenant_id, user_id FROM ephem_conversations WHERE id = ?1;",
                        params![conv_e],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?;
                if let Some((et, eu)) = existing_owner
                    && (et != tenant_e || eu != user_e)
                {
                    return Err(StorageError::Domain(DomainError::Forbidden(format!(
                        "ephemeral conversation `{conv_e}` owned by different tenant/user"
                    ))));
                }
                ephem_conn.execute(
                    "INSERT INTO ephem_conversations(
                        id, tenant_id, user_id, origin_type, key_version,
                        expires_at, created_at, updated_at
                    ) VALUES (?1, ?2, ?3, 'TAINT_SPILLOVER', ?4, ?5, ?6, ?6)
                    ON CONFLICT(id) DO UPDATE SET updated_at = CASE
                        WHEN excluded.updated_at > ephem_conversations.updated_at THEN excluded.updated_at
                        ELSE ephem_conversations.updated_at
                    END;",
                    params![conv_e, tenant_e, user_e, i64::from(active_kv), exp_e, now_e],
                )?;
                ephem_conn.execute(
                    "INSERT INTO ephem_messages(
                        id, conversation_id, tenant_id, role, content_enc,
                        key_version, model_used, expires_at, created_at
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9);",
                    params![
                        msg_e,
                        conv_e,
                        tenant_e,
                        role_e,
                        ephem_content_enc,
                        i64::from(active_kv),
                        model_e,
                        exp_e,
                        now_e
                    ],
                )?;
                Ok(())
            })?;
            let tenant_u = tenant;
            let user_u = user;
            let conv_u = conv_id.clone();
            let now_u = now.clone();
            pool.write_high_priority_sync(move |vault_conn| {
                let _ = vault_conn.execute(
                    "UPDATE conversations
                     SET updated_at = CASE WHEN ?1 > updated_at THEN ?1 ELSE updated_at END
                     WHERE tenant_id = ?2 AND user_id = ?3 AND id = ?4;",
                    params![now_u, tenant_u, user_u, conv_u],
                )?;
                Ok(())
            })?;
            Ok(MessageRecord {
                message_id: ephem_msg_id,
                conversation_id: conv_id,
                role,
                content,
                data_classification: input_cls,
                is_tainted: true,
                model_used,
                is_ephemeral: true,
                created_at: now,
            })
        }
    }
}

/// Chronologically merges vault and ephemeral messages for a conversation owned by the caller.
pub fn list_conversation_messages(
    pool: &DualStoragePool,
    ctx: &ScopedUserCtx,
    seed_512: &[u8; 64],
    conversation_id: &str,
    cursor: Option<&str>,
    limit: usize,
) -> Result<Page<MessageRecord>, StorageError> {
    let clamped = limit.clamp(1, MAX_MESSAGE_PAGE_LIMIT);
    let parsed_cursor = split_cursor(cursor)?;
    let tenant = ctx.tenant_id().as_str();
    let user = ctx.owner_user_id().as_str();
    let app_kek = Zeroizing::new(derive_app_aead_kek(seed_512, tenant)?);

    // 1. Verify ownership and load vault messages (excluding internal system_marker rows).
    let (mut merged, dek_cache_from_vault): (
        Vec<MessageRecord>,
        BTreeMap<u32, Zeroizing<[u8; 32]>>,
    ) = pool.read_vault_interactive(|conn| {
        let exists: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM conversations
                     WHERE tenant_id = ?1 AND user_id = ?2 AND id = ?3;",
                params![tenant, user, conversation_id],
                |r| r.get(0),
            )
            .optional()?;
        if exists.is_none() {
            return Err(StorageError::Domain(DomainError::Forbidden(format!(
                "conversation `{conversation_id}` not found or not owned by caller"
            ))));
        }

        let mut stmt = conn.prepare(
            "SELECT id, role, data_classification, is_tainted, key_version,
                        content_enc, model_used, created_at
                 FROM messages
                 WHERE tenant_id = ?1 AND conversation_id = ?2 AND role != 'system_marker'
                 ORDER BY created_at ASC, id ASC;",
        )?;
        let rows = stmt
            .query_map(params![tenant, conversation_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, Vec<u8>>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    r.get::<_, String>(7)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;

        let mut cache: BTreeMap<u32, Zeroizing<[u8; 32]>> = BTreeMap::new();
        let mut out = Vec::with_capacity(rows.len());
        for (id, role, cls_raw, tainted_raw, kv_raw, ct, model_used, created_at) in rows {
            let kv = parse_key_version(kv_raw)?;
            let dek = load_cached_dek(conn, tenant, &app_kek, kv, &mut cache)?;
            let content = decrypt_field_utf8(dek, tenant, "messages", &id, "content_enc", kv, &ct)?;
            out.push(MessageRecord {
                message_id: id,
                conversation_id: conversation_id.to_owned(),
                role,
                content,
                data_classification: parse_classification(&cls_raw)?,
                is_tainted: tainted_raw != 0,
                model_used,
                is_ephemeral: false,
                created_at,
            });
        }
        Ok((out, cache))
    })?;

    // 2. Load ephemeral messages belonging to this tenant/user/conversation.
    type EphemMsgRow = (String, String, Vec<u8>, i64, Option<String>, String);
    let ephem_rows: Vec<EphemMsgRow> = pool.with_ephemeral(|conn| {
        let mut stmt = conn.prepare(
            "SELECT m.id, m.role, m.content_enc, m.key_version, m.model_used, m.created_at
                 FROM ephem_messages m
                 JOIN ephem_conversations c
                   ON c.tenant_id = m.tenant_id AND c.id = m.conversation_id
                 WHERE m.tenant_id = ?1 AND c.user_id = ?2 AND m.conversation_id = ?3
                 ORDER BY m.created_at ASC, m.id ASC;",
        )?;
        let rows = stmt
            .query_map(params![tenant, user, conversation_id], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    })?;

    if !ephem_rows.is_empty() {
        let mut dek_cache = dek_cache_from_vault;
        let missing_kvs: Vec<u32> = ephem_rows
            .iter()
            .filter_map(|(_, _, _, kv_raw, _, _)| parse_key_version(*kv_raw).ok())
            .filter(|kv| !dek_cache.contains_key(kv))
            .collect();
        if !missing_kvs.is_empty() {
            pool.read_vault_interactive(|conn| {
                for kv in missing_kvs {
                    let _ = load_cached_dek(conn, tenant, &app_kek, kv, &mut dek_cache)?;
                }
                Ok(())
            })?;
        }
        for (id, role, ct, kv_raw, model_used, created_at) in ephem_rows {
            let kv = parse_key_version(kv_raw)?;
            let dek = dek_cache.get(&kv).map(|z| &**z).ok_or_else(|| {
                StorageError::Integrity(format!(
                    "missing AEAD_DEK key_version {kv} for ephemeral message"
                ))
            })?;
            let content =
                decrypt_field_utf8(dek, tenant, "ephem_messages", &id, "content_enc", kv, &ct)?;
            merged.push(MessageRecord {
                message_id: id,
                conversation_id: conversation_id.to_owned(),
                role,
                content,
                data_classification: DataClassification::Terceros,
                is_tainted: true,
                model_used,
                is_ephemeral: true,
                created_at,
            });
        }
    }

    // 3. Deterministic chronological ordering + cursor slice.
    merged.sort_by(|a, b| {
        a.created_at
            .cmp(&b.created_at)
            .then_with(|| a.message_id.cmp(&b.message_id))
    });
    if let Some((c_ts, c_id)) = parsed_cursor {
        merged.retain(|m| m.created_at > c_ts || (m.created_at == c_ts && m.message_id > c_id));
    }
    let has_more = merged.len() > clamped;
    merged.truncate(clamped);
    let next_cursor = if has_more {
        merged
            .last()
            .map(|m| format!("{}|{}", m.created_at, m.message_id))
    } else {
        None
    };

    Ok(Page {
        items: merged,
        next_cursor,
    })
}

/// Forks a clean `PERSONAL` conversation (`is_tainted = 0`, 0 messages, no inherited title/summary)
/// linked via `parent_conversation_id` after verifying caller ownership.
pub fn fork_clean_conversation(
    pool: &DualStoragePool,
    ctx: &ScopedUserCtx,
    seed_512: &[u8; 64],
    source_conversation_id: &str,
    clock: &dyn Clock,
) -> Result<ConversationRecord, StorageError> {
    let tenant = ctx.tenant_id().as_str().to_owned();
    let user = ctx.owner_user_id().as_str().to_owned();
    let src_id = source_conversation_id.to_owned();
    let child_id = random_id("conv_vlt_")?;
    let now = format_rfc3339_utc(clock)?;
    let _ = seed_512;

    pool.write_high_priority_sync(move |conn| {
        conn.execute_batch("BEGIN IMMEDIATE;")?;
        let res: Result<ConversationRecord, StorageError> = (|| {
            let src_lang: Option<String> = conn
                .query_row(
                    "SELECT language FROM conversations
                     WHERE tenant_id = ?1 AND user_id = ?2 AND id = ?3;",
                    params![tenant, user, src_id],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(language) = src_lang else {
                return Err(StorageError::Domain(DomainError::Forbidden(format!(
                    "conversation `{src_id}` not found or not owned by caller"
                ))));
            };
            let active_kv_raw: i64 = conn.query_row(
                "SELECT active_key_version FROM tenants WHERE id = ?1;",
                params![tenant],
                |r| r.get(0),
            )?;
            let kv = parse_key_version(active_kv_raw)?;
            conn.execute(
                "INSERT INTO conversations(
                    id, tenant_id, user_id, parent_conversation_id, data_classification,
                    title_enc, language, compacted_summary_enc, is_tainted, key_version,
                    created_at, updated_at
                ) VALUES (?1, ?2, ?3, ?4, 'PERSONAL', NULL, ?5, NULL, 0, ?6, ?7, ?7);",
                params![child_id, tenant, user, src_id, language, i64::from(kv), now],
            )?;
            Ok(ConversationRecord {
                conversation_id: child_id,
                tenant_id: tenant,
                user_id: user,
                parent_conversation_id: Some(src_id),
                data_classification: DataClassification::Personal,
                title: None,
                language,
                is_tainted: false,
                created_at: now.clone(),
                updated_at: now,
            })
        })();
        match res {
            Ok(rec) => {
                conn.execute_batch("COMMIT;")?;
                Ok(rec)
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK;");
                Err(e)
            }
        }
    })
}

/// Creates a clean quarantined memory (`is_tainted = 0`), rejecting tainted source conversations.
pub fn create_memory(
    pool: &DualStoragePool,
    ctx: &ScopedUserCtx,
    seed_512: &[u8; 64],
    input: &CreateMemoryInput,
    clock: &dyn Clock,
) -> Result<MemoryRecord, StorageError> {
    validate_memory_category(&input.category)?;
    let tenant = ctx.tenant_id().as_str().to_owned();
    let user = ctx.owner_user_id().as_str().to_owned();
    let category = input.category.clone();
    let content = input.content.clone();
    let source_conv = input.source_conversation_id.clone();
    let verified = input.user_verified;
    let mem_id = random_id("mem_vlt_")?;
    let now = format_rfc3339_utc(clock)?;
    let app_kek = Zeroizing::new(derive_app_aead_kek(seed_512, &tenant)?);

    pool.write_high_priority_sync(move |conn| {
        conn.execute_batch("BEGIN IMMEDIATE;")?;
        let res: Result<MemoryRecord, StorageError> = (|| {
            if let Some(ref src_id) = source_conv {
                let tainted_opt: Option<i64> = conn
                    .query_row(
                        "SELECT is_tainted FROM conversations
                         WHERE tenant_id = ?1 AND user_id = ?2 AND id = ?3;",
                        params![tenant, user, src_id],
                        |r| r.get(0),
                    )
                    .optional()?;
                match tainted_opt {
                    None => {
                        return Err(StorageError::Domain(DomainError::Forbidden(format!(
                            "source conversation `{src_id}` not found or not owned by caller"
                        ))));
                    }
                    Some(t) if t != 0 => {
                        return Err(StorageError::Domain(DomainError::TaintViolation {
                            operation: "memory.create_from_tainted_conversation",
                        }));
                    }
                    Some(_) => {}
                }
            }
            let (kv, dek) = load_active_aead_dek(conn, &tenant, &app_kek)?;
            let fact_enc = encrypt_field(
                &dek,
                &tenant,
                "user_profile_memories",
                &mem_id,
                "fact_summary_enc",
                kv,
                content.as_bytes(),
            )?;
            conn.execute(
                "INSERT INTO user_profile_memories(
                    id, tenant_id, user_id, category, data_classification,
                    is_tainted, key_version, fact_summary_enc, confidence_bps,
                    source_conversation_id, user_verified, updated_at
                ) VALUES (?1, ?2, ?3, ?4, 'PERSONAL', 0, ?5, ?6, ?7, ?8, ?9, ?10);",
                params![
                    mem_id,
                    tenant,
                    user,
                    category,
                    i64::from(kv),
                    fact_enc,
                    DEFAULT_MEMORY_CONFIDENCE_BPS,
                    source_conv,
                    i64::from(verified),
                    now
                ],
            )?;
            Ok(MemoryRecord {
                memory_id: mem_id,
                tenant_id: tenant,
                user_id: user,
                category,
                content,
                data_classification: DataClassification::Personal,
                source_conversation_id: source_conv,
                confirmed: verified,
                confidence_bps: DEFAULT_MEMORY_CONFIDENCE_BPS,
                updated_at: now,
            })
        })();
        match res {
            Ok(rec) => {
                conn.execute_batch("COMMIT;")?;
                Ok(rec)
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK;");
                Err(e)
            }
        }
    })
}

/// Cursor-paginated listing of the caller's personal memories (`ORDER BY updated_at DESC, id DESC`).
pub fn list_memories(
    pool: &DualStoragePool,
    ctx: &ScopedUserCtx,
    seed_512: &[u8; 64],
    cursor: Option<&str>,
    limit: usize,
) -> Result<Page<MemoryRecord>, StorageError> {
    let clamped = limit.clamp(1, MAX_PAGE_LIMIT);
    let fetch_limit = (clamped + 1) as i64;
    let parsed_cursor = split_cursor(cursor)?;
    let tenant = ctx.tenant_id().as_str();
    let user = ctx.owner_user_id().as_str();
    let app_kek = Zeroizing::new(derive_app_aead_kek(seed_512, tenant)?);

    pool.read_vault_interactive(|conn| {
        type MemRow = (
            String,
            String,
            String,
            i64,
            Vec<u8>,
            i64,
            Option<String>,
            i64,
            String,
        );
        let raw_rows: Vec<MemRow> = match parsed_cursor {
            Some((c_ts, c_id)) => {
                let mut stmt = conn.prepare(
                    "SELECT id, category, data_classification, key_version, fact_summary_enc,
                            confidence_bps, source_conversation_id, user_verified, updated_at
                     FROM user_profile_memories
                     WHERE tenant_id = ?1 AND user_id = ?2
                       AND (updated_at < ?3 OR (updated_at = ?3 AND id < ?4))
                     ORDER BY updated_at DESC, id DESC
                     LIMIT ?5;",
                )?;
                stmt.query_map(params![tenant, user, c_ts, c_id, fetch_limit], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                        r.get(8)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?
            }
            None => {
                let mut stmt = conn.prepare(
                    "SELECT id, category, data_classification, key_version, fact_summary_enc,
                            confidence_bps, source_conversation_id, user_verified, updated_at
                     FROM user_profile_memories
                     WHERE tenant_id = ?1 AND user_id = ?2
                     ORDER BY updated_at DESC, id DESC
                     LIMIT ?3;",
                )?;
                stmt.query_map(params![tenant, user, fetch_limit], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                        r.get(8)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?
            }
        };

        let has_more = raw_rows.len() > clamped;
        let mut dek_cache: BTreeMap<u32, Zeroizing<[u8; 32]>> = BTreeMap::new();
        let mut items = Vec::with_capacity(raw_rows.len().min(clamped));
        for (
            id,
            category,
            cls_raw,
            kv_raw,
            ct,
            confidence_bps,
            source_conversation_id,
            verified_raw,
            updated_at,
        ) in raw_rows.into_iter().take(clamped)
        {
            let kv = parse_key_version(kv_raw)?;
            let dek = load_cached_dek(conn, tenant, &app_kek, kv, &mut dek_cache)?;
            let content = decrypt_field_utf8(
                dek,
                tenant,
                "user_profile_memories",
                &id,
                "fact_summary_enc",
                kv,
                &ct,
            )?;
            items.push(MemoryRecord {
                memory_id: id,
                tenant_id: tenant.to_owned(),
                user_id: user.to_owned(),
                category,
                content,
                data_classification: parse_classification(&cls_raw)?,
                source_conversation_id,
                confirmed: verified_raw != 0,
                confidence_bps,
                updated_at,
            });
        }
        let next_cursor = if has_more {
            items
                .last()
                .map(|m| format!("{}|{}", m.updated_at, m.memory_id))
        } else {
            None
        };
        Ok(Page { items, next_cursor })
    })
}

/// Updates content and confirmation flag of a memory owned by the caller.
pub fn update_memory(
    pool: &DualStoragePool,
    ctx: &ScopedUserCtx,
    seed_512: &[u8; 64],
    memory_id: &str,
    content: &str,
    confirmed: bool,
    clock: &dyn Clock,
) -> Result<MemoryRecord, StorageError> {
    let tenant = ctx.tenant_id().as_str().to_owned();
    let user = ctx.owner_user_id().as_str().to_owned();
    let mem_id = memory_id.to_owned();
    let new_content = content.to_owned();
    let now = format_rfc3339_utc(clock)?;
    let app_kek = Zeroizing::new(derive_app_aead_kek(seed_512, &tenant)?);

    pool.write_high_priority_sync(move |conn| {
        conn.execute_batch("BEGIN IMMEDIATE;")?;
        let res: Result<MemoryRecord, StorageError> = (|| {
            let existing: Option<(String, String, i64, Option<String>)> = conn
                .query_row(
                    "SELECT category, data_classification, confidence_bps, source_conversation_id
                     FROM user_profile_memories
                     WHERE tenant_id = ?1 AND user_id = ?2 AND id = ?3;",
                    params![tenant, user, mem_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()?;
            let Some((category, cls_raw, confidence_bps, source_conversation_id)) = existing else {
                return Err(StorageError::Domain(DomainError::Forbidden(format!(
                    "memory `{mem_id}` not found or not owned by caller"
                ))));
            };
            let (kv, dek) = load_active_aead_dek(conn, &tenant, &app_kek)?;
            let fact_enc = encrypt_field(
                &dek,
                &tenant,
                "user_profile_memories",
                &mem_id,
                "fact_summary_enc",
                kv,
                new_content.as_bytes(),
            )?;
            let updated = conn.execute(
                "UPDATE user_profile_memories
                 SET fact_summary_enc = ?1, user_verified = ?2, key_version = ?3, updated_at = ?4
                 WHERE tenant_id = ?5 AND user_id = ?6 AND id = ?7;",
                params![
                    fact_enc,
                    i64::from(confirmed),
                    i64::from(kv),
                    now,
                    tenant,
                    user,
                    mem_id
                ],
            )?;
            if updated != 1 {
                return Err(StorageError::Domain(DomainError::Forbidden(format!(
                    "memory `{mem_id}` not found or not owned by caller"
                ))));
            }
            Ok(MemoryRecord {
                memory_id: mem_id,
                tenant_id: tenant,
                user_id: user,
                category,
                content: new_content,
                data_classification: parse_classification(&cls_raw)?,
                source_conversation_id,
                confirmed,
                confidence_bps,
                updated_at: now,
            })
        })();
        match res {
            Ok(rec) => {
                conn.execute_batch("COMMIT;")?;
                Ok(rec)
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK;");
                Err(e)
            }
        }
    })
}

/// Deletes a memory owned by the caller (rejects cross-user/cross-tenant with `Forbidden`).
pub fn delete_memory(
    pool: &DualStoragePool,
    ctx: &ScopedUserCtx,
    memory_id: &str,
) -> Result<(), StorageError> {
    let tenant = ctx.tenant_id().as_str().to_owned();
    let user = ctx.owner_user_id().as_str().to_owned();
    let mem_id = memory_id.to_owned();
    pool.write_high_priority_sync(move |conn| {
        let deleted = conn.execute(
            "DELETE FROM user_profile_memories
             WHERE tenant_id = ?1 AND user_id = ?2 AND id = ?3;",
            params![tenant, user, mem_id],
        )?;
        if deleted != 1 {
            return Err(StorageError::Domain(DomainError::Forbidden(format!(
                "memory `{mem_id}` not found or not owned by caller"
            ))));
        }
        Ok(())
    })
}

/// Creates or updates a context rule, validating autonomy level and `quiet_hours_json`,
/// enforcing `OWNER` floor rules against `ADMIN`/`MEMBER`/`AUDITOR` and `ADMIN` floor rules
/// against `MEMBER`/`AUDITOR`, rejecting unknown caller-supplied `rule_id`s (zero PK oracle),
/// and preserving existing fields when empty/`None` on update.
pub fn upsert_rule(
    pool: &DualStoragePool,
    ctx: &ScopedUserCtx,
    actor_role: UserRole,
    seed_512: &[u8; 64],
    input: &UpsertRuleInput,
    clock: &dyn Clock,
) -> Result<RuleRecord, StorageError> {
    let raw_scope = input.capability_scope.trim().to_owned();
    if raw_scope.len() > MAX_RULE_SCOPE_LEN {
        return Err(StorageError::InvalidArgument(
            "capability_scope must be <= 128 chars".to_owned(),
        ));
    }
    if input.rule_id.is_none() && raw_scope.is_empty() {
        return Err(StorageError::InvalidArgument(
            "capability_scope must be non-empty and <= 128 chars".to_owned(),
        ));
    }
    let requested_rank = autonomy_rank(&input.max_autonomy_level)?;
    let max_autonomy = input.max_autonomy_level.clone();
    if let Some(ref qh) = input.quiet_hours_json {
        let _: serde_json::Value = serde_json::from_str(qh)?;
    }
    let requested_tone = input
        .preferred_tone
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    let tenant = ctx.tenant_id().as_str().to_owned();
    let user = ctx.owner_user_id().as_str().to_owned();
    let target_rule_id = input.rule_id.clone();
    let custom_instructions = input.custom_instructions.clone();
    let quiet_hours_json = input.quiet_hours_json.clone();
    let now = format_rfc3339_utc(clock)?;
    let app_kek = Zeroizing::new(derive_app_aead_kek(seed_512, &tenant)?);

    pool.write_high_priority_sync(move |conn| {
        conn.execute_batch("BEGIN IMMEDIATE;")?;
        let res: Result<RuleRecord, StorageError> = (|| {
            let check_floor_rules = |effective_scope: &str| -> Result<(), StorageError> {
                if actor_role == UserRole::Owner {
                    return Ok(());
                }
                // Enforce OWNER floor rules against ADMIN, MEMBER, and AUDITOR.
                // Enforce ADMIN floor rules against MEMBER and AUDITOR.
                let floor_sql = if actor_role == UserRole::Admin {
                    "SELECT r.max_autonomy_level
                     FROM user_context_rules r
                     JOIN users u ON u.tenant_id = r.tenant_id AND u.id = r.owner_user_id
                     WHERE r.tenant_id = ?1
                       AND r.capability_scope = ?2
                       AND u.role = 'OWNER';"
                } else {
                    "SELECT r.max_autonomy_level
                     FROM user_context_rules r
                     JOIN users u ON u.tenant_id = r.tenant_id AND u.id = r.owner_user_id
                     WHERE r.tenant_id = ?1
                       AND r.capability_scope = ?2
                       AND u.role IN ('OWNER', 'ADMIN');"
                };
                let mut stmt = conn.prepare(floor_sql)?;
                let floors = stmt
                    .query_map(params![tenant, effective_scope], |r| r.get::<_, String>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                for floor_level in floors {
                    if requested_rank > autonomy_rank(&floor_level)? {
                        return Err(StorageError::Domain(DomainError::Forbidden(format!(
                            "role {actor_role:?} cannot relax corporate floor rule `{floor_level}` on scope `{effective_scope}`"
                        ))));
                    }
                }
                Ok(())
            };

            let (kv, dek) = load_active_aead_dek(conn, &tenant, &app_kek)?;

            if let Some(ref existing_id) = target_rule_id {
                type ExistingRuleRow = (String, String, String, Vec<u8>, String, i64, String);
                let existing: Option<ExistingRuleRow> = conn
                    .query_row(
                        "SELECT r.owner_user_id, r.capability_scope, r.preferred_tone,
                                r.custom_instructions_enc, r.max_autonomy_level,
                                r.key_version, u.role
                         FROM user_context_rules r
                         JOIN users u ON u.tenant_id = r.tenant_id AND u.id = r.owner_user_id
                         WHERE r.tenant_id = ?1 AND r.id = ?2;",
                        params![tenant, existing_id],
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
                let Some((
                    owner_id,
                    existing_scope,
                    existing_tone,
                    existing_instr_enc,
                    existing_level,
                    existing_kv_raw,
                    owner_role_raw,
                )) = existing
                else {
                    // Fail closed: never fall through to INSERT with a caller-supplied PK.
                    return Err(StorageError::Domain(DomainError::Forbidden(
                        "rule not found or not modifiable by caller".to_owned(),
                    )));
                };

                let owner_role = parse_user_role(&owner_role_raw)?;
                if owner_id != user {
                    if owner_role == UserRole::Owner && actor_role != UserRole::Owner {
                        return Err(StorageError::Domain(DomainError::Forbidden(
                            "cannot modify or relax an OWNER rule".to_owned(),
                        )));
                    }
                    if matches!(owner_role, UserRole::Owner | UserRole::Admin)
                        && !matches!(actor_role, UserRole::Owner | UserRole::Admin)
                    {
                        return Err(StorageError::Domain(DomainError::Forbidden(
                            "cannot modify or relax an OWNER/ADMIN rule".to_owned(),
                        )));
                    }
                    can_manage_user(actor_role, owner_role).map_err(StorageError::Domain)?;
                    if matches!(owner_role, UserRole::Owner | UserRole::Admin)
                        && requested_rank > autonomy_rank(&existing_level)?
                    {
                        return Err(StorageError::Domain(DomainError::Forbidden(format!(
                            "cannot relax floor rule from `{existing_level}` to `{max_autonomy}`"
                        ))));
                    }
                }

                let effective_scope = if raw_scope.is_empty() {
                    existing_scope
                } else {
                    raw_scope
                };
                check_floor_rules(&effective_scope)?;

                let effective_tone = requested_tone.unwrap_or(existing_tone);
                let effective_instructions = if custom_instructions.is_empty() {
                    let existing_kv = parse_key_version(existing_kv_raw)?;
                    let existing_dek =
                        load_aead_dek_by_version(conn, &tenant, &app_kek, existing_kv)?;
                    decrypt_field_utf8(
                        &existing_dek,
                        &tenant,
                        "user_context_rules",
                        existing_id,
                        "custom_instructions_enc",
                        existing_kv,
                        &existing_instr_enc,
                    )?
                } else {
                    custom_instructions
                };

                let instr_enc = encrypt_field(
                    &dek,
                    &tenant,
                    "user_context_rules",
                    existing_id,
                    "custom_instructions_enc",
                    kv,
                    effective_instructions.as_bytes(),
                )?;
                conn.execute(
                    "UPDATE user_context_rules
                     SET capability_scope = ?1,
                         preferred_tone = ?2,
                         custom_instructions_enc = ?3,
                         quiet_hours_json = ?4,
                         max_autonomy_level = ?5,
                         key_version = ?6,
                         updated_at = ?7
                     WHERE tenant_id = ?8 AND id = ?9;",
                    params![
                        effective_scope,
                        effective_tone,
                        instr_enc,
                        quiet_hours_json,
                        max_autonomy,
                        i64::from(kv),
                        now,
                        tenant,
                        existing_id
                    ],
                )?;
                return Ok(RuleRecord {
                    rule_id: existing_id.clone(),
                    tenant_id: tenant,
                    owner_user_id: owner_id,
                    capability_scope: effective_scope,
                    max_autonomy_level: max_autonomy,
                    preferred_tone: effective_tone,
                    custom_instructions: effective_instructions,
                    quiet_hours_json,
                    updated_at: now,
                });
            }

            check_floor_rules(&raw_scope)?;
            let preferred_tone = requested_tone.unwrap_or_else(|| DEFAULT_RULE_TONE.to_owned());
            let new_id = random_id("rul_vlt_")?;
            let instr_enc = encrypt_field(
                &dek,
                &tenant,
                "user_context_rules",
                &new_id,
                "custom_instructions_enc",
                kv,
                custom_instructions.as_bytes(),
            )?;
            conn.execute(
                "INSERT INTO user_context_rules(
                    id, tenant_id, owner_user_id, capability_scope, target_hmac,
                    blind_key_version, target_label_enc, preferred_tone,
                    custom_instructions_enc, quiet_hours_json, max_autonomy_level,
                    key_version, updated_at
                ) VALUES (?1, ?2, ?3, ?4, NULL, 1, NULL, ?5, ?6, ?7, ?8, ?9, ?10);",
                params![
                    new_id,
                    tenant,
                    user,
                    raw_scope,
                    preferred_tone,
                    instr_enc,
                    quiet_hours_json,
                    max_autonomy,
                    i64::from(kv),
                    now
                ],
            )?;
            Ok(RuleRecord {
                rule_id: new_id,
                tenant_id: tenant,
                owner_user_id: user,
                capability_scope: raw_scope,
                max_autonomy_level: max_autonomy,
                preferred_tone,
                custom_instructions,
                quiet_hours_json,
                updated_at: now,
            })
        })();
        match res {
            Ok(rec) => {
                conn.execute_batch("COMMIT;")?;
                Ok(rec)
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK;");
                Err(e)
            }
        }
    })
}

/// Cursor-paginated listing of the caller's context rules (`ORDER BY updated_at DESC, id DESC`).
pub fn list_rules(
    pool: &DualStoragePool,
    ctx: &ScopedUserCtx,
    seed_512: &[u8; 64],
    cursor: Option<&str>,
    limit: usize,
) -> Result<Page<RuleRecord>, StorageError> {
    let clamped = limit.clamp(1, MAX_PAGE_LIMIT);
    let fetch_limit = (clamped + 1) as i64;
    let parsed_cursor = split_cursor(cursor)?;
    let tenant = ctx.tenant_id().as_str();
    let user = ctx.owner_user_id().as_str();
    let app_kek = Zeroizing::new(derive_app_aead_kek(seed_512, tenant)?);

    pool.read_vault_interactive(|conn| {
        type RuleRow = (
            String,
            String,
            String,
            Vec<u8>,
            Option<String>,
            String,
            i64,
            String,
        );
        let raw_rows: Vec<RuleRow> = match parsed_cursor {
            Some((c_ts, c_id)) => {
                let mut stmt = conn.prepare(
                    "SELECT id, capability_scope, preferred_tone, custom_instructions_enc,
                            quiet_hours_json, max_autonomy_level, key_version, updated_at
                     FROM user_context_rules
                     WHERE tenant_id = ?1 AND owner_user_id = ?2
                       AND (updated_at < ?3 OR (updated_at = ?3 AND id < ?4))
                     ORDER BY updated_at DESC, id DESC
                     LIMIT ?5;",
                )?;
                stmt.query_map(params![tenant, user, c_ts, c_id, fetch_limit], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?
            }
            None => {
                let mut stmt = conn.prepare(
                    "SELECT id, capability_scope, preferred_tone, custom_instructions_enc,
                            quiet_hours_json, max_autonomy_level, key_version, updated_at
                     FROM user_context_rules
                     WHERE tenant_id = ?1 AND owner_user_id = ?2
                     ORDER BY updated_at DESC, id DESC
                     LIMIT ?3;",
                )?;
                stmt.query_map(params![tenant, user, fetch_limit], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?
            }
        };

        let has_more = raw_rows.len() > clamped;
        let mut dek_cache: BTreeMap<u32, Zeroizing<[u8; 32]>> = BTreeMap::new();
        let mut items = Vec::with_capacity(raw_rows.len().min(clamped));
        for (
            id,
            capability_scope,
            preferred_tone,
            ct,
            quiet_hours_json,
            max_autonomy_level,
            kv_raw,
            updated_at,
        ) in raw_rows.into_iter().take(clamped)
        {
            let kv = parse_key_version(kv_raw)?;
            let dek = load_cached_dek(conn, tenant, &app_kek, kv, &mut dek_cache)?;
            let custom_instructions = decrypt_field_utf8(
                dek,
                tenant,
                "user_context_rules",
                &id,
                "custom_instructions_enc",
                kv,
                &ct,
            )?;
            items.push(RuleRecord {
                rule_id: id,
                tenant_id: tenant.to_owned(),
                owner_user_id: user.to_owned(),
                capability_scope,
                max_autonomy_level,
                preferred_tone,
                custom_instructions,
                quiet_hours_json,
                updated_at,
            });
        }
        let next_cursor = if has_more {
            items
                .last()
                .map(|r| format!("{}|{}", r.updated_at, r.rule_id))
        } else {
            None
        };
        Ok(Page { items, next_cursor })
    })
}

/// Deletes a rule owned by the caller (rejects cross-user/cross-tenant with `Forbidden`).
pub fn delete_rule(
    pool: &DualStoragePool,
    ctx: &ScopedUserCtx,
    rule_id: &str,
) -> Result<(), StorageError> {
    let tenant = ctx.tenant_id().as_str().to_owned();
    let user = ctx.owner_user_id().as_str().to_owned();
    let rid = rule_id.to_owned();
    pool.write_high_priority_sync(move |conn| {
        let deleted = conn.execute(
            "DELETE FROM user_context_rules
             WHERE tenant_id = ?1 AND owner_user_id = ?2 AND id = ?3;",
            params![tenant, user, rid],
        )?;
        if deleted != 1 {
            return Err(StorageError::Domain(DomainError::Forbidden(format!(
                "rule `{rid}` not found or not owned by caller"
            ))));
        }
        Ok(())
    })
}

/// Appends a zero-PII HMAC-chained `AI_ABUSE_REPORT` event to `security_audit_logs`.
pub fn record_ai_abuse_report(
    pool: &DualStoragePool,
    ctx: &ScopedUserCtx,
    seed_512: &[u8; 64],
    category: &str,
    trace_id: Option<&str>,
    note_0pii: Option<&str>,
    clock: &dyn Clock,
) -> Result<String, StorageError> {
    let clean_category = category.trim();
    if !ALLOWED_ABUSE_CATEGORIES.contains(&clean_category) {
        return Err(StorageError::InvalidArgument(format!(
            "invalid AI abuse report category `{clean_category}`"
        )));
    }
    let clean_trace_id = match trace_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(tid) if is_valid_trace_id_ref(tid) => Some(tid.to_owned()),
        Some(_) => {
            return Err(StorageError::InvalidArgument(
                "trace_id_ref must be 1..=128 ASCII chars in [A-Za-z0-9_-]".to_owned(),
            ));
        }
        None => None,
    };
    let trimmed_note = note_0pii.map(str::trim).filter(|s| !s.is_empty());
    let note_present = trimmed_note.is_some();
    let note_sha256: Option<String> = trimmed_note.map(|s| {
        let mut hasher = Sha256::new();
        hasher.update(s.as_bytes());
        hex::encode(hasher.finalize())
    });

    let report_id = random_id("abr_")?;
    let tenant = ctx.tenant_id().as_str().to_owned();
    let seed_copy = Zeroizing::new(*seed_512);
    let clock_millis = clock.now_unix_millis();
    let meta = serde_json::json!({
        "report_id": report_id,
        "category": clean_category,
        "trace_id": clean_trace_id,
        "note_present": note_present,
        "note_sha256": note_sha256,
    })
    .to_string();
    let report_id_ret = report_id;

    pool.write_high_priority_sync(move |conn| {
        let fixed_clock = FakeClock::new(clock_millis);
        conn.execute_batch("BEGIN IMMEDIATE;")?;
        let res = append_typed_audit_event_in_conn(
            conn,
            &tenant,
            "AI_ABUSE_REPORT",
            Some("L1"),
            &meta,
            &seed_copy,
            &fixed_clock,
        );
        match res {
            Ok(_audit_id) => {
                conn.execute_batch("COMMIT;")?;
                Ok(report_id_ret)
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK;");
                Err(e)
            }
        }
    })
}
