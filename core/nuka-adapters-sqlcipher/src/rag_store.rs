//! Encrypted hybrid RAG storage over dual SQLCipher databases (`nuka_vault.db` +
//! `nuka_ephemeral.db`) for Nuka v5.4.0 F1B Step 1.
//!
//! Security & determinism invariants:
//! - Zero `unsafe` code, zero SQL clock functions, zero `unwrap()`/`expect()` in non-test code.
//! - Every `*_enc` column uses AES-256-GCM under the tenant `AEAD_DEK` (unwrapped by
//!   `derive_app_aead_kek(seed_512, tenant_id)`), canonical `AadColumnContext`, and a fresh
//!   12-byte CSPRNG nonce (`ring::rand::SystemRandom`).
//! - `DataClassification::Terceros` writes strictly to `nuka_ephemeral.db`
//!   (`namespace = "terceros_temporal"`, non-empty `subject_hmac`, `expires_at > created_at`)
//!   with zero writes to `nuka_vault.db`.
//! - `DataClassification::Confidential` forces `is_tainted = true`.
//! - Vault chunks are ingested in bounded batches of `RAG_LOW_PRIORITY_BATCH_SIZE` (`50`) via
//!   `DualStoragePool::write_low_priority_sync`.
//! - Forensic deletion purges `vec0`, runs `wal_checkpoint(TRUNCATE)` + `incremental_vacuum(200)`,
//!   and logs a zero-PII `RAG_DOCUMENT_DELETED` audit event.

use std::collections::{BTreeMap, BTreeSet};

use nuka_domain::{DataClassification, DomainError, ScopedUserCtx};
use nuka_infra_common::crypto::aead::{
    AadColumnContext, DekWrapContext, decrypt_column_aead, encrypt_column_aead, unwrap_dek,
};
use nuka_infra_common::crypto::kdf::derive_app_aead_kek;
use nuka_ports::Clock;
use ring::rand::{SecureRandom, SystemRandom};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::audit::{append_typed_audit_event, append_typed_audit_event_in_conn};
use crate::chat_store::Page;
use crate::error::StorageError;
use crate::pool::{DualStoragePool, MAX_LOW_PRIORITY_CHUNKS_PER_TX};
use crate::pragmas::format_rfc3339_utc;
use crate::vector_fts::{
    EMBEDDING_DIM, RagChunkInput, insert_ephem_rag_chunk, insert_vault_rag_chunk,
    quantize_f32_to_i8_768, search_ephem_fts, search_ephem_vec, search_vault_fts, search_vault_vec,
};

/// Maximum number of RAG chunk inserts per low-priority transaction.
pub const RAG_LOW_PRIORITY_BATCH_SIZE: usize = MAX_LOW_PRIORITY_CHUNKS_PER_TX;

const MAX_PAGE_LIMIT: usize = 100;
const MAX_FTS5_QUERY_TERMS: usize = 32;

/// Input metadata for ingesting an encrypted document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngestDocumentInput {
    pub document_id: Option<String>,
    pub namespace: String,
    pub data_classification: DataClassification,
    pub is_tainted: bool,
    pub source_module: String,
    pub filename: String,
    pub sha256_hash: String,
    pub subject_hmac: Option<String>,
    pub blind_key_version: u32,
    pub expires_at: Option<String>,
}

/// Prepared plaintext chunk + 768-d `f32` embedding prior to encryption and quantization.
#[derive(Debug, Clone, PartialEq)]
pub struct IngestChunkPrepared {
    pub chunk_id: String,
    pub chunk_index: i64,
    pub page_number: Option<i64>,
    pub section_path: Option<String>,
    pub char_start: Option<i64>,
    pub char_end: Option<i64>,
    pub content: String,
    pub embedding: [f32; EMBEDDING_DIM],
}

/// Decrypted document summary returned by ingest and listing operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentSummaryRecord {
    pub document_id: String,
    pub tenant_id: String,
    pub owner_user_id: String,
    pub namespace: String,
    pub data_classification: DataClassification,
    pub is_tainted: bool,
    pub is_ephemeral: bool,
    pub source_module: String,
    pub filename: String,
    pub sha256_hash: String,
    pub chunk_count: i64,
    pub expires_at: Option<String>,
    pub created_at: String,
}

/// Decrypted RAG chunk returned by [`hybrid_search_encrypted`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecryptedRagChunkRecord {
    pub chunk_id: String,
    pub document_id: String,
    pub document_title: String,
    pub namespace: String,
    pub data_classification: DataClassification,
    pub is_tainted: bool,
    pub is_ephemeral: bool,
    pub chunk_index: i64,
    pub page_number: Option<i64>,
    pub section_path: Option<String>,
    pub content: String,
    pub expires_at: Option<String>,
}

/// Combined vector + FTS5 hits with decrypted non-expired chunk metadata.
#[derive(Debug, Clone, PartialEq)]
pub struct HybridSearchHits {
    pub vec_ids: Vec<String>,
    pub fts_ids: Vec<String>,
    pub top_vec_distance: Option<f64>,
    pub chunks: BTreeMap<String, DecryptedRagChunkRecord>,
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

fn classification_to_vault_sql(cls: DataClassification) -> Result<&'static str, StorageError> {
    match cls {
        DataClassification::Personal => Ok("PERSONAL"),
        DataClassification::Internal => Ok("INTERNAL"),
        DataClassification::Confidential => Ok("CONFIDENTIAL"),
        DataClassification::Terceros => Err(StorageError::InvalidArgument(
            "TERCEROS classification cannot be stored in nuka_vault.db".to_owned(),
        )),
    }
}

fn validate_vault_namespace(ns: &str) -> Result<(), StorageError> {
    match ns {
        "personal" | "trabajo" => Ok(()),
        other => Err(StorageError::InvalidArgument(format!(
            "invalid vault namespace `{other}`: expected `personal` or `trabajo`"
        ))),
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

/// Sanitizes an arbitrary user search string into safe quoted FTS5 terms,
/// stripping FTS5 operators (`AND`, `OR`, `NOT`, `NEAR`), wildcards, colons, quotes,
/// parentheses, and punctuation so untrusted input cannot trigger syntax errors.
pub fn sanitize_fts5_query(raw: &str) -> String {
    let mut terms: Vec<String> = Vec::new();
    let mut cur = String::new();

    let flush = |buf: &mut String, out: &mut Vec<String>| {
        if buf.is_empty() {
            return;
        }
        let upper = buf.to_ascii_uppercase();
        if !matches!(upper.as_str(), "AND" | "OR" | "NOT" | "NEAR")
            && out.len() < MAX_FTS5_QUERY_TERMS
        {
            out.push(format!("\"{buf}\""));
        }
        buf.clear();
    };

    for ch in raw.chars() {
        if ch.is_alphanumeric() || ch == '_' {
            cur.push(ch);
        } else {
            flush(&mut cur, &mut terms);
        }
    }
    flush(&mut cur, &mut terms);
    terms.join(" ")
}

/// Ingests an encrypted document and its chunks across vault (`personal`/`trabajo`) or
/// ephemeral (`terceros_temporal`) storage.
///
/// - Vault chunks are written in bounded batches of `RAG_LOW_PRIORITY_BATCH_SIZE` (50)
///   using `pool.write_low_priority_sync`.
/// - `DataClassification::Terceros` writes strictly to `nuka_ephemeral.db` (zero vault writes)
///   and fails closed without non-empty `subject_hmac` and future `expires_at`.
/// - `DataClassification::Confidential` forces `is_tainted = true`.
pub fn ingest_document_encrypted(
    pool: &DualStoragePool,
    ctx: &ScopedUserCtx,
    seed_512: &[u8; 64],
    clock: &dyn Clock,
    doc: &IngestDocumentInput,
    chunks: &[IngestChunkPrepared],
) -> Result<DocumentSummaryRecord, StorageError> {
    if doc.filename.trim().is_empty() {
        return Err(StorageError::InvalidArgument(
            "document filename must be non-empty".to_owned(),
        ));
    }
    if doc.source_module.trim().is_empty() {
        return Err(StorageError::InvalidArgument(
            "document source_module must be non-empty".to_owned(),
        ));
    }
    if doc.sha256_hash.len() != 64 || !doc.sha256_hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(StorageError::InvalidArgument(
            "document sha256_hash must be 64 hexadecimal characters".to_owned(),
        ));
    }

    let now = format_rfc3339_utc(clock)?;
    if let Some(ref exp) = doc.expires_at
        && exp <= &now
    {
        return Err(StorageError::InvalidArgument(
            "document expires_at must be strictly greater than current timestamp".to_owned(),
        ));
    }

    let tenant = ctx.tenant_id().as_str().to_owned();
    let owner = ctx.owner_user_id().as_str().to_owned();
    let app_kek = Zeroizing::new(derive_app_aead_kek(seed_512, &tenant)?);

    // Pre-quantize all embeddings up front to fail closed before opening any transaction.
    let mut quantized_embeddings: Vec<[i8; EMBEDDING_DIM]> = Vec::with_capacity(chunks.len());
    for ch in chunks {
        quantized_embeddings.push(quantize_f32_to_i8_768(&ch.embedding)?);
    }

    if doc.data_classification == DataClassification::Terceros {
        if doc.namespace != "terceros_temporal" {
            return Err(StorageError::InvalidArgument(
                "TERCEROS document must use namespace `terceros_temporal`".to_owned(),
            ));
        }
        let subject_hmac = doc
            .subject_hmac
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                StorageError::InvalidArgument(
                    "TERCEROS document requires non-empty subject_hmac".to_owned(),
                )
            })?
            .to_owned();
        let expires_at = doc
            .expires_at
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                StorageError::InvalidArgument("TERCEROS document requires expires_at".to_owned())
            })?
            .to_owned();

        let doc_id = match doc.document_id.clone() {
            Some(id) if !id.trim().is_empty() => id,
            _ => random_id("doc_eph_")?,
        };

        // Load active tenant AEAD_DEK from vault (read-only).
        let (kv, dek) =
            pool.read_vault_interactive(|conn| load_active_aead_dek(conn, &tenant, &app_kek))?;

        let filename_enc = encrypt_field(
            &dek,
            &tenant,
            "ephem_documents",
            &doc_id,
            "filename_enc",
            kv,
            doc.filename.as_bytes(),
        )?;

        let mut prepared_rows: Vec<RagChunkInput> = Vec::with_capacity(chunks.len());
        for (ch, emb) in chunks.iter().zip(quantized_embeddings) {
            let content_enc = encrypt_field(
                &dek,
                &tenant,
                "ephem_rag_chunks_meta",
                &ch.chunk_id,
                "content_enc",
                kv,
                ch.content.as_bytes(),
            )?;
            let section_path_enc = match ch.section_path.as_deref() {
                Some(sec) => Some(encrypt_field(
                    &dek,
                    &tenant,
                    "ephem_rag_chunks_meta",
                    &ch.chunk_id,
                    "section_path_enc",
                    kv,
                    sec.as_bytes(),
                )?),
                None => None,
            };
            prepared_rows.push(RagChunkInput {
                chunk_id: ch.chunk_id.clone(),
                document_id: doc_id.clone(),
                namespace: "terceros_temporal".to_owned(),
                data_classification: "TERCEROS".to_owned(),
                is_tainted: true,
                key_version: kv,
                chunk_index: ch.chunk_index,
                page_number: ch.page_number,
                section_path_enc,
                char_start: ch.char_start,
                char_end: ch.char_end,
                content_enc,
                tokens: ch.content.clone(),
                embedding: emb,
                subject_hmac: Some(subject_hmac.clone()),
                blind_key_version: doc.blind_key_version,
                expires_at: Some(expires_at.clone()),
                created_at: now.clone(),
            });
        }

        // Write ephem_documents + chunk batches strictly to nuka_ephemeral.db.
        pool.with_ephemeral(|conn| {
            conn.execute_batch("BEGIN IMMEDIATE;")?;
            let res: Result<(), StorageError> = (|| {
                conn.execute(
                    "INSERT INTO ephem_documents(
                        id, tenant_id, owner_user_id, namespace, source_module,
                        subject_hmac, blind_key_version, filename_enc, blob_path_enc,
                        sha256_hash, key_version, expires_at, created_at
                    ) VALUES (?1, ?2, ?3, 'terceros_temporal', ?4, ?5, ?6, ?7, NULL, ?8, ?9, ?10, ?11);",
                    params![
                        doc_id,
                        tenant,
                        owner,
                        doc.source_module,
                        subject_hmac,
                        i64::from(doc.blind_key_version),
                        filename_enc,
                        doc.sha256_hash,
                        i64::from(kv),
                        expires_at,
                        now,
                    ],
                )?;
                Ok(())
            })();
            match res {
                Ok(()) => {
                    conn.execute_batch("COMMIT;")?;
                    Ok(())
                }
                Err(err) => {
                    let _ = conn.execute_batch("ROLLBACK;");
                    Err(err)
                }
            }
        })?;

        for batch in prepared_rows.chunks(RAG_LOW_PRIORITY_BATCH_SIZE) {
            pool.with_ephemeral(|conn| {
                conn.execute_batch("BEGIN IMMEDIATE;")?;
                let res: Result<(), StorageError> = (|| {
                    for row in batch {
                        insert_ephem_rag_chunk(conn, ctx, row)?;
                    }
                    Ok(())
                })();
                match res {
                    Ok(()) => {
                        conn.execute_batch("COMMIT;")?;
                        Ok(())
                    }
                    Err(err) => {
                        let _ = conn.execute_batch("ROLLBACK;");
                        Err(err)
                    }
                }
            })?;
        }

        return Ok(DocumentSummaryRecord {
            document_id: doc_id,
            tenant_id: tenant,
            owner_user_id: owner,
            namespace: "terceros_temporal".to_owned(),
            data_classification: DataClassification::Terceros,
            is_tainted: true,
            is_ephemeral: true,
            source_module: doc.source_module.clone(),
            filename: doc.filename.clone(),
            sha256_hash: doc.sha256_hash.clone(),
            chunk_count: chunks.len() as i64,
            expires_at: Some(expires_at),
            created_at: now,
        });
    }

    // Vault path: PERSONAL / INTERNAL / CONFIDENTIAL.
    validate_vault_namespace(&doc.namespace)?;
    let cls_sql = classification_to_vault_sql(doc.data_classification)?;
    let is_tainted = doc.is_tainted || doc.data_classification == DataClassification::Confidential;
    let doc_id = match doc.document_id.clone() {
        Some(id) if !id.trim().is_empty() => id,
        _ => random_id("doc_vlt_")?,
    };

    // Load active tenant AEAD_DEK and insert document row on low-priority queue.
    let doc_id_ins = doc_id.clone();
    let tenant_ins = tenant.clone();
    let owner_ins = owner.clone();
    let ns_ins = doc.namespace.clone();
    let src_ins = doc.source_module.clone();
    let subj_ins = doc.subject_hmac.clone();
    let blind_kv = doc.blind_key_version;
    let filename_ins = doc.filename.clone();
    let sha_ins = doc.sha256_hash.clone();
    let exp_ins = doc.expires_at.clone();
    let now_ins = now.clone();
    let kek_ins = Zeroizing::new(*app_kek);

    let (kv, dek) = pool.write_low_priority_sync(move |conn| {
        let (kv, dek) = load_active_aead_dek(conn, &tenant_ins, &kek_ins)?;
        let filename_enc = encrypt_field(
            &dek,
            &tenant_ins,
            "documents",
            &doc_id_ins,
            "filename_enc",
            kv,
            filename_ins.as_bytes(),
        )?;
        conn.execute(
            "INSERT INTO documents(
                id, tenant_id, owner_user_id, namespace, data_classification,
                is_tainted, key_version, source_module, subject_hmac,
                blind_key_version, filename_enc, blob_path_enc, sha256_hash,
                expires_at, created_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, NULL, ?12, ?13, ?14);",
            params![
                doc_id_ins,
                tenant_ins,
                owner_ins,
                ns_ins,
                cls_sql,
                i64::from(is_tainted),
                i64::from(kv),
                src_ins,
                subj_ins,
                i64::from(blind_kv),
                filename_enc,
                sha_ins,
                exp_ins,
                now_ins,
            ],
        )?;
        Ok((kv, dek))
    })?;

    let mut prepared_rows: Vec<RagChunkInput> = Vec::with_capacity(chunks.len());
    for (ch, emb) in chunks.iter().zip(quantized_embeddings) {
        let content_enc = encrypt_field(
            &dek,
            &tenant,
            "rag_chunks_meta",
            &ch.chunk_id,
            "content_enc",
            kv,
            ch.content.as_bytes(),
        )?;
        let section_path_enc = match ch.section_path.as_deref() {
            Some(sec) => Some(encrypt_field(
                &dek,
                &tenant,
                "rag_chunks_meta",
                &ch.chunk_id,
                "section_path_enc",
                kv,
                sec.as_bytes(),
            )?),
            None => None,
        };
        prepared_rows.push(RagChunkInput {
            chunk_id: ch.chunk_id.clone(),
            document_id: doc_id.clone(),
            namespace: doc.namespace.clone(),
            data_classification: cls_sql.to_owned(),
            is_tainted,
            key_version: kv,
            chunk_index: ch.chunk_index,
            page_number: ch.page_number,
            section_path_enc,
            char_start: ch.char_start,
            char_end: ch.char_end,
            content_enc,
            tokens: ch.content.clone(),
            embedding: emb,
            subject_hmac: doc.subject_hmac.clone(),
            blind_key_version: doc.blind_key_version,
            expires_at: doc.expires_at.clone(),
            created_at: now.clone(),
        });
    }

    // Write bounded batches (<= 50 chunks/tx) via low-priority writer queue.
    for batch in prepared_rows.chunks(RAG_LOW_PRIORITY_BATCH_SIZE) {
        let batch_vec = batch.to_vec();
        let ctx_batch = ctx.clone();
        pool.write_low_priority_sync(move |conn| {
            conn.execute_batch("BEGIN IMMEDIATE;")?;
            let res: Result<(), StorageError> = (|| {
                for row in &batch_vec {
                    insert_vault_rag_chunk(conn, &ctx_batch, row)?;
                }
                Ok(())
            })();
            match res {
                Ok(()) => {
                    conn.execute_batch("COMMIT;")?;
                    Ok(())
                }
                Err(err) => {
                    let _ = conn.execute_batch("ROLLBACK;");
                    Err(err)
                }
            }
        })?;
    }

    Ok(DocumentSummaryRecord {
        document_id: doc_id,
        tenant_id: tenant,
        owner_user_id: owner,
        namespace: doc.namespace.clone(),
        data_classification: doc.data_classification,
        is_tainted,
        is_ephemeral: false,
        source_module: doc.source_module.clone(),
        filename: doc.filename.clone(),
        sha256_hash: doc.sha256_hash.clone(),
        chunk_count: chunks.len() as i64,
        expires_at: doc.expires_at.clone(),
        created_at: now,
    })
}

/// Lists documents strictly scoped to `ctx` with cursor pagination (`created_at|document_id`).
pub fn list_documents_scoped(
    pool: &DualStoragePool,
    ctx: &ScopedUserCtx,
    seed_512: &[u8; 64],
    include_ephemeral: bool,
    cursor: Option<&str>,
    limit: usize,
) -> Result<Page<DocumentSummaryRecord>, StorageError> {
    let clamped = limit.clamp(1, MAX_PAGE_LIMIT);
    let cursor_pair = split_cursor(cursor)?;
    let tenant = ctx.tenant_id().as_str();
    let owner = ctx.owner_user_id().as_str();
    let app_kek = Zeroizing::new(derive_app_aead_kek(seed_512, tenant)?);

    type VaultDocRow = (
        String,
        String,
        String,
        i64,
        i64,
        String,
        Vec<u8>,
        String,
        Option<String>,
        String,
        i64,
    );
    let mut records: Vec<DocumentSummaryRecord> = pool.read_vault_interactive(|conn| {
        let mut stmt = conn.prepare(
            "SELECT d.id, d.namespace, d.data_classification, d.is_tainted, d.key_version,
                    d.source_module, d.filename_enc, d.sha256_hash, d.expires_at, d.created_at,
                    (SELECT COUNT(*) FROM rag_chunks_meta m WHERE m.tenant_id = d.tenant_id AND m.document_id = d.id)
             FROM documents d
             WHERE d.tenant_id = ?1 AND d.owner_user_id = ?2
             ORDER BY d.created_at DESC, d.id DESC;",
        )?;
        let rows = stmt
            .query_map(params![tenant, owner], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, Vec<u8>>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, Option<String>>(8)?,
                    r.get::<_, String>(9)?,
                    r.get::<_, i64>(10)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<VaultDocRow>>>()?;

        let mut dek_cache: BTreeMap<u32, Zeroizing<[u8; 32]>> = BTreeMap::new();
        let mut out = Vec::with_capacity(rows.len());
        for (
            doc_id,
            ns,
            cls_raw,
            taint_raw,
            kv_raw,
            src,
            filename_enc,
            sha,
            expires_at,
            created_at,
            chunk_count,
        ) in rows
        {
            let kv = parse_key_version(kv_raw)?;
            let dek = load_cached_dek(conn, tenant, &app_kek, kv, &mut dek_cache)?;
            let filename = decrypt_field_utf8(
                dek,
                tenant,
                "documents",
                &doc_id,
                "filename_enc",
                kv,
                &filename_enc,
            )?;
            out.push(DocumentSummaryRecord {
                document_id: doc_id,
                tenant_id: tenant.to_owned(),
                owner_user_id: owner.to_owned(),
                namespace: ns,
                data_classification: parse_classification(&cls_raw)?,
                is_tainted: taint_raw != 0,
                is_ephemeral: false,
                source_module: src,
                filename,
                sha256_hash: sha,
                chunk_count,
                expires_at,
                created_at,
            });
        }
        Ok(out)
    })?;

    if include_ephemeral {
        type EphemDocRow = (
            String,
            String,
            String,
            Vec<u8>,
            String,
            i64,
            String,
            String,
            i64,
        );
        let ephem_raw: Vec<EphemDocRow> = pool.with_ephemeral(|conn| {
            let mut stmt = conn.prepare(
                "SELECT d.id, d.namespace, d.source_module, d.filename_enc, d.sha256_hash,
                        d.key_version, d.expires_at, d.created_at,
                        (SELECT COUNT(*) FROM ephem_rag_chunks_meta m WHERE m.tenant_id = d.tenant_id AND m.document_id = d.id)
                 FROM ephem_documents d
                 WHERE d.tenant_id = ?1 AND d.owner_user_id = ?2
                 ORDER BY d.created_at DESC, d.id DESC;",
            )?;
            let rows = stmt
                .query_map(params![tenant, owner], |r| {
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
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        })?;

        if !ephem_raw.is_empty() {
            pool.read_vault_interactive(|vault_conn| {
                let mut dek_cache: BTreeMap<u32, Zeroizing<[u8; 32]>> = BTreeMap::new();
                for (doc_id, ns, src, filename_enc, sha, kv_raw, expires_at, created_at, cnt) in
                    ephem_raw
                {
                    let kv = parse_key_version(kv_raw)?;
                    let dek = load_cached_dek(vault_conn, tenant, &app_kek, kv, &mut dek_cache)?;
                    let filename = decrypt_field_utf8(
                        dek,
                        tenant,
                        "ephem_documents",
                        &doc_id,
                        "filename_enc",
                        kv,
                        &filename_enc,
                    )?;
                    records.push(DocumentSummaryRecord {
                        document_id: doc_id,
                        tenant_id: tenant.to_owned(),
                        owner_user_id: owner.to_owned(),
                        namespace: ns,
                        data_classification: DataClassification::Terceros,
                        is_tainted: true,
                        is_ephemeral: true,
                        source_module: src,
                        filename,
                        sha256_hash: sha,
                        chunk_count: cnt,
                        expires_at: Some(expires_at),
                        created_at,
                    });
                }
                Ok(())
            })?;
        }
    }

    records.sort_by(|a, b| {
        b.created_at
            .cmp(&a.created_at)
            .then_with(|| b.document_id.cmp(&a.document_id))
    });

    if let Some((ref cur_ts, ref cur_id)) = cursor_pair {
        records.retain(|r| (&r.created_at, &r.document_id) < (cur_ts, cur_id));
    }

    let has_more = records.len() > clamped;
    records.truncate(clamped);
    let next_cursor = if has_more {
        records
            .last()
            .map(|last| format!("{}|{}", last.created_at, last.document_id))
    } else {
        None
    };

    Ok(Page {
        items: records,
        next_cursor,
    })
}

/// Executes hybrid vector (`vec0` INT8[768]) + sanitized FTS5 search strictly scoped to `ctx`
/// across the requested vault namespaces and optionally `nuka_ephemeral.db`.
/// Filters expired rows using `clock` and decrypts matching chunk payloads and titles.
#[allow(clippy::too_many_arguments)]
pub fn hybrid_search_encrypted(
    pool: &DualStoragePool,
    ctx: &ScopedUserCtx,
    seed_512: &[u8; 64],
    clock: &dyn Clock,
    namespaces: &[String],
    include_ephemeral: bool,
    query_text: &str,
    query_embedding: &[f32; EMBEDDING_DIM],
    top_k: usize,
) -> Result<HybridSearchHits, StorageError> {
    if top_k == 0 {
        return Ok(HybridSearchHits {
            vec_ids: Vec::new(),
            fts_ids: Vec::new(),
            top_vec_distance: None,
            chunks: BTreeMap::new(),
        });
    }
    if namespaces.len() > 2 {
        return Err(StorageError::InvalidArgument(
            "at most 2 vault namespaces are allowed".to_owned(),
        ));
    }
    let mut unique_namespaces: BTreeSet<&str> = BTreeSet::new();
    for ns in namespaces {
        validate_vault_namespace(ns)?;
        unique_namespaces.insert(ns.as_str());
    }

    let now = format_rfc3339_utc(clock)?;
    let q_emb = quantize_f32_to_i8_768(query_embedding)?;
    let fts_query = sanitize_fts5_query(query_text);
    let tenant = ctx.tenant_id().as_str();
    let owner = ctx.owner_user_id().as_str();
    let app_kek = Zeroizing::new(derive_app_aead_kek(seed_512, tenant)?);

    let mut vec_ranked: Vec<(f64, String)> = Vec::new();
    let mut fts_ordered: Vec<String> = Vec::new();
    let mut fts_seen: BTreeSet<String> = BTreeSet::new();
    let mut chunks: BTreeMap<String, DecryptedRagChunkRecord> = BTreeMap::new();

    // 1. Search vault namespaces via dedicated RAG reader.
    if !unique_namespaces.is_empty() {
        pool.read_vault_rag(|conn| {
            let mut hit_ids: BTreeSet<String> = BTreeSet::new();
            for ns in &unique_namespaces {
                let v_hits = search_vault_vec(conn, ctx, ns, &q_emb, top_k)?;
                for h in v_hits {
                    if h.distance.is_finite() {
                        vec_ranked.push((h.distance, h.chunk_id.clone()));
                        hit_ids.insert(h.chunk_id);
                    }
                }
                if !fts_query.is_empty() {
                    let f_hits = search_vault_fts(conn, ctx, ns, &fts_query, top_k)?;
                    for h in f_hits {
                        if fts_seen.insert(h.chunk_id.clone()) {
                            fts_ordered.push(h.chunk_id.clone());
                        }
                        hit_ids.insert(h.chunk_id);
                    }
                }
            }

            let mut dek_cache: BTreeMap<u32, Zeroizing<[u8; 32]>> = BTreeMap::new();
            type MetaRow = (
                String,
                String,
                String,
                i64,
                i64,
                i64,
                Option<i64>,
                Option<Vec<u8>>,
                Vec<u8>,
                Option<String>,
                Vec<u8>,
                i64,
                Option<String>,
            );
            for chunk_id in hit_ids {
                let row: Option<MetaRow> = conn
                    .query_row(
                        "SELECT m.document_id, m.namespace, m.data_classification, m.is_tainted,
                                m.key_version, m.chunk_index, m.page_number, m.section_path_enc,
                                m.content_enc, m.expires_at,
                                d.filename_enc, d.key_version, d.expires_at
                         FROM rag_chunks_meta m
                         JOIN documents d ON d.tenant_id = m.tenant_id AND d.id = m.document_id
                         WHERE m.tenant_id = ?1 AND m.owner_user_id = ?2 AND m.chunk_id = ?3;",
                        params![tenant, owner, chunk_id],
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
                                r.get(9)?,
                                r.get(10)?,
                                r.get(11)?,
                                r.get(12)?,
                            ))
                        },
                    )
                    .optional()?;
                let Some((
                    doc_id,
                    ns,
                    cls_raw,
                    taint_raw,
                    m_kv_raw,
                    chunk_index,
                    page_number,
                    sec_enc,
                    content_enc,
                    m_exp,
                    d_filename_enc,
                    d_kv_raw,
                    d_exp,
                )) = row
                else {
                    continue;
                };
                if m_exp.as_deref().is_some_and(|e| e <= now.as_str())
                    || d_exp.as_deref().is_some_and(|e| e <= now.as_str())
                {
                    continue;
                }
                let m_kv = parse_key_version(m_kv_raw)?;
                let d_kv = parse_key_version(d_kv_raw)?;
                let m_dek = load_cached_dek(conn, tenant, &app_kek, m_kv, &mut dek_cache)?;
                let content = decrypt_field_utf8(
                    m_dek,
                    tenant,
                    "rag_chunks_meta",
                    &chunk_id,
                    "content_enc",
                    m_kv,
                    &content_enc,
                )?;
                let section_path = match sec_enc {
                    Some(ct) => Some(decrypt_field_utf8(
                        m_dek,
                        tenant,
                        "rag_chunks_meta",
                        &chunk_id,
                        "section_path_enc",
                        m_kv,
                        &ct,
                    )?),
                    None => None,
                };
                let d_dek = load_cached_dek(conn, tenant, &app_kek, d_kv, &mut dek_cache)?;
                let document_title = decrypt_field_utf8(
                    d_dek,
                    tenant,
                    "documents",
                    &doc_id,
                    "filename_enc",
                    d_kv,
                    &d_filename_enc,
                )?;

                chunks.insert(
                    chunk_id.clone(),
                    DecryptedRagChunkRecord {
                        chunk_id,
                        document_id: doc_id,
                        document_title,
                        namespace: ns,
                        data_classification: parse_classification(&cls_raw)?,
                        is_tainted: taint_raw != 0,
                        is_ephemeral: false,
                        chunk_index,
                        page_number,
                        section_path,
                        content,
                        expires_at: m_exp.or(d_exp),
                    },
                );
            }
            Ok(())
        })?;
    }

    // 2. Optionally search ephemeral `terceros_temporal`.
    if include_ephemeral {
        type EphemMetaRow = (
            String,
            String,
            String,
            i64,
            i64,
            Option<i64>,
            Option<Vec<u8>>,
            Vec<u8>,
            String,
            Vec<u8>,
            i64,
            String,
        );
        let ephem_rows: Vec<EphemMetaRow> = pool.with_ephemeral(|conn| {
            let mut hit_ids: BTreeSet<String> = BTreeSet::new();
            let v_hits = search_ephem_vec(conn, ctx, &q_emb, top_k)?;
            for h in v_hits {
                if h.distance.is_finite() {
                    vec_ranked.push((h.distance, h.chunk_id.clone()));
                    hit_ids.insert(h.chunk_id);
                }
            }
            if !fts_query.is_empty() {
                let f_hits = search_ephem_fts(conn, ctx, &fts_query, top_k)?;
                for h in f_hits {
                    if fts_seen.insert(h.chunk_id.clone()) {
                        fts_ordered.push(h.chunk_id.clone());
                    }
                    hit_ids.insert(h.chunk_id);
                }
            }

            let mut out = Vec::new();
            for chunk_id in hit_ids {
                let row: Option<EphemMetaRow> = conn
                    .query_row(
                        "SELECT m.chunk_id, m.document_id, m.namespace, m.key_version,
                                m.chunk_index, m.page_number, m.section_path_enc,
                                m.content_enc, m.expires_at,
                                d.filename_enc, d.key_version, d.expires_at
                         FROM ephem_rag_chunks_meta m
                         JOIN ephem_documents d ON d.tenant_id = m.tenant_id AND d.id = m.document_id
                         WHERE m.tenant_id = ?1 AND m.owner_user_id = ?2 AND m.chunk_id = ?3;",
                        params![tenant, owner, chunk_id],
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
                                r.get(9)?,
                                r.get(10)?,
                                r.get(11)?,
                            ))
                        },
                    )
                    .optional()?;
                if let Some(r) = row
                    && r.8.as_str() > now.as_str()
                    && r.11.as_str() > now.as_str()
                {
                    out.push(r);
                }
            }
            Ok(out)
        })?;

        if !ephem_rows.is_empty() {
            pool.read_vault_interactive(|vault_conn| {
                let mut dek_cache: BTreeMap<u32, Zeroizing<[u8; 32]>> = BTreeMap::new();
                for (
                    chunk_id,
                    doc_id,
                    ns,
                    m_kv_raw,
                    chunk_index,
                    page_number,
                    sec_enc,
                    content_enc,
                    m_exp,
                    d_filename_enc,
                    d_kv_raw,
                    _d_exp,
                ) in ephem_rows
                {
                    let m_kv = parse_key_version(m_kv_raw)?;
                    let d_kv = parse_key_version(d_kv_raw)?;
                    let m_dek =
                        load_cached_dek(vault_conn, tenant, &app_kek, m_kv, &mut dek_cache)?;
                    let content = decrypt_field_utf8(
                        m_dek,
                        tenant,
                        "ephem_rag_chunks_meta",
                        &chunk_id,
                        "content_enc",
                        m_kv,
                        &content_enc,
                    )?;
                    let section_path = match sec_enc {
                        Some(ct) => Some(decrypt_field_utf8(
                            m_dek,
                            tenant,
                            "ephem_rag_chunks_meta",
                            &chunk_id,
                            "section_path_enc",
                            m_kv,
                            &ct,
                        )?),
                        None => None,
                    };
                    let d_dek =
                        load_cached_dek(vault_conn, tenant, &app_kek, d_kv, &mut dek_cache)?;
                    let document_title = decrypt_field_utf8(
                        d_dek,
                        tenant,
                        "ephem_documents",
                        &doc_id,
                        "filename_enc",
                        d_kv,
                        &d_filename_enc,
                    )?;

                    chunks.insert(
                        chunk_id.clone(),
                        DecryptedRagChunkRecord {
                            chunk_id,
                            document_id: doc_id,
                            document_title,
                            namespace: ns,
                            data_classification: DataClassification::Terceros,
                            is_tainted: true,
                            is_ephemeral: true,
                            chunk_index,
                            page_number,
                            section_path,
                            content,
                            expires_at: Some(m_exp),
                        },
                    );
                }
                Ok(())
            })?;
        }
    }

    // 3. Keep only surviving (non-expired, owned) chunk IDs with deterministic tie-breaking.
    vec_ranked.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let mut vec_seen: BTreeSet<String> = BTreeSet::new();
    let mut vec_ids: Vec<String> = Vec::new();
    let mut top_vec_distance: Option<f64> = None;
    for (dist, cid) in vec_ranked {
        if chunks.contains_key(&cid) && vec_seen.insert(cid.clone()) {
            if top_vec_distance.is_none() {
                top_vec_distance = Some(dist);
            }
            vec_ids.push(cid);
        }
    }

    let fts_ids: Vec<String> = fts_ordered
        .into_iter()
        .filter(|cid| chunks.contains_key(cid))
        .collect();

    Ok(HybridSearchHits {
        vec_ids,
        fts_ids,
        top_vec_distance,
        chunks,
    })
}

/// Forensically deletes a document owned by `ctx` from either `nuka_vault.db` or
/// `nuka_ephemeral.db`, rebuilds `vec0` (`wal_checkpoint(TRUNCATE)` + `incremental_vacuum(200)`),
/// and appends a zero-PII `RAG_DOCUMENT_DELETED` audit log entry.
pub fn delete_document_forensic(
    pool: &DualStoragePool,
    ctx: &ScopedUserCtx,
    seed_512: &[u8; 64],
    clock: &dyn Clock,
    document_id: &str,
) -> Result<bool, StorageError> {
    let tenant = ctx.tenant_id().as_str().to_owned();
    let owner = ctx.owner_user_id().as_str().to_owned();
    let doc_id = document_id.to_owned();
    let seed_copy = Zeroizing::new(*seed_512);
    let now_millis = clock.now_unix_millis();

    // Try vault first.
    let vault_deleted = {
        let tenant_v = tenant.clone();
        let owner_v = owner.clone();
        let doc_v = doc_id.clone();
        let seed_v = seed_copy.clone();
        pool.write_high_priority_sync(move |conn| {
            conn.execute_batch("BEGIN IMMEDIATE;")?;
            let res: Result<bool, StorageError> = (|| {
                let changed = conn.execute(
                    "DELETE FROM documents
                     WHERE tenant_id = ?1 AND owner_user_id = ?2 AND id = ?3;",
                    params![tenant_v, owner_v, doc_v],
                )?;
                if changed == 0 {
                    return Ok(false);
                }
                let audit_meta = serde_json::json!({
                    "document_id": doc_v,
                    "store": "vault",
                })
                .to_string();
                let fixed_clock = nuka_ports::FakeClock::new(now_millis);
                append_typed_audit_event_in_conn(
                    conn,
                    &tenant_v,
                    "RAG_DOCUMENT_DELETED",
                    Some("L1"),
                    &audit_meta,
                    &seed_v,
                    &fixed_clock,
                )?;
                Ok(true)
            })();
            match res {
                Ok(deleted) => {
                    conn.execute_batch("COMMIT;")?;
                    Ok(deleted)
                }
                Err(err) => {
                    let _ = conn.execute_batch("ROLLBACK;");
                    Err(err)
                }
            }
        })?
    };

    if vault_deleted {
        pool.purge_vault_vec0()?;
        return Ok(true);
    }

    // Try ephemeral next.
    let ephem_deleted = pool.with_ephemeral(|conn| {
        conn.execute_batch("BEGIN IMMEDIATE;")?;
        let res: Result<bool, StorageError> = (|| {
            let changed = conn.execute(
                "DELETE FROM ephem_documents
                 WHERE tenant_id = ?1 AND owner_user_id = ?2 AND id = ?3;",
                params![tenant, owner, doc_id],
            )?;
            Ok(changed > 0)
        })();
        match res {
            Ok(deleted) => {
                conn.execute_batch("COMMIT;")?;
                Ok(deleted)
            }
            Err(err) => {
                let _ = conn.execute_batch("ROLLBACK;");
                Err(err)
            }
        }
    })?;

    if ephem_deleted {
        pool.purge_ephem_vec0()?;
        let audit_meta = serde_json::json!({
            "document_id": doc_id,
            "store": "ephemeral",
        })
        .to_string();
        append_typed_audit_event(
            pool,
            &tenant,
            "RAG_DOCUMENT_DELETED",
            Some("L1"),
            &audit_meta,
            &seed_copy,
            clock,
        )?;
        return Ok(true);
    }

    Ok(false)
}
