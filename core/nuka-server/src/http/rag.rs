//! F1B Step 1 HTTP endpoints for encrypted hybrid RAG:
//! - `POST /api/v1/rag/documents`
//! - `GET /api/v1/rag/documents`
//! - `POST /api/v1/rag/search`
//! - `DELETE /api/v1/rag/documents/{id}`
//!
//! Security & determinism invariants:
//! - `#![deny(unsafe_code)]`, zero raw SQL, zero direct wall-clock calls, zero `unwrap()`/`expect()`.
//! - PASETO v4.public auth + `RevocationCache` + per-session rate limit on every endpoint.
//! - `TERCEROS` requires non-empty `subject_hmac` and `ttl_secs` (`1..=2_592_000`); stored strictly
//!   in `nuka_ephemeral.db` with `expires_at` computed from `state.clock`.
//! - Fail closed on unconfigured/failing embedding or rerank providers (`503 Service Unavailable`).
//! - Zero floats in API responses (`score_bps: u32`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{Request, Response, StatusCode};
use nuka_adapters_sqlcipher::StorageError;
use nuka_adapters_sqlcipher::pragmas::format_rfc3339_from_millis;
use nuka_adapters_sqlcipher::rag_store::{
    DecryptedRagChunkRecord, DocumentSummaryRecord, IngestChunkPrepared, IngestDocumentInput,
    delete_document_forensic, hybrid_search_encrypted, ingest_document_encrypted,
    list_documents_scoped,
};
use nuka_adapters_sqlcipher::vector_fts::EMBEDDING_DIM;
use nuka_application::context_budget::{ContextWindowProfile, HeuristicTokenCounter};
use nuka_application::rag_service::{
    ChunkingConfig, RagCandidate, RagRetrievalPipeline, chunk_document_deterministic,
};
use nuka_domain::{DataClassification, DomainError, ScopedUserCtx, TenantId, UserId};
use nuka_infra_common::crypto::paseto::PasetoClaims;
use nuka_ports::EmbeddingProvider;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::http::audit::{
    AuditHttpState, IdempotencyLookup, MAX_JSON_BODY_BYTES, authenticate_request,
    extract_optional_idempotency_key, json_response, parse_json_body, problem_response,
    random_nonce_hex_16,
};

const DEFAULT_PAGE_LIMIT: usize = 50;
const MAX_PAGE_LIMIT: usize = 100;
const MAX_TERCEROS_TTL_SECS: u64 = 30 * 86_400;
const HYBRID_SEARCH_TOP_K: usize = 30;
const DEFAULT_VAULT_NAMESPACES: &[&str] = &["personal", "trabajo"];
/// Maximum number of deterministic chunks allowed per ingested document.
pub const MAX_CHUNKS_PER_DOCUMENT: usize = 512;

/// Request payload for `POST /api/v1/rag/documents`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RagDocumentIngestRequest {
    pub v: u32,
    pub namespace: String,
    pub data_classification: String,
    #[serde(default)]
    pub is_tainted: bool,
    #[serde(default)]
    pub source_module: Option<String>,
    pub filename: String,
    pub content: String,
    #[serde(default)]
    pub subject_hmac: Option<String>,
    #[serde(default)]
    pub blind_key_version: Option<u32>,
    #[serde(default)]
    pub ttl_secs: Option<u64>,
}

/// Summary DTO for a stored encrypted RAG document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RagDocumentSummaryDto {
    pub document_id: String,
    pub namespace: String,
    pub data_classification: String,
    pub is_tainted: bool,
    pub source_module: String,
    pub filename: String,
    pub sha256_hash: String,
    pub chunk_count: i64,
    pub is_ephemeral: bool,
    pub expires_at: Option<String>,
    pub created_at: String,
}

/// Response payload for `POST /api/v1/rag/documents`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RagDocumentIngestResponse {
    pub v: u32,
    pub document_id: String,
    pub namespace: String,
    pub data_classification: String,
    pub is_tainted: bool,
    pub source_module: String,
    pub filename: String,
    pub sha256_hash: String,
    pub chunk_count: i64,
    pub is_ephemeral: bool,
    pub expires_at: Option<String>,
    pub created_at: String,
}

/// Paginated response payload for `GET /api/v1/rag/documents`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RagDocumentListResponse {
    pub v: u32,
    pub items: Vec<RagDocumentSummaryDto>,
    pub next_cursor: Option<String>,
}

/// Request payload for `POST /api/v1/rag/search`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RagSearchRequest {
    pub v: u32,
    pub query: String,
    #[serde(default)]
    pub namespaces: Option<Vec<String>>,
    #[serde(default)]
    pub include_ephemeral: bool,
    #[serde(default)]
    pub max_results: Option<usize>,
}

/// Ranked RAG chunk DTO returned by `POST /api/v1/rag/search`.
/// Uses integer `score_bps` (0..=10000) with zero floating-point fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RagChunkResultDto {
    pub chunk_id: String,
    pub document_id: String,
    pub document_title: String,
    pub namespace: String,
    pub data_classification: String,
    pub is_tainted: bool,
    pub page_number: Option<i64>,
    pub section_path: Option<String>,
    pub content: String,
    pub score_bps: u32,
    pub citation_label: String,
}

/// Response payload for `POST /api/v1/rag/search`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RagSearchResponse {
    pub v: u32,
    pub chunks: Vec<RagChunkResultDto>,
    pub effective_taint: String,
    pub reranker_invoked: bool,
}

fn build_scoped_ctx(
    claims: &PasetoClaims,
    trace_id: &str,
) -> Result<ScopedUserCtx, Response<Body>> {
    let t_id = TenantId::new(claims.tenant_id.clone()).map_err(|_| {
        problem_response(
            StatusCode::UNAUTHORIZED,
            "invalid-claims",
            "Unauthorized",
            "invalid tenant identifier in token",
            trace_id,
        )
    })?;
    let u_id = UserId::new(claims.sub.clone()).map_err(|_| {
        problem_response(
            StatusCode::UNAUTHORIZED,
            "invalid-claims",
            "Unauthorized",
            "invalid user identifier in token",
            trace_id,
        )
    })?;
    Ok(ScopedUserCtx::new(t_id, u_id))
}

fn parse_classification(raw: &str) -> Option<DataClassification> {
    match raw {
        "PERSONAL" => Some(DataClassification::Personal),
        "INTERNAL" => Some(DataClassification::Internal),
        "CONFIDENTIAL" => Some(DataClassification::Confidential),
        "TERCEROS" => Some(DataClassification::Terceros),
        _ => None,
    }
}

pub(crate) fn classification_as_str(cls: DataClassification) -> &'static str {
    match cls {
        DataClassification::Personal => "PERSONAL",
        DataClassification::Internal => "INTERNAL",
        DataClassification::Confidential => "CONFIDENTIAL",
        DataClassification::Terceros => "TERCEROS",
    }
}

fn map_storage_error(err: StorageError, trace_id: &str) -> Response<Body> {
    match err {
        StorageError::Domain(DomainError::Forbidden(_)) => problem_response(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Forbidden",
            "resource not accessible by caller",
            trace_id,
        ),
        StorageError::InvalidArgument(msg) => problem_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid-argument",
            "Unprocessable Entity",
            &msg,
            trace_id,
        ),
        _ => problem_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "storage-error",
            "Internal Server Error",
            "failed to process RAG storage request",
            trace_id,
        ),
    }
}

fn summary_to_json(rec: &DocumentSummaryRecord) -> Value {
    json!({
        "document_id": rec.document_id,
        "namespace": rec.namespace,
        "data_classification": classification_as_str(rec.data_classification),
        "is_tainted": rec.is_tainted,
        "source_module": rec.source_module,
        "filename": rec.filename,
        "sha256_hash": rec.sha256_hash,
        "chunk_count": rec.chunk_count,
        "is_ephemeral": rec.is_ephemeral,
        "expires_at": rec.expires_at,
        "created_at": rec.created_at,
    })
}

pub(crate) enum EmbedError {
    Unavailable,
    InvalidVector,
}

pub(crate) fn embed_768_array(
    embedder: &dyn EmbeddingProvider,
    text: &str,
) -> Result<[f32; EMBEDDING_DIM], EmbedError> {
    let vec = embedder
        .embed_768(text)
        .map_err(|_| EmbedError::Unavailable)?;
    if vec.len() != EMBEDDING_DIM || vec.iter().any(|v| !v.is_finite()) {
        return Err(EmbedError::InvalidVector);
    }
    let mut out = [0.0f32; EMBEDDING_DIM];
    out.copy_from_slice(&vec);
    Ok(out)
}

fn map_embed_error(err: EmbedError, trace_id: &str) -> Response<Body> {
    match err {
        EmbedError::Unavailable => problem_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "embedding-unavailable",
            "Service Unavailable",
            "local embedding provider is unavailable",
            trace_id,
        ),
        EmbedError::InvalidVector => problem_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid-embedding",
            "Unprocessable Entity",
            "embedding provider returned an invalid or non-finite vector",
            trace_id,
        ),
    }
}

pub(crate) fn map_decrypted_to_candidates(
    chunks: BTreeMap<String, DecryptedRagChunkRecord>,
) -> BTreeMap<String, RagCandidate> {
    chunks
        .into_iter()
        .map(|(id, c)| {
            (
                id,
                RagCandidate {
                    chunk_id: c.chunk_id,
                    document_id: c.document_id,
                    document_title: c.document_title,
                    namespace: c.namespace,
                    data_classification: c.data_classification,
                    is_tainted: c.is_tainted,
                    chunk_index: c.chunk_index,
                    page_number: c.page_number,
                    section_path: c.section_path,
                    content: c.content,
                },
            )
        })
        .collect()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_cursor(input: &str) -> Result<String, &'static str> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' {
            if i + 2 >= bytes.len() {
                return Err("malformed percent-encoding in cursor");
            }
            let hi = hex_nibble(bytes[i + 1]).ok_or("invalid hex digit in cursor")?;
            let lo = hex_nibble(bytes[i + 2]).ok_or("invalid hex digit in cursor")?;
            let decoded = (hi << 4) | lo;
            if decoded < 0x20 || decoded == 0x7F {
                return Err("control character in cursor is forbidden");
            }
            out.push(decoded);
            i += 3;
        } else {
            if b < 0x20 || b == 0x7F {
                return Err("control character in cursor is forbidden");
            }
            out.push(b);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "cursor must be valid UTF-8")
}

fn parse_list_query(query: Option<&str>) -> Result<(Option<String>, usize, bool), &'static str> {
    let mut cursor: Option<String> = None;
    let mut limit: usize = DEFAULT_PAGE_LIMIT;
    let mut include_ephemeral = false;
    let Some(q) = query else {
        return Ok((cursor, limit, include_ephemeral));
    };
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let Some((k, v)) = pair.split_once('=') else {
            return Err("malformed query parameter");
        };
        match k {
            "cursor" => {
                if v.is_empty() {
                    return Err("cursor must not be empty");
                }
                let decoded = percent_decode_cursor(v)?;
                if decoded.is_empty() {
                    return Err("cursor must not be empty");
                }
                cursor = Some(decoded);
            }
            "limit" => {
                let parsed = v
                    .parse::<usize>()
                    .map_err(|_| "limit must be a positive integer")?;
                if parsed == 0 {
                    return Err("limit must be >= 1");
                }
                limit = parsed.min(MAX_PAGE_LIMIT);
            }
            "include_ephemeral" => match v {
                "true" => include_ephemeral = true,
                "false" => include_ephemeral = false,
                _ => return Err("include_ephemeral must be true or false"),
            },
            _ => {}
        }
    }
    Ok((cursor, limit, include_ephemeral))
}

/// `POST /api/v1/rag/documents`
pub(crate) async fn handle_ingest_rag_document(
    State(state): State<Arc<AuditHttpState>>,
    req: Request<Body>,
) -> Response<Body> {
    let trace_id = state.next_trace_id();
    let claims = match authenticate_request(&state, req.headers(), &trace_id) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    if let Err(resp) = state.check_api_rate_limit(&claims, &trace_id) {
        return resp;
    }
    let ctx = match build_scoped_ctx(&claims, &trace_id) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let idem_key = match extract_optional_idempotency_key(req.headers()) {
        Ok(k) => k,
        Err(msg) => {
            return problem_response(
                StatusCode::BAD_REQUEST,
                "invalid-idempotency-key",
                "Bad Request",
                msg,
                &trace_id,
            );
        }
    };

    let body_bytes = match axum::body::to_bytes(req.into_body(), MAX_JSON_BODY_BYTES).await {
        Ok(b) => b,
        Err(_) => {
            return problem_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload-too-large",
                "Payload Too Large",
                "request body exceeds 1 MiB limit",
                &trace_id,
            );
        }
    };
    let request_sha256: [u8; 32] = Sha256::digest(&body_bytes).into();
    let parsed: RagDocumentIngestRequest = match parse_json_body(&body_bytes) {
        Ok(p) => p,
        Err(msg) => {
            return problem_response(
                StatusCode::BAD_REQUEST,
                "invalid-json",
                "Bad Request",
                msg,
                &trace_id,
            );
        }
    };
    if parsed.v != 1 {
        return problem_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "unsupported-version",
            "Unprocessable Entity",
            "RAG document ingest payload version must be 1",
            &trace_id,
        );
    }
    if parsed.filename.trim().is_empty() || parsed.content.trim().is_empty() {
        return problem_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid-document",
            "Unprocessable Entity",
            "filename and content must be non-empty",
            &trace_id,
        );
    }
    let Some(data_classification) = parse_classification(parsed.data_classification.trim()) else {
        return problem_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid-classification",
            "Unprocessable Entity",
            "data_classification must be PERSONAL, INTERNAL, CONFIDENTIAL, or TERCEROS",
            &trace_id,
        );
    };
    let source_module = match parsed.source_module.as_deref() {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return problem_response(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "invalid-source-module",
                    "Unprocessable Entity",
                    "source_module must be non-empty when provided",
                    &trace_id,
                );
            }
            trimmed.to_owned()
        }
        None => "upload".to_owned(),
    };
    let blind_key_version = parsed.blind_key_version.unwrap_or(1);
    if blind_key_version == 0 {
        return problem_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid-blind-key-version",
            "Unprocessable Entity",
            "blind_key_version must be >= 1",
            &trace_id,
        );
    }

    let now_ms = state.clock.now_unix_millis();
    let (subject_hmac, expires_at) = if data_classification == DataClassification::Terceros {
        let Some(hmac) = parsed
            .subject_hmac
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return problem_response(
                StatusCode::UNPROCESSABLE_ENTITY,
                "missing-subject-hmac",
                "Unprocessable Entity",
                "TERCEROS document requires non-empty subject_hmac",
                &trace_id,
            );
        };
        let Some(ttl_secs) = parsed.ttl_secs else {
            return problem_response(
                StatusCode::UNPROCESSABLE_ENTITY,
                "missing-ttl-secs",
                "Unprocessable Entity",
                "TERCEROS document requires ttl_secs between 1 and 2592000",
                &trace_id,
            );
        };
        if ttl_secs == 0 || ttl_secs > MAX_TERCEROS_TTL_SECS {
            return problem_response(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid-ttl-secs",
                "Unprocessable Entity",
                "ttl_secs must be between 1 and 2592000 seconds (30 days)",
                &trace_id,
            );
        }
        let ttl_ms = (ttl_secs as i64).saturating_mul(1000);
        let Ok(exp) = format_rfc3339_from_millis(now_ms.saturating_add(ttl_ms)) else {
            return problem_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "timestamp-error",
                "Internal Server Error",
                "failed to compute document expiry timestamp",
                &trace_id,
            );
        };
        (Some(hmac.to_owned()), Some(exp))
    } else {
        let exp = match parsed.ttl_secs {
            Some(ttl_secs) => {
                if ttl_secs == 0 || ttl_secs > MAX_TERCEROS_TTL_SECS {
                    return problem_response(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "invalid-ttl-secs",
                        "Unprocessable Entity",
                        "ttl_secs must be between 1 and 2592000 seconds (30 days)",
                        &trace_id,
                    );
                }
                let ttl_ms = (ttl_secs as i64).saturating_mul(1000);
                match format_rfc3339_from_millis(now_ms.saturating_add(ttl_ms)) {
                    Ok(ts) => Some(ts),
                    Err(_) => {
                        return problem_response(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "timestamp-error",
                            "Internal Server Error",
                            "failed to compute document expiry timestamp",
                            &trace_id,
                        );
                    }
                }
            }
            None => None,
        };
        let hmac = parsed
            .subject_hmac
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        (hmac, exp)
    };

    if let Some(ref key) = idem_key {
        match state.check_idempotency(
            &claims,
            "POST",
            "/api/v1/rag/documents",
            key,
            request_sha256,
            now_ms,
        ) {
            IdempotencyLookup::Hit(cached) => {
                return json_response(StatusCode::OK, &cached, &trace_id);
            }
            IdempotencyLookup::Conflict => {
                return problem_response(
                    StatusCode::CONFLICT,
                    "idempotency-key-conflict",
                    "Conflict",
                    "idempotency key reused with different request payload",
                    &trace_id,
                );
            }
            IdempotencyLookup::AtCapacity => {
                return problem_response(
                    StatusCode::TOO_MANY_REQUESTS,
                    "idempotency-cache-capacity-exceeded",
                    "Too Many Requests",
                    "idempotency cache is at capacity; retry later",
                    &trace_id,
                );
            }
            IdempotencyLookup::Miss => {}
        }
    }

    let state_task = Arc::clone(&state);
    let content = parsed.content;
    let filename = parsed.filename.trim().to_owned();
    let namespace = parsed.namespace.trim().to_owned();
    let is_tainted = parsed.is_tainted;

    enum IngestTaskOutcome {
        Ok(DocumentSummaryRecord),
        ChunkErr(String),
        TooManyChunks,
        EmbedErr(EmbedError),
        RngErr,
        StorageErr(StorageError),
    }

    let task_res = tokio::task::spawn_blocking(move || {
        let drafts = match chunk_document_deterministic(
            &content,
            &ChunkingConfig::default(),
            &HeuristicTokenCounter,
        ) {
            Ok(d) => d,
            Err(err) => return IngestTaskOutcome::ChunkErr(err.to_string()),
        };
        if drafts.len() > MAX_CHUNKS_PER_DOCUMENT {
            return IngestTaskOutcome::TooManyChunks;
        }

        let mut prepared = Vec::with_capacity(drafts.len());
        for draft in drafts {
            let embedding = match embed_768_array(state_task.embedder.as_ref(), &draft.content) {
                Ok(e) => e,
                Err(err) => return IngestTaskOutcome::EmbedErr(err),
            };
            let Ok(suffix) = random_nonce_hex_16() else {
                return IngestTaskOutcome::RngErr;
            };
            prepared.push(IngestChunkPrepared {
                chunk_id: format!("chk_{suffix}"),
                chunk_index: draft.chunk_index,
                page_number: draft.page_number,
                section_path: draft.section_path,
                char_start: i64::try_from(draft.char_start).ok(),
                char_end: i64::try_from(draft.char_end).ok(),
                content: draft.content,
                embedding,
            });
        }

        let sha256_hash = hex::encode(Sha256::digest(content.as_bytes()));
        let doc_input = IngestDocumentInput {
            document_id: None,
            namespace,
            data_classification,
            is_tainted,
            source_module,
            filename,
            sha256_hash,
            subject_hmac,
            blind_key_version,
            expires_at,
        };

        match ingest_document_encrypted(
            &state_task.pool,
            &ctx,
            &state_task.seed_512,
            state_task.clock.as_ref(),
            &doc_input,
            &prepared,
        ) {
            Ok(rec) => IngestTaskOutcome::Ok(rec),
            Err(err) => IngestTaskOutcome::StorageErr(err),
        }
    })
    .await;

    let rec = match task_res {
        Ok(IngestTaskOutcome::Ok(r)) => r,
        Ok(IngestTaskOutcome::ChunkErr(msg)) => {
            return problem_response(
                StatusCode::UNPROCESSABLE_ENTITY,
                "chunking-failed",
                "Unprocessable Entity",
                &msg,
                &trace_id,
            );
        }
        Ok(IngestTaskOutcome::TooManyChunks) => {
            return problem_response(
                StatusCode::UNPROCESSABLE_ENTITY,
                "document-too-many-chunks",
                "Unprocessable Entity",
                "document exceeds maximum allowed chunk count (512)",
                &trace_id,
            );
        }
        Ok(IngestTaskOutcome::EmbedErr(err)) => return map_embed_error(err, &trace_id),
        Ok(IngestTaskOutcome::RngErr) => {
            return problem_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "rng-failure",
                "Internal Server Error",
                "failed to generate chunk identifier",
                &trace_id,
            );
        }
        Ok(IngestTaskOutcome::StorageErr(err)) => return map_storage_error(err, &trace_id),
        Err(_) => {
            return problem_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "ingest-task-failed",
                "Internal Server Error",
                "RAG ingestion task failed",
                &trace_id,
            );
        }
    };

    let mut body = summary_to_json(&rec);
    if let Some(obj) = body.as_object_mut() {
        obj.insert("v".to_owned(), json!(1));
    }
    if let Some(key) = idem_key {
        state.store_idempotency(
            &claims,
            "POST",
            "/api/v1/rag/documents",
            key,
            request_sha256,
            body.clone(),
            now_ms,
        );
    }
    json_response(StatusCode::OK, &body, &trace_id)
}

/// `GET /api/v1/rag/documents`
pub(crate) async fn handle_list_rag_documents(
    State(state): State<Arc<AuditHttpState>>,
    req: Request<Body>,
) -> Response<Body> {
    let trace_id = state.next_trace_id();
    let claims = match authenticate_request(&state, req.headers(), &trace_id) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    if let Err(resp) = state.check_api_rate_limit(&claims, &trace_id) {
        return resp;
    }
    let ctx = match build_scoped_ctx(&claims, &trace_id) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let (cursor, limit, include_ephemeral) = match parse_list_query(req.uri().query()) {
        Ok(v) => v,
        Err(msg) => {
            return problem_response(
                StatusCode::BAD_REQUEST,
                "invalid-query",
                "Bad Request",
                msg,
                &trace_id,
            );
        }
    };

    match list_documents_scoped(
        &state.pool,
        &ctx,
        &state.seed_512,
        include_ephemeral,
        cursor.as_deref(),
        limit,
    ) {
        Ok(page) => {
            let items: Vec<Value> = page.items.iter().map(summary_to_json).collect();
            json_response(
                StatusCode::OK,
                &json!({
                    "v": 1,
                    "items": items,
                    "next_cursor": page.next_cursor,
                }),
                &trace_id,
            )
        }
        Err(err) => map_storage_error(err, &trace_id),
    }
}

/// `POST /api/v1/rag/search`
pub(crate) async fn handle_search_rag(
    State(state): State<Arc<AuditHttpState>>,
    req: Request<Body>,
) -> Response<Body> {
    let trace_id = state.next_trace_id();
    let claims = match authenticate_request(&state, req.headers(), &trace_id) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    if let Err(resp) = state.check_api_rate_limit(&claims, &trace_id) {
        return resp;
    }
    let ctx = match build_scoped_ctx(&claims, &trace_id) {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    let body_bytes = match axum::body::to_bytes(req.into_body(), MAX_JSON_BODY_BYTES).await {
        Ok(b) => b,
        Err(_) => {
            return problem_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload-too-large",
                "Payload Too Large",
                "request body exceeds 1 MiB limit",
                &trace_id,
            );
        }
    };
    let parsed: RagSearchRequest = match parse_json_body(&body_bytes) {
        Ok(p) => p,
        Err(msg) => {
            return problem_response(
                StatusCode::BAD_REQUEST,
                "invalid-json",
                "Bad Request",
                msg,
                &trace_id,
            );
        }
    };
    if parsed.v != 1 {
        return problem_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "unsupported-version",
            "Unprocessable Entity",
            "RAG search payload version must be 1",
            &trace_id,
        );
    }
    let query_text = parsed.query.trim().to_owned();
    if query_text.is_empty() {
        return problem_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid-query",
            "Unprocessable Entity",
            "search query must be non-empty",
            &trace_id,
        );
    }
    if parsed.max_results == Some(0) {
        return problem_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid-max-results",
            "Unprocessable Entity",
            "max_results must be >= 1 when provided",
            &trace_id,
        );
    }
    let raw_namespaces: Vec<String> = parsed.namespaces.unwrap_or_else(|| {
        DEFAULT_VAULT_NAMESPACES
            .iter()
            .map(|s| (*s).to_owned())
            .collect()
    });
    if raw_namespaces.len() > 2 {
        return problem_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "too-many-namespaces",
            "Unprocessable Entity",
            "at most 2 vault namespaces are allowed",
            &trace_id,
        );
    }
    let namespaces: Vec<String> = raw_namespaces
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let include_ephemeral = parsed.include_ephemeral;
    let max_results = parsed.max_results;
    let state_task = Arc::clone(&state);

    enum SearchTaskOutcome {
        Ok {
            chunks: Vec<Value>,
            effective_taint: &'static str,
            reranker_invoked: bool,
        },
        EmbedErr(EmbedError),
        StorageErr(StorageError),
        RerankErr,
    }

    let task_res = tokio::task::spawn_blocking(move || {
        let query_emb = match embed_768_array(state_task.embedder.as_ref(), &query_text) {
            Ok(e) => e,
            Err(err) => return SearchTaskOutcome::EmbedErr(err),
        };
        let hits = match hybrid_search_encrypted(
            &state_task.pool,
            &ctx,
            &state_task.seed_512,
            state_task.clock.as_ref(),
            &namespaces,
            include_ephemeral,
            &query_text,
            &query_emb,
            HYBRID_SEARCH_TOP_K,
        ) {
            Ok(h) => h,
            Err(err) => return SearchTaskOutcome::StorageErr(err),
        };
        let candidates = map_decrypted_to_candidates(hits.chunks);
        let pipeline =
            RagRetrievalPipeline::new(state_task.reranker.as_ref(), ContextWindowProfile::Ctx8192);
        let retrieved = match pipeline.select_chunks(
            &query_text,
            &hits.vec_ids,
            &hits.fts_ids,
            hits.top_vec_distance,
            &candidates,
        ) {
            Ok(r) => r,
            Err(_) => return SearchTaskOutcome::RerankErr,
        };
        let mut selected = retrieved.chunks;
        if let Some(limit) = max_results {
            selected.truncate(limit);
        }
        let any_tainted = selected
            .iter()
            .any(|c| c.is_tainted || c.data_classification >= DataClassification::Confidential);
        let effective_taint = if any_tainted { "tainted" } else { "clean" };
        let chunks: Vec<Value> = selected
            .into_iter()
            .map(|c| {
                json!({
                    "chunk_id": c.chunk_id,
                    "document_id": c.document_id,
                    "document_title": c.document_title,
                    "namespace": c.namespace,
                    "data_classification": classification_as_str(c.data_classification),
                    "is_tainted": c.is_tainted,
                    "page_number": c.page_number,
                    "section_path": c.section_path,
                    "content": c.content,
                    "score_bps": u32::from(c.score_bps),
                    "citation_label": c.citation_label,
                })
            })
            .collect();
        SearchTaskOutcome::Ok {
            chunks,
            effective_taint,
            reranker_invoked: retrieved.reranker_invoked,
        }
    })
    .await;

    match task_res {
        Ok(SearchTaskOutcome::Ok {
            chunks,
            effective_taint,
            reranker_invoked,
        }) => json_response(
            StatusCode::OK,
            &json!({
                "v": 1,
                "chunks": chunks,
                "effective_taint": effective_taint,
                "reranker_invoked": reranker_invoked,
            }),
            &trace_id,
        ),
        Ok(SearchTaskOutcome::EmbedErr(err)) => map_embed_error(err, &trace_id),
        Ok(SearchTaskOutcome::StorageErr(err)) => map_storage_error(err, &trace_id),
        Ok(SearchTaskOutcome::RerankErr) => problem_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "reranker-unavailable",
            "Service Unavailable",
            "local reranking provider is unavailable",
            &trace_id,
        ),
        Err(_) => problem_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "search-task-failed",
            "Internal Server Error",
            "RAG search task failed",
            &trace_id,
        ),
    }
}

/// `DELETE /api/v1/rag/documents/{id}`
pub(crate) async fn handle_delete_rag_document(
    State(state): State<Arc<AuditHttpState>>,
    Path(document_id): Path<String>,
    req: Request<Body>,
) -> Response<Body> {
    let trace_id = state.next_trace_id();
    let claims = match authenticate_request(&state, req.headers(), &trace_id) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    if let Err(resp) = state.check_api_rate_limit(&claims, &trace_id) {
        return resp;
    }
    let ctx = match build_scoped_ctx(&claims, &trace_id) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let doc_id = document_id.trim().to_owned();
    if doc_id.is_empty() {
        return problem_response(
            StatusCode::BAD_REQUEST,
            "invalid-document-id",
            "Bad Request",
            "document id must be non-empty",
            &trace_id,
        );
    }

    match delete_document_forensic(
        &state.pool,
        &ctx,
        &state.seed_512,
        state.clock.as_ref(),
        &doc_id,
    ) {
        Ok(true) => json_response(
            StatusCode::OK,
            &json!({
                "v": 1,
                "status": "deleted",
            }),
            &trace_id,
        ),
        Ok(false) => problem_response(
            StatusCode::NOT_FOUND,
            "document-not-found",
            "Not Found",
            "document not found or not owned by caller",
            &trace_id,
        ),
        Err(err) => map_storage_error(err, &trace_id),
    }
}
