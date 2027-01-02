//! F1A Step 2A HTTP endpoints for capabilities, conversations, memories, context rules,
//! and zero-PII AI abuse reporting.
//! Zero raw SQL, zero direct wall-clock calls, zero `unwrap()`/`expect()`.

use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{Request, Response, StatusCode};
use nuka_adapters_sqlcipher::StorageError;
use nuka_adapters_sqlcipher::admin_ops::lookup_device_for_dr_ack;
use nuka_adapters_sqlcipher::chat_store::{
    UpsertRuleInput, create_conversation, delete_memory, delete_rule, fork_clean_conversation,
    get_conversation, list_conversation_messages, list_conversations, list_memories, list_rules,
    record_ai_abuse_report, update_memory, upsert_rule,
};
use nuka_adapters_sqlcipher::mcp_store::list_pack_runtime_states;
use nuka_domain::autonomy::UserRole;
use nuka_domain::{DomainError, ScopedUserCtx, TenantId, UserId};
use nuka_infra_common::crypto::paseto::PasetoClaims;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::http::audit::{
    AuditHttpState, IdempotencyLookup, MAX_JSON_BODY_BYTES, authenticate_request,
    extract_optional_idempotency_key, json_response, parse_json_body, problem_response,
};
use crate::{active_packs, compiled_sku};

const DEFAULT_PAGE_LIMIT: usize = 50;
const MAX_PAGE_LIMIT: usize = 100;
const MAX_MESSAGE_PAGE_LIMIT: usize = 200;

const ALLOWED_ABUSE_CATEGORIES: &[&str] = &[
    "harmful_content",
    "pii_leak",
    "prompt_injection",
    "bias_or_harassment",
    "impersonation",
    "other",
];
const MAX_ABUSE_TRACE_ID_LEN: usize = 128;

fn is_valid_trace_id_ref(tid: &str) -> bool {
    !tid.is_empty()
        && tid.len() <= MAX_ABUSE_TRACE_ID_LEN
        && tid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConversationCreatePayload {
    v: u32,
    #[serde(default)]
    title: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MemoryUpdatePayload {
    v: u32,
    memory_id: String,
    content: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RulePutPayload {
    v: u32,
    #[serde(default)]
    rule_id: Option<String>,
    max_autonomy_level: String,
    #[serde(default)]
    quiet_hours_json: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AiAbuseReportPayload {
    v: u32,
    category: String,
    #[serde(default)]
    trace_id_ref: Option<String>,
    #[serde(default)]
    note_0pii: Option<String>,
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

fn map_storage_error(err: StorageError, trace_id: &str) -> Response<Body> {
    match err {
        StorageError::Domain(DomainError::Forbidden(_)) => problem_response(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Forbidden",
            "resource not accessible by caller",
            trace_id,
        ),
        StorageError::Domain(DomainError::TaintViolation { .. }) => problem_response(
            StatusCode::CONFLICT,
            "taint-violation",
            "Conflict",
            "operation blocked by taint isolation policy",
            trace_id,
        ),
        StorageError::InvalidArgument(msg) => problem_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid-argument",
            "Unprocessable Entity",
            &msg,
            trace_id,
        ),
        StorageError::Serde(_) => problem_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid-json-field",
            "Unprocessable Entity",
            "invalid JSON field value",
            trace_id,
        ),
        _ => problem_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "storage-error",
            "Internal Server Error",
            "failed to process storage request",
            trace_id,
        ),
    }
}

fn parse_pagination_query(
    query: Option<&str>,
    max_limit: usize,
) -> Result<(Option<String>, usize), &'static str> {
    let mut cursor: Option<String> = None;
    let mut limit: usize = DEFAULT_PAGE_LIMIT;
    let Some(q) = query else {
        return Ok((cursor, limit));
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
                cursor = Some(v.to_owned());
            }
            "limit" => {
                let parsed = v
                    .parse::<usize>()
                    .map_err(|_| "limit must be a positive integer")?;
                if parsed == 0 {
                    return Err("limit must be >= 1");
                }
                limit = parsed.min(max_limit);
            }
            _ => {}
        }
    }
    Ok((cursor, limit))
}

fn extract_required_query_param(query: Option<&str>, name: &str) -> Option<String> {
    let q = query?;
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == name
            && !v.trim().is_empty()
        {
            return Some(v.trim().to_owned());
        }
    }
    None
}

fn parse_user_role_str(raw: &str) -> Option<UserRole> {
    match raw {
        "OWNER" => Some(UserRole::Owner),
        "ADMIN" => Some(UserRole::Admin),
        "MEMBER" => Some(UserRole::Member),
        "AUDITOR" => Some(UserRole::Auditor),
        _ => None,
    }
}

/// `GET /api/v1/capabilities`
pub(crate) async fn handle_get_capabilities(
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

    let compiled = active_packs();
    let runtime_states = match list_pack_runtime_states(&state.pool, &claims.tenant_id) {
        Ok(s) => s,
        Err(err) => return map_storage_error(err, &trace_id),
    };
    let effective_packs: Vec<&str> = compiled
        .into_iter()
        .filter(|pack_id| runtime_states.get(*pack_id) != Some(&false))
        .collect();

    let body = json!({
        "v": 1,
        "sku": compiled_sku(),
        "active_packs": effective_packs,
        "supported_languages": [
            {
                "code": "es",
                "stt_sla": "interactive_ptt",
                "tts_native": true,
                "pii_ner_verified": true
            },
            {
                "code": "en",
                "stt_sla": "interactive_ptt",
                "tts_native": true,
                "pii_ner_verified": true
            }
        ]
    });
    json_response(StatusCode::OK, &body, &trace_id)
}

/// `GET /api/v1/conversations`
pub(crate) async fn handle_list_conversations(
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
    let (cursor, limit) = match parse_pagination_query(req.uri().query(), MAX_PAGE_LIMIT) {
        Ok(p) => p,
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

    match list_conversations(&state.pool, &ctx, &state.seed_512, cursor.as_deref(), limit) {
        Ok(page) => {
            let conversations: Vec<Value> = page
                .items
                .into_iter()
                .map(|c| {
                    json!({
                        "conversation_id": c.conversation_id,
                        "is_tainted": c.is_tainted,
                        "created_at": c.created_at,
                    })
                })
                .collect();
            json_response(
                StatusCode::OK,
                &json!({
                    "v": 1,
                    "conversations": conversations,
                    "next_cursor": page.next_cursor,
                }),
                &trace_id,
            )
        }
        Err(err) => map_storage_error(err, &trace_id),
    }
}

/// `POST /api/v1/conversations`
pub(crate) async fn handle_create_conversation(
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
    let parsed: ConversationCreatePayload = match parse_json_body(&body_bytes) {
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
            "conversation create payload version must be 1",
            &trace_id,
        );
    }

    let now_ms = state.clock.now_unix_millis();
    if let Some(ref key) = idem_key {
        match state.check_idempotency(
            &claims,
            "POST",
            "/api/v1/conversations",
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

    match create_conversation(
        &state.pool,
        &ctx,
        &state.seed_512,
        parsed.title.as_deref(),
        "es",
        state.clock.as_ref(),
    ) {
        Ok(rec) => {
            let body = json!({
                "conversation_id": rec.conversation_id,
                "is_tainted": rec.is_tainted,
                "created_at": rec.created_at,
            });
            if let Some(key) = idem_key {
                state.store_idempotency(
                    &claims,
                    "POST",
                    "/api/v1/conversations",
                    key,
                    request_sha256,
                    body.clone(),
                    now_ms,
                );
            }
            json_response(StatusCode::OK, &body, &trace_id)
        }
        Err(err) => map_storage_error(err, &trace_id),
    }
}

/// `GET /api/v1/conversations/{id}/messages`
pub(crate) async fn handle_list_messages(
    State(state): State<Arc<AuditHttpState>>,
    Path(conversation_id): Path<String>,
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
    let (cursor, limit) = match parse_pagination_query(req.uri().query(), MAX_MESSAGE_PAGE_LIMIT) {
        Ok(p) => p,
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

    match list_conversation_messages(
        &state.pool,
        &ctx,
        &state.seed_512,
        &conversation_id,
        cursor.as_deref(),
        limit,
    ) {
        Ok(page) => {
            let messages: Vec<Value> = page
                .items
                .into_iter()
                .map(|m| {
                    json!({
                        "message_id": m.message_id,
                        "role": m.role,
                        "content": m.content,
                        "is_tainted": m.is_tainted,
                        "created_at": m.created_at,
                    })
                })
                .collect();
            json_response(
                StatusCode::OK,
                &json!({
                    "v": 1,
                    "messages": messages,
                    "next_cursor": page.next_cursor,
                }),
                &trace_id,
            )
        }
        Err(err) => map_storage_error(err, &trace_id),
    }
}

/// `POST /api/v1/conversations/{id}/fork-clean`
/// Fail-closed: MUST erase resident LLM slot 0 BEFORE creating/returning the clean fork.
pub(crate) async fn handle_fork_clean(
    State(state): State<Arc<AuditHttpState>>,
    Path(conversation_id): Path<String>,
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

    let request_sha256: [u8; 32] = Sha256::digest(
        format!("POST|/api/v1/conversations/{{id}}/fork-clean|{conversation_id}").as_bytes(),
    )
    .into();
    let now_ms = state.clock.now_unix_millis();
    if let Some(ref key) = idem_key {
        match state.check_idempotency(
            &claims,
            "POST",
            "/api/v1/conversations/{id}/fork-clean",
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

    // Verify caller owns the source conversation before erasing the resident LLM slot.
    match get_conversation(&state.pool, &ctx, &state.seed_512, &conversation_id) {
        Ok(Some(_)) => {}
        Ok(None) => {
            return problem_response(
                StatusCode::FORBIDDEN,
                "forbidden",
                "Forbidden",
                "conversation not found or not owned by caller",
                &trace_id,
            );
        }
        Err(err) => return map_storage_error(err, &trace_id),
    }

    // Fail-closed slot erase BEFORE creating/returning the clean fork.
    if state.llm.erase_slot(0).is_err() {
        return problem_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "slot-erase-failed",
            "Service Unavailable",
            "failed to erase resident LLM slot before clean fork",
            &trace_id,
        );
    }

    match fork_clean_conversation(
        &state.pool,
        &ctx,
        &state.seed_512,
        &conversation_id,
        state.clock.as_ref(),
    ) {
        Ok(rec) => {
            let body = json!({
                "conversation_id": rec.conversation_id,
                "is_tainted": rec.is_tainted,
                "created_at": rec.created_at,
            });
            if let Some(key) = idem_key {
                state.store_idempotency(
                    &claims,
                    "POST",
                    "/api/v1/conversations/{id}/fork-clean",
                    key,
                    request_sha256,
                    body.clone(),
                    now_ms,
                );
            }
            json_response(StatusCode::OK, &body, &trace_id)
        }
        Err(err) => map_storage_error(err, &trace_id),
    }
}

/// `POST /api/v1/conversations/{id}/cancel`
pub(crate) async fn handle_cancel_conversation(
    State(state): State<Arc<AuditHttpState>>,
    Path(conversation_id): Path<String>,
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

    match get_conversation(&state.pool, &ctx, &state.seed_512, &conversation_id) {
        Ok(Some(_)) => {}
        Ok(None) => {
            return problem_response(
                StatusCode::FORBIDDEN,
                "forbidden",
                "Forbidden",
                "conversation not found or not owned by caller",
                &trace_id,
            );
        }
        Err(err) => return map_storage_error(err, &trace_id),
    }

    let _cancelled = state.cancel_active_turn(&claims.tenant_id, &claims.sub, &conversation_id);
    json_response(
        StatusCode::OK,
        &json!({
            "v": 1,
            "status": "cancelled",
        }),
        &trace_id,
    )
}

/// `GET /api/v1/memories`
pub(crate) async fn handle_list_memories(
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
    let (cursor, limit) = match parse_pagination_query(req.uri().query(), MAX_PAGE_LIMIT) {
        Ok(p) => p,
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

    match list_memories(&state.pool, &ctx, &state.seed_512, cursor.as_deref(), limit) {
        Ok(page) => {
            let memories: Vec<Value> = page
                .items
                .into_iter()
                .map(|m| {
                    json!({
                        "memory_id": m.memory_id,
                        "content": m.content,
                        "confirmed": m.confirmed,
                        "updated_at": m.updated_at,
                    })
                })
                .collect();
            json_response(
                StatusCode::OK,
                &json!({
                    "v": 1,
                    "memories": memories,
                    "next_cursor": page.next_cursor,
                }),
                &trace_id,
            )
        }
        Err(err) => map_storage_error(err, &trace_id),
    }
}

/// `PATCH /api/v1/memories`
pub(crate) async fn handle_update_memory(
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
    let parsed: MemoryUpdatePayload = match parse_json_body(&body_bytes) {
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
            "memory update payload version must be 1",
            &trace_id,
        );
    }

    let now_ms = state.clock.now_unix_millis();
    if let Some(ref key) = idem_key {
        match state.check_idempotency(
            &claims,
            "PATCH",
            "/api/v1/memories",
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

    match update_memory(
        &state.pool,
        &ctx,
        &state.seed_512,
        &parsed.memory_id,
        &parsed.content,
        true,
        state.clock.as_ref(),
    ) {
        Ok(rec) => {
            let body = json!({
                "memory_id": rec.memory_id,
                "content": rec.content,
                "confirmed": rec.confirmed,
                "updated_at": rec.updated_at,
            });
            if let Some(key) = idem_key {
                state.store_idempotency(
                    &claims,
                    "PATCH",
                    "/api/v1/memories",
                    key,
                    request_sha256,
                    body.clone(),
                    now_ms,
                );
            }
            json_response(StatusCode::OK, &body, &trace_id)
        }
        Err(err) => map_storage_error(err, &trace_id),
    }
}

/// `DELETE /api/v1/memories?memory_id=...`
pub(crate) async fn handle_delete_memory(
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
    let Some(memory_id) = extract_required_query_param(req.uri().query(), "memory_id") else {
        return problem_response(
            StatusCode::BAD_REQUEST,
            "missing-memory-id",
            "Bad Request",
            "missing required query parameter memory_id",
            &trace_id,
        );
    };

    match delete_memory(&state.pool, &ctx, &memory_id) {
        Ok(()) => json_response(
            StatusCode::OK,
            &json!({
                "v": 1,
                "status": "deleted",
            }),
            &trace_id,
        ),
        Err(err) => map_storage_error(err, &trace_id),
    }
}

/// `GET /api/v1/rules`
pub(crate) async fn handle_list_rules(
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
    let (cursor, limit) = match parse_pagination_query(req.uri().query(), MAX_PAGE_LIMIT) {
        Ok(p) => p,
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

    match list_rules(&state.pool, &ctx, &state.seed_512, cursor.as_deref(), limit) {
        Ok(page) => {
            let mut rules_json = Vec::with_capacity(page.items.len());
            for r in page.items {
                if let Ok(serialized) = serde_json::to_string(&r) {
                    rules_json.push(serialized);
                }
            }
            json_response(
                StatusCode::OK,
                &json!({
                    "v": 1,
                    "rules_json": rules_json,
                    "next_cursor": page.next_cursor,
                }),
                &trace_id,
            )
        }
        Err(err) => map_storage_error(err, &trace_id),
    }
}

/// `PUT /api/v1/rules`
pub(crate) async fn handle_put_rule(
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
    let parsed: RulePutPayload = match parse_json_body(&body_bytes) {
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
            "rule payload version must be 1",
            &trace_id,
        );
    }

    let dev_record = match lookup_device_for_dr_ack(
        &state.pool,
        &claims.tenant_id,
        &claims.device_id,
        &claims.sub,
    ) {
        Ok(Some(rec)) => rec,
        Ok(None) => {
            return problem_response(
                StatusCode::FORBIDDEN,
                "device-not-found",
                "Forbidden",
                "caller device not active or not found",
                &trace_id,
            );
        }
        Err(err) => return map_storage_error(err, &trace_id),
    };
    let Some(actor_role) = parse_user_role_str(&dev_record.user_role) else {
        return problem_response(
            StatusCode::FORBIDDEN,
            "invalid-role",
            "Forbidden",
            "caller role not recognized",
            &trace_id,
        );
    };
    if !dev_record.user_active {
        return problem_response(
            StatusCode::FORBIDDEN,
            "user-inactive",
            "Forbidden",
            "caller user is inactive",
            &trace_id,
        );
    }
    if dev_record.pairing_state != "ACTIVE" {
        return problem_response(
            StatusCode::FORBIDDEN,
            "device-not-active",
            "Forbidden",
            "caller device pairing state must be ACTIVE",
            &trace_id,
        );
    }

    let now_ms = state.clock.now_unix_millis();
    if let Some(ref key) = idem_key {
        match state.check_idempotency(&claims, "PUT", "/api/v1/rules", key, request_sha256, now_ms)
        {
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

    let capability_scope = if parsed.rule_id.is_some() {
        String::new()
    } else {
        "default".to_owned()
    };
    let input = UpsertRuleInput {
        rule_id: parsed.rule_id,
        capability_scope,
        max_autonomy_level: parsed.max_autonomy_level,
        custom_instructions: String::new(),
        quiet_hours_json: parsed.quiet_hours_json,
        preferred_tone: None,
    };
    match upsert_rule(
        &state.pool,
        &ctx,
        actor_role,
        &state.seed_512,
        &input,
        state.clock.as_ref(),
    ) {
        Ok(_rec) => {
            let body = json!({
                "v": 1,
                "status": "ok",
            });
            if let Some(key) = idem_key {
                state.store_idempotency(
                    &claims,
                    "PUT",
                    "/api/v1/rules",
                    key,
                    request_sha256,
                    body.clone(),
                    now_ms,
                );
            }
            json_response(StatusCode::OK, &body, &trace_id)
        }
        Err(err) => map_storage_error(err, &trace_id),
    }
}

/// `DELETE /api/v1/rules?rule_id=...`
pub(crate) async fn handle_delete_rule(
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
    let Some(rule_id) = extract_required_query_param(req.uri().query(), "rule_id") else {
        return problem_response(
            StatusCode::BAD_REQUEST,
            "missing-rule-id",
            "Bad Request",
            "missing required query parameter rule_id",
            &trace_id,
        );
    };

    match delete_rule(&state.pool, &ctx, &rule_id) {
        Ok(()) => json_response(
            StatusCode::OK,
            &json!({
                "v": 1,
                "status": "deleted",
            }),
            &trace_id,
        ),
        Err(err) => map_storage_error(err, &trace_id),
    }
}

/// `POST /api/v1/reports/ai-abuse`
pub(crate) async fn handle_post_ai_abuse_report(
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
    let parsed: AiAbuseReportPayload = match parse_json_body(&body_bytes) {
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
            "ai-abuse report payload version must be 1",
            &trace_id,
        );
    }
    let category = parsed.category.trim();
    if !ALLOWED_ABUSE_CATEGORIES.contains(&category) {
        return problem_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid-category",
            "Unprocessable Entity",
            "unsupported AI abuse report category",
            &trace_id,
        );
    }
    let validated_trace_id_ref = match parsed.trace_id_ref.as_deref().map(str::trim) {
        Some(tid) if !tid.is_empty() => {
            if !is_valid_trace_id_ref(tid) {
                return problem_response(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "invalid-trace-id-ref",
                    "Unprocessable Entity",
                    "trace_id_ref must be 1..=128 ASCII chars in [A-Za-z0-9_-]",
                    &trace_id,
                );
            }
            Some(tid)
        }
        _ => None,
    };

    let now_ms = state.clock.now_unix_millis();
    if let Some(ref key) = idem_key {
        match state.check_idempotency(
            &claims,
            "POST",
            "/api/v1/reports/ai-abuse",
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

    match record_ai_abuse_report(
        &state.pool,
        &ctx,
        &state.seed_512,
        category,
        validated_trace_id_ref,
        parsed.note_0pii.as_deref(),
        state.clock.as_ref(),
    ) {
        Ok(report_id) => {
            let body = json!({
                "v": 1,
                "report_id": report_id,
                "status": "recorded",
            });
            if let Some(key) = idem_key {
                state.store_idempotency(
                    &claims,
                    "POST",
                    "/api/v1/reports/ai-abuse",
                    key,
                    request_sha256,
                    body.clone(),
                    now_ms,
                );
            }
            json_response(StatusCode::OK, &body, &trace_id)
        }
        Err(err) => map_storage_error(err, &trace_id),
    }
}
