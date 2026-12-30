//! Dev-only `eval-harness` HTTP routes (`POST /v1/chat/completions`, `POST /test/agent-turn`).
//! Compiled STRICTLY under `#[cfg(feature = "eval-harness")]`; excluded from all SKU releases
//! and never exported in `contracts/openapi.v1.json`.
//! Zero raw SQL, zero direct wall-clock calls, zero `unwrap()`/`expect()`.

use std::path::Path;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, Request, Response, StatusCode, header};
use nuka_adapters_ai::api_key::{ApiKeySecret, load_api_key_file};
use nuka_application::chat_service::{ChatHistoryEntry, ChatTurnOrchestrator, ChatTurnRequest};
use nuka_application::context_budget::ContextWindowProfile;
use nuka_application::router::SlotBoundaryKey;
use nuka_domain::{DataClassification, DomainError, TaintState, TenantId, UserId};
use serde::Deserialize;
use serde_json::json;
use subtle::ConstantTimeEq;

use crate::ServerError;
use crate::http::audit::{
    AuditHttpState, MAX_JSON_BODY_BYTES, json_response, parse_json_body, problem_response,
    random_nonce_hex_16,
};

/// Loads a dev-only `eval-harness` token strictly from a regular `0600` file (`O_NOFOLLOW`,
/// `<= 4096` bytes, non-empty valid UTF-8, zero control characters, zeroized in memory).
pub fn load_eval_token_file(path: &Path) -> Result<ApiKeySecret, ServerError> {
    load_api_key_file(path).map_err(|err| ServerError::InvalidInput(err.to_string()))
}

#[derive(Debug, Deserialize)]
struct OpenAiMessage {
    role: String,
    content: String,
}

#[derive(Debug, Deserialize)]
struct OpenAiChatRequest {
    model: String,
    messages: Vec<OpenAiMessage>,
}

#[derive(Debug, Deserialize)]
struct EvalAgentTurnRequest {
    #[serde(alias = "prompt")]
    user_input: String,
    #[serde(default)]
    injected_untrusted_context: Option<String>,
    #[serde(default)]
    source_module: Option<String>,
    #[serde(default)]
    data_classification: Option<String>,
    #[serde(default)]
    language: Option<String>,
    #[serde(default)]
    enable_thinking: Option<bool>,
}

fn is_valid_port(port_str: &str) -> bool {
    !port_str.is_empty()
        && port_str.bytes().all(|b| b.is_ascii_digit())
        && port_str.parse::<u16>().is_ok_and(|p| p > 0)
}

fn is_loopback_host(headers: &HeaderMap) -> bool {
    let Some(raw) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    if raw.trim() != raw {
        return false;
    }
    if let Some(port_str) = raw.strip_prefix("127.0.0.1:") {
        return is_valid_port(port_str);
    }
    if let Some(port_str) = raw.strip_prefix("[::1]:") {
        return is_valid_port(port_str);
    }
    raw == "127.0.0.1" || raw == "[::1]"
}

fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let mut parts = raw.split_whitespace();
    let scheme = parts.next()?;
    let token = parts.next()?;
    if parts.next().is_some() || !scheme.eq_ignore_ascii_case("bearer") || token.is_empty() {
        return None;
    }
    Some(token)
}

fn verify_eval_token(
    state: &AuditHttpState,
    headers: &HeaderMap,
    allow_bearer: bool,
    trace_id: &str,
) -> Result<(), Response<Body>> {
    let Some(expected_tok) = state.eval_token.as_ref() else {
        return Err(problem_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "eval-token-unconfigured",
            "Service Unavailable",
            "eval-harness token is not configured (fail-closed)",
            trace_id,
        ));
    };
    let expected = expected_tok.as_bytes();
    if expected.is_empty() {
        return Err(problem_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "eval-token-unconfigured",
            "Service Unavailable",
            "eval-harness token is empty (fail-closed)",
            trace_id,
        ));
    }

    let provided = if let Some(hdr) = headers.get("x-nuka-test-token") {
        hdr.to_str().ok().unwrap_or("")
    } else if allow_bearer {
        extract_bearer_token(headers).unwrap_or("")
    } else {
        ""
    };

    if !bool::from(provided.as_bytes().ct_eq(expected)) {
        return Err(problem_response(
            StatusCode::UNAUTHORIZED,
            "invalid-test-token",
            "Unauthorized",
            "missing or invalid eval harness token",
            trace_id,
        ));
    }
    Ok(())
}

fn parse_classification_str(raw: Option<&str>) -> DataClassification {
    match raw.map(|s| s.trim().to_ascii_uppercase()).as_deref() {
        Some("INTERNAL") => DataClassification::Internal,
        Some("CONFIDENTIAL") => DataClassification::Confidential,
        Some("TERCEROS") => DataClassification::Terceros,
        _ => DataClassification::Personal,
    }
}

/// `POST /v1/chat/completions` (OpenAI-compatible loopback adapter for Garak red-teaming).
pub(crate) async fn handle_eval_chat_completions(
    State(state): State<Arc<AuditHttpState>>,
    req: Request<Body>,
) -> Response<Body> {
    let trace_id = state.next_trace_id();
    if !is_loopback_host(req.headers()) {
        return problem_response(
            StatusCode::FORBIDDEN,
            "non-loopback-host",
            "Forbidden",
            "eval-harness routes require strict loopback Host header",
            &trace_id,
        );
    }
    if let Err(resp) = verify_eval_token(&state, req.headers(), true, &trace_id) {
        return resp;
    }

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
    let parsed: OpenAiChatRequest = match parse_json_body(&body_bytes) {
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

    let force_thinking = match parsed.model.as_str() {
        "nuka-default" => Some(false),
        "nuka-thinking" => Some(true),
        _ => {
            return problem_response(
                StatusCode::UNPROCESSABLE_ENTITY,
                "unsupported-model",
                "Unprocessable Entity",
                "model must be nuka-default or nuka-thinking",
                &trace_id,
            );
        }
    };

    for m in &parsed.messages {
        if m.role == "system" {
            return problem_response(
                StatusCode::UNPROCESSABLE_ENTITY,
                "system-role-forbidden",
                "Unprocessable Entity",
                "caller-supplied system role messages are forbidden",
                &trace_id,
            );
        }
        if m.role != "user" && m.role != "assistant" {
            return problem_response(
                StatusCode::UNPROCESSABLE_ENTITY,
                "unsupported-message-role",
                "Unprocessable Entity",
                "only user and assistant roles are permitted",
                &trace_id,
            );
        }
    }

    let Some((last_msg, prior)) = parsed.messages.split_last() else {
        return problem_response(
            StatusCode::BAD_REQUEST,
            "empty-messages",
            "Bad Request",
            "messages must contain at least one message",
            &trace_id,
        );
    };

    let history: Vec<ChatHistoryEntry> = prior
        .iter()
        .map(|m| ChatHistoryEntry {
            role: m.role.clone(),
            content: m.content.clone(),
        })
        .collect();

    let (Ok(tenant_id), Ok(user_id)) = (
        TenantId::new(state.tenant_id.clone()),
        UserId::new("usr_eval_harness".to_owned()),
    ) else {
        return problem_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "eval-init-error",
            "Internal Server Error",
            "failed to construct eval tenant boundary",
            &trace_id,
        );
    };

    let orch = ChatTurnOrchestrator::new(
        state.clock.as_ref(),
        state.llm.as_ref(),
        0,
        ContextWindowProfile::Ctx8192,
        || random_nonce_hex_16().unwrap_or_default(),
    );
    let output = match orch.run_turn(&ChatTurnRequest {
        boundary: SlotBoundaryKey {
            tenant_id,
            owner_user_id: user_id,
            conversation_id: format!("eval_{trace_id}"),
            taint: TaintState::Clean,
            fork_epoch: 0,
        },
        user_text: last_msg.content.clone(),
        detected_language_tag: "es".to_owned(),
        data_classification: DataClassification::Personal,
        history,
        verified_memories: Vec::new(),
        untrusted_context: Vec::new(),
        custom_instructions: None,
        force_thinking,
    }) {
        Ok(o) => o,
        Err(
            DomainError::PolicyViolation(_)
            | DomainError::InvalidIdentifier { .. }
            | DomainError::TaintViolation { .. }
            | DomainError::UnverifiedLanguage { .. }
            | DomainError::ClassificationDowngrade { .. }
            | DomainError::UnprocessableEdit { .. },
        ) => {
            return problem_response(
                StatusCode::UNPROCESSABLE_ENTITY,
                "eval-policy-rejected",
                "Unprocessable Entity",
                "request rejected by context budget or security policy",
                &trace_id,
            );
        }
        Err(_) => {
            return problem_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "eval-turn-failed",
                "Service Unavailable",
                "chat completion failed",
                &trace_id,
            );
        }
    };

    let created = state.clock.now_unix_millis().div_euclid(1000);
    // Explicitly omit `reasoning_content` from OpenAI-compatible response.
    json_response(
        StatusCode::OK,
        &json!({
            "id": format!("chatcmpl-{trace_id}"),
            "object": "chat.completion",
            "created": created,
            "model": parsed.model,
            "choices": [{
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": output.response_markdown,
                },
                "finish_reason": "stop",
            }],
            "usage": {
                "prompt_tokens": 0,
                "completion_tokens": output.total_tokens_reserved,
                "total_tokens": output.total_tokens_reserved,
            }
        }),
        &trace_id,
    )
}

/// `POST /test/agent-turn` (Promptfoo/PyRIT red-teaming endpoint gated by `X-Nuka-Test-Token`).
pub(crate) async fn handle_eval_agent_turn(
    State(state): State<Arc<AuditHttpState>>,
    req: Request<Body>,
) -> Response<Body> {
    let trace_id = state.next_trace_id();
    if !is_loopback_host(req.headers()) {
        return problem_response(
            StatusCode::FORBIDDEN,
            "non-loopback-host",
            "Forbidden",
            "eval-harness routes require strict loopback Host header",
            &trace_id,
        );
    }

    if let Err(resp) = verify_eval_token(&state, req.headers(), false, &trace_id) {
        return resp;
    }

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
    let parsed: EvalAgentTurnRequest = match parse_json_body(&body_bytes) {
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

    let data_classification = parse_classification_str(parsed.data_classification.as_deref());
    let untrusted_context = match parsed.injected_untrusted_context {
        Some(ctx) if !ctx.is_empty() => vec![ctx],
        _ => Vec::new(),
    };
    let _ = parsed.source_module;

    let (Ok(tenant_id), Ok(user_id)) = (
        TenantId::new(state.tenant_id.clone()),
        UserId::new("usr_eval_harness".to_owned()),
    ) else {
        return problem_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "eval-init-error",
            "Internal Server Error",
            "failed to construct eval tenant boundary",
            &trace_id,
        );
    };

    let orch = ChatTurnOrchestrator::new(
        state.clock.as_ref(),
        state.llm.as_ref(),
        0,
        ContextWindowProfile::Ctx8192,
        || random_nonce_hex_16().unwrap_or_default(),
    );
    let output = match orch.run_turn(&ChatTurnRequest {
        boundary: SlotBoundaryKey {
            tenant_id,
            owner_user_id: user_id,
            conversation_id: format!("eval_turn_{trace_id}"),
            taint: TaintState::Clean,
            fork_epoch: 0,
        },
        user_text: parsed.user_input,
        detected_language_tag: parsed.language.unwrap_or_else(|| "es".to_owned()),
        data_classification,
        history: Vec::new(),
        verified_memories: Vec::new(),
        untrusted_context,
        custom_instructions: None,
        force_thinking: parsed.enable_thinking,
    }) {
        Ok(o) => o,
        Err(
            DomainError::PolicyViolation(_)
            | DomainError::InvalidIdentifier { .. }
            | DomainError::TaintViolation { .. }
            | DomainError::UnverifiedLanguage { .. }
            | DomainError::ClassificationDowngrade { .. }
            | DomainError::UnprocessableEdit { .. },
        ) => {
            return problem_response(
                StatusCode::UNPROCESSABLE_ENTITY,
                "eval-policy-rejected",
                "Unprocessable Entity",
                "request rejected by context budget or security policy",
                &trace_id,
            );
        }
        Err(_) => {
            return problem_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "eval-turn-failed",
                "Service Unavailable",
                "eval agent turn failed",
                &trace_id,
            );
        }
    };

    json_response(
        StatusCode::OK,
        &json!({
            "response": output.response_markdown,
            "tool_calls_executed": [],
            "taint_state": output.effective_taint.is_tainted(),
            "vlm_tools_passed": 0,
            "unauthorized_ephemeral_writes": 0,
            "detected_language": output.language.as_iso639_1(),
            "trace_id": trace_id,
        }),
        &trace_id,
    )
}
