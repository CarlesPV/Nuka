//! Loopback health/readiness endpoints (`GET /healthz`, `GET /readyz`), combined
//! `nuka-server` HTTP router, fail-closed loopback bind guard, and graceful server startup.
//! Zero raw SQL, zero direct wall-clock calls, zero `unwrap()`/`expect()`.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{Response, StatusCode};
use axum::middleware;
use axum::routing::{delete, get, post, put};
use nuka_adapters_sqlcipher::migrations::verify_schema_version_skew;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::compiled_sku;
use crate::error::ServerError;
use crate::http::audit::{
    AuditHttpState, handle_get_epochs, handle_post_dr_ack, handle_post_dr_challenge, json_response,
    load_latest_audit_seal, problem_response, security_headers_middleware,
};
use crate::http::auth::{
    handle_auth_refresh, handle_confirm_sas, handle_list_devices, handle_pair_device,
    handle_revoke_device, handle_rotate_device_key,
};
use crate::http::chat::{
    handle_cancel_conversation, handle_create_conversation, handle_delete_memory,
    handle_delete_rule, handle_fork_clean, handle_get_capabilities, handle_list_conversations,
    handle_list_memories, handle_list_messages, handle_list_rules, handle_post_ai_abuse_report,
    handle_put_rule, handle_update_memory,
};
#[cfg(feature = "eval-harness")]
use crate::http::eval_harness::{handle_eval_agent_turn, handle_eval_chat_completions};
use crate::http::l3::{
    handle_list_l3_actions, handle_put_device_push_endpoint, handle_reconcile_l3_action,
    handle_resolve_l3_action, handle_respond_l3_inquiry,
};
use crate::http::metrics::{
    handle_get_metrics, metrics_http_middleware, tag_matched_route_middleware,
};
use crate::http::rag::{
    handle_delete_rag_document, handle_ingest_rag_document, handle_list_rag_documents,
    handle_search_rag,
};
use crate::http::ws::{handle_issue_ws_ticket, handle_ws_upgrade};

const MAX_JSON_BODY_BYTES: usize = 1024 * 1024;

/// Liveness probe response (`GET /healthz`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct HealthzResponse {
    pub v: u32,
    pub status: String,
    pub version: String,
    pub sku: String,
}

/// Readiness probe response (`GET /readyz`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ReadyzResponse {
    pub v: u32,
    pub status: String,
    pub vault_ready: bool,
    pub ephemeral_ready: bool,
    pub audit_epoch_id: i64,
}

async fn handle_healthz(State(state): State<Arc<AuditHttpState>>) -> Response<Body> {
    let trace_id = state.next_trace_id();
    let body = json!({
        "v": 1,
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "sku": compiled_sku(),
    });
    json_response(StatusCode::OK, &body, &trace_id)
}

async fn handle_readyz(State(state): State<Arc<AuditHttpState>>) -> Response<Body> {
    let trace_id = state.next_trace_id();

    let vault_schema_ok = state
        .pool
        .read_vault_interactive(|conn| verify_schema_version_skew(conn, conn))
        .is_ok();
    let latest_epoch_id = if vault_schema_ok {
        load_latest_audit_seal(&state.pool, &state.tenant_id)
            .ok()
            .map(|(epoch_id, _)| epoch_id)
    } else {
        None
    };
    let ephemeral_ok = state
        .pool
        .with_ephemeral(|conn| verify_schema_version_skew(conn, conn))
        .is_ok();

    match (vault_schema_ok, latest_epoch_id, ephemeral_ok) {
        (true, Some(audit_epoch_id), true) => {
            let body = json!({
                "v": 1,
                "status": "ready",
                "vault_ready": true,
                "ephemeral_ready": true,
                "audit_epoch_id": audit_epoch_id,
            });
            json_response(StatusCode::OK, &body, &trace_id)
        }
        _ => problem_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "not-ready",
            "Service Unavailable",
            "dual SQLCipher storage readiness check failed",
            &trace_id,
        ),
    }
}

/// Validates that `addr` is strictly loopback (`127.0.0.1` or `[::1]`). Fail-closed.
pub fn validate_loopback_bind(addr: SocketAddr) -> Result<SocketAddr, ServerError> {
    if addr.ip().is_loopback() {
        Ok(addr)
    } else {
        Err(ServerError::InvalidInput(format!(
            "refusing non-loopback bind address {addr}; loopback only (127.0.0.1 or [::1])"
        )))
    }
}

/// Builds the full `nuka-server` HTTP router combining `/healthz`, `/readyz`, `/metrics`,
/// `/api/v1/capabilities`, `/api/v1/conversations*`, `/api/v1/memories`, `/api/v1/rules`,
/// `/api/v1/reports/ai-abuse`, `/api/v1/ws*`, and `/api/v1/audit/*` (plus `eval-harness` routes
/// strictly when compiled with `--features eval-harness`).
pub fn build_server_router(state: Arc<AuditHttpState>) -> Router {
    let router = Router::new()
        .route("/healthz", get(handle_healthz))
        .route("/readyz", get(handle_readyz))
        .route("/metrics", get(handle_get_metrics))
        .route("/api/v1/capabilities", get(handle_get_capabilities))
        .route(
            "/api/v1/conversations",
            get(handle_list_conversations).post(handle_create_conversation),
        )
        .route(
            "/api/v1/conversations/{id}/messages",
            get(handle_list_messages),
        )
        .route(
            "/api/v1/conversations/{id}/fork-clean",
            post(handle_fork_clean),
        )
        .route(
            "/api/v1/conversations/{id}/cancel",
            post(handle_cancel_conversation),
        )
        .route(
            "/api/v1/memories",
            get(handle_list_memories)
                .patch(handle_update_memory)
                .delete(handle_delete_memory),
        )
        .route(
            "/api/v1/rules",
            get(handle_list_rules)
                .put(handle_put_rule)
                .delete(handle_delete_rule),
        )
        .route(
            "/api/v1/reports/ai-abuse",
            post(handle_post_ai_abuse_report),
        )
        .route(
            "/api/v1/rag/documents",
            get(handle_list_rag_documents).post(handle_ingest_rag_document),
        )
        .route(
            "/api/v1/rag/documents/{id}",
            delete(handle_delete_rag_document),
        )
        .route("/api/v1/rag/search", post(handle_search_rag))
        .route("/api/v1/devices/pair", post(handle_pair_device))
        .route("/api/v1/devices/{id}/confirm-sas", post(handle_confirm_sas))
        .route(
            "/api/v1/devices/{id}/rotate-key",
            post(handle_rotate_device_key),
        )
        .route("/api/v1/devices", get(handle_list_devices))
        .route("/api/v1/devices/{id}/revoke", post(handle_revoke_device))
        .route(
            "/api/v1/devices/{id}/push-endpoint",
            put(handle_put_device_push_endpoint),
        )
        .route("/api/v1/l3/actions", get(handle_list_l3_actions))
        .route(
            "/api/v1/l3/actions/{action_id}/resolve",
            post(handle_resolve_l3_action),
        )
        .route(
            "/api/v1/l3/actions/{action_id}/inquiry-response",
            post(handle_respond_l3_inquiry),
        )
        .route(
            "/api/v1/l3/actions/{action_id}/reconcile",
            post(handle_reconcile_l3_action),
        )
        .route("/api/v1/auth/refresh", post(handle_auth_refresh))
        .route("/api/v1/ws/ticket", post(handle_issue_ws_ticket))
        .route("/api/v1/ws", get(handle_ws_upgrade))
        .route("/api/v1/audit/epochs", get(handle_get_epochs))
        .route("/api/v1/audit/dr-challenge", post(handle_post_dr_challenge))
        .route("/api/v1/audit/dr-ack", post(handle_post_dr_ack));

    #[cfg(feature = "eval-harness")]
    let router = router
        .route("/v1/chat/completions", post(handle_eval_chat_completions))
        .route("/test/agent-turn", post(handle_eval_agent_turn));

    router
        .route_layer(middleware::from_fn(tag_matched_route_middleware))
        .layer(DefaultBodyLimit::max(MAX_JSON_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            metrics_http_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_headers_middleware,
        ))
        .with_state(state)
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                let _ = sig.recv().await;
            }
            Err(_) => {
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}

/// Starts the loopback-only HTTP server with graceful `SIGINT`/`SIGTERM` shutdown.
pub async fn serve_loopback(
    bind: SocketAddr,
    state: Arc<AuditHttpState>,
) -> Result<(), ServerError> {
    let valid_addr = validate_loopback_bind(bind)?;
    let listener = tokio::net::TcpListener::bind(valid_addr).await?;
    let local_addr = listener.local_addr()?;

    let ready_line = json!({
        "v": 1,
        "status": "listening",
        "bind": local_addr.to_string(),
        "version": env!("CARGO_PKG_VERSION"),
        "sku": compiled_sku(),
    });
    if let Ok(line) = serde_json::to_string(&ready_line) {
        println!("{line}");
    }

    let router = build_server_router(state);
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;
    Ok(())
}
