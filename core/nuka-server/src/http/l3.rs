//! F1B Step 2A HTTP endpoints for L3 HITL approval inbox, `INQUIRY`, `UNKNOWN_EXTERNAL_OUTCOME`
//! reconciliation, blind `UnifiedPush/ntfy` push endpoint registration, and WS L3 event notices:
//! - `GET /api/v1/l3/actions`
//! - `POST /api/v1/l3/actions/{action_id}/resolve`
//! - `POST /api/v1/l3/actions/{action_id}/inquiry-response`
//! - `POST /api/v1/l3/actions/{action_id}/reconcile`
//! - `PUT /api/v1/devices/{id}/push-endpoint`
//!
//! Security & determinism invariants:
//! - `#![deny(unsafe_code)]`, zero raw SQL, zero direct wall-clock calls (`state.clock` only),
//!   zero `unwrap()`/`expect()`, zero floats in signed schemas.
//! - Every mutating L3 endpoint requires `Idempotency-Key`, checks PASETO + `RevocationCache`,
//!   enforces hardware `ES256` DER *low-S* signatures over canonical `nuka-*-v1\0` JCS payloads,
//!   and commits strictly inside `revocation_cache.with_checked_read_guard`.
//! - Blind wakes carry strictly the opaque `wk_*` `wake_id` (never `act_*`, PII, or `TERCEROS`).

use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{Request, Response, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use nuka_adapters_push::validate_push_endpoint_url;
use nuka_adapters_sqlcipher::StorageError;
use nuka_adapters_sqlcipher::device_store::{
    DeviceWithUserRole, get_device_with_user_role, list_active_user_push_endpoints,
    update_device_push_endpoint,
};
use nuka_adapters_sqlcipher::l3_store::{
    EnqueueL3ActionInput, L3ActionRecord, L3InquiryCommitInput, L3ReconcileCommitInput,
    L3ResolutionCommitInput, commit_l3_resolution, count_pending_l3_actions, enqueue_l3_action,
    get_l3_action_scoped, list_l3_actions_paginated, reconcile_l3_action,
    record_l3_inquiry_response,
};
use nuka_adapters_sqlcipher::pragmas::{format_rfc3339_from_millis, format_rfc3339_utc};
use nuka_application::l3_service::{
    L3ApprovalSigningInput, build_l3_approval_signing_payload, build_l3_inquiry_signing_payload,
    build_l3_reconcile_signing_payload, compute_l3_ttl_secs, validate_l3_client_timestamp,
    validate_l3_inquiry_inputs, validate_l3_prefix_classification, validate_l3_reconcile_inputs,
    validate_l3_resolve_inputs, verify_effective_sha256,
};
use nuka_domain::autonomy::{
    AttestationTier, AuthMethod, CrlStatus, DEFAULT_L3_LEASE_SECS, DeploymentMode, L3ActionStatus,
    L3Decision, ReconciledOutcome, UserRole, check_l3_device_eligibility,
};
use nuka_domain::{
    DataClassification, DeviceId, DomainError, ScopedUserCtx, SessionId, TenantId, UserId,
};
use nuka_infra_common::crypto::paseto::PasetoClaims;
use nuka_infra_common::crypto::signing::verify_domain_jcs_es256;
use nuka_infra_common::crypto::tags;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::http::audit::{
    AuditHttpState, IdempotencyLookup, MAX_JSON_BODY_BYTES, authenticate_request,
    extract_idempotency_key, json_response, parse_json_body, problem_response,
};
use crate::openapi::{
    L3ActionSummaryDto, L3InquiryResponseRequest, L3ReconcileRequest, L3ResolveRequest,
};

const DEFAULT_PAGE_LIMIT: usize = 50;
const MAX_PAGE_LIMIT: usize = 100;
/// Maximum number of push endpoints notified per user on a single L3 event.
pub const MAX_PUSH_ENDPOINTS_PER_USER: usize = 8;
/// Maximum concurrent background push dispatch tasks per `AuditHttpState`.
pub const MAX_CONCURRENT_PUSH_TASKS: usize = 16;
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

/// Scoped WebSocket notification broadcast over `AuditHttpState::l3_event_tx`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct L3WsNotice {
    pub tenant_id: String,
    pub owner_user_id: String,
    pub event_name: &'static str,
    pub payload: Value,
    pub pending_l3_count: usize,
}

/// Request payload for `PUT /api/v1/devices/{id}/push-endpoint`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DevicePushEndpointRequest {
    pub v: u32,
    pub provider: String,
    pub endpoint_url: String,
}

const fn deployment_mode_for_sku() -> DeploymentMode {
    #[cfg(feature = "sku-b2b-f40")]
    {
        DeploymentMode::B2bF40
    }
    #[cfg(not(feature = "sku-b2b-f40"))]
    {
        DeploymentMode::PersonalF0F3
    }
}

const fn classification_str(cls: DataClassification) -> &'static str {
    match cls {
        DataClassification::Personal => "PERSONAL",
        DataClassification::Internal => "INTERNAL",
        DataClassification::Confidential => "CONFIDENTIAL",
        DataClassification::Terceros => "TERCEROS",
    }
}

const fn status_str(status: L3ActionStatus) -> &'static str {
    match status {
        L3ActionStatus::WaitingData => "WAITING_DATA",
        L3ActionStatus::PendingReview => "PENDING_REVIEW",
        L3ActionStatus::ExecutingL3 => "EXECUTING_L3",
        L3ActionStatus::UnknownExternalOutcome => "UNKNOWN_EXTERNAL_OUTCOME",
        L3ActionStatus::Executed => "EXECUTED",
        L3ActionStatus::ReconciledNotExecuted => "RECONCILED_NOT_EXECUTED",
        L3ActionStatus::Rejected => "REJECTED",
        L3ActionStatus::Expired => "EXPIRED",
    }
}

const fn decision_str(decision: L3Decision) -> &'static str {
    match decision {
        L3Decision::Approve => "APPROVE",
        L3Decision::ApproveEdited => "APPROVE_EDITED",
        L3Decision::Reject => "REJECT",
    }
}

const fn reconciled_outcome_str(outcome: ReconciledOutcome) -> &'static str {
    match outcome {
        ReconciledOutcome::ConfirmedExecuted => "CONFIRMED_EXECUTED",
        ReconciledOutcome::ConfirmedNotExecuted => "CONFIRMED_NOT_EXECUTED",
    }
}

fn parse_attestation_tier(raw: &str) -> Option<AttestationTier> {
    match raw {
        "STRONGBOX" => Some(AttestationTier::StrongBox),
        "TEE" => Some(AttestationTier::Tee),
        "TPM2" => Some(AttestationTier::Tpm2),
        "SOFTWARE_AUDIT" => Some(AttestationTier::SoftwareAudit),
        _ => None,
    }
}

fn parse_crl_status(raw: &str) -> Option<CrlStatus> {
    match raw {
        "VERIFIED_OFFLINE_CRL" => Some(CrlStatus::VerifiedOfflineCrl),
        "UNVERIFIED_OFFLINE" => Some(CrlStatus::UnverifiedOffline),
        "REVOKED" => Some(CrlStatus::Revoked),
        _ => None,
    }
}

fn build_scoped_ctx(claims: &PasetoClaims) -> Option<ScopedUserCtx> {
    let t_id = TenantId::new(claims.tenant_id.clone()).ok()?;
    let u_id = UserId::new(claims.sub.clone()).ok()?;
    Some(ScopedUserCtx::new(t_id, u_id))
}

fn build_revocation_ids(claims: &PasetoClaims) -> Option<(TenantId, UserId, DeviceId, SessionId)> {
    Some((
        TenantId::new(claims.tenant_id.clone()).ok()?,
        UserId::new(claims.sub.clone()).ok()?,
        DeviceId::new(claims.device_id.clone()).ok()?,
        SessionId::new(claims.session_id.clone()).ok()?,
    ))
}

fn check_device_for_l3(
    state: &AuditHttpState,
    claims: &PasetoClaims,
    require_owner_or_admin: bool,
    trace_id: &str,
) -> Result<DeviceWithUserRole, Response<Body>> {
    let dev = match get_device_with_user_role(&state.pool, &claims.tenant_id, &claims.device_id) {
        Ok(Some(d)) => d,
        Ok(None) => {
            return Err(problem_response(
                StatusCode::FORBIDDEN,
                "device-not-found",
                "Forbidden",
                "authenticated device is not registered for this tenant",
                trace_id,
            ));
        }
        Err(_) => {
            return Err(problem_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "device-lookup-failed",
                "Internal Server Error",
                "failed to verify device eligibility",
                trace_id,
            ));
        }
    };

    if dev.device.user_id != claims.sub
        || !dev.owner_active
        || dev.device.pairing_state != "ACTIVE"
        || dev.device.revoked_at.is_some()
        || dev.device_pubkey_spki.is_empty()
    {
        return Err(problem_response(
            StatusCode::FORBIDDEN,
            "device-ineligible",
            "Forbidden",
            "active unrevoked device belonging to caller is required",
            trace_id,
        ));
    }

    if require_owner_or_admin && !matches!(dev.owner_role, UserRole::Owner | UserRole::Admin) {
        return Err(problem_response(
            StatusCode::FORBIDDEN,
            "rbac-denied",
            "Forbidden",
            "only OWNER or ADMIN may reconcile UNKNOWN_EXTERNAL_OUTCOME actions",
            trace_id,
        ));
    }

    let (Some(tier), Some(crl)) = (
        parse_attestation_tier(&dev.device.hardware_attestation_tier),
        parse_crl_status(&dev.device.crl_verification_status),
    ) else {
        return Err(problem_response(
            StatusCode::FORBIDDEN,
            "device-ineligible",
            "Forbidden",
            "device attestation or CRL status is invalid for L3 signing",
            trace_id,
        ));
    };

    if check_l3_device_eligibility(
        deployment_mode_for_sku(),
        AuthMethod::HardwareEs256,
        tier,
        crl,
        dev.device.host_spki_confirmed,
    )
    .is_err()
    {
        return Err(problem_response(
            StatusCode::FORBIDDEN,
            "device-ineligible",
            "Forbidden",
            "device does not satisfy L3 hardware attestation and CRL eligibility",
            trace_id,
        ));
    }

    Ok(dev)
}

fn verify_nonce_ct(stored_b64: &str, claimed_b64: &str) -> Result<Vec<u8>, ()> {
    let stored = STANDARD.decode(stored_b64).map_err(|_| ())?;
    let claimed = STANDARD.decode(claimed_b64).map_err(|_| ())?;
    if stored.len() != claimed.len() || stored.is_empty() {
        return Err(());
    }
    if !bool::from(stored.ct_eq(&claimed)) {
        return Err(());
    }
    Ok(claimed)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_param(input: &str) -> Result<String, &'static str> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' {
            if i + 2 >= bytes.len() {
                return Err("malformed percent-encoding in query parameter");
            }
            let hi = hex_nibble(bytes[i + 1]).ok_or("invalid hex digit in query parameter")?;
            let lo = hex_nibble(bytes[i + 2]).ok_or("invalid hex digit in query parameter")?;
            let decoded = (hi << 4) | lo;
            if decoded < 0x20 || decoded == 0x7F {
                return Err("control character in query parameter is forbidden");
            }
            out.push(decoded);
            i += 3;
        } else {
            if b < 0x20 || b == 0x7F {
                return Err("control character in query parameter is forbidden");
            }
            out.push(b);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "query parameter must be valid UTF-8")
}

fn parse_list_l3_query(
    query: Option<&str>,
) -> Result<(Option<String>, usize, Option<String>), &'static str> {
    let mut cursor: Option<String> = None;
    let mut limit: usize = DEFAULT_PAGE_LIMIT;
    let mut status_filter: Option<String> = None;
    let Some(q) = query else {
        return Ok((cursor, limit, status_filter));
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
                if !v.is_empty() {
                    let decoded = percent_decode_param(v)?;
                    if !decoded.is_empty() {
                        cursor = Some(decoded);
                    }
                }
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
            "status" if !v.is_empty() => {
                let decoded = percent_decode_param(v)?;
                if !ALLOWED_L3_STATUSES.contains(&decoded.as_str()) {
                    return Err("unsupported status filter");
                }
                status_filter = Some(decoded);
            }
            _ => return Err("unknown query parameter"),
        }
    }
    Ok((cursor, limit, status_filter))
}

fn action_to_summary_dto(rec: L3ActionRecord, server_now: &str) -> L3ActionSummaryDto {
    L3ActionSummaryDto {
        action_id: rec.action_id,
        tool_name: rec.tool_name,
        status: status_str(rec.status).to_owned(),
        challenge_nonce: rec.challenge_nonce_b64,
        created_at: rec.created_at,
        wake_id: Some(rec.wake_id),
        source_module: Some(rec.source_module),
        data_classification: Some(classification_str(rec.data_classification).to_owned()),
        risk_level: Some(rec.risk_level),
        is_tainted: Some(rec.is_tainted),
        target_display: Some(rec.sender_or_target_display),
        target_ascii_punycode: Some(rec.target_ascii_punycode),
        original_canonical_args_sha256: Some(rec.original_canonical_args_sha256),
        effective_canonical_args_sha256: rec.effective_canonical_args_sha256,
        canonical_args_json: Some(rec.canonical_args_json),
        editable_fields_json: Some(rec.editable_fields_json),
        ai_inquiry: rec.ai_inquiry,
        inquiry_response: rec.inquiry_response,
        decision: rec.decision.map(|d| decision_str(d).to_owned()),
        execution_lease_id: rec.execution_lease_id,
        external_idempotency_key: rec.external_idempotency_key,
        reconciled_outcome: rec
            .reconciled_outcome
            .map(|o| reconciled_outcome_str(o).to_owned()),
        server_now: Some(server_now.to_owned()),
        expires_at: Some(rec.expires_at),
    }
}

fn broadcast_l3_update(state: &AuditHttpState, record: &L3ActionRecord, trace_id: &str) {
    let (Ok(t_id), Ok(u_id)) = (
        TenantId::new(record.tenant_id.clone()),
        UserId::new(record.owner_user_id.clone()),
    ) else {
        return;
    };
    let ctx = ScopedUserCtx::new(t_id, u_id);
    let pending_l3_count = count_pending_l3_actions(&state.pool, &ctx).unwrap_or(0);
    let now_rfc3339 = format_rfc3339_utc(state.clock.as_ref()).unwrap_or_default();

    state.broadcast_l3_event(L3WsNotice {
        tenant_id: record.tenant_id.clone(),
        owner_user_id: record.owner_user_id.clone(),
        event_name: "L3_ACTION_UPDATED",
        payload: json!({
            "v": 1,
            "type": "L3_ACTION_UPDATED",
            "event": "L3_ACTION_UPDATED",
            "trace_id": trace_id,
            "data": {
                "action_id": record.action_id,
                "wake_id": record.wake_id,
                "status": status_str(record.status),
                "decision": record.decision.map(decision_str),
                "reconciled_outcome": record.reconciled_outcome.map(reconciled_outcome_str),
                "pending_l3_count": pending_l3_count,
                "timestamp": now_rfc3339,
            },
        }),
        pending_l3_count,
    });

    let assistant_state = if pending_l3_count > 0 {
        (5u32, "waiting_approval")
    } else {
        (0u32, "idle")
    };
    state.broadcast_l3_event(L3WsNotice {
        tenant_id: record.tenant_id.clone(),
        owner_user_id: record.owner_user_id.clone(),
        event_name: "ASSISTANT_STATE_CHANGED",
        payload: json!({
            "v": 1,
            "type": "ASSISTANT_STATE_CHANGED",
            "event": "ASSISTANT_STATE_CHANGED",
            "trace_id": trace_id,
            "state": assistant_state.1,
            "data": {
                "state_id": assistant_state.0,
                "state_name": assistant_state.1,
                "pending_l3_count": pending_l3_count,
                "trigger_shiny": false,
                "timestamp": now_rfc3339,
            },
        }),
        pending_l3_count,
    });
}

fn map_unprocessable(err: &DomainError, trace_id: &str) -> Response<Body> {
    match err {
        DomainError::UnprocessableEdit { code, reason } => problem_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            code,
            "Unprocessable Entity",
            reason,
            trace_id,
        ),
        DomainError::JcsError(msg) => problem_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "jcs-validation-error",
            "Unprocessable Entity",
            msg,
            trace_id,
        ),
        DomainError::PolicyViolation(msg) => problem_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "policy-violation",
            "Unprocessable Entity",
            msg,
            trace_id,
        ),
        _ => problem_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid-l3-input",
            "Unprocessable Entity",
            "invalid L3 request payload",
            trace_id,
        ),
    }
}

fn map_storage_commit_error(err: &StorageError, trace_id: &str) -> Response<Body> {
    match err {
        StorageError::Domain(DomainError::InvalidStateTransition { .. })
        | StorageError::Domain(DomainError::Forbidden(_)) => problem_response(
            StatusCode::CONFLICT,
            "l3-state-conflict",
            "Conflict",
            "L3 action state, expiry, or challenge nonce changed",
            trace_id,
        ),
        StorageError::Domain(d) => map_unprocessable(d, trace_id),
        _ => problem_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "l3-commit-failed",
            "Internal Server Error",
            "failed to commit L3 action transition",
            trace_id,
        ),
    }
}

fn enqueue_and_broadcast_l3(
    state: &AuditHttpState,
    input: &EnqueueL3ActionInput,
) -> Result<(L3ActionRecord, Option<ScopedUserCtx>), StorageError> {
    if let Some(ref action_id) = input.action_id {
        validate_l3_prefix_classification(action_id, input.data_classification)
            .map_err(StorageError::Domain)?;
    }
    let _ = compute_l3_ttl_secs(&input.tool_name, Some(input.ttl_secs))
        .map_err(StorageError::Domain)?;

    let record = enqueue_l3_action(&state.pool, &state.seed_512, input, state.clock.as_ref())?;
    let _ = validate_l3_prefix_classification(&record.action_id, record.data_classification)
        .map_err(StorageError::Domain)?;

    let (Ok(t_id), Ok(u_id)) = (
        TenantId::new(record.tenant_id.clone()),
        UserId::new(record.owner_user_id.clone()),
    ) else {
        return Ok((record, None));
    };
    let ctx = ScopedUserCtx::new(t_id, u_id);

    let pending_l3_count = count_pending_l3_actions(&state.pool, &ctx).unwrap_or(0);
    let now_rfc3339 = format_rfc3339_utc(state.clock.as_ref()).unwrap_or_default();
    let trace_id = state.next_trace_id();
    let event_name = if record.status == L3ActionStatus::WaitingData {
        "L3_INQUIRY_REQUIRED"
    } else {
        "L3_ACTION_REQUIRED"
    };

    state.broadcast_l3_event(L3WsNotice {
        tenant_id: record.tenant_id.clone(),
        owner_user_id: record.owner_user_id.clone(),
        event_name,
        payload: json!({
            "v": 1,
            "type": event_name,
            "event": event_name,
            "trace_id": trace_id,
            "data": {
                "action_id": record.action_id,
                "wake_id": record.wake_id,
                "status": status_str(record.status),
                "tool_name": record.tool_name,
                "risk_level": record.risk_level,
                "pending_l3_count": pending_l3_count,
                "server_now": now_rfc3339,
                "expires_at": record.expires_at,
            },
        }),
        pending_l3_count,
    });

    state.broadcast_l3_event(L3WsNotice {
        tenant_id: record.tenant_id.clone(),
        owner_user_id: record.owner_user_id.clone(),
        event_name: "ASSISTANT_STATE_CHANGED",
        payload: json!({
            "v": 1,
            "type": "ASSISTANT_STATE_CHANGED",
            "event": "ASSISTANT_STATE_CHANGED",
            "trace_id": trace_id,
            "state": "waiting_approval",
            "data": {
                "state_id": 5,
                "state_name": "waiting_approval",
                "pending_l3_count": pending_l3_count,
                "trigger_shiny": false,
                "timestamp": now_rfc3339,
            },
        }),
        pending_l3_count,
    });

    Ok((record, Some(ctx)))
}

/// Enqueues an L3 or `INQUIRY` action, dispatches best-effort blind zero-PII `wk_*` wakes
/// synchronously (capped to `MAX_PUSH_ENDPOINTS_PER_USER`; `SafeHttpNtfyTransport` enforces
/// bounded timeouts), and broadcasts scoped WebSocket notices.
/// Push delivery failures never roll back the durable SQLCipher enqueue.
/// For async Axum/WS request handlers, prefer [`enqueue_l3_action_and_notify_async`].
pub fn enqueue_l3_action_and_notify(
    state: &AuditHttpState,
    input: &EnqueueL3ActionInput,
) -> Result<L3ActionRecord, StorageError> {
    let (record, ctx_opt) = enqueue_and_broadcast_l3(state, input)?;
    if let Some(ctx) = ctx_opt
        && let Ok(endpoints) = list_active_user_push_endpoints(&state.pool, &state.seed_512, &ctx)
    {
        for (_device_id, endpoint_url) in endpoints.into_iter().take(MAX_PUSH_ENDPOINTS_PER_USER) {
            let _ = state
                .push_provider
                .send_opaque_wake(&endpoint_url, &record.wake_id);
        }
    }
    Ok(record)
}

/// Non-blocking variant of [`enqueue_l3_action_and_notify`] for Axum/WS handlers:
/// enqueues and broadcasts immediately, then dispatches up to `MAX_PUSH_ENDPOINTS_PER_USER`
/// best-effort blind `wk_*` wakes inside `tokio::task::spawn_blocking` gated by a bounded
/// semaphore (`MAX_CONCURRENT_PUSH_TASKS`) so slow push brokers cannot starve async workers.
pub async fn enqueue_l3_action_and_notify_async(
    state: &Arc<AuditHttpState>,
    input: &EnqueueL3ActionInput,
) -> Result<L3ActionRecord, StorageError> {
    let (record, ctx_opt) = enqueue_and_broadcast_l3(state, input)?;
    if let Some(ctx) = ctx_opt
        && let Ok(permit) = Arc::clone(&state.push_dispatch_sem).try_acquire_owned()
    {
        let endpoints: Vec<(String, String)> =
            list_active_user_push_endpoints(&state.pool, &state.seed_512, &ctx)
                .unwrap_or_default()
                .into_iter()
                .take(MAX_PUSH_ENDPOINTS_PER_USER)
                .collect();
        if !endpoints.is_empty() {
            let provider = Arc::clone(&state.push_provider);
            let wake_id = record.wake_id.clone();
            drop(tokio::task::spawn_blocking(move || {
                let _permit = permit;
                for (_device_id, endpoint_url) in endpoints {
                    let _ = provider.send_opaque_wake(&endpoint_url, &wake_id);
                }
            }));
        }
    }
    Ok(record)
}

/// `GET /api/v1/l3/actions`
pub(crate) async fn handle_list_l3_actions(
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
    let (cursor, limit, status_filter) = match parse_list_l3_query(req.uri().query()) {
        Ok(q) => q,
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
    let Some(ctx) = build_scoped_ctx(&claims) else {
        return problem_response(
            StatusCode::UNAUTHORIZED,
            "invalid-claims",
            "Unauthorized",
            "invalid tenant or user claim",
            &trace_id,
        );
    };
    let Ok(server_now) = format_rfc3339_utc(state.clock.as_ref()) else {
        return problem_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "clock-error",
            "Internal Server Error",
            "failed to format server timestamp",
            &trace_id,
        );
    };

    let page = match list_l3_actions_paginated(
        &state.pool,
        &state.seed_512,
        &ctx,
        status_filter.as_deref(),
        cursor.as_deref(),
        limit,
    ) {
        Ok(p) => p,
        Err(StorageError::InvalidArgument(msg)) => {
            return problem_response(
                StatusCode::BAD_REQUEST,
                "invalid-query",
                "Bad Request",
                &msg,
                &trace_id,
            );
        }
        Err(_) => {
            return problem_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "l3-list-failed",
                "Internal Server Error",
                "failed to list L3 actions",
                &trace_id,
            );
        }
    };
    let (items, next_cursor) = (page.items, page.next_cursor);

    let dtos: Vec<L3ActionSummaryDto> = items
        .into_iter()
        .map(|rec| action_to_summary_dto(rec, &server_now))
        .collect();

    json_response(
        StatusCode::OK,
        &json!({
            "v": 1,
            "actions": dtos,
            "next_cursor": next_cursor,
        }),
        &trace_id,
    )
}

/// `POST /api/v1/l3/actions/{action_id}/resolve`
pub(crate) async fn handle_resolve_l3_action(
    State(state): State<Arc<AuditHttpState>>,
    Path(path_action_id): Path<String>,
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
    let idem_key = match extract_idempotency_key(req.headers()) {
        Ok(k) => k,
        Err(msg) => {
            return problem_response(
                StatusCode::BAD_REQUEST,
                "missing-idempotency-key",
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
    let parsed: L3ResolveRequest = match parse_json_body(&body_bytes) {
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
            "L3 resolve payload version must be 1",
            &trace_id,
        );
    }
    if parsed.action_id != path_action_id {
        return problem_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "action-id-mismatch",
            "Unprocessable Entity",
            "body action_id must match URL path action_id",
            &trace_id,
        );
    }
    let now_ms = state.clock.now_unix_millis();
    if validate_l3_client_timestamp(now_ms, parsed.client_timestamp).is_err() {
        return problem_response(
            StatusCode::UNAUTHORIZED,
            "timestamp-skew",
            "Unauthorized",
            "client_timestamp skew exceeds 300s",
            &trace_id,
        );
    }

    let dev = match check_device_for_l3(&state, &claims, false, &trace_id) {
        Ok(d) => d,
        Err(resp) => return resp,
    };

    match state.check_idempotency(
        &claims,
        "POST",
        "/api/v1/l3/actions/{action_id}/resolve",
        &idem_key,
        request_sha256,
        now_ms,
    ) {
        IdempotencyLookup::Hit(cached) => return json_response(StatusCode::OK, &cached, &trace_id),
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

    let (Some(ctx), Some((t_id, u_id, d_id, s_id))) =
        (build_scoped_ctx(&claims), build_revocation_ids(&claims))
    else {
        return problem_response(
            StatusCode::UNAUTHORIZED,
            "invalid-claims",
            "Unauthorized",
            "invalid identifier in token",
            &trace_id,
        );
    };

    let action = match get_l3_action_scoped(&state.pool, &state.seed_512, &ctx, &path_action_id) {
        Ok(Some(a)) => a,
        Ok(None) | Err(StorageError::InvalidArgument(_)) => {
            return problem_response(
                StatusCode::NOT_FOUND,
                "l3-action-not-found",
                "Not Found",
                "L3 action not found for caller",
                &trace_id,
            );
        }
        Err(_) => {
            return problem_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "l3-lookup-failed",
                "Internal Server Error",
                "failed to load L3 action",
                &trace_id,
            );
        }
    };

    if action.status != L3ActionStatus::PendingReview {
        return problem_response(
            StatusCode::CONFLICT,
            "l3-invalid-state",
            "Conflict",
            "L3 action is not in PENDING_REVIEW state",
            &trace_id,
        );
    }
    let Ok(now_rfc3339) = format_rfc3339_from_millis(now_ms) else {
        return problem_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "clock-error",
            "Internal Server Error",
            "failed to format timestamp",
            &trace_id,
        );
    };
    if action.expires_at.as_str() <= now_rfc3339.as_str() {
        return problem_response(
            StatusCode::CONFLICT,
            "l3-action-expired",
            "Conflict",
            "L3 action has expired",
            &trace_id,
        );
    }
    let Ok(expected_nonce) = verify_nonce_ct(&action.challenge_nonce_b64, &parsed.challenge_nonce)
    else {
        return problem_response(
            StatusCode::CONFLICT,
            "challenge-nonce-mismatch",
            "Conflict",
            "challenge_nonce mismatch or replay detected",
            &trace_id,
        );
    };

    let original_args: Value = match serde_json::from_str(&action.canonical_args_json) {
        Ok(v) => v,
        Err(_) => {
            return problem_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "l3-args-corrupt",
                "Internal Server Error",
                "stored canonical_args_json is invalid",
                &trace_id,
            );
        }
    };
    let editable_fields: Value = match serde_json::from_str(&action.editable_fields_json) {
        Ok(v) => v,
        Err(_) => {
            return problem_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "l3-policy-corrupt",
                "Internal Server Error",
                "stored editable_fields_json is invalid",
                &trace_id,
            );
        }
    };

    let lease_secs = parsed.lease_secs.unwrap_or(DEFAULT_L3_LEASE_SECS);
    let resolved = match validate_l3_resolve_inputs(
        &action.tool_name,
        &original_args,
        &editable_fields,
        &parsed.decision,
        parsed.edited_patch_json.as_deref(),
        &action.original_canonical_args_sha256,
        lease_secs,
        &[],
    ) {
        Ok(r) => r,
        Err(ref err) => return map_unprocessable(err, &trace_id),
    };

    if let Some(ref claimed_sha) = parsed.effective_canonical_args_sha256
        && let Err(ref err) = verify_effective_sha256(&resolved, claimed_sha)
    {
        return map_unprocessable(err, &trace_id);
    }

    let signing_input = L3ApprovalSigningInput {
        tenant_id: &claims.tenant_id,
        action_id: &action.action_id,
        device_id: &claims.device_id,
        decision: &parsed.decision,
        tool_name: &action.tool_name,
        data_classification: classification_str(action.data_classification),
        target_ascii_punycode: &action.target_ascii_punycode,
        original_canonical_args_sha256: &action.original_canonical_args_sha256,
        effective_canonical_args_sha256: &resolved.effective_canonical_args_sha256,
        challenge_nonce: &parsed.challenge_nonce,
        edited_payload: resolved.edited_payload.as_ref(),
        expires_at: &action.expires_at,
        client_timestamp: parsed.client_timestamp,
    };
    let signing_payload = match build_l3_approval_signing_payload(&signing_input) {
        Ok(p) => p,
        Err(ref err) => return map_unprocessable(err, &trace_id),
    };

    let Ok(sig_der) = STANDARD.decode(&parsed.client_signature_es256) else {
        return problem_response(
            StatusCode::FORBIDDEN,
            "invalid-signature",
            "Forbidden",
            "invalid base64 ES256 signature encoding",
            &trace_id,
        );
    };
    if verify_domain_jcs_es256(
        &dev.device_pubkey_spki,
        tags::L3_APPROVAL,
        &signing_payload,
        &sig_der,
    )
    .is_err()
    {
        return problem_response(
            StatusCode::FORBIDDEN,
            "invalid-signature",
            "Forbidden",
            "ES256 DER low-S L3 approval signature verification failed",
            &trace_id,
        );
    }

    let Ok(signed_resolution_jcs) = serde_json::to_string(&signing_payload) else {
        return problem_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "serialization-error",
            "Internal Server Error",
            "failed to serialize signed resolution payload",
            &trace_id,
        );
    };
    let client_ts_ms = parsed.client_timestamp.saturating_mul(1_000);
    let client_ts_rfc3339 = format_rfc3339_from_millis(client_ts_ms).unwrap_or(now_rfc3339);
    let commit_input = L3ResolutionCommitInput {
        action_id: action.action_id.clone(),
        expected_challenge_nonce: expected_nonce,
        decision: resolved.decision,
        effective_canonical_args_sha256: resolved.effective_canonical_args_sha256,
        approved_by_device_id: claims.device_id.clone(),
        signed_resolution_jcs,
        approval_signature_es256: sig_der,
        client_timestamp: client_ts_rfc3339,
        lease_secs: resolved.lease_secs,
    };

    let write_res = state.revocation_cache.with_checked_read_guard(
        &t_id,
        &u_id,
        &d_id,
        &s_id,
        claims.auth_epoch,
        || {
            commit_l3_resolution(
                &state.pool,
                &state.seed_512,
                &ctx,
                &commit_input,
                state.clock.as_ref(),
            )
        },
    );

    let updated = match write_res {
        Ok(Ok(rec)) => rec,
        Err(_) => {
            return problem_response(
                StatusCode::FORBIDDEN,
                "access-revoked",
                "Forbidden",
                "access was revoked before L3 resolution commit",
                &trace_id,
            );
        }
        Ok(Err(ref err)) => return map_storage_commit_error(err, &trace_id),
    };

    let mut resp_json = json!({
        "v": 1,
        "action_id": updated.action_id,
        "status": status_str(updated.status),
        "trace_id": trace_id,
    });
    if let Some(obj) = resp_json.as_object_mut() {
        if let Some(ref lease_id) = updated.execution_lease_id {
            obj.insert("execution_lease_id".to_owned(), json!(lease_id));
        }
        if let Some(ref ext_key) = updated.external_idempotency_key {
            obj.insert("external_idempotency_key".to_owned(), json!(ext_key));
        }
        if let Some(dec) = updated.decision {
            obj.insert("decision".to_owned(), json!(decision_str(dec)));
        }
    }

    state.store_idempotency(
        &claims,
        "POST",
        "/api/v1/l3/actions/{action_id}/resolve",
        idem_key,
        request_sha256,
        resp_json.clone(),
        now_ms,
    );
    broadcast_l3_update(&state, &updated, &trace_id);
    json_response(StatusCode::OK, &resp_json, &trace_id)
}

/// `POST /api/v1/l3/actions/{action_id}/inquiry-response`
pub(crate) async fn handle_respond_l3_inquiry(
    State(state): State<Arc<AuditHttpState>>,
    Path(path_action_id): Path<String>,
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
    let idem_key = match extract_idempotency_key(req.headers()) {
        Ok(k) => k,
        Err(msg) => {
            return problem_response(
                StatusCode::BAD_REQUEST,
                "missing-idempotency-key",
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
    let parsed: L3InquiryResponseRequest = match parse_json_body(&body_bytes) {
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
            "L3 inquiry payload version must be 1",
            &trace_id,
        );
    }
    if parsed.action_id != path_action_id {
        return problem_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "action-id-mismatch",
            "Unprocessable Entity",
            "body action_id must match URL path action_id",
            &trace_id,
        );
    }
    let now_ms = state.clock.now_unix_millis();
    if validate_l3_client_timestamp(now_ms, parsed.client_timestamp).is_err() {
        return problem_response(
            StatusCode::UNAUTHORIZED,
            "timestamp-skew",
            "Unauthorized",
            "client_timestamp skew exceeds 300s",
            &trace_id,
        );
    }

    let dev = match check_device_for_l3(&state, &claims, false, &trace_id) {
        Ok(d) => d,
        Err(resp) => return resp,
    };

    match state.check_idempotency(
        &claims,
        "POST",
        "/api/v1/l3/actions/{action_id}/inquiry-response",
        &idem_key,
        request_sha256,
        now_ms,
    ) {
        IdempotencyLookup::Hit(cached) => return json_response(StatusCode::OK, &cached, &trace_id),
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

    let (Some(ctx), Some((t_id, u_id, d_id, s_id))) =
        (build_scoped_ctx(&claims), build_revocation_ids(&claims))
    else {
        return problem_response(
            StatusCode::UNAUTHORIZED,
            "invalid-claims",
            "Unauthorized",
            "invalid identifier in token",
            &trace_id,
        );
    };

    let action = match get_l3_action_scoped(&state.pool, &state.seed_512, &ctx, &path_action_id) {
        Ok(Some(a)) => a,
        Ok(None) | Err(StorageError::InvalidArgument(_)) => {
            return problem_response(
                StatusCode::NOT_FOUND,
                "l3-action-not-found",
                "Not Found",
                "L3 action not found for caller",
                &trace_id,
            );
        }
        Err(_) => {
            return problem_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "l3-lookup-failed",
                "Internal Server Error",
                "failed to load L3 action",
                &trace_id,
            );
        }
    };

    if action.status != L3ActionStatus::WaitingData {
        return problem_response(
            StatusCode::CONFLICT,
            "l3-invalid-state",
            "Conflict",
            "L3 action is not in WAITING_DATA state",
            &trace_id,
        );
    }
    let Ok(now_rfc3339) = format_rfc3339_from_millis(now_ms) else {
        return problem_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "clock-error",
            "Internal Server Error",
            "failed to format timestamp",
            &trace_id,
        );
    };
    if action.expires_at.as_str() <= now_rfc3339.as_str() {
        return problem_response(
            StatusCode::CONFLICT,
            "l3-action-expired",
            "Conflict",
            "L3 action has expired",
            &trace_id,
        );
    }
    let Ok(expected_nonce) = verify_nonce_ct(&action.challenge_nonce_b64, &parsed.challenge_nonce)
    else {
        return problem_response(
            StatusCode::CONFLICT,
            "challenge-nonce-mismatch",
            "Conflict",
            "challenge_nonce mismatch or replay detected",
            &trace_id,
        );
    };

    // Verify ES256 signature over raw inquiry_response BEFORE Barrier 1 sanitization.
    let signing_payload = match build_l3_inquiry_signing_payload(
        &claims.tenant_id,
        &action.action_id,
        &claims.device_id,
        &parsed.challenge_nonce,
        &parsed.inquiry_response,
        parsed.client_timestamp,
    ) {
        Ok(p) => p,
        Err(ref err) => return map_unprocessable(err, &trace_id),
    };
    let Ok(sig_der) = STANDARD.decode(&parsed.client_signature_es256) else {
        return problem_response(
            StatusCode::FORBIDDEN,
            "invalid-signature",
            "Forbidden",
            "invalid base64 ES256 signature encoding",
            &trace_id,
        );
    };
    if verify_domain_jcs_es256(
        &dev.device_pubkey_spki,
        tags::L3_INQUIRY,
        &signing_payload,
        &sig_der,
    )
    .is_err()
    {
        return problem_response(
            StatusCode::FORBIDDEN,
            "invalid-signature",
            "Forbidden",
            "ES256 DER low-S L3 inquiry signature verification failed",
            &trace_id,
        );
    }

    let sanitized_response = match validate_l3_inquiry_inputs(&parsed.inquiry_response) {
        Ok(s) => s,
        Err(ref err) => return map_unprocessable(err, &trace_id),
    };

    let commit_input = L3InquiryCommitInput {
        action_id: action.action_id.clone(),
        expected_challenge_nonce: expected_nonce,
        sanitized_response,
        inquiry_signature_es256: sig_der,
        device_id: claims.device_id.clone(),
    };

    let write_res = state.revocation_cache.with_checked_read_guard(
        &t_id,
        &u_id,
        &d_id,
        &s_id,
        claims.auth_epoch,
        || {
            record_l3_inquiry_response(
                &state.pool,
                &state.seed_512,
                &ctx,
                &commit_input,
                state.clock.as_ref(),
            )
        },
    );

    let updated = match write_res {
        Ok(Ok(rec)) => rec,
        Err(_) => {
            return problem_response(
                StatusCode::FORBIDDEN,
                "access-revoked",
                "Forbidden",
                "access was revoked before L3 inquiry commit",
                &trace_id,
            );
        }
        Ok(Err(ref err)) => return map_storage_commit_error(err, &trace_id),
    };

    let resp_json = json!({
        "v": 1,
        "action_id": updated.action_id,
        "status": status_str(updated.status),
        "trace_id": trace_id,
        "challenge_nonce": updated.challenge_nonce_b64,
    });

    state.store_idempotency(
        &claims,
        "POST",
        "/api/v1/l3/actions/{action_id}/inquiry-response",
        idem_key,
        request_sha256,
        resp_json.clone(),
        now_ms,
    );
    broadcast_l3_update(&state, &updated, &trace_id);
    json_response(StatusCode::OK, &resp_json, &trace_id)
}

/// `POST /api/v1/l3/actions/{action_id}/reconcile`
pub(crate) async fn handle_reconcile_l3_action(
    State(state): State<Arc<AuditHttpState>>,
    Path(path_action_id): Path<String>,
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
    let idem_key = match extract_idempotency_key(req.headers()) {
        Ok(k) => k,
        Err(msg) => {
            return problem_response(
                StatusCode::BAD_REQUEST,
                "missing-idempotency-key",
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
    let parsed: L3ReconcileRequest = match parse_json_body(&body_bytes) {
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
            "L3 reconcile payload version must be 1",
            &trace_id,
        );
    }
    if parsed.action_id != path_action_id {
        return problem_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "action-id-mismatch",
            "Unprocessable Entity",
            "body action_id must match URL path action_id",
            &trace_id,
        );
    }
    let now_ms = state.clock.now_unix_millis();
    if validate_l3_client_timestamp(now_ms, parsed.client_timestamp).is_err() {
        return problem_response(
            StatusCode::UNAUTHORIZED,
            "timestamp-skew",
            "Unauthorized",
            "client_timestamp skew exceeds 300s",
            &trace_id,
        );
    }

    let dev = match check_device_for_l3(&state, &claims, true, &trace_id) {
        Ok(d) => d,
        Err(resp) => return resp,
    };

    match state.check_idempotency(
        &claims,
        "POST",
        "/api/v1/l3/actions/{action_id}/reconcile",
        &idem_key,
        request_sha256,
        now_ms,
    ) {
        IdempotencyLookup::Hit(cached) => return json_response(StatusCode::OK, &cached, &trace_id),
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

    let (reconciled_outcome, sanitized_note) = match validate_l3_reconcile_inputs(
        &parsed.reconciled_outcome,
        parsed.evidence_note_0pii.as_deref(),
    ) {
        Ok(pair) => pair,
        Err(ref err) => return map_unprocessable(err, &trace_id),
    };

    let (Some(ctx), Some((t_id, u_id, d_id, s_id))) =
        (build_scoped_ctx(&claims), build_revocation_ids(&claims))
    else {
        return problem_response(
            StatusCode::UNAUTHORIZED,
            "invalid-claims",
            "Unauthorized",
            "invalid identifier in token",
            &trace_id,
        );
    };

    let action = match get_l3_action_scoped(&state.pool, &state.seed_512, &ctx, &path_action_id) {
        Ok(Some(a)) => a,
        Ok(None) | Err(StorageError::InvalidArgument(_)) => {
            return problem_response(
                StatusCode::NOT_FOUND,
                "l3-action-not-found",
                "Not Found",
                "L3 action not found for caller",
                &trace_id,
            );
        }
        Err(_) => {
            return problem_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "l3-lookup-failed",
                "Internal Server Error",
                "failed to load L3 action",
                &trace_id,
            );
        }
    };

    if action.status != L3ActionStatus::UnknownExternalOutcome {
        return problem_response(
            StatusCode::CONFLICT,
            "l3-invalid-state",
            "Conflict",
            "L3 action is not in UNKNOWN_EXTERNAL_OUTCOME state",
            &trace_id,
        );
    }
    let (Some(lease_id), Some(ext_idem_key)) = (
        action
            .execution_lease_id
            .as_deref()
            .filter(|s| !s.trim().is_empty()),
        action
            .external_idempotency_key
            .as_deref()
            .filter(|s| !s.trim().is_empty()),
    ) else {
        return problem_response(
            StatusCode::CONFLICT,
            "l3-missing-lease",
            "Conflict",
            "L3 action missing execution_lease_id or external_idempotency_key",
            &trace_id,
        );
    };

    let signing_payload = match build_l3_reconcile_signing_payload(
        &claims.tenant_id,
        &action.action_id,
        &claims.device_id,
        lease_id,
        ext_idem_key,
        reconciled_outcome,
        parsed.evidence_note_0pii.as_deref(),
        parsed.client_timestamp,
    ) {
        Ok(p) => p,
        Err(ref err) => return map_unprocessable(err, &trace_id),
    };
    let Ok(sig_der) = STANDARD.decode(&parsed.client_signature_es256) else {
        return problem_response(
            StatusCode::FORBIDDEN,
            "invalid-signature",
            "Forbidden",
            "invalid base64 ES256 signature encoding",
            &trace_id,
        );
    };
    if verify_domain_jcs_es256(
        &dev.device_pubkey_spki,
        tags::L3_RECONCILE,
        &signing_payload,
        &sig_der,
    )
    .is_err()
    {
        return problem_response(
            StatusCode::FORBIDDEN,
            "invalid-signature",
            "Forbidden",
            "ES256 DER low-S L3 reconciliation signature verification failed",
            &trace_id,
        );
    }

    let commit_input = L3ReconcileCommitInput {
        action_id: action.action_id.clone(),
        reconciled_outcome,
        reconciled_by_device_id: claims.device_id.clone(),
        reconcile_signature_es256: sig_der,
        evidence_note_0pii: sanitized_note,
    };

    let write_res = state.revocation_cache.with_checked_read_guard(
        &t_id,
        &u_id,
        &d_id,
        &s_id,
        claims.auth_epoch,
        || {
            reconcile_l3_action(
                &state.pool,
                &state.seed_512,
                &ctx,
                &commit_input,
                state.clock.as_ref(),
            )
        },
    );

    let updated = match write_res {
        Ok(Ok(rec)) => rec,
        Err(_) => {
            return problem_response(
                StatusCode::FORBIDDEN,
                "access-revoked",
                "Forbidden",
                "access was revoked before L3 reconciliation commit",
                &trace_id,
            );
        }
        Ok(Err(ref err)) => return map_storage_commit_error(err, &trace_id),
    };

    let mut resp_json = json!({
        "v": 1,
        "action_id": updated.action_id,
        "status": status_str(updated.status),
        "trace_id": trace_id,
    });
    if let Some(obj) = resp_json.as_object_mut() {
        if let Some(outcome) = updated.reconciled_outcome {
            obj.insert(
                "reconciled_outcome".to_owned(),
                json!(reconciled_outcome_str(outcome)),
            );
        }
        if let Some(dec) = updated.decision {
            obj.insert("decision".to_owned(), json!(decision_str(dec)));
        }
    }

    state.store_idempotency(
        &claims,
        "POST",
        "/api/v1/l3/actions/{action_id}/reconcile",
        idem_key,
        request_sha256,
        resp_json.clone(),
        now_ms,
    );
    broadcast_l3_update(&state, &updated, &trace_id);
    json_response(StatusCode::OK, &resp_json, &trace_id)
}

/// `PUT /api/v1/devices/{id}/push-endpoint`
pub(crate) async fn handle_put_device_push_endpoint(
    State(state): State<Arc<AuditHttpState>>,
    Path(path_device_id): Path<String>,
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
    if claims.device_id != path_device_id {
        return problem_response(
            StatusCode::FORBIDDEN,
            "cross-device-forbidden",
            "Forbidden",
            "push endpoint may only be updated by the owning device",
            &trace_id,
        );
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
    let parsed: DevicePushEndpointRequest = match parse_json_body(&body_bytes) {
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
            "push endpoint payload version must be 1",
            &trace_id,
        );
    }
    if parsed.provider != "unifiedpush_ntfy" {
        return problem_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "unsupported-push-provider",
            "Unprocessable Entity",
            "push provider must be unifiedpush_ntfy",
            &trace_id,
        );
    }
    if let Err(err) = validate_push_endpoint_url(&parsed.endpoint_url, false) {
        return map_unprocessable(&err, &trace_id);
    }

    let (Some(ctx), Some((t_id, u_id, d_id, s_id))) =
        (build_scoped_ctx(&claims), build_revocation_ids(&claims))
    else {
        return problem_response(
            StatusCode::UNAUTHORIZED,
            "invalid-claims",
            "Unauthorized",
            "invalid identifier in token",
            &trace_id,
        );
    };

    let write_res = state.revocation_cache.with_checked_read_guard(
        &t_id,
        &u_id,
        &d_id,
        &s_id,
        claims.auth_epoch,
        || {
            update_device_push_endpoint(
                &state.pool,
                &state.seed_512,
                &ctx,
                &path_device_id,
                &parsed.provider,
                &parsed.endpoint_url,
                state.clock.as_ref(),
            )
        },
    );

    match write_res {
        Ok(Ok(())) => json_response(
            StatusCode::OK,
            &json!({
                "v": 1,
                "status": "updated",
            }),
            &trace_id,
        ),
        Err(_) => problem_response(
            StatusCode::FORBIDDEN,
            "access-revoked",
            "Forbidden",
            "access was revoked before push endpoint update",
            &trace_id,
        ),
        Ok(Err(StorageError::InvalidArgument(msg))) => problem_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid-push-endpoint",
            "Unprocessable Entity",
            &msg,
            &trace_id,
        ),
        Ok(Err(StorageError::Domain(DomainError::Forbidden(_)))) => problem_response(
            StatusCode::FORBIDDEN,
            "device-forbidden",
            "Forbidden",
            "device not authorized for push endpoint update",
            &trace_id,
        ),
        Ok(Err(_)) => problem_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "push-endpoint-update-failed",
            "Internal Server Error",
            "failed to update device push endpoint",
            &trace_id,
        ),
    }
}
