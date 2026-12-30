//! F1A Auth, Devices, and Pairing HTTP endpoints:
//! - `POST /api/v1/devices/pair` (QR PoP ES256 DER low-S, TTL 60 s, max 3 attempts, 1-use, 10/min/IP)
//! - `POST /api/v1/devices/{id}/confirm-sas` (1-attempt fail-closed, OTP TTL 120 s, 10/min/IP)
//! - `POST /api/v1/auth/refresh` (rotation, ES256 PoP, skew 300 s, reuse family revocation, 30/min/device)
//! - `GET /api/v1/devices` (cursor pagination, RBAC, 120/min/session)
//! - `POST /api/v1/devices/{id}/rotate-key` (Idempotency-Key, same-device, dual ES256, 120/min/session)
//! - `POST /api/v1/devices/{id}/revoke` (Idempotency-Key, closed reason_code, RBAC, `<500 ms` WS barge-in)
//!
//! Zero raw SQL, zero direct wall-clock calls, zero `unwrap()`/`expect()`.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{Request, Response, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::SigningKey;
use nuka_adapters_sqlcipher::StorageError;
use nuka_adapters_sqlcipher::device_store::{
    DeviceRecord, PendingDeviceInput, confirm_device_sas_and_create_session,
    fail_pending_device_sas, get_device_with_user_role, get_user_role_and_active,
    list_devices_paginated, lookup_session_by_refresh_hash, register_pending_device,
    revoke_device_api, revoke_token_family, rotate_device_pubkey, rotate_refresh_session,
};
use nuka_adapters_sqlcipher::pragmas::format_rfc3339_utc;
use nuka_domain::autonomy::UserRole;
use nuka_domain::{DeviceId, DomainError, SessionId, TenantId, UserId};
use nuka_infra_common::crypto::kdf::{
    derive_server_ed25519_audit_seed, derive_server_ed25519_paseto_seed,
};
use nuka_infra_common::crypto::paseto::{
    MAX_PASETO_TTL_SECS, PasetoClaims, PasetoFooter, RefreshPopRequest, issue_paseto_v4_public,
    verify_refresh_pop,
};
use nuka_infra_common::crypto::signing::{
    build_confirm_sas_payload, build_pair_payload, derive_sas_code_6, validate_server_confirm_otp,
    verify_dual_domain_jcs_es256, verify_es256_der_low_s,
};
use nuka_infra_common::crypto::{constant_time_eq, tags, x509_crl};
use nuka_ports::Clock;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::http::audit::{
    AuditHttpState, IdempotencyLookup, MAX_JSON_BODY_BYTES, authenticate_request,
    extract_idempotency_key, extract_optional_idempotency_key, json_response, parse_json_body,
    problem_response, random_nonce_hex_16,
};

pub const PAIR_TOKEN_TTL_MS: i64 = 60_000;
pub const PAIR_OTP_TTL_MS: i64 = 120_000;
pub const MAX_PAIR_ATTEMPTS: u32 = 3;
pub const MAX_PAIRING_BOOTSTRAPS: usize = 256;
pub const PAIR_RPM_PER_IP: u32 = 10;
pub const REFRESH_RPM_PER_IP: u32 = 60;
pub const REFRESH_RPM_PER_DEVICE: u32 = 30;
pub const SESSION_TTL_30D_MS: i64 = 30 * 86_400_000;
pub const ACCESS_TOKEN_TTL_SECS: i64 = MAX_PASETO_TTL_SECS;

const MAX_ATTESTATION_CHAIN_LEN: usize = 8;
const MAX_ATTESTATION_CERT_BYTES: usize = 16_384;
const MAX_ATTESTATION_CHALLENGE_HEX_LEN: usize = 128;
const MAX_ROTATE_TS_SKEW_SECS: i128 = 300;
const DEFAULT_PAGE_LIMIT: usize = 50;
const MAX_PAGE_LIMIT: usize = 100;
const PASETO_ISS: &str = "nuka-server";
const PASETO_AUD: &str = "nuka-client";
const ALLOWED_PLATFORMS: &[&str] = &["android", "windows", "linux"];
const ALLOWED_REVOKE_REASONS: &[&str] = &[
    "user_lost_device",
    "compromised",
    "device_replaced",
    "admin_policy",
    "user_requested",
    "key_rotation_failure",
];

/// Public QR payload displayed on the host screen.
/// Security invariant: NEVER embeds `server_confirm_otp`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairingQrPayload {
    pub v: u32,
    pub tenant_id: String,
    pub server_url: String,
    pub auth_epoch: u32,
    pub spki_sha256_primary: String,
    pub spki_sha256_backup: String,
    pub server_ed25519_paseto_pubkey: String,
    pub server_ed25519_audit_pubkey: String,
    pub audit_key_epoch: u32,
    pub bootstrap_token: String,
    pub expires_at: String,
}

/// Out-of-band pairing bootstrap bundle returned to the authenticated host UI.
/// `server_confirm_otp` is shown separately from the QR code (8 ASCII digits, TTL 120 s).
#[derive(Debug, Clone)]
pub struct PairingBootstrapBundle {
    pub qr_payload: PairingQrPayload,
    pub server_confirm_otp: Zeroizing<String>,
    pub expires_at_ms: i64,
}

pub(crate) struct PairingBootstrapEntry {
    pub(crate) user_id: String,
    pub(crate) server_url: String,
    pub(crate) auth_epoch: u32,
    pub(crate) spki_sha256_primary: String,
    pub(crate) server_confirm_otp: Zeroizing<String>,
    pub(crate) token_expires_at_ms: i64,
    pub(crate) otp_expires_at_ms: i64,
    pub(crate) failed_pair_attempts: u32,
    pub(crate) used_for_pair: bool,
    pub(crate) paired_device_id: Option<String>,
    pub(crate) paired_device_spki: Option<Vec<u8>>,
    pub(crate) expected_sas: Option<Zeroizing<String>>,
}

/// Broadcast notification emitted immediately upon revocation or auth-epoch advance so
/// idle and active WebSocket sessions close with RFC 6455 `1008` ("access revoked") in `< 500 ms`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevocationNotice {
    Device {
        tenant_id: String,
        device_id: String,
    },
    Session {
        tenant_id: String,
        session_id: String,
    },
    User {
        tenant_id: String,
        user_id: String,
    },
    AuthEpoch {
        tenant_id: String,
        new_epoch: u32,
    },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PairPayload {
    v: u32,
    bootstrap_token: String,
    device_pubkey_spki_b64: String,
    attestation_chain_b64: Vec<String>,
    pop_signature_es256: String,
    device_label: String,
    #[serde(default)]
    platform: Option<String>,
    #[serde(default)]
    server_url: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfirmSasPayload {
    v: u32,
    bootstrap_token: String,
    sas_code_6: String,
    server_confirm_otp: String,
    pop_signature_es256: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RefreshPayload {
    v: u32,
    device_id: String,
    refresh_token: String,
    client_timestamp: i64,
    client_signature_es256: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RotateKeyPayload {
    v: u32,
    new_device_pubkey_spki_b64: String,
    attestation_chain_b64: Vec<String>,
    outgoing_signature_es256: String,
    incoming_signature_es256: String,
    client_timestamp: i64,
    #[serde(default)]
    attestation_challenge_hex: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeDevicePayload {
    v: u32,
    reason_code: String,
}

pub(crate) fn generate_otp_8_digits() -> Result<Zeroizing<String>, &'static str> {
    let rng = SystemRandom::new();
    // Rejection sampling for uniform distribution over 0..100_000_000.
    const LIMIT: u32 = 4_200_000_000;
    let mut buf = [0u8; 4];
    for _ in 0..64 {
        rng.fill(&mut buf).map_err(|_| "CSPRNG failure")?;
        let candidate = u32::from_be_bytes(buf);
        if candidate < LIMIT {
            let otp = candidate % 100_000_000;
            return Ok(Zeroizing::new(format!("{otp:08}")));
        }
    }
    Err("CSPRNG rejection loop exhausted")
}

fn client_ip_key(req: &Request<Body>) -> String {
    req.extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip().to_string())
        .unwrap_or_else(|| "loopback".to_owned())
}

fn device_summary_json(rec: &DeviceRecord) -> Value {
    json!({
        "device_id": rec.device_id,
        "user_id": rec.user_id,
        "pairing_state": rec.pairing_state,
        "hardware_attestation_tier": rec.hardware_attestation_tier,
        "crl_verification_status": rec.crl_verification_status,
        "host_spki_confirmed": rec.host_spki_confirmed,
        "revoked_at": rec.revoked_at,
    })
}

pub(crate) fn derive_paseto_pubkey(
    seed_512: &[u8; 64],
    tenant_id: &str,
    auth_epoch: u32,
) -> Result<[u8; 32], &'static str> {
    let seed = Zeroizing::new(
        derive_server_ed25519_paseto_seed(seed_512, tenant_id, auth_epoch)
            .map_err(|_| "paseto key derivation failed")?,
    );
    Ok(SigningKey::from_bytes(&seed).verifying_key().to_bytes())
}

pub(crate) fn derive_audit_pubkey(
    seed_512: &[u8; 64],
    tenant_id: &str,
    audit_key_epoch: u32,
) -> Result<[u8; 32], &'static str> {
    let seed = Zeroizing::new(
        derive_server_ed25519_audit_seed(seed_512, tenant_id, audit_key_epoch)
            .map_err(|_| "audit key derivation failed")?,
    );
    Ok(SigningKey::from_bytes(&seed).verifying_key().to_bytes())
}

fn issue_access_token(
    state: &AuditHttpState,
    user_id: &str,
    device_id: &str,
    session_id: &str,
    auth_epoch: u32,
) -> Result<String, &'static str> {
    let paseto_seed = Zeroizing::new(
        derive_server_ed25519_paseto_seed(&state.seed_512, &state.tenant_id, auth_epoch)
            .map_err(|_| "paseto key derivation failed")?,
    );
    let now_s = state.clock.now_unix_millis().div_euclid(1000);
    let jti = format!("jti_{}", random_nonce_hex_16()?);
    let claims = PasetoClaims {
        iss: PASETO_ISS.to_owned(),
        aud: PASETO_AUD.to_owned(),
        sub: user_id.to_owned(),
        tenant_id: state.tenant_id.clone(),
        device_id: device_id.to_owned(),
        session_id: session_id.to_owned(),
        auth_epoch,
        jti,
        iat: now_s,
        nbf: now_s,
        exp: now_s.saturating_add(ACCESS_TOKEN_TTL_SECS),
    };
    let footer = PasetoFooter {
        kid: format!("paseto-e{auth_epoch}"),
        auth_epoch,
    };
    issue_paseto_v4_public(&paseto_seed, &claims, &footer, state.clock.as_ref())
        .map_err(|_| "paseto issuance failed")
}

fn verify_optional_attestation_chain(
    chain_b64: &[String],
    device_spki_der: &[u8],
) -> Result<&'static str, &'static str> {
    if chain_b64.is_empty() {
        return Ok("SOFTWARE_AUDIT");
    }
    if chain_b64.len() > MAX_ATTESTATION_CHAIN_LEN {
        return Err("attestation chain exceeds maximum length of 8 certificates");
    }
    let max_b64_len = (MAX_ATTESTATION_CERT_BYTES * 4) / 3 + 4;
    let device_spki_sha: [u8; 32] = Sha256::digest(device_spki_der).into();
    for (idx, cert_b64) in chain_b64.iter().enumerate() {
        if cert_b64.len() > max_b64_len {
            return Err("attestation certificate exceeds 16384 byte limit");
        }
        let cert_der = STANDARD
            .decode(cert_b64)
            .map_err(|_| "invalid base64 attestation certificate")?;
        if cert_der.len() > MAX_ATTESTATION_CERT_BYTES {
            return Err("attestation certificate exceeds 16384 byte limit");
        }
        let cert_spki_sha = x509_crl::spki_sha256_from_x509_der(&cert_der)
            .map_err(|_| "invalid X.509 attestation certificate")?;
        if idx == 0 && !constant_time_eq(&cert_spki_sha, &device_spki_sha) {
            return Err("attestation leaf certificate SPKI mismatch");
        }
    }
    // Fail closed until full root-anchored Android Key Attestation / TPM 2.0 chain,
    // validity window, and attestation challenge binding verification is implemented.
    Ok("SOFTWARE_AUDIT")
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

fn parse_devices_query(query: Option<&str>) -> Result<(Option<String>, usize), &'static str> {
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
                if !v.is_empty() {
                    let decoded = percent_decode_cursor(v)?;
                    if !decoded.is_empty() {
                        cursor = Some(decoded);
                    }
                }
            }
            "limit" => {
                let l = v
                    .parse::<usize>()
                    .map_err(|_| "limit must be a positive integer")?;
                if l == 0 {
                    return Err("limit must be >= 1");
                }
                limit = l.min(MAX_PAGE_LIMIT);
            }
            _ => {}
        }
    }
    Ok((cursor, limit))
}

fn is_expired_rfc3339(expires_at: &str, clock: &dyn Clock) -> bool {
    let Ok(now_rfc3339) = format_rfc3339_utc(clock) else {
        return true;
    };
    if expires_at.len() != now_rfc3339.len() || !expires_at.ends_with('Z') {
        return true;
    }
    now_rfc3339.as_str() >= expires_at
}

fn revoke_session_in_cache_and_broadcast(state: &AuditHttpState, session_id: &str) {
    if let Ok(sid) = SessionId::new(session_id.to_owned()) {
        state.revocation_cache.revoke_session(&sid);
    }
    state.broadcast_revocation(RevocationNotice::Session {
        tenant_id: state.tenant_id.clone(),
        session_id: session_id.to_owned(),
    });
}

fn revoke_device_in_cache_and_broadcast(
    state: &AuditHttpState,
    device_id: &str,
    revoked_sessions: &[String],
) {
    if let Ok(did) = DeviceId::new(device_id.to_owned()) {
        state.revocation_cache.revoke_device(&did);
    }
    for sid in revoked_sessions {
        if let Ok(s_id) = SessionId::new(sid.clone()) {
            state.revocation_cache.revoke_session(&s_id);
        }
    }
    state.broadcast_revocation(RevocationNotice::Device {
        tenant_id: state.tenant_id.clone(),
        device_id: device_id.to_owned(),
    });
    for sid in revoked_sessions {
        state.broadcast_revocation(RevocationNotice::Session {
            tenant_id: state.tenant_id.clone(),
            session_id: sid.clone(),
        });
    }
}

fn fail_sas_and_401(state: &AuditHttpState, device_id: &str, trace_id: &str) -> Response<Body> {
    let _ = fail_pending_device_sas(
        &state.pool,
        &state.seed_512,
        &state.tenant_id,
        device_id,
        state.clock.as_ref(),
    );
    problem_response(
        StatusCode::UNAUTHORIZED,
        "sas-verification-failed",
        "Unauthorized",
        "SAS/OTP verification failed; pending device revoked",
        trace_id,
    )
}

/// `POST /api/v1/devices/pair`
pub(crate) async fn handle_pair_device(
    State(state): State<Arc<AuditHttpState>>,
    req: Request<Body>,
) -> Response<Body> {
    let trace_id = state.next_trace_id();
    let ip_key = client_ip_key(&req);
    if let Err(resp) = state.check_custom_rate_limit(
        "pair_ip",
        &state.tenant_id,
        &ip_key,
        PAIR_RPM_PER_IP,
        &trace_id,
    ) {
        return resp;
    }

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
    let parsed: PairPayload = match parse_json_body(&body_bytes) {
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
            "pairing payload version must be 1",
            &trace_id,
        );
    }
    let platform = parsed.platform.as_deref().unwrap_or("android");
    if !ALLOWED_PLATFORMS.contains(&platform) {
        return problem_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "unsupported-platform",
            "Unprocessable Entity",
            "platform must be android, windows, or linux",
            &trace_id,
        );
    }
    let label_trimmed = parsed.device_label.trim();
    if label_trimmed.is_empty() || label_trimmed.chars().count() > 128 {
        return problem_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid-device-label",
            "Unprocessable Entity",
            "device_label length must be 1..=128 characters",
            &trace_id,
        );
    }

    let Ok(spki_der) = STANDARD.decode(&parsed.device_pubkey_spki_b64) else {
        return problem_response(
            StatusCode::BAD_REQUEST,
            "invalid-spki",
            "Bad Request",
            "invalid base64 device_pubkey_spki_b64",
            &trace_id,
        );
    };
    let Ok(pop_sig) = STANDARD.decode(&parsed.pop_signature_es256) else {
        return problem_response(
            StatusCode::BAD_REQUEST,
            "invalid-signature",
            "Bad Request",
            "invalid base64 pop_signature_es256",
            &trace_id,
        );
    };

    let hw_tier = match verify_optional_attestation_chain(&parsed.attestation_chain_b64, &spki_der)
    {
        Ok(tier) => tier,
        Err(msg) => {
            return problem_response(
                StatusCode::UNAUTHORIZED,
                "attestation-failed",
                "Unauthorized",
                msg,
                &trace_id,
            );
        }
    };

    let now_ms = state.clock.now_unix_millis();
    let pair_idem_claims = PasetoClaims {
        iss: PASETO_ISS.to_owned(),
        aud: PASETO_AUD.to_owned(),
        sub: String::new(),
        tenant_id: state.tenant_id.clone(),
        device_id: String::new(),
        session_id: String::new(),
        auth_epoch: 0,
        jti: String::new(),
        iat: 0,
        nbf: 0,
        exp: 0,
    };
    if let Some(ref k) = idem_key {
        match state.check_idempotency(
            &pair_idem_claims,
            "POST",
            "/api/v1/devices/pair",
            k,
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

    let current_auth_epoch = state.pool.header().auth_epoch;
    let audit_epoch = state.pool.header().audit_key_epoch;
    let pair_meta = {
        let mut guard = state
            .pairing_bootstraps
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, b| now_ms <= b.otp_expires_at_ms);
        let Some(entry) = guard.get_mut(&parsed.bootstrap_token) else {
            return problem_response(
                StatusCode::UNAUTHORIZED,
                "invalid-bootstrap-token",
                "Unauthorized",
                "bootstrap token is missing, expired, or exhausted",
                &trace_id,
            );
        };
        if entry.auth_epoch != current_auth_epoch {
            guard.remove(&parsed.bootstrap_token);
            return problem_response(
                StatusCode::UNAUTHORIZED,
                "auth-epoch-changed",
                "Unauthorized",
                "tenant auth_epoch changed since pairing bootstrap was created",
                &trace_id,
            );
        }
        if entry.used_for_pair
            || entry.failed_pair_attempts >= MAX_PAIR_ATTEMPTS
            || now_ms > entry.token_expires_at_ms
        {
            if !entry.used_for_pair {
                guard.remove(&parsed.bootstrap_token);
            }
            return problem_response(
                StatusCode::UNAUTHORIZED,
                "invalid-bootstrap-token",
                "Unauthorized",
                "bootstrap token is expired, used, or exhausted",
                &trace_id,
            );
        }

        let req_url = parsed.server_url.as_deref().unwrap_or(&entry.server_url);
        if req_url != entry.server_url {
            entry.failed_pair_attempts = entry.failed_pair_attempts.saturating_add(1);
            if entry.failed_pair_attempts >= MAX_PAIR_ATTEMPTS {
                guard.remove(&parsed.bootstrap_token);
            }
            return problem_response(
                StatusCode::UNAUTHORIZED,
                "server-url-mismatch",
                "Unauthorized",
                "server_url does not match pairing bootstrap",
                &trace_id,
            );
        }

        let pop_payload = build_pair_payload(
            &state.tenant_id,
            &entry.server_url,
            entry.auth_epoch,
            &parsed.bootstrap_token,
            &spki_der,
        );
        let digest: [u8; 32] = Sha256::digest(&pop_payload).into();
        if verify_es256_der_low_s(&spki_der, &digest, &pop_sig).is_err() {
            entry.failed_pair_attempts = entry.failed_pair_attempts.saturating_add(1);
            if entry.failed_pair_attempts >= MAX_PAIR_ATTEMPTS {
                guard.remove(&parsed.bootstrap_token);
            }
            return problem_response(
                StatusCode::UNAUTHORIZED,
                "invalid-pop-signature",
                "Unauthorized",
                "ES256 DER low-S PoP signature verification failed",
                &trace_id,
            );
        }

        let Ok(dev_suffix) = random_nonce_hex_16() else {
            return problem_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "rng-failure",
                "Internal Server Error",
                "failed to generate device identifier",
                &trace_id,
            );
        };
        let device_id = format!("dev_{dev_suffix}");
        let Ok(paseto_pk) =
            derive_paseto_pubkey(&state.seed_512, &state.tenant_id, entry.auth_epoch)
        else {
            return problem_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "key-derivation-error",
                "Internal Server Error",
                "failed to derive server identity key",
                &trace_id,
            );
        };
        let Ok(audit_pk) = derive_audit_pubkey(&state.seed_512, &state.tenant_id, audit_epoch)
        else {
            return problem_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "key-derivation-error",
                "Internal Server Error",
                "failed to derive server audit key",
                &trace_id,
            );
        };
        let expected_sas = derive_sas_code_6(
            &state.tenant_id,
            &parsed.bootstrap_token,
            &entry.spki_sha256_primary,
            &paseto_pk,
            &audit_pk,
            &spki_der,
        );

        entry.used_for_pair = true;
        entry.paired_device_id = Some(device_id.clone());
        entry.paired_device_spki = Some(spki_der.clone());
        entry.expected_sas = Some(Zeroizing::new(expected_sas));
        (device_id, entry.user_id.clone())
    };

    let (device_id, user_id) = pair_meta;
    let input = PendingDeviceInput {
        device_id: device_id.clone(),
        tenant_id: state.tenant_id.clone(),
        user_id,
        device_label: label_trimmed.to_owned(),
        platform: platform.to_owned(),
        device_pubkey_spki: spki_der,
        hardware_attestation_tier: hw_tier.to_owned(),
    };
    let rec =
        match register_pending_device(&state.pool, &state.seed_512, &input, state.clock.as_ref()) {
            Ok(r) => r,
            Err(_) => {
                let mut guard = state
                    .pairing_bootstraps
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                guard.remove(&parsed.bootstrap_token);
                return problem_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "device-register-failed",
                    "Internal Server Error",
                    "failed to register pending device",
                    &trace_id,
                );
            }
        };

    let resp_json = device_summary_json(&rec);
    if let Some(k) = idem_key {
        state.store_idempotency(
            &pair_idem_claims,
            "POST",
            "/api/v1/devices/pair",
            k,
            request_sha256,
            resp_json.clone(),
            now_ms,
        );
    }
    json_response(StatusCode::OK, &resp_json, &trace_id)
}

/// `POST /api/v1/devices/{id}/confirm-sas`
pub(crate) async fn handle_confirm_sas(
    State(state): State<Arc<AuditHttpState>>,
    Path(device_id): Path<String>,
    req: Request<Body>,
) -> Response<Body> {
    let trace_id = state.next_trace_id();
    let ip_key = client_ip_key(&req);
    if let Err(resp) = state.check_custom_rate_limit(
        "confirm_sas_ip",
        &state.tenant_id,
        &ip_key,
        PAIR_RPM_PER_IP,
        &trace_id,
    ) {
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
    let parsed: ConfirmSasPayload = match parse_json_body(&body_bytes) {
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
    // Strict 1-attempt fail-closed: consume and destroy bootstrap token + OTP FIRST
    // so an attacker without a valid bootstrap token cannot DoS-revoke a pending device.
    let now_ms = state.clock.now_unix_millis();
    let current_auth_epoch = state.pool.header().auth_epoch;
    let entry_opt = {
        let mut guard = state
            .pairing_bootstraps
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, b| now_ms <= b.otp_expires_at_ms);
        guard.remove(&parsed.bootstrap_token)
    };
    let Some(entry) = entry_opt else {
        return problem_response(
            StatusCode::UNAUTHORIZED,
            "invalid-bootstrap-token",
            "Unauthorized",
            "pairing bootstrap is missing or expired",
            &trace_id,
        );
    };

    let fail_entry = |st: &AuditHttpState| {
        if let Some(ref paired_id) = entry.paired_device_id {
            fail_sas_and_401(st, paired_id, &trace_id)
        } else {
            problem_response(
                StatusCode::UNAUTHORIZED,
                "sas-verification-failed",
                "Unauthorized",
                "SAS/OTP verification failed",
                &trace_id,
            )
        }
    };

    if parsed.v != 1
        || entry.auth_epoch != current_auth_epoch
        || now_ms > entry.otp_expires_at_ms
        || !entry.used_for_pair
        || entry.paired_device_id.as_deref() != Some(device_id.as_str())
    {
        return fail_entry(&state);
    }

    let (Some(expected_sas), Some(device_spki)) = (
        entry.expected_sas.as_ref(),
        entry.paired_device_spki.as_deref(),
    ) else {
        return fail_entry(&state);
    };

    if validate_server_confirm_otp(&parsed.server_confirm_otp).is_err()
        || !constant_time_eq(
            parsed.server_confirm_otp.as_bytes(),
            entry.server_confirm_otp.as_bytes(),
        )
        || !constant_time_eq(parsed.sas_code_6.as_bytes(), expected_sas.as_bytes())
    {
        return fail_entry(&state);
    }

    let Ok(pop_sig) = STANDARD.decode(&parsed.pop_signature_es256) else {
        return fail_entry(&state);
    };
    let sas_payload = build_confirm_sas_payload(
        &device_id,
        &parsed.bootstrap_token,
        &parsed.sas_code_6,
        &parsed.server_confirm_otp,
    );
    let digest: [u8; 32] = Sha256::digest(&sas_payload).into();
    if verify_es256_der_low_s(device_spki, &digest, &pop_sig).is_err() {
        return fail_entry(&state);
    }

    let (Ok(ses_suffix), Ok(fam_suffix)) = (random_nonce_hex_16(), random_nonce_hex_16()) else {
        return problem_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "rng-failure",
            "Internal Server Error",
            "failed to generate session identifier",
            &trace_id,
        );
    };
    let session_id = format!("ses_{ses_suffix}");
    let token_family_id = format!("fam_{fam_suffix}");
    let mut raw_refresh = Zeroizing::new([0u8; 32]);
    if SystemRandom::new().fill(raw_refresh.as_mut()).is_err() {
        return problem_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "rng-failure",
            "Internal Server Error",
            "failed to generate refresh token",
            &trace_id,
        );
    }
    let refresh_hash: [u8; 32] = Sha256::digest(&raw_refresh[..]).into();
    let refresh_hex = Zeroizing::new(hex::encode(&raw_refresh[..]));

    let confirmed = match confirm_device_sas_and_create_session(
        &state.pool,
        &state.seed_512,
        &state.tenant_id,
        &device_id,
        &session_id,
        &token_family_id,
        &refresh_hash,
        entry.auth_epoch,
        SESSION_TTL_30D_MS,
        state.clock.as_ref(),
    ) {
        Ok(res) => res,
        Err(_) => {
            return problem_response(
                StatusCode::UNAUTHORIZED,
                "confirm-sas-failed",
                "Unauthorized",
                "device could not be activated",
                &trace_id,
            );
        }
    };

    for evicted_sid in &confirmed.revoked_session_ids {
        revoke_session_in_cache_and_broadcast(&state, evicted_sid);
    }

    let Ok(access_token) = issue_access_token(
        &state,
        &confirmed.device.user_id,
        &confirmed.device.device_id,
        &confirmed.session_id,
        entry.auth_epoch,
    ) else {
        return problem_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "token-issue-failed",
            "Internal Server Error",
            "failed to issue access token",
            &trace_id,
        );
    };

    json_response(
        StatusCode::OK,
        &json!({
            "device_id": confirmed.device.device_id,
            "user_id": confirmed.device.user_id,
            "pairing_state": confirmed.device.pairing_state,
            "hardware_attestation_tier": confirmed.device.hardware_attestation_tier,
            "crl_verification_status": confirmed.device.crl_verification_status,
            "host_spki_confirmed": confirmed.device.host_spki_confirmed,
            "revoked_at": confirmed.device.revoked_at,
            "access_token_paseto": access_token,
            "refresh_token": refresh_hex.as_str(),
            "session_id": confirmed.session_id,
            "expires_in_secs": ACCESS_TOKEN_TTL_SECS,
            "auth_epoch": entry.auth_epoch,
        }),
        &trace_id,
    )
}

/// `POST /api/v1/auth/refresh`
pub(crate) async fn handle_auth_refresh(
    State(state): State<Arc<AuditHttpState>>,
    req: Request<Body>,
) -> Response<Body> {
    let trace_id = state.next_trace_id();
    let ip_key = client_ip_key(&req);
    if let Err(resp) = state.check_custom_rate_limit(
        "refresh_ip",
        &state.tenant_id,
        &ip_key,
        REFRESH_RPM_PER_IP,
        &trace_id,
    ) {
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
    let parsed: RefreshPayload = match parse_json_body(&body_bytes) {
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
    if parsed.v != 1 || parsed.device_id.trim().is_empty() {
        return problem_response(
            StatusCode::UNAUTHORIZED,
            "invalid-refresh-request",
            "Unauthorized",
            "invalid refresh request",
            &trace_id,
        );
    }

    if parsed.refresh_token.len() != 64
        || !parsed.refresh_token.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return problem_response(
            StatusCode::UNAUTHORIZED,
            "invalid-refresh-token",
            "Unauthorized",
            "invalid refresh token format",
            &trace_id,
        );
    }
    let Ok(raw_refresh_vec) = hex::decode(&parsed.refresh_token) else {
        return problem_response(
            StatusCode::UNAUTHORIZED,
            "invalid-refresh-token",
            "Unauthorized",
            "invalid refresh token encoding",
            &trace_id,
        );
    };
    let raw_refresh = Zeroizing::new(raw_refresh_vec);
    let refresh_hash: [u8; 32] = Sha256::digest(&raw_refresh[..]).into();
    let refresh_hash_hex = hex::encode(refresh_hash);

    let Ok(sig_der) = STANDARD.decode(&parsed.client_signature_es256) else {
        return problem_response(
            StatusCode::UNAUTHORIZED,
            "invalid-signature",
            "Unauthorized",
            "invalid base64 ES256 signature",
            &trace_id,
        );
    };

    let session_opt =
        match lookup_session_by_refresh_hash(&state.pool, &state.tenant_id, &refresh_hash) {
            Ok(s) => s,
            Err(_) => {
                return problem_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "session-lookup-failed",
                    "Internal Server Error",
                    "failed to verify session",
                    &trace_id,
                );
            }
        };
    let Some(ses) = session_opt else {
        return problem_response(
            StatusCode::UNAUTHORIZED,
            "invalid-refresh-token",
            "Unauthorized",
            "unknown refresh token",
            &trace_id,
        );
    };

    let current_auth_epoch = state.pool.header().auth_epoch;
    if ses.device_id != parsed.device_id
        || ses.pairing_state != "ACTIVE"
        || !ses.user_active
        || ses.auth_epoch != current_auth_epoch
        || is_expired_rfc3339(&ses.expires_at, state.clock.as_ref())
    {
        return problem_response(
            StatusCode::UNAUTHORIZED,
            "session-unauthorized",
            "Unauthorized",
            "refresh session is expired, inactive, or mismatched",
            &trace_id,
        );
    }

    // Verify ES256 PoP BEFORE reuse detection so attackers without the device private key
    // cannot DoS-revoke an active user's token family.
    let pop_req = RefreshPopRequest {
        v: 1,
        tenant_id: state.tenant_id.clone(),
        device_id: parsed.device_id.clone(),
        session_id: ses.session_id.clone(),
        refresh_token_sha256_hex: refresh_hash_hex.clone(),
        client_timestamp: parsed.client_timestamp,
    };
    if verify_refresh_pop(
        &pop_req,
        &refresh_hash_hex,
        &ses.device_pubkey_spki,
        &sig_der,
        state.clock.as_ref(),
    )
    .is_err()
    {
        return problem_response(
            StatusCode::UNAUTHORIZED,
            "invalid-pop-signature",
            "Unauthorized",
            "refresh PoP verification failed",
            &trace_id,
        );
    }

    // Charge per-device rate limit ONLY after valid session lookup + PoP verification
    // so attackers without the device private key cannot lock out a legitimate device.
    if let Err(resp) = state.check_custom_rate_limit(
        "refresh_device",
        &state.tenant_id,
        &parsed.device_id,
        REFRESH_RPM_PER_DEVICE,
        &trace_id,
    ) {
        return resp;
    }

    // Reuse detection: any already-rotated or revoked refresh token revokes the entire family.
    if ses.rotated_at.is_some() || ses.revoked_at.is_some() {
        if let Ok(revoked_ids) = revoke_token_family(
            &state.pool,
            &state.seed_512,
            &state.tenant_id,
            &ses.token_family_id,
            "refresh_token_reuse",
            state.clock.as_ref(),
        ) {
            for sid in &revoked_ids {
                revoke_session_in_cache_and_broadcast(&state, sid);
            }
        }
        return problem_response(
            StatusCode::UNAUTHORIZED,
            "refresh-token-reused",
            "Unauthorized",
            "refresh token reuse detected; token family revoked",
            &trace_id,
        );
    }

    let (Ok(t_id), Ok(u_id), Ok(d_id), Ok(s_id)) = (
        TenantId::new(ses.tenant_id.clone()),
        UserId::new(ses.user_id.clone()),
        DeviceId::new(ses.device_id.clone()),
        SessionId::new(ses.session_id.clone()),
    ) else {
        return problem_response(
            StatusCode::UNAUTHORIZED,
            "invalid-session",
            "Unauthorized",
            "invalid session identifiers",
            &trace_id,
        );
    };
    if state
        .revocation_cache
        .check_access(&t_id, &u_id, &d_id, &s_id, ses.auth_epoch)
        .is_err()
    {
        return problem_response(
            StatusCode::UNAUTHORIZED,
            "access-revoked",
            "Unauthorized",
            "session or device access has been revoked",
            &trace_id,
        );
    }

    let Ok(new_ses_suffix) = random_nonce_hex_16() else {
        return problem_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "rng-failure",
            "Internal Server Error",
            "failed to generate session identifier",
            &trace_id,
        );
    };
    let new_session_id = format!("ses_{new_ses_suffix}");
    let mut new_raw_refresh = Zeroizing::new([0u8; 32]);
    if SystemRandom::new().fill(new_raw_refresh.as_mut()).is_err() {
        return problem_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "rng-failure",
            "Internal Server Error",
            "failed to generate refresh token",
            &trace_id,
        );
    }
    let new_refresh_hash: [u8; 32] = Sha256::digest(&new_raw_refresh[..]).into();
    let new_refresh_hex = Zeroizing::new(hex::encode(&new_raw_refresh[..]));

    enum RefreshCommitError {
        Race,
        Storage,
        TokenIssue,
    }

    let commit_res = state.revocation_cache.with_checked_read_guard(
        &t_id,
        &u_id,
        &d_id,
        &s_id,
        ses.auth_epoch,
        || {
            let rotated = rotate_refresh_session(
                &state.pool,
                &state.seed_512,
                &state.tenant_id,
                &ses.session_id,
                &new_session_id,
                &new_refresh_hash,
                current_auth_epoch,
                SESSION_TTL_30D_MS,
                state.clock.as_ref(),
            )
            .map_err(|err| match err {
                StorageError::Domain(DomainError::Forbidden(_)) => RefreshCommitError::Race,
                _ => RefreshCommitError::Storage,
            })?;
            let access_token = issue_access_token(
                &state,
                &rotated.user_id,
                &rotated.device_id,
                &rotated.session_id,
                current_auth_epoch,
            )
            .map_err(|_| RefreshCommitError::TokenIssue)?;
            Ok::<_, RefreshCommitError>((rotated, access_token))
        },
    );

    let (rotated, access_token) = match commit_res {
        Ok(Ok(pair)) => pair,
        Err(_) => {
            return problem_response(
                StatusCode::UNAUTHORIZED,
                "access-revoked",
                "Unauthorized",
                "session or device access has been revoked",
                &trace_id,
            );
        }
        Ok(Err(RefreshCommitError::Race)) => {
            if let Ok(revoked_ids) = revoke_token_family(
                &state.pool,
                &state.seed_512,
                &state.tenant_id,
                &ses.token_family_id,
                "refresh_token_race",
                state.clock.as_ref(),
            ) {
                for sid in &revoked_ids {
                    revoke_session_in_cache_and_broadcast(&state, sid);
                }
            }
            return problem_response(
                StatusCode::UNAUTHORIZED,
                "refresh-rotation-failed",
                "Unauthorized",
                "refresh token rotation failed",
                &trace_id,
            );
        }
        Ok(Err(RefreshCommitError::Storage)) => {
            return problem_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "refresh-rotation-error",
                "Internal Server Error",
                "failed to persist refresh session rotation",
                &trace_id,
            );
        }
        Ok(Err(RefreshCommitError::TokenIssue)) => {
            return problem_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "token-issue-failed",
                "Internal Server Error",
                "failed to issue access token",
                &trace_id,
            );
        }
    };

    revoke_session_in_cache_and_broadcast(&state, &ses.session_id);
    for evicted_sid in &rotated.revoked_session_ids {
        revoke_session_in_cache_and_broadcast(&state, evicted_sid);
    }

    json_response(
        StatusCode::OK,
        &json!({
            "v": 1,
            "access_token_paseto": access_token,
            "refresh_token": new_refresh_hex.as_str(),
            "session_id": rotated.session_id,
            "expires_in_secs": ACCESS_TOKEN_TTL_SECS,
            "auth_epoch": current_auth_epoch,
        }),
        &trace_id,
    )
}

/// `GET /api/v1/devices`
pub(crate) async fn handle_list_devices(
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

    let (caller_role, caller_active) =
        match get_user_role_and_active(&state.pool, &claims.tenant_id, &claims.sub) {
            Ok(Some(pair)) => pair,
            _ => {
                return problem_response(
                    StatusCode::FORBIDDEN,
                    "user-inactive",
                    "Forbidden",
                    "caller user is missing or inactive",
                    &trace_id,
                );
            }
        };
    if !caller_active {
        return problem_response(
            StatusCode::FORBIDDEN,
            "user-inactive",
            "Forbidden",
            "caller user is inactive",
            &trace_id,
        );
    }

    let (cursor, limit) = match parse_devices_query(req.uri().query()) {
        Ok(pair) => pair,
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

    let user_filter = match caller_role {
        UserRole::Owner | UserRole::Admin | UserRole::Auditor => None,
        UserRole::Member => Some(claims.sub.as_str()),
    };

    let page = match list_devices_paginated(
        &state.pool,
        &claims.tenant_id,
        user_filter,
        cursor.as_deref(),
        limit,
    ) {
        Ok(p) => p,
        Err(_) => {
            return problem_response(
                StatusCode::BAD_REQUEST,
                "invalid-cursor",
                "Bad Request",
                "failed to list devices",
                &trace_id,
            );
        }
    };

    let devices: Vec<Value> = page.items.iter().map(device_summary_json).collect();
    json_response(
        StatusCode::OK,
        &json!({
            "v": 1,
            "devices": devices,
            "next_cursor": page.next_cursor,
        }),
        &trace_id,
    )
}

/// `POST /api/v1/devices/{id}/rotate-key`
pub(crate) async fn handle_rotate_device_key(
    State(state): State<Arc<AuditHttpState>>,
    Path(device_id): Path<String>,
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

    if claims.device_id != device_id {
        return problem_response(
            StatusCode::FORBIDDEN,
            "device-caller-mismatch",
            "Forbidden",
            "key rotation must be signed and requested by the target device itself",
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
    let request_sha256: [u8; 32] = Sha256::digest(&body_bytes).into();
    let parsed: RotateKeyPayload = match parse_json_body(&body_bytes) {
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
            "rotate-key payload version must be 1",
            &trace_id,
        );
    }
    if let Some(ref ch) = parsed.attestation_challenge_hex
        && (ch.len() > MAX_ATTESTATION_CHALLENGE_HEX_LEN
            || !ch.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return problem_response(
            StatusCode::BAD_REQUEST,
            "invalid-attestation-challenge",
            "Bad Request",
            "attestation_challenge_hex must be ASCII hex with length <= 128",
            &trace_id,
        );
    }

    let now_ms = state.clock.now_unix_millis();
    let now_s = i128::from(now_ms.div_euclid(1000));
    if (now_s - i128::from(parsed.client_timestamp)).abs() > MAX_ROTATE_TS_SKEW_SECS {
        return problem_response(
            StatusCode::UNAUTHORIZED,
            "timestamp-skew",
            "Unauthorized",
            "client_timestamp skew exceeds 300s",
            &trace_id,
        );
    }

    let target = match get_device_with_user_role(&state.pool, &claims.tenant_id, &device_id) {
        Ok(Some(t)) => t,
        _ => {
            return problem_response(
                StatusCode::FORBIDDEN,
                "device-not-found",
                "Forbidden",
                "device not found or unauthorized",
                &trace_id,
            );
        }
    };
    if target.device.user_id != claims.sub
        || !target.owner_active
        || target.device.pairing_state != "ACTIVE"
        || target.device.revoked_at.is_some()
    {
        return problem_response(
            StatusCode::FORBIDDEN,
            "device-unauthorized",
            "Forbidden",
            "device is not eligible for key rotation",
            &trace_id,
        );
    }

    match state.check_idempotency(
        &claims,
        "POST",
        "/api/v1/devices/{id}/rotate-key",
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

    let (Ok(new_spki_der), Ok(out_sig), Ok(in_sig)) = (
        STANDARD.decode(&parsed.new_device_pubkey_spki_b64),
        STANDARD.decode(&parsed.outgoing_signature_es256),
        STANDARD.decode(&parsed.incoming_signature_es256),
    ) else {
        return problem_response(
            StatusCode::BAD_REQUEST,
            "invalid-base64",
            "Bad Request",
            "invalid base64 key or signature encoding",
            &trace_id,
        );
    };

    let new_hw_tier =
        match verify_optional_attestation_chain(&parsed.attestation_chain_b64, &new_spki_der) {
            Ok(tier) => tier,
            Err(msg) => {
                return problem_response(
                    StatusCode::UNAUTHORIZED,
                    "attestation-failed",
                    "Unauthorized",
                    msg,
                    &trace_id,
                );
            }
        };

    let old_spki_sha = hex::encode(Sha256::digest(&target.device_pubkey_spki));
    let new_spki_sha = hex::encode(Sha256::digest(&new_spki_der));
    let challenge_hex = parsed.attestation_challenge_hex.as_deref().unwrap_or("");
    let signing_val = json!({
        "v": 1,
        "tenant_id": claims.tenant_id,
        "device_id": device_id,
        "old_pubkey_spki_sha256": old_spki_sha,
        "new_pubkey_spki_sha256": new_spki_sha,
        "attestation_challenge_hex": challenge_hex,
        "client_timestamp": parsed.client_timestamp,
    });
    if verify_dual_domain_jcs_es256(
        &target.device_pubkey_spki,
        &new_spki_der,
        tags::ROTATE_KEY,
        &signing_val,
        &out_sig,
        &in_sig,
    )
    .is_err()
    {
        return problem_response(
            StatusCode::UNAUTHORIZED,
            "dual-signature-invalid",
            "Unauthorized",
            "dual ES256 DER low-S key rotation signature verification failed",
            &trace_id,
        );
    }

    let (Ok(t_id), Ok(u_id), Ok(d_id), Ok(s_id)) = (
        TenantId::new(claims.tenant_id.clone()),
        UserId::new(claims.sub.clone()),
        DeviceId::new(claims.device_id.clone()),
        SessionId::new(claims.session_id.clone()),
    ) else {
        return problem_response(
            StatusCode::UNAUTHORIZED,
            "invalid-claims",
            "Unauthorized",
            "invalid identifier in token",
            &trace_id,
        );
    };

    let rotate_res = state.revocation_cache.with_checked_read_guard(
        &t_id,
        &u_id,
        &d_id,
        &s_id,
        claims.auth_epoch,
        || {
            rotate_device_pubkey(
                &state.pool,
                &state.seed_512,
                &claims.tenant_id,
                &device_id,
                &new_spki_der,
                new_hw_tier,
                state.clock.as_ref(),
            )
        },
    );

    let rotated = match rotate_res {
        Ok(Ok(r)) => r,
        Err(_) => {
            return problem_response(
                StatusCode::FORBIDDEN,
                "access-revoked",
                "Forbidden",
                "access was revoked before key rotation commit",
                &trace_id,
            );
        }
        Ok(Err(_)) => {
            return problem_response(
                StatusCode::CONFLICT,
                "rotate-key-failed",
                "Conflict",
                "failed to rotate device key",
                &trace_id,
            );
        }
    };

    let resp_json = device_summary_json(&rotated);
    state.store_idempotency(
        &claims,
        "POST",
        "/api/v1/devices/{id}/rotate-key",
        idem_key,
        request_sha256,
        resp_json.clone(),
        now_ms,
    );
    json_response(StatusCode::OK, &resp_json, &trace_id)
}

/// `POST /api/v1/devices/{id}/revoke`
pub(crate) async fn handle_revoke_device(
    State(state): State<Arc<AuditHttpState>>,
    Path(device_id): Path<String>,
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
    let parsed: RevokeDevicePayload = match parse_json_body(&body_bytes) {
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
            "revoke payload version must be 1",
            &trace_id,
        );
    }
    if !ALLOWED_REVOKE_REASONS.contains(&parsed.reason_code.as_str()) {
        return problem_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid-reason-code",
            "Unprocessable Entity",
            "reason_code is not in the closed allowlist",
            &trace_id,
        );
    }

    let (caller_role, caller_active) =
        match get_user_role_and_active(&state.pool, &claims.tenant_id, &claims.sub) {
            Ok(Some(pair)) => pair,
            _ => {
                return problem_response(
                    StatusCode::FORBIDDEN,
                    "user-inactive",
                    "Forbidden",
                    "caller user is missing or inactive",
                    &trace_id,
                );
            }
        };
    if !caller_active {
        return problem_response(
            StatusCode::FORBIDDEN,
            "user-inactive",
            "Forbidden",
            "caller user is inactive",
            &trace_id,
        );
    }

    let target = match get_device_with_user_role(&state.pool, &claims.tenant_id, &device_id) {
        Ok(Some(t)) => t,
        Ok(None) => {
            return problem_response(
                StatusCode::NOT_FOUND,
                "device-not-found",
                "Not Found",
                "device not found in tenant",
                &trace_id,
            );
        }
        Err(_) => {
            return problem_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "device-lookup-failed",
                "Internal Server Error",
                "failed to look up device",
                &trace_id,
            );
        }
    };

    let allowed = match caller_role {
        UserRole::Owner => true,
        UserRole::Admin => target.owner_role != UserRole::Owner,
        UserRole::Member => target.device.user_id == claims.sub,
        UserRole::Auditor => false,
    };
    if !allowed {
        return problem_response(
            StatusCode::FORBIDDEN,
            "rbac-denied",
            "Forbidden",
            "caller role is not permitted to revoke this device",
            &trace_id,
        );
    }

    let now_ms = state.clock.now_unix_millis();
    match state.check_idempotency(
        &claims,
        "POST",
        "/api/v1/devices/{id}/revoke",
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

    let (Ok(t_id), Ok(u_id), Ok(d_id), Ok(s_id)) = (
        TenantId::new(claims.tenant_id.clone()),
        UserId::new(claims.sub.clone()),
        DeviceId::new(claims.device_id.clone()),
        SessionId::new(claims.session_id.clone()),
    ) else {
        return problem_response(
            StatusCode::UNAUTHORIZED,
            "invalid-claims",
            "Unauthorized",
            "invalid identifier in token",
            &trace_id,
        );
    };

    let revoke_res = state.revocation_cache.with_checked_read_guard(
        &t_id,
        &u_id,
        &d_id,
        &s_id,
        claims.auth_epoch,
        || {
            revoke_device_api(
                &state.pool,
                &state.seed_512,
                &claims.tenant_id,
                &device_id,
                &claims.sub,
                &parsed.reason_code,
                state.clock.as_ref(),
            )
        },
    );

    let revoked_sessions = match revoke_res {
        Ok(Ok(ids)) => ids,
        Err(_) => {
            return problem_response(
                StatusCode::FORBIDDEN,
                "access-revoked",
                "Forbidden",
                "access was revoked before device revocation commit",
                &trace_id,
            );
        }
        Ok(Err(_)) => {
            return problem_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "device-revoke-failed",
                "Internal Server Error",
                "failed to revoke device",
                &trace_id,
            );
        }
    };

    revoke_device_in_cache_and_broadcast(&state, &device_id, &revoked_sessions);

    let resp_json = json!({
        "v": 1,
        "status": "revoked",
    });
    state.store_idempotency(
        &claims,
        "POST",
        "/api/v1/devices/{id}/revoke",
        idem_key,
        request_sha256,
        resp_json.clone(),
        now_ms,
    );
    json_response(StatusCode::OK, &resp_json, &trace_id)
}
