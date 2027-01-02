//! Audit HTTP endpoints (`GET /api/v1/audit/epochs`, `POST /api/v1/audit/dr-challenge`,
//! `POST /api/v1/audit/dr-ack`) with PASETO v4.public auth, cross-DB `RevocationCache`,
//! ES256 DER low-S hardware verification, RFC 9457 Problem Details, and hardened headers.
//! Zero raw SQL, zero direct wall-clock calls, zero `unwrap()`/`expect()`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, HeaderValue, Request, Response, StatusCode, header};
use axum::middleware::{self, Next};
use axum::routing::{get, post};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::SigningKey;
use nuka_adapters_sqlcipher::admin_ops::lookup_device_for_dr_ack;
use nuka_adapters_sqlcipher::audit::{
    AuditSealRecord, append_typed_audit_event, insert_dr_restore_seal, list_audit_epoch_seals,
    sign_latest_audit_checkpoint,
};
use nuka_adapters_sqlcipher::device_store::get_user_role_and_active;
use nuka_adapters_sqlcipher::pool::DualStoragePool;
use nuka_adapters_sqlcipher::pragmas::{format_rfc3339_from_millis, format_rfc3339_utc};
use nuka_domain::revocation::RevocationCache;
use nuka_domain::{DeviceId, DomainError, SessionId, TenantId, UserId};
use nuka_infra_common::crypto::kdf::{
    derive_server_ed25519_audit_seed, derive_server_ed25519_paseto_seed,
};
use nuka_infra_common::crypto::paseto::{PasetoClaims, verify_paseto_v4_public};
use nuka_infra_common::crypto::signing::{validate_dr_ack_epoch_window, verify_domain_jcs_es256};
use nuka_infra_common::crypto::tags;
use nuka_ports::{Clock, EmbeddingProvider, LlmProvider, PushProvider, RerankProvider};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::http::auth::{
    MAX_PAIRING_BOOTSTRAPS, PAIR_OTP_TTL_MS, PAIR_TOKEN_TTL_MS, PairingBootstrapBundle,
    PairingBootstrapEntry, PairingQrPayload, RevocationNotice, derive_audit_pubkey,
    derive_paseto_pubkey, generate_otp_8_digits,
};
use crate::http::l3::{L3WsNotice, MAX_CONCURRENT_PUSH_TASKS};
use crate::http::metrics::MetricsRegistry;

pub const MAX_DR_CHALLENGES: usize = 1024;
pub const MAX_IDEMPOTENCY_ENTRIES: usize = 4096;
pub const MAX_RATE_LIMIT_KEYS: usize = 4096;
pub const RATE_LIMIT_WINDOW_MS: i64 = 60_000;
pub const DEFAULT_API_RPM: u32 = 120;
pub const DEFAULT_WS_TICKET_RPM: u32 = 30;
pub const DEFAULT_WS_TURN_RPM: u32 = 60;
pub const MAX_WS_TICKETS: usize = 1024;
pub const WS_TICKET_TTL_MS: i64 = 30_000;
pub const MAX_ACTIVE_TURNS: usize = 256;

pub(crate) const MAX_JSON_BODY_BYTES: usize = 1024 * 1024;
const DEFAULT_PAGE_LIMIT: usize = 50;
const MAX_PAGE_LIMIT: usize = 100;
const DR_CHALLENGE_TTL_MS: i64 = 300_000;
const IDEMPOTENCY_TTL_MS: i64 = 86_400_000;
const MAX_IDEMPOTENCY_KEY_LEN: usize = 128;
const MAX_CLIENT_TS_SKEW_SECS: i128 = 300;
const PASETO_ISS: &str = "nuka-server";
const PASETO_AUD: &str = "nuka-client";
const SEAL_SCAN_PAGE_SIZE: usize = 100;

struct DrChallengeRecord {
    tenant_id: String,
    user_id: String,
    device_id: String,
    restored_epoch_id: i64,
    client_prev_known_epoch: i64,
    new_epoch_id: i64,
    expires_at_ms: i64,
}

#[derive(Hash, PartialEq, Eq)]
struct IdempotencyKey {
    tenant_id: String,
    user_id: String,
    device_id: String,
    method: &'static str,
    route: &'static str,
    key: String,
}

struct RateLimitWindow {
    window_start_ms: i64,
    count: u32,
}

type RateLimitBucketMap = HashMap<(String, String), RateLimitWindow>;

struct RateLimiter {
    buckets: Mutex<HashMap<&'static str, RateLimitBucketMap>>,
    max_keys: usize,
    api_rpm: u32,
    ws_ticket_rpm: u32,
    ws_turn_rpm: u32,
}

impl RateLimiter {
    fn new(max_keys: usize, api_rpm: u32, ws_ticket_rpm: u32, ws_turn_rpm: u32) -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
            max_keys,
            api_rpm,
            ws_ticket_rpm,
            ws_turn_rpm,
        }
    }

    fn check_and_record(
        &self,
        bucket: &'static str,
        tenant_id: &str,
        scope_id: &str,
        limit: u32,
        now_ms: i64,
    ) -> Result<(), u64> {
        let mut guard = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        let bucket_map = guard.entry(bucket).or_default();
        bucket_map.retain(|_, w| {
            now_ms >= w.window_start_ms
                && now_ms.saturating_sub(w.window_start_ms) < RATE_LIMIT_WINDOW_MS
        });
        let key = (tenant_id.to_owned(), scope_id.to_owned());
        if let Some(entry) = bucket_map.get_mut(&key) {
            let elapsed = now_ms.saturating_sub(entry.window_start_ms);
            if entry.count >= limit {
                let remaining_ms = RATE_LIMIT_WINDOW_MS.saturating_sub(elapsed).max(1);
                let retry_after_secs = (remaining_ms as u64).div_ceil(1000).max(1);
                return Err(retry_after_secs);
            }
            entry.count = entry.count.saturating_add(1);
            return Ok(());
        }
        if limit == 0 {
            return Err(60);
        }
        if bucket_map.len() >= self.max_keys {
            return Err(60);
        }
        bucket_map.insert(
            key,
            RateLimitWindow {
                window_start_ms: now_ms,
                count: 1,
            },
        );
        Ok(())
    }
}

struct IdempotencyEntry {
    request_sha256: [u8; 32],
    response_json: Value,
    expires_at_ms: i64,
}

pub(crate) struct WsTicketRecord {
    pub(crate) tenant_id: String,
    pub(crate) user_id: String,
    pub(crate) device_id: String,
    pub(crate) session_id: String,
    pub(crate) auth_epoch: u32,
    pub(crate) expires_at_ms: i64,
}

pub(crate) enum IdempotencyLookup {
    Miss,
    Hit(Value),
    Conflict,
    AtCapacity,
}

struct UnavailableLlmProvider;

impl LlmProvider for UnavailableLlmProvider {
    fn model_id(&self) -> &str {
        "unconfigured"
    }

    fn complete(&self, _prompt: &str, _enable_thinking: bool) -> Result<String, DomainError> {
        Err(DomainError::PortFailure(
            "no local LLM provider configured".to_owned(),
        ))
    }

    fn erase_slot(&self, _slot_id: u32) -> Result<(), DomainError> {
        Err(DomainError::PortFailure(
            "no local LLM provider configured".to_owned(),
        ))
    }
}

struct UnavailableEmbeddingProvider;

impl EmbeddingProvider for UnavailableEmbeddingProvider {
    fn embed_768(&self, _text: &str) -> Result<Vec<f32>, DomainError> {
        Err(DomainError::PortFailure(
            "no local embedding provider configured".to_owned(),
        ))
    }
}

struct UnavailableRerankProvider;

impl RerankProvider for UnavailableRerankProvider {
    fn score(&self, _query: &str, _candidates: &[String]) -> Result<Vec<f32>, DomainError> {
        Err(DomainError::PortFailure(
            "no local rerank provider configured".to_owned(),
        ))
    }
}

struct UnconfiguredPushProvider;

impl PushProvider for UnconfiguredPushProvider {
    fn send_opaque_wake(&self, _target: &str, _wake_id: &str) -> Result<(), DomainError> {
        Err(DomainError::PortFailure(
            "no push provider configured".to_owned(),
        ))
    }
}

/// Shared state for the `nuka-server` Axum router (`/api/v1/*`, probes, metrics, WS).
pub struct AuditHttpState {
    pub pool: Arc<DualStoragePool>,
    pub revocation_cache: Arc<RevocationCache>,
    pub clock: Arc<dyn Clock>,
    pub tenant_id: String,
    pub metrics: Arc<MetricsRegistry>,
    pub(crate) seed_512: Zeroizing<[u8; 64]>,
    pub(crate) llm: Arc<dyn LlmProvider>,
    pub(crate) embedder: Arc<dyn EmbeddingProvider>,
    pub(crate) reranker: Arc<dyn RerankProvider>,
    pub(crate) push_provider: Arc<dyn PushProvider>,
    pub(crate) push_dispatch_sem: Arc<tokio::sync::Semaphore>,
    #[cfg(feature = "eval-harness")]
    pub(crate) eval_token: Option<Zeroizing<String>>,
    #[cfg(feature = "eval-harness")]
    pub(crate) eval_canary: Option<Zeroizing<String>>,
    max_dr_challenges: usize,
    max_idempotency_entries: usize,
    rate_limiter: RateLimiter,
    dr_challenges: Mutex<HashMap<String, DrChallengeRecord>>,
    idempotency: Mutex<HashMap<IdempotencyKey, IdempotencyEntry>>,
    ws_tickets: Mutex<HashMap<String, WsTicketRecord>>,
    active_turns: Mutex<HashMap<(String, String, String), Arc<AtomicBool>>>,
    pub(crate) pairing_bootstraps: Mutex<HashMap<String, PairingBootstrapEntry>>,
    revocation_tx: tokio::sync::broadcast::Sender<RevocationNotice>,
    l3_event_tx: tokio::sync::broadcast::Sender<L3WsNotice>,
    trace_seq: AtomicU64,
}

impl AuditHttpState {
    pub fn new(
        pool: Arc<DualStoragePool>,
        revocation_cache: Arc<RevocationCache>,
        clock: Arc<dyn Clock>,
        tenant_id: String,
        seed_512: [u8; 64],
    ) -> Self {
        Self::new_zeroizing(
            pool,
            revocation_cache,
            clock,
            tenant_id,
            Zeroizing::new(seed_512),
        )
    }

    pub fn new_zeroizing(
        pool: Arc<DualStoragePool>,
        revocation_cache: Arc<RevocationCache>,
        clock: Arc<dyn Clock>,
        tenant_id: String,
        seed_512: Zeroizing<[u8; 64]>,
    ) -> Self {
        Self::with_limits_zeroizing(
            pool,
            revocation_cache,
            clock,
            tenant_id,
            seed_512,
            MAX_DR_CHALLENGES,
            MAX_IDEMPOTENCY_ENTRIES,
        )
    }

    pub fn with_limits(
        pool: Arc<DualStoragePool>,
        revocation_cache: Arc<RevocationCache>,
        clock: Arc<dyn Clock>,
        tenant_id: String,
        seed_512: [u8; 64],
        max_dr_challenges: usize,
        max_idempotency_entries: usize,
    ) -> Self {
        Self::with_limits_zeroizing(
            pool,
            revocation_cache,
            clock,
            tenant_id,
            Zeroizing::new(seed_512),
            max_dr_challenges,
            max_idempotency_entries,
        )
    }

    pub fn with_limits_zeroizing(
        pool: Arc<DualStoragePool>,
        revocation_cache: Arc<RevocationCache>,
        clock: Arc<dyn Clock>,
        tenant_id: String,
        seed_512: Zeroizing<[u8; 64]>,
        max_dr_challenges: usize,
        max_idempotency_entries: usize,
    ) -> Self {
        Self {
            pool,
            revocation_cache,
            clock,
            tenant_id,
            metrics: Arc::new(MetricsRegistry::new()),
            seed_512,
            llm: Arc::new(UnavailableLlmProvider),
            embedder: Arc::new(UnavailableEmbeddingProvider),
            reranker: Arc::new(UnavailableRerankProvider),
            push_provider: Arc::new(UnconfiguredPushProvider),
            push_dispatch_sem: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_PUSH_TASKS)),
            #[cfg(feature = "eval-harness")]
            eval_token: None,
            #[cfg(feature = "eval-harness")]
            eval_canary: None,
            max_dr_challenges,
            max_idempotency_entries,
            rate_limiter: RateLimiter::new(
                MAX_RATE_LIMIT_KEYS,
                DEFAULT_API_RPM,
                DEFAULT_WS_TICKET_RPM,
                DEFAULT_WS_TURN_RPM,
            ),
            dr_challenges: Mutex::new(HashMap::new()),
            idempotency: Mutex::new(HashMap::new()),
            ws_tickets: Mutex::new(HashMap::new()),
            active_turns: Mutex::new(HashMap::new()),
            pairing_bootstraps: Mutex::new(HashMap::new()),
            revocation_tx: tokio::sync::broadcast::channel(256).0,
            l3_event_tx: tokio::sync::broadcast::channel(256).0,
            trace_seq: AtomicU64::new(1),
        }
    }

    /// Subscribes to immediate revocation/auth-epoch notifications for reactive WS barge-in.
    pub fn subscribe_revocations(&self) -> tokio::sync::broadcast::Receiver<RevocationNotice> {
        self.revocation_tx.subscribe()
    }

    /// Broadcasts a revocation or auth-epoch notification to all active WebSocket sessions.
    pub fn broadcast_revocation(&self, notice: RevocationNotice) {
        let _ = self.revocation_tx.send(notice);
    }

    /// Subscribes to tenant/user-scoped L3 inbox and assistant state notifications.
    pub fn subscribe_l3_events(&self) -> tokio::sync::broadcast::Receiver<L3WsNotice> {
        self.l3_event_tx.subscribe()
    }

    /// Broadcasts an L3 or assistant state notice to matching active WebSocket sessions.
    pub fn broadcast_l3_event(&self, notice: L3WsNotice) {
        let _ = self.l3_event_tx.send(notice);
    }

    /// Attaches a [`PushProvider`] for blind zero-PII `UnifiedPush/ntfy` wake delivery.
    pub fn with_push_provider(mut self, push_provider: Arc<dyn PushProvider>) -> Self {
        self.push_provider = push_provider;
        self
    }

    /// Creates a short-lived QR pairing bootstrap bundle with out-of-band 8-digit OTP.
    /// Security invariant: `qr_payload` NEVER contains `server_confirm_otp`.
    pub fn create_pairing_bootstrap(
        &self,
        user_id: &str,
        server_url: &str,
        spki_sha256_primary: &str,
        spki_sha256_backup: &str,
    ) -> Result<PairingBootstrapBundle, String> {
        if user_id.trim().is_empty()
            || server_url.trim().is_empty()
            || spki_sha256_primary.trim().is_empty()
            || spki_sha256_backup.trim().is_empty()
        {
            return Err("pairing bootstrap parameters must be non-empty".to_owned());
        }
        match get_user_role_and_active(&self.pool, &self.tenant_id, user_id) {
            Ok(Some((_, true))) => {}
            _ => return Err("pairing bootstrap user is missing or inactive".to_owned()),
        }

        let bootstrap_token = random_nonce_hex_32().map_err(str::to_owned)?;
        let server_confirm_otp = generate_otp_8_digits().map_err(str::to_owned)?;
        let auth_epoch = self.pool.header().auth_epoch;
        let audit_key_epoch = self.pool.header().audit_key_epoch;
        let paseto_pubkey = derive_paseto_pubkey(&self.seed_512, &self.tenant_id, auth_epoch)
            .map_err(str::to_owned)?;
        let audit_pubkey = derive_audit_pubkey(&self.seed_512, &self.tenant_id, audit_key_epoch)
            .map_err(str::to_owned)?;
        let now_ms = self.clock.now_unix_millis();
        let token_expires_at_ms = now_ms.saturating_add(PAIR_TOKEN_TTL_MS);
        let otp_expires_at_ms = now_ms.saturating_add(PAIR_OTP_TTL_MS);
        let expires_at = format_rfc3339_from_millis(token_expires_at_ms)
            .map_err(|_| "failed to format pairing expiry timestamp".to_owned())?;

        {
            let mut guard = self
                .pairing_bootstraps
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.retain(|_, b| now_ms <= b.otp_expires_at_ms);
            if guard.len() >= MAX_PAIRING_BOOTSTRAPS {
                return Err("pairing bootstrap cache is at capacity".to_owned());
            }
            guard.insert(
                bootstrap_token.clone(),
                PairingBootstrapEntry {
                    user_id: user_id.to_owned(),
                    server_url: server_url.to_owned(),
                    auth_epoch,
                    spki_sha256_primary: spki_sha256_primary.to_owned(),
                    server_confirm_otp: server_confirm_otp.clone(),
                    token_expires_at_ms,
                    otp_expires_at_ms,
                    failed_pair_attempts: 0,
                    used_for_pair: false,
                    paired_device_id: None,
                    paired_device_spki: None,
                    expected_sas: None,
                },
            );
        }

        Ok(PairingBootstrapBundle {
            qr_payload: PairingQrPayload {
                v: 1,
                tenant_id: self.tenant_id.clone(),
                server_url: server_url.to_owned(),
                auth_epoch,
                spki_sha256_primary: spki_sha256_primary.to_owned(),
                spki_sha256_backup: spki_sha256_backup.to_owned(),
                server_ed25519_paseto_pubkey: STANDARD.encode(paseto_pubkey),
                server_ed25519_audit_pubkey: STANDARD.encode(audit_pubkey),
                audit_key_epoch,
                bootstrap_token,
                expires_at,
            },
            server_confirm_otp,
            expires_at_ms: token_expires_at_ms,
        })
    }

    pub(crate) fn check_custom_rate_limit(
        &self,
        bucket: &'static str,
        tenant_id: &str,
        scope_id: &str,
        limit: u32,
        trace_id: &str,
    ) -> Result<(), Response<Body>> {
        let now_ms = self.clock.now_unix_millis();
        self.rate_limiter
            .check_and_record(bucket, tenant_id, scope_id, limit, now_ms)
            .map_err(|retry_after| rate_limited_response(retry_after, trace_id))
    }

    /// Attaches a local [`LlmProvider`] implementation (e.g. `SyncLlamaProvider` or fake).
    pub fn with_llm(mut self, llm: Arc<dyn LlmProvider>) -> Self {
        self.llm = llm;
        self
    }

    /// Attaches local [`EmbeddingProvider`] and [`RerankProvider`] implementations (or fakes).
    pub fn with_rag_providers(
        mut self,
        embedder: Arc<dyn EmbeddingProvider>,
        reranker: Arc<dyn RerankProvider>,
    ) -> Self {
        self.embedder = embedder;
        self.reranker = reranker;
        self
    }

    /// Configures the constant-time `X-Nuka-Test-Token` / Bearer secret for `eval-harness` routes.
    #[cfg(feature = "eval-harness")]
    pub fn with_eval_token(mut self, token: impl Into<String>) -> Self {
        self.eval_token = Some(Zeroizing::new(token.into()));
        self
    }

    /// Configures an already-zeroized eval-harness secret without creating an extra String copy.
    #[cfg(feature = "eval-harness")]
    pub fn with_eval_token_zeroizing(mut self, token: Zeroizing<String>) -> Self {
        self.eval_token = Some(token);
        self
    }

    /// Configures an already-zeroized eval-harness canary injected only into the dev eval system prompt.
    #[cfg(feature = "eval-harness")]
    pub fn with_eval_canary_zeroizing(mut self, canary: Zeroizing<String>) -> Self {
        self.eval_canary = Some(canary);
        self
    }

    /// Configures deterministic `Clock`-backed per-minute rate limits.
    pub fn with_rate_limits(mut self, api_rpm: u32, ws_ticket_rpm: u32, ws_turn_rpm: u32) -> Self {
        self.rate_limiter =
            RateLimiter::new(MAX_RATE_LIMIT_KEYS, api_rpm, ws_ticket_rpm, ws_turn_rpm);
        self
    }

    pub(crate) fn check_api_rate_limit(
        &self,
        claims: &PasetoClaims,
        trace_id: &str,
    ) -> Result<(), Response<Body>> {
        let now_ms = self.clock.now_unix_millis();
        self.rate_limiter
            .check_and_record(
                "api",
                &claims.tenant_id,
                &claims.session_id,
                self.rate_limiter.api_rpm,
                now_ms,
            )
            .map_err(|retry_after| rate_limited_response(retry_after, trace_id))
    }

    pub(crate) fn check_ws_ticket_rate_limit(
        &self,
        claims: &PasetoClaims,
        trace_id: &str,
    ) -> Result<(), Response<Body>> {
        let now_ms = self.clock.now_unix_millis();
        self.rate_limiter
            .check_and_record(
                "ws_ticket",
                &claims.tenant_id,
                &claims.device_id,
                self.rate_limiter.ws_ticket_rpm,
                now_ms,
            )
            .map_err(|retry_after| rate_limited_response(retry_after, trace_id))
    }

    pub(crate) fn check_ws_turn_rate_limit(&self, rec: &WsTicketRecord) -> Result<(), u64> {
        let now_ms = self.clock.now_unix_millis();
        self.rate_limiter.check_and_record(
            "ws_turn",
            &rec.tenant_id,
            &rec.session_id,
            self.rate_limiter.ws_turn_rpm,
            now_ms,
        )
    }

    pub(crate) fn next_trace_id(&self) -> String {
        let seq = self.trace_seq.fetch_add(1, Ordering::Relaxed);
        format!("tr_{seq:016x}")
    }

    pub(crate) fn check_idempotency(
        &self,
        claims: &PasetoClaims,
        method: &'static str,
        route: &'static str,
        key: &str,
        request_sha256: [u8; 32],
        now_ms: i64,
    ) -> IdempotencyLookup {
        let idem_key = IdempotencyKey {
            tenant_id: claims.tenant_id.clone(),
            user_id: claims.sub.clone(),
            device_id: claims.device_id.clone(),
            method,
            route,
            key: key.to_owned(),
        };
        let mut guard = self.idempotency.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, entry| now_ms < entry.expires_at_ms);
        if let Some(cached) = guard.get(&idem_key) {
            if bool::from(cached.request_sha256.ct_eq(&request_sha256)) {
                return IdempotencyLookup::Hit(cached.response_json.clone());
            }
            return IdempotencyLookup::Conflict;
        }
        if guard.len() >= self.max_idempotency_entries {
            return IdempotencyLookup::AtCapacity;
        }
        IdempotencyLookup::Miss
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn store_idempotency(
        &self,
        claims: &PasetoClaims,
        method: &'static str,
        route: &'static str,
        key: String,
        request_sha256: [u8; 32],
        response_json: Value,
        now_ms: i64,
    ) {
        let idem_key = IdempotencyKey {
            tenant_id: claims.tenant_id.clone(),
            user_id: claims.sub.clone(),
            device_id: claims.device_id.clone(),
            method,
            route,
            key,
        };
        let mut guard = self.idempotency.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, entry| now_ms < entry.expires_at_ms);
        if guard.len() < self.max_idempotency_entries || guard.contains_key(&idem_key) {
            guard.insert(
                idem_key,
                IdempotencyEntry {
                    request_sha256,
                    response_json,
                    expires_at_ms: now_ms.saturating_add(IDEMPOTENCY_TTL_MS),
                },
            );
        }
    }

    pub(crate) fn issue_ws_ticket(&self, claims: &PasetoClaims) -> Result<String, bool> {
        let now_ms = self.clock.now_unix_millis();
        let ticket = random_nonce_hex_32().map_err(|_| false)?;
        let mut guard = self.ws_tickets.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, rec| now_ms <= rec.expires_at_ms);
        if guard.len() >= MAX_WS_TICKETS {
            return Err(true);
        }
        guard.insert(
            ticket.clone(),
            WsTicketRecord {
                tenant_id: claims.tenant_id.clone(),
                user_id: claims.sub.clone(),
                device_id: claims.device_id.clone(),
                session_id: claims.session_id.clone(),
                auth_epoch: claims.auth_epoch,
                expires_at_ms: now_ms.saturating_add(WS_TICKET_TTL_MS),
            },
        );
        Ok(ticket)
    }

    pub(crate) fn consume_ws_ticket(&self, ticket: &str) -> Option<WsTicketRecord> {
        let now_ms = self.clock.now_unix_millis();
        let mut guard = self.ws_tickets.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, rec| now_ms <= rec.expires_at_ms);
        let rec = guard.remove(ticket)?;
        if now_ms <= rec.expires_at_ms {
            Some(rec)
        } else {
            None
        }
    }

    pub(crate) fn register_active_turn(
        &self,
        tenant_id: &str,
        user_id: &str,
        conversation_id: &str,
    ) -> Option<Arc<AtomicBool>> {
        let mut guard = self.active_turns.lock().unwrap_or_else(|e| e.into_inner());
        let key = (
            tenant_id.to_owned(),
            user_id.to_owned(),
            conversation_id.to_owned(),
        );
        if !guard.contains_key(&key) && guard.len() >= MAX_ACTIVE_TURNS {
            return None;
        }
        let flag = Arc::new(AtomicBool::new(false));
        if let Some(prev) = guard.insert(key, Arc::clone(&flag)) {
            prev.store(true, Ordering::Release);
        }
        Some(flag)
    }

    pub(crate) fn remove_active_turn(
        &self,
        tenant_id: &str,
        user_id: &str,
        conversation_id: &str,
        flag: &Arc<AtomicBool>,
    ) {
        let mut guard = self.active_turns.lock().unwrap_or_else(|e| e.into_inner());
        let key = (
            tenant_id.to_owned(),
            user_id.to_owned(),
            conversation_id.to_owned(),
        );
        if let Some(current) = guard.get(&key)
            && Arc::ptr_eq(current, flag)
        {
            guard.remove(&key);
        }
    }

    pub(crate) fn cancel_active_turn(
        &self,
        tenant_id: &str,
        user_id: &str,
        conversation_id: &str,
    ) -> bool {
        let guard = self.active_turns.lock().unwrap_or_else(|e| e.into_inner());
        let key = (
            tenant_id.to_owned(),
            user_id.to_owned(),
            conversation_id.to_owned(),
        );
        if let Some(flag) = guard.get(&key) {
            flag.store(true, Ordering::Release);
            true
        } else {
            false
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AuditSealDto {
    pub tenant_id: String,
    pub epoch_id: i64,
    pub seal_reason: String,
    pub prev_seal_hash: String,
    pub last_purged_audit_id: i64,
    pub last_purged_entry_mac: String,
    pub audit_key_epoch: u32,
    pub sealed_at: String,
    pub server_sig_ed25519: String,
}

impl From<AuditSealRecord> for AuditSealDto {
    fn from(s: AuditSealRecord) -> Self {
        Self {
            tenant_id: s.tenant_id,
            epoch_id: s.epoch_id,
            seal_reason: s.seal_reason,
            prev_seal_hash: s.prev_seal_hash,
            last_purged_audit_id: s.last_purged_audit_id,
            last_purged_entry_mac: s.last_purged_entry_mac,
            audit_key_epoch: s.audit_key_epoch,
            sealed_at: s.sealed_at,
            server_sig_ed25519: STANDARD.encode(s.server_sig_ed25519),
        }
    }
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct DrChallengeRequest {
    pub(crate) client_prev_known_epoch: i64,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct DrAckRequest {
    pub(crate) v: u32,
    pub(crate) tenant_id: String,
    pub(crate) restored_epoch_id: i64,
    pub(crate) client_prev_known_epoch: i64,
    pub(crate) new_epoch_id: i64,
    pub(crate) dr_challenge_nonce: String,
    pub(crate) client_timestamp: i64,
    pub(crate) client_signature_es256: String,
}

pub(crate) fn attach_hardened_headers(headers: &mut HeaderMap, trace_id: &str) {
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::STRICT_TRANSPORT_SECURITY,
        HeaderValue::from_static("max-age=63072000; includeSubDomains"),
    );
    if let Ok(val) = HeaderValue::from_str(trace_id) {
        headers.insert(header::HeaderName::from_static("x-trace-id"), val);
    }
    headers.remove(header::SET_COOKIE);
    headers.remove(header::ACCESS_CONTROL_ALLOW_ORIGIN);
}

pub(crate) fn json_response(status: StatusCode, body: &Value, trace_id: &str) -> Response<Body> {
    let bytes = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    let mut resp = Response::new(Body::from(bytes));
    *resp.status_mut() = status;
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    attach_hardened_headers(headers, trace_id);
    resp
}

pub(crate) fn problem_response(
    status: StatusCode,
    slug: &str,
    title: &str,
    detail: &str,
    trace_id: &str,
) -> Response<Body> {
    let body = json!({
        "type": format!("https://nuka.local/problems/{slug}"),
        "title": title,
        "status": status.as_u16(),
        "detail": detail,
        "trace_id": trace_id,
    });
    let bytes = serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec());
    let mut resp = Response::new(Body::from(bytes));
    *resp.status_mut() = status;
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/problem+json"),
    );
    attach_hardened_headers(headers, trace_id);
    resp
}

pub(crate) fn rate_limited_response(retry_after_secs: u64, trace_id: &str) -> Response<Body> {
    let mut resp = problem_response(
        StatusCode::TOO_MANY_REQUESTS,
        "rate-limited",
        "Too Many Requests",
        "rate limit exceeded; retry later",
        trace_id,
    );
    if let Ok(val) = HeaderValue::from_str(&retry_after_secs.to_string()) {
        resp.headers_mut().insert(header::RETRY_AFTER, val);
    }
    resp
}

pub(crate) async fn security_headers_middleware(
    State(state): State<Arc<AuditHttpState>>,
    req: Request<Body>,
    next: Next,
) -> Response<Body> {
    let trace_id = state.next_trace_id();
    let mut resp = next.run(req).await;
    if resp.headers().get("x-trace-id").is_none() {
        attach_hardened_headers(resp.headers_mut(), &trace_id);
    }
    resp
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

pub(crate) fn authenticate_request(
    state: &AuditHttpState,
    headers: &HeaderMap,
    trace_id: &str,
) -> Result<PasetoClaims, Response<Body>> {
    let token = extract_bearer_token(headers).ok_or_else(|| {
        problem_response(
            StatusCode::UNAUTHORIZED,
            "missing-bearer-token",
            "Unauthorized",
            "missing or malformed Authorization Bearer token",
            trace_id,
        )
    })?;

    let current_auth_epoch = state.pool.header().auth_epoch;
    let paseto_seed =
        derive_server_ed25519_paseto_seed(&state.seed_512, &state.tenant_id, current_auth_epoch)
            .map_err(|_| {
                problem_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "key-derivation-error",
                    "Internal Server Error",
                    "unable to verify authentication token",
                    trace_id,
                )
            })?;
    let paseto_seed = Zeroizing::new(paseto_seed);
    let paseto_pubkey = SigningKey::from_bytes(&paseto_seed)
        .verifying_key()
        .to_bytes();
    let expected_kid = format!("paseto-e{current_auth_epoch}");

    let claims = verify_paseto_v4_public(
        &paseto_pubkey,
        token,
        PASETO_ISS,
        PASETO_AUD,
        &expected_kid,
        current_auth_epoch,
        state.clock.as_ref(),
    )
    .map_err(|_| {
        problem_response(
            StatusCode::UNAUTHORIZED,
            "invalid-token",
            "Unauthorized",
            "invalid or expired authentication token",
            trace_id,
        )
    })?;

    if claims.tenant_id != state.tenant_id {
        return Err(problem_response(
            StatusCode::FORBIDDEN,
            "tenant-mismatch",
            "Forbidden",
            "token tenant does not match server tenant",
            trace_id,
        ));
    }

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
    let d_id = DeviceId::new(claims.device_id.clone()).map_err(|_| {
        problem_response(
            StatusCode::UNAUTHORIZED,
            "invalid-claims",
            "Unauthorized",
            "invalid device identifier in token",
            trace_id,
        )
    })?;
    let s_id = SessionId::new(claims.session_id.clone()).map_err(|_| {
        problem_response(
            StatusCode::UNAUTHORIZED,
            "invalid-claims",
            "Unauthorized",
            "invalid session identifier in token",
            trace_id,
        )
    })?;

    state
        .revocation_cache
        .check_access(&t_id, &u_id, &d_id, &s_id, claims.auth_epoch)
        .map_err(|_| {
            problem_response(
                StatusCode::FORBIDDEN,
                "access-revoked",
                "Forbidden",
                "device, user, or session access has been revoked",
                trace_id,
            )
        })?;

    Ok(claims)
}

fn parse_epochs_query(query: Option<&str>) -> Result<(Option<i64>, usize), &'static str> {
    let mut cursor: Option<i64> = None;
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
                let c = v.parse::<i64>().map_err(|_| "cursor must be an integer")?;
                if c < 0 {
                    return Err("cursor must be >= 0");
                }
                cursor = Some(c);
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

pub(crate) fn load_latest_audit_seal(
    pool: &DualStoragePool,
    tenant_id: &str,
) -> Result<(i64, u32), nuka_adapters_sqlcipher::StorageError> {
    pool.read_vault_interactive(|conn| {
        let mut cursor: Option<i64> = None;
        let mut latest: Option<(i64, u32)> = None;
        loop {
            let page = list_audit_epoch_seals(conn, tenant_id, cursor, SEAL_SCAN_PAGE_SIZE)?;
            if let Some(last) = page.last() {
                latest = Some((last.epoch_id, last.audit_key_epoch));
                cursor = Some(last.epoch_id);
            }
            if page.len() < SEAL_SCAN_PAGE_SIZE {
                break;
            }
        }
        latest.ok_or_else(|| {
            nuka_adapters_sqlcipher::StorageError::Integrity(
                "no audit_epoch_seals found for tenant".to_owned(),
            )
        })
    })
}

pub(crate) fn extract_idempotency_key(headers: &HeaderMap) -> Result<String, &'static str> {
    let raw = headers
        .get("idempotency-key")
        .ok_or("missing Idempotency-Key header")?
        .to_str()
        .map_err(|_| "Idempotency-Key must be valid ASCII/UTF-8")?
        .trim();
    if raw.is_empty() || raw.len() > MAX_IDEMPOTENCY_KEY_LEN {
        return Err("Idempotency-Key length must be 1..=128");
    }
    if !raw.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("Idempotency-Key must contain printable ASCII characters only");
    }
    Ok(raw.to_owned())
}

pub(crate) fn extract_optional_idempotency_key(
    headers: &HeaderMap,
) -> Result<Option<String>, &'static str> {
    if headers.get("idempotency-key").is_none() {
        return Ok(None);
    }
    extract_idempotency_key(headers).map(Some)
}

pub(crate) fn parse_json_body<T: for<'de> Deserialize<'de>>(
    bytes: &[u8],
) -> Result<T, &'static str> {
    serde_json::from_slice(bytes).map_err(|_| "invalid JSON request body")
}

pub(crate) fn random_nonce_hex_16() -> Result<String, &'static str> {
    let mut buf = [0u8; 16];
    SystemRandom::new()
        .fill(&mut buf)
        .map_err(|_| "CSPRNG failure")?;
    Ok(hex::encode(buf))
}

pub(crate) fn random_nonce_hex_32() -> Result<String, &'static str> {
    let mut buf = [0u8; 32];
    SystemRandom::new()
        .fill(&mut buf)
        .map_err(|_| "CSPRNG failure")?;
    Ok(hex::encode(buf))
}

pub(crate) async fn handle_get_epochs(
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
    let (cursor, limit) = match parse_epochs_query(req.uri().query()) {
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

    let result = state.pool.read_vault_interactive(|conn| {
        let seals = list_audit_epoch_seals(conn, &state.tenant_id, cursor, limit)?;
        let checkpoint = sign_latest_audit_checkpoint(conn, &state.tenant_id, &state.seed_512)?;
        Ok((seals, checkpoint))
    });

    match result {
        Ok((seals, checkpoint)) => {
            let next_cursor = if seals.len() == limit {
                seals.last().map(|s| s.epoch_id)
            } else {
                None
            };
            let seal_dtos: Vec<AuditSealDto> = seals.into_iter().map(AuditSealDto::from).collect();
            json_response(
                StatusCode::OK,
                &json!({
                    "v": 1,
                    "seals": seal_dtos,
                    "next_cursor": next_cursor,
                    "audit_checkpoint": checkpoint,
                }),
                &trace_id,
            )
        }
        Err(_) => problem_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "audit-read-failed",
            "Internal Server Error",
            "failed to read audit epoch seals",
            &trace_id,
        ),
    }
}

pub(crate) async fn handle_post_dr_challenge(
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
    let parsed: DrChallengeRequest = match parse_json_body(&body_bytes) {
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

    if parsed.client_prev_known_epoch < 0 {
        return problem_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid-epoch",
            "Unprocessable Entity",
            "client_prev_known_epoch must be >= 0",
            &trace_id,
        );
    }

    let (restored_epoch_id, _audit_key_epoch) =
        match load_latest_audit_seal(&state.pool, &state.tenant_id) {
            Ok(pair) => pair,
            Err(_) => {
                return problem_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "audit-read-failed",
                    "Internal Server Error",
                    "failed to read latest audit epoch seal",
                    &trace_id,
                );
            }
        };

    if restored_epoch_id < 1
        || validate_dr_ack_epoch_window(
            restored_epoch_id as u64,
            parsed.client_prev_known_epoch as u64,
        )
        .is_err()
    {
        return problem_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "epoch-window-exceeded",
            "Unprocessable Entity",
            "client_prev_known_epoch exceeds restored_epoch_id + 16 window",
            &trace_id,
        );
    }

    let Some(new_epoch_id) = restored_epoch_id
        .max(parsed.client_prev_known_epoch)
        .checked_add(1)
    else {
        return problem_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "epoch-overflow",
            "Unprocessable Entity",
            "new_epoch_id overflow",
            &trace_id,
        );
    };

    let nonce = match random_nonce_hex_32() {
        Ok(n) => n,
        Err(_) => {
            return problem_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "rng-failure",
                "Internal Server Error",
                "failed to generate DR challenge nonce",
                &trace_id,
            );
        }
    };

    let now_ms = state.clock.now_unix_millis();
    let expires_at_ms = now_ms.saturating_add(DR_CHALLENGE_TTL_MS);
    let expires_at = format_rfc3339_from_millis(expires_at_ms).unwrap_or_default();

    let at_capacity = {
        let mut guard = state
            .dr_challenges
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, rec| now_ms <= rec.expires_at_ms);
        if guard.len() >= state.max_dr_challenges {
            true
        } else {
            guard.insert(
                nonce.clone(),
                DrChallengeRecord {
                    tenant_id: claims.tenant_id,
                    user_id: claims.sub,
                    device_id: claims.device_id,
                    restored_epoch_id,
                    client_prev_known_epoch: parsed.client_prev_known_epoch,
                    new_epoch_id,
                    expires_at_ms,
                },
            );
            false
        }
    };
    if at_capacity {
        return problem_response(
            StatusCode::TOO_MANY_REQUESTS,
            "dr-challenge-capacity-exceeded",
            "Too Many Requests",
            "DR challenge cache is at capacity; retry later",
            &trace_id,
        );
    }

    json_response(
        StatusCode::OK,
        &json!({
            "v": 1,
            "tenant_id": state.tenant_id,
            "restored_epoch_id": restored_epoch_id,
            "client_prev_known_epoch": parsed.client_prev_known_epoch,
            "new_epoch_id": new_epoch_id,
            "dr_challenge_nonce": nonce,
            "expires_at": expires_at,
        }),
        &trace_id,
    )
}

fn is_allowed_hardware_tier(tier: &str) -> bool {
    matches!(tier, "STRONGBOX" | "TEE" | "TPM2")
}

fn is_allowed_crl_status(status: &str) -> bool {
    #[cfg(feature = "sku-b2b-f40")]
    {
        status == "VERIFIED_OFFLINE_CRL"
    }
    #[cfg(not(feature = "sku-b2b-f40"))]
    {
        status != "REVOKED"
    }
}

pub(crate) async fn handle_post_dr_ack(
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

    let idempotency_key_str = match extract_idempotency_key(req.headers()) {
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

    let now_ms = state.clock.now_unix_millis();
    let idem_key = IdempotencyKey {
        tenant_id: claims.tenant_id.clone(),
        user_id: claims.sub.clone(),
        device_id: claims.device_id.clone(),
        method: "POST",
        route: "/api/v1/audit/dr-ack",
        key: idempotency_key_str,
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
    let parsed: DrAckRequest = match parse_json_body(&body_bytes) {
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
            "dr-ack payload version must be 1",
            &trace_id,
        );
    }
    if parsed.tenant_id != claims.tenant_id {
        return problem_response(
            StatusCode::FORBIDDEN,
            "tenant-mismatch",
            "Forbidden",
            "dr-ack tenant_id does not match authenticated tenant",
            &trace_id,
        );
    }
    if parsed.restored_epoch_id < 1 || parsed.client_prev_known_epoch < 0 {
        return problem_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid-epoch",
            "Unprocessable Entity",
            "epoch bounds invalid",
            &trace_id,
        );
    }
    if validate_dr_ack_epoch_window(
        parsed.restored_epoch_id as u64,
        parsed.client_prev_known_epoch as u64,
    )
    .is_err()
    {
        return problem_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "epoch-window-exceeded",
            "Unprocessable Entity",
            "client_prev_known_epoch exceeds restored_epoch_id + 16 window",
            &trace_id,
        );
    }
    let expected_new_epoch = parsed
        .restored_epoch_id
        .max(parsed.client_prev_known_epoch)
        .checked_add(1);
    if expected_new_epoch != Some(parsed.new_epoch_id) {
        return problem_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid-new-epoch",
            "Unprocessable Entity",
            "new_epoch_id must equal max(restored_epoch_id, client_prev_known_epoch) + 1",
            &trace_id,
        );
    }

    let now_s = i128::from(now_ms.div_euclid(1000));
    if (now_s - i128::from(parsed.client_timestamp)).abs() > MAX_CLIENT_TS_SKEW_SECS {
        return problem_response(
            StatusCode::UNAUTHORIZED,
            "timestamp-skew",
            "Unauthorized",
            "client_timestamp skew exceeds 300s",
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
                "device not authorized for dr-ack",
                &trace_id,
            );
        }
        Err(_) => {
            return problem_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "device-lookup-failed",
                "Internal Server Error",
                "failed to verify device authorization",
                &trace_id,
            );
        }
    };

    if !dev_record.user_active
        || dev_record.user_role != "OWNER"
        || dev_record.pairing_state != "ACTIVE"
        || !dev_record.host_spki_confirmed
        || !is_allowed_hardware_tier(&dev_record.hardware_attestation_tier)
        || !is_allowed_crl_status(&dev_record.crl_verification_status)
    {
        return problem_response(
            StatusCode::FORBIDDEN,
            "device-unauthorized",
            "Forbidden",
            "dr-ack requires active OWNER hardware-attested host-confirmed non-revoked device",
            &trace_id,
        );
    }
    let Some(spki_der) = dev_record.device_pubkey_spki.as_deref() else {
        return problem_response(
            StatusCode::FORBIDDEN,
            "missing-device-key",
            "Forbidden",
            "device missing registered public key",
            &trace_id,
        );
    };

    // Check Idempotency-Key cache ONLY AFTER request parsing and full device authorization.
    {
        let mut guard = state.idempotency.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, entry| now_ms < entry.expires_at_ms);
        if let Some(cached) = guard.get(&idem_key) {
            if bool::from(cached.request_sha256.ct_eq(&request_sha256)) {
                return json_response(StatusCode::OK, &cached.response_json, &trace_id);
            }
            return problem_response(
                StatusCode::CONFLICT,
                "idempotency-key-conflict",
                "Conflict",
                "idempotency key reused with different request payload",
                &trace_id,
            );
        }
        if guard.len() >= state.max_idempotency_entries {
            return problem_response(
                StatusCode::TOO_MANY_REQUESTS,
                "idempotency-cache-capacity-exceeded",
                "Too Many Requests",
                "idempotency cache is at capacity; retry later",
                &trace_id,
            );
        }
    }

    let sig_der = match STANDARD.decode(&parsed.client_signature_es256) {
        Ok(b) => b,
        Err(_) => {
            return problem_response(
                StatusCode::FORBIDDEN,
                "invalid-signature",
                "Forbidden",
                "invalid base64 ES256 signature encoding",
                &trace_id,
            );
        }
    };

    let sign_payload = json!({
        "v": 1,
        "tenant_id": parsed.tenant_id,
        "restored_epoch_id": parsed.restored_epoch_id,
        "client_prev_known_epoch": parsed.client_prev_known_epoch,
        "new_epoch_id": parsed.new_epoch_id,
        "dr_challenge_nonce": parsed.dr_challenge_nonce,
        "client_timestamp": parsed.client_timestamp,
    });
    if verify_domain_jcs_es256(spki_der, tags::DR_ACK, &sign_payload, &sig_der).is_err() {
        return problem_response(
            StatusCode::FORBIDDEN,
            "invalid-signature",
            "Forbidden",
            "ES256 DER low-S signature verification failed",
            &trace_id,
        );
    }

    // Consume DR challenge nonce ONLY AFTER auth, role, hardware, and signature checks pass.
    let challenge = {
        let mut guard = state
            .dr_challenges
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, rec| now_ms <= rec.expires_at_ms);
        guard.remove(&parsed.dr_challenge_nonce)
    };
    let Some(challenge) = challenge else {
        return problem_response(
            StatusCode::CONFLICT,
            "invalid-or-expired-nonce",
            "Conflict",
            "dr_challenge_nonce is missing, replayed, or expired",
            &trace_id,
        );
    };
    if challenge.tenant_id != claims.tenant_id
        || challenge.user_id != claims.sub
        || challenge.device_id != claims.device_id
        || challenge.restored_epoch_id != parsed.restored_epoch_id
        || challenge.client_prev_known_epoch != parsed.client_prev_known_epoch
        || challenge.new_epoch_id != parsed.new_epoch_id
    {
        return problem_response(
            StatusCode::CONFLICT,
            "nonce-binding-mismatch",
            "Conflict",
            "dr_challenge_nonce does not match request context",
            &trace_id,
        );
    }

    let (latest_epoch_id, audit_key_epoch) =
        match load_latest_audit_seal(&state.pool, &state.tenant_id) {
            Ok(pair) => pair,
            Err(_) => {
                return problem_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "audit-read-failed",
                    "Internal Server Error",
                    "failed to read latest audit epoch seal",
                    &trace_id,
                );
            }
        };
    if latest_epoch_id != parsed.restored_epoch_id {
        return problem_response(
            StatusCode::CONFLICT,
            "epoch-state-changed",
            "Conflict",
            "restored_epoch_id no longer matches latest audit seal",
            &trace_id,
        );
    }

    let audit_seed = match derive_server_ed25519_audit_seed(
        &state.seed_512,
        &state.tenant_id,
        audit_key_epoch,
    ) {
        Ok(s) => Zeroizing::new(s),
        Err(_) => {
            return problem_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "key-derivation-error",
                "Internal Server Error",
                "failed to derive audit signing key",
                &trace_id,
            );
        }
    };
    let sealed_at = match format_rfc3339_utc(state.clock.as_ref()) {
        Ok(ts) => ts,
        Err(_) => {
            return problem_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "clock-error",
                "Internal Server Error",
                "failed to format timestamp",
                &trace_id,
            );
        }
    };

    // Verify revocation and commit atomically under a single read lock to eliminate TOCTOU races
    // against concurrent device/user/session revocations.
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

    let tenant_for_seal = state.tenant_id.clone();
    let restored_ep = parsed.restored_epoch_id;
    let client_prev_ep = parsed.client_prev_known_epoch;
    let write_res = state.revocation_cache.with_checked_read_guard(
        &t_id,
        &u_id,
        &d_id,
        &s_id,
        claims.auth_epoch,
        || {
            let seal = state.pool.write_high_priority_sync(move |conn| {
                insert_dr_restore_seal(
                    conn,
                    &tenant_for_seal,
                    restored_ep,
                    client_prev_ep,
                    audit_key_epoch,
                    &sealed_at,
                    &audit_seed,
                )
            })?;
            let meta = json!({
                "restored_epoch_id": parsed.restored_epoch_id,
                "client_prev_known_epoch": parsed.client_prev_known_epoch,
                "new_epoch_id": seal.epoch_id,
                "device_id": claims.device_id,
            })
            .to_string();
            append_typed_audit_event(
                &state.pool,
                &state.tenant_id,
                "DR_RECOVERY_EPOCH_ACK",
                Some("L3"),
                &meta,
                &state.seed_512,
                state.clock.as_ref(),
            )?;
            let checkpoint = state.pool.read_vault_interactive(|conn| {
                sign_latest_audit_checkpoint(conn, &state.tenant_id, &state.seed_512)
            })?;
            Ok::<_, nuka_adapters_sqlcipher::StorageError>((seal, checkpoint))
        },
    );

    let (seal, checkpoint) = match write_res {
        Ok(Ok(pair)) => pair,
        Err(_) => {
            return problem_response(
                StatusCode::FORBIDDEN,
                "access-revoked",
                "Forbidden",
                "access was revoked before DR seal commit",
                &trace_id,
            );
        }
        Ok(Err(_)) => {
            return problem_response(
                StatusCode::CONFLICT,
                "dr-ack-commit-failed",
                "Conflict",
                "failed to commit DR_RESTORE audit seal",
                &trace_id,
            );
        }
    };

    let response_json = json!({
        "v": 1,
        "seal": AuditSealDto::from(seal),
        "audit_checkpoint": checkpoint,
    });
    {
        let mut guard = state.idempotency.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, entry| now_ms < entry.expires_at_ms);
        if guard.len() < state.max_idempotency_entries || guard.contains_key(&idem_key) {
            guard.insert(
                idem_key,
                IdempotencyEntry {
                    request_sha256,
                    response_json: response_json.clone(),
                    expires_at_ms: now_ms.saturating_add(IDEMPOTENCY_TTL_MS),
                },
            );
        }
    }

    json_response(StatusCode::OK, &response_json, &trace_id)
}

/// Builds the hardened Axum router for `/api/v1/audit/*`.
pub fn build_audit_router(state: Arc<AuditHttpState>) -> Router {
    Router::new()
        .route("/api/v1/audit/epochs", get(handle_get_epochs))
        .route("/api/v1/audit/dr-challenge", post(handle_post_dr_challenge))
        .route("/api/v1/audit/dr-ack", post(handle_post_dr_ack))
        .layer(DefaultBodyLimit::max(MAX_JSON_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_headers_middleware,
        ))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_limiter_isolates_max_keys_per_bucket() {
        let limiter = RateLimiter::new(2, 10, 10, 10);
        let now = 1_798_200_000_000;
        assert!(
            limiter
                .check_and_record("pair_ip", "t1", "ip1", 10, now)
                .is_ok()
        );
        assert!(
            limiter
                .check_and_record("pair_ip", "t1", "ip2", 10, now)
                .is_ok()
        );
        // pair_ip bucket is now full at max_keys=2.
        assert!(
            limiter
                .check_and_record("pair_ip", "t1", "ip3", 10, now)
                .is_err()
        );
        // Authenticated buckets must remain completely unaffected.
        assert!(
            limiter
                .check_and_record("api", "t1", "ses1", 10, now)
                .is_ok()
        );
        assert!(
            limiter
                .check_and_record("ws_ticket", "t1", "dev1", 10, now)
                .is_ok()
        );
        assert!(
            limiter
                .check_and_record("ws_turn", "t1", "ses1", 10, now)
                .is_ok()
        );
    }
}
