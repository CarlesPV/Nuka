#![deny(unsafe_code)]

//! Self-hosted UnifiedPush/ntfy adapter (opaque `wake_id`, zero-PII blind wakes,
//! `wg_internal_pinned` SSRF isolation, deterministic dedup and anti-wake-storm rate limiting).

use std::collections::{HashMap, VecDeque};
use std::future::poll_fn;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use nuka_domain::DomainError;
use nuka_infra_common::http_client::{
    SafeHttpClient, SafeHttpConfig, SafeHttpProfile, validate_url_and_resolved_ip,
};
use nuka_ports::{Clock, PushProvider};
use ring::rand::{SecureRandom, SystemRandom};
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use url::{Host, Url};

pub const ADAPTER_NAME: &str = "nuka-adapters-push";

const WAKE_PROTOCOL_VERSION: u8 = 1;
const WAKE_MSG_TYPE: &str = "wake";
const WAKE_NONCE_BYTES: usize = 16;
const MAX_WAKE_ID_LEN: usize = 64;
const MIN_WAKE_ID_LEN: usize = 4; // "wk_" + >= 1 char
const RATE_WINDOW_MILLIS: i64 = 60_000;
const MAX_DEDUP_ENTRIES: usize = 4_096;
const MAX_HTTP_RESPONSE_BYTES: usize = 16_384;
const MAX_PUSH_TIMEOUT: Duration = Duration::from_secs(5);

/// Supported blind wake event classes (`docs/03_Documento_de_Arquitectura.md` §6.3.B).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WakeEventClass {
    #[serde(rename = "l3")]
    L3,
    #[serde(rename = "l3_inquiry")]
    L3Inquiry,
    #[serde(rename = "dr_recovery")]
    DrRecovery,
}

impl WakeEventClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::L3 => "l3",
            Self::L3Inquiry => "l3_inquiry",
            Self::DrRecovery => "dr_recovery",
        }
    }
}

/// Zero-PII, zero-classification blind wake payload sent to self-hosted `ntfy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WakePayload {
    pub v: u8,
    #[serde(rename = "type")]
    pub msg_type: String,
    pub event_class: WakeEventClass,
    pub wake_id: String,
    pub ts: String,
    pub nonce: String,
}

/// Delivery receipt returned by [`NtfyPushAdapter::send_wake`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WakeReceipt {
    pub wake_id: String,
    pub delivered: bool,
    pub deduplicated: bool,
    pub http_status: Option<u16>,
}

/// Configuration for self-hosted `UnifiedPush`/`ntfy` wake delivery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NtfyPushConfig {
    pub allowed_origin: String,
    /// Strictly opt-in dev/test escape hatch allowing loopback (`127.0.0.0/8`, `::1`).
    pub allow_loopback_dev: bool,
    pub dedup_window_secs: u64,
    pub max_wakes_per_minute: usize,
}

/// Minimal HTTP POST transport abstraction (enables deterministic zero-network TDD).
pub trait NtfyHttpTransport: Send + Sync {
    fn post_json(&self, url: &str, body: &[u8]) -> Result<u16, DomainError>;
}

/// Real `SafeHttpClient`-backed transport enforcing `WgInternalPinned` (TLS 1.3 mTLS +
/// SPKI SHA-256 pinning + single-lookup DNS IP pinning + zero redirects + zero proxy).
pub struct SafeHttpNtfyTransport {
    client: Arc<SafeHttpClient>,
    allow_loopback_dev: bool,
}

impl SafeHttpNtfyTransport {
    /// Creates a production transport requiring `SafeHttpProfile::WgInternalPinned`.
    pub fn new(client: Arc<SafeHttpClient>) -> Result<Self, DomainError> {
        Self::new_with_options(client, false)
    }

    /// Creates a transport with explicit opt-in loopback allowance for dev/test only.
    pub fn new_with_options(
        client: Arc<SafeHttpClient>,
        allow_loopback_dev: bool,
    ) -> Result<Self, DomainError> {
        if client.config().profile != SafeHttpProfile::WgInternalPinned {
            return Err(DomainError::PolicyViolation(
                "SafeHttpNtfyTransport requires SafeHttpProfile::WgInternalPinned".to_owned(),
            ));
        }
        Ok(Self {
            client,
            allow_loopback_dev,
        })
    }

    async fn post_json_async(&self, raw_url: &str, body: &[u8]) -> Result<u16, DomainError> {
        validate_push_endpoint_url(raw_url, self.allow_loopback_dev)?;
        let url = Url::parse(raw_url)
            .map_err(|e| DomainError::PolicyViolation(format!("invalid push URL: {e}")))?;
        let port = url
            .port_or_known_default()
            .ok_or_else(|| DomainError::PolicyViolation("push URL missing port".to_owned()))?;
        let (host_str, addrs) = resolve_push_addrs(&url, port).await?;

        let cfg = self.client.config();
        for addr in &addrs {
            validate_resolved_ip_for_push(raw_url, addr.ip(), cfg, self.allow_loopback_dev)?;
        }

        let target_addr = addrs[0];
        let timeout = cfg.timeout.min(MAX_PUSH_TIMEOUT);
        let connect_timeout = cfg.connect_timeout.min(MAX_PUSH_TIMEOUT);
        let path = url.path();
        if path.chars().any(char::is_control) {
            return Err(DomainError::PolicyViolation(
                "push URL path contains forbidden control characters".to_owned(),
            ));
        }

        let host_header = format_host_header(&url, port);
        let mut req = String::with_capacity(256 + body.len());
        req.push_str("POST ");
        req.push_str(path);
        req.push_str(" HTTP/1.1\r\nHost: ");
        req.push_str(&host_header);
        req.push_str("\r\nContent-Type: application/json\r\nContent-Length: ");
        req.push_str(&body.len().to_string());
        req.push_str("\r\nConnection: close\r\nUser-Agent: nuka-push/1\r\n\r\n");

        let mut req_bytes = req.into_bytes();
        req_bytes.extend_from_slice(body);

        let tcp = tokio::time::timeout(connect_timeout, TcpStream::connect(target_addr))
            .await
            .map_err(|_| DomainError::PortFailure("ntfy TCP connect timeout".to_owned()))?
            .map_err(|e| DomainError::PortFailure(format!("ntfy TCP connect failed: {e}")))?;

        let resp_bytes = if url.scheme() == "https" {
            let server_name = ServerName::try_from(host_str).map_err(|e| {
                DomainError::PolicyViolation(format!("invalid TLS server name: {e}"))
            })?;
            let connector = self.client.tls_connector();
            let mut tls_stream =
                tokio::time::timeout(connect_timeout, connector.connect(server_name, tcp))
                    .await
                    .map_err(|_| DomainError::PortFailure("ntfy TLS handshake timeout".to_owned()))?
                    .map_err(|e| {
                        DomainError::PortFailure(format!("ntfy TLS handshake failed: {e}"))
                    })?;
            tokio::time::timeout(timeout, async {
                write_all_async(&mut tls_stream, &req_bytes).await?;
                read_bounded_async(&mut tls_stream, MAX_HTTP_RESPONSE_BYTES).await
            })
            .await
            .map_err(|_| DomainError::PortFailure("ntfy HTTPS request timeout".to_owned()))??
        } else {
            if !self.allow_loopback_dev || !is_strict_loopback(target_addr.ip()) {
                return Err(DomainError::PolicyViolation(
                    "plain HTTP push is forbidden outside allow_loopback_dev".to_owned(),
                ));
            }
            let mut plain = tcp;
            tokio::time::timeout(timeout, async {
                write_all_async(&mut plain, &req_bytes).await?;
                read_bounded_async(&mut plain, MAX_HTTP_RESPONSE_BYTES).await
            })
            .await
            .map_err(|_| DomainError::PortFailure("ntfy HTTP request timeout".to_owned()))??
        };

        parse_http_status_line(&resp_bytes)
    }
}

impl NtfyHttpTransport for SafeHttpNtfyTransport {
    fn post_json(&self, url: &str, body: &[u8]) -> Result<u16, DomainError> {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            match handle.runtime_flavor() {
                tokio::runtime::RuntimeFlavor::MultiThread => {
                    tokio::task::block_in_place(|| handle.block_on(self.post_json_async(url, body)))
                }
                _ => {
                    let client = Arc::clone(&self.client);
                    let allow_loopback_dev = self.allow_loopback_dev;
                    let url_owned = url.to_owned();
                    let body_owned = body.to_vec();
                    let join = std::thread::spawn(move || {
                        let helper = SafeHttpNtfyTransport {
                            client,
                            allow_loopback_dev,
                        };
                        let rt = build_local_runtime()?;
                        rt.block_on(helper.post_json_async(&url_owned, &body_owned))
                    });
                    join.join().map_err(|_| {
                        DomainError::PortFailure("ntfy worker thread panicked".to_owned())
                    })?
                }
            }
        } else {
            let rt = build_local_runtime()?;
            rt.block_on(self.post_json_async(url, body))
        }
    }
}

fn build_local_runtime() -> Result<tokio::runtime::Runtime, DomainError> {
    tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|e| DomainError::PortFailure(format!("failed to create tokio runtime: {e}")))
}

async fn resolve_push_addrs(
    url: &Url,
    port: u16,
) -> Result<(String, Vec<SocketAddr>), DomainError> {
    match url.host() {
        Some(Host::Ipv4(v4)) => Ok((v4.to_string(), vec![SocketAddr::new(IpAddr::V4(v4), port)])),
        Some(Host::Ipv6(v6)) => Ok((v6.to_string(), vec![SocketAddr::new(IpAddr::V6(v6), port)])),
        Some(Host::Domain(domain)) => {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((domain, port))
                .await
                .map_err(|e| DomainError::PortFailure(format!("ntfy DNS lookup failed: {e}")))?
                .collect();
            if addrs.is_empty() {
                return Err(DomainError::PortFailure(
                    "ntfy DNS lookup returned zero addresses".to_owned(),
                ));
            }
            Ok((domain.to_owned(), addrs))
        }
        None => Err(DomainError::PolicyViolation(
            "push URL missing host".to_owned(),
        )),
    }
}

fn format_host_header(url: &Url, port: u16) -> String {
    let host = match url.host() {
        Some(Host::Ipv6(v6)) => format!("[{v6}]"),
        Some(Host::Ipv4(v4)) => v4.to_string(),
        Some(Host::Domain(d)) => d.to_owned(),
        None => String::new(),
    };
    let default_port = if url.scheme() == "https" { 443 } else { 80 };
    if port == default_port {
        host
    } else {
        format!("{host}:{port}")
    }
}

async fn write_all_async<S>(stream: &mut S, buf: &[u8]) -> Result<(), DomainError>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    let mut written = 0usize;
    while written < buf.len() {
        let n = poll_fn(|cx| Pin::new(&mut *stream).poll_write(cx, &buf[written..]))
            .await
            .map_err(|e| DomainError::PortFailure(format!("ntfy write failed: {e}")))?;
        if n == 0 {
            return Err(DomainError::PortFailure(
                "ntfy connection closed during write".to_owned(),
            ));
        }
        written += n;
    }
    poll_fn(|cx| Pin::new(&mut *stream).poll_flush(cx))
        .await
        .map_err(|e| DomainError::PortFailure(format!("ntfy flush failed: {e}")))?;
    Ok(())
}

async fn read_bounded_async<S>(stream: &mut S, max_bytes: usize) -> Result<Vec<u8>, DomainError>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut out = Vec::new();
    let mut scratch = [0u8; 1024];
    loop {
        if out.len() >= max_bytes {
            break;
        }
        let remain = max_bytes - out.len();
        let to_read = scratch.len().min(remain);
        let n = poll_fn(|cx| {
            let mut read_buf = tokio::io::ReadBuf::new(&mut scratch[..to_read]);
            match Pin::new(&mut *stream).poll_read(cx, &mut read_buf) {
                Poll::Ready(Ok(())) => Poll::Ready(Ok(read_buf.filled().len())),
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Pending => Poll::Pending,
            }
        })
        .await
        .map_err(|e| DomainError::PortFailure(format!("ntfy read failed: {e}")))?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&scratch[..n]);
        if out.windows(4).any(|w| w == b"\r\n\r\n") {
            // Stop once response headers (including status line) are received.
            break;
        }
    }
    Ok(out)
}

fn parse_http_status_line(resp: &[u8]) -> Result<u16, DomainError> {
    let line_end = resp
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(resp.len());
    let line = std::str::from_utf8(&resp[..line_end])
        .map_err(|_| DomainError::PortFailure("ntfy returned non-UTF-8 status line".to_owned()))?;
    let mut parts = line.split_whitespace();
    let version = parts
        .next()
        .ok_or_else(|| DomainError::PortFailure("ntfy returned empty status line".to_owned()))?;
    if !version.starts_with("HTTP/1.") {
        return Err(DomainError::PortFailure(format!(
            "unexpected HTTP version from ntfy: {version}"
        )));
    }
    let code_str = parts
        .next()
        .ok_or_else(|| DomainError::PortFailure("ntfy status line missing code".to_owned()))?;
    let code: u16 = code_str
        .parse()
        .map_err(|_| DomainError::PortFailure(format!("invalid ntfy status code: {code_str}")))?;
    Ok(code)
}

struct RateLimiterState {
    dedup: HashMap<(String, String), i64>,
    sent_timestamps_ms: VecDeque<i64>,
}

impl RateLimiterState {
    fn new() -> Self {
        Self {
            dedup: HashMap::new(),
            sent_timestamps_ms: VecDeque::new(),
        }
    }

    fn prune(&mut self, now_ms: i64, dedup_window_ms: i64) {
        self.dedup
            .retain(|_, ts_ms| now_ms.saturating_sub(*ts_ms) < dedup_window_ms);
        while let Some(&front) = self.sent_timestamps_ms.front() {
            if now_ms.saturating_sub(front) >= RATE_WINDOW_MILLIS {
                self.sent_timestamps_ms.pop_front();
            } else {
                break;
            }
        }
    }

    fn enforce_dedup_capacity(&mut self) {
        if self.dedup.len() < MAX_DEDUP_ENTRIES {
            return;
        }
        if let Some(oldest_key) = self
            .dedup
            .iter()
            .min_by_key(|(_, ts)| **ts)
            .map(|(k, _)| k.clone())
        {
            self.dedup.remove(&oldest_key);
        }
    }
}

/// Self-hosted `UnifiedPush`/`ntfy` push adapter implementing [`PushProvider`].
pub struct NtfyPushAdapter {
    config: NtfyPushConfig,
    clock: Arc<dyn Clock>,
    transport: Arc<dyn NtfyHttpTransport>,
    rng: SystemRandom,
    state: Mutex<RateLimiterState>,
}

impl NtfyPushAdapter {
    pub fn with_transport(
        config: NtfyPushConfig,
        clock: Arc<dyn Clock>,
        transport: Arc<dyn NtfyHttpTransport>,
    ) -> Self {
        Self {
            config,
            clock,
            transport,
            rng: SystemRandom::new(),
            state: Mutex::new(RateLimiterState::new()),
        }
    }

    /// Builds a canonical zero-PII blind wake payload with CSPRNG 16-byte nonce and
    /// deterministic RFC 3339 UTC timestamp derived strictly from `self.clock`.
    pub fn build_wake_payload(
        &self,
        wake_id: &str,
        event_class: WakeEventClass,
    ) -> Result<WakePayload, DomainError> {
        validate_opaque_wake_id(wake_id)?;
        let now_ms = self.clock.now_unix_millis();
        let ts = format_rfc3339_utc_secs(now_ms.div_euclid(1000));
        let mut nonce_bytes = [0u8; WAKE_NONCE_BYTES];
        self.rng.fill(&mut nonce_bytes).map_err(|_| {
            DomainError::PortFailure("CSPRNG failure generating wake nonce".to_owned())
        })?;
        let nonce = BASE64_STANDARD.encode(nonce_bytes);
        Ok(WakePayload {
            v: WAKE_PROTOCOL_VERSION,
            msg_type: WAKE_MSG_TYPE.to_owned(),
            event_class,
            wake_id: wake_id.to_owned(),
            ts,
            nonce,
        })
    }

    /// Validates origin/target/wake_id, enforces dedup and anti-wake-storm rate limits,
    /// and delivers a blind zero-PII wake payload over the configured transport.
    pub fn send_wake(
        &self,
        target: &str,
        wake_id: &str,
        event_class: WakeEventClass,
    ) -> Result<WakeReceipt, DomainError> {
        validate_push_target(target, &self.config)?;
        validate_opaque_wake_id(wake_id)?;

        let now_ms = self.clock.now_unix_millis();
        let dedup_window_ms =
            i64::try_from(self.config.dedup_window_secs.saturating_mul(1000)).unwrap_or(i64::MAX);
        let dedup_key = (target.to_owned(), wake_id.to_owned());

        // Reserve dedup + rate-limit slot before releasing mutex so no lock is held across I/O.
        {
            let mut guard = self.state.lock().map_err(|_| {
                DomainError::PortFailure("push rate-limiter lock poisoned".to_owned())
            })?;
            guard.prune(now_ms, dedup_window_ms);

            if guard.dedup.contains_key(&dedup_key) {
                return Ok(WakeReceipt {
                    wake_id: wake_id.to_owned(),
                    delivered: false,
                    deduplicated: true,
                    http_status: None,
                });
            }

            if guard.sent_timestamps_ms.len() >= self.config.max_wakes_per_minute {
                return Err(DomainError::PolicyViolation(
                    "anti-wake-storm rate limit exceeded".to_owned(),
                ));
            }

            guard.enforce_dedup_capacity();
            guard.dedup.insert(dedup_key.clone(), now_ms);
            guard.sent_timestamps_ms.push_back(now_ms);
        }

        let payload = match self.build_wake_payload(wake_id, event_class) {
            Ok(p) => p,
            Err(e) => {
                self.rollback_full_reservation(&dedup_key, now_ms);
                return Err(e);
            }
        };

        let body = match serde_json::to_vec(&payload) {
            Ok(b) => b,
            Err(e) => {
                self.rollback_full_reservation(&dedup_key, now_ms);
                return Err(DomainError::PortFailure(format!(
                    "failed to serialize blind wake payload: {e}"
                )));
            }
        };

        match self.transport.post_json(target, &body) {
            Ok(status) if (200..300).contains(&status) => Ok(WakeReceipt {
                wake_id: wake_id.to_owned(),
                delivered: true,
                deduplicated: false,
                http_status: Some(status),
            }),
            Ok(status) => {
                // Failed remote deliveries still consume the anti-wake-storm rate limit budget.
                self.rollback_dedup_only(&dedup_key);
                Err(DomainError::PortFailure(format!(
                    "ntfy wake rejected with HTTP {status}"
                )))
            }
            Err(e) => {
                // Failed remote deliveries still consume the anti-wake-storm rate limit budget.
                self.rollback_dedup_only(&dedup_key);
                Err(e)
            }
        }
    }

    fn rollback_full_reservation(&self, dedup_key: &(String, String), reserved_ts_ms: i64) {
        if let Ok(mut guard) = self.state.lock() {
            guard.dedup.remove(dedup_key);
            if let Some(pos) = guard
                .sent_timestamps_ms
                .iter()
                .rposition(|&ts| ts == reserved_ts_ms)
            {
                guard.sent_timestamps_ms.remove(pos);
            }
        }
    }

    fn rollback_dedup_only(&self, dedup_key: &(String, String)) {
        if let Ok(mut guard) = self.state.lock() {
            guard.dedup.remove(dedup_key);
        }
    }
}

impl PushProvider for NtfyPushAdapter {
    fn send_opaque_wake(&self, target: &str, wake_id: &str) -> Result<(), DomainError> {
        let _ = self.send_wake(target, wake_id, WakeEventClass::L3)?;
        Ok(())
    }
}

/// Rejects any non-opaque `wake_id` (forbids `act_vlt_`, `act_eph_`, emails, control chars, etc.).
pub fn validate_opaque_wake_id(wake_id: &str) -> Result<(), DomainError> {
    if wake_id.is_empty() || wake_id.len() < MIN_WAKE_ID_LEN || wake_id.len() > MAX_WAKE_ID_LEN {
        return Err(DomainError::PolicyViolation(
            "wake_id must be 4..=64 ASCII characters".to_owned(),
        ));
    }
    if wake_id.starts_with("act_vlt_") || wake_id.starts_with("act_eph_") {
        return Err(DomainError::PolicyViolation(
            "wake_id must be opaque and must not leak act_vlt_/act_eph_ prefixes".to_owned(),
        ));
    }
    let Some(suffix) = wake_id.strip_prefix("wk_") else {
        return Err(DomainError::PolicyViolation(
            "wake_id must start with opaque prefix `wk_`".to_owned(),
        ));
    };
    if suffix.is_empty()
        || !suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(DomainError::PolicyViolation(
            "wake_id suffix must contain only ASCII alphanumeric, `_`, or `-`".to_owned(),
        ));
    }
    Ok(())
}

fn is_forbidden_public_ntfy_host(host: &str) -> bool {
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    lower == "ntfy.sh" || lower.ends_with(".ntfy.sh")
}

fn is_ipv4_mapped_v6(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some())
}

fn is_strict_loopback(ip: IpAddr) -> bool {
    !is_ipv4_mapped_v6(ip) && ip.is_loopback()
}

fn validate_resolved_ip_for_push(
    raw_url: &str,
    ip: IpAddr,
    wg_cfg: &SafeHttpConfig,
    allow_loopback_dev: bool,
) -> Result<(), DomainError> {
    if is_ipv4_mapped_v6(ip) {
        return Err(DomainError::PolicyViolation(
            "IPv4-mapped IPv6 addresses are strictly forbidden".to_owned(),
        ));
    }
    if allow_loopback_dev && is_strict_loopback(ip) {
        let parsed = Url::parse(raw_url)
            .map_err(|e| DomainError::PolicyViolation(format!("invalid push URL: {e}")))?;
        if parsed.scheme() != "http" && parsed.scheme() != "https" {
            return Err(DomainError::PolicyViolation(
                "push scheme must be http or https in loopback dev mode".to_owned(),
            ));
        }
        return Ok(());
    }
    validate_url_and_resolved_ip(raw_url, ip, wg_cfg)
        .map_err(|e| DomainError::PolicyViolation(format!("push SSRF check failed: {e}")))
}

fn same_origin(a: &Url, b: &Url) -> bool {
    a.scheme().eq_ignore_ascii_case(b.scheme())
        && a.host_str()
            .zip(b.host_str())
            .is_some_and(|(ha, hb)| ha.eq_ignore_ascii_case(hb))
        && a.port_or_known_default() == b.port_or_known_default()
}

fn reject_raw_push_url_smuggling(label: &str, raw: &str) -> Result<(), DomainError> {
    if raw.chars().any(char::is_control) {
        return Err(DomainError::PolicyViolation(format!(
            "push {label} contains forbidden control characters"
        )));
    }
    let lower = raw.to_ascii_lowercase();
    if lower.contains("..") || lower.contains("%2e") {
        return Err(DomainError::PolicyViolation(format!(
            "push {label} contains forbidden path traversal sequence"
        )));
    }
    Ok(())
}

/// Validates a device UnifiedPush/`ntfy` endpoint URL against SSRF and public-broker rules:
/// forbids `ntfy.sh` / `*.ntfy.sh`, userinfo, query/fragment, CRLF/path traversal, HTTP
/// (outside opt-in loopback dev), and non-CGNAT IP literals outside `100.64.0.0/10`.
pub fn validate_push_endpoint_url(
    endpoint_url: &str,
    allow_loopback_dev: bool,
) -> Result<(), DomainError> {
    reject_raw_push_url_smuggling("target", endpoint_url)?;
    let target_url = Url::parse(endpoint_url)
        .map_err(|e| DomainError::PolicyViolation(format!("invalid push target URL: {e}")))?;
    validate_single_push_url(&target_url, "target", allow_loopback_dev)
}

fn validate_single_push_url(
    u: &Url,
    label: &str,
    allow_loopback_dev: bool,
) -> Result<(), DomainError> {
    if !u.username().is_empty() || u.password().is_some() {
        return Err(DomainError::PolicyViolation(format!(
            "push {label} must not contain userinfo"
        )));
    }
    if u.query().is_some() || u.fragment().is_some() {
        return Err(DomainError::PolicyViolation(format!(
            "push {label} must not contain query or fragment"
        )));
    }
    let host_str = u
        .host_str()
        .ok_or_else(|| DomainError::PolicyViolation(format!("push {label} is missing host")))?;
    if is_forbidden_public_ntfy_host(host_str) {
        return Err(DomainError::PolicyViolation(
            "public ntfy.sh origins are strictly forbidden".to_owned(),
        ));
    }

    if label == "target" {
        let path = u.path();
        if path.is_empty()
            || path == "/"
            || path.contains("..")
            || path.to_ascii_lowercase().contains("%2e")
            || path.chars().any(char::is_control)
        {
            return Err(DomainError::PolicyViolation(
                "push target must specify a valid topic path".to_owned(),
            ));
        }

        let raw = u.as_str();
        let wg_cfg = SafeHttpConfig::for_profile(SafeHttpProfile::WgInternalPinned);
        match u.host() {
            Some(Host::Ipv4(v4)) => {
                let ip = IpAddr::V4(v4);
                if allow_loopback_dev && is_strict_loopback(ip) {
                    if u.scheme() != "http" && u.scheme() != "https" {
                        return Err(DomainError::PolicyViolation(
                            "push scheme must be http or https in loopback dev mode".to_owned(),
                        ));
                    }
                } else {
                    validate_url_and_resolved_ip(raw, ip, &wg_cfg).map_err(|e| {
                        DomainError::PolicyViolation(format!("push origin policy violation: {e}"))
                    })?;
                }
            }
            Some(Host::Ipv6(v6)) => {
                let ip = IpAddr::V6(v6);
                if is_ipv4_mapped_v6(ip) {
                    return Err(DomainError::PolicyViolation(
                        "IPv4-mapped IPv6 push origins are strictly forbidden".to_owned(),
                    ));
                }
                if allow_loopback_dev && is_strict_loopback(ip) {
                    if u.scheme() != "http" && u.scheme() != "https" {
                        return Err(DomainError::PolicyViolation(
                            "push scheme must be http or https in loopback dev mode".to_owned(),
                        ));
                    }
                } else {
                    validate_url_and_resolved_ip(raw, ip, &wg_cfg).map_err(|e| {
                        DomainError::PolicyViolation(format!("push origin policy violation: {e}"))
                    })?;
                }
            }
            Some(Host::Domain(_)) => {
                if u.scheme() != "https" {
                    return Err(DomainError::PolicyViolation(
                        "non-loopback push origins must use HTTPS".to_owned(),
                    ));
                }
            }
            None => {
                return Err(DomainError::PolicyViolation(
                    "push target missing host".to_owned(),
                ));
            }
        }
    }
    Ok(())
}

fn validate_push_target(target: &str, cfg: &NtfyPushConfig) -> Result<(), DomainError> {
    reject_raw_push_url_smuggling("allowed_origin", &cfg.allowed_origin)?;
    reject_raw_push_url_smuggling("target", target)?;
    let allowed = Url::parse(&cfg.allowed_origin)
        .map_err(|e| DomainError::PolicyViolation(format!("invalid allowed_origin: {e}")))?;
    let target_url = Url::parse(target)
        .map_err(|e| DomainError::PolicyViolation(format!("invalid push target URL: {e}")))?;

    validate_single_push_url(&allowed, "allowed_origin", cfg.allow_loopback_dev)?;
    validate_single_push_url(&target_url, "target", cfg.allow_loopback_dev)?;

    if !same_origin(&allowed, &target_url) {
        return Err(DomainError::PolicyViolation(
            "push target origin does not match configured allowlist".to_owned(),
        ));
    }

    Ok(())
}

/// Converts Unix epoch seconds to RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`) using pure integer math
/// (Howard Hinnant `civil_from_days`, zero wall-clock calls, zero `chrono`).
fn format_rfc3339_utc_secs(unix_secs: i64) -> String {
    let days = unix_secs.div_euclid(86_400);
    let secs_of_day = unix_secs.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097); // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let day = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let month = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = if month <= 2 { y + 1 } else { y };

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_formatter_matches_known_epochs() {
        assert_eq!(format_rfc3339_utc_secs(0), "1970-01-01T00:00:00Z");
        assert_eq!(
            format_rfc3339_utc_secs(1_798_200_000),
            "2026-12-25T12:00:00Z"
        );
        assert_eq!(
            format_rfc3339_utc_secs(1_709_251_199),
            "2024-02-29T23:59:59Z"
        );
    }

    #[test]
    fn loopback_dev_allows_only_loopback_when_opted_in() {
        let cfg = NtfyPushConfig {
            allowed_origin: "http://127.0.0.1:8449".to_owned(),
            allow_loopback_dev: true,
            dedup_window_secs: 60,
            max_wakes_per_minute: 5,
        };
        assert!(validate_push_target("http://127.0.0.1:8449/nuka_dev_1", &cfg).is_ok());
        assert!(validate_push_target("https://ntfy.sh/nuka_dev_1", &cfg).is_err());
        assert!(validate_push_target("http://192.168.1.50:8449/nuka_dev_1", &cfg).is_err());
    }

    #[test]
    fn rollback_on_transport_error_allows_retry() {
        struct FailOnce {
            calls: Mutex<usize>,
        }
        impl NtfyHttpTransport for FailOnce {
            fn post_json(&self, _url: &str, _body: &[u8]) -> Result<u16, DomainError> {
                let mut g = self
                    .calls
                    .lock()
                    .map_err(|_| DomainError::PortFailure("lock".to_owned()))?;
                *g += 1;
                if *g == 1 {
                    Err(DomainError::PortFailure("transient failure".to_owned()))
                } else {
                    Ok(200)
                }
            }
        }
        let clock = Arc::new(nuka_ports::FakeClock::new(1_798_200_000_000));
        let transport = Arc::new(FailOnce {
            calls: Mutex::new(0),
        });
        let adapter = NtfyPushAdapter::with_transport(
            NtfyPushConfig {
                allowed_origin: "https://100.64.0.10:8449".to_owned(),
                allow_loopback_dev: false,
                dedup_window_secs: 60,
                max_wakes_per_minute: 2,
            },
            clock,
            transport,
        );
        assert!(
            adapter
                .send_wake(
                    "https://100.64.0.10:8449/topic",
                    "wk_retry1",
                    WakeEventClass::L3
                )
                .is_err()
        );
        let ok = adapter
            .send_wake(
                "https://100.64.0.10:8449/topic",
                "wk_retry1",
                WakeEventClass::L3,
            )
            .ok();
        assert_eq!(ok.map(|r| r.delivered), Some(true));
    }

    #[test]
    fn failed_deliveries_still_consume_rate_limit_budget() {
        struct AlwaysFail;
        impl NtfyHttpTransport for AlwaysFail {
            fn post_json(&self, _url: &str, _body: &[u8]) -> Result<u16, DomainError> {
                Ok(503)
            }
        }
        let clock = Arc::new(nuka_ports::FakeClock::new(1_798_200_000_000));
        let adapter = NtfyPushAdapter::with_transport(
            NtfyPushConfig {
                allowed_origin: "https://100.64.0.10:8449".to_owned(),
                allow_loopback_dev: false,
                dedup_window_secs: 60,
                max_wakes_per_minute: 1,
            },
            clock,
            Arc::new(AlwaysFail),
        );
        assert!(matches!(
            adapter.send_wake(
                "https://100.64.0.10:8449/topic",
                "wk_fail1",
                WakeEventClass::L3
            ),
            Err(DomainError::PortFailure(_))
        ));
        assert!(matches!(
            adapter.send_wake(
                "https://100.64.0.10:8449/topic",
                "wk_fail1",
                WakeEventClass::L3
            ),
            Err(DomainError::PolicyViolation(_))
        ));
    }

    #[test]
    fn rejects_ipv4_mapped_ipv6_and_percent_encoded_traversal() {
        let cfg = NtfyPushConfig {
            allowed_origin: "https://[::ffff:100.64.0.10]:8449".to_owned(),
            allow_loopback_dev: true,
            dedup_window_secs: 60,
            max_wakes_per_minute: 5,
        };
        assert!(validate_push_target("https://[::ffff:100.64.0.10]:8449/topic", &cfg).is_err());

        let loop_cfg = NtfyPushConfig {
            allowed_origin: "http://[::ffff:127.0.0.1]:8449".to_owned(),
            allow_loopback_dev: true,
            dedup_window_secs: 60,
            max_wakes_per_minute: 5,
        };
        assert!(validate_push_target("http://[::ffff:127.0.0.1]:8449/topic", &loop_cfg).is_err());

        let wg_cfg = NtfyPushConfig {
            allowed_origin: "https://100.64.0.10:8449".to_owned(),
            allow_loopback_dev: false,
            dedup_window_secs: 60,
            max_wakes_per_minute: 5,
        };
        assert!(validate_push_target("https://100.64.0.10:8449/%2e%2e/admin", &wg_cfg).is_err());
        assert!(validate_push_target("https://100.64.0.10:8449/%2E./admin", &wg_cfg).is_err());
    }
}
