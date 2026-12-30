//! Gate 1 (TDD Red) Suite for `nuka-adapters-push` (F1B Step 2A).
//!
//! Covers:
//! - Strict WG/allowlist origin validation (rejects `ntfy.sh`, non-CGNAT IPs, userinfo/query/fragment).
//! - Opaque `wake_id` validation (zero `act_vlt_`, `act_eph_`, email, empty, or oversized IDs).
//! - Zero-PII blind wake JSON payload (`v`, `type`, `event_class`, `wake_id`, `ts`, `nonce`).
//! - Deterministic deduplication and anti-wake-storm rate limiting via `FakeClock`.
//! - `nuka_ports::PushProvider::send_opaque_wake` integration.
//!
//! Deterministic invariants:
//! - Uses `nuka_ports::FakeClock` exclusively (zero wall-clock calls).
//! - Zero real network calls (mock `NtfyHttpTransport` only).
//! - Zero external dev-dependencies required beyond workspace crate deps.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use nuka_adapters_push::{
    ADAPTER_NAME, NtfyHttpTransport, NtfyPushAdapter, NtfyPushConfig, SafeHttpNtfyTransport,
    WakeEventClass, WakePayload, WakeReceipt, validate_opaque_wake_id, validate_push_endpoint_url,
};
use nuka_domain::DomainError;
use nuka_infra_common::http_client::{
    SafeHttpClient, SafeHttpConfig, SafeHttpProfile, WgInternalTlsConfig,
};
use nuka_ports::{FakeClock, PushProvider};
use ring::digest::{SHA256, digest};
use ring::signature::{Ed25519KeyPair, KeyPair};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

// 2026-12-25T12:00:00.000Z
const BASE_UNIX_MILLIS: i64 = 1_798_200_000_000;
const BASE_RFC3339_Z: &str = "2026-12-25T12:00:00Z";
const WG_ORIGIN: &str = "https://100.64.0.10:8449";
const WG_TARGET: &str = "https://100.64.0.10:8449/nuka_dev_1";
const OPAQUE_WAKE_ID: &str = "wk_01JFX9K2M4Z8Q";

type RecordedRequests = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

#[derive(Clone, Default)]
struct RecordingTransport {
    requests: RecordedRequests,
    status_code: u16,
}

impl RecordingTransport {
    fn ok() -> Self {
        Self {
            requests: Arc::new(Mutex::new(Vec::new())),
            status_code: 200,
        }
    }

    fn call_count(&self) -> usize {
        self.requests.lock().map(|g| g.len()).unwrap_or(0)
    }

    fn last_request(&self) -> Option<(String, String)> {
        self.requests.lock().ok().and_then(|g| {
            g.last()
                .map(|(url, body)| (url.clone(), String::from_utf8_lossy(body).into_owned()))
        })
    }
}

impl NtfyHttpTransport for RecordingTransport {
    fn post_json(&self, url: &str, body: &[u8]) -> Result<u16, DomainError> {
        let mut guard = self.requests.lock().map_err(|_| {
            DomainError::PortFailure("recording transport lock poisoned".to_owned())
        })?;
        guard.push((url.to_owned(), body.to_vec()));
        Ok(self.status_code)
    }
}

fn default_config() -> NtfyPushConfig {
    NtfyPushConfig {
        allowed_origin: WG_ORIGIN.to_owned(),
        allow_loopback_dev: false,
        dedup_window_secs: 60,
        max_wakes_per_minute: 5,
    }
}

/// Extracts a string value for `"key":"value"` from a flat JSON object body.
fn extract_json_str<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\":\"");
    let start = json.find(&needle)? + needle.len();
    let rest = &json[start..];
    let end = rest.find('"')?;
    Some(&rest[..end])
}

/// Minimal standard base64 decoder length helper to verify 16-byte nonce without extra crates.
fn decoded_base64_len(input: &str) -> Option<usize> {
    if input.is_empty() || !input.len().is_multiple_of(4) {
        return None;
    }
    let bytes = input.as_bytes();
    let mut padding = 0usize;
    if bytes.ends_with(b"==") {
        padding = 2;
    } else if bytes.ends_with(b"=") {
        padding = 1;
    }
    let valid = bytes.iter().enumerate().all(|(idx, &b)| {
        if idx >= bytes.len() - padding {
            b == b'='
        } else {
            b.is_ascii_alphanumeric() || b == b'+' || b == b'/'
        }
    });
    if !valid {
        return None;
    }
    Some((bytes.len() / 4) * 3 - padding)
}

#[test]
fn rejects_public_ntfy_sh_and_non_allowlisted_origins() {
    let clock = Arc::new(FakeClock::new(BASE_UNIX_MILLIS));
    let transport = RecordingTransport::ok();
    let adapter = NtfyPushAdapter::with_transport(
        default_config(),
        clock.clone(),
        Arc::new(transport.clone()),
    );

    let forbidden_targets = [
        "https://ntfy.sh/nuka_dev_1",
        "http://evil.example/nuka_dev_1",
        "https://192.168.1.50:8449/nuka_dev_1",
        "https://169.254.169.254:8449/nuka_dev_1",
        "https://user:pass@100.64.0.10:8449/nuka_dev_1",
        "https://100.64.0.10:8449/nuka_dev_1?token=secret",
        "https://100.64.0.10:8449/nuka_dev_1#frag",
        "http://100.64.0.10:8449/nuka_dev_1",
        "https://127.0.0.1:8449/nuka_dev_1",
    ];

    for target in forbidden_targets {
        let res = adapter.send_wake(target, OPAQUE_WAKE_ID, WakeEventClass::L3);
        assert!(
            res.is_err(),
            "expected fail-closed rejection for target `{target}`"
        );
    }
    assert_eq!(
        transport.call_count(),
        0,
        "rejected targets must never invoke HTTP transport"
    );
}

#[test]
fn rejects_non_opaque_or_leaking_wake_id() {
    let clock = Arc::new(FakeClock::new(BASE_UNIX_MILLIS));
    let transport = RecordingTransport::ok();
    let adapter =
        NtfyPushAdapter::with_transport(default_config(), clock, Arc::new(transport.clone()));

    let oversized = format!("wk_{}", "A".repeat(128));
    let invalid_wake_ids = [
        "act_vlt_123",
        "act_eph_123",
        "user@example.com",
        "",
        "   ",
        "not_wk_prefix",
        oversized.as_str(),
    ];

    for wake_id in invalid_wake_ids {
        let res = adapter.send_wake(WG_TARGET, wake_id, WakeEventClass::L3);
        assert!(
            matches!(res, Err(DomainError::PolicyViolation(_))),
            "expected PolicyViolation for wake_id `{wake_id}`, got {res:?}"
        );
    }
    assert_eq!(transport.call_count(), 0);
}

#[test]
fn sends_blind_zero_pii_wake_payload_over_wg_allowlist() {
    let clock = Arc::new(FakeClock::new(BASE_UNIX_MILLIS));
    let transport = RecordingTransport::ok();
    let adapter =
        NtfyPushAdapter::with_transport(default_config(), clock, Arc::new(transport.clone()));

    let receipt: WakeReceipt = adapter
        .send_wake(WG_TARGET, OPAQUE_WAKE_ID, WakeEventClass::L3)
        .expect("valid WG blind wake should succeed");
    assert_eq!(receipt.wake_id, OPAQUE_WAKE_ID);
    assert!(receipt.delivered);
    assert!(!receipt.deduplicated);
    assert_eq!(transport.call_count(), 1);

    let (url, body) = transport.last_request().expect("captured wake request");
    assert_eq!(url, WG_TARGET);

    assert!(
        body.contains("\"v\":1"),
        "wake JSON must contain integer v == 1: {body}"
    );
    assert_eq!(extract_json_str(&body, "type"), Some("wake"));
    assert_eq!(extract_json_str(&body, "event_class"), Some("l3"));
    assert_eq!(extract_json_str(&body, "wake_id"), Some(OPAQUE_WAKE_ID));
    let ts = extract_json_str(&body, "ts").expect("wake JSON must include ts");
    assert_eq!(ts, BASE_RFC3339_Z);
    let nonce = extract_json_str(&body, "nonce").expect("wake JSON must include nonce");
    assert_eq!(
        decoded_base64_len(nonce),
        Some(16),
        "nonce must be base64-encoded 16 random bytes"
    );

    // Zero leakage of internal prefixes, classification, or PII fields.
    for forbidden in [
        "act_vlt_",
        "act_eph_",
        "TERCEROS",
        "CONFIDENTIAL",
        "INTERNAL",
        "PERSONAL",
        "email",
        "subject",
        "canonical_args",
        "tool_name",
    ] {
        assert!(
            !body.contains(forbidden),
            "blind wake payload leaked forbidden token `{forbidden}`: {body}"
        );
    }

    // Verify exact serialized event_class strings for the other two classes.
    let _inquiry_payload: WakePayload = adapter
        .build_wake_payload("wk_01JFX9K2M4Z8R", WakeEventClass::L3Inquiry)
        .expect("build l3_inquiry payload");
    let _dr_payload: WakePayload = adapter
        .build_wake_payload("wk_01JFX9K2M4Z8S", WakeEventClass::DrRecovery)
        .expect("build dr_recovery payload");

    let r_inq = adapter
        .send_wake(WG_TARGET, "wk_01JFX9K2M4Z8R", WakeEventClass::L3Inquiry)
        .expect("send l3_inquiry wake");
    assert!(r_inq.delivered);
    let (_, body_inq) = transport.last_request().expect("inquiry request");
    assert_eq!(
        extract_json_str(&body_inq, "event_class"),
        Some("l3_inquiry")
    );

    let r_dr = adapter
        .send_wake(WG_TARGET, "wk_01JFX9K2M4Z8S", WakeEventClass::DrRecovery)
        .expect("send dr_recovery wake");
    assert!(r_dr.delivered);
    let (_, body_dr) = transport.last_request().expect("dr_recovery request");
    assert_eq!(
        extract_json_str(&body_dr, "event_class"),
        Some("dr_recovery")
    );
}

#[test]
fn deduplicates_and_rate_limits_anti_wake_storm() {
    let clock = Arc::new(FakeClock::new(BASE_UNIX_MILLIS));
    let transport = RecordingTransport::ok();
    let cfg = NtfyPushConfig {
        allowed_origin: WG_ORIGIN.to_owned(),
        allow_loopback_dev: false,
        dedup_window_secs: 60,
        max_wakes_per_minute: 2,
    };
    let adapter = NtfyPushAdapter::with_transport(cfg, clock.clone(), Arc::new(transport.clone()));

    let first = adapter
        .send_wake(WG_TARGET, "wk_01STORM00001", WakeEventClass::L3)
        .expect("first wake delivers");
    assert!(first.delivered);
    assert!(!first.deduplicated);
    assert_eq!(transport.call_count(), 1);

    // Identical (target, wake_id) inside dedup window is deduplicated without hitting transport.
    clock.advance_millis(10_000);
    let dup = adapter
        .send_wake(WG_TARGET, "wk_01STORM00001", WakeEventClass::L3)
        .expect("duplicate wake returns deduplicated receipt");
    assert!(!dup.delivered);
    assert!(dup.deduplicated);
    assert_eq!(transport.call_count(), 1);

    // Second distinct wake inside the same minute succeeds (hits cap = 2).
    let second = adapter
        .send_wake(WG_TARGET, "wk_01STORM00002", WakeEventClass::L3)
        .expect("second distinct wake within rate limit delivers");
    assert!(second.delivered);
    assert!(!second.deduplicated);
    assert_eq!(transport.call_count(), 2);

    // Third distinct wake inside the same 60s window triggers anti-wake-storm rate limit.
    let limited = adapter.send_wake(WG_TARGET, "wk_01STORM00003", WakeEventClass::L3);
    assert!(
        matches!(limited, Err(DomainError::PolicyViolation(_))),
        "expected rate-limit PolicyViolation, got {limited:?}"
    );
    assert_eq!(transport.call_count(), 2);

    // Advancing FakeClock past dedup_window_secs + minute window allows redelivery.
    clock.advance_millis(61_000);
    let after_window = adapter
        .send_wake(WG_TARGET, "wk_01STORM00001", WakeEventClass::L3)
        .expect("wake after dedup window should deliver again");
    assert!(after_window.delivered);
    assert!(!after_window.deduplicated);
    assert_eq!(transport.call_count(), 3);
}

#[test]
fn push_provider_trait_send_opaque_wake_works() {
    let clock = Arc::new(FakeClock::new(BASE_UNIX_MILLIS));
    let transport = RecordingTransport::ok();
    let adapter =
        NtfyPushAdapter::with_transport(default_config(), clock, Arc::new(transport.clone()));
    let provider: &dyn PushProvider = &adapter;

    provider
        .send_opaque_wake(WG_TARGET, "wk_01TRAIT00001")
        .expect("PushProvider trait send_opaque_wake succeeds");
    assert_eq!(transport.call_count(), 1);
    let (_, body) = transport.last_request().expect("trait wake request");
    assert_eq!(extract_json_str(&body, "wake_id"), Some("wk_01TRAIT00001"));
    assert_eq!(extract_json_str(&body, "event_class"), Some("l3"));

    assert!(
        provider
            .send_opaque_wake(WG_TARGET, "act_eph_forbidden")
            .is_err(),
        "trait path must also reject non-opaque action IDs"
    );
    assert_eq!(transport.call_count(), 1);
}

// ---------------------------------------------------------------------------
// Deterministic DER / X.509 v3 Ed25519 helper for SafeHttpClient(WgInternalPinned)
// ---------------------------------------------------------------------------

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len < 0x100 {
        vec![0x81, len as u8]
    } else {
        vec![0x82, ((len >> 8) & 0xff) as u8, (len & 0xff) as u8]
    }
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 3 + content.len());
    out.push(tag);
    out.extend_from_slice(&der_len(content.len()));
    out.extend_from_slice(content);
    out
}

fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(0x30, &body)
}

fn der_set(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(0x31, &body)
}

fn der_int_positive(bytes: &[u8]) -> Vec<u8> {
    let mut trimmed = bytes;
    while trimmed.len() > 1 && trimmed[0] == 0 {
        trimmed = &trimmed[1..];
    }
    let mut val = Vec::with_capacity(trimmed.len() + 1);
    if trimmed.is_empty() {
        val.push(0);
    } else {
        if (trimmed[0] & 0x80) != 0 {
            val.push(0);
        }
        val.extend_from_slice(trimmed);
    }
    der_tlv(0x02, &val)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut val = Vec::with_capacity(1 + bytes.len());
    val.push(0x00);
    val.extend_from_slice(bytes);
    der_tlv(0x03, &val)
}

fn ed25519_alg_id() -> Vec<u8> {
    der_seq(&[der_tlv(0x06, &[0x2B, 0x65, 0x70])])
}

fn build_wg_safe_http_client(timeout: Duration) -> Arc<SafeHttpClient> {
    let seed = [0x5Au8; 32];
    let inner_key = der_tlv(0x04, &seed);
    let pkcs8_der = der_seq(&[
        der_int_positive(&[0]),
        ed25519_alg_id(),
        der_tlv(0x04, &inner_key),
    ]);
    let keypair =
        Ed25519KeyPair::from_pkcs8_maybe_unchecked(&pkcs8_der).expect("valid Ed25519 PKCS#8");
    let spki_der = der_seq(&[
        ed25519_alg_id(),
        der_bit_string(keypair.public_key().as_ref()),
    ]);
    let spki_digest = digest(&SHA256, &spki_der);
    let mut pin = [0u8; 32];
    pin.copy_from_slice(spki_digest.as_ref());

    let name = der_seq(&[der_set(&[der_seq(&[
        der_tlv(0x06, &[0x55, 0x04, 0x03]),
        der_tlv(0x0C, b"nuka-push-test.internal"),
    ])])]);
    let tbs = der_seq(&[
        der_tlv(0xA0, &der_int_positive(&[2])),
        der_int_positive(&[1]),
        ed25519_alg_id(),
        name.clone(),
        der_seq(&[
            der_tlv(0x17, b"200101000000Z"),
            der_tlv(0x17, b"491231235959Z"),
        ]),
        name,
        spki_der,
    ]);
    let sig = keypair.sign(&tbs);
    let cert_der = der_seq(&[tbs, ed25519_alg_id(), der_bit_string(sig.as_ref())]);

    let wg_tls = WgInternalTlsConfig::new(pin, None, vec![cert_der], pkcs8_der);
    let cfg = SafeHttpConfig::for_profile(SafeHttpProfile::WgInternalPinned)
        .with_timeouts(timeout, timeout)
        .with_wg_tls(wg_tls);
    Arc::new(SafeHttpClient::new(cfg).expect("build WgInternalPinned SafeHttpClient"))
}

async fn read_http_request(socket: &mut tokio::net::TcpStream) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        let n = socket.read(&mut tmp).await.expect("read loopback request");
        if n == 0 {
            return buf;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let headers = String::from_utf8_lossy(&buf[..header_end]).to_ascii_lowercase();
    let content_len = headers
        .lines()
        .find_map(|line| line.strip_prefix("content-length:"))
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(0);
    while buf.len() < header_end + content_len {
        let n = socket.read(&mut tmp).await.expect("read loopback body");
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    buf
}

fn spawn_single_response_server(raw_response: Vec<u8>) -> (u16, std::thread::JoinHandle<Vec<u8>>) {
    let std_listener =
        std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback TcpListener");
    let port = std_listener.local_addr().expect("listener addr").port();
    std_listener
        .set_nonblocking(true)
        .expect("set_nonblocking listener");

    let handle = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .expect("server runtime");
        rt.block_on(async move {
            let listener = TcpListener::from_std(std_listener).expect("tokio TcpListener from std");
            let (mut socket, _) = listener.accept().await.expect("accept client");
            let req = read_http_request(&mut socket).await;
            let _ = socket.write_all(&raw_response).await;
            let _ = socket.flush().await;
            let _ = socket.shutdown().await;
            req
        })
    });
    (port, handle)
}

fn spawn_close_immediately_server() -> (u16, std::thread::JoinHandle<()>) {
    let std_listener =
        std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback TcpListener");
    let port = std_listener.local_addr().expect("listener addr").port();
    std_listener
        .set_nonblocking(true)
        .expect("set_nonblocking listener");

    let handle = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .expect("server runtime");
        rt.block_on(async move {
            let listener = TcpListener::from_std(std_listener).expect("tokio TcpListener from std");
            let (socket, _) = listener.accept().await.expect("accept client");
            drop(socket);
        })
    });
    (port, handle)
}

// ---------------------------------------------------------------------------
// SafeHttpNtfyTransport loopback HTTP/1.1 & runtime tests
// ---------------------------------------------------------------------------

#[test]
fn safe_http_transport_rejects_non_wg_profile_and_supports_production_constructor() {
    let non_wg = Arc::new(
        SafeHttpClient::new(SafeHttpConfig::for_profile(SafeHttpProfile::PublicStrict))
            .expect("PublicStrict client"),
    );
    assert!(matches!(
        SafeHttpNtfyTransport::new(non_wg.clone()),
        Err(DomainError::PolicyViolation(_))
    ));
    assert!(matches!(
        SafeHttpNtfyTransport::new_with_options(non_wg, true),
        Err(DomainError::PolicyViolation(_))
    ));

    let wg = build_wg_safe_http_client(Duration::from_secs(2));
    let prod_transport =
        SafeHttpNtfyTransport::new(wg).expect("production constructor accepts WgInternalPinned");

    // Production transport (allow_loopback_dev = false) must reject plain HTTP loopback.
    let res = prod_transport.post_json("http://127.0.0.1:9/nuka_dev_topic", b"{}");
    assert!(matches!(res, Err(DomainError::PolicyViolation(_))));
}

#[test]
fn safe_http_transport_delivers_200_and_sends_valid_http11_post_over_loopback() {
    let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec();
    let (port, server) = spawn_single_response_server(resp);

    let client = build_wg_safe_http_client(Duration::from_secs(2));
    let transport = Arc::new(
        SafeHttpNtfyTransport::new_with_options(client, true).expect("loopback dev transport"),
    );
    let clock = Arc::new(FakeClock::new(BASE_UNIX_MILLIS));
    let origin = format!("http://127.0.0.1:{port}");
    let target = format!("{origin}/nuka_dev_topic");
    let adapter = NtfyPushAdapter::with_transport(
        NtfyPushConfig {
            allowed_origin: origin,
            allow_loopback_dev: true,
            dedup_window_secs: 60,
            max_wakes_per_minute: 5,
        },
        clock,
        transport,
    );

    let receipt = adapter
        .send_wake(&target, "wk_loopback_200", WakeEventClass::L3)
        .expect("loopback HTTP 200 delivery should succeed");
    assert!(receipt.delivered);
    assert!(!receipt.deduplicated);
    assert_eq!(receipt.http_status, Some(200));

    let raw_req = server.join().expect("server thread finished");
    let req_str = String::from_utf8(raw_req).expect("valid UTF-8 HTTP request");
    let (head, body) = req_str
        .split_once("\r\n\r\n")
        .expect("HTTP request contains header/body separator");
    assert!(
        head.starts_with("POST /nuka_dev_topic HTTP/1.1\r\n"),
        "unexpected request line: {head}"
    );
    assert!(head.contains(&format!("Host: 127.0.0.1:{port}\r\n")));
    assert!(head.contains("Content-Type: application/json\r\n"));
    assert!(head.contains("Connection: close\r\n"));
    assert!(head.ends_with("\r\nUser-Agent: nuka-push/1"));
    assert!(body.contains("\"v\":1"));
    assert_eq!(extract_json_str(body, "type"), Some("wake"));
    assert_eq!(extract_json_str(body, "event_class"), Some("l3"));
    assert_eq!(extract_json_str(body, "wake_id"), Some("wk_loopback_200"));
    assert_eq!(extract_json_str(body, "ts"), Some(BASE_RFC3339_Z));
    let nonce = extract_json_str(body, "nonce").expect("nonce present");
    assert_eq!(decoded_base64_len(nonce), Some(16));
}

#[test]
fn safe_http_transport_handles_non_2xx_500_and_429_rollback_and_budget() {
    for (status_line, expected_code) in [
        ("HTTP/1.1 500 Internal Server Error", "500"),
        ("HTTP/1.1 429 Too Many Requests", "429"),
    ] {
        let resp = format!("{status_line}\r\nContent-Length: 0\r\n\r\n").into_bytes();
        let (port, server) = spawn_single_response_server(resp);

        let client = build_wg_safe_http_client(Duration::from_secs(2));
        let transport = Arc::new(
            SafeHttpNtfyTransport::new_with_options(client, true).expect("loopback dev transport"),
        );
        let clock = Arc::new(FakeClock::new(BASE_UNIX_MILLIS));
        let origin = format!("http://127.0.0.1:{port}");
        let target = format!("{origin}/nuka_dev_topic");

        // Budget of 2: first failure rolls back dedup (so same wake_id can retry)
        // while keeping the rate-limit slot consumed.
        let adapter = NtfyPushAdapter::with_transport(
            NtfyPushConfig {
                allowed_origin: origin,
                allow_loopback_dev: true,
                dedup_window_secs: 60,
                max_wakes_per_minute: 2,
            },
            clock,
            transport,
        );

        let first = adapter.send_wake(&target, "wk_non2xx_1", WakeEventClass::L3);
        match first {
            Err(DomainError::PortFailure(msg)) => assert!(
                msg.contains(expected_code),
                "expected status {expected_code} in error `{msg}`"
            ),
            other => panic!("expected PortFailure({expected_code}), got {other:?}"),
        }
        let _ = server.join().expect("first server joined");

        // Retrying the same wake_id against the now-closed loopback port must NOT be
        // deduplicated: it attempts delivery (PortFailure) and consumes the 2nd budget slot.
        let second = adapter.send_wake(&target, "wk_non2xx_1", WakeEventClass::L3);
        assert!(
            matches!(second, Err(DomainError::PortFailure(_))),
            "expected retry after dedup rollback (not deduplicated), got {second:?}"
        );

        // Third attempt inside the same window must hit anti-wake-storm rate limit
        // proving failed deliveries kept their rate-limit slots consumed.
        let third = adapter.send_wake(&target, "wk_non2xx_2", WakeEventClass::L3);
        assert!(
            matches!(third, Err(DomainError::PolicyViolation(_))),
            "expected rate limit after 2 failed attempts, got {third:?}"
        );
    }
}

#[test]
fn safe_http_transport_bounds_oversized_response_and_rejects_malformed_status_lines() {
    let client = build_wg_safe_http_client(Duration::from_secs(2));
    let transport =
        SafeHttpNtfyTransport::new_with_options(client, true).expect("loopback dev transport");

    // 1. Oversized response (> 16 KiB MAX_HTTP_RESPONSE_BYTES) without valid HTTP status line.
    let mut oversized = vec![b'X'; 70 * 1024];
    oversized.extend_from_slice(b"\r\n\r\n");
    let (port, server) = spawn_single_response_server(oversized);
    let url = format!("http://127.0.0.1:{port}/nuka_dev_topic");
    let res = transport.post_json(&url, b"{}");
    assert!(
        matches!(res, Err(DomainError::PortFailure(_))),
        "oversized garbage response must fail closed, got {res:?}"
    );
    let _ = server.join();

    // 2. Malformed status lines and empty response.
    let bad_responses: &[&[u8]] = &[
        b"",
        b"   \r\n\r\n",
        b"FTP/1.0 200 OK\r\n\r\n",
        b"HTTP/1.1\r\n\r\n",
        b"HTTP/1.1 ABC OK\r\n\r\n",
        &[0xFF, 0xFE, 0x0D, 0x0A, 0x0D, 0x0A],
    ];
    for raw in bad_responses {
        let (p, srv) = spawn_single_response_server(raw.to_vec());
        let target = format!("http://127.0.0.1:{p}/nuka_dev_topic");
        let r = transport.post_json(&target, b"{}");
        assert!(
            matches!(r, Err(DomainError::PortFailure(_))),
            "malformed response {raw:?} must return PortFailure, got {r:?}"
        );
        let _ = srv.join();
    }
}

#[test]
fn safe_http_transport_handles_https_tls_failure_and_url_smuggling() {
    let client = build_wg_safe_http_client(Duration::from_secs(1));
    let transport =
        SafeHttpNtfyTransport::new_with_options(client, true).expect("loopback dev transport");

    // Smuggling / invalid URL / IPv4-mapped IPv6 / non-loopback rejected before TCP connect.
    for bad in [
        "not a url",
        "http://127.0.0.1:8449/%2e%2e/admin",
        "http://127.0.0.1:8449/topic\r\nInjected: 1",
        "https://[::ffff:127.0.0.1]:8449/topic",
        "ftp://127.0.0.1:21/topic",
        "http://192.168.1.50:8449/topic",
        "http://169.254.169.254:80/latest/meta-data",
    ] {
        let res = transport.post_json(bad, b"{}");
        assert!(
            matches!(res, Err(DomainError::PolicyViolation(_))),
            "expected PolicyViolation for `{bad}`, got {res:?}"
        );
    }

    // Plain TCP server that drops immediately triggers HTTPS TLS handshake failure path.
    let (port, srv) = spawn_close_immediately_server();
    let https_url = format!("https://127.0.0.1:{port}/nuka_dev_topic");
    let tls_err = transport.post_json(&https_url, b"{}");
    assert!(
        matches!(tls_err, Err(DomainError::PortFailure(_))),
        "HTTPS handshake against closed socket must return PortFailure, got {tls_err:?}"
    );
    let _ = srv.join();

    // Closed loopback port triggers TCP connect failure.
    let dead_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
        l.local_addr().expect("addr").port()
    };
    let conn_err = transport.post_json(&format!("http://127.0.0.1:{dead_port}/topic"), b"{}");
    assert!(
        matches!(conn_err, Err(DomainError::PortFailure(_))),
        "closed port must return PortFailure, got {conn_err:?}"
    );
}

#[test]
fn safe_http_transport_works_inside_multi_thread_and_current_thread_runtimes() {
    let client = build_wg_safe_http_client(Duration::from_secs(2));
    let transport =
        SafeHttpNtfyTransport::new_with_options(client, true).expect("loopback dev transport");

    // 1. Inside a multi_thread Tokio runtime (block_in_place path).
    let (mt_port, mt_srv) =
        spawn_single_response_server(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec());
    let mt_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_io()
        .enable_time()
        .build()
        .expect("multi_thread runtime");
    let mt_status = mt_rt
        .block_on(async {
            transport.post_json(
                &format!("http://127.0.0.1:{mt_port}/mt_topic"),
                b"{\"v\":1}",
            )
        })
        .expect("multi_thread post_json must not panic and must succeed");
    assert_eq!(mt_status, 200);
    let _ = mt_srv.join();

    // 2. Inside a current_thread Tokio runtime (spawned helper thread path).
    let (ct_port, ct_srv) =
        spawn_single_response_server(b"HTTP/1.1 204 No Content\r\n\r\n".to_vec());
    let ct_rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .expect("current_thread runtime");
    let ct_status = ct_rt
        .block_on(async {
            transport.post_json(
                &format!("http://127.0.0.1:{ct_port}/ct_topic"),
                b"{\"v\":1}",
            )
        })
        .expect("current_thread post_json must not panic and must succeed");
    assert_eq!(ct_status, 204);
    let _ = ct_srv.join();
}

// ---------------------------------------------------------------------------
// Config, endpoint URL, WakeEventClass, dedup eviction, and clock edge cases
// ---------------------------------------------------------------------------

#[test]
fn adapter_name_and_event_class_strings_are_canonical() {
    assert_eq!(ADAPTER_NAME, "nuka-adapters-push");
    assert_eq!(WakeEventClass::L3.as_str(), "l3");
    assert_eq!(WakeEventClass::L3Inquiry.as_str(), "l3_inquiry");
    assert_eq!(WakeEventClass::DrRecovery.as_str(), "dr_recovery");
}

#[test]
fn validate_push_endpoint_url_covers_happy_and_error_branches() {
    // Happy cases.
    assert!(validate_push_endpoint_url("https://100.64.0.10:8449/nuka_topic", false).is_ok());
    assert!(validate_push_endpoint_url("https://push.wg.internal/nuka_topic", false).is_ok());
    assert!(validate_push_endpoint_url("http://127.0.0.1:8449/nuka_topic", true).is_ok());
    assert!(validate_push_endpoint_url("https://127.0.0.1:8449/nuka_topic", true).is_ok());
    assert!(validate_push_endpoint_url("http://[::1]:8449/nuka_topic", true).is_ok());
    assert!(validate_push_endpoint_url("https://[::1]:8449/nuka_topic", true).is_ok());

    // Error cases (both prod and loopback dev).
    let always_bad = [
        "",
        "not-a-url",
        "https://ntfy.sh/topic",
        "https://sub.ntfy.sh/topic",
        "https://ntfy.sh./topic",
        "https://user:pass@100.64.0.10:8449/topic",
        "https://100.64.0.10:8449/topic?a=1",
        "https://100.64.0.10:8449/topic#frag",
        "https://100.64.0.10:8449",
        "https://100.64.0.10:8449/",
        "https://100.64.0.10:8449/../admin",
        "https://100.64.0.10:8449/%2e%2e/admin",
        "https://100.64.0.10:8449/%2E./admin",
        "https://100.64.0.10:8449/bad\ntopic",
        "https://100.64.0.10:8449/bad\rtopic",
        "https://[::ffff:100.64.0.10]:8449/topic",
        "https://[::ffff:127.0.0.1]:8449/topic",
        "http://push.wg.internal/topic",
        "https://192.168.1.50:8449/topic",
        "ftp://127.0.0.1:8449/topic",
    ];
    for url in always_bad {
        assert!(
            matches!(
                validate_push_endpoint_url(url, false),
                Err(DomainError::PolicyViolation(_))
            ),
            "expected PolicyViolation (prod) for `{url}`"
        );
        assert!(
            matches!(
                validate_push_endpoint_url(url, true),
                Err(DomainError::PolicyViolation(_))
            ),
            "expected PolicyViolation (loopback_dev) for `{url}`"
        );
    }

    // Plain HTTP on loopback is rejected in prod mode.
    assert!(validate_push_endpoint_url("http://127.0.0.1:8449/topic", false).is_err());
    assert!(validate_push_endpoint_url("http://[::1]:8449/topic", false).is_err());
    // Missing host URL.
    assert!(validate_push_endpoint_url("file:///etc/passwd", false).is_err());
}

#[test]
fn rejects_invalid_allowed_origin_configurations() {
    let clock = Arc::new(FakeClock::new(BASE_UNIX_MILLIS));
    let transport = RecordingTransport::ok();

    let bad_origins = [
        "",
        "https://ntfy.sh",
        "https://sub.ntfy.sh",
        "https://user:pass@100.64.0.10:8449",
        "https://100.64.0.10:8449?q=1",
        "https://100.64.0.10:8449#frag",
        "https://100.64.0.10:8449/bad\r\n",
        "https://100.64.0.10:8449/..",
        "file:///etc/passwd",
        "https://100.64.0.10:9449", // mismatched port vs WG_TARGET (:8449)
    ];

    for origin in bad_origins {
        let cfg = NtfyPushConfig {
            allowed_origin: origin.to_owned(),
            allow_loopback_dev: false,
            dedup_window_secs: 60,
            max_wakes_per_minute: 5,
        };
        let adapter =
            NtfyPushAdapter::with_transport(cfg, clock.clone(), Arc::new(transport.clone()));
        let res = adapter.send_wake(WG_TARGET, OPAQUE_WAKE_ID, WakeEventClass::L3);
        assert!(
            matches!(res, Err(DomainError::PolicyViolation(_))),
            "expected PolicyViolation for allowed_origin `{origin}`, got {res:?}"
        );
    }
    assert_eq!(transport.call_count(), 0);
}

#[test]
fn validate_opaque_wake_id_edge_cases() {
    assert!(validate_opaque_wake_id("wk_a").is_ok()); // min len 4
    let exact_max = format!("wk_{}", "a".repeat(61));
    assert_eq!(exact_max.len(), 64);
    assert!(validate_opaque_wake_id(&exact_max).is_ok());
    assert!(validate_opaque_wake_id("wk_AZaz09_-").is_ok());

    let too_long = format!("wk_{}", "a".repeat(62));
    assert_eq!(too_long.len(), 65);
    for bad in [
        "wk_",
        too_long.as_str(),
        "wk_bad!",
        "wk_has space",
        "act_vlt_abc",
        "act_eph_abc",
    ] {
        assert!(
            matches!(
                validate_opaque_wake_id(bad),
                Err(DomainError::PolicyViolation(_))
            ),
            "expected PolicyViolation for wake_id `{bad}`"
        );
    }
}

#[test]
fn dedup_eviction_and_backward_clock_jump_stay_deterministic() {
    // 1. Capacity eviction at MAX_DEDUP_ENTRIES (4096).
    let clock = Arc::new(FakeClock::new(BASE_UNIX_MILLIS));
    let transport = RecordingTransport::ok();
    let cfg = NtfyPushConfig {
        allowed_origin: WG_ORIGIN.to_owned(),
        allow_loopback_dev: false,
        dedup_window_secs: 600,
        max_wakes_per_minute: 5_000,
    };
    let adapter = NtfyPushAdapter::with_transport(cfg, clock.clone(), Arc::new(transport.clone()));

    let first_id = "wk_evict_0000";
    assert!(
        adapter
            .send_wake(WG_TARGET, first_id, WakeEventClass::L3)
            .expect("first wake")
            .delivered
    );
    // Advance slightly so wk_evict_0000 is strictly the oldest entry.
    clock.advance_millis(1);
    for i in 1..4_097 {
        let id = format!("wk_evict_{i:04}");
        let r = adapter
            .send_wake(WG_TARGET, &id, WakeEventClass::L3)
            .expect("fill dedup map");
        assert!(r.delivered);
    }
    // After inserting the 4097th distinct wake, oldest entry (wk_evict_0000) was evicted
    // and can be delivered again within dedup_window_secs.
    let resent = adapter
        .send_wake(WG_TARGET, first_id, WakeEventClass::L3)
        .expect("evicted entry re-delivers");
    assert!(resent.delivered);
    assert!(!resent.deduplicated);

    // 2. Backward clock jump keeps dedup entry active (saturating_sub -> 0 < dedup_window_ms).
    let bw_clock = Arc::new(FakeClock::new(BASE_UNIX_MILLIS));
    let bw_transport = RecordingTransport::ok();
    let bw_adapter = NtfyPushAdapter::with_transport(
        default_config(),
        bw_clock.clone(),
        Arc::new(bw_transport.clone()),
    );
    assert!(
        bw_adapter
            .send_wake(WG_TARGET, "wk_bw_1", WakeEventClass::L3)
            .expect("initial")
            .delivered
    );
    bw_clock.advance_millis(-30_000);
    let dup = bw_adapter
        .send_wake(WG_TARGET, "wk_bw_1", WakeEventClass::L3)
        .expect("still deduped on backward clock jump");
    assert!(dup.deduplicated);
    assert!(!dup.delivered);
    assert_eq!(bw_transport.call_count(), 1);
}
