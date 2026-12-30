//! Gate 1 (TDD Red) Suite for Nuka v5.4.0 F1A Auth/Devices/Pairing HTTP + WS endpoints:
//! - `AuditHttpState::create_pairing_bootstrap` (QR payload excludes `server_confirm_otp`)
//! - `POST /api/v1/devices/pair` (PoP ES256 low-S, TTL 60 s, max 3 attempts, 1-use, rate-limit 10/min/IP)
//! - `POST /api/v1/devices/{id}/confirm-sas` (1 attempt fail-closed, OTP TTL 120 s, PASETO + refresh)
//! - `POST /api/v1/auth/refresh` (rotation, PoP, skew 300 s, reuse family revocation, 30/min/device)
//! - `GET /api/v1/devices` (cursor pagination + RBAC)
//! - `POST /api/v1/devices/{id}/rotate-key` (Idempotency-Key, dual ES256, same-device caller)
//! - `POST /api/v1/devices/{id}/revoke` (Idempotency-Key, closed reason_code, RBAC, RevocationCache)
//! - Real loopback WebSocket `< 500 ms` revocation barge-in (idle socket receives Close 1008)
//!
//! Strictly deterministic: `FakeClock`, loopback-only TCP (`127.0.0.1:0`),
//! zero external network calls, zero wall-clock calls, strict ASCII.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::SigningKey;
use http::{Request, StatusCode};
use http_body_util::BodyExt;
use nuka_adapters_sqlcipher::admin_ops::init_vault_tenant;
use nuka_adapters_sqlcipher::pool::{
    DEFAULT_HIGH_PRIORITY_CAPACITY, DEFAULT_LOW_PRIORITY_CAPACITY, DualStorageConfig,
    DualStoragePool,
};
use nuka_domain::TenantId;
use nuka_domain::revocation::RevocationCache;
use nuka_infra_common::crypto::kdf::{
    derive_seed_512, derive_server_ed25519_audit_seed, derive_server_ed25519_paseto_seed,
    derive_sqlcipher_vault_kek,
};
use nuka_infra_common::crypto::paseto::{
    PasetoClaims, PasetoFooter, RefreshPopRequest, issue_paseto_v4_public, verify_paseto_v4_public,
};
use nuka_infra_common::crypto::signing::{
    P256Keypair, build_confirm_sas_payload, build_pair_payload, derive_sas_code_6,
    sign_domain_jcs_es256,
};
use nuka_infra_common::crypto::tags;
use nuka_ports::{Clock, FakeClock};
use nuka_server::http::{AuditHttpState, PairingBootstrapBundle, build_server_router};
use rusqlite::params;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tower::ServiceExt;
use zeroize::Zeroizing;

const TEST_MNEMONIC_24: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
const BASE_UNIX_MILLIS: i64 = 1_798_200_000_000;
const TENANT: &str = "tnt_auth_f1a";
const OWNER_USER: &str = "usr_owner";
const ADMIN_USER: &str = "usr_admin";
const MEMBER_USER: &str = "usr_member";
const OWNER_DEV: &str = "dev_owner_hw";
const ADMIN_DEV: &str = "dev_admin_hw";
const MEMBER_DEV: &str = "dev_member_hw";
const OWNER_SES: &str = "ses_owner_1";
const ADMIN_SES: &str = "ses_admin_1";
const MEMBER_SES: &str = "ses_member_1";
const SERVER_URL: &str = "https://nuka.test.invalid:8443";
const SPKI_PRIMARY: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const SPKI_BACKUP: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const PASETO_ISS: &str = "nuka-server";
const PASETO_AUD: &str = "nuka-client";
const PASETO_KID: &str = "paseto-e1";

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TestTempDir {
    path: PathBuf,
}

impl TestTempDir {
    fn new(prefix: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "nuka_auth_http_{prefix}_{}_{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn join(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TestTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn test_seed() -> [u8; 64] {
    derive_seed_512(TEST_MNEMONIC_24, "").expect("derive seed")
}

fn ts_rfc3339(clock: &dyn Clock) -> String {
    nuka_adapters_sqlcipher::pragmas::format_rfc3339_utc(clock).expect("rfc3339")
}

fn now_secs(clock: &dyn Clock) -> i64 {
    clock.now_unix_millis().div_euclid(1000)
}

fn issue_token(
    seed_512: &[u8; 64],
    user_id: &str,
    device_id: &str,
    session_id: &str,
    clock: &dyn Clock,
) -> String {
    let paseto_seed = derive_server_ed25519_paseto_seed(seed_512, TENANT, 1).unwrap();
    let now_s = now_secs(clock);
    let claims = PasetoClaims {
        iss: PASETO_ISS.to_owned(),
        aud: PASETO_AUD.to_owned(),
        sub: user_id.to_owned(),
        tenant_id: TENANT.to_owned(),
        device_id: device_id.to_owned(),
        session_id: session_id.to_owned(),
        auth_epoch: 1,
        jti: format!("jti_{user_id}_{device_id}_{now_s}"),
        iat: now_s,
        nbf: now_s,
        exp: now_s + 900,
    };
    let footer = PasetoFooter {
        kid: PASETO_KID.to_owned(),
        auth_epoch: 1,
    };
    issue_paseto_v4_public(&paseto_seed, &claims, &footer, clock).expect("issue paseto")
}

fn paseto_pubkey(seed_512: &[u8; 64]) -> [u8; 32] {
    let seed = derive_server_ed25519_paseto_seed(seed_512, TENANT, 1).unwrap();
    SigningKey::from_bytes(&seed).verifying_key().to_bytes()
}

fn audit_pubkey(seed_512: &[u8; 64]) -> [u8; 32] {
    let seed = derive_server_ed25519_audit_seed(seed_512, TENANT, 1).unwrap();
    SigningKey::from_bytes(&seed).verifying_key().to_bytes()
}

/// Converts a canonical ASN.1 DER low-S P-256 signature into a high-S DER signature (`n - s`).
fn negate_der_s_to_high_s(low_der: &[u8]) -> Vec<u8> {
    assert_eq!(low_der[0], 0x30);
    let mut i = 2;
    assert_eq!(low_der[i], 0x02);
    let r_len = low_der[i + 1] as usize;
    let r_bytes = &low_der[i + 2..i + 2 + r_len];
    i += 2 + r_len;
    assert_eq!(low_der[i], 0x02);
    let s_len = low_der[i + 1] as usize;
    let s_raw = &low_der[i + 2..i + 2 + s_len];
    let mut s = [0u8; 32];
    let s_trim = s_raw.strip_prefix(&[0x00]).unwrap_or(s_raw);
    s[32 - s_trim.len()..].copy_from_slice(s_trim);

    let n: [u8; 32] = [
        0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63,
        0x25, 0x51,
    ];
    let mut s_high = [0u8; 32];
    let mut borrow = 0i16;
    for idx in (0..32).rev() {
        let diff = (n[idx] as i16) - (s[idx] as i16) - borrow;
        if diff < 0 {
            s_high[idx] = (diff + 256) as u8;
            borrow = 1;
        } else {
            s_high[idx] = diff as u8;
            borrow = 0;
        }
    }

    let enc_int = |v: &[u8]| -> Vec<u8> {
        let mut start = 0;
        while start + 1 < v.len() && v[start] == 0 {
            start += 1;
        }
        let slice = &v[start..];
        let mut out = vec![0x02];
        if slice[0] & 0x80 != 0 {
            out.push((slice.len() + 1) as u8);
            out.push(0x00);
        } else {
            out.push(slice.len() as u8);
        }
        out.extend_from_slice(slice);
        out
    };
    let r_der = enc_int(r_bytes.strip_prefix(&[0x00]).unwrap_or(r_bytes));
    let s_der = enc_int(&s_high);
    let mut seq = vec![0x30, (r_der.len() + s_der.len()) as u8];
    seq.extend_from_slice(&r_der);
    seq.extend_from_slice(&s_der);
    seq
}

fn sign_pair_pop(kp: &P256Keypair, server_url: &str, bootstrap_token: &str) -> Vec<u8> {
    let payload = build_pair_payload(
        TENANT,
        server_url,
        1,
        bootstrap_token,
        &kp.pubkey_spki_der(),
    );
    let digest: [u8; 32] = Sha256::digest(&payload).into();
    kp.sign_digest_der_low_s(&digest).unwrap()
}

fn sign_confirm_sas_pop(
    kp: &P256Keypair,
    device_id: &str,
    bootstrap_token: &str,
    sas_code_6: &str,
    server_confirm_otp: &str,
) -> Vec<u8> {
    let payload =
        build_confirm_sas_payload(device_id, bootstrap_token, sas_code_6, server_confirm_otp);
    let digest: [u8; 32] = Sha256::digest(&payload).into();
    kp.sign_digest_der_low_s(&digest).unwrap()
}

fn sign_refresh_pop(
    kp: &P256Keypair,
    device_id: &str,
    session_id: &str,
    refresh_token_hex: &str,
    client_timestamp: i64,
) -> Vec<u8> {
    let raw = hex::decode(refresh_token_hex).unwrap();
    let hash_hex = hex::encode(Sha256::digest(&raw));
    let pop_req = RefreshPopRequest {
        v: 1,
        tenant_id: TENANT.to_owned(),
        device_id: device_id.to_owned(),
        session_id: session_id.to_owned(),
        refresh_token_sha256_hex: hash_hex,
        client_timestamp,
    };
    sign_domain_jcs_es256(
        kp,
        tags::REFRESH_POP,
        &serde_json::to_value(pop_req).unwrap(),
    )
    .unwrap()
}

struct AuthFixture {
    _dir: TestTempDir,
    clock: Arc<FakeClock>,
    seed: [u8; 64],
    state: Arc<AuditHttpState>,
    router: axum::Router,
    owner_kp: P256Keypair,
    #[allow(dead_code)]
    admin_kp: P256Keypair,
    #[allow(dead_code)]
    member_kp: P256Keypair,
}

fn setup_fixture(prefix: &str) -> AuthFixture {
    let dir = TestTempDir::new(prefix);
    let clock = Arc::new(FakeClock::new(BASE_UNIX_MILLIS));
    let now = ts_rfc3339(clock.as_ref());
    let seed = test_seed();
    let cfg = DualStorageConfig {
        vault_path: dir.join("nuka_vault.db"),
        header_path: dir.join("vault_header.json"),
        ephemeral_path: dir.join("nuka_ephemeral.db"),
        tenant_id: TENANT.to_owned(),
        high_priority_capacity: DEFAULT_HIGH_PRIORITY_CAPACITY,
        low_priority_capacity: DEFAULT_LOW_PRIORITY_CAPACITY,
    };
    let pool = Arc::new(DualStoragePool::open_or_init(cfg, &seed, clock.clone()).unwrap());
    init_vault_tenant(
        &pool,
        &seed,
        TENANT,
        OWNER_USER,
        "owner@test.invalid",
        "Owner",
        "Auth Test Tenant",
        clock.as_ref(),
    )
    .unwrap();

    let owner_kp = P256Keypair::from_seed([0x11u8; 32]).unwrap();
    let admin_kp = P256Keypair::from_seed([0x22u8; 32]).unwrap();
    let member_kp = P256Keypair::from_seed([0x33u8; 32]).unwrap();
    let owner_spki = owner_kp.pubkey_spki_der();
    let admin_spki = admin_kp.pubkey_spki_der();
    let member_spki = member_kp.pubkey_spki_der();

    pool.write_high_priority_sync(move |conn| {
        conn.execute(
            "INSERT INTO users(id, tenant_id, username_hmac, display_name_enc, role, active, created_at)
             VALUES
             (?1, ?3, 'hmac_admin', X'01', 'ADMIN', 1, ?4),
             (?2, ?3, 'hmac_member', X'01', 'MEMBER', 1, ?4);",
            params![ADMIN_USER, MEMBER_USER, TENANT, now],
        )?;
        conn.execute(
            "INSERT INTO devices(id, tenant_id, user_id, device_name_enc, platform, pairing_state, signing_alg, device_pubkey_spki, hardware_attestation_tier, crl_verification_status, host_spki_confirmed, created_at)
             VALUES
             (?1, ?4, ?5, X'01', 'android', 'ACTIVE', 'ES256_DER_LOW_S', ?8, 'STRONGBOX', 'VERIFIED_OFFLINE_CRL', 1, ?11),
             (?2, ?4, ?6, X'01', 'android', 'ACTIVE', 'ES256_DER_LOW_S', ?9, 'TEE', 'VERIFIED_OFFLINE_CRL', 1, ?11),
             (?3, ?4, ?7, X'01', 'android', 'ACTIVE', 'ES256_DER_LOW_S', ?10, 'TEE', 'UNVERIFIED_OFFLINE', 1, ?11);",
            params![
                OWNER_DEV,
                ADMIN_DEV,
                MEMBER_DEV,
                TENANT,
                OWNER_USER,
                ADMIN_USER,
                MEMBER_USER,
                owner_spki,
                admin_spki,
                member_spki,
                now,
            ],
        )?;
        Ok(())
    })
    .unwrap();

    let rev_cache = Arc::new(RevocationCache::new());
    rev_cache.set_tenant_auth_epoch(&TenantId::new(TENANT).unwrap(), 1);
    let state = Arc::new(AuditHttpState::new_zeroizing(
        pool,
        rev_cache,
        clock.clone(),
        TENANT.to_owned(),
        Zeroizing::new(seed),
    ));
    let router = build_server_router(state.clone());

    AuthFixture {
        _dir: dir,
        clock,
        seed,
        state,
        router,
        owner_kp,
        admin_kp,
        member_kp,
    }
}

async fn post_json(
    router: &axum::Router,
    uri: &str,
    bearer: Option<&str>,
    idem_key: Option<&str>,
    body: &Value,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json");
    if let Some(tok) = bearer {
        builder = builder.header("authorization", format!("Bearer {tok}"));
    }
    if let Some(k) = idem_key {
        builder = builder.header("idempotency-key", k);
    }
    let req = builder
        .body(axum::body::Body::from(serde_json::to_vec(body).unwrap()))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
    (status, json)
}

async fn get_json(router: &axum::Router, uri: &str, bearer: &str) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("GET")
        .uri(uri)
        .header("authorization", format!("Bearer {bearer}"))
        .body(axum::body::Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
    (status, json)
}

fn create_bootstrap(fx: &AuthFixture, user_id: &str) -> PairingBootstrapBundle {
    let bundle = fx
        .state
        .create_pairing_bootstrap(user_id, SERVER_URL, SPKI_PRIMARY, SPKI_BACKUP)
        .expect("create_pairing_bootstrap succeeds");
    // Security invariant: QR payload MUST NEVER contain server_confirm_otp.
    let qr_json = serde_json::to_value(&bundle.qr_payload).expect("serialize qr payload");
    assert!(
        !qr_json.to_string().contains("server_confirm_otp"),
        "QR payload must never embed server_confirm_otp"
    );
    assert_eq!(bundle.server_confirm_otp.len(), 8);
    assert!(
        bundle
            .server_confirm_otp
            .bytes()
            .all(|b| b.is_ascii_digit())
    );
    bundle
}

async fn pair_and_confirm_new_device(
    fx: &AuthFixture,
    user_id: &str,
    kp: &P256Keypair,
    label: &str,
) -> (String, String, String, String) {
    let bundle = create_bootstrap(fx, user_id);
    let btok = bundle.qr_payload.bootstrap_token.clone();
    let pair_sig = sign_pair_pop(kp, SERVER_URL, &btok);
    let (pair_status, pair_body) = post_json(
        &fx.router,
        "/api/v1/devices/pair",
        None,
        Some(&format!("idem-pair-{label}")),
        &json!({
            "v": 1,
            "bootstrap_token": btok,
            "device_pubkey_spki_b64": STANDARD.encode(kp.pubkey_spki_der()),
            "attestation_chain_b64": [],
            "pop_signature_es256": STANDARD.encode(pair_sig),
            "device_label": label,
            "platform": "android",
            "server_url": SERVER_URL,
        }),
    )
    .await;
    assert_eq!(pair_status, StatusCode::OK, "pair failed: {pair_body}");
    assert_eq!(pair_body["pairing_state"], "PENDING_SAS_CONFIRMATION");
    let device_id = pair_body["device_id"].as_str().unwrap().to_owned();

    let sas = derive_sas_code_6(
        TENANT,
        &btok,
        SPKI_PRIMARY,
        &paseto_pubkey(&fx.seed),
        &audit_pubkey(&fx.seed),
        &kp.pubkey_spki_der(),
    );
    let otp = bundle.server_confirm_otp.as_str();
    let sas_sig = sign_confirm_sas_pop(kp, &device_id, &btok, &sas, otp);
    let (conf_status, conf_body) = post_json(
        &fx.router,
        &format!("/api/v1/devices/{device_id}/confirm-sas"),
        None,
        None,
        &json!({
            "v": 1,
            "bootstrap_token": btok,
            "sas_code_6": sas,
            "server_confirm_otp": otp,
            "pop_signature_es256": STANDARD.encode(sas_sig),
        }),
    )
    .await;
    assert_eq!(
        conf_status,
        StatusCode::OK,
        "confirm-sas failed: {conf_body}"
    );
    assert_eq!(conf_body["pairing_state"], "ACTIVE");
    assert_eq!(conf_body["host_spki_confirmed"], true);
    assert_eq!(conf_body["expires_in_secs"], 900);
    assert_eq!(conf_body["auth_epoch"], 1);

    let access = conf_body["access_token_paseto"]
        .as_str()
        .unwrap()
        .to_owned();
    let refresh = conf_body["refresh_token"].as_str().unwrap().to_owned();
    let session_id = conf_body["session_id"].as_str().unwrap().to_owned();
    assert_eq!(refresh.len(), 64);
    assert!(refresh.bytes().all(|b| b.is_ascii_hexdigit()));

    let claims = verify_paseto_v4_public(
        &paseto_pubkey(&fx.seed),
        &access,
        PASETO_ISS,
        PASETO_AUD,
        PASETO_KID,
        1,
        fx.clock.as_ref(),
    )
    .expect("access_token_paseto must verify");
    assert_eq!(claims.device_id, device_id);
    assert_eq!(claims.session_id, session_id);
    assert_eq!(claims.sub, user_id);

    (device_id, session_id, access, refresh)
}

// ---------------------------------------------------------------------------
// Minimal RFC 6455 loopback client helpers (0 extra deps)
// ---------------------------------------------------------------------------

async fn spawn_loopback_server(router: axum::Router) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    addr
}

async fn ws_handshake(addr: std::net::SocketAddr, path: &str) -> TcpStream {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let key = STANDARD.encode([0x41u8; 16]);
    let req = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: {addr}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {key}\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        let n = stream.read(&mut buf).await.unwrap();
        assert!(n > 0, "unexpected EOF during WS handshake");
        resp.extend_from_slice(&buf[..n]);
        if resp.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let head = String::from_utf8_lossy(&resp);
    assert!(
        head.contains("101"),
        "expected 101 Switching Protocols, got: {head}"
    );
    stream
}

async fn ws_send_text(stream: &mut TcpStream, text: &str) {
    let payload = text.as_bytes();
    let mask = [0x12u8, 0x34, 0x56, 0x78];
    let mut frame = Vec::with_capacity(14 + payload.len());
    frame.push(0x81);
    if payload.len() < 126 {
        frame.push(0x80 | (payload.len() as u8));
    } else {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    }
    frame.extend_from_slice(&mask);
    for (i, &b) in payload.iter().enumerate() {
        frame.push(b ^ mask[i & 3]);
    }
    stream.write_all(&frame).await.unwrap();
}

async fn ws_read_frame(stream: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 2];
    if stream.read_exact(&mut hdr).await.is_err() {
        return None;
    }
    let opcode = hdr[0] & 0x0F;
    let masked = (hdr[1] & 0x80) != 0;
    let mut len = (hdr[1] & 0x7F) as usize;
    if len == 126 {
        let mut ext = [0u8; 2];
        stream.read_exact(&mut ext).await.ok()?;
        len = u16::from_be_bytes(ext) as usize;
    } else if len == 127 {
        let mut ext = [0u8; 8];
        stream.read_exact(&mut ext).await.ok()?;
        len = usize::try_from(u64::from_be_bytes(ext)).ok()?;
    }
    let mask = if masked {
        let mut m = [0u8; 4];
        stream.read_exact(&mut m).await.ok()?;
        Some(m)
    } else {
        None
    };
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await.ok()?;
    if let Some(m) = mask {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= m[i & 3];
        }
    }
    Some((opcode, payload))
}

// ---------------------------------------------------------------------------
// Pairing happy path & negative security cases
// ---------------------------------------------------------------------------

#[tokio::test]
async fn qr_pop_sas_otp_pairing_happy_path_and_one_use_enforcement() {
    let fx = setup_fixture("pair_happy");
    let kp = P256Keypair::from_seed([0x51u8; 32]).unwrap();
    let (_dev_id, _ses_id, access, _refresh) =
        pair_and_confirm_new_device(&fx, OWNER_USER, &kp, "Phone-1").await;

    let (status, _) = get_json(&fx.router, "/api/v1/devices", &access).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn pair_rejects_expired_token_bad_pop_high_s_wrong_url_unsupported_platform_and_destroys_after_3_failures()
 {
    let fx = setup_fixture("pair_neg");
    let kp = P256Keypair::from_seed([0x52u8; 32]).unwrap();
    let other_kp = P256Keypair::from_seed([0x53u8; 32]).unwrap();

    // 1. Bootstrap token expires after 60 s.
    let exp_bundle = create_bootstrap(&fx, OWNER_USER);
    let _ = fx.clock.advance_millis(61_000);
    let sig_exp = sign_pair_pop(&kp, SERVER_URL, &exp_bundle.qr_payload.bootstrap_token);
    let (st, _) = post_json(
        &fx.router,
        "/api/v1/devices/pair",
        None,
        None,
        &json!({
            "v": 1,
            "bootstrap_token": exp_bundle.qr_payload.bootstrap_token,
            "device_pubkey_spki_b64": STANDARD.encode(kp.pubkey_spki_der()),
            "attestation_chain_b64": [],
            "pop_signature_es256": STANDARD.encode(sig_exp),
            "device_label": "Expired",
            "platform": "android",
            "server_url": SERVER_URL,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 2. Rejects high-S DER, wrong server_url, wyoming, ios.
    let neg_bundle = create_bootstrap(&fx, OWNER_USER);
    let tok = neg_bundle.qr_payload.bootstrap_token;
    let valid_sig = sign_pair_pop(&kp, SERVER_URL, &tok);
    let high_s_sig = negate_der_s_to_high_s(&valid_sig);

    for (label, sig_bytes, url, platform) in [
        ("high-s", high_s_sig, SERVER_URL, "android"),
        (
            "wrong-url",
            valid_sig.clone(),
            "https://evil.invalid:8443",
            "android",
        ),
        ("wyoming", valid_sig.clone(), SERVER_URL, "wyoming"),
        ("ios", valid_sig, SERVER_URL, "ios"),
    ] {
        let (st, _) = post_json(
            &fx.router,
            "/api/v1/devices/pair",
            None,
            None,
            &json!({
                "v": 1,
                "bootstrap_token": tok,
                "device_pubkey_spki_b64": STANDARD.encode(kp.pubkey_spki_der()),
                "attestation_chain_b64": [],
                "pop_signature_es256": STANDARD.encode(sig_bytes),
                "device_label": label,
                "platform": platform,
                "server_url": url,
            }),
        )
        .await;
        assert!(
            st.is_client_error(),
            "case {label} must return 4xx, got {st}"
        );
    }

    // 3. Max 3 failed attempts destroys bootstrap token even if 4th attempt is valid.
    let tries_bundle = create_bootstrap(&fx, OWNER_USER);
    let tries_tok = tries_bundle.qr_payload.bootstrap_token;
    for attempt in 0..3 {
        let bad_sig = sign_pair_pop(&other_kp, SERVER_URL, &tries_tok);
        let (st, _) = post_json(
            &fx.router,
            "/api/v1/devices/pair",
            None,
            None,
            &json!({
                "v": 1,
                "bootstrap_token": tries_tok,
                "device_pubkey_spki_b64": STANDARD.encode(kp.pubkey_spki_der()),
                "attestation_chain_b64": [],
                "pop_signature_es256": STANDARD.encode(bad_sig),
                "device_label": format!("bad-{attempt}"),
                "platform": "android",
                "server_url": SERVER_URL,
            }),
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
    }
    let good_sig_after_3 = sign_pair_pop(&kp, SERVER_URL, &tries_tok);
    let (st_4th, _) = post_json(
        &fx.router,
        "/api/v1/devices/pair",
        None,
        None,
        &json!({
            "v": 1,
            "bootstrap_token": tries_tok,
            "device_pubkey_spki_b64": STANDARD.encode(kp.pubkey_spki_der()),
            "attestation_chain_b64": [],
            "pop_signature_es256": STANDARD.encode(good_sig_after_3),
            "device_label": "too-late",
            "platform": "android",
            "server_url": SERVER_URL,
        }),
    )
    .await;
    assert_eq!(st_4th, StatusCode::UNAUTHORIZED);

    // 4. Atomic 1-use prevents pairing a second device with the same token.
    let one_use_bundle = create_bootstrap(&fx, OWNER_USER);
    let u_tok = one_use_bundle.qr_payload.bootstrap_token;
    let s1 = sign_pair_pop(&kp, SERVER_URL, &u_tok);
    let (st1, _) = post_json(
        &fx.router,
        "/api/v1/devices/pair",
        None,
        None,
        &json!({
            "v": 1,
            "bootstrap_token": u_tok,
            "device_pubkey_spki_b64": STANDARD.encode(kp.pubkey_spki_der()),
            "attestation_chain_b64": [],
            "pop_signature_es256": STANDARD.encode(s1),
            "device_label": "first",
            "platform": "android",
            "server_url": SERVER_URL,
        }),
    )
    .await;
    assert_eq!(st1, StatusCode::OK);
    let s2 = sign_pair_pop(&other_kp, SERVER_URL, &u_tok);
    let (st2, _) = post_json(
        &fx.router,
        "/api/v1/devices/pair",
        None,
        None,
        &json!({
            "v": 1,
            "bootstrap_token": u_tok,
            "device_pubkey_spki_b64": STANDARD.encode(other_kp.pubkey_spki_der()),
            "attestation_chain_b64": [],
            "pop_signature_es256": STANDARD.encode(s2),
            "device_label": "second",
            "platform": "android",
            "server_url": SERVER_URL,
        }),
    )
    .await;
    assert!(
        st2.is_client_error(),
        "reused bootstrap token must be rejected"
    );
}

#[tokio::test]
async fn pair_rate_limit_10_per_min_per_ip_returns_429() {
    let fx = setup_fixture("pair_rl");
    let mut got_429 = false;
    for i in 0..12 {
        let (st, _) = post_json(
            &fx.router,
            "/api/v1/devices/pair",
            None,
            None,
            &json!({
                "v": 1,
                "bootstrap_token": format!("invalid-tok-{i}"),
                "device_pubkey_spki_b64": STANDARD.encode(fx.owner_kp.pubkey_spki_der()),
                "attestation_chain_b64": [],
                "pop_signature_es256": STANDARD.encode([0u8; 64]),
                "device_label": format!("rl-{i}"),
                "platform": "android",
                "server_url": SERVER_URL,
            }),
        )
        .await;
        if st == StatusCode::TOO_MANY_REQUESTS {
            got_429 = true;
            break;
        }
    }
    assert!(
        got_429,
        "expected HTTP 429 after 10 pairing attempts/min/IP"
    );
}

#[tokio::test]
async fn confirm_sas_is_one_attempt_fail_closed_and_enforces_120s_otp_ttl() {
    let fx = setup_fixture("confirm_sas_neg");
    let kp = P256Keypair::from_seed([0x54u8; 32]).unwrap();
    let other_kp = P256Keypair::from_seed([0x55u8; 32]).unwrap();

    // Case A: Wrong OTP destroys token + OTP AND revokes pending device so valid retry MUST fail.
    for (case_name, wrong_kind) in [("wrong_otp", 0), ("wrong_sas", 1), ("wrong_pop", 2)] {
        let bundle = create_bootstrap(&fx, OWNER_USER);
        let btok = bundle.qr_payload.bootstrap_token;
        let pair_sig = sign_pair_pop(&kp, SERVER_URL, &btok);
        let (pst, pbody) = post_json(
            &fx.router,
            "/api/v1/devices/pair",
            None,
            None,
            &json!({
                "v": 1,
                "bootstrap_token": btok,
                "device_pubkey_spki_b64": STANDARD.encode(kp.pubkey_spki_der()),
                "attestation_chain_b64": [],
                "pop_signature_es256": STANDARD.encode(pair_sig),
                "device_label": case_name,
                "platform": "android",
                "server_url": SERVER_URL,
            }),
        )
        .await;
        assert_eq!(pst, StatusCode::OK);
        let dev_id = pbody["device_id"].as_str().unwrap();
        let good_sas = derive_sas_code_6(
            TENANT,
            &btok,
            SPKI_PRIMARY,
            &paseto_pubkey(&fx.seed),
            &audit_pubkey(&fx.seed),
            &kp.pubkey_spki_der(),
        );
        let good_otp = bundle.server_confirm_otp.as_str();
        let (bad_sas, bad_otp, bad_sig) = match wrong_kind {
            0 => (
                good_sas.clone(),
                "00000000".to_owned(),
                sign_confirm_sas_pop(&kp, dev_id, &btok, &good_sas, "00000000"),
            ),
            1 => (
                "000000".to_owned(),
                good_otp.to_owned(),
                sign_confirm_sas_pop(&kp, dev_id, &btok, "000000", good_otp),
            ),
            _ => (
                good_sas.clone(),
                good_otp.to_owned(),
                sign_confirm_sas_pop(&other_kp, dev_id, &btok, &good_sas, good_otp),
            ),
        };
        let (fst, _) = post_json(
            &fx.router,
            &format!("/api/v1/devices/{dev_id}/confirm-sas"),
            None,
            None,
            &json!({
                "v": 1,
                "bootstrap_token": btok,
                "sas_code_6": bad_sas,
                "server_confirm_otp": bad_otp,
                "pop_signature_es256": STANDARD.encode(bad_sig),
            }),
        )
        .await;
        assert_eq!(fst, StatusCode::UNAUTHORIZED, "case {case_name} must fail");

        // Retry with VALID credentials MUST fail because pending device & OTP are destroyed.
        let retry_sig = sign_confirm_sas_pop(&kp, dev_id, &btok, &good_sas, good_otp);
        let (rst, _) = post_json(
            &fx.router,
            &format!("/api/v1/devices/{dev_id}/confirm-sas"),
            None,
            None,
            &json!({
                "v": 1,
                "bootstrap_token": btok,
                "sas_code_6": good_sas,
                "server_confirm_otp": good_otp,
                "pop_signature_es256": STANDARD.encode(retry_sig),
            }),
        )
        .await;
        assert_eq!(
            rst,
            StatusCode::UNAUTHORIZED,
            "case {case_name} retry must fail closed"
        );
    }

    // Case B: OTP TTL 120 s expiry rejected.
    let exp_bundle = create_bootstrap(&fx, OWNER_USER);
    let e_tok = exp_bundle.qr_payload.bootstrap_token;
    let e_pair_sig = sign_pair_pop(&kp, SERVER_URL, &e_tok);
    let (epst, epbody) = post_json(
        &fx.router,
        "/api/v1/devices/pair",
        None,
        None,
        &json!({
            "v": 1,
            "bootstrap_token": e_tok,
            "device_pubkey_spki_b64": STANDARD.encode(kp.pubkey_spki_der()),
            "attestation_chain_b64": [],
            "pop_signature_es256": STANDARD.encode(e_pair_sig),
            "device_label": "otp-expired",
            "platform": "android",
            "server_url": SERVER_URL,
        }),
    )
    .await;
    assert_eq!(epst, StatusCode::OK);
    let e_dev = epbody["device_id"].as_str().unwrap();
    let e_sas = derive_sas_code_6(
        TENANT,
        &e_tok,
        SPKI_PRIMARY,
        &paseto_pubkey(&fx.seed),
        &audit_pubkey(&fx.seed),
        &kp.pubkey_spki_der(),
    );
    let e_otp = exp_bundle.server_confirm_otp.as_str();
    let _ = fx.clock.advance_millis(121_000);
    let e_sig = sign_confirm_sas_pop(&kp, e_dev, &e_tok, &e_sas, e_otp);
    let (est, _) = post_json(
        &fx.router,
        &format!("/api/v1/devices/{e_dev}/confirm-sas"),
        None,
        None,
        &json!({
            "v": 1,
            "bootstrap_token": e_tok,
            "sas_code_6": e_sas,
            "server_confirm_otp": e_otp,
            "pop_signature_es256": STANDARD.encode(e_sig),
        }),
    )
    .await;
    assert_eq!(est, StatusCode::UNAUTHORIZED);
}

// ---------------------------------------------------------------------------
// POST /api/v1/auth/refresh
// ---------------------------------------------------------------------------

#[tokio::test]
async fn auth_refresh_rotates_tokens_and_detects_reuse_revoking_entire_family() {
    let fx = setup_fixture("refresh_flow");
    let kp = P256Keypair::from_seed([0x61u8; 32]).unwrap();
    let (dev_id, ses1, _access1, refresh1) =
        pair_and_confirm_new_device(&fx, OWNER_USER, &kp, "RefreshPhone").await;

    // 1. Happy-path refresh rotation.
    let _ = fx.clock.advance_millis(30_000);
    let ts1 = now_secs(fx.clock.as_ref());
    let pop1 = sign_refresh_pop(&kp, &dev_id, &ses1, &refresh1, ts1);
    let (st1, body1) = post_json(
        &fx.router,
        "/api/v1/auth/refresh",
        None,
        None,
        &json!({
            "v": 1,
            "device_id": dev_id,
            "refresh_token": refresh1,
            "client_timestamp": ts1,
            "client_signature_es256": STANDARD.encode(pop1),
        }),
    )
    .await;
    assert_eq!(st1, StatusCode::OK, "refresh failed: {body1}");
    let access2 = body1["access_token_paseto"].as_str().unwrap().to_owned();
    let refresh2 = body1["refresh_token"].as_str().unwrap().to_owned();
    let ses2 = body1["session_id"].as_str().unwrap().to_owned();
    assert_ne!(refresh1, refresh2);
    assert_ne!(ses1, ses2);
    assert_eq!(body1["expires_in_secs"], 900);

    let (lst, _) = get_json(&fx.router, "/api/v1/devices", &access2).await;
    assert_eq!(lst, StatusCode::OK);

    // 2. Refresh token reuse detection: replay refresh1 -> 401 AND revokes entire family.
    let ts_reuse = now_secs(fx.clock.as_ref());
    let pop_reuse = sign_refresh_pop(&kp, &dev_id, &ses1, &refresh1, ts_reuse);
    let (st_reuse, _) = post_json(
        &fx.router,
        "/api/v1/auth/refresh",
        None,
        None,
        &json!({
            "v": 1,
            "device_id": dev_id,
            "refresh_token": refresh1,
            "client_timestamp": ts_reuse,
            "client_signature_es256": STANDARD.encode(pop_reuse),
        }),
    )
    .await;
    assert_eq!(st_reuse, StatusCode::UNAUTHORIZED);

    // Newer refresh2 from the SAME token family MUST now be rejected.
    let pop2 = sign_refresh_pop(&kp, &dev_id, &ses2, &refresh2, ts_reuse);
    let (st_after, _) = post_json(
        &fx.router,
        "/api/v1/auth/refresh",
        None,
        None,
        &json!({
            "v": 1,
            "device_id": dev_id,
            "refresh_token": refresh2,
            "client_timestamp": ts_reuse,
            "client_signature_es256": STANDARD.encode(pop2),
        }),
    )
    .await;
    assert_eq!(st_after, StatusCode::UNAUTHORIZED);

    // Active access2 session from the compromised family is also rejected (403 access-revoked).
    let (lst_rev, _) = get_json(&fx.router, "/api/v1/devices", &access2).await;
    assert_eq!(lst_rev, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn auth_refresh_rejects_skew_high_s_expired_revoked_and_rate_limit() {
    let fx = setup_fixture("refresh_neg");
    let kp = P256Keypair::from_seed([0x62u8; 32]).unwrap();
    let (dev_id, ses_id, _access, refresh) =
        pair_and_confirm_new_device(&fx, OWNER_USER, &kp, "RefNeg").await;

    // 1. Skew > 300 s rejected.
    let bad_ts = now_secs(fx.clock.as_ref()) + 301;
    let pop_skew = sign_refresh_pop(&kp, &dev_id, &ses_id, &refresh, bad_ts);
    let (st_skew, _) = post_json(
        &fx.router,
        "/api/v1/auth/refresh",
        None,
        None,
        &json!({
            "v": 1,
            "device_id": dev_id,
            "refresh_token": refresh,
            "client_timestamp": bad_ts,
            "client_signature_es256": STANDARD.encode(pop_skew),
        }),
    )
    .await;
    assert_eq!(st_skew, StatusCode::UNAUTHORIZED);

    // 2. High-S signature rejected.
    let ok_ts = now_secs(fx.clock.as_ref());
    let good_pop = sign_refresh_pop(&kp, &dev_id, &ses_id, &refresh, ok_ts);
    let high_s_pop = negate_der_s_to_high_s(&good_pop);
    let (st_hs, _) = post_json(
        &fx.router,
        "/api/v1/auth/refresh",
        None,
        None,
        &json!({
            "v": 1,
            "device_id": dev_id,
            "refresh_token": refresh,
            "client_timestamp": ok_ts,
            "client_signature_es256": STANDARD.encode(high_s_pop),
        }),
    )
    .await;
    assert_eq!(st_hs, StatusCode::UNAUTHORIZED);

    // 3. Rate limit > 30 valid PoP-signed refresh requests/min/device returns 429
    //    before the 60/min/IP cap triggers.
    let mut got_429 = false;
    let mut current_refresh = refresh.clone();
    let mut current_ses = ses_id.clone();
    for _ in 0..32 {
        let loop_pop = sign_refresh_pop(&kp, &dev_id, &current_ses, &current_refresh, ok_ts);
        let (st_rl, body_rl) = post_json(
            &fx.router,
            "/api/v1/auth/refresh",
            None,
            None,
            &json!({
                "v": 1,
                "device_id": dev_id,
                "refresh_token": current_refresh,
                "client_timestamp": ok_ts,
                "client_signature_es256": STANDARD.encode(&loop_pop),
            }),
        )
        .await;
        if st_rl == StatusCode::TOO_MANY_REQUESTS {
            got_429 = true;
            break;
        }
        assert_eq!(
            st_rl,
            StatusCode::OK,
            "unexpected refresh status: {body_rl}"
        );
        current_refresh = body_rl["refresh_token"].as_str().unwrap().to_owned();
        current_ses = body_rl["session_id"].as_str().unwrap().to_owned();
    }
    assert!(
        got_429,
        "expected HTTP 429 after 30 valid refresh attempts/min/device"
    );

    // 4. Advance past 30-day refresh expiry -> 401.
    let _ = fx.clock.advance_millis(31 * 86_400_000);
    let exp_ts = now_secs(fx.clock.as_ref());
    let exp_pop = sign_refresh_pop(&kp, &dev_id, &ses_id, &refresh, exp_ts);
    let (st_exp, _) = post_json(
        &fx.router,
        "/api/v1/auth/refresh",
        None,
        None,
        &json!({
            "v": 1,
            "device_id": dev_id,
            "refresh_token": refresh,
            "client_timestamp": exp_ts,
            "client_signature_es256": STANDARD.encode(exp_pop),
        }),
    )
    .await;
    assert_eq!(st_exp, StatusCode::UNAUTHORIZED);

    // 5. Revoked device rejected on refresh.
    let kp2 = P256Keypair::from_seed([0x63u8; 32]).unwrap();
    let (dev2, ses2, _acc2, ref2) =
        pair_and_confirm_new_device(&fx, OWNER_USER, &kp2, "RevRef").await;
    let owner_tok = issue_token(
        &fx.seed,
        OWNER_USER,
        OWNER_DEV,
        OWNER_SES,
        fx.clock.as_ref(),
    );
    let (rst, _) = post_json(
        &fx.router,
        &format!("/api/v1/devices/{dev2}/revoke"),
        Some(&owner_tok),
        Some("idem-rev-for-ref"),
        &json!({ "v": 1, "reason_code": "user_lost_device" }),
    )
    .await;
    assert_eq!(rst, StatusCode::OK);
    let ts_rev = now_secs(fx.clock.as_ref());
    let pop_rev = sign_refresh_pop(&kp2, &dev2, &ses2, &ref2, ts_rev);
    let (st_rev, _) = post_json(
        &fx.router,
        "/api/v1/auth/refresh",
        None,
        None,
        &json!({
            "v": 1,
            "device_id": dev2,
            "refresh_token": ref2,
            "client_timestamp": ts_rev,
            "client_signature_es256": STANDARD.encode(pop_rev),
        }),
    )
    .await;
    assert_eq!(st_rev, StatusCode::UNAUTHORIZED);
}

// ---------------------------------------------------------------------------
// GET /api/v1/devices
// ---------------------------------------------------------------------------

#[tokio::test]
async fn list_devices_enforces_rbac_and_cursor_pagination() {
    let fx = setup_fixture("list_rbac");
    let owner_tok = issue_token(
        &fx.seed,
        OWNER_USER,
        OWNER_DEV,
        OWNER_SES,
        fx.clock.as_ref(),
    );
    let admin_tok = issue_token(
        &fx.seed,
        ADMIN_USER,
        ADMIN_DEV,
        ADMIN_SES,
        fx.clock.as_ref(),
    );
    let member_tok = issue_token(
        &fx.seed,
        MEMBER_USER,
        MEMBER_DEV,
        MEMBER_SES,
        fx.clock.as_ref(),
    );

    // OWNER sees all 3 devices across 2 pages (limit=2).
    let (s1, p1) = get_json(&fx.router, "/api/v1/devices?limit=2", &owner_tok).await;
    assert_eq!(s1, StatusCode::OK);
    assert_eq!(p1["devices"].as_array().unwrap().len(), 2);
    let cur = p1["next_cursor"].as_str().expect("next_cursor present");
    let (s2, p2) = get_json(
        &fx.router,
        &format!("/api/v1/devices?limit=2&cursor={cur}"),
        &owner_tok,
    )
    .await;
    assert_eq!(s2, StatusCode::OK);
    assert_eq!(p2["devices"].as_array().unwrap().len(), 1);
    assert!(p2["next_cursor"].is_null());

    // ADMIN sees all 3 tenant devices.
    let (sa, pa) = get_json(&fx.router, "/api/v1/devices", &admin_tok).await;
    assert_eq!(sa, StatusCode::OK);
    assert_eq!(pa["devices"].as_array().unwrap().len(), 3);

    // MEMBER sees ONLY their own device.
    let (sm, pm) = get_json(&fx.router, "/api/v1/devices", &member_tok).await;
    assert_eq!(sm, StatusCode::OK);
    let m_devs = pm["devices"].as_array().unwrap();
    assert_eq!(m_devs.len(), 1);
    assert_eq!(m_devs[0]["device_id"], MEMBER_DEV);
}

// ---------------------------------------------------------------------------
// POST /api/v1/devices/{id}/rotate-key
// ---------------------------------------------------------------------------

#[tokio::test]
async fn rotate_key_requires_idempotency_same_device_dual_es256_and_switches_refresh_key() {
    let fx = setup_fixture("rotate_key");
    let old_kp = P256Keypair::from_seed([0x71u8; 32]).unwrap();
    let new_kp = P256Keypair::from_seed([0x72u8; 32]).unwrap();
    let (dev_id, ses_id, access, refresh) =
        pair_and_confirm_new_device(&fx, OWNER_USER, &old_kp, "RotKeyDev").await;

    let ts = now_secs(fx.clock.as_ref());
    let old_spki_sha = hex::encode(Sha256::digest(old_kp.pubkey_spki_der()));
    let new_spki_sha = hex::encode(Sha256::digest(new_kp.pubkey_spki_der()));
    let signing_val = json!({
        "v": 1,
        "tenant_id": TENANT,
        "device_id": dev_id,
        "old_pubkey_spki_sha256": old_spki_sha,
        "new_pubkey_spki_sha256": new_spki_sha,
        "attestation_challenge_hex": "",
        "client_timestamp": ts,
    });
    let out_sig = sign_domain_jcs_es256(&old_kp, tags::ROTATE_KEY, &signing_val).unwrap();
    let in_sig = sign_domain_jcs_es256(&new_kp, tags::ROTATE_KEY, &signing_val).unwrap();
    let req_body = json!({
        "v": 1,
        "new_device_pubkey_spki_b64": STANDARD.encode(new_kp.pubkey_spki_der()),
        "attestation_chain_b64": [],
        "outgoing_signature_es256": STANDARD.encode(&out_sig),
        "incoming_signature_es256": STANDARD.encode(&in_sig),
        "client_timestamp": ts,
    });

    // 1. Missing Idempotency-Key -> 400.
    let (st_no_idem, _) = post_json(
        &fx.router,
        &format!("/api/v1/devices/{dev_id}/rotate-key"),
        Some(&access),
        None,
        &req_body,
    )
    .await;
    assert_eq!(st_no_idem, StatusCode::BAD_REQUEST);

    // 2. Different device caller -> 403.
    let other_tok = issue_token(
        &fx.seed,
        OWNER_USER,
        OWNER_DEV,
        OWNER_SES,
        fx.clock.as_ref(),
    );
    let (st_wrong_caller, _) = post_json(
        &fx.router,
        &format!("/api/v1/devices/{dev_id}/rotate-key"),
        Some(&other_tok),
        Some("idem-rot-wrong-dev"),
        &req_body,
    )
    .await;
    assert_eq!(st_wrong_caller, StatusCode::FORBIDDEN);

    // 3. Same key rejected.
    let same_val = json!({
        "v": 1,
        "tenant_id": TENANT,
        "device_id": dev_id,
        "old_pubkey_spki_sha256": old_spki_sha,
        "new_pubkey_spki_sha256": old_spki_sha,
        "attestation_challenge_hex": "",
        "client_timestamp": ts,
    });
    let same_sig = sign_domain_jcs_es256(&old_kp, tags::ROTATE_KEY, &same_val).unwrap();
    let (st_same, _) = post_json(
        &fx.router,
        &format!("/api/v1/devices/{dev_id}/rotate-key"),
        Some(&access),
        Some("idem-rot-same"),
        &json!({
            "v": 1,
            "new_device_pubkey_spki_b64": STANDARD.encode(old_kp.pubkey_spki_der()),
            "attestation_chain_b64": [],
            "outgoing_signature_es256": STANDARD.encode(&same_sig),
            "incoming_signature_es256": STANDARD.encode(&same_sig),
            "client_timestamp": ts,
        }),
    )
    .await;
    assert!(st_same.is_client_error());

    // 4. Timestamp skew > 300 s rejected.
    let skew_ts = ts + 301;
    let skew_val = json!({
        "v": 1,
        "tenant_id": TENANT,
        "device_id": dev_id,
        "old_pubkey_spki_sha256": old_spki_sha,
        "new_pubkey_spki_sha256": new_spki_sha,
        "attestation_challenge_hex": "",
        "client_timestamp": skew_ts,
    });
    let (st_skew, _) = post_json(
        &fx.router,
        &format!("/api/v1/devices/{dev_id}/rotate-key"),
        Some(&access),
        Some("idem-rot-skew"),
        &json!({
            "v": 1,
            "new_device_pubkey_spki_b64": STANDARD.encode(new_kp.pubkey_spki_der()),
            "attestation_chain_b64": [],
            "outgoing_signature_es256": STANDARD.encode(sign_domain_jcs_es256(&old_kp, tags::ROTATE_KEY, &skew_val).unwrap()),
            "incoming_signature_es256": STANDARD.encode(sign_domain_jcs_es256(&new_kp, tags::ROTATE_KEY, &skew_val).unwrap()),
            "client_timestamp": skew_ts,
        }),
    )
    .await;
    assert_eq!(st_skew, StatusCode::UNAUTHORIZED);

    // 5. Single signature (bad incoming sig) rejected.
    let (st_single, _) = post_json(
        &fx.router,
        &format!("/api/v1/devices/{dev_id}/rotate-key"),
        Some(&access),
        Some("idem-rot-single"),
        &json!({
            "v": 1,
            "new_device_pubkey_spki_b64": STANDARD.encode(new_kp.pubkey_spki_der()),
            "attestation_chain_b64": [],
            "outgoing_signature_es256": STANDARD.encode(&out_sig),
            "incoming_signature_es256": STANDARD.encode(&out_sig),
            "client_timestamp": ts,
        }),
    )
    .await;
    assert_eq!(st_single, StatusCode::UNAUTHORIZED);

    // 6. Valid dual ES256 rotates key and resets CRL status.
    let (st_ok, ok_body) = post_json(
        &fx.router,
        &format!("/api/v1/devices/{dev_id}/rotate-key"),
        Some(&access),
        Some("idem-rot-ok"),
        &req_body,
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK, "rotate-key failed: {ok_body}");
    assert_eq!(ok_body["crl_verification_status"], "UNVERIFIED_OFFLINE");

    // Subsequent /auth/refresh signed with OLD key fails; NEW key succeeds.
    let old_pop = sign_refresh_pop(&old_kp, &dev_id, &ses_id, &refresh, ts);
    let (st_old_ref, _) = post_json(
        &fx.router,
        "/api/v1/auth/refresh",
        None,
        None,
        &json!({
            "v": 1,
            "device_id": dev_id,
            "refresh_token": refresh,
            "client_timestamp": ts,
            "client_signature_es256": STANDARD.encode(old_pop),
        }),
    )
    .await;
    assert_eq!(st_old_ref, StatusCode::UNAUTHORIZED);

    let new_pop = sign_refresh_pop(&new_kp, &dev_id, &ses_id, &refresh, ts);
    let (st_new_ref, _) = post_json(
        &fx.router,
        "/api/v1/auth/refresh",
        None,
        None,
        &json!({
            "v": 1,
            "device_id": dev_id,
            "refresh_token": refresh,
            "client_timestamp": ts,
            "client_signature_es256": STANDARD.encode(new_pop),
        }),
    )
    .await;
    assert_eq!(st_new_ref, StatusCode::OK);
}

// ---------------------------------------------------------------------------
// POST /api/v1/devices/{id}/revoke
// ---------------------------------------------------------------------------

#[tokio::test]
async fn revoke_device_enforces_idempotency_reason_code_rbac_and_revocation_cache() {
    let fx = setup_fixture("revoke_rbac");
    let owner_tok = issue_token(
        &fx.seed,
        OWNER_USER,
        OWNER_DEV,
        OWNER_SES,
        fx.clock.as_ref(),
    );
    let admin_tok = issue_token(
        &fx.seed,
        ADMIN_USER,
        ADMIN_DEV,
        ADMIN_SES,
        fx.clock.as_ref(),
    );
    let member_tok = issue_token(
        &fx.seed,
        MEMBER_USER,
        MEMBER_DEV,
        MEMBER_SES,
        fx.clock.as_ref(),
    );

    // 1. Missing Idempotency-Key -> 400.
    let (st_no_idem, _) = post_json(
        &fx.router,
        &format!("/api/v1/devices/{MEMBER_DEV}/revoke"),
        Some(&owner_tok),
        None,
        &json!({ "v": 1, "reason_code": "user_lost_device" }),
    )
    .await;
    assert_eq!(st_no_idem, StatusCode::BAD_REQUEST);

    // 2. Invalid reason_code -> 400 or 422.
    let (st_bad_reason, _) = post_json(
        &fx.router,
        &format!("/api/v1/devices/{MEMBER_DEV}/revoke"),
        Some(&owner_tok),
        Some("idem-bad-reason"),
        &json!({ "v": 1, "reason_code": "arbitrary_unlisted_reason" }),
    )
    .await;
    assert!(
        matches!(
            st_bad_reason,
            StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY
        ),
        "unexpected status {st_bad_reason}"
    );

    // 3. ADMIN CANNOT revoke OWNER's device -> 403.
    let (st_adm_own, _) = post_json(
        &fx.router,
        &format!("/api/v1/devices/{OWNER_DEV}/revoke"),
        Some(&admin_tok),
        Some("idem-adm-own"),
        &json!({ "v": 1, "reason_code": "compromised" }),
    )
    .await;
    assert_eq!(st_adm_own, StatusCode::FORBIDDEN);

    // 4. MEMBER CANNOT revoke another user's device -> 403.
    let (st_mem_adm, _) = post_json(
        &fx.router,
        &format!("/api/v1/devices/{ADMIN_DEV}/revoke"),
        Some(&member_tok),
        Some("idem-mem-adm"),
        &json!({ "v": 1, "reason_code": "user_lost_device" }),
    )
    .await;
    assert_eq!(st_mem_adm, StatusCode::FORBIDDEN);

    // 5. OWNER revokes MEMBER's device -> 200 and RevocationCache blocks MEMBER's token immediately.
    let (st_ok, _) = post_json(
        &fx.router,
        &format!("/api/v1/devices/{MEMBER_DEV}/revoke"),
        Some(&owner_tok),
        Some("idem-own-mem"),
        &json!({ "v": 1, "reason_code": "user_lost_device" }),
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK);

    let (st_after, _) = get_json(&fx.router, "/api/v1/devices", &member_tok).await;
    assert_eq!(st_after, StatusCode::FORBIDDEN);
}

// ---------------------------------------------------------------------------
// Live loopback WebSocket < 500 ms revocation barge-in
// ---------------------------------------------------------------------------

#[tokio::test]
async fn idle_websocket_receives_close_1008_within_500ms_on_device_revoke() {
    let fx = setup_fixture("ws_barge_in");
    let owner_tok = issue_token(
        &fx.seed,
        OWNER_USER,
        OWNER_DEV,
        OWNER_SES,
        fx.clock.as_ref(),
    );
    let member_tok = issue_token(
        &fx.seed,
        MEMBER_USER,
        MEMBER_DEV,
        MEMBER_SES,
        fx.clock.as_ref(),
    );

    let (t_st, t_body) = post_json(
        &fx.router,
        "/api/v1/ws/ticket",
        Some(&member_tok),
        None,
        &json!({}),
    )
    .await;
    assert_eq!(t_st, StatusCode::OK);
    let ticket = t_body["ticket"].as_str().unwrap();

    let addr = spawn_loopback_server(fx.router.clone()).await;
    let mut ws = ws_handshake(addr, "/api/v1/ws").await;
    ws_send_text(
        &mut ws,
        &json!({"v": 1, "type": "auth", "ticket": ticket}).to_string(),
    )
    .await;

    // Verify socket is authenticated and live before revocation.
    ws_send_text(&mut ws, &json!({"v": 1, "type": "ping"}).to_string()).await;
    let (op, pong) = tokio::time::timeout(Duration::from_secs(2), ws_read_frame(&mut ws))
        .await
        .expect("pong timeout")
        .expect("pong frame");
    assert_eq!(op, 0x1);
    assert!(String::from_utf8_lossy(&pong).contains("pong"));

    // Now revoke MEMBER's device while WebSocket stays completely IDLE.
    let (rev_st, _) = post_json(
        &fx.router,
        &format!("/api/v1/devices/{MEMBER_DEV}/revoke"),
        Some(&owner_tok),
        Some("idem-ws-barge-in"),
        &json!({ "v": 1, "reason_code": "compromised" }),
    )
    .await;
    assert_eq!(rev_st, StatusCode::OK);

    // Must receive RFC 6455 Close frame 1008 ("access revoked") well under 500 ms.
    let (close_op, close_payload) =
        tokio::time::timeout(Duration::from_millis(500), ws_read_frame(&mut ws))
            .await
            .expect("idle WS must be disconnected within 500 ms of device revoke")
            .expect("expected Close frame");
    assert_eq!(close_op, 0x8, "expected Close opcode 0x8");
    assert!(close_payload.len() >= 2);
    let code = u16::from_be_bytes([close_payload[0], close_payload[1]]);
    let reason = String::from_utf8_lossy(&close_payload[2..]);
    assert_eq!(
        code, 1008,
        "expected Close code 1008, got {code} ({reason})"
    );
    assert!(
        reason.contains("access revoked"),
        "expected 'access revoked' reason, got '{reason}'"
    );
}

// ---------------------------------------------------------------------------
// Gate 3A Security Audit Regression Tests (H-1, H-2, H-3, M-1, M-3, M-5, L-1, L-5, L-6)
// ---------------------------------------------------------------------------

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xFF {
        vec![0x81, len as u8]
    } else {
        vec![0x82, (len >> 8) as u8, len as u8]
    }
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 3 + body.len());
    out.push(tag);
    out.extend_from_slice(&der_len(body.len()));
    out.extend_from_slice(body);
    out
}

/// Builds a minimal valid self-signed X.509 v3 DER certificate embedding `kp`'s SPKI.
fn build_self_signed_p256_cert_der(kp: &P256Keypair) -> Vec<u8> {
    // version [0] EXPLICIT INTEGER v3 (2)
    let version = der_tlv(0xA0, &der_tlv(0x02, &[0x02]));
    let serial = der_tlv(0x02, &[0x01]);
    // ecdsa-with-SHA256 OID: 1.2.840.10045.4.3.2
    let sig_alg = der_tlv(
        0x30,
        &[0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02],
    );
    // CN=nuka-test
    let cn_oid = [0x06, 0x03, 0x55, 0x04, 0x03];
    let mut atv = cn_oid.to_vec();
    atv.extend_from_slice(&der_tlv(0x0C, b"nuka-test"));
    let name = der_tlv(0x30, &der_tlv(0x31, &der_tlv(0x30, &atv)));
    let mut validity_body = der_tlv(0x17, b"260101000000Z");
    validity_body.extend_from_slice(&der_tlv(0x17, b"360101000000Z"));
    let validity = der_tlv(0x30, &validity_body);
    let spki = kp.pubkey_spki_der();

    let mut tbs_body = Vec::new();
    tbs_body.extend_from_slice(&version);
    tbs_body.extend_from_slice(&serial);
    tbs_body.extend_from_slice(&sig_alg);
    tbs_body.extend_from_slice(&name);
    tbs_body.extend_from_slice(&validity);
    tbs_body.extend_from_slice(&name);
    tbs_body.extend_from_slice(&spki);
    let tbs = der_tlv(0x30, &tbs_body);

    let digest: [u8; 32] = Sha256::digest(&tbs).into();
    let sig = kp.sign_digest_der_low_s(&digest).unwrap();
    let mut bit_str_body = Vec::with_capacity(1 + sig.len());
    bit_str_body.push(0x00);
    bit_str_body.extend_from_slice(&sig);
    let sig_bits = der_tlv(0x03, &bit_str_body);

    let mut cert_body = Vec::new();
    cert_body.extend_from_slice(&tbs);
    cert_body.extend_from_slice(&sig_alg);
    cert_body.extend_from_slice(&sig_bits);
    der_tlv(0x30, &cert_body)
}

#[tokio::test]
async fn h1_self_signed_attestation_stays_software_audit_and_oversized_chain_rejected() {
    let fx = setup_fixture("h1_attest");
    let kp = P256Keypair::from_seed([0x81u8; 32]).unwrap();
    let cert_der = build_self_signed_p256_cert_der(&kp);
    let cert_b64 = STANDARD.encode(&cert_der);

    // 1. Self-signed X.509 cert matching leaf SPKI MUST fail closed to SOFTWARE_AUDIT (never TEE).
    let b1 = create_bootstrap(&fx, OWNER_USER);
    let tok1 = b1.qr_payload.bootstrap_token;
    let sig1 = sign_pair_pop(&kp, SERVER_URL, &tok1);
    let (st1, body1) = post_json(
        &fx.router,
        "/api/v1/devices/pair",
        None,
        None,
        &json!({
            "v": 1,
            "bootstrap_token": tok1,
            "device_pubkey_spki_b64": STANDARD.encode(kp.pubkey_spki_der()),
            "attestation_chain_b64": [cert_b64.clone()],
            "pop_signature_es256": STANDARD.encode(sig1),
            "device_label": "SelfSigned",
            "platform": "android",
            "server_url": SERVER_URL,
        }),
    )
    .await;
    assert_eq!(st1, StatusCode::OK, "self-signed pair failed: {body1}");
    assert_eq!(body1["hardware_attestation_tier"], "SOFTWARE_AUDIT");

    // 2. Oversized chain (> 8 certs) is rejected with 401.
    let b2 = create_bootstrap(&fx, OWNER_USER);
    let tok2 = b2.qr_payload.bootstrap_token;
    let sig2 = sign_pair_pop(&kp, SERVER_URL, &tok2);
    let oversized: Vec<String> = vec![cert_b64.clone(); 9];
    let (st2, _) = post_json(
        &fx.router,
        "/api/v1/devices/pair",
        None,
        None,
        &json!({
            "v": 1,
            "bootstrap_token": tok2,
            "device_pubkey_spki_b64": STANDARD.encode(kp.pubkey_spki_der()),
            "attestation_chain_b64": oversized,
            "pop_signature_es256": STANDARD.encode(sig2),
            "device_label": "TooManyCerts",
            "platform": "android",
            "server_url": SERVER_URL,
        }),
    )
    .await;
    assert_eq!(st2, StatusCode::UNAUTHORIZED);

    // 3. Invalid non-leaf certificate in chain is rejected with 401.
    let b3 = create_bootstrap(&fx, OWNER_USER);
    let tok3 = b3.qr_payload.bootstrap_token;
    let sig3 = sign_pair_pop(&kp, SERVER_URL, &tok3);
    let (st3, _) = post_json(
        &fx.router,
        "/api/v1/devices/pair",
        None,
        None,
        &json!({
            "v": 1,
            "bootstrap_token": tok3,
            "device_pubkey_spki_b64": STANDARD.encode(kp.pubkey_spki_der()),
            "attestation_chain_b64": [cert_b64, STANDARD.encode(b"not-a-cert")],
            "pop_signature_es256": STANDARD.encode(sig3),
            "device_label": "BadIntermediate",
            "platform": "android",
            "server_url": SERVER_URL,
        }),
    )
    .await;
    assert_eq!(st3, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn h2_rotate_key_binds_and_validates_attestation_challenge_hex() {
    let fx = setup_fixture("h2_challenge");
    let old_kp = P256Keypair::from_seed([0x82u8; 32]).unwrap();
    let new_kp = P256Keypair::from_seed([0x83u8; 32]).unwrap();
    let (dev_id, _ses_id, access, _refresh) =
        pair_and_confirm_new_device(&fx, OWNER_USER, &old_kp, "ChalDev").await;
    let ts = now_secs(fx.clock.as_ref());
    let old_spki_sha = hex::encode(Sha256::digest(old_kp.pubkey_spki_der()));
    let new_spki_sha = hex::encode(Sha256::digest(new_kp.pubkey_spki_der()));

    // Invalid non-hex challenge -> 400.
    let (st_bad, _) = post_json(
        &fx.router,
        &format!("/api/v1/devices/{dev_id}/rotate-key"),
        Some(&access),
        Some("idem-ch-bad"),
        &json!({
            "v": 1,
            "new_device_pubkey_spki_b64": STANDARD.encode(new_kp.pubkey_spki_der()),
            "attestation_chain_b64": [],
            "outgoing_signature_es256": STANDARD.encode([0u8; 64]),
            "incoming_signature_es256": STANDARD.encode([0u8; 64]),
            "client_timestamp": ts,
            "attestation_challenge_hex": "not-valid-hex!",
        }),
    )
    .await;
    assert_eq!(st_bad, StatusCode::BAD_REQUEST);

    // Valid non-empty challenge must match signed JCS payload.
    let challenge = "deadbeef01234567";
    let wrong_val = json!({
        "v": 1,
        "tenant_id": TENANT,
        "device_id": dev_id,
        "old_pubkey_spki_sha256": old_spki_sha,
        "new_pubkey_spki_sha256": new_spki_sha,
        "attestation_challenge_hex": "",
        "client_timestamp": ts,
    });
    let (st_unbound, _) = post_json(
        &fx.router,
        &format!("/api/v1/devices/{dev_id}/rotate-key"),
        Some(&access),
        Some("idem-ch-unbound"),
        &json!({
            "v": 1,
            "new_device_pubkey_spki_b64": STANDARD.encode(new_kp.pubkey_spki_der()),
            "attestation_chain_b64": [],
            "outgoing_signature_es256": STANDARD.encode(sign_domain_jcs_es256(&old_kp, tags::ROTATE_KEY, &wrong_val).unwrap()),
            "incoming_signature_es256": STANDARD.encode(sign_domain_jcs_es256(&new_kp, tags::ROTATE_KEY, &wrong_val).unwrap()),
            "client_timestamp": ts,
            "attestation_challenge_hex": challenge,
        }),
    )
    .await;
    assert_eq!(st_unbound, StatusCode::UNAUTHORIZED);

    let bound_val = json!({
        "v": 1,
        "tenant_id": TENANT,
        "device_id": dev_id,
        "old_pubkey_spki_sha256": old_spki_sha,
        "new_pubkey_spki_sha256": new_spki_sha,
        "attestation_challenge_hex": challenge,
        "client_timestamp": ts,
    });
    let (st_ok, _) = post_json(
        &fx.router,
        &format!("/api/v1/devices/{dev_id}/rotate-key"),
        Some(&access),
        Some("idem-ch-ok"),
        &json!({
            "v": 1,
            "new_device_pubkey_spki_b64": STANDARD.encode(new_kp.pubkey_spki_der()),
            "attestation_chain_b64": [],
            "outgoing_signature_es256": STANDARD.encode(sign_domain_jcs_es256(&old_kp, tags::ROTATE_KEY, &bound_val).unwrap()),
            "incoming_signature_es256": STANDARD.encode(sign_domain_jcs_es256(&new_kp, tags::ROTATE_KEY, &bound_val).unwrap()),
            "client_timestamp": ts,
            "attestation_challenge_hex": challenge,
        }),
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK);
}

#[tokio::test]
async fn h3_pairing_qr_payload_contains_server_ed25519_pubkeys_and_audit_epoch() {
    let fx = setup_fixture("h3_qr_schema");
    let bundle = create_bootstrap(&fx, OWNER_USER);
    let qr = &bundle.qr_payload;
    assert_eq!(
        qr.server_ed25519_paseto_pubkey,
        STANDARD.encode(paseto_pubkey(&fx.seed))
    );
    assert_eq!(
        qr.server_ed25519_audit_pubkey,
        STANDARD.encode(audit_pubkey(&fx.seed))
    );
    assert_eq!(qr.audit_key_epoch, fx.state.pool.header().audit_key_epoch);
    assert!(!qr.expires_at.is_empty());
}

#[tokio::test]
async fn m1_bogus_bootstrap_token_with_v2_cannot_revoke_victim_pending_device() {
    let fx = setup_fixture("m1_dos");
    let kp = P256Keypair::from_seed([0x84u8; 32]).unwrap();
    let bundle = create_bootstrap(&fx, OWNER_USER);
    let btok = bundle.qr_payload.bootstrap_token.clone();
    let pair_sig = sign_pair_pop(&kp, SERVER_URL, &btok);
    let (pst, pbody) = post_json(
        &fx.router,
        "/api/v1/devices/pair",
        None,
        None,
        &json!({
            "v": 1,
            "bootstrap_token": btok,
            "device_pubkey_spki_b64": STANDARD.encode(kp.pubkey_spki_der()),
            "attestation_chain_b64": [],
            "pop_signature_es256": STANDARD.encode(pair_sig),
            "device_label": "VictimPending",
            "platform": "android",
            "server_url": SERVER_URL,
        }),
    )
    .await;
    assert_eq!(pst, StatusCode::OK);
    let victim_dev = pbody["device_id"].as_str().unwrap().to_owned();

    // Attacker sends bogus bootstrap_token + v=2 against victim's device_id -> 401 without revoking victim.
    let (att_st, _) = post_json(
        &fx.router,
        &format!("/api/v1/devices/{victim_dev}/confirm-sas"),
        None,
        None,
        &json!({
            "v": 2,
            "bootstrap_token": "bogus-attacker-token",
            "sas_code_6": "000000",
            "server_confirm_otp": "00000000",
            "pop_signature_es256": STANDARD.encode([0u8; 64]),
        }),
    )
    .await;
    assert_eq!(att_st, StatusCode::UNAUTHORIZED);

    // Victim can still confirm SAS normally with the real bootstrap token!
    let sas = derive_sas_code_6(
        TENANT,
        &btok,
        SPKI_PRIMARY,
        &paseto_pubkey(&fx.seed),
        &audit_pubkey(&fx.seed),
        &kp.pubkey_spki_der(),
    );
    let otp = bundle.server_confirm_otp.as_str();
    let sas_sig = sign_confirm_sas_pop(&kp, &victim_dev, &btok, &sas, otp);
    let (conf_st, conf_body) = post_json(
        &fx.router,
        &format!("/api/v1/devices/{victim_dev}/confirm-sas"),
        None,
        None,
        &json!({
            "v": 1,
            "bootstrap_token": btok,
            "sas_code_6": sas,
            "server_confirm_otp": otp,
            "pop_signature_es256": STANDARD.encode(sas_sig),
        }),
    )
    .await;
    assert_eq!(
        conf_st,
        StatusCode::OK,
        "victim confirm failed: {conf_body}"
    );
    assert_eq!(conf_body["pairing_state"], "ACTIVE");
}

#[tokio::test]
async fn m3_refresh_ip_cap_blocks_unauth_flood_without_affecting_api_bucket() {
    let fx = setup_fixture("m3_refresh_ip");
    let owner_tok = issue_token(
        &fx.seed,
        OWNER_USER,
        OWNER_DEV,
        OWNER_SES,
        fx.clock.as_ref(),
    );
    let ts = now_secs(fx.clock.as_ref());
    let mut got_429 = false;
    for _ in 0..65 {
        let (st, _) = post_json(
            &fx.router,
            "/api/v1/auth/refresh",
            None,
            None,
            &json!({
                "v": 1,
                "device_id": "nonexistent_dev",
                "refresh_token": "00".repeat(32),
                "client_timestamp": ts,
                "client_signature_es256": STANDARD.encode([0u8; 64]),
            }),
        )
        .await;
        if st == StatusCode::TOO_MANY_REQUESTS {
            got_429 = true;
            break;
        }
    }
    assert!(got_429, "expected 429 from refresh_ip cap");

    // Authenticated API bucket remains unaffected.
    let (api_st, _) = get_json(&fx.router, "/api/v1/devices", &owner_tok).await;
    assert_eq!(api_st, StatusCode::OK);
}

#[tokio::test]
async fn m5_auth_epoch_change_invalidates_pending_pair_and_confirm_sas() {
    let fx = setup_fixture("m5_epoch");
    let kp = P256Keypair::from_seed([0x85u8; 32]).unwrap();
    let vault_kek = derive_sqlcipher_vault_kek(&fx.seed, TENANT).unwrap();

    // Case A: epoch changes before /pair.
    let b1 = create_bootstrap(&fx, OWNER_USER);
    let tok1 = b1.qr_payload.bootstrap_token;
    let sig1 = sign_pair_pop(&kp, SERVER_URL, &tok1);
    fx.state
        .pool
        .update_vault_header_auth_epoch(&vault_kek, 2)
        .unwrap();
    let (st_pair, _) = post_json(
        &fx.router,
        "/api/v1/devices/pair",
        None,
        None,
        &json!({
            "v": 1,
            "bootstrap_token": tok1,
            "device_pubkey_spki_b64": STANDARD.encode(kp.pubkey_spki_der()),
            "attestation_chain_b64": [],
            "pop_signature_es256": STANDARD.encode(sig1),
            "device_label": "EpochPair",
            "platform": "android",
            "server_url": SERVER_URL,
        }),
    )
    .await;
    assert_eq!(st_pair, StatusCode::UNAUTHORIZED);

    // Case B: epoch changes between /pair and /confirm-sas.
    let b2 = create_bootstrap(&fx, OWNER_USER);
    let tok2 = b2.qr_payload.bootstrap_token;
    let payload2 = build_pair_payload(TENANT, SERVER_URL, 2, &tok2, &kp.pubkey_spki_der());
    let sig2 = kp
        .sign_digest_der_low_s(&Sha256::digest(&payload2).into())
        .unwrap();
    let (pst2, pbody2) = post_json(
        &fx.router,
        "/api/v1/devices/pair",
        None,
        None,
        &json!({
            "v": 1,
            "bootstrap_token": tok2,
            "device_pubkey_spki_b64": STANDARD.encode(kp.pubkey_spki_der()),
            "attestation_chain_b64": [],
            "pop_signature_es256": STANDARD.encode(sig2),
            "device_label": "EpochConfirm",
            "platform": "android",
            "server_url": SERVER_URL,
        }),
    )
    .await;
    assert_eq!(pst2, StatusCode::OK);
    let dev2 = pbody2["device_id"].as_str().unwrap().to_owned();
    let paseto_pk_e2 =
        SigningKey::from_bytes(&derive_server_ed25519_paseto_seed(&fx.seed, TENANT, 2).unwrap())
            .verifying_key()
            .to_bytes();
    let sas2 = derive_sas_code_6(
        TENANT,
        &tok2,
        SPKI_PRIMARY,
        &paseto_pk_e2,
        &audit_pubkey(&fx.seed),
        &kp.pubkey_spki_der(),
    );
    let otp2 = b2.server_confirm_otp.as_str();
    let sas_sig2 = sign_confirm_sas_pop(&kp, &dev2, &tok2, &sas2, otp2);

    fx.state
        .pool
        .update_vault_header_auth_epoch(&vault_kek, 3)
        .unwrap();
    let (conf_st, _) = post_json(
        &fx.router,
        &format!("/api/v1/devices/{dev2}/confirm-sas"),
        None,
        None,
        &json!({
            "v": 1,
            "bootstrap_token": tok2,
            "sas_code_6": sas2,
            "server_confirm_otp": otp2,
            "pop_signature_es256": STANDARD.encode(sas_sig2),
        }),
    )
    .await;
    assert_eq!(conf_st, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn l1_l5_l6_pair_idempotency_cursor_percent_decode_and_server_url_attempts() {
    let fx = setup_fixture("l1_l5_l6");
    let kp = P256Keypair::from_seed([0x86u8; 32]).unwrap();

    // L-1: Idempotency-Key replay returns cached 200 with identical device_id; conflict returns 409.
    let b = create_bootstrap(&fx, OWNER_USER);
    let tok = b.qr_payload.bootstrap_token;
    let sig = sign_pair_pop(&kp, SERVER_URL, &tok);
    let body = json!({
        "v": 1,
        "bootstrap_token": tok,
        "device_pubkey_spki_b64": STANDARD.encode(kp.pubkey_spki_der()),
        "attestation_chain_b64": [],
        "pop_signature_es256": STANDARD.encode(sig),
        "device_label": "IdemPair",
        "platform": "android",
        "server_url": SERVER_URL,
    });
    let (s1, r1) = post_json(
        &fx.router,
        "/api/v1/devices/pair",
        None,
        Some("idem-p-1"),
        &body,
    )
    .await;
    assert_eq!(s1, StatusCode::OK);
    let (s2, r2) = post_json(
        &fx.router,
        "/api/v1/devices/pair",
        None,
        Some("idem-p-1"),
        &body,
    )
    .await;
    assert_eq!(s2, StatusCode::OK);
    assert_eq!(r1["device_id"], r2["device_id"]);

    let mut diff_body = body.clone();
    diff_body["device_label"] = json!("DifferentLabel");
    let (sc, _) = post_json(
        &fx.router,
        "/api/v1/devices/pair",
        None,
        Some("idem-p-1"),
        &diff_body,
    )
    .await;
    assert_eq!(sc, StatusCode::CONFLICT);

    // L-5: Percent-encoded cursor (%3A, %7C) works; invalid %ZZ and %00 return 400.
    let owner_tok = issue_token(
        &fx.seed,
        OWNER_USER,
        OWNER_DEV,
        OWNER_SES,
        fx.clock.as_ref(),
    );
    let (lp1, pb1) = get_json(&fx.router, "/api/v1/devices?limit=2", &owner_tok).await;
    assert_eq!(lp1, StatusCode::OK);
    let raw_cur = pb1["next_cursor"].as_str().unwrap();
    let enc_cur = raw_cur.replace(':', "%3A").replace('|', "%7C");
    assert!(enc_cur.contains("%3A") && enc_cur.contains("%7C"));
    let (lp2, pb2) = get_json(
        &fx.router,
        &format!("/api/v1/devices?limit=2&cursor={enc_cur}"),
        &owner_tok,
    )
    .await;
    assert_eq!(lp2, StatusCode::OK, "encoded cursor failed: {pb2}");
    let (bad1, _) = get_json(&fx.router, "/api/v1/devices?cursor=%ZZ", &owner_tok).await;
    assert_eq!(bad1, StatusCode::BAD_REQUEST);
    let (bad2, _) = get_json(&fx.router, "/api/v1/devices?cursor=abc%00def", &owner_tok).await;
    assert_eq!(bad2, StatusCode::BAD_REQUEST);

    // L-6: 3 server_url mismatches destroy the bootstrap token.
    let b_url = create_bootstrap(&fx, OWNER_USER);
    let tok_url = b_url.qr_payload.bootstrap_token;
    let good_sig = sign_pair_pop(&kp, SERVER_URL, &tok_url);
    for _ in 0..3 {
        let (st_u, _) = post_json(
            &fx.router,
            "/api/v1/devices/pair",
            None,
            None,
            &json!({
                "v": 1,
                "bootstrap_token": tok_url,
                "device_pubkey_spki_b64": STANDARD.encode(kp.pubkey_spki_der()),
                "attestation_chain_b64": [],
                "pop_signature_es256": STANDARD.encode(&good_sig),
                "device_label": "BadUrl",
                "platform": "android",
                "server_url": "https://evil.invalid:8443",
            }),
        )
        .await;
        assert_eq!(st_u, StatusCode::UNAUTHORIZED);
    }
    let (st_after_3, _) = post_json(
        &fx.router,
        "/api/v1/devices/pair",
        None,
        None,
        &json!({
            "v": 1,
            "bootstrap_token": tok_url,
            "device_pubkey_spki_b64": STANDARD.encode(kp.pubkey_spki_der()),
            "attestation_chain_b64": [],
            "pop_signature_es256": STANDARD.encode(&good_sig),
            "device_label": "TooLateUrl",
            "platform": "android",
            "server_url": SERVER_URL,
        }),
    )
    .await;
    assert_eq!(st_after_3, StatusCode::UNAUTHORIZED);
}
