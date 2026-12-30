//! Gate 1 (TDD Red) Suite for Nuka v5.4.0 F1B Step 1 RAG HTTP + WebSocket endpoints:
//! - `AuditHttpState::with_rag_providers(embedder, reranker)`
//! - `POST /api/v1/rag/documents`
//! - `GET /api/v1/rag/documents`
//! - `POST /api/v1/rag/search`
//! - `DELETE /api/v1/rag/documents/{id}`
//! - OpenMetrics `/metrics` bounded route labels for `/api/v1/rag/documents` & `/api/v1/rag/search`
//! - WebSocket `chat.send` with `rag_enabled: true` returning `citations` in `chat.done` and
//!   propagating taint when tainted/CONFIDENTIAL chunks are retrieved.
//!
//! Strictly deterministic: `FakeClock`, `FakeLlmProvider`, `FakeEmbeddingProvider`,
//! `FakeRerankProvider`, loopback-only TCP (`127.0.0.1:0`), zero external network calls,
//! zero wall-clock calls, strict ASCII.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use http::{Request, StatusCode};
use http_body_util::BodyExt;
use nuka_adapters_sqlcipher::admin_ops::init_vault_tenant;
use nuka_adapters_sqlcipher::pool::{
    DEFAULT_HIGH_PRIORITY_CAPACITY, DEFAULT_LOW_PRIORITY_CAPACITY, DualStorageConfig,
    DualStoragePool,
};
use nuka_domain::revocation::RevocationCache;
use nuka_domain::{DeviceId, TenantId};
use nuka_infra_common::crypto::kdf::{derive_seed_512, derive_server_ed25519_paseto_seed};
use nuka_infra_common::crypto::paseto::{PasetoClaims, PasetoFooter, issue_paseto_v4_public};
use nuka_infra_common::crypto::signing::P256Keypair;
use nuka_ports::fakes::{FakeEmbeddingProvider, FakeLlmProvider, FakeRerankProvider};
use nuka_ports::{Clock, FakeClock};
use nuka_server::http::{AuditHttpState, build_server_router};
use rusqlite::params;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tower::ServiceExt;
use zeroize::Zeroizing;

const TEST_MNEMONIC_24: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
const BASE_UNIX_MILLIS: i64 = 1_798_200_000_000;
const TENANT: &str = "tnt_rag_http";
const OWNER_USER: &str = "usr_owner";
const MEMBER_USER: &str = "usr_member";
const OWNER_DEV: &str = "dev_owner_hw";
const MEMBER_DEV: &str = "dev_member_hw";
const OWNER_SES: &str = "ses_rag_owner";
const MEMBER_SES: &str = "ses_rag_member";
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
            "nuka_rag_http_{prefix}_{}_{seq}",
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

fn unit_embedding(dominant_dim: usize) -> Vec<f32> {
    let mut v = vec![0.0f32; 768];
    v[dominant_dim % 768] = 1.0f32;
    v
}

fn issue_token(
    seed_512: &[u8; 64],
    user_id: &str,
    device_id: &str,
    session_id: &str,
    clock: &dyn Clock,
) -> String {
    let paseto_seed = derive_server_ed25519_paseto_seed(seed_512, TENANT, 1).unwrap();
    let now_s = clock.now_unix_millis().div_euclid(1000);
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

fn assert_hardened_headers(headers: &http::HeaderMap) {
    assert_eq!(
        headers
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        headers.get("cache-control").and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        headers.get("referrer-policy").and_then(|v| v.to_str().ok()),
        Some("no-referrer")
    );
    assert!(headers.get("x-trace-id").is_some());
}

async fn read_json(resp: http::Response<axum::body::Body>) -> Value {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).expect("valid JSON body")
}

struct RagHttpFixture {
    _dir: TestTempDir,
    clock: Arc<FakeClock>,
    seed: [u8; 64],
    rev_cache: Arc<RevocationCache>,
    pool: Arc<DualStoragePool>,
    router: axum::Router,
}

fn setup_fixture(canned_llm: &str) -> RagHttpFixture {
    let dir = TestTempDir::new("http");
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
        "RAG HTTP Tenant",
        clock.as_ref(),
    )
    .unwrap();

    let owner_spki = P256Keypair::from_seed([0x11u8; 32])
        .unwrap()
        .pubkey_spki_der();
    let member_spki = P256Keypair::from_seed([0x22u8; 32])
        .unwrap()
        .pubkey_spki_der();
    pool.write_high_priority_sync(move |conn| {
        conn.execute(
            "INSERT INTO users(id, tenant_id, username_hmac, display_name_enc, role, active, created_at)
             VALUES (?1, ?2, 'hmac_member_rag', X'01', 'MEMBER', 1, ?3);",
            params![MEMBER_USER, TENANT, now],
        )?;
        conn.execute(
            "INSERT INTO devices(id, tenant_id, user_id, device_name_enc, platform, pairing_state, signing_alg, device_pubkey_spki, hardware_attestation_tier, crl_verification_status, host_spki_confirmed, created_at)
             VALUES
             (?1, ?3, ?4, X'01', 'android', 'ACTIVE', 'ES256_DER_LOW_S', ?5, 'STRONGBOX', 'VERIFIED_OFFLINE_CRL', 1, ?7),
             (?2, ?3, ?6, X'01', 'android', 'ACTIVE', 'ES256_DER_LOW_S', ?8, 'TEE', 'VERIFIED_OFFLINE_CRL', 1, ?7);",
            params![
                OWNER_DEV,
                MEMBER_DEV,
                TENANT,
                OWNER_USER,
                owner_spki,
                MEMBER_USER,
                now,
                member_spki,
            ],
        )?;
        Ok(())
    })
    .unwrap();

    let rev_cache = Arc::new(RevocationCache::new());
    rev_cache.set_tenant_auth_epoch(&TenantId::new(TENANT).unwrap(), 1);
    let llm = Arc::new(FakeLlmProvider::new("qwen3.5-4b", canned_llm));
    let embedder = Arc::new(FakeEmbeddingProvider::new(unit_embedding(5)));
    let reranker = Arc::new(FakeRerankProvider::new(vec![0.92; 16]));

    let state = Arc::new(
        AuditHttpState::new_zeroizing(
            pool.clone(),
            rev_cache.clone(),
            clock.clone(),
            TENANT.to_owned(),
            Zeroizing::new(seed),
        )
        .with_llm(llm)
        .with_rag_providers(embedder, reranker),
    );
    let router = build_server_router(state);
    RagHttpFixture {
        _dir: dir,
        clock,
        seed,
        rev_cache,
        pool,
        router,
    }
}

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
        assert!(n > 0);
        resp.extend_from_slice(&buf[..n]);
        if resp.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 101"));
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

async fn ws_read_json(stream: &mut TcpStream) -> Value {
    let mut hdr = [0u8; 2];
    stream.read_exact(&mut hdr).await.unwrap();
    let mut len = (hdr[1] & 0x7F) as usize;
    if len == 126 {
        let mut ext = [0u8; 2];
        stream.read_exact(&mut ext).await.unwrap();
        len = u16::from_be_bytes(ext) as usize;
    } else if len == 127 {
        let mut ext = [0u8; 8];
        stream.read_exact(&mut ext).await.unwrap();
        len = usize::try_from(u64::from_be_bytes(ext)).unwrap();
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await.unwrap();
    serde_json::from_slice(&payload).expect("valid WS JSON frame")
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn rag_endpoints_reject_unauthorized_and_revoked_tokens() {
    let fx = setup_fixture("ok");
    let endpoints = [
        ("POST", "/api/v1/rag/documents"),
        ("GET", "/api/v1/rag/documents"),
        ("POST", "/api/v1/rag/search"),
        ("DELETE", "/api/v1/rag/documents/doc_missing"),
    ];

    for (method, uri) in endpoints {
        let missing = fx
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing.status(), StatusCode::UNAUTHORIZED, "{method} {uri}");
        assert_hardened_headers(missing.headers());

        let invalid = fx
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("authorization", "Bearer v4.public.bad")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(invalid.status(), StatusCode::UNAUTHORIZED, "{method} {uri}");
    }

    let tok = issue_token(
        &fx.seed,
        OWNER_USER,
        OWNER_DEV,
        OWNER_SES,
        fx.clock.as_ref(),
    );
    fx.rev_cache
        .revoke_device(&DeviceId::new(OWNER_DEV).unwrap());
    let revoked = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/rag/documents")
                .header("authorization", format!("Bearer {tok}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(revoked.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn rag_e2e_ingest_list_search_delete_idempotency_idor_and_metrics() {
    let fx = setup_fixture("ok");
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

    let body = json!({
        "v": 1,
        "namespace": "personal",
        "data_classification": "PERSONAL",
        "source_module": "upload",
        "filename": "Guide.md",
        "content": "<!-- page: 1 -->\n# Sovereign AI\nNuka runs fully offline with encrypted RAG."
    });

    // Ingest with Idempotency-Key.
    let resp1 = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/rag/documents")
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("content-type", "application/json")
                .header("idempotency-key", "idem-rag-1")
                .body(axum::body::Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);
    assert_hardened_headers(resp1.headers());
    let doc1 = read_json(resp1).await;
    let doc_id = doc1["document_id"]
        .as_str()
        .expect("document_id")
        .to_owned();
    assert!(doc1["chunk_count"].as_u64().unwrap() >= 1);
    assert_eq!(doc1["is_ephemeral"], json!(false));

    // Exact replay returns identical document_id.
    let replay = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/rag/documents")
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("content-type", "application/json")
                .header("idempotency-key", "idem-rag-1")
                .body(axum::body::Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay.status(), StatusCode::OK);
    assert_eq!(read_json(replay).await["document_id"], json!(doc_id));

    // Conflicting body with same Idempotency-Key returns 409.
    let conflict_body = json!({
        "v": 1,
        "namespace": "personal",
        "data_classification": "PERSONAL",
        "filename": "Different.md",
        "content": "Different content"
    });
    let conflict = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/rag/documents")
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("content-type", "application/json")
                .header("idempotency-key", "idem-rag-1")
                .body(axum::body::Body::from(conflict_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(conflict.status(), StatusCode::CONFLICT);

    // Owner lists documents.
    let list_resp = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/rag/documents?limit=10")
                .header("authorization", format!("Bearer {owner_tok}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_resp.status(), StatusCode::OK);
    let listed = read_json(list_resp).await;
    assert_eq!(listed["items"].as_array().unwrap().len(), 1);
    assert_eq!(listed["items"][0]["document_id"], json!(doc_id));

    // Owner searches and gets citation [Guide.md | p.1 | s....].
    let search_req = json!({
        "v": 1,
        "query": "encrypted RAG",
        "namespaces": ["personal"],
        "max_results": 4
    });
    let search_resp = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/rag/search")
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(search_req.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(search_resp.status(), StatusCode::OK);
    let search_json = read_json(search_resp).await;
    let chunks = search_json["chunks"].as_array().expect("chunks array");
    assert_eq!(chunks.len(), 1);
    let label = chunks[0]["citation_label"]
        .as_str()
        .expect("citation_label");
    assert!(
        label.starts_with("[Guide.md | p.1 | s."),
        "unexpected citation label: {label}"
    );
    assert_eq!(search_json["effective_taint"], json!("clean"));

    // Cross-user IDOR: member sees empty list, 0 search hits, and 404 on delete.
    let member_list = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/rag/documents")
                .header("authorization", format!("Bearer {member_tok}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(member_list.status(), StatusCode::OK);
    assert_eq!(
        read_json(member_list).await["items"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    let member_search = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/rag/search")
                .header("authorization", format!("Bearer {member_tok}"))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(search_req.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(member_search.status(), StatusCode::OK);
    assert_eq!(
        read_json(member_search).await["chunks"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    let member_del = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/api/v1/rag/documents/{doc_id}"))
                .header("authorization", format!("Bearer {member_tok}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(member_del.status(), StatusCode::NOT_FOUND);

    // Owner forensic delete -> 200 deleted, then search returns 0 hits, second delete -> 404.
    let del_resp = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/api/v1/rag/documents/{doc_id}"))
                .header("authorization", format!("Bearer {owner_tok}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_resp.status(), StatusCode::OK);
    assert_eq!(read_json(del_resp).await["status"], json!("deleted"));

    let after_del = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/rag/search")
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(search_req.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(after_del.status(), StatusCode::OK);
    assert_eq!(
        read_json(after_del).await["chunks"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    let del_again = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/api/v1/rag/documents/{doc_id}"))
                .header("authorization", format!("Bearer {owner_tok}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_again.status(), StatusCode::NOT_FOUND);

    // OpenMetrics records bounded route labels (not /unmatched).
    let metrics_resp = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/metrics")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(metrics_resp.status(), StatusCode::OK);
    let metrics_text = String::from_utf8(
        metrics_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(metrics_text.contains(r#"route="/api/v1/rag/documents""#));
    assert!(metrics_text.contains(r#"route="/api/v1/rag/search""#));
}

#[tokio::test]
async fn terceros_ingest_requires_hmac_and_ttl_stores_ephemeral_and_taints_search() {
    let fx = setup_fixture("ok");
    let tok = issue_token(
        &fx.seed,
        OWNER_USER,
        OWNER_DEV,
        OWNER_SES,
        fx.clock.as_ref(),
    );

    let missing_fields = json!({
        "v": 1,
        "namespace": "terceros_temporal",
        "data_classification": "TERCEROS",
        "filename": "third_party.txt",
        "content": "External invoice content"
    });
    let bad = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/rag/documents")
                .header("authorization", format!("Bearer {tok}"))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(missing_fields.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad.status(), StatusCode::UNPROCESSABLE_ENTITY);

    let valid = json!({
        "v": 1,
        "namespace": "terceros_temporal",
        "data_classification": "TERCEROS",
        "filename": "third_party.txt",
        "content": "External invoice content",
        "subject_hmac": "hmac_third_party_42",
        "ttl_secs": 3600
    });
    let ok = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/rag/documents")
                .header("authorization", format!("Bearer {tok}"))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(valid.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);
    let doc = read_json(ok).await;
    assert_eq!(doc["is_ephemeral"], json!(true));
    assert_eq!(doc["is_tainted"], json!(true));

    let vault_docs: i64 = fx
        .pool
        .read_vault_interactive(|conn| {
            Ok(conn.query_row("SELECT COUNT(*) FROM documents;", [], |r| r.get(0))?)
        })
        .unwrap();
    assert_eq!(vault_docs, 0);

    let search = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/rag/search")
                .header("authorization", format!("Bearer {tok}"))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    json!({
                        "v": 1,
                        "query": "invoice",
                        "include_ephemeral": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(search.status(), StatusCode::OK);
    let sjson = read_json(search).await;
    assert_eq!(sjson["effective_taint"], json!("tainted"));
    assert_eq!(sjson["chunks"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn ws_chat_send_with_rag_enabled_returns_citations_and_propagates_taint() {
    let fx = setup_fixture("Summary from [SecretDoc.md | p.1 | s.chk_1].");
    let tok = issue_token(
        &fx.seed,
        OWNER_USER,
        OWNER_DEV,
        OWNER_SES,
        fx.clock.as_ref(),
    );

    // 1. Ingest a CONFIDENTIAL document.
    let ingest = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/rag/documents")
                .header("authorization", format!("Bearer {tok}"))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    json!({
                        "v": 1,
                        "namespace": "trabajo",
                        "data_classification": "CONFIDENTIAL",
                        "filename": "SecretDoc.md",
                        "content": "<!-- page: 1 -->\nConfidential architecture specification."
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ingest.status(), StatusCode::OK);

    // 2. Create a clean conversation.
    let conv_resp = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/conversations")
                .header("authorization", format!("Bearer {tok}"))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    json!({ "v": 1, "title": "RAG Chat" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(conv_resp.status(), StatusCode::OK);
    let conv_id = read_json(conv_resp).await["conversation_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // 3. Issue WS ticket and connect over loopback RFC 6455.
    let ticket_resp = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/ws/ticket")
                .header("authorization", format!("Bearer {tok}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ticket_resp.status(), StatusCode::OK);
    let ticket = read_json(ticket_resp).await["ticket"]
        .as_str()
        .unwrap()
        .to_owned();

    let addr = spawn_loopback_server(fx.router.clone()).await;
    let mut ws = ws_handshake(addr, "/api/v1/ws").await;
    ws_send_text(
        &mut ws,
        &json!({ "v": 1, "type": "auth", "ticket": ticket }).to_string(),
    )
    .await;
    ws_send_text(
        &mut ws,
        &json!({
            "v": 1,
            "type": "chat.send",
            "conversation_id": conv_id,
            "text": "architecture specification",
            "language": "en",
            "rag_enabled": true
        })
        .to_string(),
    )
    .await;

    let mut done_frame = None;
    for _ in 0..16 {
        let frame = ws_read_json(&mut ws).await;
        if frame["type"] == json!("chat.done") {
            done_frame = Some(frame);
            break;
        }
    }
    let done = done_frame.expect("expected chat.done frame");
    assert_eq!(done["is_tainted"], json!(true));
    let citations = done["citations"].as_array().expect("citations array");
    assert!(!citations.is_empty(), "expected at least one RAG citation");
    assert!(
        citations[0]["citation_label"]
            .as_str()
            .unwrap_or("")
            .starts_with("[SecretDoc.md | p.1 | s.")
    );
}

#[tokio::test]
async fn ws_chat_send_with_terceros_rag_spills_to_ephemeral_and_zero_plaintext_in_vault() {
    let sentinel = "TERCEROS_SENTINEL_9911";
    let fx = setup_fixture(&format!("Response quoting {sentinel}."));
    let tok = issue_token(
        &fx.seed,
        OWNER_USER,
        OWNER_DEV,
        OWNER_SES,
        fx.clock.as_ref(),
    );

    // 1. Ingest a TERCEROS document containing the unique sentinel string.
    let ingest = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/rag/documents")
                .header("authorization", format!("Bearer {tok}"))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    json!({
                        "v": 1,
                        "namespace": "terceros_temporal",
                        "data_classification": "TERCEROS",
                        "filename": "ThirdPartyNote.md",
                        "content": format!("<!-- page: 1 -->\nExternal record {sentinel}."),
                        "subject_hmac": "hmac_terceros_9911",
                        "ttl_secs": 3600
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ingest.status(), StatusCode::OK);

    // 2. Create a clean vault conversation.
    let conv_resp = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/conversations")
                .header("authorization", format!("Bearer {tok}"))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    json!({ "v": 1, "title": "Clean Vault Conv" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(conv_resp.status(), StatusCode::OK);
    let conv_id = read_json(conv_resp).await["conversation_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // 3. Issue WS ticket and send chat.send with rag_enabled + rag_include_ephemeral.
    let ticket_resp = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/ws/ticket")
                .header("authorization", format!("Bearer {tok}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ticket_resp.status(), StatusCode::OK);
    let ticket = read_json(ticket_resp).await["ticket"]
        .as_str()
        .unwrap()
        .to_owned();

    let addr = spawn_loopback_server(fx.router.clone()).await;
    let mut ws = ws_handshake(addr, "/api/v1/ws").await;
    ws_send_text(
        &mut ws,
        &json!({ "v": 1, "type": "auth", "ticket": ticket }).to_string(),
    )
    .await;
    ws_send_text(
        &mut ws,
        &json!({
            "v": 1,
            "type": "chat.send",
            "conversation_id": conv_id,
            "text": format!("Summarize {sentinel}"),
            "language": "en",
            "rag_enabled": true,
            "rag_include_ephemeral": true
        })
        .to_string(),
    )
    .await;

    let mut done_frame = None;
    for _ in 0..16 {
        let frame = ws_read_json(&mut ws).await;
        if frame["type"] == json!("chat.done") {
            done_frame = Some(frame);
            break;
        }
    }
    let done = done_frame.expect("expected chat.done frame");
    assert_eq!(done["is_tainted"], json!(true));
    let citations = done["citations"].as_array().expect("citations array");
    assert!(!citations.is_empty(), "expected at least one RAG citation");

    // 4. Verify ephemeral DB holds both turn messages and vault DB holds only COMMITTED markers.
    let ephem_count: i64 = fx
        .pool
        .with_ephemeral(|conn| {
            Ok(conn.query_row(
                "SELECT COUNT(*) FROM ephem_messages WHERE tenant_id = ?1 AND conversation_id = ?2;",
                params![TENANT, conv_id],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(
        ephem_count, 2,
        "expected user + assistant messages in ephem_messages"
    );

    let (vault_ua_count, vault_marker_states, vault_contains_sentinel): (i64, Vec<String>, bool) =
        fx.pool
            .read_vault_interactive(|conn| {
                let ua: i64 = conn.query_row(
                    "SELECT COUNT(*) FROM messages
                     WHERE tenant_id = ?1 AND conversation_id = ?2
                       AND role IN ('user', 'assistant');",
                    params![TENANT, conv_id],
                    |r| r.get(0),
                )?;
                let mut stmt = conn.prepare(
                    "SELECT role, COALESCE(spillover_state, ''), content_enc
                     FROM messages
                     WHERE tenant_id = ?1 AND conversation_id = ?2;",
                )?;
                let rows = stmt
                    .query_map(params![TENANT, conv_id], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, Vec<u8>>(2)?,
                        ))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                let mut states = Vec::new();
                let mut leaked = false;
                for (role, state, bytes) in rows {
                    assert_eq!(role, "system_marker");
                    states.push(state);
                    if bytes
                        .windows(sentinel.len())
                        .any(|w| w == sentinel.as_bytes())
                    {
                        leaked = true;
                    }
                }
                Ok((ua, states, leaked))
            })
            .unwrap();
    assert_eq!(
        vault_ua_count, 0,
        "TERCEROS turn must persist zero user/assistant rows in vault messages"
    );
    assert!(!vault_marker_states.is_empty());
    assert!(
        vault_marker_states.iter().all(|s| s == "COMMITTED"),
        "expected COMMITTED spillover markers, got {vault_marker_states:?}"
    );
    assert!(
        !vault_contains_sentinel,
        "vault messages must contain zero plaintext sentinel bytes"
    );
}

#[tokio::test]
async fn rag_search_and_ws_reject_more_than_two_namespaces() {
    let fx = setup_fixture("ok");
    let tok = issue_token(
        &fx.seed,
        OWNER_USER,
        OWNER_DEV,
        OWNER_SES,
        fx.clock.as_ref(),
    );

    let search_resp = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/rag/search")
                .header("authorization", format!("Bearer {tok}"))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    json!({
                        "v": 1,
                        "query": "amplification check",
                        "namespaces": ["personal", "personal", "personal"]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(search_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // WS chat.send also rejects > 2 rag_namespaces with an error frame.
    let conv_resp = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/conversations")
                .header("authorization", format!("Bearer {tok}"))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    json!({ "v": 1, "title": "NS Limit Conv" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(conv_resp.status(), StatusCode::OK);
    let conv_id = read_json(conv_resp).await["conversation_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let ticket_resp = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/ws/ticket")
                .header("authorization", format!("Bearer {tok}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let ticket = read_json(ticket_resp).await["ticket"]
        .as_str()
        .unwrap()
        .to_owned();

    let addr = spawn_loopback_server(fx.router.clone()).await;
    let mut ws = ws_handshake(addr, "/api/v1/ws").await;
    ws_send_text(
        &mut ws,
        &json!({ "v": 1, "type": "auth", "ticket": ticket }).to_string(),
    )
    .await;
    ws_send_text(
        &mut ws,
        &json!({
            "v": 1,
            "type": "chat.send",
            "conversation_id": conv_id,
            "text": "hello",
            "rag_enabled": true,
            "rag_namespaces": ["personal", "personal", "personal"]
        })
        .to_string(),
    )
    .await;
    let err_frame = ws_read_json(&mut ws).await;
    assert_eq!(err_frame["type"], json!("error"));
    assert_eq!(err_frame["code"], json!("too_many_namespaces"));
}

#[tokio::test]
async fn rag_ingest_rejects_more_than_512_chunks() {
    let fx = setup_fixture("ok");
    let tok = issue_token(
        &fx.seed,
        OWNER_USER,
        OWNER_DEV,
        OWNER_SES,
        fx.clock.as_ref(),
    );

    let mut content = String::new();
    for page in 1..=600 {
        content.push_str(&format!("<!-- page: {page} -->\nPage {page} content.\n"));
    }

    let resp = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/rag/documents")
                .header("authorization", format!("Bearer {tok}"))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    json!({
                        "v": 1,
                        "namespace": "personal",
                        "data_classification": "PERSONAL",
                        "filename": "TooManyPages.md",
                        "content": content
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let body = read_json(resp).await;
    assert!(
        body["type"]
            .as_str()
            .unwrap_or("")
            .contains("document-too-many-chunks"),
        "unexpected problem response: {body}"
    );

    let vault_docs: i64 = fx
        .pool
        .read_vault_interactive(|conn| {
            Ok(conn.query_row("SELECT COUNT(*) FROM documents;", [], |r| r.get(0))?)
        })
        .unwrap();
    assert_eq!(vault_docs, 0);
}

fn percent_encode_all(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 3);
    for b in input.bytes() {
        out.push_str(&format!("%{b:02X}"));
    }
    out
}

#[tokio::test]
async fn rag_http_validation_errors_and_query_parsing() {
    let fx = setup_fixture("ok");
    let tok = issue_token(
        &fx.seed,
        OWNER_USER,
        OWNER_DEV,
        OWNER_SES,
        fx.clock.as_ref(),
    );

    // 1. POST /api/v1/rag/documents validation errors.
    let bad_json = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/rag/documents")
                .header("authorization", format!("Bearer {tok}"))
                .header("content-type", "application/json")
                .body(axum::body::Body::from("{not-valid-json"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_json.status(), StatusCode::BAD_REQUEST);

    let invalid_idem_long = "k".repeat(129);
    let bad_idem_len = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/rag/documents")
                .header("authorization", format!("Bearer {tok}"))
                .header("content-type", "application/json")
                .header("idempotency-key", invalid_idem_long)
                .body(axum::body::Body::from(
                    json!({
                        "v": 1,
                        "namespace": "personal",
                        "data_classification": "PERSONAL",
                        "filename": "a.md",
                        "content": "hello"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_idem_len.status(), StatusCode::BAD_REQUEST);

    let bad_idem_ctl = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/rag/documents")
                .header("authorization", format!("Bearer {tok}"))
                .header("content-type", "application/json")
                .header("idempotency-key", "")
                .body(axum::body::Body::from(
                    json!({
                        "v": 1,
                        "namespace": "personal",
                        "data_classification": "PERSONAL",
                        "filename": "a.md",
                        "content": "hello"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_idem_ctl.status(), StatusCode::BAD_REQUEST);

    let unprocessable_payloads = [
        json!({
            "v": 2,
            "namespace": "personal",
            "data_classification": "PERSONAL",
            "filename": "a.md",
            "content": "hello"
        }),
        json!({
            "v": 1,
            "namespace": "personal",
            "data_classification": "PERSONAL",
            "filename": "   ",
            "content": "hello"
        }),
        json!({
            "v": 1,
            "namespace": "personal",
            "data_classification": "PERSONAL",
            "filename": "a.md",
            "content": "   "
        }),
        json!({
            "v": 1,
            "namespace": "personal",
            "data_classification": "TOP_SECRET",
            "filename": "a.md",
            "content": "hello"
        }),
        json!({
            "v": 1,
            "namespace": "personal",
            "data_classification": "PERSONAL",
            "source_module": "   ",
            "filename": "a.md",
            "content": "hello"
        }),
        json!({
            "v": 1,
            "namespace": "personal",
            "data_classification": "PERSONAL",
            "blind_key_version": 0,
            "filename": "a.md",
            "content": "hello"
        }),
        json!({
            "v": 1,
            "namespace": "invalid_ns",
            "data_classification": "PERSONAL",
            "filename": "a.md",
            "content": "hello"
        }),
        json!({
            "v": 1,
            "namespace": "terceros_temporal",
            "data_classification": "TERCEROS",
            "filename": "t.md",
            "content": "third party",
            "subject_hmac": "hmac_1",
            "ttl_secs": 0
        }),
        json!({
            "v": 1,
            "namespace": "terceros_temporal",
            "data_classification": "TERCEROS",
            "filename": "t.md",
            "content": "third party",
            "subject_hmac": "hmac_1",
            "ttl_secs": 9_999_999
        }),
        json!({
            "v": 1,
            "namespace": "personal",
            "data_classification": "PERSONAL",
            "filename": "p.md",
            "content": "personal with bad ttl",
            "ttl_secs": 0
        }),
    ];
    for (idx, payload) in unprocessable_payloads.iter().enumerate() {
        let resp = fx
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/rag/documents")
                    .header("authorization", format!("Bearer {tok}"))
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(payload.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "payload index {idx}: {payload}"
        );
    }

    // Valid PERSONAL with optional ttl_secs = 3600.
    let personal_ttl = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/rag/documents")
                .header("authorization", format!("Bearer {tok}"))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    json!({
                        "v": 1,
                        "namespace": "personal",
                        "data_classification": "PERSONAL",
                        "filename": "Expiring.md",
                        "content": "Personal doc with optional expiry.",
                        "ttl_secs": 3600
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(personal_ttl.status(), StatusCode::OK);
    let personal_doc = read_json(personal_ttl).await;
    assert!(personal_doc["expires_at"].is_string());

    // Valid search with include_ephemeral: false and default namespaces (1 candidate -> skip rerank -> 200 OK).
    let default_search = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/rag/search")
                .header("authorization", format!("Bearer {tok}"))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    json!({
                        "v": 1,
                        "query": "expiry",
                        "include_ephemeral": false
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(default_search.status(), StatusCode::OK);
    let default_json = read_json(default_search).await;
    assert_eq!(default_json["v"], json!(1));
    assert_eq!(default_json["chunks"].as_array().unwrap().len(), 1);

    // Valid CONFIDENTIAL with is_tainted = false (classification forced tainted).
    let confidential_resp = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/rag/documents")
                .header("authorization", format!("Bearer {tok}"))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    json!({
                        "v": 1,
                        "namespace": "trabajo",
                        "data_classification": "CONFIDENTIAL",
                        "is_tainted": false,
                        "filename": "Confidential.md",
                        "content": "Confidential note."
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(confidential_resp.status(), StatusCode::OK);
    let confidential_doc = read_json(confidential_resp).await;
    assert_eq!(
        confidential_doc["data_classification"],
        json!("CONFIDENTIAL")
    );
    assert_eq!(confidential_doc["is_tainted"], json!(true));

    // Valid INTERNAL doc.
    let internal_resp = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/rag/documents")
                .header("authorization", format!("Bearer {tok}"))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    json!({
                        "v": 1,
                        "namespace": "trabajo",
                        "data_classification": "INTERNAL",
                        "filename": "Internal.md",
                        "content": "Internal process note."
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(internal_resp.status(), StatusCode::OK);
    assert_eq!(
        read_json(internal_resp).await["data_classification"],
        json!("INTERNAL")
    );

    // Valid ephemeral TERCEROS doc for pagination & delete check.
    let terceros_resp = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/rag/documents")
                .header("authorization", format!("Bearer {tok}"))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    json!({
                        "v": 1,
                        "namespace": "terceros_temporal",
                        "data_classification": "TERCEROS",
                        "filename": "Ephemeral.md",
                        "content": "Temporary third-party content.",
                        "subject_hmac": "hmac_ephem_del",
                        "ttl_secs": 3600
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(terceros_resp.status(), StatusCode::OK);
    let terceros_id = read_json(terceros_resp).await["document_id"]
        .as_str()
        .expect("terceros document_id")
        .to_owned();

    // 2. GET /api/v1/rag/documents query parsing errors.
    for bad_query in [
        "?bad",
        "?limit=0",
        "?limit=abc",
        "?cursor=",
        "?cursor=%zz",
        "?cursor=%0",
        "?cursor=%0A",
        "?include_ephemeral=maybe",
    ] {
        let resp = fx
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/api/v1/rag/documents{bad_query}"))
                    .header("authorization", format!("Bearer {tok}"))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "query {bad_query}");
    }

    // Valid pagination with include_ephemeral=true, limit=1, and percent-encoded cursor.
    let page1 = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/rag/documents?include_ephemeral=true&limit=1&ignored=1")
                .header("authorization", format!("Bearer {tok}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(page1.status(), StatusCode::OK);
    let page1_json = read_json(page1).await;
    assert_eq!(page1_json["items"].as_array().unwrap().len(), 1);
    let next_cursor = page1_json["next_cursor"]
        .as_str()
        .expect("expected next_cursor for limit=1")
        .to_owned();
    let encoded_cursor = percent_encode_all(&next_cursor);

    let page2 = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/api/v1/rag/documents?include_ephemeral=true&limit=1&cursor={encoded_cursor}"
                ))
                .header("authorization", format!("Bearer {tok}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(page2.status(), StatusCode::OK);
    let page2_json = read_json(page2).await;
    assert_eq!(page2_json["items"].as_array().unwrap().len(), 1);
    assert_ne!(
        page1_json["items"][0]["document_id"],
        page2_json["items"][0]["document_id"]
    );

    let no_ephem = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/rag/documents?include_ephemeral=false&limit=10")
                .header("authorization", format!("Bearer {tok}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_ephem.status(), StatusCode::OK);
    assert_eq!(
        read_json(no_ephem).await["items"].as_array().unwrap().len(),
        3
    );

    // 3. POST /api/v1/rag/search validation errors.
    let search_bad_json = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/rag/search")
                .header("authorization", format!("Bearer {tok}"))
                .header("content-type", "application/json")
                .body(axum::body::Body::from("{bad"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(search_bad_json.status(), StatusCode::BAD_REQUEST);

    for (idx, payload) in [
        json!({ "v": 2, "query": "test" }),
        json!({ "v": 1, "query": "   " }),
        json!({ "v": 1, "query": "test", "namespaces": ["invalid_ns"] }),
        json!({ "v": 1, "query": "test", "max_results": 0 }),
    ]
    .iter()
    .enumerate()
    {
        let resp = fx
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/rag/search")
                    .header("authorization", format!("Bearer {tok}"))
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(payload.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "search payload index {idx}: {payload}"
        );
    }

    // Multi-candidate search where FakeRerankProvider returns mismatched score count -> 503 reranker-unavailable.
    let rerank_err_search = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/rag/search")
                .header("authorization", format!("Bearer {tok}"))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    json!({
                        "v": 1,
                        "query": "note",
                        "include_ephemeral": false
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rerank_err_search.status(), StatusCode::SERVICE_UNAVAILABLE);
    let rerank_err_body = read_json(rerank_err_search).await;
    assert!(
        rerank_err_body["type"]
            .as_str()
            .unwrap_or("")
            .contains("reranker-unavailable")
    );

    // 4. DELETE /api/v1/rag/documents/{id}: nonexistent -> 404, ephemeral TERCEROS -> 200 deleted.
    let del_missing = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/api/v1/rag/documents/doc_does_not_exist")
                .header("authorization", format!("Bearer {tok}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_missing.status(), StatusCode::NOT_FOUND);

    let del_ephem = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/api/v1/rag/documents/{terceros_id}"))
                .header("authorization", format!("Bearer {tok}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_ephem.status(), StatusCode::OK);
    assert_eq!(read_json(del_ephem).await["status"], json!("deleted"));
}

#[tokio::test]
async fn rag_http_unconfigured_providers_fail_closed_with_503() {
    let dir = TestTempDir::new("unconfigured");
    let clock = Arc::new(FakeClock::new(BASE_UNIX_MILLIS));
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
        "RAG Unconfigured Tenant",
        clock.as_ref(),
    )
    .unwrap();
    let rev_cache = Arc::new(RevocationCache::new());
    rev_cache.set_tenant_auth_epoch(&TenantId::new(TENANT).unwrap(), 1);

    // Intentionally omit `.with_rag_providers(...)` so unavailable defaults remain active.
    let state = Arc::new(AuditHttpState::new_zeroizing(
        pool,
        rev_cache,
        clock.clone(),
        TENANT.to_owned(),
        Zeroizing::new(seed),
    ));
    let router = build_server_router(state);
    let tok = issue_token(&seed, OWNER_USER, OWNER_DEV, OWNER_SES, clock.as_ref());

    let ingest_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/rag/documents")
                .header("authorization", format!("Bearer {tok}"))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    json!({
                        "v": 1,
                        "namespace": "personal",
                        "data_classification": "PERSONAL",
                        "filename": "NoProvider.md",
                        "content": "Should fail closed."
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ingest_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        ingest_resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("application/problem+json")
    );
    let ingest_body = read_json(ingest_resp).await;
    assert_eq!(ingest_body["status"], json!(503));
    assert!(
        ingest_body["type"]
            .as_str()
            .unwrap_or("")
            .contains("embedding-unavailable")
    );

    let search_resp = router
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/rag/search")
                .header("authorization", format!("Bearer {tok}"))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    json!({
                        "v": 1,
                        "query": "fail closed"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(search_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        search_resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("application/problem+json")
    );
    let search_body = read_json(search_resp).await;
    assert_eq!(search_body["status"], json!(503));
    assert!(
        search_body["type"]
            .as_str()
            .unwrap_or("")
            .contains("embedding-unavailable")
    );
}
