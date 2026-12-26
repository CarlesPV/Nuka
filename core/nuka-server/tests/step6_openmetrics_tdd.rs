//! Gate 1 (TDD Red) Step 6 Suite for `nuka-server` OpenMetrics (`GET /metrics`):
//! - `nuka_server::http::metrics::MetricsRegistry` attached on `AuditHttpState::metrics`
//! - OpenMetrics 1.0.0 content type, `# EOF\n` terminator, hardened security headers
//! - All 14 mandatory metrics from `docs/04_Ingenieria_Seguridad_y_QA.md` §6.2
//! - Live SQLCipher queue depths (`UNKNOWN_EXTERNAL_OUTCOME`, `DEAD_LETTER`) and audit head id
//! - Negative security tests: route cardinality collapse / anti-PII-injection on unmatched paths,
//!   closed worker label allowlist, NaN/Inf/negative histogram rejection, circuit state clamp,
//!   and zero `tenant_id` leakage.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use http::{Request, StatusCode};
use http_body_util::BodyExt;
use nuka_adapters_sqlcipher::admin_ops::init_vault_tenant;
use nuka_adapters_sqlcipher::audit::append_typed_audit_event;
use nuka_adapters_sqlcipher::pool::{
    DEFAULT_HIGH_PRIORITY_CAPACITY, DEFAULT_LOW_PRIORITY_CAPACITY, DualStorageConfig,
    DualStoragePool,
};
use nuka_domain::TenantId;
use nuka_domain::revocation::RevocationCache;
use nuka_infra_common::crypto::kdf::derive_seed_512;
use nuka_ports::FakeClock;
use nuka_server::http::metrics::MetricsRegistry;
use nuka_server::http::{AuditHttpState, build_server_router};
use tower::ServiceExt;

const TEST_MNEMONIC_24: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
const BASE_UNIX_MILLIS: i64 = 1_798_200_000_000;
const TENANT: &str = "tnt_metrics_secret_check";
const OWNER_USER: &str = "usr_owner";

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TestTempDir {
    path: PathBuf,
}

impl TestTempDir {
    fn new(prefix: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "nuka_openmetrics_{prefix}_{}_{seq}",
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
    assert!(headers.get("strict-transport-security").is_some());
    assert!(headers.get("x-trace-id").is_some());
    assert!(headers.get("set-cookie").is_none());
    assert!(headers.get("access-control-allow-origin").is_none());
}

fn setup_server_state() -> (TestTempDir, Arc<AuditHttpState>, Arc<FakeClock>, [u8; 64]) {
    let dir = TestTempDir::new("router");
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
        "OpenMetrics Test Tenant",
        clock.as_ref(),
    )
    .unwrap();
    let rev_cache = Arc::new(RevocationCache::new());
    rev_cache.set_tenant_auth_epoch(&TenantId::new(TENANT).unwrap(), 1);
    let state = Arc::new(AuditHttpState::new(
        pool,
        rev_cache,
        clock.clone(),
        TENANT.to_owned(),
        seed,
    ));
    (dir, state, clock, seed)
}

async fn get_metrics_body(app: &axum::Router) -> (http::HeaderMap, String) {
    let resp = app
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
    assert_eq!(resp.status(), StatusCode::OK);
    let headers = resp.headers().clone();
    assert_hardened_headers(&headers);
    let ct = headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        ct.contains("application/openmetrics-text"),
        "expected OpenMetrics content-type, got: {ct}"
    );
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let body = String::from_utf8(bytes.to_vec()).expect("UTF-8 OpenMetrics body");
    (headers, body)
}

#[tokio::test]
async fn metrics_endpoint_exposes_all_14_mandatory_families_and_live_db_state() {
    let (_dir, state, clock, seed) = setup_server_state();
    let metrics: Arc<MetricsRegistry> = Arc::clone(&state.metrics);

    metrics.record_http_request("/healthz", 200);
    metrics.observe_llm_inference_duration_seconds(0.42);
    metrics.observe_llm_ttft_seconds(0.18);
    metrics.add_llm_tokens(128);
    metrics.set_worker_rss_bytes("nuka-server", 64 * 1024 * 1024);
    metrics.set_worker_rss_bytes("rag_ner_worker_py", 256 * 1024 * 1024);
    metrics.set_worker_rss_bytes("doc_ingest_worker_py", 128 * 1024 * 1024);
    metrics.set_worker_rss_bytes("media_batch_worker_py", 512 * 1024 * 1024);
    metrics.set_worker_rss_bytes("nuka-tts-worker", 192 * 1024 * 1024);
    metrics.set_gpu_vram_used_bytes(4_137 * 1024 * 1024);
    metrics.set_gpu_gateway_circuit_state(1);
    metrics.set_ram_available_bytes(8 * 1024 * 1024 * 1024);
    metrics.set_crl_age_seconds(3_600);
    metrics.set_backup_last_success_timestamp_seconds(1_798_200_000);

    let _ = clock.advance_millis(1000);
    let latest_audit_id = append_typed_audit_event(
        &state.pool,
        TENANT,
        "OPENMETRICS_AUDIT_PROBE",
        Some("L0"),
        "{}",
        &seed,
        clock.as_ref(),
    )
    .expect("append audit event");

    let app = build_server_router(state);

    // Hit real routes so HTTP request counters also record them.
    let health_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/healthz")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health_resp.status(), StatusCode::OK);

    let (_headers, body) = get_metrics_body(&app).await;
    assert!(
        body.ends_with("# EOF\n"),
        "OpenMetrics payload must end with '# EOF\\n'"
    );

    let expected_type_headers = [
        "# TYPE nuka_http_requests counter",
        "# TYPE nuka_llm_inference_duration_seconds histogram",
        "# TYPE nuka_llm_ttft_seconds histogram",
        "# TYPE nuka_llm_tokens counter",
        "# TYPE nuka_sqlcipher_queue_depth gauge",
        "# TYPE nuka_l3_queue_depth gauge",
        "# TYPE nuka_async_jobs_depth gauge",
        "# TYPE nuka_worker_rss_bytes gauge",
        "# TYPE nuka_gpu_vram_used_bytes gauge",
        "# TYPE nuka_gpu_gateway_circuit_state gauge",
        "# TYPE nuka_ram_available_bytes gauge",
        "# TYPE nuka_crl_age_seconds gauge",
        "# TYPE nuka_backup_last_success_timestamp_seconds gauge",
        "# TYPE nuka_audit_chain_head_id gauge",
    ];
    for line in expected_type_headers {
        assert!(body.contains(line), "missing OpenMetrics TYPE line: {line}");
    }

    let expected_help_prefixes = [
        "# HELP nuka_http_requests ",
        "# HELP nuka_llm_inference_duration_seconds ",
        "# HELP nuka_llm_ttft_seconds ",
        "# HELP nuka_llm_tokens ",
        "# HELP nuka_sqlcipher_queue_depth ",
        "# HELP nuka_l3_queue_depth ",
        "# HELP nuka_async_jobs_depth ",
        "# HELP nuka_worker_rss_bytes ",
        "# HELP nuka_gpu_vram_used_bytes ",
        "# HELP nuka_gpu_gateway_circuit_state ",
        "# HELP nuka_ram_available_bytes ",
        "# HELP nuka_crl_age_seconds ",
        "# HELP nuka_backup_last_success_timestamp_seconds ",
        "# HELP nuka_audit_chain_head_id ",
    ];
    for prefix in expected_help_prefixes {
        assert!(
            body.contains(prefix),
            "missing OpenMetrics HELP line prefix: {prefix}"
        );
    }

    let expected_series = [
        "nuka_http_requests_total{route=\"/healthz\",status=\"200\"}",
        "nuka_llm_inference_duration_seconds_bucket{",
        "nuka_llm_inference_duration_seconds_sum ",
        "nuka_llm_inference_duration_seconds_count 1",
        "nuka_llm_ttft_seconds_bucket{",
        "nuka_llm_ttft_seconds_sum ",
        "nuka_llm_ttft_seconds_count 1",
        "nuka_llm_tokens_total 128",
        "nuka_sqlcipher_queue_depth 0",
        "nuka_l3_queue_depth{status=\"UNKNOWN_EXTERNAL_OUTCOME\"} 0",
        "nuka_async_jobs_depth{status=\"DEAD_LETTER\"} 0",
        "nuka_worker_rss_bytes{worker=\"nuka-server\"} 67108864",
        "nuka_worker_rss_bytes{worker=\"rag_ner_worker_py\"} 268435456",
        "nuka_worker_rss_bytes{worker=\"doc_ingest_worker_py\"} 134217728",
        "nuka_worker_rss_bytes{worker=\"media_batch_worker_py\"} 536870912",
        "nuka_worker_rss_bytes{worker=\"nuka-tts-worker\"} 201326592",
        "nuka_gpu_vram_used_bytes 4337958912",
        "nuka_gpu_gateway_circuit_state 1",
        "nuka_ram_available_bytes 8589934592",
        "nuka_crl_age_seconds 3600",
        "nuka_backup_last_success_timestamp_seconds 1798200000",
    ];
    for needle in expected_series {
        assert!(
            body.contains(needle),
            "missing expected series: {needle}\nBody:\n{body}"
        );
    }

    let expected_audit_line = format!("nuka_audit_chain_head_id {latest_audit_id}\n");
    assert!(
        body.contains(&expected_audit_line),
        "expected live audit head line `{expected_audit_line}` in body:\n{body}"
    );
}

#[tokio::test]
async fn metrics_endpoint_blocks_pii_label_injection_invalid_floats_and_tenant_leaks() {
    let (_dir, state, _clock, _seed) = setup_server_state();
    let metrics = Arc::clone(&state.metrics);

    // Invalid histogram samples must be ignored cleanly without panicking or emitting NaN/inf.
    metrics.observe_llm_inference_duration_seconds(f64::NAN);
    metrics.observe_llm_inference_duration_seconds(f64::INFINITY);
    metrics.observe_llm_inference_duration_seconds(f64::NEG_INFINITY);
    metrics.observe_llm_inference_duration_seconds(-1.0);
    metrics.observe_llm_ttft_seconds(f64::NAN);
    metrics.observe_llm_ttft_seconds(f64::INFINITY);
    metrics.observe_llm_ttft_seconds(f64::NEG_INFINITY);
    metrics.observe_llm_ttft_seconds(-0.5);

    // Untrusted worker labels must never be emitted.
    metrics.set_worker_rss_bytes("evil\nmetric 1", 999);
    metrics.set_worker_rss_bytes("unknown_worker", 123);

    // Circuit state must be clamped/validated to 0..=2.
    metrics.set_gpu_gateway_circuit_state(99);

    let app = build_server_router(state);

    // Send unmatched requests containing synthetic PII and newline label injection attempts.
    for raw_uri in [
        "/api/v1/users/juan.perez@example.invalid/12345678Z%0Anuka_fake",
        "/nope/secret_token_xyz",
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(raw_uri)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        assert_hardened_headers(resp.headers());
    }

    let (_headers, body) = get_metrics_body(&app).await;
    assert!(body.ends_with("# EOF\n"));

    // Unmatched paths must collapse into route="/unmatched".
    assert!(
        body.contains("nuka_http_requests_total{route=\"/unmatched\",status=\"404\"} 2"),
        "expected unmatched requests collapsed to /unmatched:\n{body}"
    );

    // Zero leakage of raw paths, synthetic PII, tenant_id, or injected metric lines.
    for forbidden in [
        "juan.perez",
        "example.invalid",
        "12345678Z",
        "nuka_fake",
        "secret_token_xyz",
        TENANT,
        "evil",
        "metric 1",
        "unknown_worker",
        "NaN",
        " nan",
        "+inf",
        " inf",
        "-inf",
        "nuka_gpu_gateway_circuit_state 99",
    ] {
        assert!(
            !body.contains(forbidden),
            "forbidden token `{forbidden}` leaked into /metrics:\n{body}"
        );
    }

    // Invalid histogram inputs must leave counts at 0 and sums at 0.
    assert!(body.contains("nuka_llm_inference_duration_seconds_count 0"));
    assert!(body.contains("nuka_llm_ttft_seconds_count 0"));
    assert!(
        !body.contains("nuka_llm_inference_duration_seconds_sum -"),
        "negative sum emitted"
    );
    assert!(
        !body.contains("nuka_llm_ttft_seconds_sum -"),
        "negative sum emitted"
    );
    assert!(
        body.contains("nuka_gpu_gateway_circuit_state 2"),
        "expected circuit state clamped to 2:\n{body}"
    );
}
