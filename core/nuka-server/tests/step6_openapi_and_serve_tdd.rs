//! Gate 1 (TDD Red) Step 6 Suite for `nuka-server`:
//! - Frozen OpenAPI 3.1.0 contract (`nuka_server::openapi::{build_openapi_v1, openapi_v1_json}`)
//!   covering the full closed API v1 catalog from `docs/03_Documento_de_Arquitectura.md` §6.1
//! - Negative security invariants on the OpenAPI spec (no `/test/*`, no `/v1/chat/completions`,
//!   RFC 9457 `ProblemDetails`, `bearer_paseto`, zero `float`/`number` in signed schemas,
//!   zero path parameters on `/api/v1/rgpd/subjects/*`, exact byte-for-byte parity with
//!   `contracts/openapi.v1.json`)
//! - `nuka-server admin export openapi` (`ExportTarget::Openapi`)
//! - `nuka_server::http::build_server_router` (`GET /healthz`, `GET /readyz`, mounted audit routes)
//! - `nuka_server::http::validate_loopback_bind` (fail-closed loopback-only check)
//! - `Cli::try_parse_from` for `nuka-server serve` and `nuka-server admin export openapi`.

use std::io::Cursor;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use clap::Parser;
use http::{Request, StatusCode};
use http_body_util::BodyExt;
use nuka_adapters_sqlcipher::admin_ops::init_vault_tenant;
use nuka_adapters_sqlcipher::pool::{
    DEFAULT_HIGH_PRIORITY_CAPACITY, DEFAULT_LOW_PRIORITY_CAPACITY, DualStorageConfig,
    DualStoragePool,
};
use nuka_domain::TenantId;
use nuka_domain::revocation::RevocationCache;
use nuka_infra_common::crypto::kdf::derive_seed_512;
use nuka_ports::FakeClock;
use nuka_server::ServerError;
use nuka_server::admin::{CommandOutput, CommandRunner, execute_admin};
use nuka_server::cli::{AdminCommand, Cli, Command, ExportTarget};
use nuka_server::http::{AuditHttpState, build_server_router, validate_loopback_bind};
use nuka_server::openapi::{build_openapi_v1, openapi_v1_json};
use serde_json::{Map, Value};
use tower::ServiceExt;

const TEST_MNEMONIC_24: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
const BASE_UNIX_MILLIS: i64 = 1_798_200_000_000;
const TENANT: &str = "tnt_srv6";
const OWNER_USER: &str = "usr_owner";

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TestTempDir {
    path: PathBuf,
}

impl TestTempDir {
    fn new(prefix: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("nuka_step6_{prefix}_{}_{seq}", std::process::id()));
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

#[derive(Default)]
struct NoopRunner;

impl CommandRunner for NoopRunner {
    fn run(&self, _program: &str, _args: &[String]) -> Result<CommandOutput, ServerError> {
        Ok(CommandOutput {
            status_code: 0,
            stdout: String::new(),
            stderr: String::new(),
        })
    }
}

fn test_seed() -> [u8; 64] {
    derive_seed_512(TEST_MNEMONIC_24, "").expect("derive seed")
}

fn frozen_openapi_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("contracts")
        .join("openapi.v1.json")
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

async fn read_json_body(resp: http::Response<axum::body::Body>) -> Value {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).expect("valid JSON response body")
}

fn setup_server_state() -> (TestTempDir, Arc<AuditHttpState>) {
    let dir = TestTempDir::new("serve_router");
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
        "Step 6 Test Tenant",
        clock.as_ref(),
    )
    .unwrap();
    let rev_cache = Arc::new(RevocationCache::new());
    rev_cache.set_tenant_auth_epoch(&TenantId::new(TENANT).unwrap(), 1);
    let state = Arc::new(AuditHttpState::new(
        pool,
        rev_cache,
        clock,
        TENANT.to_owned(),
        seed,
    ));
    (dir, state)
}

fn collect_float_or_number_types(
    schemas: &Map<String, Value>,
    node: &Value,
    path: &str,
    visited: &mut std::collections::BTreeSet<String>,
    hits: &mut Vec<String>,
) {
    match node {
        Value::Object(map) => {
            if let Some(Value::String(ty)) = map.get("type")
                && ty == "number"
            {
                hits.push(format!("{path}: type=number"));
            } else if let Some(Value::Array(types)) = map.get("type") {
                for entry in types {
                    if entry.as_str() == Some("number") {
                        hits.push(format!("{path}: type includes number"));
                    }
                }
            }
            if let Some(Value::String(fmt)) = map.get("format")
                && matches!(fmt.as_str(), "float" | "double")
            {
                hits.push(format!("{path}: format={fmt}"));
            }
            if let Some(Value::String(ref_path)) = map.get("$ref")
                && let Some(name) = ref_path.strip_prefix("#/components/schemas/")
                && visited.insert(name.to_owned())
                && let Some(target) = schemas.get(name)
            {
                collect_float_or_number_types(
                    schemas,
                    target,
                    &format!("{path}->$ref({name})"),
                    visited,
                    hits,
                );
            }
            for (k, v) in map {
                collect_float_or_number_types(schemas, v, &format!("{path}.{k}"), visited, hits);
            }
        }
        Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                collect_float_or_number_types(
                    schemas,
                    item,
                    &format!("{path}[{idx}]"),
                    visited,
                    hits,
                );
            }
        }
        _ => {}
    }
}

#[test]
fn openapi_v1_is_deterministic_and_contains_full_closed_catalog() {
    let spec_a = build_openapi_v1();
    let spec_b = build_openapi_v1();
    assert_eq!(spec_a, spec_b, "build_openapi_v1 must be deterministic");

    let json_a = openapi_v1_json();
    let json_b = openapi_v1_json();
    assert_eq!(json_a, json_b, "openapi_v1_json must be deterministic");

    assert_eq!(spec_a["openapi"], "3.1.0");
    assert_eq!(spec_a["info"]["version"], "5.4.0");

    let paths = spec_a["paths"]
        .as_object()
        .expect("paths must be a JSON object");

    let expected_ops: &[(&str, &[&str])] = &[
        ("/healthz", &["get"]),
        ("/readyz", &["get"]),
        ("/metrics", &["get"]),
        ("/api/v1/devices/pair", &["post"]),
        ("/api/v1/devices/{id}/confirm-sas", &["post"]),
        ("/api/v1/devices/{id}/rotate-key", &["post"]),
        ("/api/v1/devices", &["get"]),
        ("/api/v1/devices/{id}/revoke", &["post"]),
        ("/api/v1/auth/refresh", &["post"]),
        ("/api/v1/ws/ticket", &["post"]),
        ("/api/v1/ws", &["get"]),
        ("/api/v1/capabilities", &["get"]),
        ("/api/v1/conversations", &["get", "post"]),
        ("/api/v1/conversations/{id}/messages", &["get"]),
        ("/api/v1/conversations/{id}/fork-clean", &["post"]),
        ("/api/v1/conversations/{id}/cancel", &["post"]),
        ("/api/v1/memories", &["get", "patch", "delete"]),
        ("/api/v1/rules", &["get", "put", "delete"]),
        ("/api/v1/meetings/consent", &["get", "post"]),
        ("/api/v1/meetings/consent/withdraw", &["post"]),
        ("/api/v1/ingest/stream", &["post"]),
        ("/api/v1/l3/actions", &["get"]),
        ("/api/v1/l3/actions/{action_id}/resolve", &["post"]),
        ("/api/v1/l3/actions/{action_id}/inquiry-response", &["post"]),
        ("/api/v1/l3/actions/{action_id}/reconcile", &["post"]),
        ("/api/v1/rgpd/subjects/erase", &["post"]),
        ("/api/v1/rgpd/subjects/restrict", &["post"]),
        ("/api/v1/rgpd/subjects/access", &["post"]),
        ("/api/v1/rgpd/subjects/rectify", &["post"]),
        ("/api/v1/rgpd/subjects/export", &["post"]),
        ("/api/v1/rgpd/subjects/object", &["post"]),
        ("/api/v1/rgpd/tombstones/restore", &["post"]),
        ("/api/v1/audit/epochs", &["get"]),
        ("/api/v1/audit/dr-challenge", &["post"]),
        ("/api/v1/audit/dr-ack", &["post"]),
        ("/api/v1/reports/ai-abuse", &["post"]),
        ("/api/v1/system/health", &["get"]),
    ];

    for (path, methods) in expected_ops {
        let item = paths
            .get(*path)
            .unwrap_or_else(|| panic!("missing required path in OpenAPI v1: {path}"));
        for method in *methods {
            assert!(
                item.get(*method).is_some(),
                "missing method {method} on path {path}"
            );
        }
    }

    // Explicit phase and implementation status annotations on F0 and /metrics.
    for (path, method) in [
        ("/healthz", "get"),
        ("/readyz", "get"),
        ("/api/v1/audit/epochs", "get"),
        ("/api/v1/audit/dr-challenge", "post"),
        ("/api/v1/audit/dr-ack", "post"),
    ] {
        let op = &paths[path][method];
        assert_eq!(op["x-nuka-phase"], "F0", "{method} {path} phase");
        assert_eq!(op["x-nuka-status"], "implemented", "{method} {path} status");
    }

    let metrics_op = &paths["/metrics"]["get"];
    assert_eq!(metrics_op["x-nuka-phase"], "F0");
    assert_eq!(metrics_op["x-nuka-status"], "implemented");
}

#[test]
fn openapi_v1_enforces_security_invariants_and_zero_drift() {
    let spec = build_openapi_v1();
    let paths = spec["paths"].as_object().expect("paths object");

    // 1. No eval-harness or OpenAI compatibility routes in frozen release spec.
    for path in paths.keys() {
        assert!(
            !path.starts_with("/test/"),
            "eval route leaked into frozen OpenAPI spec: {path}"
        );
        assert_ne!(
            path, "/v1/chat/completions",
            "/v1/chat/completions must not exist in frozen OpenAPI spec"
        );
    }

    // 2. Zero PII/HMAC path parameters on /api/v1/rgpd/subjects/*.
    for (path, item) in paths {
        if path.starts_with("/api/v1/rgpd/subjects/") {
            assert!(
                !path.contains('{'),
                "RGPD subject route must not contain path parameters: {path}"
            );
            if let Some(params) = item.get("parameters").and_then(Value::as_array) {
                for p in params {
                    assert_ne!(
                        p.get("in").and_then(Value::as_str),
                        Some("path"),
                        "RGPD subject route must not declare path parameter: {path}"
                    );
                }
            }
            if let Some(post_params) = item
                .get("post")
                .and_then(|op| op.get("parameters"))
                .and_then(Value::as_array)
            {
                for p in post_params {
                    assert_ne!(
                        p.get("in").and_then(Value::as_str),
                        Some("path"),
                        "RGPD subject POST must not declare path parameter: {path}"
                    );
                }
            }
        }
    }

    // 3. RFC 9457 ProblemDetails schema with required fields.
    let schemas = spec["components"]["schemas"]
        .as_object()
        .expect("components.schemas object");
    let problem = schemas
        .get("ProblemDetails")
        .expect("components.schemas.ProblemDetails missing");
    let required: Vec<&str> = problem["required"]
        .as_array()
        .expect("ProblemDetails.required array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let props = problem["properties"]
        .as_object()
        .expect("ProblemDetails.properties object");
    for field in ["type", "title", "status", "detail", "trace_id"] {
        assert!(props.contains_key(field), "ProblemDetails missing {field}");
        assert!(
            required.contains(&field),
            "ProblemDetails.required missing {field}"
        );
    }

    // 4. Bearer PASETO security scheme present.
    let sec_schemes = spec["components"]["securitySchemes"]
        .as_object()
        .expect("components.securitySchemes object");
    let paseto = sec_schemes
        .get("bearer_paseto")
        .expect("bearer_paseto security scheme missing");
    assert_eq!(paseto["type"], "http");
    assert_eq!(paseto["scheme"], "bearer");

    // 5. Zero float/number types in signed ES256/Ed25519 schemas (RFC 8785 JCS invariant).
    let signed_schemas = [
        "DrAckRequest",
        "AuditCheckpointDto",
        "AuditSealDto",
        "AuthRefreshRequest",
        "L3ResolveRequest",
        "L3InquiryResponseRequest",
        "L3ReconcileRequest",
        "RgpdSubjectRequest",
    ];
    for schema_name in signed_schemas {
        let schema = schemas.get(schema_name).unwrap_or_else(|| {
            panic!("missing signed schema in components.schemas: {schema_name}")
        });
        let mut visited = std::collections::BTreeSet::new();
        visited.insert(schema_name.to_owned());
        let mut hits = Vec::new();
        collect_float_or_number_types(schemas, schema, schema_name, &mut visited, &mut hits);
        assert!(
            hits.is_empty(),
            "signed schema {schema_name} contains forbidden float/number types: {hits:?}"
        );
    }

    // 6. Frozen snapshot matches live canonical JSON byte-for-byte.
    let snapshot_path = frozen_openapi_path();
    let snapshot = std::fs::read_to_string(&snapshot_path).unwrap_or_else(|e| {
        panic!(
            "failed to read frozen OpenAPI snapshot at {}: {e}",
            snapshot_path.display()
        )
    });
    assert_eq!(
        snapshot,
        openapi_v1_json(),
        "contracts/openapi.v1.json drifted from live openapi_v1_json()"
    );
}

#[test]
fn admin_export_openapi_returns_canonical_v1_spec() {
    let cli = Cli::try_parse_from(["nuka-server", "admin", "export", "openapi"])
        .expect("admin export openapi must parse");
    let action = match cli.command {
        Some(Command::Admin { action }) => action,
        other => panic!("expected Command::Admin, got {other:?}"),
    };
    assert!(matches!(
        action,
        AdminCommand::Export {
            target: ExportTarget::Openapi,
            ..
        }
    ));

    let clock = Arc::new(FakeClock::new(BASE_UNIX_MILLIS));
    let mut empty = Cursor::new(Vec::<u8>::new());
    let runner = NoopRunner;
    let out = execute_admin(action, clock, &mut empty, &runner).expect("export openapi");
    assert_eq!(out["openapi"], "3.1.0");
    assert_eq!(out["info"]["version"], "5.4.0");
    assert_eq!(out, build_openapi_v1());
}

#[test]
fn cli_parses_serve_subcommand() {
    let cli = Cli::try_parse_from([
        "nuka-server",
        "serve",
        "--data-dir",
        "/tmp/nuka-data",
        "--tenant-id",
        TENANT,
        "--bind",
        "127.0.0.1:8445",
    ])
    .expect("serve subcommand must parse");

    match cli.command {
        Some(Command::Serve {
            data_dir,
            tenant_id,
            bind,
            ..
        }) => {
            assert_eq!(data_dir, PathBuf::from("/tmp/nuka-data"));
            assert_eq!(tenant_id, TENANT);
            assert_eq!(bind, "127.0.0.1:8445".parse::<SocketAddr>().unwrap());
        }
        other => panic!("expected Command::Serve, got {other:?}"),
    }
}

#[test]
fn validate_loopback_bind_accepts_loopback_and_rejects_non_loopback() {
    for ok_addr in ["127.0.0.1:8445", "127.0.0.1:0", "[::1]:8445"] {
        let addr: SocketAddr = ok_addr.parse().unwrap();
        assert!(
            validate_loopback_bind(addr).is_ok(),
            "loopback address must be accepted: {ok_addr}"
        );
    }

    for bad_addr in [
        "0.0.0.0:8445",
        "192.168.1.10:8445",
        "100.64.0.1:8445",
        "[::]:8445",
    ] {
        let addr: SocketAddr = bad_addr.parse().unwrap();
        assert!(
            validate_loopback_bind(addr).is_err(),
            "non-loopback address must be rejected fail-closed: {bad_addr}"
        );
    }
}

#[tokio::test]
async fn server_router_serves_healthz_readyz_and_protects_audit_routes() {
    let (_dir, state) = setup_server_state();
    let app = build_server_router(state);

    // GET /healthz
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
    assert_hardened_headers(health_resp.headers());
    let health_body = read_json_body(health_resp).await;
    assert_eq!(health_body["v"], 1);
    assert_eq!(health_body["status"], "ok");
    assert_eq!(health_body["version"], "5.4.0");
    assert!(
        health_body["sku"].as_str().is_some_and(|s| !s.is_empty()),
        "healthz must report non-empty sku"
    );

    // GET /readyz
    let ready_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/readyz")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ready_resp.status(), StatusCode::OK);
    assert_hardened_headers(ready_resp.headers());
    let ready_body = read_json_body(ready_resp).await;
    assert_eq!(ready_body["v"], 1);
    assert_eq!(ready_body["status"], "ready");
    assert_eq!(ready_body["vault_ready"], true);
    assert_eq!(ready_body["ephemeral_ready"], true);
    assert_eq!(ready_body["audit_epoch_id"], 1);

    // Audit route mounted and fails closed without bearer token.
    let audit_resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/audit/epochs")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(audit_resp.status(), StatusCode::UNAUTHORIZED);
    assert_hardened_headers(audit_resp.headers());
}
