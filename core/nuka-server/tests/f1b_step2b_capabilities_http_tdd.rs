//! Gate 1 (TDD Red) Suite for dynamic runtime `GET /api/v1/capabilities` (F1B Step 2B).
//!
//! Covers:
//! - Default returns all compiled packs when `mcp_servers_registry` has no disabled override.
//! - Disabling `pack-search` (`enabled = 0`) for caller's tenant excludes it at runtime while
//!   keeping `pack-personal` active.
//! - Re-enabling (`enabled = 1`) restores `pack-search` in `active_packs`.
//! - Tenant isolation: disabling `pack-search` for tenant B does NOT affect tenant A.
//! - `sku-b2b-f40` never includes `pack-domotics` even if an enabled row exists in registry.
//!
//! Strictly deterministic: `FakeClock`, zero network calls, zero wall-clock calls.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use http::{Request, StatusCode};
use http_body_util::BodyExt;
use nuka_adapters_sqlcipher::admin_ops::init_vault_tenant;
use nuka_adapters_sqlcipher::mcp_store::{
    UpsertMcpServerInput, set_mcp_server_enabled, upsert_mcp_server,
};
use nuka_adapters_sqlcipher::pool::{
    DEFAULT_HIGH_PRIORITY_CAPACITY, DEFAULT_LOW_PRIORITY_CAPACITY, DualStorageConfig,
    DualStoragePool,
};
use nuka_domain::revocation::RevocationCache;
use nuka_domain::{ScopedUserCtx, TenantId, UserId};
use nuka_infra_common::crypto::kdf::{derive_seed_512, derive_server_ed25519_paseto_seed};
use nuka_infra_common::crypto::paseto::{PasetoClaims, PasetoFooter, issue_paseto_v4_public};
use nuka_infra_common::crypto::signing::P256Keypair;
use nuka_ports::{Clock, FakeClock};
use nuka_server::http::{AuditHttpState, build_server_router};
use rusqlite::params;
use serde_json::Value;
use tower::ServiceExt;
use zeroize::Zeroizing;

const TEST_MNEMONIC_24: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
const BASE_UNIX_MILLIS: i64 = 1_798_200_000_000;
const TENANT_A: &str = "tnt_cap_a";
const TENANT_B: &str = "tnt_cap_b";
const OWNER_A: &str = "usr_cap_owner_a";
const OWNER_B: &str = "usr_cap_owner_b";
const DEV_A: &str = "dev_cap_a";
const SES_A: &str = "ses_cap_a";
const PASETO_ISS: &str = "nuka-server";
const PASETO_AUD: &str = "nuka-client";
const PASETO_KID: &str = "paseto-e1";

const VALID_SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const VALID_SHA_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const VALID_SHA_C: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TestTempDir {
    path: PathBuf,
}

impl TestTempDir {
    fn new(prefix: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "nuka_cap_http_{prefix}_{}_{seq}",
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

fn issue_token(seed_512: &[u8; 64], clock: &dyn Clock) -> String {
    let paseto_seed = derive_server_ed25519_paseto_seed(seed_512, TENANT_A, 1).unwrap();
    let now_s = clock.now_unix_millis().div_euclid(1000);
    let claims = PasetoClaims {
        iss: PASETO_ISS.to_owned(),
        aud: PASETO_AUD.to_owned(),
        sub: OWNER_A.to_owned(),
        tenant_id: TENANT_A.to_owned(),
        device_id: DEV_A.to_owned(),
        session_id: SES_A.to_owned(),
        auth_epoch: 1,
        jti: format!("jti_cap_{now_s}"),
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

fn setup_fixture(
    prefix: &str,
) -> (
    TestTempDir,
    Arc<FakeClock>,
    [u8; 64],
    Arc<DualStoragePool>,
    axum::Router,
) {
    let dir = TestTempDir::new(prefix);
    let clock = Arc::new(FakeClock::new(BASE_UNIX_MILLIS));
    let now = ts_rfc3339(clock.as_ref());
    let seed = test_seed();
    let cfg = DualStorageConfig {
        vault_path: dir.join("nuka_vault.db"),
        header_path: dir.join("vault_header.json"),
        ephemeral_path: dir.join("nuka_ephemeral.db"),
        tenant_id: TENANT_A.to_owned(),
        high_priority_capacity: DEFAULT_HIGH_PRIORITY_CAPACITY,
        low_priority_capacity: DEFAULT_LOW_PRIORITY_CAPACITY,
    };
    let pool = Arc::new(DualStoragePool::open_or_init(cfg, &seed, clock.clone()).unwrap());
    init_vault_tenant(
        &pool,
        &seed,
        TENANT_A,
        OWNER_A,
        "owner-a@test.invalid",
        "Owner A",
        "Cap Tenant A",
        clock.as_ref(),
    )
    .unwrap();

    init_vault_tenant(
        &pool,
        &seed,
        TENANT_B,
        OWNER_B,
        "owner-b@test.invalid",
        "Owner B",
        "Cap Tenant B",
        clock.as_ref(),
    )
    .unwrap();

    let kp = P256Keypair::from_seed([0x66u8; 32]).unwrap();
    let spki = kp.pubkey_spki_der();
    pool.write_high_priority_sync(move |conn| {
        conn.execute(
            "INSERT INTO devices(id, tenant_id, user_id, device_name_enc, platform, pairing_state, signing_alg, device_pubkey_spki, hardware_attestation_tier, crl_verification_status, host_spki_confirmed, revoked_at, created_at)
             VALUES (?1, ?2, ?3, X'01', 'android', 'ACTIVE', 'ES256_DER_LOW_S', ?4, 'STRONGBOX', 'VERIFIED_OFFLINE_CRL', 1, NULL, ?5);",
            params![DEV_A, TENANT_A, OWNER_A, spki, now],
        )?;
        Ok(())
    })
    .unwrap();

    let rev_cache = Arc::new(RevocationCache::new());
    rev_cache.set_tenant_auth_epoch(&TenantId::new(TENANT_A).unwrap(), 1);
    let state = Arc::new(AuditHttpState::new_zeroizing(
        pool.clone(),
        rev_cache,
        clock.clone(),
        TENANT_A.to_owned(),
        Zeroizing::new(seed),
    ));
    let router = build_server_router(state);
    (dir, clock, seed, pool, router)
}

async fn get_active_packs(router: &axum::Router, token: &str) -> Vec<String> {
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/capabilities")
                .header("authorization", format!("Bearer {token}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json: Value = serde_json::from_slice(&bytes).expect("valid JSON");
    json["active_packs"]
        .as_array()
        .expect("active_packs array")
        .iter()
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect()
}

fn mcp_row(id: &str, tenant: &str, pack: &str, enabled: bool) -> UpsertMcpServerInput {
    UpsertMcpServerInput {
        id: id.to_owned(),
        tenant_id: tenant.to_owned(),
        pack_name: pack.to_owned(),
        capability_type: "tool".to_owned(),
        semver: "1.0.0".to_owned(),
        transport: "stdio_sandboxed".to_owned(),
        endpoint_or_cmd: "/usr/lib/nuka/mcp/stub --stdio".to_owned(),
        artifact_sha256: VALID_SHA_A.to_owned(),
        server_capabilities_sha256: VALID_SHA_B.to_owned(),
        manifest_sha256: VALID_SHA_C.to_owned(),
        sandbox_profile_json: r#"{"profile":"mcp_class_a"}"#.to_owned(),
        tools_policy_json: r#"{"pack-search.query":"L0"}"#.to_owned(),
        enabled,
    }
}

#[tokio::test]
async fn capabilities_reflects_runtime_disable_reenable_and_tenant_isolation() {
    let (_dir, clock, seed, pool, router) = setup_fixture("runtime_toggle");
    let token = issue_token(&seed, clock.as_ref());
    let owner_a = ScopedUserCtx::new(
        TenantId::new(TENANT_A).unwrap(),
        UserId::new(OWNER_A).unwrap(),
    );
    let owner_b = ScopedUserCtx::new(
        TenantId::new(TENANT_B).unwrap(),
        UserId::new(OWNER_B).unwrap(),
    );

    // 1. Default returns compiled packs
    let initial = get_active_packs(&router, &token).await;
    assert!(initial.contains(&"pack-personal".to_owned()));
    assert!(initial.contains(&"pack-search".to_owned()));

    // 2. Disabling pack-search for tenant B must NOT affect tenant A
    upsert_mcp_server(
        &pool,
        &seed,
        &owner_b,
        &mcp_row("mcp_b_search", TENANT_B, "pack-search", false),
        clock.as_ref(),
    )
    .unwrap();
    let after_b_disable = get_active_packs(&router, &token).await;
    assert!(after_b_disable.contains(&"pack-search".to_owned()));

    // 3. Disabling pack-search for tenant A excludes it while keeping pack-personal
    upsert_mcp_server(
        &pool,
        &seed,
        &owner_a,
        &mcp_row("mcp_a_search", TENANT_A, "pack-search", false),
        clock.as_ref(),
    )
    .unwrap();
    let after_a_disable = get_active_packs(&router, &token).await;
    assert!(!after_a_disable.contains(&"pack-search".to_owned()));
    assert!(after_a_disable.contains(&"pack-personal".to_owned()));

    // 4. Re-enabling pack-search for tenant A restores it
    set_mcp_server_enabled(&pool, &seed, &owner_a, "mcp_a_search", true, clock.as_ref()).unwrap();
    let after_reenable = get_active_packs(&router, &token).await;
    assert!(after_reenable.contains(&"pack-search".to_owned()));
}

#[cfg(feature = "sku-b2b-f40")]
#[tokio::test]
async fn sku_b2b_f40_never_exposes_pack_domotics_even_if_enabled_in_registry() {
    let (_dir, clock, seed, pool, router) = setup_fixture("b2b_no_domotics");
    let token = issue_token(&seed, clock.as_ref());
    let owner_a = ScopedUserCtx::new(
        TenantId::new(TENANT_A).unwrap(),
        UserId::new(OWNER_A).unwrap(),
    );

    upsert_mcp_server(
        &pool,
        &seed,
        &owner_a,
        &mcp_row("mcp_a_dom", TENANT_A, "pack-domotics", true),
        clock.as_ref(),
    )
    .unwrap();

    let packs = get_active_packs(&router, &token).await;
    assert!(!packs.contains(&"pack-domotics".to_owned()));
}
