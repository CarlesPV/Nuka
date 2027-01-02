#![cfg(all(feature = "bundled-sqlcipher-vendored-openssl", feature = "sqlite-vec"))]
//! Gate 1 (TDD Red) Suite for `nuka_adapters_sqlcipher::mcp_store` (F1B Step 2B).
//!
//! Covers:
//! - `mcp_servers_registry` CRUD, AEAD encryption at rest of `endpoint_or_cmd_enc`,
//!   triple-pin SHA-256 & transport & zero-float `tools_policy_json` validation.
//! - Anti-IDOR tenant isolation on `get_mcp_server_scoped` / `list_mcp_servers_scoped`.
//! - RBAC enforcement (`Member` / `Auditor` denied; `Owner` / `Admin` allowed).
//! - `list_pack_runtime_states` (`pack_name -> bool`).
//! - `freeze_mcp_server_on_pin_fail` (`enabled = 0` + `MCP_PIN_FAIL` 0-PII audit event).
//! - `l3_broker_credentials` CRUD with Barrier 5 `(tenant_id, owner_user_id)` isolation
//!   and `Zeroizing<Vec<u8>>` decrypted secret handling.
//!
//! Strictly deterministic: `FakeClock` only, zero wall-clock calls, zero network calls.

mod common;

use common::{TestTempDir, fake_clock, scoped_ctx, test_seed_a, ts_at};
use nuka_adapters_sqlcipher::admin_ops::init_vault_tenant;
use nuka_adapters_sqlcipher::mcp_store::{
    L3BrokerCredentialMeta, L3BrokerCredentialRecord, McpServerRecord, UpsertMcpServerInput,
    delete_l3_credential, freeze_mcp_server_on_pin_fail, get_l3_credential_for_broker,
    get_mcp_server_scoped, list_l3_credential_scopes, list_mcp_servers_scoped,
    list_pack_runtime_states, set_mcp_server_enabled, upsert_l3_credential, upsert_mcp_server,
};
use nuka_adapters_sqlcipher::pool::{
    DEFAULT_HIGH_PRIORITY_CAPACITY, DEFAULT_LOW_PRIORITY_CAPACITY, DualStorageConfig,
    DualStoragePool,
};
use rusqlite::params;
use zeroize::Zeroizing;

const TENANT_A: &str = "tnt_mcp_a";
const TENANT_B: &str = "tnt_mcp_b";
const OWNER_A: &str = "usr_owner_a";
const ADMIN_A: &str = "usr_admin_a";
const MEMBER_A: &str = "usr_member_a";
const AUDITOR_A: &str = "usr_auditor_a";
const OWNER_B: &str = "usr_owner_b";

const VALID_ARTIFACT_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const VALID_CAPABILITIES_SHA: &str =
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const VALID_MANIFEST_SHA: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

fn pool_config(dir: &TestTempDir, tenant_id: &str) -> DualStorageConfig {
    DualStorageConfig {
        vault_path: dir.join("nuka_vault.db"),
        header_path: dir.join("vault_header.json"),
        ephemeral_path: dir.join("nuka_ephemeral.db"),
        tenant_id: tenant_id.to_owned(),
        high_priority_capacity: DEFAULT_HIGH_PRIORITY_CAPACITY,
        low_priority_capacity: DEFAULT_LOW_PRIORITY_CAPACITY,
    }
}

fn setup_pool(
    prefix: &str,
) -> (
    TestTempDir,
    std::sync::Arc<nuka_ports::FakeClock>,
    [u8; 64],
    DualStoragePool,
) {
    let dir = TestTempDir::new(prefix);
    let clock = fake_clock();
    let seed = test_seed_a();
    let pool = DualStoragePool::open_or_init(pool_config(&dir, TENANT_A), &seed, clock.clone())
        .expect("open dual pool");
    init_vault_tenant(
        &pool,
        &seed,
        TENANT_A,
        OWNER_A,
        "owner-a@test.invalid",
        "Owner A",
        "Tenant A",
        clock.as_ref(),
    )
    .expect("init tenant A");

    init_vault_tenant(
        &pool,
        &seed,
        TENANT_B,
        OWNER_B,
        "owner-b@test.invalid",
        "Owner B",
        "Tenant B",
        clock.as_ref(),
    )
    .expect("init tenant B");

    let now = ts_at(clock.as_ref());
    pool.write_high_priority_sync(move |conn| {
        conn.execute(
            "INSERT INTO users(id, tenant_id, username_hmac, display_name_enc, role, active, created_at)
             VALUES
             (?1, ?4, 'hmac_admin_a', X'01', 'ADMIN', 1, ?5),
             (?2, ?4, 'hmac_member_a', X'01', 'MEMBER', 1, ?5),
             (?3, ?4, 'hmac_auditor_a', X'01', 'AUDITOR', 1, ?5);",
            params![ADMIN_A, MEMBER_A, AUDITOR_A, TENANT_A, now],
        )?;
        Ok(())
    })
    .expect("seed RBAC users");

    (dir, clock, seed, pool)
}

fn sample_mcp_input(
    id: &str,
    tenant_id: &str,
    pack_name: &str,
    enabled: bool,
) -> UpsertMcpServerInput {
    UpsertMcpServerInput {
        id: id.to_owned(),
        tenant_id: tenant_id.to_owned(),
        pack_name: pack_name.to_owned(),
        capability_type: "calendar".to_owned(),
        semver: "1.0.0".to_owned(),
        transport: "stdio_sandboxed".to_owned(),
        endpoint_or_cmd: "/usr/lib/nuka/mcp/cal-server --stdio --secret-arg=tok_test_val"
            .to_owned(),
        artifact_sha256: VALID_ARTIFACT_SHA.to_owned(),
        server_capabilities_sha256: VALID_CAPABILITIES_SHA.to_owned(),
        manifest_sha256: VALID_MANIFEST_SHA.to_owned(),
        sandbox_profile_json: r#"{"profile":"mcp_class_a","network":"none"}"#.to_owned(),
        tools_policy_json: r#"{"calendar.list_events":"L0","calendar.send_invite":"L3"}"#
            .to_owned(),
        enabled,
    }
}

#[test]
fn mcp_server_upsert_encrypts_endpoint_at_rest_and_roundtrips() {
    let (_dir, clock, seed, pool) = setup_pool("mcp_encrypt_rt");
    let owner_a = scoped_ctx(TENANT_A, OWNER_A);
    let input = sample_mcp_input("mcp_cal_1", TENANT_A, "pack-personal", true);

    let saved: McpServerRecord = upsert_mcp_server(&pool, &seed, &owner_a, &input, clock.as_ref())
        .expect("owner upsert mcp server");
    assert_eq!(saved.id, "mcp_cal_1");
    assert_eq!(saved.tenant_id, TENANT_A);
    assert_eq!(saved.pack_name, "pack-personal");
    assert_eq!(saved.transport, "stdio_sandboxed");
    assert_eq!(saved.endpoint_or_cmd, input.endpoint_or_cmd);
    assert_eq!(saved.artifact_sha256, VALID_ARTIFACT_SHA);
    assert_eq!(saved.server_capabilities_sha256, VALID_CAPABILITIES_SHA);
    assert_eq!(saved.manifest_sha256, VALID_MANIFEST_SHA);
    assert!(saved.enabled);

    // Raw DB column must be AEAD ciphertext, never plaintext command bytes.
    let raw_blob: Vec<u8> = pool
        .read_vault_interactive(|conn| {
            Ok(conn.query_row(
                "SELECT endpoint_or_cmd_enc FROM mcp_servers_registry WHERE id = ?1;",
                params!["mcp_cal_1"],
                |r| r.get(0),
            )?)
        })
        .expect("read raw blob");
    assert!(!raw_blob.is_empty());
    let raw_lossy = String::from_utf8_lossy(&raw_blob);
    assert!(!raw_lossy.contains("cal-server"));
    assert!(!raw_lossy.contains("tok_test_val"));

    let fetched = get_mcp_server_scoped(&pool, &seed, &owner_a, "mcp_cal_1")
        .expect("get scoped")
        .expect("record exists");
    assert_eq!(fetched.endpoint_or_cmd, input.endpoint_or_cmd);
    assert_eq!(fetched.pack_name, "pack-personal");
}

#[test]
fn mcp_server_rejects_invalid_hashes_transport_and_float_policy() {
    let (_dir, clock, seed, pool) = setup_pool("mcp_validation");
    let owner_a = scoped_ctx(TENANT_A, OWNER_A);

    // Non-hex artifact_sha256
    let mut bad_hex = sample_mcp_input("mcp_bad_1", TENANT_A, "pack-personal", true);
    bad_hex.artifact_sha256 = "z".repeat(64);
    assert!(upsert_mcp_server(&pool, &seed, &owner_a, &bad_hex, clock.as_ref()).is_err());

    // Wrong length capabilities hash
    let mut bad_len = sample_mcp_input("mcp_bad_2", TENANT_A, "pack-personal", true);
    bad_len.server_capabilities_sha256 = "ab".repeat(16);
    assert!(upsert_mcp_server(&pool, &seed, &owner_a, &bad_len, clock.as_ref()).is_err());

    // Wrong manifest hash
    let mut bad_manifest = sample_mcp_input("mcp_bad_3", TENANT_A, "pack-personal", true);
    bad_manifest.manifest_sha256 = "short".to_owned();
    assert!(upsert_mcp_server(&pool, &seed, &owner_a, &bad_manifest, clock.as_ref()).is_err());

    // Invalid transport
    let mut bad_transport = sample_mcp_input("mcp_bad_4", TENANT_A, "pack-personal", true);
    bad_transport.transport = "ws_untrusted".to_owned();
    assert!(upsert_mcp_server(&pool, &seed, &owner_a, &bad_transport, clock.as_ref()).is_err());

    // Float literal inside tools_policy_json (violates zero-float JCS rule)
    let mut bad_float = sample_mcp_input("mcp_bad_5", TENANT_A, "pack-personal", true);
    bad_float.tools_policy_json = r#"{"calendar.list_events":"L0","score":0.5}"#.to_owned();
    assert!(upsert_mcp_server(&pool, &seed, &owner_a, &bad_float, clock.as_ref()).is_err());
}

#[test]
fn mcp_server_enforces_cross_tenant_isolation_and_rbac() {
    let (_dir, clock, seed, pool) = setup_pool("mcp_idor_rbac");
    let owner_a = scoped_ctx(TENANT_A, OWNER_A);
    let admin_a = scoped_ctx(TENANT_A, ADMIN_A);
    let member_a = scoped_ctx(TENANT_A, MEMBER_A);
    let auditor_a = scoped_ctx(TENANT_A, AUDITOR_A);
    let owner_b = scoped_ctx(TENANT_B, OWNER_B);

    let input_a = sample_mcp_input("mcp_tnt_a_1", TENANT_A, "pack-personal", true);
    let input_b = sample_mcp_input("mcp_tnt_b_1", TENANT_B, "pack-search", true);

    // Member and Auditor denied on upsert
    assert!(upsert_mcp_server(&pool, &seed, &member_a, &input_a, clock.as_ref()).is_err());
    assert!(upsert_mcp_server(&pool, &seed, &auditor_a, &input_a, clock.as_ref()).is_err());

    // Owner and Admin allowed on upsert
    upsert_mcp_server(&pool, &seed, &owner_a, &input_a, clock.as_ref())
        .expect("owner upsert allowed");
    let input_admin = sample_mcp_input("mcp_tnt_a_2", TENANT_A, "pack-search", true);
    upsert_mcp_server(&pool, &seed, &admin_a, &input_admin, clock.as_ref())
        .expect("admin upsert allowed");
    upsert_mcp_server(&pool, &seed, &owner_b, &input_b, clock.as_ref())
        .expect("tenant B owner upsert allowed");

    // Member and Auditor denied on set_mcp_server_enabled
    assert!(
        set_mcp_server_enabled(
            &pool,
            &seed,
            &member_a,
            "mcp_tnt_a_1",
            false,
            clock.as_ref()
        )
        .is_err()
    );
    assert!(
        set_mcp_server_enabled(
            &pool,
            &seed,
            &auditor_a,
            "mcp_tnt_a_1",
            false,
            clock.as_ref()
        )
        .is_err()
    );

    // Admin allowed on set_mcp_server_enabled
    let toggled =
        set_mcp_server_enabled(&pool, &seed, &admin_a, "mcp_tnt_a_1", false, clock.as_ref())
            .expect("admin disable allowed");
    assert!(!toggled.enabled);

    // Cross-tenant anti-IDOR isolation
    assert!(
        get_mcp_server_scoped(&pool, &seed, &owner_b, "mcp_tnt_a_1")
            .expect("scoped read")
            .is_none()
    );
    assert!(
        get_mcp_server_scoped(&pool, &seed, &owner_a, "mcp_tnt_b_1")
            .expect("scoped read")
            .is_none()
    );
    let list_a = list_mcp_servers_scoped(&pool, &seed, &owner_a).expect("list tenant A");
    assert_eq!(list_a.len(), 2);
    assert!(list_a.iter().all(|r| r.tenant_id == TENANT_A));

    let list_b = list_mcp_servers_scoped(&pool, &seed, &owner_b).expect("list tenant B");
    assert_eq!(list_b.len(), 1);
    assert_eq!(list_b[0].id, "mcp_tnt_b_1");
}

#[test]
fn list_pack_runtime_states_aggregates_enabled_flags() {
    let (_dir, clock, seed, pool) = setup_pool("mcp_pack_states");
    let owner_a = scoped_ctx(TENANT_A, OWNER_A);

    // pack-personal has one disabled and one enabled -> true
    upsert_mcp_server(
        &pool,
        &seed,
        &owner_a,
        &sample_mcp_input("mcp_p1", TENANT_A, "pack-personal", false),
        clock.as_ref(),
    )
    .unwrap();
    upsert_mcp_server(
        &pool,
        &seed,
        &owner_a,
        &sample_mcp_input("mcp_p2", TENANT_A, "pack-personal", true),
        clock.as_ref(),
    )
    .unwrap();

    // pack-search has only disabled entries -> false
    upsert_mcp_server(
        &pool,
        &seed,
        &owner_a,
        &sample_mcp_input("mcp_s1", TENANT_A, "pack-search", false),
        clock.as_ref(),
    )
    .unwrap();

    let states = list_pack_runtime_states(&pool, TENANT_A).expect("list pack states");
    assert_eq!(states.get("pack-personal"), Some(&true));
    assert_eq!(states.get("pack-search"), Some(&false));

    // Disabling the remaining pack-personal server flips state to false
    set_mcp_server_enabled(&pool, &seed, &owner_a, "mcp_p2", false, clock.as_ref()).unwrap();
    let states_after = list_pack_runtime_states(&pool, TENANT_A).expect("list pack states after");
    assert_eq!(states_after.get("pack-personal"), Some(&false));
}

#[test]
fn freeze_mcp_server_on_pin_fail_disables_and_appends_audit_event() {
    let (_dir, clock, seed, pool) = setup_pool("mcp_pin_fail_freeze");
    let owner_a = scoped_ctx(TENANT_A, OWNER_A);

    upsert_mcp_server(
        &pool,
        &seed,
        &owner_a,
        &sample_mcp_input("mcp_freeze_1", TENANT_A, "pack-personal", true),
        clock.as_ref(),
    )
    .unwrap();

    clock.advance_millis(10_000);
    freeze_mcp_server_on_pin_fail(
        &pool,
        &seed,
        TENANT_A,
        "mcp_freeze_1",
        "capabilities_sha256_mismatch",
        clock.as_ref(),
    )
    .expect("freeze on pin fail");

    let rec = get_mcp_server_scoped(&pool, &seed, &owner_a, "mcp_freeze_1")
        .unwrap()
        .expect("record exists");
    assert!(!rec.enabled);

    // Must append a 0-PII MCP_PIN_FAIL event to security_audit_logs
    let (count, meta_json): (i64, String) = pool
        .read_vault_interactive(|conn| {
            let count: i64 = conn.query_row(
                "SELECT COUNT(*) FROM security_audit_logs WHERE tenant_id = ?1 AND event_type = 'MCP_PIN_FAIL';",
                params![TENANT_A],
                |r| r.get(0),
            )?;
            let meta: String = conn.query_row(
                "SELECT technical_metadata_json FROM security_audit_logs WHERE tenant_id = ?1 AND event_type = 'MCP_PIN_FAIL' ORDER BY id DESC LIMIT 1;",
                params![TENANT_A],
                |r| r.get(0),
            )?;
            Ok((count, meta))
        })
        .expect("query audit log");
    assert_eq!(count, 1);
    assert!(meta_json.contains("mcp_freeze_1"));
    assert!(!meta_json.contains("tok_test_val"));
}

#[test]
fn l3_broker_credentials_crud_enforces_barrier5_owner_isolation() {
    let (_dir, clock, seed, pool) = setup_pool("mcp_l3_creds");
    let owner_a = scoped_ctx(TENANT_A, OWNER_A);
    let member_a = scoped_ctx(TENANT_A, MEMBER_A);
    let owner_b = scoped_ctx(TENANT_B, OWNER_B);

    let secret = b"oauth_refresh_token_synthetic_test_value_99";
    let meta: L3BrokerCredentialMeta = upsert_l3_credential(
        &pool,
        &seed,
        &owner_a,
        "cred_cal_1",
        "pack-personal.caldav",
        secret,
        clock.as_ref(),
    )
    .expect("upsert l3 credential");
    assert_eq!(meta.id, "cred_cal_1");
    assert_eq!(meta.tenant_id, TENANT_A);
    assert_eq!(meta.owner_user_id, OWNER_A);
    assert_eq!(meta.provider_scope, "pack-personal.caldav");

    // Raw DB blob must not contain plaintext secret bytes
    let raw_enc: Vec<u8> = pool
        .read_vault_interactive(|conn| {
            Ok(conn.query_row(
                "SELECT credentials_enc FROM l3_broker_credentials WHERE id = ?1;",
                params!["cred_cal_1"],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert!(!String::from_utf8_lossy(&raw_enc).contains("oauth_refresh_token_synthetic"));

    // Exact (tenant_id, owner_user_id) gets decrypted Zeroizing<Vec<u8>>
    let rec: L3BrokerCredentialRecord =
        get_l3_credential_for_broker(&pool, &seed, &owner_a, "cred_cal_1")
            .expect("broker read")
            .expect("credential found");
    let secret_bytes: &Zeroizing<Vec<u8>> = &rec.secret_bytes;
    assert_eq!(secret_bytes.as_slice(), secret);

    // Other user in same tenant and other tenant are denied (Barrier 5)
    assert!(
        get_l3_credential_for_broker(&pool, &seed, &member_a, "cred_cal_1")
            .expect("member read")
            .is_none()
    );
    assert!(
        get_l3_credential_for_broker(&pool, &seed, &owner_b, "cred_cal_1")
            .expect("other tenant read")
            .is_none()
    );

    // Metadata listing omits secret bytes and is user-scoped
    let scopes_owner = list_l3_credential_scopes(&pool, &owner_a).expect("owner scopes");
    assert_eq!(scopes_owner.len(), 1);
    assert_eq!(scopes_owner[0].id, "cred_cal_1");
    let scopes_member = list_l3_credential_scopes(&pool, &member_a).expect("member scopes");
    assert!(scopes_member.is_empty());

    // Delete by non-owner must not delete the row
    assert!(!delete_l3_credential(&pool, &seed, &member_a, "cred_cal_1", clock.as_ref()).unwrap());
    assert!(
        get_l3_credential_for_broker(&pool, &seed, &owner_a, "cred_cal_1")
            .unwrap()
            .is_some()
    );

    // Delete by owner removes row
    assert!(delete_l3_credential(&pool, &seed, &owner_a, "cred_cal_1", clock.as_ref()).unwrap());
    assert!(
        get_l3_credential_for_broker(&pool, &seed, &owner_a, "cred_cal_1")
            .unwrap()
            .is_none()
    );
}
