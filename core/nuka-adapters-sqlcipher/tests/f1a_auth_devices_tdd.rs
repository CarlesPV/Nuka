#![cfg(all(feature = "bundled-sqlcipher-vendored-openssl", feature = "sqlite-vec"))]
//! Gate 1 (TDD Red) Suite for `nuka_adapters_sqlcipher::device_store` (F1A Auth/Devices/Pairing).
//!
//! Deterministic invariants:
//! - Uses `nuka_ports::FakeClock` exclusively (zero wall-clock calls, zero SQL clock functions).
//! - Zero network calls.
//! - Real `bundled-sqlcipher-vendored-openssl` + `sqlite-vec` dual storage pool.
//! - Covers happy paths, edge cases, tenant isolation, and negative security cases.

mod common;

use common::{TestTempDir, derive_tenant_material, fake_clock, test_seed_a, ts_at, ts_plus};
use nuka_adapters_sqlcipher::admin_ops::init_vault_tenant;
use nuka_adapters_sqlcipher::device_store::{
    PendingDeviceInput, confirm_device_sas_and_create_session, fail_pending_device_sas,
    get_device_with_user_role, get_user_role_and_active, list_devices_paginated,
    lookup_session_by_refresh_hash, register_pending_device, revoke_device_api,
    revoke_token_family, rotate_device_pubkey, rotate_refresh_session,
};
use nuka_adapters_sqlcipher::pool::{
    DEFAULT_HIGH_PRIORITY_CAPACITY, DEFAULT_LOW_PRIORITY_CAPACITY, DualStorageConfig,
    DualStoragePool,
};
use nuka_domain::autonomy::UserRole;
use nuka_infra_common::crypto::aead::{
    AadColumnContext, DekWrapContext, decrypt_column_aead, unwrap_dek,
};
use nuka_infra_common::crypto::signing::P256Keypair;
use rusqlite::params;

const TENANT_A: &str = "tnt_dev_a";
const TENANT_B: &str = "tnt_dev_b";
const OWNER_A: &str = "usr_owner_a";
const MEMBER_A: &str = "usr_member_a";
const INACTIVE_A: &str = "usr_inactive_a";
const OWNER_B: &str = "usr_owner_b";
const SESSION_TTL_30D_MS: i64 = 30 * 86_400_000;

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

    let now = ts_at(clock.as_ref());
    pool.write_high_priority_sync(move |conn| {
        conn.execute(
            "INSERT INTO users(id, tenant_id, username_hmac, display_name_enc, role, active, created_at)
             VALUES
             (?1, ?3, 'hmac_member_a', X'01', 'MEMBER', 1, ?4),
             (?2, ?3, 'hmac_inactive_a', X'01', 'MEMBER', 0, ?4);",
            params![MEMBER_A, INACTIVE_A, TENANT_A, now],
        )?;
        Ok(())
    })
    .expect("seed extra users");

    (dir, clock, seed, pool)
}

fn audit_count(pool: &DualStoragePool, tenant_id: &str) -> i64 {
    let tenant = tenant_id.to_owned();
    pool.read_vault_interactive(move |conn| {
        Ok(conn.query_row(
            "SELECT COUNT(*) FROM security_audit_logs WHERE tenant_id = ?1;",
            params![tenant],
            |r| r.get(0),
        )?)
    })
    .expect("count audit rows")
}

#[test]
fn register_pending_device_encrypts_name_sets_initial_state_and_audits() {
    let (_dir, clock, seed, pool) = setup_pool("f1a_reg_pending");
    let mat = derive_tenant_material(&seed, TENANT_A, 1, 1, 1);
    let kp = P256Keypair::from_seed([0x11u8; 32]).unwrap();
    let before_audits = audit_count(&pool, TENANT_A);

    let input = PendingDeviceInput {
        device_id: "dev_pend_1".to_owned(),
        tenant_id: TENANT_A.to_owned(),
        user_id: OWNER_A.to_owned(),
        device_label: "Pixel Test Device".to_owned(),
        platform: "android".to_owned(),
        device_pubkey_spki: kp.pubkey_spki_der(),
        hardware_attestation_tier: "STRONGBOX".to_owned(),
    };
    let rec = register_pending_device(&pool, &seed, &input, clock.as_ref())
        .expect("register_pending_device succeeds");

    assert_eq!(rec.device_id, "dev_pend_1");
    assert_eq!(rec.tenant_id, TENANT_A);
    assert_eq!(rec.user_id, OWNER_A);
    assert_eq!(rec.pairing_state, "PENDING_SAS_CONFIRMATION");
    assert!(!rec.host_spki_confirmed);
    assert_eq!(rec.crl_verification_status, "UNVERIFIED_OFFLINE");
    assert_eq!(rec.hardware_attestation_tier, "STRONGBOX");
    assert!(rec.revoked_at.is_none());

    // Raw DB column must be AEAD-encrypted with tenant AEAD_DEK and zero plaintext leak.
    let (raw_name, wrapped_dek, spki_db, host_confirmed, crl_status): (
        Vec<u8>,
        Vec<u8>,
        Vec<u8>,
        i64,
        String,
    ) = pool
        .read_vault_interactive(|conn| {
            let row = conn.query_row(
                "SELECT device_name_enc, device_pubkey_spki, host_spki_confirmed, crl_verification_status
                 FROM devices WHERE tenant_id = ?1 AND id = 'dev_pend_1';",
                params![TENANT_A],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )?;
            let wrapped: Vec<u8> = conn.query_row(
                "SELECT wrapped_dek_enc FROM tenant_keys
                 WHERE tenant_id = ?1 AND key_purpose = 'AEAD_DEK' AND key_version = 1;",
                params![TENANT_A],
                |r| r.get(0),
            )?;
            Ok((row.0, wrapped, row.1, row.2, row.3))
        })
        .expect("read raw device row");

    assert!(
        !raw_name
            .windows(b"Pixel Test Device".len())
            .any(|w| w == b"Pixel Test Device")
    );
    assert_eq!(host_confirmed, 0);
    assert_eq!(crl_status, "UNVERIFIED_OFFLINE");
    assert_eq!(spki_db, kp.pubkey_spki_der());

    let aead_dek = unwrap_dek(
        &mat.app_aead_kek,
        &DekWrapContext {
            tenant_id: TENANT_A.to_owned(),
            key_version: 1,
            key_purpose: "AEAD_DEK".to_owned(),
        },
        &wrapped_dek,
    )
    .expect("unwrap AEAD_DEK");
    let decrypted = decrypt_column_aead(
        &aead_dek,
        &AadColumnContext {
            tenant_id: TENANT_A.to_owned(),
            table: "devices".to_owned(),
            row_id: "dev_pend_1".to_owned(),
            column: "device_name_enc".to_owned(),
            key_version: 1,
        },
        &raw_name,
    )
    .expect("decrypt device_name_enc");
    assert_eq!(decrypted, b"Pixel Test Device");

    assert!(
        audit_count(&pool, TENANT_A) > before_audits,
        "register_pending_device must append an audit event"
    );
}

#[test]
fn confirm_device_sas_activates_creates_session_caps_at_3_and_rejects_non_pending() {
    let (_dir, clock, seed, pool) = setup_pool("f1a_confirm_sas");
    let kp = P256Keypair::from_seed([0x21u8; 32]).unwrap();
    let input = PendingDeviceInput {
        device_id: "dev_sas_1".to_owned(),
        tenant_id: TENANT_A.to_owned(),
        user_id: OWNER_A.to_owned(),
        device_label: "Laptop Win11".to_owned(),
        platform: "windows".to_owned(),
        device_pubkey_spki: kp.pubkey_spki_der(),
        hardware_attestation_tier: "TPM2".to_owned(),
    };
    register_pending_device(&pool, &seed, &input, clock.as_ref()).unwrap();

    // Pre-seed 3 active sessions on this device so confirming creates the 4th and must revoke oldest.
    let t0 = ts_at(clock.as_ref());
    let t1 = ts_plus(&clock, 1_000);
    let t2 = ts_plus(&clock, 2_000);
    let exp = ts_plus(&clock, SESSION_TTL_30D_MS);
    pool.write_high_priority_sync(move |conn| {
        conn.execute(
            "INSERT INTO sessions(id, tenant_id, device_id, auth_epoch, token_family_id, refresh_token_hash, expires_at, created_at)
             VALUES
             ('ses_old_1', ?1, 'dev_sas_1', 1, 'fam_old_1', X'0101', ?5, ?2),
             ('ses_old_2', ?1, 'dev_sas_1', 1, 'fam_old_2', X'0202', ?5, ?3),
             ('ses_old_3', ?1, 'dev_sas_1', 1, 'fam_old_3', X'0303', ?5, ?4);",
            params![TENANT_A, t0, t1, t2, exp],
        )?;
        Ok(())
    })
    .unwrap();

    let _ = clock.advance_millis(5_000);
    let new_hash = [0xAAu8; 32];
    let confirmed = confirm_device_sas_and_create_session(
        &pool,
        &seed,
        TENANT_A,
        "dev_sas_1",
        "ses_sas_new",
        "fam_sas_new",
        &new_hash,
        1,
        SESSION_TTL_30D_MS,
        clock.as_ref(),
    )
    .expect("confirm_device_sas_and_create_session succeeds");

    assert_eq!(confirmed.device.pairing_state, "ACTIVE");
    assert!(confirmed.device.host_spki_confirmed);
    assert_eq!(confirmed.session_id, "ses_sas_new");
    assert_eq!(confirmed.revoked_session_ids, vec!["ses_old_1".to_owned()]);

    // Verify DB state: exactly 3 active sessions remain (ses_old_1 revoked).
    let (active_cnt, old1_revoked): (i64, Option<String>) = pool
        .read_vault_interactive(|conn| {
            let cnt: i64 = conn.query_row(
                "SELECT COUNT(*) FROM sessions
                 WHERE tenant_id = ?1 AND device_id = 'dev_sas_1'
                   AND revoked_at IS NULL AND rotated_at IS NULL;",
                params![TENANT_A],
                |r| r.get(0),
            )?;
            let rev: Option<String> = conn.query_row(
                "SELECT revoked_at FROM sessions WHERE tenant_id = ?1 AND id = 'ses_old_1';",
                params![TENANT_A],
                |r| r.get(0),
            )?;
            Ok((cnt, rev))
        })
        .unwrap();
    assert_eq!(active_cnt, 3);
    assert!(old1_revoked.is_some());

    // Negative: confirming an already-ACTIVE device must fail closed.
    let reconfirm = confirm_device_sas_and_create_session(
        &pool,
        &seed,
        TENANT_A,
        "dev_sas_1",
        "ses_sas_dup",
        "fam_sas_dup",
        &[0xBBu8; 32],
        1,
        SESSION_TTL_30D_MS,
        clock.as_ref(),
    );
    assert!(reconfirm.is_err(), "cannot confirm already-ACTIVE device");

    // Negative: confirming a REVOKED device must fail closed.
    revoke_device_api(
        &pool,
        &seed,
        TENANT_A,
        "dev_sas_1",
        OWNER_A,
        "user_lost_device",
        clock.as_ref(),
    )
    .unwrap();
    let confirm_revoked = confirm_device_sas_and_create_session(
        &pool,
        &seed,
        TENANT_A,
        "dev_sas_1",
        "ses_sas_rev",
        "fam_sas_rev",
        &[0xCCu8; 32],
        1,
        SESSION_TTL_30D_MS,
        clock.as_ref(),
    );
    assert!(confirm_revoked.is_err(), "cannot confirm REVOKED device");
}

#[test]
fn fail_pending_device_sas_revokes_pending_and_blocks_later_confirmation() {
    let (_dir, clock, seed, pool) = setup_pool("f1a_fail_sas");
    let kp = P256Keypair::from_seed([0x31u8; 32]).unwrap();
    register_pending_device(
        &pool,
        &seed,
        &PendingDeviceInput {
            device_id: "dev_fail_sas".to_owned(),
            tenant_id: TENANT_A.to_owned(),
            user_id: MEMBER_A.to_owned(),
            device_label: "Pending Phone".to_owned(),
            platform: "android".to_owned(),
            device_pubkey_spki: kp.pubkey_spki_der(),
            hardware_attestation_tier: "TEE".to_owned(),
        },
        clock.as_ref(),
    )
    .unwrap();

    let _ = clock.advance_millis(1_000);
    fail_pending_device_sas(&pool, &seed, TENANT_A, "dev_fail_sas", clock.as_ref())
        .expect("fail_pending_device_sas marks pending device REVOKED");

    let info = get_device_with_user_role(&pool, TENANT_A, "dev_fail_sas")
        .unwrap()
        .expect("device still exists in DB");
    assert_eq!(info.device.pairing_state, "REVOKED");
    assert!(info.device.revoked_at.is_some());
    assert!(!info.device.host_spki_confirmed);

    // Subsequent confirmation must fail closed.
    assert!(
        confirm_device_sas_and_create_session(
            &pool,
            &seed,
            TENANT_A,
            "dev_fail_sas",
            "ses_after_fail",
            "fam_after_fail",
            &[0x44u8; 32],
            1,
            SESSION_TTL_30D_MS,
            clock.as_ref(),
        )
        .is_err()
    );

    // fail_pending_device_sas must reject an already-ACTIVE device.
    let kp2 = P256Keypair::from_seed([0x32u8; 32]).unwrap();
    register_pending_device(
        &pool,
        &seed,
        &PendingDeviceInput {
            device_id: "dev_active_guard".to_owned(),
            tenant_id: TENANT_A.to_owned(),
            user_id: OWNER_A.to_owned(),
            device_label: "Active Guard".to_owned(),
            platform: "linux".to_owned(),
            device_pubkey_spki: kp2.pubkey_spki_der(),
            hardware_attestation_tier: "SOFTWARE_AUDIT".to_owned(),
        },
        clock.as_ref(),
    )
    .unwrap();
    confirm_device_sas_and_create_session(
        &pool,
        &seed,
        TENANT_A,
        "dev_active_guard",
        "ses_ag_1",
        "fam_ag_1",
        &[0x45u8; 32],
        1,
        SESSION_TTL_30D_MS,
        clock.as_ref(),
    )
    .unwrap();
    assert!(
        fail_pending_device_sas(&pool, &seed, TENANT_A, "dev_active_guard", clock.as_ref())
            .is_err(),
        "fail_pending_device_sas must not revoke an already-ACTIVE device"
    );
}

#[test]
fn rotate_refresh_session_and_revoke_token_family_enforce_single_use() {
    let (_dir, clock, seed, pool) = setup_pool("f1a_rotate_ses");
    let kp = P256Keypair::from_seed([0x41u8; 32]).unwrap();
    register_pending_device(
        &pool,
        &seed,
        &PendingDeviceInput {
            device_id: "dev_rot_ses".to_owned(),
            tenant_id: TENANT_A.to_owned(),
            user_id: OWNER_A.to_owned(),
            device_label: "Refresh Device".to_owned(),
            platform: "android".to_owned(),
            device_pubkey_spki: kp.pubkey_spki_der(),
            hardware_attestation_tier: "STRONGBOX".to_owned(),
        },
        clock.as_ref(),
    )
    .unwrap();

    let h1 = [0x10u8; 32];
    let h2 = [0x20u8; 32];
    let h3 = [0x30u8; 32];
    let h_other = [0x99u8; 32];
    confirm_device_sas_and_create_session(
        &pool,
        &seed,
        TENANT_A,
        "dev_rot_ses",
        "ses_1",
        "fam_target",
        &h1,
        1,
        SESSION_TTL_30D_MS,
        clock.as_ref(),
    )
    .unwrap();

    // Unrelated token family on same device must survive family revocation.
    let now = ts_at(clock.as_ref());
    let exp = ts_plus(&clock, SESSION_TTL_30D_MS);
    pool.write_high_priority_sync(move |conn| {
        conn.execute(
            "INSERT INTO sessions(id, tenant_id, device_id, auth_epoch, token_family_id, refresh_token_hash, expires_at, created_at)
             VALUES ('ses_other_fam', ?1, 'dev_rot_ses', 1, 'fam_other', ?2, ?3, ?4);",
            params![TENANT_A, h_other.as_slice(), exp, now],
        )?;
        Ok(())
    })
    .unwrap();

    // Lookup unknown hash returns None.
    assert!(
        lookup_session_by_refresh_hash(&pool, TENANT_A, &[0xFFu8; 32])
            .unwrap()
            .is_none()
    );

    let found1 = lookup_session_by_refresh_hash(&pool, TENANT_A, &h1)
        .unwrap()
        .expect("ses_1 found");
    assert_eq!(found1.session_id, "ses_1");
    assert_eq!(found1.token_family_id, "fam_target");
    assert_eq!(found1.pairing_state, "ACTIVE");
    assert!(found1.rotated_at.is_none());
    assert!(found1.revoked_at.is_none());
    assert_eq!(found1.device_pubkey_spki, kp.pubkey_spki_der());

    // First rotation: ses_1 -> ses_2.
    let _ = clock.advance_millis(60_000);
    let rot1 = rotate_refresh_session(
        &pool,
        &seed,
        TENANT_A,
        "ses_1",
        "ses_2",
        &h2,
        1,
        SESSION_TTL_30D_MS,
        clock.as_ref(),
    )
    .expect("rotate ses_1 -> ses_2");
    assert_eq!(rot1.session_id, "ses_2");
    assert_eq!(rot1.token_family_id, "fam_target");

    let after_rot1 = lookup_session_by_refresh_hash(&pool, TENANT_A, &h1)
        .unwrap()
        .expect("ses_1 preserved for reuse detection");
    assert!(after_rot1.rotated_at.is_some());

    // Negative: double-rotation of already-rotated ses_1 must fail closed.
    let double_rot = rotate_refresh_session(
        &pool,
        &seed,
        TENANT_A,
        "ses_1",
        "ses_double",
        &[0x25u8; 32],
        1,
        SESSION_TTL_30D_MS,
        clock.as_ref(),
    );
    assert!(double_rot.is_err(), "double-rotation of ses_1 must fail");

    // Second rotation: ses_2 -> ses_3.
    let _ = clock.advance_millis(60_000);
    rotate_refresh_session(
        &pool,
        &seed,
        TENANT_A,
        "ses_2",
        "ses_3",
        &h3,
        1,
        SESSION_TTL_30D_MS,
        clock.as_ref(),
    )
    .expect("rotate ses_2 -> ses_3");

    // Revoke entire target family.
    let _ = clock.advance_millis(5_000);
    let revoked_ids = revoke_token_family(
        &pool,
        &seed,
        TENANT_A,
        "fam_target",
        "refresh_token_reuse",
        clock.as_ref(),
    )
    .expect("revoke_token_family succeeds");
    assert!(revoked_ids.contains(&"ses_1".to_owned()));
    assert!(revoked_ids.contains(&"ses_2".to_owned()));
    assert!(revoked_ids.contains(&"ses_3".to_owned()));
    assert!(!revoked_ids.contains(&"ses_other_fam".to_owned()));

    let s3 = lookup_session_by_refresh_hash(&pool, TENANT_A, &h3)
        .unwrap()
        .unwrap();
    assert!(s3.revoked_at.is_some());
    let s_other = lookup_session_by_refresh_hash(&pool, TENANT_A, &h_other)
        .unwrap()
        .unwrap();
    assert!(s_other.revoked_at.is_none());
}

#[test]
fn list_devices_paginated_enforces_tenant_isolation_user_filter_and_cursor() {
    let (_dir, clock, seed, pool) = setup_pool("f1a_list_dev");

    // Seed a second tenant directly to prove strict tenant isolation.
    let now = ts_at(clock.as_ref());
    let kp_b = P256Keypair::from_seed([0x77u8; 32]).unwrap();
    let spki_b = kp_b.pubkey_spki_der();
    pool.write_high_priority_sync(move |conn| {
        conn.execute(
            "INSERT INTO tenants(id, display_name_enc, created_at) VALUES (?1, X'01', ?2);",
            params![TENANT_B, now],
        )?;
        conn.execute(
            "INSERT INTO users(id, tenant_id, username_hmac, display_name_enc, role, active, created_at)
             VALUES (?1, ?2, 'hmac_owner_b', X'01', 'OWNER', 1, ?3);",
            params![OWNER_B, TENANT_B, now],
        )?;
        conn.execute(
            "INSERT INTO devices(id, tenant_id, user_id, device_name_enc, platform, pairing_state, signing_alg, device_pubkey_spki, hardware_attestation_tier, crl_verification_status, host_spki_confirmed, created_at)
             VALUES ('dev_b_1', ?1, ?2, X'01', 'android', 'ACTIVE', 'ES256_DER_LOW_S', ?3, 'STRONGBOX', 'UNVERIFIED_OFFLINE', 1, ?4);",
            params![TENANT_B, OWNER_B, spki_b, now],
        )?;
        Ok(())
    })
    .unwrap();

    // Register 4 devices in Tenant A (2 OWNER_A, 2 MEMBER_A).
    for (idx, (dev_id, uid)) in [
        ("dev_a_1", OWNER_A),
        ("dev_a_2", MEMBER_A),
        ("dev_a_3", OWNER_A),
        ("dev_a_4", MEMBER_A),
    ]
    .into_iter()
    .enumerate()
    {
        let _ = clock.advance_millis(1_000);
        let kp = P256Keypair::from_seed([0x50 + idx as u8; 32]).unwrap();
        register_pending_device(
            &pool,
            &seed,
            &PendingDeviceInput {
                device_id: dev_id.to_owned(),
                tenant_id: TENANT_A.to_owned(),
                user_id: uid.to_owned(),
                device_label: format!("Device {dev_id}"),
                platform: "android".to_owned(),
                device_pubkey_spki: kp.pubkey_spki_der(),
                hardware_attestation_tier: "STRONGBOX".to_owned(),
            },
            clock.as_ref(),
        )
        .unwrap();
    }

    // OWNER view across 2 cursor pages returns all 4 Tenant A devices and ZERO Tenant B devices.
    let p1 = list_devices_paginated(&pool, TENANT_A, None, None, 2).unwrap();
    assert_eq!(p1.items.len(), 2);
    assert!(p1.next_cursor.is_some());
    let p2 = list_devices_paginated(&pool, TENANT_A, None, p1.next_cursor.as_deref(), 2).unwrap();
    assert_eq!(p2.items.len(), 2);
    assert!(p2.next_cursor.is_none());

    let mut all_ids: Vec<String> = p1
        .items
        .into_iter()
        .chain(p2.items)
        .map(|d| d.device_id)
        .collect();
    all_ids.sort();
    assert_eq!(all_ids, vec!["dev_a_1", "dev_a_2", "dev_a_3", "dev_a_4"]);

    // MEMBER filter returns strictly MEMBER_A's 2 devices.
    let member_page = list_devices_paginated(&pool, TENANT_A, Some(MEMBER_A), None, 10).unwrap();
    assert_eq!(member_page.items.len(), 2);
    assert!(member_page.items.iter().all(|d| d.user_id == MEMBER_A));
    assert!(member_page.next_cursor.is_none());
}

#[test]
fn get_user_role_and_active_and_get_device_with_user_role_enforce_isolation() {
    let (_dir, clock, seed, pool) = setup_pool("f1a_role_lookup");

    assert_eq!(
        get_user_role_and_active(&pool, TENANT_A, OWNER_A).unwrap(),
        Some((UserRole::Owner, true))
    );
    assert_eq!(
        get_user_role_and_active(&pool, TENANT_A, MEMBER_A).unwrap(),
        Some((UserRole::Member, true))
    );
    assert_eq!(
        get_user_role_and_active(&pool, TENANT_A, INACTIVE_A).unwrap(),
        Some((UserRole::Member, false))
    );
    assert_eq!(
        get_user_role_and_active(&pool, TENANT_A, "usr_missing").unwrap(),
        None
    );
    assert_eq!(
        get_user_role_and_active(&pool, TENANT_B, OWNER_A).unwrap(),
        None
    );

    let kp = P256Keypair::from_seed([0x61u8; 32]).unwrap();
    register_pending_device(
        &pool,
        &seed,
        &PendingDeviceInput {
            device_id: "dev_role_1".to_owned(),
            tenant_id: TENANT_A.to_owned(),
            user_id: MEMBER_A.to_owned(),
            device_label: "Member Device".to_owned(),
            platform: "android".to_owned(),
            device_pubkey_spki: kp.pubkey_spki_der(),
            hardware_attestation_tier: "TEE".to_owned(),
        },
        clock.as_ref(),
    )
    .unwrap();

    let found = get_device_with_user_role(&pool, TENANT_A, "dev_role_1")
        .unwrap()
        .expect("device with role");
    assert_eq!(found.device.device_id, "dev_role_1");
    assert_eq!(found.owner_role, UserRole::Member);
    assert!(found.owner_active);
    assert_eq!(found.device_pubkey_spki, kp.pubkey_spki_der());

    // Cross-tenant lookup returns None.
    assert!(
        get_device_with_user_role(&pool, TENANT_B, "dev_role_1")
            .unwrap()
            .is_none()
    );
}

#[test]
fn rotate_device_pubkey_resets_crl_and_rejects_pending_or_revoked() {
    let (_dir, clock, seed, pool) = setup_pool("f1a_rot_pk");
    let kp_old = P256Keypair::from_seed([0x71u8; 32]).unwrap();
    let kp_new = P256Keypair::from_seed([0x72u8; 32]).unwrap();

    register_pending_device(
        &pool,
        &seed,
        &PendingDeviceInput {
            device_id: "dev_pk_1".to_owned(),
            tenant_id: TENANT_A.to_owned(),
            user_id: OWNER_A.to_owned(),
            device_label: "Rotatable".to_owned(),
            platform: "android".to_owned(),
            device_pubkey_spki: kp_old.pubkey_spki_der(),
            hardware_attestation_tier: "STRONGBOX".to_owned(),
        },
        clock.as_ref(),
    )
    .unwrap();

    // Negative: rotating a PENDING_SAS_CONFIRMATION device must fail.
    assert!(
        rotate_device_pubkey(
            &pool,
            &seed,
            TENANT_A,
            "dev_pk_1",
            &kp_new.pubkey_spki_der(),
            "STRONGBOX",
            clock.as_ref(),
        )
        .is_err()
    );

    confirm_device_sas_and_create_session(
        &pool,
        &seed,
        TENANT_A,
        "dev_pk_1",
        "ses_pk_1",
        "fam_pk_1",
        &[0x73u8; 32],
        1,
        SESSION_TTL_30D_MS,
        clock.as_ref(),
    )
    .unwrap();

    // Simulate prior offline CRL verification.
    pool.write_high_priority_sync(|conn| {
        conn.execute(
            "UPDATE devices SET crl_verification_status = 'VERIFIED_OFFLINE_CRL'
             WHERE tenant_id = ?1 AND id = 'dev_pk_1';",
            params![TENANT_A],
        )?;
        Ok(())
    })
    .unwrap();

    let before_audits = audit_count(&pool, TENANT_A);
    let _ = clock.advance_millis(5_000);
    let rotated = rotate_device_pubkey(
        &pool,
        &seed,
        TENANT_A,
        "dev_pk_1",
        &kp_new.pubkey_spki_der(),
        "TEE",
        clock.as_ref(),
    )
    .expect("rotate_device_pubkey succeeds");

    assert_eq!(rotated.crl_verification_status, "UNVERIFIED_OFFLINE");
    assert_eq!(rotated.hardware_attestation_tier, "TEE");
    assert!(audit_count(&pool, TENANT_A) > before_audits);

    let after = get_device_with_user_role(&pool, TENANT_A, "dev_pk_1")
        .unwrap()
        .unwrap();
    assert_eq!(after.device_pubkey_spki, kp_new.pubkey_spki_der());
    assert_eq!(after.device.crl_verification_status, "UNVERIFIED_OFFLINE");

    // Negative: rotating a REVOKED device must fail.
    revoke_device_api(
        &pool,
        &seed,
        TENANT_A,
        "dev_pk_1",
        OWNER_A,
        "compromised",
        clock.as_ref(),
    )
    .unwrap();
    assert!(
        rotate_device_pubkey(
            &pool,
            &seed,
            TENANT_A,
            "dev_pk_1",
            &kp_old.pubkey_spki_der(),
            "STRONGBOX",
            clock.as_ref(),
        )
        .is_err()
    );
}

#[test]
fn revoke_device_api_revokes_active_sessions_returns_ids_and_audits() {
    let (_dir, clock, seed, pool) = setup_pool("f1a_rev_api");
    let kp1 = P256Keypair::from_seed([0x81u8; 32]).unwrap();
    let kp2 = P256Keypair::from_seed([0x82u8; 32]).unwrap();

    for (dev_id, kp) in [("dev_rev_target", &kp1), ("dev_rev_other", &kp2)] {
        register_pending_device(
            &pool,
            &seed,
            &PendingDeviceInput {
                device_id: dev_id.to_owned(),
                tenant_id: TENANT_A.to_owned(),
                user_id: OWNER_A.to_owned(),
                device_label: dev_id.to_owned(),
                platform: "android".to_owned(),
                device_pubkey_spki: kp.pubkey_spki_der(),
                hardware_attestation_tier: "STRONGBOX".to_owned(),
            },
            clock.as_ref(),
        )
        .unwrap();
    }
    confirm_device_sas_and_create_session(
        &pool,
        &seed,
        TENANT_A,
        "dev_rev_target",
        "ses_t_1",
        "fam_t_1",
        &[0x83u8; 32],
        1,
        SESSION_TTL_30D_MS,
        clock.as_ref(),
    )
    .unwrap();
    confirm_device_sas_and_create_session(
        &pool,
        &seed,
        TENANT_A,
        "dev_rev_other",
        "ses_o_1",
        "fam_o_1",
        &[0x84u8; 32],
        1,
        SESSION_TTL_30D_MS,
        clock.as_ref(),
    )
    .unwrap();

    let now = ts_at(clock.as_ref());
    let exp = ts_plus(&clock, SESSION_TTL_30D_MS);
    pool.write_high_priority_sync(move |conn| {
        conn.execute(
            "INSERT INTO sessions(id, tenant_id, device_id, auth_epoch, token_family_id, refresh_token_hash, expires_at, revoked_at, created_at)
             VALUES
             ('ses_t_2', ?1, 'dev_rev_target', 1, 'fam_t_2', X'8585', ?2, NULL, ?3),
             ('ses_t_already_rev', ?1, 'dev_rev_target', 1, 'fam_t_3', X'8686', ?2, ?3, ?3);",
            params![TENANT_A, exp, now],
        )?;
        Ok(())
    })
    .unwrap();

    let before_audits = audit_count(&pool, TENANT_A);
    let _ = clock.advance_millis(2_000);
    let mut revoked_ids = revoke_device_api(
        &pool,
        &seed,
        TENANT_A,
        "dev_rev_target",
        OWNER_A,
        "user_requested",
        clock.as_ref(),
    )
    .expect("revoke_device_api succeeds");
    revoked_ids.sort();
    assert_eq!(revoked_ids, vec!["ses_t_1", "ses_t_2"]);

    let info = get_device_with_user_role(&pool, TENANT_A, "dev_rev_target")
        .unwrap()
        .unwrap();
    assert_eq!(info.device.pairing_state, "REVOKED");
    assert!(info.device.revoked_at.is_some());
    assert!(audit_count(&pool, TENANT_A) > before_audits);

    // Other device and its session remain active.
    let other_ses = lookup_session_by_refresh_hash(&pool, TENANT_A, &[0x84u8; 32])
        .unwrap()
        .unwrap();
    assert!(other_ses.revoked_at.is_none());

    // Cross-tenant revoke fails closed.
    assert!(
        revoke_device_api(
            &pool,
            &seed,
            TENANT_B,
            "dev_rev_other",
            OWNER_B,
            "user_requested",
            clock.as_ref(),
        )
        .is_err()
    );
}
