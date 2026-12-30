#![cfg(all(feature = "bundled-sqlcipher-vendored-openssl", feature = "sqlite-vec"))]
//! Gate 1 (TDD Red) Suite for `nuka_adapters_sqlcipher::l3_store` and `device_store` push helpers
//! (F1B Step 2A).
//!
//! Deterministic invariants:
//! - Uses `nuka_ports::FakeClock` exclusively (zero wall-clock calls, zero SQL clock functions).
//! - Zero network calls.
//! - Real `bundled-sqlcipher-vendored-openssl` + `sqlite-vec` dual storage pool.

mod common;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use common::{TestTempDir, fake_clock, scan_bytes_for_sentinel, scoped_ctx, test_seed_a, ts_at};
use nuka_adapters_sqlcipher::admin_ops::init_vault_tenant;
use nuka_adapters_sqlcipher::device_store::{
    list_active_user_push_endpoints, update_device_push_endpoint,
};
use nuka_adapters_sqlcipher::l3_store::{
    EnqueueL3ActionInput, L3ActionRecord, L3InquiryCommitInput, L3ReconcileCommitInput,
    L3ResolutionCommitInput, commit_l3_resolution, complete_l3_execution, count_pending_l3_actions,
    enqueue_l3_action, get_l3_action_scoped, list_l3_actions_paginated,
    mark_l3_unknown_external_outcome, reconcile_l3_action, record_l3_inquiry_response,
    recover_stale_executing_l3_leases,
};
use nuka_adapters_sqlcipher::pool::{
    DEFAULT_HIGH_PRIORITY_CAPACITY, DEFAULT_LOW_PRIORITY_CAPACITY, DualStorageConfig,
    DualStoragePool,
};
use nuka_domain::DataClassification;
use nuka_domain::autonomy::{L3ActionStatus, L3Decision, ReconciledOutcome};
use rusqlite::params;

const TENANT_A: &str = "tnt_l3_a";
const OWNER_A: &str = "usr_owner_a";
const MEMBER_A: &str = "usr_member_a";
const DEV_OWNER: &str = "dev_owner_hw";
const DEV_REVOKED: &str = "dev_revoked_hw";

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
             VALUES (?1, ?2, 'hmac_member_a', X'01', 'MEMBER', 1, ?3);",
            params![MEMBER_A, TENANT_A, now],
        )?;
        conn.execute(
            "INSERT INTO devices(id, tenant_id, user_id, device_name_enc, platform, pairing_state, signing_alg, device_pubkey_spki, hardware_attestation_tier, crl_verification_status, host_spki_confirmed, revoked_at, created_at)
             VALUES
             (?1, ?3, ?4, X'01', 'android', 'ACTIVE', 'ES256_DER_LOW_S', X'02', 'STRONGBOX', 'VERIFIED_OFFLINE_CRL', 1, NULL, ?5),
             (?2, ?3, ?4, X'01', 'android', 'REVOKED', 'ES256_DER_LOW_S', X'03', 'STRONGBOX', 'REVOKED', 1, ?5, ?5);",
            params![DEV_OWNER, DEV_REVOKED, TENANT_A, OWNER_A, now],
        )?;
        Ok(())
    })
    .expect("seed member and devices");

    (dir, clock, seed, pool)
}

fn sample_enqueue_input(
    action_id: Option<&str>,
    classification: DataClassification,
    is_tainted: bool,
    ai_inquiry: Option<&str>,
) -> EnqueueL3ActionInput {
    EnqueueL3ActionInput {
        action_id: action_id.map(str::to_owned),
        tenant_id: TENANT_A.to_owned(),
        owner_user_id: OWNER_A.to_owned(),
        conversation_id: None,
        data_classification: classification,
        is_tainted,
        source_module: "pack-personal".to_owned(),
        risk_level: "L3".to_owned(),
        sender_or_target_hmac: "hmac_target_01".to_owned(),
        blind_key_version: 1,
        sender_or_target_display: "cliente@empresa.test".to_owned(),
        target_ascii_punycode: "cliente@empresa.test".to_owned(),
        detected_language: "es".to_owned(),
        tool_name: "calendar.send_invite".to_owned(),
        canonical_args_json: r#"{"attendees":["cliente@empresa.test"],"duration_min":45,"notes":"Agenda Q1","start_utc":"2026-12-26T10:00:00Z","summary":"Revision Q1"}"#.to_owned(),
        editable_fields_json: r#"{"summary":{"type":"string","max_len":120},"notes":{"type":"string","max_len":1000}}"#.to_owned(),
        payload_input_json: r#"{"prompt":"Enviar invitacion"}"#.to_owned(),
        proposed_action_json: Some(r#"{"tool":"calendar.send_invite"}"#.to_owned()),
        ai_inquiry: ai_inquiry.map(str::to_owned),
        ttl_secs: 3600,
    }
}

#[test]
fn enforces_act_vlt_vs_act_eph_prefix_and_dual_db_isolation() {
    let (_dir, clock, seed, pool) = setup_pool("l3_dual_isolation");
    let owner_ctx = scoped_ctx(TENANT_A, OWNER_A);
    let member_ctx = scoped_ctx(TENANT_A, MEMBER_A);

    let vlt_rec: L3ActionRecord = enqueue_l3_action(
        &pool,
        &seed,
        &sample_enqueue_input(None, DataClassification::Personal, false, None),
        clock.as_ref(),
    )
    .expect("enqueue PERSONAL action in vault");
    assert!(vlt_rec.action_id.starts_with("act_vlt_"));
    assert!(vlt_rec.wake_id.starts_with("wk_"));
    assert_eq!(vlt_rec.data_classification, DataClassification::Personal);
    assert_eq!(vlt_rec.status, L3ActionStatus::PendingReview);
    assert_eq!(vlt_rec.decision, None);

    let eph_rec: L3ActionRecord = enqueue_l3_action(
        &pool,
        &seed,
        &sample_enqueue_input(None, DataClassification::Terceros, true, None),
        clock.as_ref(),
    )
    .expect("enqueue TERCEROS action in ephemeral");
    assert!(eph_rec.action_id.starts_with("act_eph_"));
    assert!(eph_rec.wake_id.starts_with("wk_"));
    assert_eq!(eph_rec.data_classification, DataClassification::Terceros);
    assert_eq!(eph_rec.status, L3ActionStatus::PendingReview);

    // Explicit mismatched prefixes must fail closed.
    assert!(
        enqueue_l3_action(
            &pool,
            &seed,
            &sample_enqueue_input(
                Some("act_vlt_wrong_db"),
                DataClassification::Terceros,
                true,
                None
            ),
            clock.as_ref(),
        )
        .is_err()
    );
    assert!(
        enqueue_l3_action(
            &pool,
            &seed,
            &sample_enqueue_input(
                Some("act_eph_wrong_db"),
                DataClassification::Personal,
                false,
                None
            ),
            clock.as_ref(),
        )
        .is_err()
    );

    // Verify physical dual-DB separation: act_vlt_* only in vault, act_eph_* only in ephemeral.
    let vlt_id = vlt_rec.action_id.clone();
    let eph_id = eph_rec.action_id.clone();
    let vlt_in_vault: i64 = pool
        .read_vault_interactive(move |conn| {
            Ok(conn.query_row(
                "SELECT COUNT(*) FROM action_message_queue WHERE id = ?1;",
                params![vlt_id],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    let eph_in_vault: i64 = {
        let id = eph_rec.action_id.clone();
        pool.read_vault_interactive(move |conn| {
            Ok(conn.query_row(
                "SELECT COUNT(*) FROM action_message_queue WHERE id = ?1;",
                params![id],
                |r| r.get(0),
            )?)
        })
        .unwrap()
    };
    let eph_in_ephem: i64 = pool
        .read_ephemeral(move |conn| {
            Ok(conn.query_row(
                "SELECT COUNT(*) FROM ephem_action_message_queue WHERE id = ?1;",
                params![eph_id],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(vlt_in_vault, 1);
    assert_eq!(eph_in_vault, 0);
    assert_eq!(eph_in_ephem, 1);

    // Cross-user ScopedUserCtx must see None and empty list (0 IDOR).
    assert!(
        get_l3_action_scoped(&pool, &seed, &member_ctx, &vlt_rec.action_id)
            .unwrap()
            .is_none()
    );
    assert!(
        get_l3_action_scoped(&pool, &seed, &member_ctx, &eph_rec.action_id)
            .unwrap()
            .is_none()
    );
    let member_page = list_l3_actions_paginated(&pool, &seed, &member_ctx, None, None, 20).unwrap();
    assert!(member_page.items.is_empty());
    assert_eq!(count_pending_l3_actions(&pool, &member_ctx).unwrap(), 0);

    let owner_page = list_l3_actions_paginated(&pool, &seed, &owner_ctx, None, None, 20).unwrap();
    assert_eq!(owner_page.items.len(), 2);
    assert_eq!(count_pending_l3_actions(&pool, &owner_ctx).unwrap(), 2);
}

#[test]
fn inquiry_response_rotates_nonce_and_keeps_decision_null() {
    let (_dir, clock, seed, pool) = setup_pool("l3_inquiry_nonce");
    let owner_ctx = scoped_ctx(TENANT_A, OWNER_A);

    let rec = enqueue_l3_action(
        &pool,
        &seed,
        &sample_enqueue_input(
            None,
            DataClassification::Personal,
            false,
            Some("Que sala prefieres para la reunion?"),
        ),
        clock.as_ref(),
    )
    .expect("enqueue WAITING_DATA action");
    assert_eq!(rec.status, L3ActionStatus::WaitingData);
    assert_eq!(rec.decision, None);
    let initial_nonce_b64 = rec.challenge_nonce_b64.clone();
    let initial_nonce_bytes = STANDARD.decode(&initial_nonce_b64).expect("base64 nonce");
    assert_eq!(initial_nonce_bytes.len(), 32);

    clock.advance_millis(5_000);
    let updated = record_l3_inquiry_response(
        &pool,
        &seed,
        &owner_ctx,
        &L3InquiryCommitInput {
            action_id: rec.action_id.clone(),
            expected_challenge_nonce: initial_nonce_bytes.clone(),
            sanitized_response: "Sala Norte".to_owned(),
            inquiry_signature_es256: vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01],
            device_id: DEV_OWNER.to_owned(),
        },
        clock.as_ref(),
    )
    .expect("commit inquiry response");

    assert_eq!(updated.status, L3ActionStatus::PendingReview);
    assert_eq!(updated.decision, None);
    assert_eq!(updated.inquiry_response.as_deref(), Some("Sala Norte"));
    assert_ne!(
        updated.challenge_nonce_b64, initial_nonce_b64,
        "challenge_nonce must rotate after inquiry response"
    );

    // Replaying the old nonce must fail closed.
    let replay = record_l3_inquiry_response(
        &pool,
        &seed,
        &owner_ctx,
        &L3InquiryCommitInput {
            action_id: rec.action_id.clone(),
            expected_challenge_nonce: initial_nonce_bytes,
            sanitized_response: "Replay".to_owned(),
            inquiry_signature_es256: vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01],
            device_id: DEV_OWNER.to_owned(),
        },
        clock.as_ref(),
    );
    assert!(replay.is_err());
}

#[test]
fn resolution_approve_and_reject_with_lease_and_crash_recovery() {
    let (_dir, clock, seed, pool) = setup_pool("l3_resolution_lease");
    let owner_ctx = scoped_ctx(TENANT_A, OWNER_A);

    // 1. Vault APPROVE -> EXECUTING_L3 -> recover stale lease -> UNKNOWN_EXTERNAL_OUTCOME -> CONFIRMED_NOT_EXECUTED
    let vlt = enqueue_l3_action(
        &pool,
        &seed,
        &sample_enqueue_input(None, DataClassification::Personal, false, None),
        clock.as_ref(),
    )
    .unwrap();
    let vlt_nonce = STANDARD.decode(&vlt.challenge_nonce_b64).unwrap();
    let executing_vlt = commit_l3_resolution(
        &pool,
        &seed,
        &owner_ctx,
        &L3ResolutionCommitInput {
            action_id: vlt.action_id.clone(),
            expected_challenge_nonce: vlt_nonce.clone(),
            decision: L3Decision::Approve,
            effective_canonical_args_sha256: vlt.original_canonical_args_sha256.clone(),
            approved_by_device_id: DEV_OWNER.to_owned(),
            signed_resolution_jcs: r#"{"v":1,"decision":"APPROVE"}"#.to_owned(),
            approval_signature_es256: vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01],
            client_timestamp: ts_at(clock.as_ref()),
            lease_secs: 120,
        },
        clock.as_ref(),
    )
    .expect("commit APPROVE on vault action");
    assert_eq!(executing_vlt.status, L3ActionStatus::ExecutingL3);
    assert_eq!(executing_vlt.decision, Some(L3Decision::Approve));
    assert!(executing_vlt.execution_lease_id.is_some());
    assert!(executing_vlt.execution_started_at.is_some());
    assert!(executing_vlt.external_idempotency_key.is_some());
    assert_eq!(
        executing_vlt.approved_by_device_id_snapshot.as_deref(),
        Some(DEV_OWNER)
    );

    // Replaying the consumed challenge nonce must fail.
    assert!(
        commit_l3_resolution(
            &pool,
            &seed,
            &owner_ctx,
            &L3ResolutionCommitInput {
                action_id: vlt.action_id.clone(),
                expected_challenge_nonce: vlt_nonce,
                decision: L3Decision::Approve,
                effective_canonical_args_sha256: vlt.original_canonical_args_sha256.clone(),
                approved_by_device_id: DEV_OWNER.to_owned(),
                signed_resolution_jcs: r#"{"v":1,"decision":"APPROVE"}"#.to_owned(),
                approval_signature_es256: vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01],
                client_timestamp: ts_at(clock.as_ref()),
                lease_secs: 120,
            },
            clock.as_ref(),
        )
        .is_err()
    );

    // 2. Ephemeral APPROVE -> recover_stale_executing_l3_leases -> reconcile CONFIRMED_EXECUTED
    let eph = enqueue_l3_action(
        &pool,
        &seed,
        &sample_enqueue_input(None, DataClassification::Terceros, true, None),
        clock.as_ref(),
    )
    .unwrap();
    let eph_nonce = STANDARD.decode(&eph.challenge_nonce_b64).unwrap();
    let executing_eph = commit_l3_resolution(
        &pool,
        &seed,
        &owner_ctx,
        &L3ResolutionCommitInput {
            action_id: eph.action_id.clone(),
            expected_challenge_nonce: eph_nonce,
            decision: L3Decision::Approve,
            effective_canonical_args_sha256: eph.original_canonical_args_sha256.clone(),
            approved_by_device_id: DEV_OWNER.to_owned(),
            signed_resolution_jcs: r#"{"v":1,"decision":"APPROVE"}"#.to_owned(),
            approval_signature_es256: vec![0x30, 0x06, 0x02, 0x01, 0x02, 0x02, 0x01, 0x02],
            client_timestamp: ts_at(clock.as_ref()),
            lease_secs: 120,
        },
        clock.as_ref(),
    )
    .expect("commit APPROVE on ephemeral action");
    assert_eq!(executing_eph.status, L3ActionStatus::ExecutingL3);

    // Crash recovery transitions both stale EXECUTING_L3 leases to UNKNOWN_EXTERNAL_OUTCOME.
    clock.advance_millis(180_000);
    let recovered = recover_stale_executing_l3_leases(&pool, 120, clock.as_ref())
        .expect("recover stale leases");
    assert_eq!(recovered, 2);

    let vlt_unknown = get_l3_action_scoped(&pool, &seed, &owner_ctx, &vlt.action_id)
        .unwrap()
        .unwrap();
    assert_eq!(vlt_unknown.status, L3ActionStatus::UnknownExternalOutcome);
    let eph_unknown = get_l3_action_scoped(&pool, &seed, &owner_ctx, &eph.action_id)
        .unwrap()
        .unwrap();
    assert_eq!(eph_unknown.status, L3ActionStatus::UnknownExternalOutcome);

    // Reconcile vault -> CONFIRMED_NOT_EXECUTED preserves decision and persists 4 reconciled_* fields.
    let vlt_reconciled = reconcile_l3_action(
        &pool,
        &seed,
        &owner_ctx,
        &L3ReconcileCommitInput {
            action_id: vlt.action_id.clone(),
            reconciled_outcome: ReconciledOutcome::ConfirmedNotExecuted,
            reconciled_by_device_id: DEV_OWNER.to_owned(),
            reconcile_signature_es256: vec![0x30, 0x06, 0x02, 0x01, 0x03, 0x02, 0x01, 0x03],
            evidence_note_0pii: Some("HTTP 503 verified absent".to_owned()),
        },
        clock.as_ref(),
    )
    .expect("reconcile vault not executed");
    assert_eq!(vlt_reconciled.status, L3ActionStatus::ReconciledNotExecuted);
    assert_eq!(vlt_reconciled.decision, Some(L3Decision::Approve));
    assert_eq!(
        vlt_reconciled.reconciled_outcome,
        Some(ReconciledOutcome::ConfirmedNotExecuted)
    );
    assert_eq!(
        vlt_reconciled.reconciled_by_device_id_snapshot.as_deref(),
        Some(DEV_OWNER)
    );
    assert!(vlt_reconciled.reconciled_at.is_some());

    // Reconcile ephemeral -> CONFIRMED_EXECUTED transitions to EXECUTED with all 4 fields.
    let eph_reconciled = reconcile_l3_action(
        &pool,
        &seed,
        &owner_ctx,
        &L3ReconcileCommitInput {
            action_id: eph.action_id.clone(),
            reconciled_outcome: ReconciledOutcome::ConfirmedExecuted,
            reconciled_by_device_id: DEV_OWNER.to_owned(),
            reconcile_signature_es256: vec![0x30, 0x06, 0x02, 0x01, 0x04, 0x02, 0x01, 0x04],
            evidence_note_0pii: Some("Event ID confirmed in calendar".to_owned()),
        },
        clock.as_ref(),
    )
    .expect("reconcile ephemeral executed");
    assert_eq!(eph_reconciled.status, L3ActionStatus::Executed);
    assert_eq!(eph_reconciled.decision, Some(L3Decision::Approve));
    assert_eq!(
        eph_reconciled.reconciled_outcome,
        Some(ReconciledOutcome::ConfirmedExecuted)
    );
    assert!(eph_reconciled.reconciled_at.is_some());

    // 3. Direct execution completion & explicit mark_l3_unknown_external_outcome.
    let direct = enqueue_l3_action(
        &pool,
        &seed,
        &sample_enqueue_input(None, DataClassification::Personal, false, None),
        clock.as_ref(),
    )
    .unwrap();
    let direct_nonce = STANDARD.decode(&direct.challenge_nonce_b64).unwrap();
    let direct_exec = commit_l3_resolution(
        &pool,
        &seed,
        &owner_ctx,
        &L3ResolutionCommitInput {
            action_id: direct.action_id.clone(),
            expected_challenge_nonce: direct_nonce,
            decision: L3Decision::Approve,
            effective_canonical_args_sha256: direct.original_canonical_args_sha256.clone(),
            approved_by_device_id: DEV_OWNER.to_owned(),
            signed_resolution_jcs: r#"{"v":1,"decision":"APPROVE"}"#.to_owned(),
            approval_signature_es256: vec![0x30, 0x06, 0x02, 0x01, 0x05, 0x02, 0x01, 0x05],
            client_timestamp: ts_at(clock.as_ref()),
            lease_secs: 60,
        },
        clock.as_ref(),
    )
    .unwrap();
    let direct_done = complete_l3_execution(
        &pool,
        &seed,
        &owner_ctx,
        &direct_exec.action_id,
        clock.as_ref(),
    )
    .expect("complete execution");
    assert_eq!(direct_done.status, L3ActionStatus::Executed);

    let timed_out = enqueue_l3_action(
        &pool,
        &seed,
        &sample_enqueue_input(None, DataClassification::Personal, false, None),
        clock.as_ref(),
    )
    .unwrap();
    let t_nonce = STANDARD.decode(&timed_out.challenge_nonce_b64).unwrap();
    commit_l3_resolution(
        &pool,
        &seed,
        &owner_ctx,
        &L3ResolutionCommitInput {
            action_id: timed_out.action_id.clone(),
            expected_challenge_nonce: t_nonce,
            decision: L3Decision::Approve,
            effective_canonical_args_sha256: timed_out.original_canonical_args_sha256.clone(),
            approved_by_device_id: DEV_OWNER.to_owned(),
            signed_resolution_jcs: r#"{"v":1,"decision":"APPROVE"}"#.to_owned(),
            approval_signature_es256: vec![0x30, 0x06, 0x02, 0x01, 0x06, 0x02, 0x01, 0x06],
            client_timestamp: ts_at(clock.as_ref()),
            lease_secs: 60,
        },
        clock.as_ref(),
    )
    .unwrap();
    let marked = mark_l3_unknown_external_outcome(
        &pool,
        &seed,
        &owner_ctx,
        &timed_out.action_id,
        clock.as_ref(),
    )
    .expect("mark unknown external outcome");
    assert_eq!(marked.status, L3ActionStatus::UnknownExternalOutcome);

    // 4. REJECT preserves effective_canonical_args_sha256 == original_canonical_args_sha256.
    let rej = enqueue_l3_action(
        &pool,
        &seed,
        &sample_enqueue_input(None, DataClassification::Personal, false, None),
        clock.as_ref(),
    )
    .unwrap();
    let rej_nonce = STANDARD.decode(&rej.challenge_nonce_b64).unwrap();
    let rejected = commit_l3_resolution(
        &pool,
        &seed,
        &owner_ctx,
        &L3ResolutionCommitInput {
            action_id: rej.action_id.clone(),
            expected_challenge_nonce: rej_nonce,
            decision: L3Decision::Reject,
            effective_canonical_args_sha256: rej.original_canonical_args_sha256.clone(),
            approved_by_device_id: DEV_OWNER.to_owned(),
            signed_resolution_jcs: r#"{"v":1,"decision":"REJECT"}"#.to_owned(),
            approval_signature_es256: vec![0x30, 0x06, 0x02, 0x01, 0x07, 0x02, 0x01, 0x07],
            client_timestamp: ts_at(clock.as_ref()),
            lease_secs: 120,
        },
        clock.as_ref(),
    )
    .expect("commit REJECT");
    assert_eq!(rejected.status, L3ActionStatus::Rejected);
    assert_eq!(rejected.decision, Some(L3Decision::Reject));
    assert_eq!(
        rejected.effective_canonical_args_sha256.as_deref(),
        Some(rejected.original_canonical_args_sha256.as_str())
    );
}

#[test]
fn device_push_endpoint_encrypted_roundtrip_and_revoked_exclusion() {
    let (dir, clock, seed, pool) = setup_pool("l3_push_endpoint");
    let owner_ctx = scoped_ctx(TENANT_A, OWNER_A);
    let url_active = "https://100.64.0.10:8449/nuka_owner_secret_topic_99";
    let url_revoked = "https://100.64.0.10:8449/nuka_revoked_topic_88";
    let now = ts_at(clock.as_ref());
    pool.write_high_priority_sync(move |conn| {
        conn.execute(
            "INSERT INTO devices(id, tenant_id, user_id, device_name_enc, platform, pairing_state, signing_alg, device_pubkey_spki, hardware_attestation_tier, crl_verification_status, host_spki_confirmed, revoked_at, created_at)
             VALUES
             ('dev_pending_hw', ?1, ?2, X'01', 'android', 'PENDING_SAS_CONFIRMATION', 'ES256_DER_LOW_S', X'04', 'STRONGBOX', 'UNVERIFIED_OFFLINE', 0, NULL, ?3),
             ('dev_revoked_later', ?1, ?2, X'01', 'android', 'ACTIVE', 'ES256_DER_LOW_S', X'05', 'STRONGBOX', 'VERIFIED_OFFLINE_CRL', 1, NULL, ?3);",
            params![TENANT_A, OWNER_A, now],
        )?;
        Ok(())
    })
    .expect("seed pending and active-then-revoked devices");

    update_device_push_endpoint(
        &pool,
        &seed,
        &owner_ctx,
        DEV_OWNER,
        "unifiedpush_ntfy",
        url_active,
        clock.as_ref(),
    )
    .expect("save active device push endpoint");
    // Revoked and pending devices must fail closed on push endpoint registration (MEDIUM-2).
    assert!(matches!(
        update_device_push_endpoint(
            &pool,
            &seed,
            &owner_ctx,
            DEV_REVOKED,
            "unifiedpush_ntfy",
            url_revoked,
            clock.as_ref(),
        ),
        Err(nuka_adapters_sqlcipher::StorageError::Domain(
            nuka_domain::DomainError::Forbidden(_)
        ))
    ));
    assert!(matches!(
        update_device_push_endpoint(
            &pool,
            &seed,
            &owner_ctx,
            "dev_pending_hw",
            "unifiedpush_ntfy",
            url_revoked,
            clock.as_ref(),
        ),
        Err(nuka_adapters_sqlcipher::StorageError::Domain(
            nuka_domain::DomainError::Forbidden(_)
        ))
    ));
    // Register push endpoint while ACTIVE, then revoke device; listing must exclude it.
    update_device_push_endpoint(
        &pool,
        &seed,
        &owner_ctx,
        "dev_revoked_later",
        "unifiedpush_ntfy",
        url_revoked,
        clock.as_ref(),
    )
    .expect("save push endpoint while active");
    let rev_at = ts_at(clock.as_ref());
    pool.write_high_priority_sync(move |conn| {
        conn.execute(
            "UPDATE devices SET pairing_state = 'REVOKED', revoked_at = ?1 WHERE id = 'dev_revoked_later';",
            params![rev_at],
        )?;
        Ok(())
    })
    .expect("revoke device after endpoint registration");

    // Verify raw BLOB column does not store plaintext URL.
    let raw_blob: Vec<u8> = pool
        .read_vault_interactive(move |conn| {
            Ok(conn.query_row(
                "SELECT push_endpoint_enc FROM devices WHERE id = ?1;",
                params![DEV_OWNER],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert!(
        !raw_blob
            .windows(url_active.len())
            .any(|w| w == url_active.as_bytes()),
        "push_endpoint_enc BLOB must be AEAD-encrypted"
    );
    assert!(
        scan_bytes_for_sentinel(dir.path(), url_active.as_bytes()).is_empty(),
        "plaintext push endpoint must not appear in SQLite files on disk"
    );

    let endpoints = list_active_user_push_endpoints(&pool, &seed, &owner_ctx)
        .expect("list active user push endpoints");
    assert_eq!(endpoints.len(), 1);
    assert_eq!(endpoints[0].0, DEV_OWNER);
    assert_eq!(endpoints[0].1, url_active);
}

#[test]
fn list_l3_actions_sql_pushdown_status_cursor_expired_and_strict_validation() {
    let (_dir, clock, seed, pool) = setup_pool("l3_pushdown_expired");
    let owner_ctx = scoped_ctx(TENANT_A, OWNER_A);

    let a1 = enqueue_l3_action(
        &pool,
        &seed,
        &sample_enqueue_input(None, DataClassification::Personal, false, None),
        clock.as_ref(),
    )
    .unwrap();
    clock.advance_millis(1_000);
    let a2 = enqueue_l3_action(
        &pool,
        &seed,
        &sample_enqueue_input(None, DataClassification::Terceros, true, None),
        clock.as_ref(),
    )
    .unwrap();
    clock.advance_millis(1_000);
    let a3 = enqueue_l3_action(
        &pool,
        &seed,
        &sample_enqueue_input(None, DataClassification::Personal, false, None),
        clock.as_ref(),
    )
    .unwrap();
    clock.advance_millis(1_000);
    let waiting = enqueue_l3_action(
        &pool,
        &seed,
        &sample_enqueue_input(
            None,
            DataClassification::Personal,
            false,
            Some("Confirmar destinatario"),
        ),
        clock.as_ref(),
    )
    .unwrap();
    clock.advance_millis(1_000);
    let exp = enqueue_l3_action(
        &pool,
        &seed,
        &sample_enqueue_input(None, DataClassification::Personal, false, None),
        clock.as_ref(),
    )
    .unwrap();
    let exp_id = exp.action_id.clone();
    pool.write_high_priority_sync(move |conn| {
        conn.execute(
            "UPDATE action_message_queue SET status = 'EXPIRED' WHERE id = ?1;",
            params![exp_id],
        )?;
        Ok(())
    })
    .unwrap();

    // Cursor pagination across both vault and ephemeral for PENDING_REVIEW.
    let p1 = list_l3_actions_paginated(&pool, &seed, &owner_ctx, Some("PENDING_REVIEW"), None, 1)
        .unwrap();
    assert_eq!(p1.items.len(), 1);
    assert_eq!(p1.items[0].action_id, a3.action_id);
    assert!(p1.next_cursor.is_some());

    let p2 = list_l3_actions_paginated(
        &pool,
        &seed,
        &owner_ctx,
        Some("PENDING_REVIEW"),
        p1.next_cursor.as_deref(),
        1,
    )
    .unwrap();
    assert_eq!(p2.items.len(), 1);
    assert_eq!(p2.items[0].action_id, a2.action_id);
    assert!(p2.next_cursor.is_some());

    let p3 = list_l3_actions_paginated(
        &pool,
        &seed,
        &owner_ctx,
        Some("PENDING_REVIEW"),
        p2.next_cursor.as_deref(),
        2,
    )
    .unwrap();
    assert_eq!(p3.items.len(), 1);
    assert_eq!(p3.items[0].action_id, a1.action_id);
    assert!(p3.next_cursor.is_none());

    // EXPIRED status reads cleanly without Integrity error.
    let exp_page =
        list_l3_actions_paginated(&pool, &seed, &owner_ctx, Some("EXPIRED"), None, 10).unwrap();
    assert_eq!(exp_page.items.len(), 1);
    assert_eq!(exp_page.items[0].action_id, exp.action_id);
    assert_eq!(exp_page.items[0].status, L3ActionStatus::Expired);

    // WAITING_DATA filter works cleanly; unknown status fails closed.
    let wait_page =
        list_l3_actions_paginated(&pool, &seed, &owner_ctx, Some("WAITING_DATA"), None, 10)
            .unwrap();
    assert_eq!(wait_page.items.len(), 1);
    assert_eq!(wait_page.items[0].action_id, waiting.action_id);
    assert!(
        list_l3_actions_paginated(&pool, &seed, &owner_ctx, Some("INVALID_STATUS"), None, 10)
            .is_err()
    );

    // LOW-4: reject whitespace ActionId, floats, and duplicate keys in JSON fields.
    assert!(
        enqueue_l3_action(
            &pool,
            &seed,
            &sample_enqueue_input(
                Some("act_vlt_bad id"),
                DataClassification::Personal,
                false,
                None
            ),
            clock.as_ref(),
        )
        .is_err()
    );
    let mut bad_float = sample_enqueue_input(None, DataClassification::Personal, false, None);
    bad_float.payload_input_json = r#"{"ratio":0.5}"#.to_owned();
    assert!(enqueue_l3_action(&pool, &seed, &bad_float, clock.as_ref()).is_err());

    let mut bad_dup = sample_enqueue_input(None, DataClassification::Personal, false, None);
    bad_dup.editable_fields_json = r#"{"a":{"type":"string"},"a":{"type":"string"}}"#.to_owned();
    assert!(enqueue_l3_action(&pool, &seed, &bad_dup, clock.as_ref()).is_err());

    let mut bad_prop = sample_enqueue_input(None, DataClassification::Personal, false, None);
    bad_prop.proposed_action_json = Some(r#"{"amount":1.25}"#.to_owned());
    assert!(enqueue_l3_action(&pool, &seed, &bad_prop, clock.as_ref()).is_err());
}
