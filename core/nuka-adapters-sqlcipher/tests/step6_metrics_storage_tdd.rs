#![cfg(all(feature = "bundled-sqlcipher-vendored-openssl", feature = "sqlite-vec"))]
//! Gate 1 (TDD Red) Step 6 Suite for `nuka-adapters-sqlcipher` OpenMetrics storage queries:
//! - `DualStoragePool::pending_writer_queue_depth(&self) -> usize`
//! - `nuka_adapters_sqlcipher::admin_ops::StorageMetricsSnapshot`
//! - `nuka_adapters_sqlcipher::admin_ops::collect_storage_metrics(pool, tenant_id)`
//! - Aggregation across all 5 L3/async queues with pre-seeded canonical statuses
//! - Strict tenant isolation on queue depths and `security_audit_logs` chain head id.
//!
//! Note: `0001_vault_schema.sql` and `0001_ephemeral_schema.sql` enforce
//! `CHECK (status IN ('QUEUED','RUNNING','COMPLETED','FAILED','DEAD_LETTER','CANCELLED'))`,
//! so async job fixtures and assertions use `COMPLETED` (not `DONE`).

mod common;

use common::{TestTempDir, fake_clock, test_seed_a, ts_at, ts_plus};
use nuka_adapters_sqlcipher::admin_ops::{
    StorageMetricsSnapshot, collect_storage_metrics, init_vault_tenant,
};
use nuka_adapters_sqlcipher::audit::append_typed_audit_event;
use nuka_adapters_sqlcipher::pool::{
    DEFAULT_HIGH_PRIORITY_CAPACITY, DEFAULT_LOW_PRIORITY_CAPACITY, DualStorageConfig,
    DualStoragePool,
};
use rusqlite::params;

const TENANT_A: &str = "tnt_met_a";
const TENANT_B: &str = "tnt_met_b";
const OWNER_A: &str = "usr_owner_a";
const OWNER_B: &str = "usr_owner_b";

const L3_CANONICAL_STATUSES: &[&str] = &[
    "PENDING_REVIEW",
    "WAITING_DATA",
    "EXECUTING_L3",
    "EXECUTED",
    "UNKNOWN_EXTERNAL_OUTCOME",
    "RECONCILED_NOT_EXECUTED",
    "REJECTED",
    "EXPIRED",
];

const ASYNC_CANONICAL_STATUSES: &[&str] = &[
    "QUEUED",
    "RUNNING",
    "COMPLETED",
    "FAILED",
    "CANCELLED",
    "DEAD_LETTER",
];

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

#[derive(Default)]
struct VaultActionFields<'a> {
    decision: Option<&'a str>,
    eff_sha: Option<&'a str>,
    dev_snap: Option<&'a str>,
    jcs_enc: Option<&'a [u8]>,
    sig: Option<&'a [u8]>,
    client_ts: Option<&'a str>,
    ai_inquiry: Option<&'a [u8]>,
    lease_id: Option<&'a str>,
    exec_started: Option<&'a str>,
    rec_dev: Option<&'a str>,
    rec_at: Option<&'a str>,
    rec_outcome: Option<&'a str>,
    rec_sig: Option<&'a [u8]>,
}

struct ActionRow<'a> {
    id: &'a str,
    wake_id: &'a str,
    tenant_id: &'a str,
    owner_user_id: &'a str,
    nonce: &'a [u8],
    status: &'a str,
    now: &'a str,
    later: &'a str,
}

fn insert_vault_action(conn: &rusqlite::Connection, row: &ActionRow<'_>) {
    let f = match row.status {
        "PENDING_REVIEW" | "EXPIRED" => VaultActionFields::default(),
        "WAITING_DATA" => VaultActionFields {
            ai_inquiry: Some(b"inq"),
            ..VaultActionFields::default()
        },
        "REJECTED" => VaultActionFields {
            decision: Some("REJECT"),
            eff_sha: Some("sha_eff"),
            dev_snap: Some("dev_1"),
            jcs_enc: Some(b"jcs"),
            sig: Some(b"sig"),
            client_ts: Some(row.now),
            ..VaultActionFields::default()
        },
        "EXECUTING_L3" | "UNKNOWN_EXTERNAL_OUTCOME" => VaultActionFields {
            decision: Some("APPROVE"),
            eff_sha: Some("sha_eff"),
            dev_snap: Some("dev_1"),
            jcs_enc: Some(b"jcs"),
            sig: Some(b"sig"),
            client_ts: Some(row.now),
            lease_id: Some("lease_1"),
            exec_started: Some(row.now),
            ..VaultActionFields::default()
        },
        "EXECUTED" => VaultActionFields {
            decision: Some("APPROVE"),
            eff_sha: Some("sha_eff"),
            dev_snap: Some("dev_1"),
            jcs_enc: Some(b"jcs"),
            sig: Some(b"sig"),
            client_ts: Some(row.now),
            ..VaultActionFields::default()
        },
        "RECONCILED_NOT_EXECUTED" => VaultActionFields {
            decision: Some("APPROVE"),
            eff_sha: Some("sha_eff"),
            dev_snap: Some("dev_1"),
            jcs_enc: Some(b"jcs"),
            sig: Some(b"sig"),
            client_ts: Some(row.now),
            rec_dev: Some("dev_1"),
            rec_at: Some(row.now),
            rec_outcome: Some("CONFIRMED_NOT_EXECUTED"),
            rec_sig: Some(b"rsig"),
            ..VaultActionFields::default()
        },
        other => panic!("unsupported test status: {other}"),
    };

    conn.execute(
        "INSERT INTO action_message_queue(
            id, wake_id, tenant_id, owner_user_id, data_classification, is_tainted,
            source_module, risk_level, sender_or_target_hmac, sender_or_target_enc,
            target_ascii_punycode, detected_language, tool_name, original_canonical_args_sha256,
            effective_canonical_args_sha256, canonical_args_enc, editable_fields_json,
            payload_input_enc, ai_inquiry_enc, challenge_nonce, status, decision,
            approved_by_device_id_snapshot, signed_resolution_jcs_enc, approval_signature_es256,
            client_timestamp, execution_lease_id, execution_started_at,
            reconciled_by_device_id_snapshot, reconciled_at, reconciled_outcome,
            reconcile_signature_es256, created_at, expires_at
         ) VALUES (
            ?1, ?2, ?3, ?4, 'PERSONAL', 0,
            'pack-personal', 'L3', 'hmac_target', X'01',
            'alice@test.invalid', 'es', 'mail.send', 'sha_orig',
            ?5, X'02', '{}',
            X'03', ?6, ?7, ?8, ?9,
            ?10, ?11, ?12,
            ?13, ?14, ?15,
            ?16, ?17, ?18,
            ?19, ?20, ?21
         );",
        params![
            row.id,
            row.wake_id,
            row.tenant_id,
            row.owner_user_id,
            f.eff_sha,
            f.ai_inquiry,
            row.nonce,
            row.status,
            f.decision,
            f.dev_snap,
            f.jcs_enc,
            f.sig,
            f.client_ts,
            f.lease_id,
            f.exec_started,
            f.rec_dev,
            f.rec_at,
            f.rec_outcome,
            f.rec_sig,
            row.now,
            row.later
        ],
    )
    .expect("insert action_message_queue row");
}

#[derive(Default)]
struct EphemActionFields<'a> {
    decision: Option<&'a str>,
    eff_sha: Option<&'a str>,
    dev_snap: Option<&'a str>,
    jcs_enc: Option<&'a [u8]>,
    sig: Option<&'a [u8]>,
    client_ts: Option<&'a str>,
    lease_id: Option<&'a str>,
    exec_started: Option<&'a str>,
}

fn insert_ephem_action(conn: &rusqlite::Connection, row: &ActionRow<'_>) {
    let f = match row.status {
        "PENDING_REVIEW" | "EXPIRED" => EphemActionFields::default(),
        "EXECUTING_L3" | "UNKNOWN_EXTERNAL_OUTCOME" => EphemActionFields {
            decision: Some("APPROVE"),
            eff_sha: Some("sha_eff"),
            dev_snap: Some("dev_e1"),
            jcs_enc: Some(b"jcs"),
            sig: Some(b"sig"),
            client_ts: Some(row.now),
            lease_id: Some("lease_e1"),
            exec_started: Some(row.now),
        },
        other => panic!("unsupported ephem test status: {other}"),
    };

    conn.execute(
        "INSERT INTO ephem_action_message_queue(
            id, wake_id, tenant_id, owner_user_id, data_classification,
            source_module, risk_level, sender_or_target_hmac, sender_or_target_enc,
            target_ascii_punycode, detected_language, tool_name, original_canonical_args_sha256,
            effective_canonical_args_sha256, canonical_args_enc, editable_fields_json,
            payload_input_enc, challenge_nonce, status, decision,
            approved_by_device_id_snapshot, signed_resolution_jcs_enc, approval_signature_es256,
            client_timestamp, execution_lease_id, execution_started_at, created_at, expires_at
         ) VALUES (
            ?1, ?2, ?3, ?4, 'TERCEROS',
            'pack-personal', 'L3', 'hmac_ephem', X'01',
            'bob@test.invalid', 'en', 'mail.send', 'sha_orig',
            ?5, X'02', '{}',
            X'03', ?6, ?7, ?8,
            ?9, ?10, ?11,
            ?12, ?13, ?14, ?15, ?16
         );",
        params![
            row.id,
            row.wake_id,
            row.tenant_id,
            row.owner_user_id,
            f.eff_sha,
            row.nonce,
            row.status,
            f.decision,
            f.dev_snap,
            f.jcs_enc,
            f.sig,
            f.client_ts,
            f.lease_id,
            f.exec_started,
            row.now,
            row.later
        ],
    )
    .expect("insert ephem_action_message_queue row");
}

#[test]
fn pending_writer_queue_depth_is_zero_when_idle() {
    let dir = TestTempDir::new("step6_qdepth");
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
        "Metrics Tenant A",
        clock.as_ref(),
    )
    .expect("init tenant A");

    assert_eq!(pool.pending_writer_queue_depth(), 0);
}

#[test]
fn collect_storage_metrics_preseeds_canonical_statuses_and_tracks_audit_head() {
    let dir = TestTempDir::new("step6_preseed");
    let clock = fake_clock();
    let seed = test_seed_a();
    let pool = DualStoragePool::open_or_init(pool_config(&dir, TENANT_A), &seed, clock.clone())
        .expect("open dual pool");
    let init_rep = init_vault_tenant(
        &pool,
        &seed,
        TENANT_A,
        OWNER_A,
        "owner-a@test.invalid",
        "Owner A",
        "Metrics Tenant A",
        clock.as_ref(),
    )
    .expect("init tenant A");

    let snap: StorageMetricsSnapshot =
        collect_storage_metrics(&pool, TENANT_A).expect("collect empty tenant metrics");

    assert_eq!(snap.sqlcipher_queue_depth, 0);
    assert_eq!(snap.audit_chain_head_id, init_rep.initial_audit_id);
    assert!(snap.audit_chain_head_id >= 1);

    for status in L3_CANONICAL_STATUSES {
        assert_eq!(
            snap.l3_queue_depth.get(*status).copied(),
            Some(0),
            "expected pre-seeded L3 status {status}=0"
        );
    }
    for status in ASYNC_CANONICAL_STATUSES {
        assert_eq!(
            snap.async_jobs_depth.get(*status).copied(),
            Some(0),
            "expected pre-seeded async job status {status}=0"
        );
    }

    let _ = clock.advance_millis(1000);
    let id1 = append_typed_audit_event(
        &pool,
        TENANT_A,
        "METRICS_CHECK_1",
        Some("L0"),
        "{}",
        &seed,
        clock.as_ref(),
    )
    .expect("append event 1");
    let _ = clock.advance_millis(1000);
    let id2 = append_typed_audit_event(
        &pool,
        TENANT_A,
        "METRICS_CHECK_2",
        Some("L1"),
        "{}",
        &seed,
        clock.as_ref(),
    )
    .expect("append event 2");
    assert!(id2 > id1);

    let snap_after =
        collect_storage_metrics(&pool, TENANT_A).expect("collect updated tenant metrics");
    assert_eq!(snap_after.audit_chain_head_id, id2);

    // Unknown tenant returns zeroed counts and audit_chain_head_id = 0.
    let snap_missing =
        collect_storage_metrics(&pool, "tnt_nonexistent").expect("collect missing tenant metrics");
    assert_eq!(snap_missing.audit_chain_head_id, 0);
    for status in L3_CANONICAL_STATUSES {
        assert_eq!(snap_missing.l3_queue_depth.get(*status).copied(), Some(0));
    }
    for status in ASYNC_CANONICAL_STATUSES {
        assert_eq!(snap_missing.async_jobs_depth.get(*status).copied(), Some(0));
    }
}

#[test]
fn collect_storage_metrics_aggregates_five_queues_and_isolates_tenants() {
    let dir = TestTempDir::new("step6_isolation");
    let clock = fake_clock();
    let now = ts_at(clock.as_ref());
    let later = ts_plus(&clock, 3_600_000);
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
    let _ = clock.advance_millis(1000);
    let tenant_a_head = append_typed_audit_event(
        &pool,
        TENANT_A,
        "TENANT_A_HEAD",
        Some("L1"),
        "{}",
        &seed,
        clock.as_ref(),
    )
    .expect("append tenant A audit");

    let _ = clock.advance_millis(1000);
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
    let _ = clock.advance_millis(1000);
    let tenant_b_head = append_typed_audit_event(
        &pool,
        TENANT_B,
        "TENANT_B_HEAD",
        Some("L1"),
        "{}",
        &seed,
        clock.as_ref(),
    )
    .expect("append tenant B audit");
    assert!(tenant_b_head > tenant_a_head);

    let now_v = now.clone();
    let later_v = later.clone();
    pool.write_high_priority_sync(move |conn| {
        // Tenant A: all 8 canonical statuses in action_message_queue.
        for (idx, status) in L3_CANONICAL_STATUSES.iter().enumerate() {
            let id = format!("act_vlt_a_{idx}");
            let wake = format!("wk_vlt_a_{idx}");
            let nonce = [0x10u8.wrapping_add(idx as u8); 8];
            insert_vault_action(
                conn,
                &ActionRow {
                    id: &id,
                    wake_id: &wake,
                    tenant_id: TENANT_A,
                    owner_user_id: OWNER_A,
                    nonce: &nonce,
                    status,
                    now: &now_v,
                    later: &later_v,
                },
            );
        }
        // Tenant B noise in action_message_queue (must NOT be counted for Tenant A).
        insert_vault_action(
            conn,
            &ActionRow {
                id: "act_vlt_b_1",
                wake_id: "wk_vlt_b_1",
                tenant_id: TENANT_B,
                owner_user_id: OWNER_B,
                nonce: &[0xB1u8; 8],
                status: "PENDING_REVIEW",
                now: &now_v,
                later: &later_v,
            },
        );
        insert_vault_action(
            conn,
            &ActionRow {
                id: "act_vlt_b_2",
                wake_id: "wk_vlt_b_2",
                tenant_id: TENANT_B,
                owner_user_id: OWNER_B,
                nonce: &[0xB2u8; 8],
                status: "UNKNOWN_EXTERNAL_OUTCOME",
                now: &now_v,
                later: &later_v,
            },
        );

        // Tenant A: async_jobs_and_outbox (all 6 DDL statuses).
        for (idx, status) in ASYNC_CANONICAL_STATUSES.iter().enumerate() {
            conn.execute(
                "INSERT INTO async_jobs_and_outbox(id, tenant_id, owner_user_id, job_category, payload_enc, status, created_at, expires_at)
                 VALUES (?1, ?2, ?3, 'OFFLINE_OUTBOX', X'01', ?4, ?5, ?6);",
                params![format!("job_a_{idx}"), TENANT_A, OWNER_A, status, now_v, later_v],
            )?;
        }
        // Tenant B noise in async_jobs_and_outbox.
        conn.execute(
            "INSERT INTO async_jobs_and_outbox(id, tenant_id, owner_user_id, job_category, payload_enc, status, created_at, expires_at)
             VALUES ('job_b_noise', ?1, ?2, 'OFFLINE_OUTBOX', X'01', 'DEAD_LETTER', ?3, ?4);",
            params![TENANT_B, OWNER_B, now_v, later_v],
        )?;

        // Tenant A: vault_confidential_jobs (QUEUED + DEAD_LETTER).
        conn.execute(
            "INSERT INTO vault_confidential_jobs(id, tenant_id, owner_user_id, job_category, payload_enc, status, created_at, expires_at)
             VALUES
             ('cjob_a_q', ?1, ?2, 'CONFIDENTIAL_DEFERRED', X'01', 'QUEUED', ?3, ?4),
             ('cjob_a_dl', ?1, ?2, 'VISION_OCR_CONFIDENTIAL', X'01', 'DEAD_LETTER', ?3, ?4);",
            params![TENANT_A, OWNER_A, now_v, later_v],
        )?;
        // Tenant B noise in vault_confidential_jobs.
        conn.execute(
            "INSERT INTO vault_confidential_jobs(id, tenant_id, owner_user_id, job_category, payload_enc, status, created_at, expires_at)
             VALUES ('cjob_b_noise', ?1, ?2, 'CONFIDENTIAL_DEFERRED', X'01', 'QUEUED', ?3, ?4);",
            params![TENANT_B, OWNER_B, now_v, later_v],
        )?;
        Ok(())
    })
    .expect("seed vault queues");

    let now_e = now;
    let later_e = later;
    pool.with_ephemeral(|conn| {
        // Tenant A: ephem_action_message_queue.
        insert_ephem_action(
            conn,
            &ActionRow {
                id: "act_eph_a_pr",
                wake_id: "wk_eph_a_pr",
                tenant_id: TENANT_A,
                owner_user_id: OWNER_A,
                nonce: &[0x31u8; 8],
                status: "PENDING_REVIEW",
                now: &now_e,
                later: &later_e,
            },
        );
        insert_ephem_action(
            conn,
            &ActionRow {
                id: "act_eph_a_ex",
                wake_id: "wk_eph_a_ex",
                tenant_id: TENANT_A,
                owner_user_id: OWNER_A,
                nonce: &[0x32u8; 8],
                status: "EXECUTING_L3",
                now: &now_e,
                later: &later_e,
            },
        );
        insert_ephem_action(
            conn,
            &ActionRow {
                id: "act_eph_a_unk",
                wake_id: "wk_eph_a_unk",
                tenant_id: TENANT_A,
                owner_user_id: OWNER_A,
                nonce: &[0x33u8; 8],
                status: "UNKNOWN_EXTERNAL_OUTCOME",
                now: &now_e,
                later: &later_e,
            },
        );
        // Tenant B noise in ephem_action_message_queue.
        insert_ephem_action(
            conn,
            &ActionRow {
                id: "act_eph_b_noise",
                wake_id: "wk_eph_b_noise",
                tenant_id: TENANT_B,
                owner_user_id: OWNER_B,
                nonce: &[0xC1u8; 8],
                status: "UNKNOWN_EXTERNAL_OUTCOME",
                now: &now_e,
                later: &later_e,
            },
        );

        // Tenant A: ephem_async_jobs (RUNNING + DEAD_LETTER + CANCELLED).
        conn.execute(
            "INSERT INTO ephem_async_jobs(id, tenant_id, owner_user_id, job_category, payload_enc, status, created_at, expires_at)
             VALUES
             ('ejob_a_r', ?1, ?2, 'TAINTED_DEFERRED', X'01', 'RUNNING', ?3, ?4),
             ('ejob_a_dl', ?1, ?2, 'VISION_OCR_TERCEROS', X'01', 'DEAD_LETTER', ?3, ?4),
             ('ejob_a_c', ?1, ?2, 'TAINTED_DEFERRED', X'01', 'CANCELLED', ?3, ?4);",
            params![TENANT_A, OWNER_A, now_e, later_e],
        )?;
        // Tenant B noise in ephem_async_jobs.
        conn.execute(
            "INSERT INTO ephem_async_jobs(id, tenant_id, owner_user_id, job_category, payload_enc, status, created_at, expires_at)
             VALUES ('ejob_b_noise', ?1, ?2, 'TAINTED_DEFERRED', X'01', 'DEAD_LETTER', ?3, ?4);",
            params![TENANT_B, OWNER_B, now_e, later_e],
        )?;
        Ok(())
    })
    .expect("seed ephemeral queues");

    let snap_a = collect_storage_metrics(&pool, TENANT_A).expect("collect tenant A metrics");
    assert_eq!(snap_a.sqlcipher_queue_depth, 0);
    assert_eq!(snap_a.audit_chain_head_id, tenant_a_head);

    assert_eq!(
        snap_a.l3_queue_depth.get("PENDING_REVIEW").copied(),
        Some(2)
    );
    assert_eq!(snap_a.l3_queue_depth.get("WAITING_DATA").copied(), Some(1));
    assert_eq!(snap_a.l3_queue_depth.get("EXECUTING_L3").copied(), Some(2));
    assert_eq!(
        snap_a
            .l3_queue_depth
            .get("UNKNOWN_EXTERNAL_OUTCOME")
            .copied(),
        Some(2)
    );
    assert_eq!(snap_a.l3_queue_depth.get("EXECUTED").copied(), Some(1));
    assert_eq!(
        snap_a
            .l3_queue_depth
            .get("RECONCILED_NOT_EXECUTED")
            .copied(),
        Some(1)
    );
    assert_eq!(snap_a.l3_queue_depth.get("REJECTED").copied(), Some(1));
    assert_eq!(snap_a.l3_queue_depth.get("EXPIRED").copied(), Some(1));

    assert_eq!(snap_a.async_jobs_depth.get("QUEUED").copied(), Some(2));
    assert_eq!(snap_a.async_jobs_depth.get("RUNNING").copied(), Some(2));
    assert_eq!(snap_a.async_jobs_depth.get("COMPLETED").copied(), Some(1));
    assert_eq!(snap_a.async_jobs_depth.get("FAILED").copied(), Some(1));
    assert_eq!(snap_a.async_jobs_depth.get("DEAD_LETTER").copied(), Some(3));
    assert_eq!(snap_a.async_jobs_depth.get("CANCELLED").copied(), Some(2));

    let snap_b = collect_storage_metrics(&pool, TENANT_B).expect("collect tenant B metrics");
    assert_eq!(snap_b.audit_chain_head_id, tenant_b_head);
    assert_eq!(
        snap_b.l3_queue_depth.get("PENDING_REVIEW").copied(),
        Some(1)
    );
    assert_eq!(
        snap_b
            .l3_queue_depth
            .get("UNKNOWN_EXTERNAL_OUTCOME")
            .copied(),
        Some(2)
    );
    assert_eq!(snap_b.async_jobs_depth.get("QUEUED").copied(), Some(1));
    assert_eq!(snap_b.async_jobs_depth.get("DEAD_LETTER").copied(), Some(2));
}
