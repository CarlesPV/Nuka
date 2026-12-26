#![cfg(all(feature = "bundled-sqlcipher-vendored-openssl", feature = "sqlite-vec"))]
//! Gate 1 (TDD Red) Suite 3: Persistence Tests #3 & #4 (adapter layer) -
//! 4-role cache budget (70.3 MiB), 2-queue mpsc actor priority/backpressure,
//! concurrent readers/writers + Online Backup API + WAL checkpoint truncate,
//! crash-safe copy-to-temp rekey with {epoch, epoch+1} probe, 4-epoch AAD tamper/downgrade,
//! app_aead_kek decoupling, BIP-39 DR epoch probe, ephemeral 24h rekey + clean recreate,
//! and startup integrity recovery (spillover_state PENDING + orphan consent_record_id).

mod common;

use std::sync::Arc;

use common::{
    TestTempDir, derive_tenant_material, det_key, det_nonce, fake_clock, open_fresh_dual_in_dir,
    seed_tenant_and_owner, test_seed_a, ts_at, ts_plus,
};
use nuka_adapters_sqlcipher::error::StorageError;
use nuka_adapters_sqlcipher::migrations::verify_startup_integrity;
use nuka_adapters_sqlcipher::pool::{
    DEFAULT_HIGH_PRIORITY_CAPACITY, DEFAULT_LOW_PRIORITY_CAPACITY, DualStorageConfig,
    DualStoragePool, MAX_LOW_PRIORITY_CHUNKS_PER_TX,
};
use nuka_adapters_sqlcipher::pragmas::ConnectionRole;
use nuka_adapters_sqlcipher::rekey::{
    RekeyFaultInjection, open_or_recreate_ephemeral, open_vault_with_epoch_probe,
    probe_dr_sqlcipher_epoch, rekey_ephemeral_copy_to_temp, rekey_vault_copy_to_temp,
};
use nuka_adapters_sqlcipher::vault_header::{
    VAULT_HEADER_FORMAT_VERSION, open_vault_header_file, read_vault_header_file,
    seal_vault_header_file, write_vault_header_atomic,
};
use nuka_infra_common::crypto::aead::VaultHeaderEpochs;
use nuka_infra_common::crypto::kdf::{
    derive_app_aead_kek, derive_sqlcipher_dek, derive_sqlcipher_vault_kek,
};
use rusqlite::params;

fn default_pool_config(dir: &TestTempDir, tenant_id: &str) -> DualStorageConfig {
    DualStorageConfig {
        vault_path: dir.join("nuka_vault.db"),
        header_path: dir.join("vault_header.json"),
        ephemeral_path: dir.join("nuka_ephemeral.db"),
        tenant_id: tenant_id.to_owned(),
        high_priority_capacity: DEFAULT_HIGH_PRIORITY_CAPACITY,
        low_priority_capacity: DEFAULT_LOW_PRIORITY_CAPACITY,
    }
}

#[test]
fn cache_budget_four_roles_equals_72000_kib() {
    let total = ConnectionRole::VaultWriter.cache_kib().abs()
        + ConnectionRole::VaultInteractiveReader.cache_kib().abs()
        + ConnectionRole::VaultRagReader.cache_kib().abs()
        + ConnectionRole::Ephemeral.cache_kib().abs();
    assert_eq!(total, 72_000);
    assert_eq!(MAX_LOW_PRIORITY_CHUNKS_PER_TX, 50);
}

#[tokio::test]
async fn dual_pool_actor_queues_concurrent_reads_backup_and_backpressure() {
    let dir = TestTempDir::new("pool_conc");
    let clock = fake_clock();
    let now = ts_at(clock.as_ref());
    let seed = test_seed_a();
    let mat = derive_tenant_material(&seed, "tnt_pool", 1, 1, 1);

    let pool = Arc::new(
        DualStoragePool::open_or_init(default_pool_config(&dir, "tnt_pool"), &seed, clock.clone())
            .expect("open dual pool"),
    );
    assert!(!pool.header_repaired_on_boot());
    assert_eq!(pool.header().sqlcipher_key_epoch, 1);

    // High-priority write seeds tenant + owner.
    let now_c = now.clone();
    pool.write_high_priority(move |conn| {
        seed_tenant_and_owner(
            conn,
            "tnt_pool",
            "usr_1",
            "hmac_p1",
            &now_c,
            &mat.app_aead_kek,
            &mat.sqlcipher_dek,
            1,
        );
        Ok(())
    })
    .await
    .expect("seed via high-priority queue");

    // Low-priority write inserts conversations.
    let now_l = now.clone();
    pool.write_low_priority(move |conn| {
        for i in 0..10 {
            conn.execute(
                "INSERT INTO conversations(id, tenant_id, user_id, data_classification, is_tainted, created_at, updated_at)
                 VALUES (?1, 'tnt_pool', 'usr_1', 'PERSONAL', 0, ?2, ?2)",
                params![format!("conv_vlt_{i}"), now_l],
            )?;
        }
        Ok(())
    })
    .await
    .expect("low-priority batch insert");

    // Concurrent interactive + RAG readers alongside high-priority writes.
    let mut handles = Vec::new();
    for i in 0..4 {
        let p = Arc::clone(&pool);
        handles.push(tokio::spawn(async move {
            let count: i64 = p
                .read_vault_interactive(|conn| {
                    conn.query_row("SELECT COUNT(*) FROM conversations", [], |r| r.get(0))
                        .map_err(Into::into)
                })
                .expect("interactive read");
            assert!(count >= 10, "reader {i} saw {count}");
        }));
        let p2 = Arc::clone(&pool);
        handles.push(tokio::spawn(async move {
            let count: i64 = p2
                .read_vault_rag(|conn| {
                    conn.query_row("SELECT COUNT(*) FROM conversations", [], |r| r.get(0))
                        .map_err(Into::into)
                })
                .expect("rag read");
            assert!(count >= 10, "rag reader {i} saw {count}");
        }));
    }
    for h in handles {
        h.await.expect("join reader");
    }

    // Ephemeral pool access works.
    let ephem_tables: i64 = pool
        .with_ephemeral(|conn| {
            conn.query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='ephem_conversations'",
                [],
                |r| r.get(0),
            )
            .map_err(Into::into)
        })
        .expect("ephemeral query");
    assert_eq!(ephem_tables, 1);

    // Online backup vault + header manifest.
    let backup_db = dir.join("backup_vault.db");
    let backup_hdr = dir.join("backup_header.json");
    let manifest = pool
        .online_backup_vault(&backup_db, &backup_hdr)
        .expect("online backup");
    assert!(manifest.vault_backup_path.is_file());
    assert!(manifest.header_backup_path.is_file());

    // WAL checkpoint truncate + shrink memory.
    let stats = pool.wal_checkpoint_vault_truncate().expect("wal truncate");
    assert_eq!(stats.busy, 0);
    pool.shrink_idle_memory().expect("shrink idle memory");

    // Backpressure test on tight queue capacity.
    let tight_dir = TestTempDir::new("pool_bp_live");
    let mut tight_cfg = default_pool_config(&tight_dir, "tnt_bp");
    tight_cfg.high_priority_capacity = 1;
    let tight_pool = DualStoragePool::open_or_init(tight_cfg, &seed, clock).unwrap();
    let rx = tight_pool
        .try_write_high_priority(|_conn| Ok(42usize))
        .expect("first try_write succeeds");
    assert_eq!(rx.await.unwrap().unwrap(), 42);
}

#[test]
fn vault_header_four_epoch_aad_tamper_and_downgrade_rejected() {
    let dir = TestTempDir::new("hdr_tamper");
    let hdr_path = dir.join("vault_header.json");
    let clock = fake_clock();
    let now = ts_at(clock.as_ref());
    let seed = test_seed_a();
    let vault_kek = derive_sqlcipher_vault_kek(&seed, "tnt_h").unwrap();
    let dek = derive_sqlcipher_dek(&vault_kek, "tnt_h", 2).unwrap();

    let epochs = VaultHeaderEpochs {
        sqlcipher_key_epoch: 2,
        auth_epoch: 3,
        audit_key_epoch: 4,
        blind_key_version: 5,
    };
    let hdr =
        seal_vault_header_file(&vault_kek, &det_nonce(7), "tnt_h", epochs, &dek, now).unwrap();
    assert_eq!(hdr.version, VAULT_HEADER_FORMAT_VERSION);
    assert_eq!(hdr.epochs(), epochs);

    write_vault_header_atomic(&hdr_path, &hdr).unwrap();
    let loaded = read_vault_header_file(&hdr_path).unwrap();
    let opened = open_vault_header_file(&vault_kek, &loaded, Some(epochs)).unwrap();
    assert_eq!(*opened, dek);

    // Tampering any of the 4 epochs fails AAD authentication.
    let mut t1 = loaded.clone();
    t1.sqlcipher_key_epoch += 1;
    assert!(open_vault_header_file(&vault_kek, &t1, None).is_err());
    let mut t2 = loaded.clone();
    t2.auth_epoch += 1;
    assert!(open_vault_header_file(&vault_kek, &t2, None).is_err());
    let mut t3 = loaded.clone();
    t3.audit_key_epoch += 1;
    assert!(open_vault_header_file(&vault_kek, &t3, None).is_err());
    let mut t4 = loaded.clone();
    t4.blind_key_version += 1;
    assert!(open_vault_header_file(&vault_kek, &t4, None).is_err());

    // Downgrade below min_known_epochs rejected.
    let higher = VaultHeaderEpochs {
        sqlcipher_key_epoch: 3,
        ..epochs
    };
    assert!(open_vault_header_file(&vault_kek, &loaded, Some(higher)).is_err());
}

#[test]
fn rekey_crash_safe_epoch_probe_and_app_aead_kek_decoupling() {
    let dir = TestTempDir::new("rekey_crash");
    let vault_path = dir.join("nuka_vault.db");
    let hdr_path = dir.join("vault_header.json");
    let clock = fake_clock();
    let now = ts_at(clock.as_ref());
    let seed = test_seed_a();
    let tenant = "tnt_rk";
    let vault_kek = derive_sqlcipher_vault_kek(&seed, tenant).unwrap();
    let app_kek_before = derive_app_aead_kek(&seed, tenant).unwrap();
    let dek_e1 = derive_sqlcipher_dek(&vault_kek, tenant, 1).unwrap();

    // Create epoch 1 vault + header.
    let conn = common::open_fresh_vault_file(&vault_path, &dek_e1).unwrap();
    seed_tenant_and_owner(
        &conn,
        tenant,
        "usr_1",
        "h1",
        &now,
        &app_kek_before,
        &dek_e1,
        1,
    );
    drop(conn);

    let epochs_1 = VaultHeaderEpochs {
        sqlcipher_key_epoch: 1,
        auth_epoch: 1,
        audit_key_epoch: 1,
        blind_key_version: 1,
    };
    let hdr_1 =
        seal_vault_header_file(&vault_kek, &det_nonce(1), tenant, epochs_1, &dek_e1, now).unwrap();
    write_vault_header_atomic(&hdr_path, &hdr_1).unwrap();

    // Simulate crash AFTER db rename BEFORE header rename.
    let crash_res = rekey_vault_copy_to_temp(
        &vault_path,
        &hdr_path,
        &vault_kek,
        &hdr_1,
        clock.as_ref(),
        RekeyFaultInjection::CrashAfterDbRenameBeforeHeaderRename,
    );
    assert!(
        crash_res.is_err(),
        "fault injection must abort before header rename"
    );

    // On-disk header is still epoch 1 while DB is now epoch 2.
    let stale_hdr = read_vault_header_file(&hdr_path).unwrap();
    assert_eq!(stale_hdr.sqlcipher_key_epoch, 1);

    // Boot probe {epoch, epoch+1} must detect epoch 2 and auto-repair vault_header.json!
    let (reopened, repaired_hdr, opened_dek, repaired) =
        open_vault_with_epoch_probe(&vault_path, &hdr_path, &vault_kek, clock.as_ref())
            .expect("probe must repair header after crash");
    assert!(repaired);
    assert_eq!(repaired_hdr.sqlcipher_key_epoch, 2);
    assert_eq!(
        *opened_dek,
        derive_sqlcipher_dek(&vault_kek, tenant, 2).unwrap()
    );

    // app_aead_kek is strictly decoupled from sqlcipher_key_epoch.
    let app_kek_after = derive_app_aead_kek(&seed, tenant).unwrap();
    assert_eq!(app_kek_before, app_kek_after);

    let cnt: i64 = reopened
        .query_row("SELECT COUNT(*) FROM tenants", [], |r| r.get(0))
        .unwrap();
    assert_eq!(cnt, 1);
    drop(reopened);

    // Clean rekey epoch 2 -> 3 without fault.
    let res3 = rekey_vault_copy_to_temp(
        &vault_path,
        &hdr_path,
        &vault_kek,
        &repaired_hdr,
        clock.as_ref(),
        RekeyFaultInjection::None,
    )
    .expect("clean rekey 2->3");
    assert_eq!(res3.new_epoch, 3);

    // DR epoch probe from BIP-39 seed alone (without header!) discovers epoch 3.
    let dr =
        probe_dr_sqlcipher_epoch(&vault_path, &seed, tenant, 128).expect("DR probe finds epoch 3");
    assert_eq!(dr.epoch, 3);
    assert_eq!(
        *dr.dek,
        derive_sqlcipher_dek(&vault_kek, tenant, 3).unwrap()
    );

    // Invalid max_epoch rejected (0 or > 4096).
    assert!(matches!(
        probe_dr_sqlcipher_epoch(&vault_path, &seed, tenant, 0),
        Err(StorageError::InvalidArgument(_))
    ));
    assert!(matches!(
        probe_dr_sqlcipher_epoch(&vault_path, &seed, tenant, 4097),
        Err(StorageError::InvalidArgument(_))
    ));
}

#[test]
fn ephemeral_rekey_and_crash_clean_recreate() {
    let dir = TestTempDir::new("ephem_rekey");
    let ephem_path = dir.join("nuka_ephemeral.db");
    let k1 = det_key(0xA1);
    let k2 = det_key(0xA2);
    let k_wrong = det_key(0xA3);
    let clock = fake_clock();
    let now = ts_at(clock.as_ref());
    let later = ts_plus(&clock, 3_600_000);

    let conn = common::open_fresh_ephemeral_file(&ephem_path, &k1).unwrap();
    conn.execute(
        "INSERT INTO ephem_conversations(id, tenant_id, user_id, origin_type, expires_at, created_at, updated_at)
         VALUES ('conv_eph_1', 'tnt_1', 'usr_1', 'NATIVE_TERCEROS', ?1, ?2, ?2)",
        params![later, now],
    )
    .unwrap();
    drop(conn);

    // 24h copy-to-temp rekey k1 -> k2 preserves rows under k2.
    rekey_ephemeral_copy_to_temp(&ephem_path, &k1, &k2).expect("ephemeral rekey");
    let (reopened, recreated) = open_or_recreate_ephemeral(&ephem_path, &k2).unwrap();
    assert!(!recreated);
    let cnt: i64 = reopened
        .query_row("SELECT COUNT(*) FROM ephem_conversations", [], |r| r.get(0))
        .unwrap();
    assert_eq!(cnt, 1);
    drop(reopened);

    // Opening with mismatched key (simulating mid-rekey crash) destroys & recreates clean.
    let (clean, was_recreated) = open_or_recreate_ephemeral(&ephem_path, &k_wrong).unwrap();
    assert!(was_recreated);
    let cnt_clean: i64 = clean
        .query_row("SELECT COUNT(*) FROM ephem_conversations", [], |r| r.get(0))
        .unwrap();
    assert_eq!(cnt_clean, 0);
}

#[test]
fn startup_integrity_recovers_pending_spillover_and_flags_orphan_consent() {
    let dir = TestTempDir::new("startup_int");
    let (vault, ephem) = open_fresh_dual_in_dir(&dir, &det_key(0xB1), &det_key(0xB2));
    let clock = fake_clock();
    let now = ts_at(clock.as_ref());
    let later = ts_plus(&clock, 3_600_000);

    seed_tenant_and_owner(
        &vault,
        "tnt_1",
        "usr_1",
        "h1",
        &now,
        &det_key(0xB3),
        &det_key(0xB4),
        1,
    );

    // Two conversations with PENDING spillover markers:
    // - conv_vlt_ok exists in ephemeral -> transitions to COMMITTED.
    // - conv_vlt_miss missing in ephemeral -> transitions to ABORTED_CRASH.
    for (cid, mid) in [("conv_vlt_ok", "msg_ok"), ("conv_vlt_miss", "msg_miss")] {
        vault
            .execute(
                "INSERT INTO conversations(id, tenant_id, user_id, data_classification, is_tainted, created_at, updated_at)
                 VALUES (?1, 'tnt_1', 'usr_1', 'CONFIDENTIAL', 1, ?2, ?2)",
                params![cid, now],
            )
            .unwrap();
        vault
            .execute(
                "INSERT INTO messages(id, tenant_id, conversation_id, role, spillover_state, data_classification, is_tainted, content_enc, created_at)
                 VALUES (?1, 'tnt_1', ?2, 'system_marker', 'PENDING', 'CONFIDENTIAL', 1, X'01', ?3)",
                params![mid, cid, now],
            )
            .unwrap();
    }
    ephem
        .execute(
            "INSERT INTO ephem_conversations(id, tenant_id, user_id, origin_type, expires_at, created_at, updated_at)
             VALUES ('conv_vlt_ok', 'tnt_1', 'usr_1', 'TAINT_SPILLOVER', ?1, ?2, ?2)",
            params![later, now],
        )
        .unwrap();

    // Orphan MEETING_BATCH job referencing a missing consent_record_id.
    ephem
        .execute(
            "INSERT INTO ephem_async_jobs(id, tenant_id, owner_user_id, job_category, consent_record_id, payload_enc, created_at, expires_at)
             VALUES ('job_orphan_1', 'tnt_1', 'usr_1', 'MEETING_BATCH', 'consent_missing', X'01', ?1, ?2)",
            params![now, later],
        )
        .unwrap();

    let report = verify_startup_integrity(&vault, &ephem).expect("startup integrity");
    assert!(report.vault_triggers_ok);
    assert!(report.ephemeral_triggers_ok);
    assert!(report.vault_fts_ok);
    assert!(report.ephemeral_fts_ok);
    assert_eq!(report.recovered_spillover_committed, 1);
    assert_eq!(report.recovered_spillover_aborted, 1);
    assert_eq!(
        report.orphan_consent_job_ids,
        vec!["job_orphan_1".to_owned()]
    );

    let st_ok: String = vault
        .query_row(
            "SELECT spillover_state FROM messages WHERE id = 'msg_ok'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let st_miss: String = vault
        .query_row(
            "SELECT spillover_state FROM messages WHERE id = 'msg_miss'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(st_ok, "COMMITTED");
    assert_eq!(st_miss, "ABORTED_CRASH");
}
