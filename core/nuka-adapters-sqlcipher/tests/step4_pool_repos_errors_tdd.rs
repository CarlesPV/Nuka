#![cfg(all(feature = "bundled-sqlcipher-vendored-openssl", feature = "sqlite-vec"))]
//! Deterministic coverage & edge-case TDD suite for `pool`, `repositories`, `nukt_store`,
//! `migrations`, `vault_header`, `rekey`, and `vector_fts` error paths.
//! Zero wall-clock calls, zero network calls, zero forbidden Unicode.

mod common;

use std::sync::Arc;

use common::{
    TestTempDir, derive_tenant_material, det_embedding, det_key, det_nonce, fake_clock,
    open_fresh_dual_in_dir, scoped_ctx, seed_tenant_and_owner, test_seed_a, ts_at, ts_plus,
};
use nuka_adapters_sqlcipher::error::StorageError;
use nuka_adapters_sqlcipher::migrations::{apply_vault_migrations, verify_startup_integrity};
use nuka_adapters_sqlcipher::nukt_store::NuktFileStore;
use nuka_adapters_sqlcipher::pool::{
    DEFAULT_HIGH_PRIORITY_CAPACITY, DEFAULT_LOW_PRIORITY_CAPACITY, DualStorageConfig,
    DualStoragePool,
};
use nuka_adapters_sqlcipher::rekey::{
    RekeyFaultInjection, open_vault_with_epoch_probe, probe_dr_sqlcipher_epoch,
    rekey_vault_copy_to_temp,
};
use nuka_adapters_sqlcipher::repositories::{
    SqlCipherAuditRepo, SqlCipherEphemeralRepo, SqlCipherVaultRepo, SqlCipherVectorStore,
    begin_taint_spillover, complete_taint_spillover, create_tenant_and_owner, erase_subject_art17,
    insert_audit_epoch_seal,
};
use nuka_adapters_sqlcipher::vault_header::{
    VaultHeaderFile, open_vault_header_file, read_vault_header_file, seal_vault_header_file,
    write_vault_header_atomic,
};
use nuka_adapters_sqlcipher::vector_fts::{
    RagChunkInput, insert_ephem_rag_chunk, insert_vault_rag_chunk, search_ephem_fts,
    search_ephem_vec, search_vault_fts, search_vault_vec,
};
use nuka_infra_common::crypto::aead::{
    AadColumnContext, DekWrapContext, VaultHeaderEpochs, encrypt_column_aead, wrap_dek,
};
use nuka_ports::{AuditLogRepository, EphemeralRepository, VaultRepository, VectorStore};
use rusqlite::params;

const ZERO_MAC_64: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn pool_cfg(dir: &TestTempDir, tenant: &str) -> DualStorageConfig {
    DualStorageConfig {
        vault_path: dir.join("nuka_vault.db"),
        header_path: dir.join("vault_header.json"),
        ephemeral_path: dir.join("nuka_ephemeral.db"),
        tenant_id: tenant.to_owned(),
        high_priority_capacity: DEFAULT_HIGH_PRIORITY_CAPACITY,
        low_priority_capacity: DEFAULT_LOW_PRIORITY_CAPACITY,
    }
}

#[tokio::test]
async fn pool_incomplete_pairs_rekey_recovery_purges_and_startup_check() {
    let dir = TestTempDir::new("pool_edges");
    let clock = fake_clock();
    let now = ts_at(clock.as_ref());
    let later = ts_plus(&clock, 3_600_000);
    let seed = test_seed_a();
    let tenant = "tnt_pe";
    let mat = derive_tenant_material(&seed, tenant, 1, 1, 1);

    // 1. (vault_exists=false, header_exists=true) must fail closed.
    let orphan_hdr_dir = TestTempDir::new("orphan_hdr");
    let hdr_cfg = pool_cfg(&orphan_hdr_dir, tenant);
    let hdr = seal_vault_header_file(
        &mat.vault_kek,
        &det_nonce(1),
        tenant,
        VaultHeaderEpochs {
            sqlcipher_key_epoch: 1,
            auth_epoch: 1,
            audit_key_epoch: 1,
            blind_key_version: 1,
        },
        &mat.sqlcipher_dek,
        now.clone(),
    )
    .unwrap();
    write_vault_header_atomic(&hdr_cfg.header_path, &hdr).unwrap();
    assert!(matches!(
        DualStoragePool::open_or_init(hdr_cfg, &seed, clock.clone()),
        Err(StorageError::Integrity(_))
    ));

    // 2. Open valid pool, exercise startup integrity, low-priority write, vec0 purges, and rekeys.
    let cfg = pool_cfg(&dir, tenant);
    let pool = Arc::new(DualStoragePool::open_or_init(cfg.clone(), &seed, clock.clone()).unwrap());
    let report = pool.verify_startup_integrity().unwrap();
    assert!(report.vault_triggers_ok);
    assert!(report.ephemeral_triggers_ok);
    assert!(report.vault_fts_ok);
    assert!(report.ephemeral_fts_ok);

    let now_c = now.clone();
    pool.write_high_priority(move |conn| {
        seed_tenant_and_owner(
            conn,
            tenant,
            "usr_1",
            "h_pe1",
            &now_c,
            &mat.app_aead_kek,
            &mat.sqlcipher_dek,
            1,
        );
        Ok(())
    })
    .await
    .unwrap();

    let now_e = now.clone();
    let later_e = later.clone();
    pool.with_ephemeral(|conn| {
        conn.execute(
            "INSERT INTO ephem_conversations(id, tenant_id, user_id, origin_type, expires_at, created_at, updated_at)
             VALUES ('conv_eph_rk', ?1, 'usr_1', 'NATIVE_TERCEROS', ?2, ?3, ?3)",
            params![tenant, later_e, now_e],
        )
        .map_err(Into::into)
    })
    .unwrap();

    // Happy-path rekey_ephemeral preserves rows and rotates key file.
    let key_path = dir.join("nuka_ephemeral.db.key");
    let old_eph_key = std::fs::read(&key_path).unwrap();
    pool.rekey_ephemeral().unwrap();
    let new_eph_key = std::fs::read(&key_path).unwrap();
    assert_ne!(old_eph_key, new_eph_key);
    let eph_cnt: i64 = pool
        .with_ephemeral(|conn| {
            conn.query_row(
                "SELECT COUNT(*) FROM ephem_conversations WHERE id = 'conv_eph_rk'",
                [],
                |r| r.get(0),
            )
            .map_err(Into::into)
        })
        .unwrap();
    assert_eq!(eph_cnt, 1);

    // Purge vec0 on both vault and ephemeral.
    assert_eq!(pool.purge_vault_vec0().unwrap().busy, 0);
    assert_eq!(pool.purge_ephem_vec0().unwrap().busy, 0);

    // Happy-path rekey_vault via pool advances epoch 1 -> 2.
    let rk = pool
        .rekey_vault(&mat.vault_kek, RekeyFaultInjection::None)
        .unwrap();
    assert_eq!(rk.new_epoch, 2);
    assert_eq!(pool.header().sqlcipher_key_epoch, 2);

    // Failed rekey_vault (fault injection) returns Err and restores readers for old/new state cleanly.
    let err_rk = pool.rekey_vault(
        &mat.vault_kek,
        RekeyFaultInjection::CrashAfterDbRenameBeforeHeaderRename,
    );
    assert!(err_rk.is_err());
    drop(pool);

    // Reopening repaired pool sets header_repaired_on_boot = true.
    let pool_repaired = DualStoragePool::open_or_init(cfg, &seed, clock.clone()).unwrap();
    assert!(pool_repaired.header_repaired_on_boot());
    assert_eq!(pool_repaired.header().sqlcipher_key_epoch, 3);
    let tenants_cnt: i64 = pool_repaired
        .read_vault_interactive(|conn| {
            conn.query_row("SELECT COUNT(*) FROM tenants", [], |r| r.get(0))
                .map_err(Into::into)
        })
        .unwrap();
    assert_eq!(tenants_cnt, 1);
}

#[test]
fn pool_rekey_ephemeral_failure_restores_usable_connection() {
    let dir = TestTempDir::new("eph_rekey_fail");
    let clock = fake_clock();
    let now = ts_at(clock.as_ref());
    let later = ts_plus(&clock, 3_600_000);
    let seed = test_seed_a();
    let tenant = "tnt_ef";

    let cfg = pool_cfg(&dir, tenant);
    let pool = DualStoragePool::open_or_init(cfg, &seed, clock).unwrap();
    pool.with_ephemeral(|conn| {
        conn.execute(
            "INSERT INTO ephem_conversations(id, tenant_id, user_id, origin_type, expires_at, created_at, updated_at)
             VALUES ('conv_eph_keep', ?1, 'usr_1', 'NATIVE_TERCEROS', ?2, ?3, ?3)",
            params![tenant, later, now],
        )
        .map_err(Into::into)
    })
    .unwrap();

    // Corrupt ephemeral path briefly? Instead test with a read-only sibling temp dir is hard if
    // running as root in WSL2; move the DB away after creating a directory at `.rekey.tmp`?
    // Even better: place a non-empty directory at `<ephemeral_path>.rekey.tmp` so `remove_file`
    // fails and SQLCipher cannot attach/overwrite it, forcing `rekey_ephemeral_copy_to_temp` to fail!
    let blocker = dir.join("nuka_ephemeral.db.rekey.tmp");
    std::fs::create_dir_all(blocker.join("inner")).unwrap();

    let err = pool.rekey_ephemeral();
    assert!(
        err.is_err(),
        "rekey_ephemeral must fail when tmp path is a non-empty dir"
    );

    // Pool ephemeral connection MUST still be usable under old_key!
    let cnt: i64 = pool
        .with_ephemeral(|conn| {
            conn.query_row(
                "SELECT COUNT(*) FROM ephem_conversations WHERE id = 'conv_eph_keep'",
                [],
                |r| r.get(0),
            )
            .map_err(Into::into)
        })
        .expect("ephemeral connection must be restored after failed rekey");
    assert_eq!(cnt, 1);

    // Clean up blocker and verify subsequent rekey succeeds.
    std::fs::remove_dir_all(&blocker).unwrap();
    pool.rekey_ephemeral()
        .expect("rekey succeeds once blocker removed");
}

#[test]
fn pool_try_write_high_priority_backpressure_rejection() {
    let dir = TestTempDir::new("pool_bp");
    let clock = fake_clock();
    let seed = test_seed_a();
    let mut cfg = pool_cfg(&dir, "tnt_bp");
    cfg.high_priority_capacity = 1;
    let pool = DualStoragePool::open_or_init(cfg, &seed, clock).unwrap();

    let (started_tx, started_rx) = std::sync::mpsc::channel::<()>();
    let (gate_tx, gate_rx) = std::sync::mpsc::channel::<()>();
    let rx1 = pool
        .try_write_high_priority(move |_conn| {
            let _ = started_tx.send(());
            let _ = gate_rx.recv();
            Ok(1usize)
        })
        .expect("first enqueue succeeds");
    // Wait until the writer thread is deterministically parked on gate_rx.
    started_rx.recv().expect("writer started job 1");

    // Next enqueue fills capacity=1; following enqueue MUST reject with backpressure.
    let rx2 = pool
        .try_write_high_priority(|_conn| Ok(2usize))
        .expect("second enqueue fills capacity=1");
    let third = pool.try_write_high_priority(|_conn| Ok(3usize));
    assert!(
        matches!(third, Err(StorageError::Pool(_))),
        "bounded high-priority queue must apply backpressure when full"
    );
    let _ = gate_tx.send(());
    drop(rx1);
    drop(rx2);
}

#[tokio::test]
async fn repositories_helpers_message_fallbacks_seals_spillover_and_art17() {
    let dir = TestTempDir::new("repos_full");
    let clock = fake_clock();
    let now = ts_at(clock.as_ref());
    let later = ts_plus(&clock, 3_600_000);
    let seed = test_seed_a();
    let tenant = "tnt_rf";
    let mat = derive_tenant_material(&seed, tenant, 1, 1, 1);
    let ctx = scoped_ctx(tenant, "usr_1");
    let other_ctx = scoped_ctx(tenant, "usr_other");

    let cfg = pool_cfg(&dir, tenant);
    let pool = Arc::new(DualStoragePool::open_or_init(cfg, &seed, clock.clone()).unwrap());

    // Audit repo fails cleanly when no GENESIS seal exists yet (rollback path).
    let audit_repo = SqlCipherAuditRepo::from_seed(Arc::clone(&pool), seed, clock.clone());
    assert!(
        audit_repo
            .append_event(&ctx, r#"{"event":"no_seal"}"#)
            .is_err()
    );

    // VectorStore rejects invalid embedding dimension.
    let vec_store = SqlCipherVectorStore::new(Arc::clone(&pool), "personal");
    assert!(vec_store.search(&ctx, &[0.1f32; 4], 5).is_err());

    // Direct connection helpers on a fresh dual pair.
    let helper_dir = TestTempDir::new("helpers_dual");
    let (vault, ephem) = open_fresh_dual_in_dir(&helper_dir, &det_key(0x11), &det_key(0x22));

    let tname_enc = encrypt_column_aead(
        &mat.sqlcipher_dek,
        &det_nonce(1),
        &AadColumnContext {
            tenant_id: tenant.to_owned(),
            table: "tenants".to_owned(),
            row_id: tenant.to_owned(),
            column: "display_name_enc".to_owned(),
            key_version: 1,
        },
        b"Tenant RF",
    )
    .unwrap();
    let wrapped_dek = wrap_dek(
        &mat.app_aead_kek,
        &det_nonce(2),
        &DekWrapContext {
            tenant_id: tenant.to_owned(),
            key_version: 1,
            key_purpose: "AEAD_DEK".to_owned(),
        },
        &mat.sqlcipher_dek,
    )
    .unwrap();
    let uname_enc = encrypt_column_aead(
        &mat.sqlcipher_dek,
        &det_nonce(3),
        &AadColumnContext {
            tenant_id: tenant.to_owned(),
            table: "users".to_owned(),
            row_id: "usr_1".to_owned(),
            column: "display_name_enc".to_owned(),
            key_version: 1,
        },
        b"Owner RF",
    )
    .unwrap();
    create_tenant_and_owner(
        &vault,
        tenant,
        &tname_enc,
        &wrapped_dek,
        "usr_1",
        "hmac_rf1",
        &uname_enc,
        &now,
    )
    .unwrap();

    // insert_audit_epoch_seal rejects invalid non-purge sentinel.
    assert!(matches!(
        insert_audit_epoch_seal(
            &vault,
            tenant,
            "GENESIS",
            5,
            ZERO_MAC_64,
            1,
            &now,
            &mat.audit_ed25519_seed
        ),
        Err(StorageError::InvalidArgument(_))
    ));
    let ep1 = insert_audit_epoch_seal(
        &vault,
        tenant,
        "GENESIS",
        0,
        ZERO_MAC_64,
        1,
        &now,
        &mat.audit_ed25519_seed,
    )
    .unwrap();
    assert_eq!(ep1, 1);
    let ep2 = insert_audit_epoch_seal(
        &vault,
        tenant,
        "RETENTION_PURGE",
        10,
        "abcd",
        1,
        &later,
        &mat.audit_ed25519_seed,
    )
    .unwrap();
    assert_eq!(ep2, 2);
    let ep3 = insert_audit_epoch_seal(
        &vault,
        tenant,
        "DR_RESTORE",
        0,
        ZERO_MAC_64,
        1,
        &later,
        &mat.audit_ed25519_seed,
    )
    .unwrap();
    assert_eq!(ep3, 3);

    // Taint spillover happy path + missing marker Forbidden + cross-user ephem Forbidden.
    vault
        .execute(
            "INSERT INTO conversations(id, tenant_id, user_id, data_classification, is_tainted, created_at, updated_at)
             VALUES ('conv_sp', ?1, 'usr_1', 'PERSONAL', 0, ?2, ?2)",
            params![tenant, now],
        )
        .unwrap();
    begin_taint_spillover(&vault, &ctx, "conv_sp", "msg_sp", &[0xAA], 1, &now).unwrap();
    complete_taint_spillover(
        &vault,
        &ephem,
        &ctx,
        "conv_sp",
        "msg_sp",
        "emsg_sp",
        &[0xBB],
        1,
        &now,
        &later,
    )
    .unwrap();
    let st: String = vault
        .query_row(
            "SELECT spillover_state FROM messages WHERE id = 'msg_sp'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(st, "COMMITTED");

    // Missing marker id returns Forbidden.
    assert!(matches!(
        complete_taint_spillover(
            &vault,
            &ephem,
            &ctx,
            "conv_sp",
            "msg_nonexistent",
            "emsg_sp2",
            &[0xCC],
            1,
            &now,
            &later
        ),
        Err(StorageError::Domain(nuka_domain::DomainError::Forbidden(_)))
    ));

    // Seed an ephemeral conversation owned by another user -> Forbidden.
    ephem
        .execute(
            "INSERT INTO ephem_conversations(id, tenant_id, user_id, origin_type, expires_at, created_at, updated_at)
             VALUES ('conv_other_eph', ?1, 'usr_other', 'NATIVE_TERCEROS', ?2, ?3, ?3)",
            params![tenant, later, now],
        )
        .unwrap();
    assert!(matches!(
        complete_taint_spillover(
            &vault,
            &ephem,
            &ctx,
            "conv_other_eph",
            "msg_x",
            "emsg_x",
            &[0x01],
            1,
            &now,
            &later
        ),
        Err(StorageError::Domain(nuka_domain::DomainError::Forbidden(_)))
    ));

    // Seed rows across subject_links tables to exercise DELETE_ROW + REDACT_SUBJECT branches.
    vault
        .execute(
            "INSERT INTO documents(id, tenant_id, owner_user_id, namespace, data_classification, is_tainted, source_module, subject_hmac, filename_enc, sha256_hash, created_at)
             VALUES ('doc_del_art17', ?1, 'usr_1', 'personal', 'PERSONAL', 0, 'test', 'sub_a17', X'01', 'sha1', ?2),
                    ('doc_red_art17', ?1, 'usr_1', 'personal', 'PERSONAL', 0, 'test', 'sub_a17', X'01', 'sha2', ?2)",
            params![tenant, now],
        )
        .unwrap();
    vault
        .execute(
            "INSERT INTO user_profile_memories(id, tenant_id, user_id, category, fact_summary_enc, updated_at)
             VALUES ('mem_a17', ?1, 'usr_1', 'preference', X'01', ?2)",
            params![tenant, now],
        )
        .unwrap();
    vault
        .execute(
            "INSERT INTO user_context_rules(id, tenant_id, owner_user_id, capability_scope, target_hmac, custom_instructions_enc, updated_at)
             VALUES ('rule_del', ?1, 'usr_1', 'mail', 'sub_a17', X'01', ?2),
                    ('rule_red', ?1, 'usr_1', 'mail', 'sub_a17', X'01', ?2)",
            params![tenant, now],
        )
        .unwrap();
    vault
        .execute(
            "INSERT INTO action_message_queue(
                id, wake_id, tenant_id, owner_user_id, data_classification, is_tainted,
                source_module, risk_level, sender_or_target_hmac, sender_or_target_enc,
                target_ascii_punycode, detected_language, tool_name,
                original_canonical_args_sha256, canonical_args_enc, payload_input_enc,
                challenge_nonce, status, created_at, expires_at
            ) VALUES ('act_vlt_red', 'wake_rf', ?1, 'usr_1', 'PERSONAL', 0, 'test', 'L3',
                      'sub_a17', X'01', 'example.test', 'es', 'mail.send', 'sha', X'02', X'03',
                      X'9988', 'PENDING_REVIEW', ?2, ?3)",
            params![tenant, now, later],
        )
        .unwrap();
    vault
        .execute(
            "INSERT INTO async_jobs_and_outbox(id, tenant_id, owner_user_id, job_category, payload_enc, created_at)
             VALUES ('job_a17', ?1, 'usr_1', 'PROACTIVE_CRON', X'01', ?2)",
            params![tenant, now],
        )
        .unwrap();
    vault
        .execute(
            "INSERT INTO vault_confidential_jobs(id, tenant_id, owner_user_id, job_category, payload_enc, created_at)
             VALUES ('cjob_a17', ?1, 'usr_1', 'CONFIDENTIAL_DEFERRED', X'01', ?2)",
            params![tenant, now],
        )
        .unwrap();
    for (tbl, eid, mode) in [
        ("documents", "doc_del_art17", "DELETE_ROW"),
        ("documents", "doc_red_art17", "REDACT_SUBJECT"),
        ("user_profile_memories", "mem_a17", "DELETE_ROW"),
        ("user_context_rules", "rule_del", "DELETE_ROW"),
        ("user_context_rules", "rule_red", "REDACT_SUBJECT"),
        ("action_message_queue", "act_vlt_red", "REDACT_SUBJECT"),
        ("async_jobs_and_outbox", "job_a17", "DELETE_ROW"),
        ("vault_confidential_jobs", "cjob_a17", "DELETE_ROW"),
    ] {
        vault
            .execute(
                "INSERT INTO subject_links(tenant_id, subject_hmac, blind_key_version, entity_table, entity_id, deletion_mode, created_at)
                 VALUES (?1, 'sub_a17', 1, ?2, ?3, ?4, ?5)",
                params![tenant, tbl, eid, mode, now],
            )
            .unwrap();
    }
    let erased = erase_subject_art17(&vault, tenant, "sub_a17", 1, &now, &later).unwrap();
    assert_eq!(erased, 8);
    let redacted_target: String = vault
        .query_row(
            "SELECT sender_or_target_hmac FROM action_message_queue WHERE id = 'act_vlt_red'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(redacted_target, "REDACTED:act_vlt_red");

    // Empty search / top_k = 0 edge cases.
    assert!(
        search_vault_vec(&vault, &ctx, "personal", &det_embedding(0, 1), 0)
            .unwrap()
            .is_empty()
    );
    assert!(
        search_ephem_vec(&ephem, &ctx, &det_embedding(0, 1), 0)
            .unwrap()
            .is_empty()
    );
    assert!(
        search_vault_fts(&vault, &ctx, "personal", "", 5)
            .unwrap()
            .is_empty()
    );
    assert!(search_ephem_fts(&ephem, &ctx, "   ", 5).unwrap().is_empty());

    // Message fallback in VaultRepository and EphemeralRepository via pool.
    let now_p = now.clone();
    let later_p = later.clone();
    let vault_repo = SqlCipherVaultRepo::new(Arc::clone(&pool));
    let ephem_repo = SqlCipherEphemeralRepo::new(Arc::clone(&pool));
    pool.write_high_priority(move |conn| {
        seed_tenant_and_owner(
            conn,
            tenant,
            "usr_1",
            "h_msg",
            &now_p,
            &mat.app_aead_kek,
            &mat.sqlcipher_dek,
            1,
        );
        conn.execute(
            "INSERT INTO conversations(id, tenant_id, user_id, data_classification, is_tainted, created_at, updated_at)
             VALUES ('conv_vmsg', ?1, 'usr_1', 'PERSONAL', 0, ?2, ?2)",
            params![tenant, now_p],
        )?;
        conn.execute(
            "INSERT INTO messages(id, tenant_id, conversation_id, role, data_classification, is_tainted, content_enc, created_at)
             VALUES ('msg_v1', ?1, 'conv_vmsg', 'user', 'PERSONAL', 0, X'112233', ?2)",
            params![tenant, now_p],
        )?;
        Ok(())
    })
    .await
    .unwrap();
    pool.with_ephemeral(|conn| {
        conn.execute(
            "INSERT INTO ephem_conversations(id, tenant_id, user_id, origin_type, expires_at, created_at, updated_at)
             VALUES ('conv_emsg', ?1, 'usr_1', 'NATIVE_TERCEROS', ?2, ?3, ?3)",
            params![tenant, later_p, now],
        )?;
        conn.execute(
            "INSERT INTO ephem_messages(id, conversation_id, tenant_id, role, content_enc, expires_at, created_at)
             VALUES ('msg_e1', 'conv_emsg', ?1, 'user', X'445566', ?2, ?3)",
            params![tenant, later_p, now],
        )
        .map_err(Into::into)
    })
    .unwrap();
    assert_eq!(
        vault_repo.get_encrypted_record(&ctx, "msg_v1").unwrap(),
        Some(vec![0x11, 0x22, 0x33])
    );
    assert_eq!(
        vault_repo
            .get_encrypted_record(&other_ctx, "msg_v1")
            .unwrap(),
        None
    );
    assert_eq!(
        ephem_repo.get_ephemeral_record(&ctx, "msg_e1").unwrap(),
        Some(vec![0x44, 0x55, 0x66])
    );
    assert_eq!(
        ephem_repo
            .get_ephemeral_record(&other_ctx, "msg_e1")
            .unwrap(),
        None
    );

    // Unsupported VaultHeaderFile version rejected.
    let bad_hdr = VaultHeaderFile {
        version: 99,
        tenant_id: tenant.to_owned(),
        sqlcipher_key_epoch: 1,
        auth_epoch: 1,
        audit_key_epoch: 1,
        blind_key_version: 1,
        wrapped_sqlcipher_key_b64: String::new(),
        updated_at: now.clone(),
    };
    assert!(matches!(
        open_vault_header_file(&mat.vault_kek, &bad_hdr, None),
        Err(StorageError::InvalidArgument(_))
    ));

    // NuktFileStore incomplete pair rejected & missing watermark rejected.
    let nukt_dir = TestTempDir::new("nukt_edges");
    assert!(matches!(
        NuktFileStore::create_or_open(
            nukt_dir.join("missing.enc"),
            nukt_dir.join("missing.json"),
            tenant,
            mat.app_aead_kek,
            mat.audit_ed25519_seed,
            1,
            1
        ),
        Err(StorageError::Integrity(_))
    ));
    std::fs::write(nukt_dir.join("only.enc"), b"x").unwrap();
    assert!(matches!(
        NuktFileStore::create_or_open(
            nukt_dir.join("only.enc"),
            nukt_dir.join("only.json"),
            tenant,
            mat.app_aead_kek,
            mat.audit_ed25519_seed,
            1,
            0
        ),
        Err(StorageError::Integrity(_))
    ));

    // Migration version skew > 1 rejected.
    vault.execute_batch("PRAGMA user_version = 9;").unwrap();
    assert!(matches!(
        apply_vault_migrations(&vault),
        Err(StorageError::Integrity(_))
    ));

    // Missing vault_header on open_vault_with_epoch_probe & wrong seed on DR probe.
    let rk_dir = TestTempDir::new("rk_edges");
    let rk_db = rk_dir.join("v.db");
    let rk_hdr = rk_dir.join("h.json");
    let conn_rk = common::open_fresh_vault_file(&rk_db, &mat.sqlcipher_dek).unwrap();
    drop(conn_rk);
    assert!(open_vault_with_epoch_probe(&rk_db, &rk_hdr, &mat.vault_kek, clock.as_ref()).is_err());
    assert!(probe_dr_sqlcipher_epoch(&rk_db, &[0x42u8; 64], tenant, 4).is_err());
    let valid_hdr = seal_vault_header_file(
        &mat.vault_kek,
        &det_nonce(5),
        tenant,
        VaultHeaderEpochs {
            sqlcipher_key_epoch: 1,
            auth_epoch: 1,
            audit_key_epoch: 1,
            blind_key_version: 1,
        },
        &mat.sqlcipher_dek,
        now.clone(),
    )
    .unwrap();
    write_vault_header_atomic(&rk_hdr, &valid_hdr).unwrap();
    let loaded = read_vault_header_file(&rk_hdr).unwrap();
    let res = rekey_vault_copy_to_temp(
        &rk_db,
        &rk_hdr,
        &mat.vault_kek,
        &loaded,
        clock.as_ref(),
        RekeyFaultInjection::None,
    )
    .unwrap();
    assert_eq!(res.new_epoch, 2);

    // Trigger missing check on startup integrity.
    let trig_dir = TestTempDir::new("trig_missing");
    let (v2, e2) = open_fresh_dual_in_dir(&trig_dir, &det_key(0x31), &det_key(0x32));
    v2.execute_batch("DROP TRIGGER trg_messages_no_taint_downgrade;")
        .unwrap();
    assert!(matches!(
        verify_startup_integrity(&v2, &e2),
        Err(StorageError::Integrity(_))
    ));

    // Ephemeral insert/search smoke covering ephem_rag_chunks_meta missing fields errors.
    let bad_chunk = RagChunkInput {
        chunk_id: "c_bad".to_owned(),
        document_id: "d_bad".to_owned(),
        namespace: "terceros_temporal".to_owned(),
        data_classification: "TERCEROS".to_owned(),
        is_tainted: true,
        key_version: 1,
        chunk_index: 0,
        page_number: None,
        section_path_enc: None,
        char_start: None,
        char_end: None,
        content_enc: vec![1],
        tokens: "tok".to_owned(),
        embedding: det_embedding(0, 1),
        subject_hmac: None,
        blind_key_version: 1,
        expires_at: None,
        created_at: now,
    };
    assert!(matches!(
        insert_ephem_rag_chunk(&e2, &ctx, &bad_chunk),
        Err(StorageError::InvalidArgument(_))
    ));
    let _ = insert_vault_rag_chunk;
}

#[cfg(unix)]
#[test]
fn ephemeral_key_rejects_symlink_and_bad_permissions() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let dir = TestTempDir::new("ephem_key_sec");
    let clock = fake_clock();
    let now = ts_at(clock.as_ref());
    let later = ts_plus(&clock, 3_600_000);
    let seed = test_seed_a();
    let tenant = "tnt_eph_sec";
    let cfg = pool_cfg(&dir, tenant);
    let key_path = dir.join("nuka_ephemeral.db.key");

    // 1. Create clean pool and seed one ephemeral row.
    let pool = DualStoragePool::open_or_init(cfg.clone(), &seed, clock.clone()).unwrap();
    pool.with_ephemeral(|conn| {
        conn.execute(
            "INSERT INTO ephem_conversations(id, tenant_id, user_id, origin_type, expires_at, created_at, updated_at)
             VALUES ('conv_eph_keep', ?1, 'usr_1', 'NATIVE_TERCEROS', ?2, ?3, ?3)",
            params![tenant, later, now],
        )
        .map_err(Into::into)
    })
    .unwrap();
    drop(pool);

    // 2. Loosen key file permissions to 0644 -> must reject key, recreate clean ephemeral DB & 0600 key.
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let pool_bad_mode = DualStoragePool::open_or_init(cfg.clone(), &seed, clock.clone()).unwrap();
    let count_after_mode: i64 = pool_bad_mode
        .with_ephemeral(|conn| {
            conn.query_row("SELECT COUNT(*) FROM ephem_conversations", [], |r| r.get(0))
                .map_err(Into::into)
        })
        .unwrap();
    assert_eq!(
        count_after_mode, 0,
        "0644 key must trigger clean recreation"
    );
    assert_eq!(
        std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    drop(pool_bad_mode);

    // 3. Replace key file with symlink to a real 0600 32-byte key file -> must NOT follow symlink!
    let target_key = dir.join("outside_real.key");
    std::fs::rename(&key_path, &target_key).unwrap();
    std::fs::set_permissions(&target_key, std::fs::Permissions::from_mode(0o600)).unwrap();
    symlink(&target_key, &key_path).unwrap();

    // Seed row is irrelevant; reopening must unlink the symlink, write a fresh regular 0600 key,
    // and leave target_key untouched.
    let target_before = std::fs::read(&target_key).unwrap();
    let _pool_symlink = DualStoragePool::open_or_init(cfg, &seed, clock).unwrap();
    let lmeta = std::fs::symlink_metadata(&key_path).unwrap();
    assert!(!lmeta.file_type().is_symlink(), "symlink must be replaced");
    assert_eq!(lmeta.permissions().mode() & 0o777, 0o600);
    let new_key_bytes = std::fs::read(&key_path).unwrap();
    assert_eq!(new_key_bytes.len(), 32);
    assert_ne!(new_key_bytes, target_before);
    assert_eq!(std::fs::read(&target_key).unwrap(), target_before);
}
