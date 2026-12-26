#![cfg(all(feature = "bundled-sqlcipher-vendored-openssl", feature = "sqlite-vec"))]
//! Gate 1 (TDD Red) Step 5 Suite: Chained audit verification & checkpoints, DR_RESTORE
//! (+16 epoch window), REENCRYPT_ALL decryptable blind-index re-indexing, admin_ops
//! (init-vault, revoke-device, import-crl, kill-switch, restore-dr), and nightly stress tests.

mod common;

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;

use common::{
    TestTempDir, derive_tenant_material, det_embedding, det_key, det_nonce, fake_clock, scoped_ctx,
    seed_tenant_and_owner, test_seed_a, test_seed_b, ts_at, ts_plus,
};
use ed25519_dalek::{Signer, SigningKey};
use nuka_adapters_sqlcipher::admin_ops::{
    import_crl_bundle, init_vault_tenant, kill_switch_freeze, load_revocation_cache,
    lookup_device_for_dr_ack, restore_dr_vault, revoke_device_bip39,
};
use nuka_adapters_sqlcipher::audit::{
    append_typed_audit_event, insert_dr_restore_seal, list_audit_epoch_seals,
    sign_latest_audit_checkpoint, verify_audit_chain, verify_audit_checkpoint,
};
use nuka_adapters_sqlcipher::error::StorageError;
use nuka_adapters_sqlcipher::nukt_store::NuktFileStore;
use nuka_adapters_sqlcipher::pool::{
    DEFAULT_HIGH_PRIORITY_CAPACITY, DEFAULT_LOW_PRIORITY_CAPACITY, DualStorageConfig,
    DualStoragePool, MAX_LOW_PRIORITY_CHUNKS_PER_TX,
};
use nuka_adapters_sqlcipher::reencrypt::{
    DiskSpaceProvider, ReencryptFaultInjection, ReencryptPhase, ReencryptRequest, run_reencrypt_all,
};
use nuka_adapters_sqlcipher::rekey::RekeyFaultInjection;
use nuka_adapters_sqlcipher::repositories::insert_audit_epoch_seal;
use nuka_adapters_sqlcipher::vault_header::{
    open_vault_header_file, read_vault_header_file, seal_vault_header_file,
    write_vault_header_atomic,
};
use nuka_adapters_sqlcipher::vector_fts::{RagChunkInput, insert_vault_rag_chunk};
use nuka_domain::{DeviceId, SessionId, TenantId, UserId};
use nuka_infra_common::crypto::aead::{AadColumnContext, VaultHeaderEpochs, encrypt_column_aead};
use nuka_infra_common::crypto::kdf::{
    derive_audit_hmac_key, derive_blind_index_key, derive_server_ed25519_audit_seed,
    derive_sqlcipher_dek, derive_sqlcipher_vault_kek, hmac_sha256,
};
use nuka_infra_common::crypto::signing::P256Keypair;
use nuka_infra_common::crypto::stream::{
    NUKB_DEFAULT_CHUNK_SIZE, NukbHeader, stream_decrypt, stream_encrypt,
};
use nuka_infra_common::crypto::x509_crl::{CrlBundle, crl_bundle_signing_bytes};
use nuka_ports::Clock;
use rusqlite::{Connection, params};
use sha2::{Digest, Sha256};

const ZERO_MAC_64: &str = "0000000000000000000000000000000000000000000000000000000000000000";

struct FakeDiskSpace(u64);

impl DiskSpaceProvider for FakeDiskSpace {
    fn free_bytes(&self, _path: &Path) -> Result<u64, StorageError> {
        Ok(self.0)
    }
}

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

#[test]
fn audit_chain_append_verify_checkpoint_and_retention_purge_continuity() {
    let dir = TestTempDir::new("step5_audit_chain");
    let clock = fake_clock();
    let seed = test_seed_a();
    let wrong_seed = test_seed_b();
    let tenant = "tnt_audit";
    let mat = derive_tenant_material(&seed, tenant, 1, 1, 1);

    let pool = DualStoragePool::open_or_init(pool_config(&dir, tenant), &seed, clock.clone())
        .expect("open dual pool");
    init_vault_tenant(
        &pool,
        &seed,
        tenant,
        "usr_owner",
        "owner@test.invalid",
        "Owner One",
        "Audit Tenant",
        clock.as_ref(),
    )
    .expect("init vault tenant");

    let _ = clock.advance_millis(1000);
    let id1 = append_typed_audit_event(
        &pool,
        tenant,
        "AUTH_PAIR_COMPLETED",
        Some("L1"),
        r#"{"device_class":"android"}"#,
        &seed,
        clock.as_ref(),
    )
    .expect("append event 1");
    let _ = clock.advance_millis(1000);
    let id2 = append_typed_audit_event(
        &pool,
        tenant,
        "L3_ACTION_APPROVED",
        Some("L3"),
        r#"{"tool":"calendar.create"}"#,
        &seed,
        clock.as_ref(),
    )
    .expect("append event 2");
    assert!(id2 > id1);

    // Append a RETENTION_PURGE seal referencing id1's entry_mac and simulate purge of id1.
    let (id1_mac, _): (String, i64) = pool
        .read_vault_interactive(|conn| {
            let mac: String = conn.query_row(
                "SELECT entry_mac FROM security_audit_logs WHERE tenant_id = ?1 AND id = ?2;",
                params![tenant, id1],
                |r| r.get(0),
            )?;
            Ok((mac, id1))
        })
        .expect("read id1 mac");

    let purge_ts = ts_plus(&clock, 400 * 86_400_000);
    let purge_ts_c = purge_ts.clone();
    let id1_mac_c = id1_mac.clone();
    let audit_seed_c = mat.audit_ed25519_seed;
    let purge_epoch = pool
        .write_high_priority_sync(move |conn| {
            insert_audit_epoch_seal(
                conn,
                tenant,
                "RETENTION_PURGE",
                id1,
                &id1_mac_c,
                1,
                &purge_ts_c,
                &audit_seed_c,
            )
        })
        .expect("insert RETENTION_PURGE seal");
    assert_eq!(purge_epoch, 2);

    // Append an event under epoch 2 and a DR_RESTORE seal under epoch 3.
    let _ = clock.advance_millis(1000);
    let id3 = append_typed_audit_event(
        &pool,
        tenant,
        "DEVICE_CHECK",
        None,
        r#"{"status":"ok"}"#,
        &seed,
        clock.as_ref(),
    )
    .expect("append event 3");
    assert!(id3 > id2);

    let dr_ts = ts_plus(&clock, 401 * 86_400_000);
    let dr_ts_c = dr_ts.clone();
    let audit_seed_c2 = mat.audit_ed25519_seed;
    let dr_seal = pool
        .write_high_priority_sync(move |conn| {
            insert_dr_restore_seal(conn, tenant, 2, 2, 1, &dr_ts_c, &audit_seed_c2)
        })
        .expect("insert DR_RESTORE seal");
    assert_eq!(dr_seal.epoch_id, 3);
    assert_eq!(dr_seal.seal_reason, "DR_RESTORE");

    // Verify full chain + checkpoint signature.
    let (report, ckpt, seals_page) = pool
        .read_vault_interactive(|conn| {
            let rep = verify_audit_chain(conn, tenant, &seed)?;
            let ck = sign_latest_audit_checkpoint(conn, tenant, &seed)?;
            let seals = list_audit_epoch_seals(conn, tenant, Some(1), 2)?;
            Ok((rep, ck, seals))
        })
        .expect("verify chain and checkpoint");

    assert_eq!(report.tenant_id, tenant);
    assert_eq!(report.seals_verified, 3);
    assert!(report.entries_verified >= 4); // initial audit + 3 appended events
    assert_eq!(report.latest_epoch_id, 3);
    assert_eq!(report.latest_audit_id, id3);
    assert_eq!(report.latest_audit_key_epoch, 1);
    assert_eq!(ckpt.max_id, id3);
    assert_eq!(ckpt.epoch_id, 3);
    assert_eq!(ckpt.entry_mac, report.latest_entry_mac);
    assert_eq!(seals_page.len(), 2);
    assert_eq!(seals_page[0].epoch_id, 2);
    assert_eq!(seals_page[1].epoch_id, 3);

    let audit_pubkey = SigningKey::from_bytes(&mat.audit_ed25519_seed)
        .verifying_key()
        .to_bytes();
    verify_audit_checkpoint(&ckpt, &audit_pubkey).expect("checkpoint verifies with audit pubkey");

    // Negative: wrong audit pubkey rejects checkpoint.
    let wrong_audit_seed = derive_server_ed25519_audit_seed(&wrong_seed, tenant, 1).unwrap();
    let wrong_audit_pubkey = SigningKey::from_bytes(&wrong_audit_seed)
        .verifying_key()
        .to_bytes();
    assert!(verify_audit_checkpoint(&ckpt, &wrong_audit_pubkey).is_err());

    // Negative: wrong seed fails verify_audit_chain closed.
    let wrong_res =
        pool.read_vault_interactive(|conn| verify_audit_chain(conn, tenant, &wrong_seed));
    assert!(wrong_res.is_err());

    // Negative: tampered entry_mac fails verify_audit_chain closed (temporarily drop immutability trigger).
    drop(pool);
    let raw = Connection::open(dir.join("nuka_vault.db")).expect("raw reopen vault");
    nuka_adapters_sqlcipher::pragmas::apply_after_connect_pragmas(
        &raw,
        &mat.sqlcipher_dek,
        nuka_adapters_sqlcipher::pragmas::ConnectionRole::VaultWriter,
        false,
    )
    .expect("pragmas");
    raw.execute_batch("DROP TRIGGER trg_security_audit_logs_no_update;")
        .unwrap();
    raw.execute(
        "UPDATE security_audit_logs SET entry_mac = ?1 WHERE tenant_id = ?2 AND id = ?3;",
        params![ZERO_MAC_64, tenant, id3],
    )
    .unwrap();
    assert!(
        verify_audit_chain(&raw, tenant, &seed).is_err(),
        "tampered entry_mac must fail verify_audit_chain"
    );

    // Negative: tampered server_sig_ed25519 on audit_epoch_seals fails verify_audit_chain closed.
    raw.execute_batch("DROP TRIGGER trg_audit_epoch_seals_no_update;")
        .unwrap();
    raw.execute(
        "UPDATE audit_epoch_seals SET server_sig_ed25519 = X'DEADBEEF'
         WHERE tenant_id = ?1 AND epoch_id = 3;",
        params![tenant],
    )
    .unwrap();
    assert!(
        verify_audit_chain(&raw, tenant, &seed).is_err(),
        "tampered seal signature must fail verify_audit_chain"
    );

    // Negative: tampered prev_seal_hash fails verify_audit_chain closed.
    raw.execute(
        "UPDATE audit_epoch_seals SET prev_seal_hash = 'tampered_hash'
         WHERE tenant_id = ?1 AND epoch_id = 2;",
        params![tenant],
    )
    .unwrap();
    assert!(
        verify_audit_chain(&raw, tenant, &seed).is_err(),
        "tampered prev_seal_hash must fail verify_audit_chain"
    );
}

#[test]
fn dr_restore_seal_enforces_plus_16_window_and_monotonic_epoch() {
    let dir = TestTempDir::new("step5_dr_window");
    let clock = fake_clock();
    let seed = test_seed_a();
    let tenant = "tnt_dr_win";
    let mat = derive_tenant_material(&seed, tenant, 1, 1, 1);

    let conn = common::open_fresh_vault_file(&dir.join("nuka_vault.db"), &mat.sqlcipher_dek)
        .expect("open vault");
    let now = ts_at(clock.as_ref());
    seed_tenant_and_owner(
        &conn,
        tenant,
        "usr_o",
        "hmac_o",
        &now,
        &mat.app_aead_kek,
        &mat.sqlcipher_dek,
        1,
    );
    let genesis_ep = insert_audit_epoch_seal(
        &conn,
        tenant,
        "GENESIS",
        0,
        ZERO_MAC_64,
        1,
        &now,
        &mat.audit_ed25519_seed,
    )
    .expect("genesis seal");
    assert_eq!(genesis_ep, 1);

    // Exactly restored_epoch_id + 17 must fail closed.
    let too_far = insert_dr_restore_seal(
        &conn,
        tenant,
        1,
        18,
        1,
        &ts_plus(&clock, 1000),
        &mat.audit_ed25519_seed,
    );
    assert!(
        too_far.is_err(),
        "client_prev_known_epoch = restored_epoch_id + 17 must fail closed"
    );

    // Exactly restored_epoch_id + 16 must succeed with new_epoch_id = max(1, 17) + 1 = 18.
    let ok_seal = insert_dr_restore_seal(
        &conn,
        tenant,
        1,
        17,
        1,
        &ts_plus(&clock, 2000),
        &mat.audit_ed25519_seed,
    )
    .expect("client_prev_known_epoch = restored_epoch_id + 16 must succeed");
    assert_eq!(ok_seal.epoch_id, 18);
    assert_eq!(ok_seal.seal_reason, "DR_RESTORE");
    assert_eq!(ok_seal.last_purged_audit_id, 0);
    assert_eq!(ok_seal.last_purged_entry_mac, ZERO_MAC_64);

    // Also verify case where client_prev_known_epoch < restored_epoch_id -> max + 1 = 19.
    let ok_seal2 = insert_dr_restore_seal(
        &conn,
        tenant,
        18,
        5,
        1,
        &ts_plus(&clock, 3000),
        &mat.audit_ed25519_seed,
    )
    .expect("lower client_prev_known_epoch must advance from restored_epoch_id");
    assert_eq!(ok_seal2.epoch_id, 19);

    let rep = verify_audit_chain(&conn, tenant, &seed).expect("verify DR seal chain");
    assert_eq!(rep.seals_verified, 3);
    assert_eq!(rep.latest_epoch_id, 19);
}

#[test]
fn reencrypt_all_reindexes_decryptable_blind_indexes_and_preserves_lookup_only() {
    let dir = TestTempDir::new("step5_reencrypt_blind");
    let vault_path = dir.join("nuka_vault.db");
    let hdr_path = dir.join("vault_header.json");
    let ephem_path = dir.join("nuka_ephemeral.db");
    let blobs_dir = dir.join("blobs");
    let nukt_ledger_path = dir.join("tombstones_ledger.enc");
    let nukt_manifest_path = dir.join("tombstones_manifest.json");
    let checkpoint_path = dir.join("reencrypt_checkpoint.json");
    std::fs::create_dir_all(&blobs_dir).unwrap();

    let clock = fake_clock();
    let now = ts_at(clock.as_ref());
    let later = ts_plus(&clock, 3_600_000);
    let tenant = "tnt_bidx";
    let old_seed = test_seed_a();
    let new_seed = test_seed_b();
    let old_mat = derive_tenant_material(&old_seed, tenant, 1, 1, 1);

    let old_aead_dek = [0x61u8; 32];
    let conn = common::open_fresh_vault_file(&vault_path, &old_mat.sqlcipher_dek).unwrap();
    seed_tenant_and_owner(
        &conn,
        tenant,
        "usr_1",
        "hmac_user_v1",
        &now,
        &old_mat.app_aead_kek,
        &old_aead_dek,
        1,
    );
    conn.execute(
        "INSERT INTO tenant_keys(tenant_id, key_version, key_purpose, wrapped_dek_enc, kdf_params_json, created_at)
         VALUES (?1, 1, 'BLIND_INDEX_ACTIVE', X'010203', '{\"alg\":\"hkdf-sha256\"}', ?2)",
        params![tenant, now],
    )
    .unwrap();

    // Seed irreversible documents.subject_hmac.
    let doc_fname_enc = encrypt_column_aead(
        &old_aead_dek,
        &det_nonce(10),
        &AadColumnContext {
            tenant_id: tenant.to_owned(),
            table: "documents".to_owned(),
            row_id: "doc_bidx".to_owned(),
            column: "filename_enc".to_owned(),
            key_version: 1,
        },
        b"acta.pdf",
    )
    .unwrap();
    let old_doc_hmac =
        hex::encode(hmac_sha256(&old_mat.blind_key, b"subject@test.invalid").unwrap());
    conn.execute(
        "INSERT INTO documents(id, tenant_id, owner_user_id, namespace, data_classification, is_tainted, source_module, subject_hmac, blind_key_version, filename_enc, sha256_hash, created_at)
         VALUES ('doc_bidx', ?1, 'usr_1', 'personal', 'PERSONAL', 0, 'test', ?2, 1, ?3, 'sha_b', ?4)",
        params![tenant, old_doc_hmac, doc_fname_enc, now],
    )
    .unwrap();

    // Seed decryptable action_message_queue.sender_or_target_enc / sender_or_target_hmac.
    let sender_plain = "alice@test.invalid";
    let old_sender_hmac =
        hex::encode(hmac_sha256(&old_mat.blind_key, sender_plain.as_bytes()).unwrap());
    let sender_enc = encrypt_column_aead(
        &old_aead_dek,
        &det_nonce(11),
        &AadColumnContext {
            tenant_id: tenant.to_owned(),
            table: "action_message_queue".to_owned(),
            row_id: "act_vlt_bidx".to_owned(),
            column: "sender_or_target_enc".to_owned(),
            key_version: 1,
        },
        sender_plain.as_bytes(),
    )
    .unwrap();
    let args_enc = encrypt_column_aead(
        &old_aead_dek,
        &det_nonce(12),
        &AadColumnContext {
            tenant_id: tenant.to_owned(),
            table: "action_message_queue".to_owned(),
            row_id: "act_vlt_bidx".to_owned(),
            column: "canonical_args_enc".to_owned(),
            key_version: 1,
        },
        b"{}",
    )
    .unwrap();
    let payload_enc = encrypt_column_aead(
        &old_aead_dek,
        &det_nonce(13),
        &AadColumnContext {
            tenant_id: tenant.to_owned(),
            table: "action_message_queue".to_owned(),
            row_id: "act_vlt_bidx".to_owned(),
            column: "payload_input_enc".to_owned(),
            key_version: 1,
        },
        b"body",
    )
    .unwrap();
    conn.execute(
        "INSERT INTO action_message_queue(
            id, wake_id, tenant_id, owner_user_id, data_classification, is_tainted,
            source_module, risk_level, sender_or_target_hmac, blind_key_version,
            sender_or_target_enc, target_ascii_punycode, detected_language, tool_name,
            original_canonical_args_sha256, canonical_args_enc, editable_fields_json,
            payload_input_enc, challenge_nonce, status, key_version, created_at, expires_at
         ) VALUES (
            'act_vlt_bidx', 'wk_bidx', ?1, 'usr_1', 'PERSONAL', 0,
            'pack-personal', 'L3', ?2, 1,
            ?3, 'alice@test.invalid', 'es', 'mail.send',
            'abc', ?4, '{}',
            ?5, X'01020304', 'PENDING_REVIEW', 1, ?6, ?7
         )",
        params![
            tenant,
            old_sender_hmac,
            sender_enc,
            args_enc,
            payload_enc,
            now,
            later
        ],
    )
    .unwrap();

    // Seed decryptable user_context_rules.target_label_enc / target_hmac.
    let target_plain = "vip-client@test.invalid";
    let old_target_hmac =
        hex::encode(hmac_sha256(&old_mat.blind_key, target_plain.as_bytes()).unwrap());
    let target_enc = encrypt_column_aead(
        &old_aead_dek,
        &det_nonce(14),
        &AadColumnContext {
            tenant_id: tenant.to_owned(),
            table: "user_context_rules".to_owned(),
            row_id: "rule_bidx".to_owned(),
            column: "target_label_enc".to_owned(),
            key_version: 1,
        },
        target_plain.as_bytes(),
    )
    .unwrap();
    let instr_enc = encrypt_column_aead(
        &old_aead_dek,
        &det_nonce(15),
        &AadColumnContext {
            tenant_id: tenant.to_owned(),
            table: "user_context_rules".to_owned(),
            row_id: "rule_bidx".to_owned(),
            column: "custom_instructions_enc".to_owned(),
            key_version: 1,
        },
        b"be concise",
    )
    .unwrap();
    conn.execute(
        "INSERT INTO user_context_rules(
            id, tenant_id, owner_user_id, capability_scope, target_hmac, blind_key_version,
            target_label_enc, custom_instructions_enc, key_version, updated_at
         ) VALUES ('rule_bidx', ?1, 'usr_1', 'mail', ?2, 1, ?3, ?4, 1, ?5)",
        params![tenant, old_target_hmac, target_enc, instr_enc, now],
    )
    .unwrap();
    drop(conn);

    let ephem = common::open_fresh_ephemeral_file(&ephem_path, &det_key(0xAA)).unwrap();
    drop(ephem);

    let hdr = seal_vault_header_file(
        &old_mat.vault_kek,
        &det_nonce(2),
        tenant,
        VaultHeaderEpochs {
            sqlcipher_key_epoch: 1,
            auth_epoch: 1,
            audit_key_epoch: 1,
            blind_key_version: 1,
        },
        &old_mat.sqlcipher_dek,
        now.clone(),
    )
    .unwrap();
    write_vault_header_atomic(&hdr_path, &hdr).unwrap();

    let disk = FakeDiskSpace(2 * 1024 * 1024 * 1024);
    let report = run_reencrypt_all(&ReencryptRequest {
        vault_path: &vault_path,
        header_path: &hdr_path,
        ephemeral_path: &ephem_path,
        blobs_dir: &blobs_dir,
        nukt_ledger_path: &nukt_ledger_path,
        nukt_manifest_path: &nukt_manifest_path,
        checkpoint_path: &checkpoint_path,
        tenant_id: tenant,
        old_seed_512: &old_seed,
        new_seed_512: &new_seed,
        min_nukt_record_count: 0,
        clock: clock.as_ref(),
        disk_space: &disk,
        fault: ReencryptFaultInjection::None,
    })
    .expect("REENCRYPT_ALL succeeds");

    assert!(
        report.blind_indexes_reindexed >= 2,
        "expected >= 2 decryptable blind indexes reindexed, got {}",
        report.blind_indexes_reindexed
    );

    // Open rotated vault and verify re-indexed HMACs + BLIND_INDEX_LOOKUP_ONLY 3-year expiry.
    let new_vault_kek = derive_sqlcipher_vault_kek(&new_seed, tenant).unwrap();
    let new_hdr = read_vault_header_file(&hdr_path).unwrap();
    assert_eq!(new_hdr.blind_key_version, 2);
    let new_sql_dek = open_vault_header_file(&new_vault_kek, &new_hdr, None).unwrap();
    let new_blind_key = derive_blind_index_key(&new_seed, tenant, 2).unwrap();

    let conn2 = Connection::open(&vault_path).unwrap();
    nuka_adapters_sqlcipher::pragmas::apply_after_connect_pragmas(
        &conn2,
        &new_sql_dek,
        nuka_adapters_sqlcipher::pragmas::ConnectionRole::VaultWriter,
        false,
    )
    .unwrap();

    let (act_hmac, act_bver): (String, i64) = conn2
        .query_row(
            "SELECT sender_or_target_hmac, blind_key_version FROM action_message_queue WHERE id = 'act_vlt_bidx';",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(act_bver, 2);
    assert_eq!(
        act_hmac,
        hex::encode(hmac_sha256(&new_blind_key, sender_plain.as_bytes()).unwrap())
    );

    let (rule_hmac, rule_bver): (String, i64) = conn2
        .query_row(
            "SELECT target_hmac, blind_key_version FROM user_context_rules WHERE id = 'rule_bidx';",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(rule_bver, 2);
    assert_eq!(
        rule_hmac,
        hex::encode(hmac_sha256(&new_blind_key, target_plain.as_bytes()).unwrap())
    );

    // Irreversible documents.subject_hmac stays bound to v1 lookup-only key.
    let (doc_hmac, doc_bver): (String, i64) = conn2
        .query_row(
            "SELECT subject_hmac, blind_key_version FROM documents WHERE id = 'doc_bidx';",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(doc_bver, 1);
    assert_eq!(doc_hmac, old_doc_hmac);

    let lookup_expires: String = conn2
        .query_row(
            "SELECT expires_at FROM tenant_keys
             WHERE tenant_id = ?1 AND key_version = 1 AND key_purpose = 'BLIND_INDEX_LOOKUP_ONLY';",
            params![tenant],
            |r| r.get(0),
        )
        .unwrap();
    let expected_3yr = ts_plus(&clock, 3 * 365 * 86_400_000);
    assert_eq!(lookup_expires, expected_3yr);
}

#[test]
fn admin_ops_init_revoke_crl_kill_switch_and_restore_dr_end_to_end() {
    let dir = TestTempDir::new("step5_admin_ops");
    let clock = fake_clock();
    let now = ts_at(clock.as_ref());
    let later = ts_plus(&clock, 3_600_000);
    let seed = test_seed_a();
    let tenant = "tnt_admin";
    let mat = derive_tenant_material(&seed, tenant, 1, 1, 1);
    let cfg = pool_config(&dir, tenant);

    let pool = DualStoragePool::open_or_init(cfg.clone(), &seed, clock.clone()).unwrap();
    let init_rep = init_vault_tenant(
        &pool,
        &seed,
        tenant,
        "usr_owner",
        "owner@test.invalid",
        "Owner",
        "Admin Tenant",
        clock.as_ref(),
    )
    .expect("init_vault_tenant");
    assert_eq!(init_rep.tenant_id, tenant);
    assert_eq!(init_rep.owner_user_id, "usr_owner");
    assert_eq!(init_rep.genesis_epoch_id, 1);
    assert!(init_rep.initial_audit_id >= 1);

    // Seed 3 devices: hw_ok (STRONGBOX), hw_rev (TEE), sw_dev (SOFTWARE_AUDIT) + 2 sessions.
    let kp_ok = P256Keypair::from_seed([0x11u8; 32]).unwrap();
    let kp_rev = P256Keypair::from_seed([0x22u8; 32]).unwrap();
    let kp_sw = P256Keypair::from_seed([0x33u8; 32]).unwrap();
    let revoked_serial_hex = hex::encode(Sha256::digest(kp_rev.pubkey_spki_der()));

    let name_enc = b"device-enc".to_vec();
    let pk_ok = kp_ok.pubkey_spki_der();
    let pk_rev = kp_rev.pubkey_spki_der();
    let pk_sw = kp_sw.pubkey_spki_der();
    let now_c = now.clone();
    let later_c = later.clone();
    pool.write_high_priority_sync(move |conn| {
        conn.execute(
            "INSERT INTO devices(id, tenant_id, user_id, device_name_enc, platform, pairing_state, signing_alg, device_pubkey_spki, hardware_attestation_tier, crl_verification_status, host_spki_confirmed, created_at)
             VALUES
             ('dev_ok', ?1, 'usr_owner', ?2, 'android', 'ACTIVE', 'ES256_DER_LOW_S', ?3, 'STRONGBOX', 'UNVERIFIED_OFFLINE', 1, ?6),
             ('dev_rev', ?1, 'usr_owner', ?2, 'android', 'ACTIVE', 'ES256_DER_LOW_S', ?4, 'TEE', 'UNVERIFIED_OFFLINE', 1, ?6),
             ('dev_sw', ?1, 'usr_owner', ?2, 'linux', 'ACTIVE', 'ES256_DER_LOW_S', ?5, 'SOFTWARE_AUDIT', 'UNVERIFIED_OFFLINE', 1, ?6);",
            params![tenant, name_enc, pk_ok, pk_rev, pk_sw, now_c],
        )?;
        conn.execute(
            "INSERT INTO sessions(id, tenant_id, device_id, auth_epoch, token_family_id, refresh_token_hash, expires_at, created_at)
             VALUES
             ('ses_1', ?1, 'dev_ok', 1, 'fam_1', X'01', ?2, ?3),
             ('ses_2', ?1, 'dev_ok', 1, 'fam_1', X'02', ?2, ?3);",
            params![tenant, later_c, now_c],
        )?;
        Ok(())
    })
    .unwrap();

    // 1. import_crl_bundle: dev_ok -> VERIFIED_OFFLINE_CRL, dev_rev -> REVOKED, dev_sw stays UNVERIFIED_OFFLINE.
    let crl_sk = SigningKey::from_bytes(&[0x7Au8; 32]);
    let crl_pk = crl_sk.verifying_key().to_bytes();
    let mut bundle = CrlBundle {
        revoked_serials_hex: vec![revoked_serial_hex],
        issued_at_unix_secs: clock.now_unix_millis().div_euclid(1000),
        max_age_days: 30,
        signature: [0u8; 64],
    };
    bundle.signature = crl_sk.sign(&crl_bundle_signing_bytes(&bundle)).to_bytes();

    let crl_rep = import_crl_bundle(&pool, &seed, tenant, &bundle, &crl_pk, clock.as_ref())
        .expect("import_crl_bundle");
    assert_eq!(crl_rep.devices_checked, 3);
    assert_eq!(crl_rep.devices_verified, 1);
    assert_eq!(crl_rep.devices_revoked, 1);
    assert_eq!(crl_rep.devices_unverified, 1);
    assert!(crl_rep.audit_id > init_rep.initial_audit_id);

    let (st_ok, st_rev, st_sw): (String, String, String) = pool
        .read_vault_interactive(|conn| {
            Ok((
                conn.query_row(
                    "SELECT crl_verification_status FROM devices WHERE id = 'dev_ok';",
                    [],
                    |r| r.get(0),
                )?,
                conn.query_row(
                    "SELECT crl_verification_status FROM devices WHERE id = 'dev_rev';",
                    [],
                    |r| r.get(0),
                )?,
                conn.query_row(
                    "SELECT crl_verification_status FROM devices WHERE id = 'dev_sw';",
                    [],
                    |r| r.get(0),
                )?,
            ))
        })
        .unwrap();
    assert_eq!(st_ok, "VERIFIED_OFFLINE_CRL");
    assert_eq!(st_rev, "REVOKED");
    assert_eq!(st_sw, "UNVERIFIED_OFFLINE");

    // 2. revoke_device_bip39: bumps auth_epoch, revokes sessions, populates load_revocation_cache.
    let rev_rep = revoke_device_bip39(&pool, &seed, tenant, "dev_ok", clock.as_ref())
        .expect("revoke_device_bip39");
    assert_eq!(rev_rep.device_id, "dev_ok");
    assert_eq!(rev_rep.sessions_revoked, 2);
    assert_eq!(rev_rep.new_auth_epoch, 2);

    let rev_cache = load_revocation_cache(&pool, tenant).expect("load_revocation_cache");
    let t_id = TenantId::new(tenant).unwrap();
    let u_id = UserId::new("usr_owner").unwrap();
    let d_ok = DeviceId::new("dev_ok").unwrap();
    let d_sw = DeviceId::new("dev_sw").unwrap();
    let s1 = SessionId::new("ses_1").unwrap();
    let s_new = SessionId::new("ses_new").unwrap();
    assert!(rev_cache.check_access(&t_id, &u_id, &d_ok, &s1, 2).is_err());
    assert!(
        rev_cache
            .check_access(&t_id, &u_id, &d_sw, &s_new, 1)
            .is_err()
    );
    assert!(
        rev_cache
            .check_access(&t_id, &u_id, &d_sw, &s_new, 2)
            .is_ok()
    );

    // 3. Seed all 5 action/async tables for kill_switch_freeze.
    let now_ks = now.clone();
    let later_ks = later.clone();
    pool.write_high_priority_sync(move |conn| {
        let now = now_ks;
        let later = later_ks;
        conn.execute(
            "INSERT INTO action_message_queue(
                id, wake_id, tenant_id, owner_user_id, data_classification, is_tainted,
                source_module, risk_level, sender_or_target_hmac, sender_or_target_enc,
                target_ascii_punycode, detected_language, tool_name, original_canonical_args_sha256,
                effective_canonical_args_sha256, canonical_args_enc, editable_fields_json,
                payload_input_enc, ai_inquiry_enc, challenge_nonce, status, decision,
                approved_by_device_id_snapshot, signed_resolution_jcs_enc, approval_signature_es256,
                client_timestamp, execution_lease_id, execution_started_at, created_at, expires_at
             ) VALUES
             ('act_vlt_pr', 'wk_v1', ?1, 'usr_owner', 'PERSONAL', 0, 'm', 'L3', 'h', X'01', 'a@b', 'es', 'mail.send', 's1', NULL, X'01', '{}', X'01', NULL, X'11', 'PENDING_REVIEW', NULL, NULL, NULL, NULL, NULL, NULL, NULL, ?2, ?3),
             ('act_vlt_wd', 'wk_v2', ?1, 'usr_owner', 'PERSONAL', 0, 'm', 'L3', 'h', X'01', 'a@b', 'es', 'mail.send', 's2', NULL, X'01', '{}', X'01', X'02', X'12', 'WAITING_DATA', NULL, NULL, NULL, NULL, NULL, NULL, NULL, ?2, ?3),
             ('act_vlt_ex', 'wk_v3', ?1, 'usr_owner', 'PERSONAL', 0, 'm', 'L3', 'h', X'01', 'a@b', 'es', 'mail.send', 's3', 's3', X'01', '{}', X'01', NULL, X'13', 'EXECUTING_L3', 'APPROVE', 'dev_ok', X'02', X'03', ?2, 'lease_1', ?2, ?2, ?3);",
            params![tenant, now, later],
        )?;
        conn.execute(
            "INSERT INTO async_jobs_and_outbox(id, tenant_id, owner_user_id, job_category, payload_enc, status, created_at, expires_at)
             VALUES
             ('job_q', ?1, 'usr_owner', 'OFFLINE_OUTBOX', X'01', 'QUEUED', ?2, ?3),
             ('job_r', ?1, 'usr_owner', 'PROACTIVE_CRON', X'01', 'RUNNING', ?2, ?3),
             ('job_d', ?1, 'usr_owner', 'OFFLINE_OUTBOX', X'01', 'COMPLETED', ?2, ?3);",
            params![tenant, now, later],
        )?;
        conn.execute(
            "INSERT INTO vault_confidential_jobs(id, tenant_id, owner_user_id, job_category, payload_enc, status, created_at, expires_at)
             VALUES
             ('cjob_q', ?1, 'usr_owner', 'CONFIDENTIAL_DEFERRED', X'01', 'QUEUED', ?2, ?3),
             ('cjob_r', ?1, 'usr_owner', 'VISION_OCR_CONFIDENTIAL', X'01', 'RUNNING', ?2, ?3);",
            params![tenant, now, later],
        )?;
        Ok(())
    })
    .unwrap();

    pool.with_ephemeral(|conn| {
        conn.execute(
            "INSERT INTO ephem_action_message_queue(
                id, wake_id, tenant_id, owner_user_id, data_classification,
                source_module, risk_level, sender_or_target_hmac, sender_or_target_enc,
                target_ascii_punycode, detected_language, tool_name, original_canonical_args_sha256,
                effective_canonical_args_sha256, canonical_args_enc, editable_fields_json,
                payload_input_enc, ai_inquiry_enc, challenge_nonce, status, decision,
                approved_by_device_id_snapshot, signed_resolution_jcs_enc, approval_signature_es256,
                client_timestamp, execution_lease_id, execution_started_at, created_at, expires_at
             ) VALUES
             ('act_eph_pr', 'wk_e1', ?1, 'usr_owner', 'TERCEROS', 'm', 'L3', 'h', X'01', 'a@b', 'es', 'mail.send', 's1', NULL, X'01', '{}', X'01', NULL, X'21', 'PENDING_REVIEW', NULL, NULL, NULL, NULL, NULL, NULL, NULL, ?2, ?3),
             ('act_eph_wd', 'wk_e2', ?1, 'usr_owner', 'TERCEROS', 'm', 'L3', 'h', X'01', 'a@b', 'es', 'mail.send', 's2', NULL, X'01', '{}', X'01', X'02', X'22', 'WAITING_DATA', NULL, NULL, NULL, NULL, NULL, NULL, NULL, ?2, ?3),
             ('act_eph_ex', 'wk_e3', ?1, 'usr_owner', 'TERCEROS', 'm', 'L3', 'h', X'01', 'a@b', 'es', 'mail.send', 's3', 's3', X'01', '{}', X'01', NULL, X'23', 'EXECUTING_L3', 'APPROVE', 'dev_ok', X'02', X'03', ?2, 'lease_2', ?2, ?2, ?3);",
            params![tenant, now, later],
        )?;
        conn.execute(
            "INSERT INTO ephem_async_jobs(id, tenant_id, owner_user_id, job_category, payload_enc, status, created_at, expires_at)
             VALUES
             ('ejob_q', ?1, 'usr_owner', 'TAINTED_DEFERRED', X'01', 'QUEUED', ?2, ?3),
             ('ejob_r', ?1, 'usr_owner', 'VISION_OCR_TERCEROS', X'01', 'RUNNING', ?2, ?3);",
            params![tenant, now, later],
        )?;
        Ok(())
    })
    .unwrap();

    let ks_rep =
        kill_switch_freeze(&pool, &seed, tenant, clock.as_ref()).expect("kill_switch_freeze");
    assert_eq!(ks_rep.vault_actions_expired, 2);
    assert_eq!(ks_rep.vault_actions_unknown, 1);
    assert_eq!(ks_rep.vault_async_cancelled, 2);
    assert_eq!(ks_rep.vault_conf_cancelled, 2);
    assert_eq!(ks_rep.ephem_actions_expired, 2);
    assert_eq!(ks_rep.ephem_actions_unknown, 1);
    assert_eq!(ks_rep.ephem_async_cancelled, 2);

    // Seed an Art. 17 subject + document and write a NUKT tombstone before testing restore_dr_vault.
    let sub_hmac = hex::encode(hmac_sha256(&mat.blind_key, b"erase-me@test.invalid").unwrap());
    let sub_hmac_c = sub_hmac.clone();
    let now_er = now.clone();
    pool.write_high_priority_sync(move |conn| {
        let sub_hmac = sub_hmac_c;
        let now = now_er;
        conn.execute(
            "INSERT INTO documents(id, tenant_id, owner_user_id, namespace, data_classification, is_tainted, source_module, subject_hmac, blind_key_version, filename_enc, sha256_hash, created_at)
             VALUES ('doc_erase', ?1, 'usr_owner', 'personal', 'PERSONAL', 0, 'test', ?2, 1, X'0102', 'sha_e', ?3);",
            params![tenant, sub_hmac, now],
        )?;
        conn.execute(
            "INSERT INTO subject_links(tenant_id, subject_hmac, blind_key_version, entity_table, entity_id, deletion_mode, created_at)
             VALUES (?1, ?2, 1, 'documents', 'doc_erase', 'DELETE_ROW', ?3);",
            params![tenant, sub_hmac, now],
        )?;
        Ok(())
    })
    .unwrap();

    let nukt_ledger_path = dir.join("tombstones_ledger.enc");
    let nukt_manifest_path = dir.join("tombstones_manifest.json");
    let nukt = NuktFileStore::create_or_open(
        nukt_ledger_path.clone(),
        nukt_manifest_path.clone(),
        tenant,
        mat.app_aead_kek,
        mat.audit_ed25519_seed,
        1,
        0,
    )
    .unwrap();
    let rec = serde_json::json!({ "subject_hmac": sub_hmac });
    nukt.append_record(1, rec.to_string().as_bytes()).unwrap();
    drop(nukt);

    // Drop pool, delete vault_header.json + nuka_ephemeral.db, then run restore_dr_vault.
    drop(pool);
    std::fs::remove_file(&cfg.header_path).unwrap();
    let _ = std::fs::remove_file(&cfg.ephemeral_path);

    let dr_rep = restore_dr_vault(
        &cfg.vault_path,
        &cfg.header_path,
        &cfg.ephemeral_path,
        &nukt_ledger_path,
        &nukt_manifest_path,
        &seed,
        tenant,
        128,
        1,
        clock.as_ref(),
    )
    .expect("restore_dr_vault");
    assert_eq!(dr_rep.discovered_epoch, 1);
    assert_eq!(dr_rep.auth_epoch, 2);
    assert_eq!(dr_rep.audit_key_epoch, 1);
    assert_eq!(dr_rep.blind_key_version, 1);
    assert_eq!(dr_rep.tombstones_replayed, 1);
    assert!(dr_rep.rows_erased_by_replay >= 1);
    assert!(dr_rep.audit_entries_verified >= 4);
    assert!(dr_rep.ephemeral_recreated);
    assert!(cfg.header_path.exists());
    assert!(cfg.ephemeral_path.exists());

    // Confirm doc_erase is gone after tombstone replay.
    let reopened = DualStoragePool::open_or_init(cfg, &seed, clock).expect("reopen restored pool");
    let remaining_docs: i64 = reopened
        .read_vault_interactive(|conn| {
            Ok(conn.query_row(
                "SELECT COUNT(*) FROM documents WHERE id = 'doc_erase';",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(remaining_docs, 0);
}

#[test]
#[ignore = "nightly 10s concurrency stress (§2.2 #3)"]
fn nightly_concurrency_stress_10s_backup_checkpoint_and_rekey() {
    let dir = TestTempDir::new("nightly_stress_10s");
    let clock = fake_clock();
    let now = ts_at(clock.as_ref());
    let seed = test_seed_a();
    let tenant = "tnt_stress";
    let mat = derive_tenant_material(&seed, tenant, 1, 1, 1);
    let pool = Arc::new(
        DualStoragePool::open_or_init(pool_config(&dir, tenant), &seed, clock.clone()).unwrap(),
    );
    init_vault_tenant(
        &pool,
        &seed,
        tenant,
        "usr_s",
        "stress@test.invalid",
        "Stress",
        "Stress Tenant",
        clock.as_ref(),
    )
    .unwrap();
    let now_st = now.clone();
    pool.write_high_priority_sync(move |conn| {
        conn.execute(
            "INSERT INTO documents(id, tenant_id, owner_user_id, namespace, data_classification, is_tainted, source_module, filename_enc, sha256_hash, created_at)
             VALUES ('doc_stress', ?1, 'usr_s', 'personal', 'PERSONAL', 0, 'stress', X'01', 'sha_s', ?2);",
            params![tenant, now_st],
        )?;
        Ok(())
    })
    .unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let errors = Arc::new(AtomicUsize::new(0));
    let ops = Arc::new(AtomicUsize::new(0));
    let ctx = scoped_ctx(tenant, "usr_s");
    let ctx_writer = ctx.clone();

    let mut handles = Vec::new();
    // High-priority audit writer thread.
    {
        let pool = Arc::clone(&pool);
        let stop = Arc::clone(&stop);
        let errors = Arc::clone(&errors);
        let ops = Arc::clone(&ops);
        let clock = Arc::clone(&clock);
        handles.push(thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                if append_typed_audit_event(
                    &pool,
                    tenant,
                    "STRESS_EVENT",
                    None,
                    r#"{"ok":true}"#,
                    &seed,
                    clock.as_ref(),
                )
                .is_err()
                {
                    errors.fetch_add(1, Ordering::Relaxed);
                } else {
                    ops.fetch_add(1, Ordering::Relaxed);
                }
            }
        }));
    }
    // Interactive reader thread.
    {
        let pool = Arc::clone(&pool);
        let stop = Arc::clone(&stop);
        let errors = Arc::clone(&errors);
        handles.push(thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                if pool
                    .read_vault_interactive(|conn| {
                        let _: i64 =
                            conn.query_row("SELECT COUNT(*) FROM security_audit_logs;", [], |r| {
                                r.get(0)
                            })?;
                        Ok(())
                    })
                    .is_err()
                {
                    errors.fetch_add(1, Ordering::Relaxed);
                }
            }
        }));
    }
    // Low-priority RAG batch writer (<= 50 chunks/tx).
    {
        let pool = Arc::clone(&pool);
        let stop = Arc::clone(&stop);
        let errors = Arc::clone(&errors);
        let now_c = now.clone();
        let ctx_w = ctx_writer;
        handles.push(thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap();
            let mut seq = 0usize;
            while !stop.load(Ordering::Relaxed) {
                let batch_base = seq;
                seq += MAX_LOW_PRIORITY_CHUNKS_PER_TX;
                let now_b = now_c.clone();
                let ctx_b = ctx_w.clone();
                let res = rt.block_on(pool.write_low_priority(move |conn| {
                    let tx = conn.unchecked_transaction()?;
                    for i in 0..MAX_LOW_PRIORITY_CHUNKS_PER_TX {
                        let idx = batch_base + i;
                        let emb = det_embedding(idx, 12);
                        let input = RagChunkInput {
                            chunk_id: format!("chk_s_{idx}"),
                            document_id: "doc_stress".to_owned(),
                            namespace: "personal".to_owned(),
                            data_classification: "PERSONAL".to_owned(),
                            is_tainted: false,
                            key_version: 1,
                            chunk_index: idx as i64,
                            page_number: None,
                            section_path_enc: None,
                            char_start: None,
                            char_end: None,
                            content_enc: b"enc".to_vec(),
                            tokens: "stress token nuka".to_owned(),
                            embedding: emb,
                            subject_hmac: None,
                            blind_key_version: 1,
                            expires_at: None,
                            created_at: now_b.clone(),
                        };
                        insert_vault_rag_chunk(&tx, &ctx_b, &input)?;
                    }
                    tx.commit()?;
                    Ok(())
                }));
                if res.is_err() {
                    errors.fetch_add(1, Ordering::Relaxed);
                }
            }
        }));
    }
    // RAG reader thread.
    {
        let pool = Arc::clone(&pool);
        let stop = Arc::clone(&stop);
        let errors = Arc::clone(&errors);
        handles.push(thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                let emb = det_embedding(0, 12);
                if pool
                    .read_vault_rag(|conn| {
                        let _ = nuka_adapters_sqlcipher::vector_fts::search_vault_vec(
                            conn, &ctx, "personal", &emb, 5,
                        )?;
                        Ok(())
                    })
                    .is_err()
                {
                    errors.fetch_add(1, Ordering::Relaxed);
                }
            }
        }));
    }

    // Main loop runs for 10 wall-clock seconds, interleaving backup, checkpoint, and rekey.
    #[allow(clippy::disallowed_methods)]
    let start = std::time::Instant::now();
    let backup_db = dir.join("backup_stress.db");
    let backup_hdr = dir.join("backup_stress.hdr");
    let mut step = 0usize;
    loop {
        #[allow(clippy::disallowed_methods)]
        let elapsed = start.elapsed();
        if elapsed >= std::time::Duration::from_secs(10) {
            break;
        }
        match step % 3 {
            0 => {
                if pool.online_backup_vault(&backup_db, &backup_hdr).is_err() {
                    errors.fetch_add(1, Ordering::Relaxed);
                }
            }
            1 => {
                if pool.wal_checkpoint_vault_truncate().is_err() {
                    errors.fetch_add(1, Ordering::Relaxed);
                }
            }
            _ => {
                if pool
                    .rekey_vault(&mat.vault_kek, RekeyFaultInjection::None)
                    .is_err()
                {
                    errors.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        step += 1;
        thread::sleep(std::time::Duration::from_millis(250));
    }
    stop.store(true, Ordering::Relaxed);
    for h in handles {
        h.join().expect("worker thread joined without panic");
    }
    assert_eq!(
        errors.load(Ordering::Relaxed),
        0,
        "0 BUSY/NOTADB/errors expected"
    );
    assert!(ops.load(Ordering::Relaxed) > 0);
}

#[test]
#[ignore = "nightly heavy REENCRYPT_ALL (§2.2 #5)"]
fn nightly_heavy_reencrypt_all_multi_blob_and_resume() {
    let dir = TestTempDir::new("nightly_reencrypt_heavy");
    let vault_path = dir.join("nuka_vault.db");
    let hdr_path = dir.join("vault_header.json");
    let ephem_path = dir.join("nuka_ephemeral.db");
    let blobs_dir = dir.join("blobs");
    let nukt_ledger_path = dir.join("tombstones_ledger.enc");
    let nukt_manifest_path = dir.join("tombstones_manifest.json");
    let checkpoint_path = dir.join("reencrypt_checkpoint.json");
    std::fs::create_dir_all(&blobs_dir).unwrap();

    let clock = fake_clock();
    let now = ts_at(clock.as_ref());
    let tenant = "tnt_heavy";
    let old_seed = test_seed_a();
    let new_seed = test_seed_b();
    let old_mat = derive_tenant_material(&old_seed, tenant, 1, 1, 1);
    let old_aead_dek = [0x42u8; 32];

    let conn = common::open_fresh_vault_file(&vault_path, &old_mat.sqlcipher_dek).unwrap();
    seed_tenant_and_owner(
        &conn,
        tenant,
        "usr_h",
        "hmac_h",
        &now,
        &old_mat.app_aead_kek,
        &old_aead_dek,
        1,
    );
    for i in 0..50usize {
        let doc_id = format!("doc_h_{i}");
        let fname = format!("heavy_doc_{i}.bin");
        let enc = encrypt_column_aead(
            &old_aead_dek,
            &det_nonce((i as u8).wrapping_add(1)),
            &AadColumnContext {
                tenant_id: tenant.to_owned(),
                table: "documents".to_owned(),
                row_id: doc_id.clone(),
                column: "filename_enc".to_owned(),
                key_version: 1,
            },
            fname.as_bytes(),
        )
        .unwrap();
        conn.execute(
            "INSERT INTO documents(id, tenant_id, owner_user_id, namespace, data_classification, is_tainted, source_module, filename_enc, sha256_hash, created_at)
             VALUES (?1, ?2, 'usr_h', 'personal', 'PERSONAL', 0, 'heavy', ?3, ?4, ?5);",
            params![doc_id, tenant, enc, format!("sha_{i}"), now],
        )
        .unwrap();
    }
    insert_audit_epoch_seal(
        &conn,
        tenant,
        "GENESIS",
        0,
        ZERO_MAC_64,
        1,
        &now,
        &old_mat.audit_ed25519_seed,
    )
    .unwrap();
    drop(conn);

    let ephem = common::open_fresh_ephemeral_file(&ephem_path, &det_key(0xEE)).unwrap();
    drop(ephem);

    // Write 5 multi-chunk NUKB blobs.
    let mut expected_blobs = Vec::new();
    for b in 0..5u8 {
        let pt = vec![b.wrapping_add(7); (NUKB_DEFAULT_CHUNK_SIZE as usize) * 2 + 123];
        let hdr = NukbHeader {
            key_version: 1,
            blob_id: [b + 1; 16],
            nonce_prefix: [b + 2; 4],
            chunk_size: NUKB_DEFAULT_CHUNK_SIZE,
        };
        let enc = stream_encrypt(&old_aead_dek, tenant, &hdr, &pt).unwrap();
        let path = blobs_dir.join(format!("blob_{b}.nukb"));
        std::fs::write(&path, enc).unwrap();
        expected_blobs.push((path, pt));
    }

    let nukt = NuktFileStore::create_or_open(
        nukt_ledger_path.clone(),
        nukt_manifest_path.clone(),
        tenant,
        old_mat.app_aead_kek,
        old_mat.audit_ed25519_seed,
        1,
        0,
    )
    .unwrap();
    nukt.append_record(1, br#"{"subject_hmac":"heavy_sub_1"}"#)
        .unwrap();
    drop(nukt);

    let hdr = seal_vault_header_file(
        &old_mat.vault_kek,
        &det_nonce(3),
        tenant,
        VaultHeaderEpochs {
            sqlcipher_key_epoch: 1,
            auth_epoch: 1,
            audit_key_epoch: 1,
            blind_key_version: 1,
        },
        &old_mat.sqlcipher_dek,
        now,
    )
    .unwrap();
    write_vault_header_atomic(&hdr_path, &hdr).unwrap();

    let disk = FakeDiskSpace(4 * 1024 * 1024 * 1024);
    let crashed = run_reencrypt_all(&ReencryptRequest {
        vault_path: &vault_path,
        header_path: &hdr_path,
        ephemeral_path: &ephem_path,
        blobs_dir: &blobs_dir,
        nukt_ledger_path: &nukt_ledger_path,
        nukt_manifest_path: &nukt_manifest_path,
        checkpoint_path: &checkpoint_path,
        tenant_id: tenant,
        old_seed_512: &old_seed,
        new_seed_512: &new_seed,
        min_nukt_record_count: 1,
        clock: clock.as_ref(),
        disk_space: &disk,
        fault: ReencryptFaultInjection::StopAfterPhase(ReencryptPhase::ReencryptColumns),
    });
    assert!(crashed.is_err());

    let resumed = run_reencrypt_all(&ReencryptRequest {
        vault_path: &vault_path,
        header_path: &hdr_path,
        ephemeral_path: &ephem_path,
        blobs_dir: &blobs_dir,
        nukt_ledger_path: &nukt_ledger_path,
        nukt_manifest_path: &nukt_manifest_path,
        checkpoint_path: &checkpoint_path,
        tenant_id: tenant,
        old_seed_512: &old_seed,
        new_seed_512: &new_seed,
        min_nukt_record_count: 1,
        clock: clock.as_ref(),
        disk_space: &disk,
        fault: ReencryptFaultInjection::None,
    })
    .expect("resumed heavy REENCRYPT_ALL succeeds");
    assert_eq!(resumed.blobs_reencrypted, 5);
    assert!(resumed.nukt_reencrypted);

    // Old seed cannot open vault or decrypt any blob.
    let old_try = Connection::open(&vault_path).unwrap();
    assert!(
        nuka_adapters_sqlcipher::pragmas::apply_after_connect_pragmas(
            &old_try,
            &old_mat.sqlcipher_dek,
            nuka_adapters_sqlcipher::pragmas::ConnectionRole::VaultWriter,
            false,
        )
        .is_err()
    );
    for (p, _) in &expected_blobs {
        let bytes = std::fs::read(p).unwrap();
        assert!(stream_decrypt(&old_aead_dek, tenant, &bytes).is_err());
    }

    // New seed opens vault, decrypts blobs, and verifies audit chain.
    let new_vault_kek = derive_sqlcipher_vault_kek(&new_seed, tenant).unwrap();
    let new_dek = derive_sqlcipher_dek(
        &new_vault_kek,
        tenant,
        resumed.new_header.sqlcipher_key_epoch,
    )
    .unwrap();
    let new_conn = Connection::open(&vault_path).unwrap();
    nuka_adapters_sqlcipher::pragmas::apply_after_connect_pragmas(
        &new_conn,
        &new_dek,
        nuka_adapters_sqlcipher::pragmas::ConnectionRole::VaultWriter,
        false,
    )
    .unwrap();
    let rep =
        verify_audit_chain(&new_conn, tenant, &new_seed).expect("audit chain valid after rotation");
    assert!(rep.seals_verified >= 2);
}

#[test]
fn sec08_import_crl_never_overwrites_previously_revoked_device_absent_from_crl() {
    let dir = TestTempDir::new("sec08_crl_no_downgrade");
    let clock = fake_clock();
    let now = ts_at(clock.as_ref());
    let seed = test_seed_a();
    let tenant = "tnt_sec08";

    let pool = DualStoragePool::open_or_init(pool_config(&dir, tenant), &seed, clock.clone())
        .expect("open dual pool");
    init_vault_tenant(
        &pool,
        &seed,
        tenant,
        "usr_owner",
        "owner@test.invalid",
        "Owner",
        "SEC-08 Tenant",
        clock.as_ref(),
    )
    .expect("init vault tenant");

    let kp_rev_crl = P256Keypair::from_seed([0x41u8; 32]).unwrap();
    let kp_rev_bip39 = P256Keypair::from_seed([0x42u8; 32]).unwrap();
    let kp_active = P256Keypair::from_seed([0x43u8; 32]).unwrap();
    let kp_sw = P256Keypair::from_seed([0x44u8; 32]).unwrap();

    let pk_rev_crl = kp_rev_crl.pubkey_spki_der();
    let pk_rev_bip39 = kp_rev_bip39.pubkey_spki_der();
    let pk_active = kp_active.pubkey_spki_der();
    let pk_sw = kp_sw.pubkey_spki_der();
    let now_c = now.clone();
    pool.write_high_priority_sync(move |conn| {
        conn.execute(
            "INSERT INTO devices(id, tenant_id, user_id, device_name_enc, platform, pairing_state, signing_alg, device_pubkey_spki, hardware_attestation_tier, crl_verification_status, host_spki_confirmed, created_at, revoked_at)
             VALUES
             ('dev_rev_crl',   ?1, 'usr_owner', X'01', 'android', 'REVOKED', 'ES256_DER_LOW_S', ?2, 'STRONGBOX',      'REVOKED',              1, ?6, ?6),
             ('dev_rev_bip39', ?1, 'usr_owner', X'01', 'android', 'REVOKED', 'ES256_DER_LOW_S', ?3, 'TEE',            'VERIFIED_OFFLINE_CRL', 1, ?6, ?6),
             ('dev_active',    ?1, 'usr_owner', X'01', 'android', 'ACTIVE',  'ES256_DER_LOW_S', ?4, 'STRONGBOX',      'UNVERIFIED_OFFLINE',   1, ?6, NULL),
             ('dev_sw',        ?1, 'usr_owner', X'01', 'linux',   'ACTIVE',  'ES256_DER_LOW_S', ?5, 'SOFTWARE_AUDIT', 'UNVERIFIED_OFFLINE',   1, ?6, NULL);",
            params![tenant, pk_rev_crl, pk_rev_bip39, pk_active, pk_sw, now_c],
        )?;
        Ok(())
    })
    .unwrap();

    // Import a valid CRL bundle containing NO device serials from this tenant.
    let crl_sk = SigningKey::from_bytes(&[0x9Bu8; 32]);
    let crl_pk = crl_sk.verifying_key().to_bytes();
    let mut bundle = CrlBundle {
        revoked_serials_hex: vec![],
        issued_at_unix_secs: clock.now_unix_millis().div_euclid(1000),
        max_age_days: 30,
        signature: [0u8; 64],
    };
    bundle.signature = crl_sk.sign(&crl_bundle_signing_bytes(&bundle)).to_bytes();

    let rep = import_crl_bundle(&pool, &seed, tenant, &bundle, &crl_pk, clock.as_ref())
        .expect("import_crl_bundle");
    assert_eq!(rep.devices_checked, 4);
    assert_eq!(rep.devices_verified, 1);
    assert_eq!(rep.devices_revoked, 2);
    assert_eq!(rep.devices_unverified, 1);

    let rows: Vec<(String, String, String)> = pool
        .read_vault_interactive(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, pairing_state, crl_verification_status FROM devices
                 WHERE tenant_id = ?1 ORDER BY id ASC;",
            )?;
            Ok(stmt
                .query_map(params![tenant], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?)
        })
        .unwrap();

    assert_eq!(
        rows,
        vec![
            (
                "dev_active".to_owned(),
                "ACTIVE".to_owned(),
                "VERIFIED_OFFLINE_CRL".to_owned()
            ),
            (
                "dev_rev_bip39".to_owned(),
                "REVOKED".to_owned(),
                "VERIFIED_OFFLINE_CRL".to_owned()
            ),
            (
                "dev_rev_crl".to_owned(),
                "REVOKED".to_owned(),
                "REVOKED".to_owned()
            ),
            (
                "dev_sw".to_owned(),
                "ACTIVE".to_owned(),
                "UNVERIFIED_OFFLINE".to_owned()
            ),
        ]
    );
}

#[test]
fn sec09_verify_audit_chain_rejects_regressed_key_epoch_and_entry_mismatch() {
    // Part A: Seal audit_key_epoch regression (2 -> 1) must be rejected even if validly signed.
    let dir_a = TestTempDir::new("sec09_seal_regression");
    let clock = fake_clock();
    let now = ts_at(clock.as_ref());
    let seed = test_seed_a();
    let tenant = "tnt_sec09a";
    let mat2 = derive_tenant_material(&seed, tenant, 1, 2, 1);
    let mat1 = derive_tenant_material(&seed, tenant, 1, 1, 1);

    let conn_a =
        common::open_fresh_vault_file(&dir_a.join("nuka_vault.db"), &mat1.sqlcipher_dek).unwrap();
    seed_tenant_and_owner(
        &conn_a,
        tenant,
        "usr_o",
        "hmac_o",
        &now,
        &mat1.app_aead_kek,
        &mat1.sqlcipher_dek,
        1,
    );
    insert_audit_epoch_seal(
        &conn_a,
        tenant,
        "GENESIS",
        0,
        ZERO_MAC_64,
        2,
        &now,
        &mat2.audit_ed25519_seed,
    )
    .expect("genesis with audit_key_epoch=2");
    insert_audit_epoch_seal(
        &conn_a,
        tenant,
        "DR_RESTORE",
        0,
        ZERO_MAC_64,
        1,
        &ts_plus(&clock, 1000),
        &mat1.audit_ed25519_seed,
    )
    .expect("second seal with regressed audit_key_epoch=1");
    let reg_err = verify_audit_chain(&conn_a, tenant, &seed).unwrap_err();
    assert!(
        matches!(reg_err, StorageError::Integrity(_)) && reg_err.to_string().contains("regressed"),
        "expected audit_key_epoch regression Integrity error, got {reg_err:?}"
    );

    // Part B: Log entry audit_key_epoch mismatch against its seal must be rejected even with valid HMAC.
    let dir_b = TestTempDir::new("sec09_entry_mismatch");
    let tenant_b = "tnt_sec09b";
    let mat_b1 = derive_tenant_material(&seed, tenant_b, 1, 1, 1);
    let pool = DualStoragePool::open_or_init(pool_config(&dir_b, tenant_b), &seed, clock.clone())
        .expect("open dual pool");
    init_vault_tenant(
        &pool,
        &seed,
        tenant_b,
        "usr_owner",
        "owner@test.invalid",
        "Owner",
        "SEC-09B Tenant",
        clock.as_ref(),
    )
    .expect("init vault tenant");
    drop(pool);

    let raw = Connection::open(dir_b.join("nuka_vault.db")).expect("raw reopen vault");
    nuka_adapters_sqlcipher::pragmas::apply_after_connect_pragmas(
        &raw,
        &mat_b1.sqlcipher_dek,
        nuka_adapters_sqlcipher::pragmas::ConnectionRole::VaultWriter,
        false,
    )
    .expect("pragmas");
    // Sanity: unmodified chain verifies cleanly.
    verify_audit_chain(&raw, tenant_b, &seed).expect("baseline chain valid");

    let (id, epoch_id, event_type, meta, prev_mac, timestamp): (
        i64,
        i64,
        String,
        String,
        String,
        String,
    ) = raw
        .query_row(
            "SELECT id, epoch_id, event_type, technical_metadata_json, prev_mac, timestamp
             FROM security_audit_logs WHERE tenant_id = ?1 ORDER BY id ASC LIMIT 1;",
            params![tenant_b],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            },
        )
        .unwrap();

    // Compute a mathematically valid HMAC under wrong audit_key_epoch = 2 while seal epoch_id=1 has 1.
    let bad_hmac_key = derive_audit_hmac_key(&seed, tenant_b, 2).unwrap();
    let mut mac_input = Vec::new();
    let push_lp = |buf: &mut Vec<u8>, bytes: &[u8]| {
        buf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        buf.extend_from_slice(bytes);
    };
    push_lp(&mut mac_input, tenant_b.as_bytes());
    mac_input.extend_from_slice(&(epoch_id as u64).to_be_bytes());
    mac_input.extend_from_slice(&2u32.to_be_bytes());
    push_lp(&mut mac_input, event_type.as_bytes());
    push_lp(&mut mac_input, prev_mac.as_bytes());
    push_lp(&mut mac_input, timestamp.as_bytes());
    push_lp(&mut mac_input, meta.as_bytes());
    let forged_mac = hex::encode(hmac_sha256(&bad_hmac_key, &mac_input).unwrap());

    raw.execute_batch("DROP TRIGGER trg_security_audit_logs_no_update;")
        .unwrap();
    raw.execute(
        "UPDATE security_audit_logs SET audit_key_epoch = 2, entry_mac = ?1
         WHERE tenant_id = ?2 AND id = ?3;",
        params![forged_mac, tenant_b, id],
    )
    .unwrap();

    let mismatch_err = verify_audit_chain(&raw, tenant_b, &seed).unwrap_err();
    assert!(
        matches!(mismatch_err, StorageError::Integrity(_))
            && mismatch_err.to_string().contains("does not match seal"),
        "expected audit_key_epoch mismatch Integrity error, got {mismatch_err:?}"
    );
}

#[test]
fn sec01_lookup_device_for_dr_ack_exposes_spki_confirmed_and_rejects_revoked_at() {
    let dir = TestTempDir::new("sec01_lookup_dr_ack");
    let clock = fake_clock();
    let now = ts_at(clock.as_ref());
    let seed = test_seed_a();
    let tenant = "tnt_sec01";

    let pool = DualStoragePool::open_or_init(pool_config(&dir, tenant), &seed, clock.clone())
        .expect("open dual pool");
    init_vault_tenant(
        &pool,
        &seed,
        tenant,
        "usr_owner",
        "owner@test.invalid",
        "Owner",
        "SEC-01 Tenant",
        clock.as_ref(),
    )
    .expect("init vault tenant");

    let kp1 = P256Keypair::from_seed([0x51u8; 32]).unwrap();
    let kp2 = P256Keypair::from_seed([0x52u8; 32]).unwrap();
    let kp3 = P256Keypair::from_seed([0x53u8; 32]).unwrap();
    let pk1 = kp1.pubkey_spki_der();
    let pk2 = kp2.pubkey_spki_der();
    let pk3 = kp3.pubkey_spki_der();
    let now_c = now.clone();
    pool.write_high_priority_sync(move |conn| {
        conn.execute(
            "INSERT INTO devices(id, tenant_id, user_id, device_name_enc, platform, pairing_state, signing_alg, device_pubkey_spki, hardware_attestation_tier, crl_verification_status, host_spki_confirmed, created_at, revoked_at)
             VALUES
             ('dev_confirmed',   ?1, 'usr_owner', X'01', 'android', 'ACTIVE', 'ES256_DER_LOW_S', ?2, 'STRONGBOX', 'VERIFIED_OFFLINE_CRL', 1, ?5, NULL),
             ('dev_unconfirmed', ?1, 'usr_owner', X'01', 'android', 'ACTIVE', 'ES256_DER_LOW_S', ?3, 'STRONGBOX', 'VERIFIED_OFFLINE_CRL', 0, ?5, NULL),
             ('dev_revoked_ts',  ?1, 'usr_owner', X'01', 'android', 'ACTIVE', 'ES256_DER_LOW_S', ?4, 'STRONGBOX', 'VERIFIED_OFFLINE_CRL', 1, ?5, ?5);",
            params![tenant, pk1, pk2, pk3, now_c],
        )?;
        Ok(())
    })
    .unwrap();

    let rec_ok = lookup_device_for_dr_ack(&pool, tenant, "dev_confirmed", "usr_owner")
        .expect("lookup confirmed")
        .expect("should exist");
    assert!(rec_ok.host_spki_confirmed);

    let rec_unconf = lookup_device_for_dr_ack(&pool, tenant, "dev_unconfirmed", "usr_owner")
        .expect("lookup unconfirmed")
        .expect("should exist");
    assert!(!rec_unconf.host_spki_confirmed);

    let rec_rev = lookup_device_for_dr_ack(&pool, tenant, "dev_revoked_ts", "usr_owner")
        .expect("lookup revoked_at non-null");
    assert!(
        rec_rev.is_none(),
        "device with non-null revoked_at must fail closed even if pairing_state is ACTIVE"
    );
}
