#![cfg(all(feature = "bundled-sqlcipher-vendored-openssl", feature = "sqlite-vec"))]
//! Gate 1 (TDD Red) Suite 4: Persistence Test #5 - REENCRYPT_ALL (disk check,
//! resumable checkpointing, *_enc, NUKB STREAM, vec0/FTS5, ephemeral recreate,
//! BLIND_INDEX_LOOKUP_ONLY, NUKT re-encrypt, KEY_ROTATION seal, old seed fails),
//! NUKT anti-truncation & Art. 17 replay across subject_links, and all 5 nuka-ports traits.

mod common;

use std::path::Path;
use std::sync::Arc;

use common::{
    TestTempDir, derive_tenant_material, det_embedding, det_f32_embedding, det_key, det_nonce,
    fake_clock, open_fresh_dual_in_dir, scoped_ctx, seed_tenant_and_owner, test_seed_a,
    test_seed_b, ts_at, ts_plus,
};
use nuka_adapters_sqlcipher::error::StorageError;
use nuka_adapters_sqlcipher::nukt_store::NuktFileStore;
use nuka_adapters_sqlcipher::pool::{
    DEFAULT_HIGH_PRIORITY_CAPACITY, DEFAULT_LOW_PRIORITY_CAPACITY, DualStorageConfig,
    DualStoragePool,
};
use nuka_adapters_sqlcipher::reencrypt::{
    DiskSpaceProvider, ReencryptFaultInjection, ReencryptPhase, ReencryptRequest,
    required_reencrypt_free_bytes, run_reencrypt_all,
};
use nuka_adapters_sqlcipher::repositories::{
    SqlCipherAuditRepo, SqlCipherEphemeralRepo, SqlCipherVaultRepo, SqlCipherVectorStore,
    begin_taint_spillover, complete_taint_spillover,
};
use nuka_adapters_sqlcipher::vault_header::{
    open_vault_header_file, read_vault_header_file, seal_vault_header_file,
    write_vault_header_atomic,
};
use nuka_adapters_sqlcipher::vector_fts::{RagChunkInput, insert_vault_rag_chunk};
use nuka_infra_common::crypto::aead::{
    AadColumnContext, DekWrapContext, VaultHeaderEpochs, decrypt_column_aead, encrypt_column_aead,
    unwrap_dek,
};
use nuka_infra_common::crypto::kdf::{
    derive_app_aead_kek, derive_sqlcipher_dek, derive_sqlcipher_vault_kek,
};
use nuka_infra_common::crypto::stream::{
    NUKB_DEFAULT_CHUNK_SIZE, NukbHeader, stream_decrypt, stream_encrypt,
};
use nuka_ports::{
    AuditLogRepository, EphemeralRepository, TombstoneLedger, VaultRepository, VectorStore,
};
use rusqlite::params;

struct FakeDiskSpace(u64);

impl DiskSpaceProvider for FakeDiskSpace {
    fn free_bytes(&self, _path: &Path) -> Result<u64, StorageError> {
        Ok(self.0)
    }
}

#[test]
fn required_reencrypt_free_bytes_formula_is_exact() {
    let mib_512 = 512u64 * 1024 * 1024;
    let vault_sz = 1_000u64;
    let blob_sz = 200u64;
    assert_eq!(
        required_reencrypt_free_bytes(vault_sz, blob_sz),
        vault_sz + vault_sz.div_ceil(4) + 2 * blob_sz + mib_512
    );
}

#[test]
fn reencrypt_all_disk_budget_rejection_and_resumable_rotation() {
    let dir = TestTempDir::new("reencrypt_all");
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
    let tenant = "tnt_re";
    let old_seed = test_seed_a();
    let new_seed = test_seed_b();
    let old_mat = derive_tenant_material(&old_seed, tenant, 1, 1, 1);

    // Seed vault with an independent old_aead_dek (distinct from sqlcipher_dek).
    let old_aead_dek = [0x77u8; 32];
    assert_ne!(old_aead_dek, old_mat.sqlcipher_dek);
    let conn = common::open_fresh_vault_file(&vault_path, &old_mat.sqlcipher_dek).unwrap();
    seed_tenant_and_owner(
        &conn,
        tenant,
        "usr_1",
        "hmac_old_u1",
        &now,
        &old_mat.app_aead_kek,
        &old_aead_dek,
        1,
    );
    let fname_enc = encrypt_column_aead(
        &old_aead_dek,
        &det_nonce(5),
        &AadColumnContext {
            tenant_id: tenant.to_owned(),
            table: "documents".to_owned(),
            row_id: "doc_re".to_owned(),
            column: "filename_enc".to_owned(),
            key_version: 1,
        },
        b"contrato.pdf",
    )
    .unwrap();
    conn.execute(
        "INSERT INTO documents(id, tenant_id, owner_user_id, namespace, data_classification, is_tainted, source_module, filename_enc, sha256_hash, created_at)
         VALUES ('doc_re', ?1, 'usr_1', 'personal', 'PERSONAL', 0, 'test', ?2, 'sha_re', ?3)",
        params![tenant, fname_enc, now],
    )
    .unwrap();
    // Seed an active blind index row so rotation retires it.
    conn.execute(
        "INSERT INTO tenant_keys(tenant_id, key_version, key_purpose, wrapped_dek_enc, kdf_params_json, created_at)
         VALUES (?1, 1, 'BLIND_INDEX_ACTIVE', X'010203', '{\"alg\":\"hkdf-sha256\"}', ?2)",
        params![tenant, now],
    )
    .unwrap();
    drop(conn);

    let ephem = common::open_fresh_ephemeral_file(&ephem_path, &det_key(0xCC)).unwrap();
    ephem
        .execute(
            "INSERT INTO ephem_conversations(id, tenant_id, user_id, origin_type, expires_at, created_at, updated_at)
             VALUES ('conv_eph_old', ?1, 'usr_1', 'NATIVE_TERCEROS', ?2, ?3, ?3)",
            params![tenant, later, now],
        )
        .unwrap();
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

    // Seed one NUKB STREAM blob encrypted with independent old_aead_dek.
    let blob_path = blobs_dir.join("blob_1.nukb");
    let blob_pt = b"binary attachment payload for reencrypt_all verification";
    let blob_enc = stream_encrypt(
        &old_aead_dek,
        tenant,
        &NukbHeader {
            key_version: 1,
            blob_id: [0x11; 16],
            nonce_prefix: [0x22; 4],
            chunk_size: NUKB_DEFAULT_CHUNK_SIZE,
        },
        blob_pt,
    )
    .unwrap();
    std::fs::write(&blob_path, &blob_enc).unwrap();

    // Seed NUKT ledger with one record.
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
    nukt.append_record(1, br#"{"subject_hmac":"sub_keep"}"#)
        .unwrap();

    // 0. Reject identical old and new seeds (SEC-03).
    let low_disk = FakeDiskSpace(1024);
    let same_seed_req = ReencryptRequest {
        vault_path: &vault_path,
        header_path: &hdr_path,
        ephemeral_path: &ephem_path,
        blobs_dir: &blobs_dir,
        nukt_ledger_path: &nukt_ledger_path,
        nukt_manifest_path: &nukt_manifest_path,
        checkpoint_path: &checkpoint_path,
        tenant_id: tenant,
        old_seed_512: &old_seed,
        new_seed_512: &old_seed,
        min_nukt_record_count: 1,
        clock: clock.as_ref(),
        disk_space: &low_disk,
        fault: ReencryptFaultInjection::None,
    };
    assert!(matches!(
        run_reencrypt_all(&same_seed_req),
        Err(StorageError::InvalidArgument(_))
    ));

    // 1. Pre-flight check rejects insufficient disk space.
    let low_req = ReencryptRequest {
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
        disk_space: &low_disk,
        fault: ReencryptFaultInjection::None,
    };
    assert!(matches!(
        run_reencrypt_all(&low_req),
        Err(StorageError::InsufficientDiskSpace { .. })
    ));

    // 2. Crash mid-flight after ReencryptColumns, reject wrong resume seed, then resume cleanly!
    let plenty_disk = FakeDiskSpace(4 * 1024 * 1024 * 1024);
    let fault_req = ReencryptRequest {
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
        disk_space: &plenty_disk,
        fault: ReencryptFaultInjection::StopAfterPhase(ReencryptPhase::ReencryptColumns),
    };
    assert!(run_reencrypt_all(&fault_req).is_err());
    assert!(checkpoint_path.is_file());

    let wrong_seed = [0x99u8; 64];
    let wrong_resume_req = ReencryptRequest {
        new_seed_512: &wrong_seed,
        fault: ReencryptFaultInjection::None,
        ..fault_req
    };
    assert!(run_reencrypt_all(&wrong_resume_req).is_err());

    let resume_req = ReencryptRequest {
        fault: ReencryptFaultInjection::None,
        ..fault_req
    };
    let report = run_reencrypt_all(&resume_req).expect("resume REENCRYPT_ALL");
    assert!(report.ephemeral_recreated);
    assert!(report.nukt_reencrypted);
    assert!(report.offline_dictionary_warning_emitted);
    assert!(report.runbook5_trigger_required);
    assert!(report.blobs_reencrypted >= 1);
    assert!(report.seal_epoch_id >= 1);

    // Old BIP-39 seed MUST fail to open the rotated vault header.
    let new_hdr = read_vault_header_file(&hdr_path).unwrap();
    assert!(open_vault_header_file(&old_mat.vault_kek, &new_hdr, None).is_err());

    // New BIP-39 seed opens header and unwraps independent new_aead_dek != new_sqlcipher_dek.
    let new_vault_kek = derive_sqlcipher_vault_kek(&new_seed, tenant).unwrap();
    let new_app_kek = derive_app_aead_kek(&new_seed, tenant).unwrap();
    let new_sqlcipher_dek = open_vault_header_file(&new_vault_kek, &new_hdr, None).unwrap();
    let expected_new_sql_dek =
        derive_sqlcipher_dek(&new_vault_kek, tenant, new_hdr.sqlcipher_key_epoch).unwrap();
    assert_eq!(*new_sqlcipher_dek, expected_new_sql_dek);

    let conn = rusqlite::Connection::open(&vault_path).unwrap();
    nuka_adapters_sqlcipher::pragmas::apply_after_connect_pragmas(
        &conn,
        &new_sqlcipher_dek,
        nuka_adapters_sqlcipher::pragmas::ConnectionRole::VaultWriter,
        false,
    )
    .unwrap();

    // Unwrap independent AEAD_DEK from tenant_keys under new_app_kek.
    let wrapped_new_aead: Vec<u8> = conn
        .query_row(
            "SELECT wrapped_dek_enc FROM tenant_keys
             WHERE tenant_id = ?1 AND key_purpose = 'AEAD_DEK' AND key_version = ?2",
            params![tenant, i64::from(report.new_key_version)],
            |r| r.get(0),
        )
        .unwrap();
    let new_aead_dek = unwrap_dek(
        &new_app_kek,
        &DekWrapContext {
            tenant_id: tenant.to_owned(),
            key_version: report.new_key_version,
            key_purpose: "AEAD_DEK".to_owned(),
        },
        &wrapped_new_aead,
    )
    .unwrap();
    assert_ne!(new_aead_dek, *new_sqlcipher_dek);

    // Compromised old AEAD_DEK row must be purged from tenant_keys.
    let old_dek_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM tenant_keys WHERE tenant_id = ?1 AND key_purpose = 'AEAD_DEK' AND key_version < ?2",
            params![tenant, i64::from(report.new_key_version)],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(old_dek_count, 0);

    // Decrypt rotated NUKB blob and DB column with independent new_aead_dek.
    let new_blob_bytes = std::fs::read(&blob_path).unwrap();
    let (bh, pt) =
        stream_decrypt(&new_aead_dek, tenant, &new_blob_bytes).expect("decrypt rotated blob");
    assert_eq!(bh.key_version, report.new_key_version);
    assert_eq!(pt.as_slice(), blob_pt);

    let enc_after: Vec<u8> = conn
        .query_row(
            "SELECT filename_enc FROM documents WHERE id = 'doc_re'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let fname_pt = decrypt_column_aead(
        &new_aead_dek,
        &AadColumnContext {
            tenant_id: tenant.to_owned(),
            table: "documents".to_owned(),
            row_id: "doc_re".to_owned(),
            column: "filename_enc".to_owned(),
            key_version: report.new_key_version,
        },
        &enc_after,
    )
    .unwrap();
    assert_eq!(fname_pt, b"contrato.pdf");

    let kr_seals: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM audit_epoch_seals WHERE tenant_id = ?1 AND seal_reason = 'KEY_ROTATION'",
            params![tenant],
            |r| r.get(0),
        )
        .unwrap();
    assert!(kr_seals >= 1);

    // Prior BLIND_INDEX_ACTIVE must be retired and BLIND_INDEX_LOOKUP_ONLY must have expires_at NOT NULL.
    let retired_old_active: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM tenant_keys WHERE tenant_id = ?1 AND key_purpose = 'BLIND_INDEX_ACTIVE' AND key_version = 1 AND retired_at IS NOT NULL",
            params![tenant],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(retired_old_active, 1);

    let lookup_keys: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM tenant_keys WHERE tenant_id = ?1 AND key_purpose = 'BLIND_INDEX_LOOKUP_ONLY' AND expires_at IS NOT NULL",
            params![tenant],
            |r| r.get(0),
        )
        .unwrap();
    assert!(lookup_keys >= 1);
}

#[test]
fn nukt_file_store_anti_truncation_reencrypt_and_art17_replay() {
    let dir = TestTempDir::new("nukt_store");
    let ledger_path = dir.join("tombstones_ledger.enc");
    let manifest_path = dir.join("tombstones_manifest.json");
    let (vault, _ephem) = open_fresh_dual_in_dir(&dir, &det_key(0xD1), &det_key(0xD2));
    let clock = fake_clock();
    let now = ts_at(clock.as_ref());
    let later = ts_plus(&clock, 86_400_000);
    let tenant = "tnt_nukt";

    seed_tenant_and_owner(
        &vault,
        tenant,
        "usr_1",
        "h1",
        &now,
        &det_key(0xD3),
        &det_key(0xD4),
        1,
    );
    vault
        .execute(
            "INSERT INTO documents(id, tenant_id, owner_user_id, namespace, data_classification, is_tainted, source_module, subject_hmac, filename_enc, sha256_hash, created_at)
             VALUES ('doc_erase', ?1, 'usr_1', 'personal', 'PERSONAL', 0, 'test', 'sub_dead', X'01', 'sha', ?2)",
            params![tenant, now],
        )
        .unwrap();
    vault
        .execute(
            "INSERT INTO subject_links(tenant_id, subject_hmac, blind_key_version, entity_table, entity_id, deletion_mode, created_at)
             VALUES (?1, 'sub_dead', 1, 'documents', 'doc_erase', 'DELETE_ROW', ?2)",
            params![tenant, now],
        )
        .unwrap();

    let mat = derive_tenant_material(&test_seed_a(), tenant, 1, 1, 1);
    let store = NuktFileStore::create_or_open(
        ledger_path.clone(),
        manifest_path.clone(),
        tenant,
        mat.app_aead_kek,
        mat.audit_ed25519_seed,
        1,
        0,
    )
    .unwrap();

    // TombstoneLedger trait method works.
    let sub_hash = [0x42u8; 32];
    store
        .append_tombstone(&sub_hash)
        .expect("append_tombstone via port trait");

    let m2 = store
        .append_record(1, br#"{"subject_hmac":"sub_dead"}"#)
        .expect("append json tombstone");
    assert_eq!(m2.record_count, 2);

    // Anti-truncation watermark enforced.
    assert!(store.verify_and_read_all(3).is_err());
    let (recs, m_read) = store.verify_and_read_all(2).unwrap();
    assert_eq!(recs.len(), 2);
    assert_eq!(m_read.head_hash, m2.head_hash);

    // Replay Art. 17 tombstones on vault deletes linked document.
    let replay = store
        .replay_tombstones_on_vault(&vault, tenant, &now, &later)
        .expect("replay tombstones");
    assert!(replay.tombstones_processed >= 1);
    assert!(replay.rows_deleted >= 1);
    let remaining: i64 = vault
        .query_row(
            "SELECT COUNT(*) FROM documents WHERE id = 'doc_erase'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(remaining, 0);

    // Re-encrypt ledger with new keys preserves record count.
    let mat2 = derive_tenant_material(&test_seed_b(), tenant, 2, 2, 2);
    let m_new = store
        .reencrypt_ledger(mat2.app_aead_kek, mat2.audit_ed25519_seed, 2)
        .expect("reencrypt NUKT ledger");
    assert_eq!(m_new.record_count, 2);
    assert_eq!(store.manifest().unwrap().record_count, 2);
}

#[tokio::test]
async fn all_five_nuka_ports_repositories_operate_end_to_end() {
    let dir = TestTempDir::new("ports_e2e");
    let clock = fake_clock();
    let now = ts_at(clock.as_ref());
    let later = ts_plus(&clock, 3_600_000);
    let tenant = "tnt_ports";
    let seed = test_seed_a();
    let mat = derive_tenant_material(&seed, tenant, 1, 1, 1);

    let cfg = DualStorageConfig {
        vault_path: dir.join("nuka_vault.db"),
        header_path: dir.join("vault_header.json"),
        ephemeral_path: dir.join("nuka_ephemeral.db"),
        tenant_id: tenant.to_owned(),
        high_priority_capacity: DEFAULT_HIGH_PRIORITY_CAPACITY,
        low_priority_capacity: DEFAULT_LOW_PRIORITY_CAPACITY,
    };
    let pool = Arc::new(DualStoragePool::open_or_init(cfg, &seed, clock.clone()).unwrap());
    let ctx = scoped_ctx(tenant, "usr_1");

    let now_c = now.clone();
    pool.write_high_priority(move |conn| {
        seed_tenant_and_owner(
            conn,
            tenant,
            "usr_1",
            "h_u1",
            &now_c,
            &mat.app_aead_kek,
            &mat.sqlcipher_dek,
            1,
        );
        conn.execute(
            "INSERT INTO documents(id, tenant_id, owner_user_id, namespace, data_classification, is_tainted, source_module, filename_enc, sha256_hash, created_at)
             VALUES ('doc_p1', ?1, 'usr_1', 'personal', 'PERSONAL', 0, 'test', X'DEADBEEF', 'sha_p1', ?2)",
            params![tenant, now_c],
        )?;
        insert_vault_rag_chunk(
            conn,
            &scoped_ctx(tenant, "usr_1"),
            &RagChunkInput {
                chunk_id: "chk_p1".to_owned(),
                document_id: "doc_p1".to_owned(),
                namespace: "personal".to_owned(),
                data_classification: "PERSONAL".to_owned(),
                is_tainted: false,
                key_version: 1,
                chunk_index: 0,
                page_number: Some(1),
                section_path_enc: None,
                char_start: Some(0),
                char_end: Some(8),
                content_enc: vec![0x01],
                tokens: "vectores".to_owned(),
                embedding: det_embedding(0, 120),
                subject_hmac: None,
                blind_key_version: 1,
                expires_at: None,
                created_at: now_c.clone(),
            },
        )?;
        conn.execute(
            "INSERT INTO audit_epoch_seals(
                tenant_id, epoch_id, seal_reason, prev_seal_hash,
                last_purged_audit_id, last_purged_entry_mac, audit_key_epoch,
                sealed_at, server_sig_ed25519
            ) VALUES (?1, 1, 'GENESIS', 'GENESIS', 0, '0000000000000000000000000000000000000000000000000000000000000000', 1, ?2, X'AA')",
            params![tenant, now_c],
        )?;
        Ok(())
    })
    .await
    .unwrap();

    let now_e = now.clone();
    let later_e = later.clone();
    pool.with_ephemeral(|conn| {
        conn.execute(
            "INSERT INTO ephem_documents(id, tenant_id, owner_user_id, source_module, subject_hmac, filename_enc, sha256_hash, expires_at, created_at)
             VALUES ('edoc_p1', ?1, 'usr_1', 'test', 'sub_p1', X'CAFEBABE', 'esha_p1', ?2, ?3)",
            params![tenant, later_e, now_e],
        )
        .map_err(Into::into)
    })
    .unwrap();

    // 1. VaultRepository
    let vault_repo = SqlCipherVaultRepo::new(Arc::clone(&pool));
    assert_eq!(
        vault_repo.get_encrypted_record(&ctx, "doc_p1").unwrap(),
        Some(vec![0xDE, 0xAD, 0xBE, 0xEF])
    );
    // Cross-user isolation returns None.
    assert_eq!(
        vault_repo
            .get_encrypted_record(&scoped_ctx(tenant, "usr_other"), "doc_p1")
            .unwrap(),
        None
    );

    // 2. EphemeralRepository
    let ephem_repo = SqlCipherEphemeralRepo::new(Arc::clone(&pool));
    assert_eq!(
        ephem_repo.get_ephemeral_record(&ctx, "edoc_p1").unwrap(),
        Some(vec![0xCA, 0xFE, 0xBA, 0xBE])
    );

    // 3. VectorStore
    let vec_store = SqlCipherVectorStore::new(Arc::clone(&pool), "personal");
    let hits = vec_store.search(&ctx, &det_f32_embedding(0), 5).unwrap();
    assert_eq!(hits, vec!["chk_p1".to_owned()]);

    // 4. AuditLogRepository
    let audit_repo = SqlCipherAuditRepo::from_seed(Arc::clone(&pool), seed, clock);
    let seq1 = audit_repo
        .append_event(&ctx, r#"{"event":"first"}"#)
        .unwrap();
    let seq2 = audit_repo
        .append_event(&ctx, r#"{"event":"second"}"#)
        .unwrap();
    assert!(seq2 > seq1);

    // SEC-07: audit retain_until must be at least 365 days after timestamp.
    let (ts, retain_until): (String, String) = pool
        .read_vault_interactive(|conn| {
            conn.query_row(
                "SELECT timestamp, retain_until FROM security_audit_logs WHERE id = ?1",
                params![seq2 as i64],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(Into::into)
        })
        .unwrap();
    assert!(retain_until > ts);
    assert!(retain_until.starts_with("2027-12-25"));

    // 5. TombstoneLedger already exercised in nukt_file_store_anti_truncation_reencrypt_and_art17_replay.
}

#[test]
fn sec04_sec06_sec07_regression_guards() {
    let dir = TestTempDir::new("sec_regs");
    let clock = fake_clock();
    let now = ts_at(clock.as_ref());
    let later = ts_plus(&clock, 3_600_000);
    let seed = test_seed_a();
    let tenant = "tnt_sec";
    let mat = derive_tenant_material(&seed, tenant, 1, 1, 1);

    // SEC-04: missing vault file fails fast in both boot probe and DR probe.
    let missing_db = dir.join("missing_vault.db");
    let missing_hdr = dir.join("missing_header.json");
    assert!(matches!(
        nuka_adapters_sqlcipher::rekey::open_vault_with_epoch_probe(
            &missing_db,
            &missing_hdr,
            &mat.vault_kek,
            clock.as_ref(),
        ),
        Err(StorageError::Io(_))
    ));
    assert!(matches!(
        nuka_adapters_sqlcipher::rekey::probe_dr_sqlcipher_epoch(&missing_db, &seed, tenant, 128),
        Err(StorageError::Io(_))
    ));

    // SEC-06: incomplete vault/header pair fails closed without overwriting existing DB.
    let cfg = DualStorageConfig {
        vault_path: dir.join("nuka_vault.db"),
        header_path: dir.join("vault_header.json"),
        ephemeral_path: dir.join("nuka_ephemeral.db"),
        tenant_id: tenant.to_owned(),
        high_priority_capacity: DEFAULT_HIGH_PRIORITY_CAPACITY,
        low_priority_capacity: DEFAULT_LOW_PRIORITY_CAPACITY,
    };
    let pool = DualStoragePool::open_or_init(cfg.clone(), &seed, clock.clone()).unwrap();
    pool.with_ephemeral(|conn| {
        conn.execute(
            "INSERT INTO ephem_conversations(id, tenant_id, user_id, origin_type, expires_at, created_at, updated_at)
             VALUES ('conv_persist_1', ?1, 'usr_1', 'NATIVE_TERCEROS', ?2, ?3, ?3)",
            params![tenant, later, now],
        )
        .map_err(Into::into)
    })
    .unwrap();
    drop(pool);

    // Clean restart preserves ephemeral DB contents via 0600 sibling .key file.
    let pool2 = DualStoragePool::open_or_init(cfg.clone(), &seed, clock.clone()).unwrap();
    let eph_cnt: i64 = pool2
        .with_ephemeral(|conn| {
            conn.query_row(
                "SELECT COUNT(*) FROM ephem_conversations WHERE id = 'conv_persist_1'",
                [],
                |r| r.get(0),
            )
            .map_err(Into::into)
        })
        .unwrap();
    assert_eq!(eph_cnt, 1);

    // Online backup creates 0600 verified snapshot.
    let bak_db = dir.join("bak_vault.db");
    let bak_hdr = dir.join("bak_hdr.json");
    pool2.online_backup_vault(&bak_db, &bak_hdr).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&bak_db).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(&bak_hdr).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(dir.join("nuka_ephemeral.db.key"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    // Remove vault_header.json -> reopening must fail closed with Integrity error.
    drop(pool2);
    std::fs::remove_file(&cfg.header_path).unwrap();
    assert!(matches!(
        DualStoragePool::open_or_init(cfg, &seed, clock.clone()),
        Err(StorageError::Integrity(_))
    ));

    // SEC-07: audit retain_until >= now + 365 days & spillover BOLA check.
    let (vault, ephem) =
        open_fresh_dual_in_dir(&TestTempDir::new("sec07"), &det_key(0x41), &det_key(0x42));
    seed_tenant_and_owner(
        &vault,
        tenant,
        "usr_owner",
        "h_o",
        &now,
        &mat.app_aead_kek,
        &det_key(0x55),
        1,
    );
    let err = begin_taint_spillover(
        &vault,
        &scoped_ctx(tenant, "usr_attacker"),
        "conv_missing",
        "msg_m1",
        &[0x01],
        1,
        &now,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        StorageError::Domain(nuka_domain::DomainError::Forbidden(_))
    ));

    vault
        .execute(
            "INSERT INTO conversations(id, tenant_id, user_id, data_classification, is_tainted, created_at, updated_at)
             VALUES ('conv_own', ?1, 'usr_owner', 'PERSONAL', 0, ?2, ?2)",
            params![tenant, now],
        )
        .unwrap();
    begin_taint_spillover(
        &vault,
        &scoped_ctx(tenant, "usr_owner"),
        "conv_own",
        "msg_m1",
        &[0x01],
        1,
        &now,
    )
    .unwrap();
    let bola_complete = complete_taint_spillover(
        &vault,
        &ephem,
        &scoped_ctx(tenant, "usr_attacker"),
        "conv_own",
        "msg_m1",
        "emsg_1",
        &[0x02],
        1,
        &now,
        &later,
    )
    .unwrap_err();
    assert!(matches!(
        bola_complete,
        StorageError::Domain(nuka_domain::DomainError::Forbidden(_))
    ));

    // SEC-02: NUKT malformed tombstone record fails closed & reopen preserves head_hash.
    let nukt_dir = TestTempDir::new("sec02_nukt");
    let lp = nukt_dir.join("tombstones_ledger.enc");
    let mp = nukt_dir.join("tombstones_manifest.json");
    let s1 = NuktFileStore::create_or_open(
        lp.clone(),
        mp.clone(),
        tenant,
        mat.app_aead_kek,
        mat.audit_ed25519_seed,
        1,
        0,
    )
    .unwrap();
    let m1 = s1.append_record(1, br#"{"subject_hmac":"sub_1"}"#).unwrap();
    drop(s1);
    let s2 = NuktFileStore::create_or_open(
        lp,
        mp,
        tenant,
        mat.app_aead_kek,
        mat.audit_ed25519_seed,
        2,
        1,
    )
    .unwrap();
    assert_eq!(s2.manifest().unwrap().head_hash, m1.head_hash);
    s2.append_record(2, b"not-json").unwrap();
    assert!(matches!(
        s2.replay_tombstones_on_vault(&vault, tenant, &now, &later),
        Err(StorageError::Integrity(_))
    ));
}

#[test]
fn reencrypt_all_phase2_crash_resume_skips_already_rekeyed_vault() {
    let dir = TestTempDir::new("reencrypt_p2_resume");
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
    let tenant = "tnt_p2";
    let old_seed = test_seed_a();
    let new_seed = test_seed_b();
    let old_mat = derive_tenant_material(&old_seed, tenant, 1, 1, 1);
    let new_vault_kek = derive_sqlcipher_vault_kek(&new_seed, tenant).unwrap();

    let conn = common::open_fresh_vault_file(&vault_path, &old_mat.sqlcipher_dek).unwrap();
    seed_tenant_and_owner(
        &conn,
        tenant,
        "usr_1",
        "hmac_p2",
        &now,
        &old_mat.app_aead_kek,
        &det_key(0x66),
        1,
    );
    drop(conn);
    drop(common::open_fresh_ephemeral_file(&ephem_path, &det_key(0xC1)).unwrap());

    let hdr = seal_vault_header_file(
        &old_mat.vault_kek,
        &det_nonce(1),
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

    let plenty_disk = FakeDiskSpace(4 * 1024 * 1024 * 1024);
    let req = ReencryptRequest {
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
        disk_space: &plenty_disk,
        fault: ReencryptFaultInjection::StopAfterPhase(ReencryptPhase::PreFlightCheck),
    };
    assert!(run_reencrypt_all(&req).is_err());
    let cp_raw = std::fs::read_to_string(&checkpoint_path).unwrap();
    assert!(cp_raw.contains("PreFlightCheck"));

    // Simulate crash after Phase 2 rotated vault DB + header, BEFORE checkpoint was updated.
    let target_epochs = VaultHeaderEpochs {
        sqlcipher_key_epoch: 2,
        auth_epoch: 2,
        audit_key_epoch: 2,
        blind_key_version: 2,
    };
    let tmp_vault = dir.join("tmp_rekey.db");
    let old_conn = rusqlite::Connection::open(&vault_path).unwrap();
    nuka_adapters_sqlcipher::pragmas::apply_after_connect_pragmas(
        &old_conn,
        &old_mat.sqlcipher_dek,
        nuka_adapters_sqlcipher::pragmas::ConnectionRole::VaultWriter,
        false,
    )
    .unwrap();
    let new_dek = derive_sqlcipher_dek(&new_vault_kek, tenant, 2).unwrap();
    let new_hex = hex::encode(new_dek);
    old_conn
        .execute_batch(&format!(
            "ATTACH DATABASE '{}' AS t KEY \"x'{new_hex}'\";\
             PRAGMA t.cipher_page_size = 16384;\
             PRAGMA t.auto_vacuum = INCREMENTAL;",
            tmp_vault.display()
        ))
        .unwrap();
    let _: () = old_conn
        .query_row("SELECT sqlcipher_export('t');", [], |_| Ok(()))
        .unwrap();
    old_conn.execute_batch("DETACH DATABASE t;").unwrap();
    drop(old_conn);
    std::fs::rename(&tmp_vault, &vault_path).unwrap();
    let new_hdr = seal_vault_header_file(
        &new_vault_kek,
        &det_nonce(2),
        tenant,
        target_epochs,
        &new_dek,
        ts_at(clock.as_ref()),
    )
    .unwrap();
    write_vault_header_atomic(&hdr_path, &new_hdr).unwrap();

    // Resume MUST detect already-rekeyed header+DB, skip Phase 2 rekey, and succeed.
    let resume_req = ReencryptRequest {
        fault: ReencryptFaultInjection::None,
        ..req
    };
    let report = run_reencrypt_all(&resume_req).expect("Phase 2 idempotent crash resume");
    assert_eq!(report.new_header.epochs(), target_epochs);
    assert!(!checkpoint_path.exists());
}

#[test]
fn reencrypt_all_phase9_crash_resume_does_not_duplicate_key_rotation_seal() {
    let dir = TestTempDir::new("reencrypt_p9_resume");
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
    let tenant = "tnt_p9";
    let old_seed = test_seed_a();
    let new_seed = test_seed_b();
    let old_mat = derive_tenant_material(&old_seed, tenant, 1, 1, 1);
    let new_mat = derive_tenant_material(&new_seed, tenant, 2, 2, 2);

    let conn = common::open_fresh_vault_file(&vault_path, &old_mat.sqlcipher_dek).unwrap();
    seed_tenant_and_owner(
        &conn,
        tenant,
        "usr_1",
        "hmac_p9",
        &now,
        &old_mat.app_aead_kek,
        &det_key(0x67),
        1,
    );
    drop(conn);
    drop(common::open_fresh_ephemeral_file(&ephem_path, &det_key(0xC2)).unwrap());

    let hdr = seal_vault_header_file(
        &old_mat.vault_kek,
        &det_nonce(1),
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

    let plenty_disk = FakeDiskSpace(4 * 1024 * 1024 * 1024);
    let req = ReencryptRequest {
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
        disk_space: &plenty_disk,
        fault: ReencryptFaultInjection::StopAfterPhase(ReencryptPhase::ReencryptNuktLedger),
    };
    assert!(run_reencrypt_all(&req).is_err());
    assert!(checkpoint_path.exists());

    // Simulate crash after Phase 9 committed the KEY_ROTATION seal, before deleting checkpoint.
    let conn = rusqlite::Connection::open(&vault_path).unwrap();
    nuka_adapters_sqlcipher::pragmas::apply_after_connect_pragmas(
        &conn,
        &new_mat.sqlcipher_dek,
        nuka_adapters_sqlcipher::pragmas::ConnectionRole::VaultWriter,
        false,
    )
    .unwrap();
    let existing_epoch_id = nuka_adapters_sqlcipher::repositories::insert_audit_epoch_seal(
        &conn,
        tenant,
        "KEY_ROTATION",
        0,
        "0000000000000000000000000000000000000000000000000000000000000000",
        2,
        &now,
        &new_mat.audit_ed25519_seed,
    )
    .unwrap();
    drop(conn);

    // Resume MUST return the existing KEY_ROTATION epoch_id without inserting a duplicate seal.
    let resume_req = ReencryptRequest {
        fault: ReencryptFaultInjection::None,
        ..req
    };
    let report = run_reencrypt_all(&resume_req).expect("Phase 9 idempotent crash resume");
    assert_eq!(report.seal_epoch_id, existing_epoch_id);
    assert!(!checkpoint_path.exists());

    let conn = rusqlite::Connection::open(&vault_path).unwrap();
    nuka_adapters_sqlcipher::pragmas::apply_after_connect_pragmas(
        &conn,
        &new_mat.sqlcipher_dek,
        nuka_adapters_sqlcipher::pragmas::ConnectionRole::VaultWriter,
        false,
    )
    .unwrap();
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM audit_epoch_seals WHERE tenant_id = ?1 AND seal_reason = 'KEY_ROTATION' AND audit_key_epoch = 2",
            params![tenant],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 1, "must not duplicate KEY_ROTATION seal on resume");
}

#[test]
fn audit_repo_derives_dynamic_hmac_key_after_key_rotation() {
    let dir = TestTempDir::new("audit_dyn_epoch");
    let clock = fake_clock();
    let now = ts_at(clock.as_ref());
    let tenant = "tnt_dyn_audit";
    let seed = test_seed_a();
    let mat1 = derive_tenant_material(&seed, tenant, 1, 1, 1);
    let mat2 = derive_tenant_material(&seed, tenant, 1, 2, 1);
    let ctx = scoped_ctx(tenant, "usr_1");

    let cfg = DualStorageConfig {
        vault_path: dir.join("nuka_vault.db"),
        header_path: dir.join("vault_header.json"),
        ephemeral_path: dir.join("nuka_ephemeral.db"),
        tenant_id: tenant.to_owned(),
        high_priority_capacity: DEFAULT_HIGH_PRIORITY_CAPACITY,
        low_priority_capacity: DEFAULT_LOW_PRIORITY_CAPACITY,
    };
    let pool = Arc::new(DualStoragePool::open_or_init(cfg, &seed, clock.clone()).unwrap());
    let zero_mac = "0000000000000000000000000000000000000000000000000000000000000000";

    let now_c = now.clone();
    pool.write_high_priority_sync(move |conn| {
        seed_tenant_and_owner(
            conn,
            tenant,
            "usr_1",
            "h_dyn",
            &now_c,
            &mat1.app_aead_kek,
            &mat1.sqlcipher_dek,
            1,
        );
        nuka_adapters_sqlcipher::repositories::insert_audit_epoch_seal(
            conn,
            tenant,
            "GENESIS",
            0,
            zero_mac,
            1,
            &now_c,
            &mat1.audit_ed25519_seed,
        )?;
        Ok(())
    })
    .unwrap();

    // Single repo instance persists across KEY_ROTATION.
    let audit_repo = SqlCipherAuditRepo::from_seed(Arc::clone(&pool), seed, clock.clone());
    let seq1 = audit_repo
        .append_event(&ctx, r#"{"event":"before_rotation"}"#)
        .unwrap();

    let now_c2 = now.clone();
    pool.write_high_priority_sync(move |conn| {
        nuka_adapters_sqlcipher::repositories::insert_audit_epoch_seal(
            conn,
            tenant,
            "KEY_ROTATION",
            0,
            zero_mac,
            2,
            &now_c2,
            &mat2.audit_ed25519_seed,
        )?;
        Ok(())
    })
    .unwrap();

    let seq2 = audit_repo
        .append_event(&ctx, r#"{"event":"after_rotation"}"#)
        .unwrap();
    assert!(seq2 > seq1);

    let (ep_row2, report) = pool
        .read_vault_interactive(|conn| {
            let ep: i64 = conn.query_row(
                "SELECT audit_key_epoch FROM security_audit_logs WHERE id = ?1",
                params![seq2 as i64],
                |r| r.get(0),
            )?;
            let rep = nuka_adapters_sqlcipher::audit::verify_audit_chain(conn, tenant, &seed)?;
            Ok((ep, rep))
        })
        .unwrap();
    assert_eq!(ep_row2, 2);
    assert_eq!(report.entries_verified, 2);
    assert_eq!(report.latest_audit_key_epoch, 2);
}

#[test]
fn nukt_append_and_reencrypt_do_not_mutate_memory_on_persist_failure() {
    let dir = TestTempDir::new("nukt_atomic_mem");
    let ledger_path = dir.join("tombstones_ledger.enc");
    let manifest_path = dir.join("tombstones_manifest.json");
    let tenant = "tnt_nukt_fail";
    let mat1 = derive_tenant_material(&test_seed_a(), tenant, 1, 1, 1);
    let mat2 = derive_tenant_material(&test_seed_b(), tenant, 2, 2, 2);

    let store = NuktFileStore::create_or_open(
        ledger_path.clone(),
        manifest_path.clone(),
        tenant,
        mat1.app_aead_kek,
        mat1.audit_ed25519_seed,
        1,
        0,
    )
    .unwrap();
    let m1 = store
        .append_record(1, br#"{"subject_hmac":"sub_1"}"#)
        .unwrap();
    assert_eq!(m1.record_count, 1);

    // Replace manifest_path with a directory to force atomic persistence failure cleanly on any OS.
    let saved_manifest = std::fs::read(&manifest_path).unwrap();
    std::fs::remove_file(&manifest_path).unwrap();
    std::fs::create_dir(&manifest_path).unwrap();

    assert!(
        store
            .append_record(1, br#"{"subject_hmac":"sub_fail"}"#)
            .is_err()
    );
    assert_eq!(store.manifest().unwrap(), m1);

    assert!(
        store
            .reencrypt_ledger(mat2.app_aead_kek, mat2.audit_ed25519_seed, 2)
            .is_err()
    );
    assert_eq!(store.manifest().unwrap(), m1);

    // Restore manifest file and verify the next append produces record_count = 2 with zero phantom record.
    std::fs::remove_dir(&manifest_path).unwrap();
    std::fs::write(&manifest_path, saved_manifest).unwrap();
    let m2 = store
        .append_record(1, br#"{"subject_hmac":"sub_2"}"#)
        .unwrap();
    assert_eq!(m2.record_count, 2);
    let (records, verified_manifest) = store.verify_and_read_all(2).unwrap();
    assert_eq!(records.len(), 2);
    assert_eq!(verified_manifest.head_hash, m2.head_hash);
}
