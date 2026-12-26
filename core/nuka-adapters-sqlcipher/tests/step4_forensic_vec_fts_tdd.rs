#![cfg(all(feature = "bundled-sqlcipher-vendored-openssl", feature = "sqlite-vec"))]
//! Gate 1 (TDD Red) Suite 2: Persistence Test #1 - Forensic purge, auto_vacuum=2,
//! temp_store=2, soft_heap_limit64, shrink_memory, FTS5 rowid anchoring & diacritics,
//! 3-key vec0 PARTITION KEY, monotonic cascade, atomic vec0 swap + WAL truncate
//! busy==0 + incremental_vacuum(200), and binary zero-sentinel scan.

mod common;

use common::{
    TestTempDir, det_embedding, det_f32_embedding, det_key, fake_clock, open_fresh_dual_in_dir,
    scan_bytes_for_sentinel, scoped_ctx, seed_tenant_and_owner, ts_at, ts_plus,
};
use nuka_adapters_sqlcipher::ffi::{
    SOFT_HEAP_LIMIT_BYTES, current_soft_heap_limit, enforce_soft_heap_limit_96_mib,
    register_sqlite_vec_extension,
};
use nuka_adapters_sqlcipher::pragmas::{
    incremental_vacuum, shrink_connection_memory, wal_checkpoint_truncate,
};
use nuka_adapters_sqlcipher::vector_fts::{
    EMBEDDING_DIM, RagChunkInput, insert_ephem_rag_chunk, insert_vault_rag_chunk,
    purge_ephem_vec0_atomic, purge_vault_vec0_atomic, quantize_f32_to_i8_768, search_ephem_fts,
    search_ephem_vec, search_vault_fts, search_vault_vec, verify_fts5_integrity,
};
use proptest::prelude::*;
use rusqlite::params;

#[allow(clippy::too_many_arguments)]
fn make_chunk(
    chunk_id: &str,
    doc_id: &str,
    ns: &str,
    tokens: &str,
    emb: [i8; EMBEDDING_DIM],
    subject_hmac: Option<&str>,
    expires_at: Option<String>,
    created_at: &str,
) -> RagChunkInput {
    RagChunkInput {
        chunk_id: chunk_id.to_owned(),
        document_id: doc_id.to_owned(),
        namespace: ns.to_owned(),
        data_classification: "PERSONAL".to_owned(),
        is_tainted: false,
        key_version: 1,
        chunk_index: 0,
        page_number: Some(1),
        section_path_enc: Some(vec![0xAA, 0xBB]),
        char_start: Some(0),
        char_end: Some(tokens.len() as i64),
        content_enc: vec![0x01, 0x02, 0x03],
        tokens: tokens.to_owned(),
        embedding: emb,
        subject_hmac: subject_hmac.map(str::to_owned),
        blind_key_version: 1,
        expires_at,
        created_at: created_at.to_owned(),
    }
}

#[test]
fn vec0_uses_three_partition_keys_on_both_schemas() {
    register_sqlite_vec_extension().expect("register sqlite-vec");
    let dir = TestTempDir::new("vec0_3pk");
    let (vault, ephem) = open_fresh_dual_in_dir(&dir, &det_key(0x11), &det_key(0x22));

    let v_sql: String = vault
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'vec_rag_chunks'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let e_sql: String = ephem
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'ephem_vec_rag_chunks'",
            [],
            |r| r.get(0),
        )
        .unwrap();

    for (name, sql) in [("vec_rag_chunks", v_sql), ("ephem_vec_rag_chunks", e_sql)] {
        let lower = sql.to_ascii_lowercase();
        let pk_count = lower.matches("partition key").count();
        assert_eq!(
            pk_count, 3,
            "{name} must have 3 PARTITION KEYs, got SQL: {sql}"
        );
        assert!(
            lower.contains("tenant_id text partition key"),
            "{name} missing tenant_id PK"
        );
        assert!(
            lower.contains("namespace text partition key"),
            "{name} missing namespace PK"
        );
        assert!(
            lower.contains("owner_user_id text partition key"),
            "{name} missing owner_user_id PK"
        );
        assert!(lower.contains("int8[768]"), "{name} must use INT8[768]");
        assert!(
            lower.contains("distance_metric=cosine"),
            "{name} must use cosine distance"
        );
    }
}

#[test]
fn quantize_f32_to_i8_768_checks_length_and_non_finite() {
    assert!(quantize_f32_to_i8_768(&[0.0; 10]).is_err());
    let mut bad = det_f32_embedding(0);
    bad[5] = f32::NAN;
    assert!(quantize_f32_to_i8_768(&bad).is_err());
    bad[5] = f32::INFINITY;
    assert!(quantize_f32_to_i8_768(&bad).is_err());

    let q = quantize_f32_to_i8_768(&det_f32_embedding(3)).unwrap();
    assert_eq!(q.len(), EMBEDDING_DIM);
    assert!(q[3] > 0);
    assert_eq!(q[0], 0);
}

#[test]
fn fts5_rowid_anchoring_diacritics_and_integrity_check() {
    register_sqlite_vec_extension().expect("register sqlite-vec");
    let dir = TestTempDir::new("fts_anchor");
    let (vault, ephem) = open_fresh_dual_in_dir(&dir, &det_key(0x31), &det_key(0x32));
    let clock = fake_clock();
    let now = ts_at(clock.as_ref());
    let later = ts_plus(&clock, 3_600_000);
    let ctx = scoped_ctx("tnt_1", "usr_1");

    seed_tenant_and_owner(
        &vault,
        "tnt_1",
        "usr_1",
        "hmac_1",
        &now,
        &det_key(0x33),
        &det_key(0x34),
        1,
    );
    vault
        .execute(
            "INSERT INTO documents(id, tenant_id, owner_user_id, namespace, data_classification, is_tainted, source_module, filename_enc, sha256_hash, created_at)
             VALUES ('doc_1', 'tnt_1', 'usr_1', 'personal', 'PERSONAL', 0, 'test', X'01', 'sha1', ?1)",
            params![now],
        )
        .unwrap();

    // Accent-insensitive FTS5 unicode61 remove_diacritics 2.
    let rowid_v = insert_vault_rag_chunk(
        &vault,
        &ctx,
        &make_chunk(
            "chk_v1",
            "doc_1",
            "personal",
            "reunión criptográfica sobre facturación",
            det_embedding(1, 90),
            None,
            None,
            &now,
        ),
    )
    .unwrap();
    let fts_rowid_v: i64 = vault
        .query_row(
            "SELECT rowid FROM fts_rag_chunks WHERE chunk_id = 'chk_v1'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        fts_rowid_v, rowid_v,
        "FTS5 rowid must equal rag_chunks_meta.rowid_id"
    );

    let hits_no_acc =
        search_vault_fts(&vault, &ctx, "personal", "reunion criptografica", 5).unwrap();
    assert_eq!(hits_no_acc.len(), 1);
    assert_eq!(hits_no_acc[0].chunk_id, "chk_v1");

    // Ephemeral FTS5 anchoring and search.
    ephem
        .execute(
            "INSERT INTO ephem_documents(id, tenant_id, owner_user_id, source_module, subject_hmac, filename_enc, sha256_hash, expires_at, created_at)
             VALUES ('edoc_1', 'tnt_1', 'usr_1', 'test', 'sub_1', X'01', 'esha1', ?1, ?2)",
            params![later, now],
        )
        .unwrap();
    let rowid_e = insert_ephem_rag_chunk(
        &ephem,
        &ctx,
        &make_chunk(
            "chk_e1",
            "edoc_1",
            "terceros_temporal",
            "comunicación jurídica confidencial",
            det_embedding(2, 90),
            Some("sub_1"),
            Some(later.clone()),
            &now,
        ),
    )
    .unwrap();
    let fts_rowid_e: i64 = ephem
        .query_row(
            "SELECT rowid FROM ephem_fts_rag_chunks WHERE chunk_id = 'chk_e1'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(fts_rowid_e, rowid_e);
    assert_eq!(
        search_ephem_fts(&ephem, &ctx, "juridica", 5).unwrap().len(),
        1
    );

    verify_fts5_integrity(&vault, "fts_rag_chunks").expect("vault fts5 integrity");
    verify_fts5_integrity(&ephem, "ephem_fts_rag_chunks").expect("ephem fts5 integrity");
    assert!(verify_fts5_integrity(&vault, "invalid_table; DROP TABLE tenants").is_err());
}

#[test]
fn document_classification_monotonic_cascade_into_rag_chunks() {
    register_sqlite_vec_extension().expect("register sqlite-vec");
    let dir = TestTempDir::new("cascade");
    let (vault, _ephem) = open_fresh_dual_in_dir(&dir, &det_key(0x41), &det_key(0x42));
    let clock = fake_clock();
    let now = ts_at(clock.as_ref());
    let ctx = scoped_ctx("tnt_1", "usr_1");

    seed_tenant_and_owner(
        &vault,
        "tnt_1",
        "usr_1",
        "h1",
        &now,
        &det_key(0x43),
        &det_key(0x44),
        5,
    );
    vault
        .execute(
            "INSERT INTO documents(id, tenant_id, owner_user_id, namespace, data_classification, is_tainted, source_module, filename_enc, sha256_hash, created_at)
             VALUES ('doc_c', 'tnt_1', 'usr_1', 'trabajo', 'PERSONAL', 0, 'test', X'01', 'shac', ?1)",
            params![now],
        )
        .unwrap();
    insert_vault_rag_chunk(
        &vault,
        &ctx,
        &make_chunk(
            "chk_c1",
            "doc_c",
            "trabajo",
            "contrato laboral",
            det_embedding(4, 100),
            None,
            None,
            &now,
        ),
    )
    .unwrap();

    // Direct content mutation on rag_chunks_meta must fail.
    assert!(
        vault
            .execute(
                "UPDATE rag_chunks_meta SET content_enc = X'FF' WHERE chunk_id = 'chk_c1'",
                [],
            )
            .is_err()
    );

    // Monotonic upgrade PERSONAL (0) -> CONFIDENTIAL (1) on parent cascades via ON UPDATE CASCADE.
    vault
        .execute(
            "UPDATE documents SET data_classification = 'CONFIDENTIAL', is_tainted = 1 WHERE id = 'doc_c'",
            [],
        )
        .unwrap();
    let (cls, tainted): (String, i64) = vault
        .query_row(
            "SELECT data_classification, is_tainted FROM rag_chunks_meta WHERE chunk_id = 'chk_c1'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(cls, "CONFIDENTIAL");
    assert_eq!(tainted, 1);

    // Downgrade on parent document must be rejected.
    assert!(
        vault
            .execute(
                "UPDATE documents SET data_classification = 'INTERNAL' WHERE id = 'doc_c'",
                [],
            )
            .is_err()
    );
    assert!(
        vault
            .execute("UPDATE documents SET is_tainted = 0 WHERE id = 'doc_c'", [])
            .is_err()
    );
}

#[test]
fn forensic_purge_atomic_vec0_swap_wal_truncate_and_zero_sentinel_scan() {
    register_sqlite_vec_extension().expect("register sqlite-vec");
    let _ = enforce_soft_heap_limit_96_mib();
    assert_eq!(current_soft_heap_limit(), SOFT_HEAP_LIMIT_BYTES);

    let dir = TestTempDir::new("forensic_purge");
    let (vault, ephem) = open_fresh_dual_in_dir(&dir, &det_key(0x51), &det_key(0x52));
    let clock = fake_clock();
    let now = ts_at(clock.as_ref());
    let later = ts_plus(&clock, 3_600_000);
    let ctx = scoped_ctx("tnt_1", "usr_1");

    seed_tenant_and_owner(
        &vault,
        "tnt_1",
        "usr_1",
        "h1",
        &now,
        &det_key(0x53),
        &det_key(0x54),
        9,
    );

    // Forensic sentinel string that must NOT survive encrypted DB + atomic purge on disk.
    let sentinel = "ZORRO_FORENSICO_UNICO_99482716";
    let sentinel_keep = "DATO_VIGENTE_PROTEGIDO_112233";

    for doc in ["doc_del", "doc_keep"] {
        vault
            .execute(
                "INSERT INTO documents(id, tenant_id, owner_user_id, namespace, data_classification, is_tainted, source_module, filename_enc, sha256_hash, created_at)
                 VALUES (?1, 'tnt_1', 'usr_1', 'personal', 'PERSONAL', 0, 'test', X'01', 'sha', ?2)",
                params![doc, now],
            )
            .unwrap();
    }
    insert_vault_rag_chunk(
        &vault,
        &ctx,
        &make_chunk(
            "chk_del",
            "doc_del",
            "personal",
            sentinel,
            det_embedding(7, 110),
            None,
            None,
            &now,
        ),
    )
    .unwrap();
    insert_vault_rag_chunk(
        &vault,
        &ctx,
        &make_chunk(
            "chk_keep",
            "doc_keep",
            "personal",
            sentinel_keep,
            det_embedding(8, 110),
            None,
            None,
            &now,
        ),
    )
    .unwrap();

    // Delete parent document -> trigger removes FTS + vec0 row.
    vault
        .execute("DELETE FROM documents WHERE id = 'doc_del'", [])
        .unwrap();

    // Atomic vec0 swap + WAL checkpoint(TRUNCATE) busy==0 + incremental_vacuum(200).
    let stats_v = purge_vault_vec0_atomic(&vault).expect("atomic vault vec0 purge");
    assert_eq!(stats_v.busy, 0);

    // Trigger must be recreated after atomic swap.
    let trg_exists: i64 = vault
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'trigger' AND name = 'trg_rag_chunks_after_delete'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(trg_exists, 1);

    // Surviving chunk must still be searchable in both vec0 and FTS5.
    assert_eq!(
        search_vault_vec(&vault, &ctx, "personal", &det_embedding(8, 110), 5)
            .unwrap()
            .len(),
        1
    );
    assert!(
        search_vault_fts(&vault, &ctx, "personal", sentinel, 5)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        search_vault_fts(&vault, &ctx, "personal", sentinel_keep, 5)
            .unwrap()
            .len(),
        1
    );

    // Repeat atomic vec0 purge on ephemeral.
    ephem
        .execute(
            "INSERT INTO ephem_documents(id, tenant_id, owner_user_id, source_module, subject_hmac, filename_enc, sha256_hash, expires_at, created_at)
             VALUES ('edoc_del', 'tnt_1', 'usr_1', 'test', 'sub_d', X'01', 'sha', ?1, ?2)",
            params![later, now],
        )
        .unwrap();
    insert_ephem_rag_chunk(
        &ephem,
        &ctx,
        &make_chunk(
            "echk_del",
            "edoc_del",
            "terceros_temporal",
            sentinel,
            det_embedding(9, 100),
            Some("sub_d"),
            Some(later.clone()),
            &now,
        ),
    )
    .unwrap();
    ephem
        .execute("DELETE FROM ephem_documents WHERE id = 'edoc_del'", [])
        .unwrap();
    let stats_e = purge_ephem_vec0_atomic(&ephem).expect("atomic ephem vec0 purge");
    assert_eq!(stats_e.busy, 0);
    assert!(
        search_ephem_vec(&ephem, &ctx, &det_embedding(9, 100), 5)
            .unwrap()
            .is_empty()
    );

    let ckpt = wal_checkpoint_truncate(&vault, true).unwrap();
    assert_eq!(ckpt.busy, 0);
    incremental_vacuum(&vault, 200).unwrap();
    shrink_connection_memory(&vault).unwrap();
    shrink_connection_memory(&ephem).unwrap();

    drop(vault);
    drop(ephem);

    // Binary scan across .db, -wal, -shm, -journal must find ZERO plaintext sentinel bytes.
    let hits = scan_bytes_for_sentinel(dir.path(), sentinel.as_bytes());
    assert!(
        hits.is_empty(),
        "plaintext sentinel leaked in files: {hits:?}"
    );
    let hits_keep = scan_bytes_for_sentinel(dir.path(), sentinel_keep.as_bytes());
    assert!(
        hits_keep.is_empty(),
        "surviving plaintext leaked in encrypted db: {hits_keep:?}"
    );
}

proptest! {
    #[test]
    fn quantize_f32_to_i8_768_never_panics_on_finite_vectors(scale in -2.0f32..2.0f32, idx in 0usize..EMBEDDING_DIM) {
        let mut vec = vec![0.0f32; EMBEDDING_DIM];
        vec[idx] = scale;
        let q = quantize_f32_to_i8_768(&vec).expect("finite vector must quantize");
        prop_assert_eq!(q.len(), EMBEDDING_DIM);
    }
}
