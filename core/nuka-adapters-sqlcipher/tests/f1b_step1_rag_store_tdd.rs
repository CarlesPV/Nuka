#![cfg(all(feature = "bundled-sqlcipher-vendored-openssl", feature = "sqlite-vec"))]
//! Gate 1 (TDD Red) Suite for `nuka_adapters_sqlcipher::rag_store` (F1B Step 1).
//!
//! Deterministic invariants:
//! - Uses `nuka_ports::FakeClock` exclusively (zero wall-clock calls, zero SQL clock functions).
//! - Zero network calls.
//! - Real `bundled-sqlcipher-vendored-openssl` + `sqlite-vec` dual storage pool.
//! - Covers vault batch ingest (> 50 chunks), ephemeral TERCEROS isolation, FTS5 sanitization,
//!   hybrid vector+FTS5 search, expiry filtering, ScopedUserCtx isolation, and forensic delete.

mod common;

use common::{
    TestTempDir, det_f32_embedding, fake_clock, scan_bytes_for_sentinel, scoped_ctx, test_seed_a,
    ts_at, ts_plus,
};
use nuka_adapters_sqlcipher::admin_ops::init_vault_tenant;
use nuka_adapters_sqlcipher::chat_store::Page;
use nuka_adapters_sqlcipher::pool::{
    DEFAULT_HIGH_PRIORITY_CAPACITY, DEFAULT_LOW_PRIORITY_CAPACITY, DualStorageConfig,
    DualStoragePool,
};
use nuka_adapters_sqlcipher::rag_store::{
    DecryptedRagChunkRecord, DocumentSummaryRecord, HybridSearchHits, IngestChunkPrepared,
    IngestDocumentInput, RAG_LOW_PRIORITY_BATCH_SIZE, delete_document_forensic,
    hybrid_search_encrypted, ingest_document_encrypted, list_documents_scoped, sanitize_fts5_query,
};
use nuka_adapters_sqlcipher::vector_fts::verify_fts5_integrity;
use nuka_domain::DataClassification;
use rusqlite::params;

const TENANT_A: &str = "tnt_rag_a";
const TENANT_B: &str = "tnt_rag_b";
const OWNER_A: &str = "usr_rag_owner_a";
const USER_B: &str = "usr_rag_user_b";
const OWNER_B: &str = "usr_rag_owner_b";

fn f32_arr_768(dominant_dim: usize) -> [f32; 768] {
    let v = det_f32_embedding(dominant_dim);
    let mut arr = [0.0f32; 768];
    arr.copy_from_slice(&v);
    arr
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
    let cfg = DualStorageConfig {
        vault_path: dir.join("nuka_vault.db"),
        header_path: dir.join("vault_header.json"),
        ephemeral_path: dir.join("nuka_ephemeral.db"),
        tenant_id: TENANT_A.to_owned(),
        high_priority_capacity: DEFAULT_HIGH_PRIORITY_CAPACITY,
        low_priority_capacity: DEFAULT_LOW_PRIORITY_CAPACITY,
    };
    let pool = DualStoragePool::open_or_init(cfg, &seed, clock.clone()).expect("open dual pool");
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
             VALUES (?1, ?2, 'hmac_user_b', X'01', 'MEMBER', 1, ?3);",
            params![USER_B, TENANT_A, now],
        )?;
        Ok(())
    })
    .expect("seed user B");

    (dir, clock, seed, pool)
}

fn make_chunk(chunk_id: &str, idx: i64, content: &str, dim: usize) -> IngestChunkPrepared {
    IngestChunkPrepared {
        chunk_id: chunk_id.to_owned(),
        chunk_index: idx,
        page_number: Some((idx / 10) + 1),
        section_path: Some("Section A".to_owned()),
        char_start: Some(idx * 100),
        char_end: Some(idx * 100 + content.len() as i64),
        content: content.to_owned(),
        embedding: f32_arr_768(dim),
    }
}

#[test]
fn batch_size_constant_and_fts5_sanitizer_strip_syntax_operators() {
    assert_eq!(RAG_LOW_PRIORITY_BATCH_SIZE, 50);

    let sanitized = sanitize_fts5_query(r#"foo:bar (OR) NEAR/3 "baz"* NOT secret AND alpha"#);
    assert!(!sanitized.contains('*'));
    assert!(!sanitized.contains('('));
    assert!(!sanitized.contains(')'));
    assert!(!sanitized.contains(':'));
    assert!(!sanitized.contains(" NEAR"));
    assert!(!sanitized.contains(" NOT "));
    assert!(!sanitized.contains(" AND "));
    assert!(!sanitized.contains(" OR "));
    assert!(sanitized.contains("\"foo\"") || sanitized.contains("\"bar\""));
}

#[test]
fn vault_ingest_confidential_forces_taint_encrypts_at_rest_and_batches_over_50_chunks() {
    let (dir, clock, seed, pool) = setup_pool("vault_batch65");
    let ctx = scoped_ctx(TENANT_A, OWNER_A);

    let sentinel = "SENSITIVE_RAG_SENTINEL_PAYLOAD_9941";
    let chunks: Vec<IngestChunkPrepared> = (0..65)
        .map(|i| {
            make_chunk(
                &format!("chk_batch_{i:03}"),
                i,
                &format!("Chunk {i} contains {sentinel} technical alpha"),
                (i as usize) % 64,
            )
        })
        .collect();

    let doc_input = IngestDocumentInput {
        document_id: Some("doc_batch_65".to_owned()),
        namespace: "trabajo".to_owned(),
        data_classification: DataClassification::Confidential,
        is_tainted: false, // CONFIDENTIAL must force is_tainted = true
        source_module: "rag_upload".to_owned(),
        filename: "report_confidential.md".to_owned(),
        sha256_hash: "a".repeat(64),
        subject_hmac: None,
        blind_key_version: 1,
        expires_at: None,
    };

    let summary: DocumentSummaryRecord =
        ingest_document_encrypted(&pool, &ctx, &seed, clock.as_ref(), &doc_input, &chunks)
            .expect("ingest 65 chunks in vault");
    assert_eq!(summary.document_id, "doc_batch_65");
    assert_eq!(summary.chunk_count, 65);
    assert!(
        summary.is_tainted,
        "CONFIDENTIAL must force is_tainted = true"
    );
    assert!(!summary.is_ephemeral);

    let counts: (i64, i64, i64) = pool
        .read_vault_interactive(|conn| {
            let meta: i64 = conn.query_row(
                "SELECT COUNT(*) FROM rag_chunks_meta WHERE document_id = 'doc_batch_65';",
                [],
                |r| r.get(0),
            )?;
            let vec: i64 =
                conn.query_row("SELECT COUNT(*) FROM vec_rag_chunks;", [], |r| r.get(0))?;
            let fts: i64 =
                conn.query_row("SELECT COUNT(*) FROM fts_rag_chunks;", [], |r| r.get(0))?;
            Ok((meta, vec, fts))
        })
        .expect("count ingested vault rows");
    assert_eq!(counts, (65, 65, 65));

    // Sentinel plaintext must not appear anywhere on disk inside vault db/wal files.
    let hits = scan_bytes_for_sentinel(dir.path(), sentinel.as_bytes());
    assert!(hits.is_empty(), "plaintext leaked on disk: {hits:?}");
}

#[test]
fn terceros_ingest_uses_ephemeral_only_and_fails_closed_without_hmac_or_expiry() {
    let (_dir, clock, seed, pool) = setup_pool("terceros_ephem");
    let ctx = scoped_ctx(TENANT_A, OWNER_A);
    let chunk = vec![make_chunk("chk_t1", 0, "Third party invoice note", 3)];

    // Missing subject_hmac must fail closed.
    let missing_hmac = IngestDocumentInput {
        document_id: Some("doc_ter_bad1".to_owned()),
        namespace: "terceros_temporal".to_owned(),
        data_classification: DataClassification::Terceros,
        is_tainted: true,
        source_module: "mail_ingest".to_owned(),
        filename: "invoice.pdf".to_owned(),
        sha256_hash: "b".repeat(64),
        subject_hmac: None,
        blind_key_version: 1,
        expires_at: Some(ts_plus(clock.as_ref(), 3_600_000)),
    };
    assert!(
        ingest_document_encrypted(&pool, &ctx, &seed, clock.as_ref(), &missing_hmac, &chunk)
            .is_err()
    );

    // Missing expires_at must fail closed.
    let missing_exp = IngestDocumentInput {
        subject_hmac: Some("hmac_subj_1".to_owned()),
        expires_at: None,
        ..missing_hmac.clone()
    };
    assert!(
        ingest_document_encrypted(&pool, &ctx, &seed, clock.as_ref(), &missing_exp, &chunk)
            .is_err()
    );

    // Valid TERCEROS ingest goes strictly to nuka_ephemeral.db.
    let valid = IngestDocumentInput {
        document_id: Some("doc_ter_ok".to_owned()),
        subject_hmac: Some("hmac_subj_1".to_owned()),
        expires_at: Some(ts_plus(clock.as_ref(), 3_600_000)),
        ..missing_hmac
    };
    let summary = ingest_document_encrypted(&pool, &ctx, &seed, clock.as_ref(), &valid, &chunk)
        .expect("terceros ephemeral ingest");
    assert!(summary.is_ephemeral);
    assert!(summary.is_tainted);
    assert_eq!(summary.namespace, "terceros_temporal");

    let vault_rows: i64 = pool
        .read_vault_interactive(|conn| {
            let docs: i64 = conn.query_row(
                "SELECT COUNT(*) FROM documents WHERE id = 'doc_ter_ok';",
                [],
                |r| r.get(0),
            )?;
            let chunks_cnt: i64 = conn.query_row(
                "SELECT COUNT(*) FROM rag_chunks_meta WHERE document_id = 'doc_ter_ok';",
                [],
                |r| r.get(0),
            )?;
            Ok(docs + chunks_cnt)
        })
        .expect("count vault rows");
    assert_eq!(vault_rows, 0, "TERCEROS must never write to nuka_vault.db");

    let ephem_rows: i64 = pool
        .with_ephemeral(|conn| {
            Ok(conn.query_row(
                "SELECT COUNT(*) FROM ephem_rag_chunks_meta WHERE document_id = 'doc_ter_ok';",
                [],
                |r| r.get(0),
            )?)
        })
        .expect("count ephemeral rows");
    assert_eq!(ephem_rows, 1);
}

#[test]
fn hybrid_search_enforces_scope_isolation_fts_sanitization_and_expiry() {
    let (_dir, clock, seed, pool) = setup_pool("hybrid_scope");
    let ctx_a = scoped_ctx(TENANT_A, OWNER_A);
    let ctx_b_user = scoped_ctx(TENANT_A, USER_B);
    let ctx_b_tenant = scoped_ctx(TENANT_B, OWNER_B);

    // Vault document owned by A.
    ingest_document_encrypted(
        &pool,
        &ctx_a,
        &seed,
        clock.as_ref(),
        &IngestDocumentInput {
            document_id: Some("doc_vault_a".to_owned()),
            namespace: "personal".to_owned(),
            data_classification: DataClassification::Personal,
            is_tainted: false,
            source_module: "upload".to_owned(),
            filename: "manual_alpha.md".to_owned(),
            sha256_hash: "c".repeat(64),
            subject_hmac: None,
            blind_key_version: 1,
            expires_at: None,
        },
        &[make_chunk(
            "chk_va_1",
            0,
            "foo bar quantum encryption guide",
            7,
        )],
    )
    .expect("ingest vault doc");

    // Ephemeral document with 1h expiry owned by A.
    ingest_document_encrypted(
        &pool,
        &ctx_a,
        &seed,
        clock.as_ref(),
        &IngestDocumentInput {
            document_id: Some("doc_ephem_a".to_owned()),
            namespace: "terceros_temporal".to_owned(),
            data_classification: DataClassification::Terceros,
            is_tainted: true,
            source_module: "mail".to_owned(),
            filename: "temp_note.txt".to_owned(),
            sha256_hash: "d".repeat(64),
            subject_hmac: Some("hmac_exp".to_owned()),
            blind_key_version: 1,
            expires_at: Some(ts_plus(clock.as_ref(), 3_600_000)),
        },
        &[make_chunk(
            "chk_ea_1",
            0,
            "foo bar ephemeral ticket note",
            7,
        )],
    )
    .expect("ingest ephem doc");

    let q_emb = f32_arr_768(7);
    let ns = vec!["personal".to_owned()];

    // Special FTS5 punctuation query must not error and must hit both vault & ephemeral.
    let hits: HybridSearchHits = hybrid_search_encrypted(
        &pool,
        &ctx_a,
        &seed,
        clock.as_ref(),
        &ns,
        true,
        r#"foo:bar (OR) * "quantum""#,
        &q_emb,
        10,
    )
    .expect("hybrid search for owner A");
    assert!(hits.vec_ids.contains(&"chk_va_1".to_owned()));
    assert!(hits.vec_ids.contains(&"chk_ea_1".to_owned()));
    assert!(hits.fts_ids.contains(&"chk_va_1".to_owned()));
    assert!(hits.top_vec_distance.is_some());
    let va_rec: &DecryptedRagChunkRecord = hits.chunks.get("chk_va_1").expect("decrypted chunk");
    assert_eq!(va_rec.document_title, "manual_alpha.md");
    assert!(!va_rec.is_ephemeral);

    // Same-tenant User B and other-tenant Owner B see 0 hits and cannot list/delete.
    for other_ctx in [&ctx_b_user, &ctx_b_tenant] {
        let other_hits = hybrid_search_encrypted(
            &pool,
            other_ctx,
            &seed,
            clock.as_ref(),
            &ns,
            true,
            "foo",
            &q_emb,
            10,
        )
        .expect("hybrid search for other ctx");
        assert!(other_hits.vec_ids.is_empty());
        assert!(other_hits.fts_ids.is_empty());
        assert!(other_hits.chunks.is_empty());

        let other_list: Page<DocumentSummaryRecord> =
            list_documents_scoped(&pool, other_ctx, &seed, true, None, 50)
                .expect("list docs other ctx");
        assert!(other_list.items.is_empty());

        let deleted =
            delete_document_forensic(&pool, other_ctx, &seed, clock.as_ref(), "doc_vault_a")
                .expect("delete other ctx");
        assert!(!deleted, "cross-user delete must return false");
    }

    // Advance FakeClock past ephemeral expiry (2h) -> ephemeral chunk filtered out.
    let _ = clock.advance_millis(7_200_000);
    let after_exp = hybrid_search_encrypted(
        &pool,
        &ctx_a,
        &seed,
        clock.as_ref(),
        &ns,
        true,
        "foo",
        &q_emb,
        10,
    )
    .expect("hybrid search after expiry");
    assert!(after_exp.chunks.contains_key("chk_va_1"));
    assert!(
        !after_exp.chunks.contains_key("chk_ea_1"),
        "expired ephemeral chunk must be excluded"
    );
}

#[test]
fn delete_document_forensic_rebuilds_vec0_passes_fts5_integrity_and_audits_zero_pii() {
    let (_dir, clock, seed, pool) = setup_pool("forensic_del");
    let ctx = scoped_ctx(TENANT_A, OWNER_A);

    ingest_document_encrypted(
        &pool,
        &ctx,
        &seed,
        clock.as_ref(),
        &IngestDocumentInput {
            document_id: Some("doc_keep".to_owned()),
            namespace: "personal".to_owned(),
            data_classification: DataClassification::Personal,
            is_tainted: false,
            source_module: "upload".to_owned(),
            filename: "keep_me.md".to_owned(),
            sha256_hash: "e".repeat(64),
            subject_hmac: None,
            blind_key_version: 1,
            expires_at: None,
        },
        &[make_chunk("chk_keep", 0, "surviving safe knowledge", 11)],
    )
    .expect("ingest keep doc");

    ingest_document_encrypted(
        &pool,
        &ctx,
        &seed,
        clock.as_ref(),
        &IngestDocumentInput {
            document_id: Some("doc_purge".to_owned()),
            namespace: "personal".to_owned(),
            data_classification: DataClassification::Internal,
            is_tainted: false,
            source_module: "upload".to_owned(),
            filename: "TOP_SECRET_FILENAME_XYZ.pdf".to_owned(),
            sha256_hash: "f".repeat(64),
            subject_hmac: None,
            blind_key_version: 1,
            expires_at: None,
        },
        &[make_chunk("chk_purge", 0, "PRIVATE_CONTENT_XYZ", 11)],
    )
    .expect("ingest purge doc");

    let deleted = delete_document_forensic(&pool, &ctx, &seed, clock.as_ref(), "doc_purge")
        .expect("forensic delete");
    assert!(deleted);

    let deleted_again = delete_document_forensic(&pool, &ctx, &seed, clock.as_ref(), "doc_purge")
        .expect("second delete");
    assert!(!deleted_again);

    pool.write_high_priority_sync(|conn| verify_fts5_integrity(conn, "fts_rag_chunks"))
        .expect("fts5 integrity check passes after forensic delete");

    let hits = hybrid_search_encrypted(
        &pool,
        &ctx,
        &seed,
        clock.as_ref(),
        &["personal".to_owned()],
        false,
        "knowledge",
        &f32_arr_768(11),
        10,
    )
    .expect("search surviving doc after vec0 rebuild");
    assert!(hits.chunks.contains_key("chk_keep"));
    assert!(!hits.chunks.contains_key("chk_purge"));

    let audit_rows: Vec<(String, String)> = pool
        .read_vault_interactive(|conn| {
            let mut stmt = conn.prepare(
                "SELECT event_type, technical_metadata_json FROM security_audit_logs
                 WHERE tenant_id = ?1 AND event_type = 'RAG_DOCUMENT_DELETED';",
            )?;
            let rows = stmt.query_map(params![TENANT_A], |r| Ok((r.get(0)?, r.get(1)?)))?;
            Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        })
        .expect("read audit log");
    assert_eq!(audit_rows.len(), 1);
    assert!(!audit_rows[0].1.contains("TOP_SECRET_FILENAME_XYZ"));
    assert!(!audit_rows[0].1.contains("PRIVATE_CONTENT_XYZ"));
}
