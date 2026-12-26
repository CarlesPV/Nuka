#![cfg(all(feature = "bundled-sqlcipher-vendored-openssl", feature = "sqlite-vec"))]
//! Gate 1 (TDD Red) Suite 1: Persistence Test #2 - Schema invariants, CHECKs,
//! triggers, composite keys, Tenant #2 audit seal sentinel 0, ScopedUserCtx isolation,
//! after_connect PRAGMAs, and soft_heap_limit64(96 MiB).

mod common;

use std::collections::BTreeSet;

use common::{
    TestTempDir, count_tables, det_key, fake_clock, open_fresh_dual_in_dir,
    open_fresh_ephemeral_file, open_fresh_vault_file, scoped_ctx, seed_tenant_and_owner, ts_at,
    ts_plus,
};
use nuka_adapters_sqlcipher::error::StorageError;
use nuka_adapters_sqlcipher::ffi::{
    SOFT_HEAP_LIMIT_BYTES, current_soft_heap_limit, enforce_soft_heap_limit_96_mib,
    register_sqlite_vec_extension,
};
use nuka_adapters_sqlcipher::migrations::{
    REQUIRED_EPHEMERAL_TRIGGERS, REQUIRED_VAULT_TRIGGERS, SCHEMA_USER_VERSION,
    apply_ephemeral_migrations, apply_vault_migrations, verify_schema_version_skew,
};
use nuka_adapters_sqlcipher::pragmas::{
    CIPHER_PAGE_SIZE, ConnectionRole, TOTAL_CACHE_BUDGET_KIB, apply_after_connect_pragmas,
    format_rfc3339_from_millis,
};
use nuka_adapters_sqlcipher::vector_fts::{
    RagChunkInput, insert_vault_rag_chunk, search_vault_fts, search_vault_vec,
};
use rusqlite::{Connection, params};

const ZERO_MAC_64: &str = "0000000000000000000000000000000000000000000000000000000000000000";

const EXPECTED_VAULT_TABLES: &[&str] = &[
    "tenants",
    "users",
    "tenant_keys",
    "devices",
    "sessions",
    "conversations",
    "messages",
    "user_profile_memories",
    "documents",
    "rag_chunks_meta",
    "vec_rag_chunks",
    "fts_rag_chunks",
    "mcp_servers_registry",
    "user_context_rules",
    "meeting_consent_records",
    "action_message_queue",
    "async_jobs_and_outbox",
    "audit_epoch_seals",
    "security_audit_logs",
    "l3_broker_credentials",
    "rgpd_erasure_tombstones",
    "subject_links",
    "vault_confidential_jobs",
];

const EXPECTED_EPHEMERAL_TABLES: &[&str] = &[
    "ephem_conversations",
    "ephem_messages",
    "ephem_documents",
    "ephem_rag_chunks_meta",
    "ephem_vec_rag_chunks",
    "ephem_fts_rag_chunks",
    "ephem_action_message_queue",
    "ephem_async_jobs",
];

const EXPECTED_VAULT_INDEXES: &[&str] = &[
    "idx_sessions_device_exp",
    "idx_sessions_family",
    "idx_conversations_tenant_upd",
    "idx_messages_conv_created",
    "idx_memories_tenant_verified",
    "idx_documents_tenant_ns_exp",
    "idx_documents_subject_hmac",
    "idx_rag_chunks_doc",
    "idx_rag_chunks_tenant_ns",
    "idx_rules_tenant_user",
    "idx_meeting_consent_tenant_exp",
    "idx_action_queue_tenant_status",
    "idx_action_queue_target",
    "idx_async_jobs_tenant_cat_st",
    "idx_async_jobs_lease",
    "idx_async_jobs_exp",
    "idx_conf_jobs_tenant_st",
    "idx_conf_jobs_lease",
    "idx_conf_jobs_exp",
    "idx_audit_logs_tenant_ts",
    "idx_audit_seals_tenant",
    "idx_subject_links_lookup",
];

const EXPECTED_EPHEMERAL_INDEXES: &[&str] = &[
    "idx_ephem_conv_tenant_exp",
    "idx_ephem_conv_subject",
    "idx_ephem_msg_conv_ts",
    "idx_ephem_msg_subject",
    "idx_ephem_doc_exp",
    "idx_ephem_doc_subject",
    "idx_ephem_rag_doc",
    "idx_ephem_rag_exp",
    "idx_ephem_act_status",
    "idx_ephem_act_target",
    "idx_ephem_jobs_cat_st",
    "idx_ephem_jobs_lease",
];

fn list_names(conn: &Connection, obj_type: &str) -> BTreeSet<String> {
    let mut stmt = conn
        .prepare("SELECT name FROM sqlite_master WHERE type = ?1 AND name NOT LIKE 'sqlite_%'")
        .expect("prepare sqlite_master query");
    stmt.query_map([obj_type], |r| r.get::<_, String>(0))
        .expect("query sqlite_master")
        .map(|r| r.expect("row"))
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn insert_valid_action(
    conn: &Connection,
    table: &str,
    id: &str,
    wake_id: &str,
    tenant_id: &str,
    owner_user_id: &str,
    nonce: &[u8],
    created_at: &str,
    expires_at: &str,
    extra_tool: &str,
    classification_col_val: Option<&str>,
    is_tainted: Option<i64>,
) -> rusqlite::Result<usize> {
    if table == "action_message_queue" {
        conn.execute(
            "INSERT INTO action_message_queue(
                id, wake_id, tenant_id, owner_user_id, data_classification, is_tainted,
                source_module, risk_level, sender_or_target_hmac, sender_or_target_enc,
                target_ascii_punycode, detected_language, tool_name,
                original_canonical_args_sha256, canonical_args_enc, payload_input_enc,
                challenge_nonce, status, created_at, expires_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'pack-personal', 'L3', 'hmac', X'01',
                      'example.test', 'es', ?7, 'sha', X'02', X'03', ?8, 'PENDING_REVIEW', ?9, ?10)",
            params![
                id,
                wake_id,
                tenant_id,
                owner_user_id,
                classification_col_val.unwrap_or("PERSONAL"),
                is_tainted.unwrap_or(0),
                extra_tool,
                nonce,
                created_at,
                expires_at
            ],
        )
    } else {
        conn.execute(
            "INSERT INTO ephem_action_message_queue(
                id, wake_id, tenant_id, owner_user_id, data_classification,
                source_module, risk_level, sender_or_target_hmac, sender_or_target_enc,
                target_ascii_punycode, detected_language, tool_name,
                original_canonical_args_sha256, canonical_args_enc, payload_input_enc,
                challenge_nonce, status, created_at, expires_at
            ) VALUES (?1, ?2, ?3, ?4, 'TERCEROS', 'pack-personal', 'L3', 'hmac', X'01',
                      'example.test', 'es', ?5, 'sha', X'02', X'03', ?6, 'PENDING_REVIEW', ?7, ?8)",
            params![
                id,
                wake_id,
                tenant_id,
                owner_user_id,
                extra_tool,
                nonce,
                created_at,
                expires_at
            ],
        )
    }
}

#[test]
fn schema_tables_triggers_indexes_and_user_version_exact() {
    register_sqlite_vec_extension().expect("register sqlite-vec");
    let dir = TestTempDir::new("schema_exact");
    let (vault, ephem) = open_fresh_dual_in_dir(&dir, &det_key(0x11), &det_key(0x22));

    let v_ver: i32 = vault
        .query_row("PRAGMA user_version;", [], |r| r.get(0))
        .unwrap();
    let e_ver: i32 = ephem
        .query_row("PRAGMA user_version;", [], |r| r.get(0))
        .unwrap();
    assert_eq!(v_ver, SCHEMA_USER_VERSION);
    assert_eq!(e_ver, SCHEMA_USER_VERSION);
    assert_eq!(v_ver, 1);
    verify_schema_version_skew(&vault, &ephem).expect("matching user_version=1");

    // 21 tables + 2 virtual tables = 23 logical tables in vault.
    assert_eq!(count_tables(&vault), 23);
    let vault_tables = list_names(&vault, "table");
    for t in EXPECTED_VAULT_TABLES {
        assert!(vault_tables.contains(*t), "missing vault table: {t}");
    }

    // 6 tables + 2 virtual tables = 8 logical tables in ephemeral.
    assert_eq!(count_tables(&ephem), 8);
    let ephem_tables = list_names(&ephem, "table");
    for t in EXPECTED_EPHEMERAL_TABLES {
        assert!(ephem_tables.contains(*t), "missing ephemeral table: {t}");
    }

    // Exact 15 triggers in vault, 4 triggers in ephemeral.
    let v_triggers = list_names(&vault, "trigger");
    assert_eq!(REQUIRED_VAULT_TRIGGERS.len(), 15);
    assert_eq!(v_triggers.len(), 15);
    for trg in REQUIRED_VAULT_TRIGGERS {
        assert!(v_triggers.contains(*trg), "missing vault trigger: {trg}");
    }

    let e_triggers = list_names(&ephem, "trigger");
    assert_eq!(REQUIRED_EPHEMERAL_TRIGGERS.len(), 4);
    assert_eq!(e_triggers.len(), 4);
    for trg in REQUIRED_EPHEMERAL_TRIGGERS {
        assert!(
            e_triggers.contains(*trg),
            "missing ephemeral trigger: {trg}"
        );
    }

    // All 22 vault indexes and all 11 ephemeral explicit indexes.
    let v_indexes = list_names(&vault, "index");
    for idx in EXPECTED_VAULT_INDEXES {
        assert!(v_indexes.contains(*idx), "missing vault index: {idx}");
    }
    let e_indexes = list_names(&ephem, "index");
    for idx in EXPECTED_EPHEMERAL_INDEXES {
        assert!(e_indexes.contains(*idx), "missing ephemeral index: {idx}");
    }

    // Ephemeral schema has zero foreign keys pointing outside ephem_*.
    for t in EXPECTED_EPHEMERAL_TABLES {
        if t.contains("_vec_") || t.contains("_fts_") {
            continue;
        }
        let mut stmt = ephem
            .prepare(&format!("PRAGMA foreign_key_list({t});"))
            .expect("fk list");
        let refs: Vec<String> = stmt
            .query_map([], |r| r.get::<_, String>(2))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        for ref_table in refs {
            assert!(
                ref_table.starts_with("ephem_"),
                "ephemeral table {t} must not reference vault table {ref_table}"
            );
        }
    }

    // Migrations must be idempotent if called again.
    apply_vault_migrations(&vault).expect("idempotent vault migration");
    apply_ephemeral_migrations(&ephem).expect("idempotent ephem migration");
}

#[test]
fn schema_version_skew_is_rejected() {
    let dir = TestTempDir::new("schema_skew");
    let (vault, ephem) = open_fresh_dual_in_dir(&dir, &det_key(0x13), &det_key(0x23));
    ephem.execute_batch("PRAGMA user_version = 2;").unwrap();
    let err = verify_schema_version_skew(&vault, &ephem).unwrap_err();
    assert!(
        matches!(
            err,
            StorageError::SchemaVersionSkew {
                vault: 1,
                ephemeral: 2
            }
        ),
        "unexpected error: {err:?}"
    );
}

#[test]
fn after_connect_pragmas_and_soft_heap_limit_96_mib() {
    assert_eq!(CIPHER_PAGE_SIZE, 16_384);
    assert_eq!(TOTAL_CACHE_BUDGET_KIB, 72_000);
    assert_eq!(SOFT_HEAP_LIMIT_BYTES, 96 * 1024 * 1024);

    assert_eq!(ConnectionRole::VaultWriter.cache_kib(), -8_000);
    assert_eq!(ConnectionRole::VaultInteractiveReader.cache_kib(), -8_000);
    assert_eq!(ConnectionRole::VaultRagReader.cache_kib(), -40_000);
    assert_eq!(ConnectionRole::Ephemeral.cache_kib(), -16_000);
    assert_eq!(ConnectionRole::VaultWriter.synchronous_mode(), "FULL");
    assert_eq!(
        ConnectionRole::VaultInteractiveReader.synchronous_mode(),
        "FULL"
    );
    assert_eq!(ConnectionRole::VaultRagReader.synchronous_mode(), "FULL");
    assert_eq!(ConnectionRole::Ephemeral.synchronous_mode(), "NORMAL");
    assert!(!ConnectionRole::VaultWriter.is_read_only());
    assert!(ConnectionRole::VaultInteractiveReader.is_read_only());
    assert!(ConnectionRole::VaultRagReader.is_read_only());
    assert!(!ConnectionRole::Ephemeral.is_read_only());

    let prev = enforce_soft_heap_limit_96_mib();
    let _ = prev;
    assert_eq!(current_soft_heap_limit(), SOFT_HEAP_LIMIT_BYTES);

    let dir = TestTempDir::new("pragmas");
    let vault_path = dir.join("nuka_vault.db");
    let ephem_path = dir.join("nuka_ephemeral.db");
    let vault = open_fresh_vault_file(&vault_path, &det_key(0x31)).unwrap();
    let ephem = open_fresh_ephemeral_file(&ephem_path, &det_key(0x32)).unwrap();

    let v_cipher: String = vault
        .query_row("PRAGMA cipher_version;", [], |r| r.get(0))
        .unwrap();
    assert!(!v_cipher.trim().is_empty());
    let v_page: String = vault
        .query_row("PRAGMA cipher_page_size;", [], |r| r.get(0))
        .unwrap();
    assert_eq!(v_page, "16384");
    let v_auto_vac: i64 = vault
        .query_row("PRAGMA auto_vacuum;", [], |r| r.get(0))
        .unwrap();
    assert_eq!(v_auto_vac, 2);
    let v_temp: i64 = vault
        .query_row("PRAGMA temp_store;", [], |r| r.get(0))
        .unwrap();
    assert_eq!(v_temp, 2);
    let v_fk: i64 = vault
        .query_row("PRAGMA foreign_keys;", [], |r| r.get(0))
        .unwrap();
    assert_eq!(v_fk, 1);
    let v_sync: i64 = vault
        .query_row("PRAGMA synchronous;", [], |r| r.get(0))
        .unwrap();
    assert_eq!(v_sync, 2); // FULL
    let v_jm: String = vault
        .query_row("PRAGMA journal_mode;", [], |r| r.get(0))
        .unwrap();
    assert_eq!(v_jm.to_ascii_lowercase(), "wal");
    let v_sec: i64 = vault
        .query_row("PRAGMA secure_delete;", [], |r| r.get(0))
        .unwrap();
    assert_eq!(v_sec, 1);

    let e_sync: i64 = ephem
        .query_row("PRAGMA synchronous;", [], |r| r.get(0))
        .unwrap();
    assert_eq!(e_sync, 1); // NORMAL
    let e_cache: i64 = ephem
        .query_row("PRAGMA cache_size;", [], |r| r.get(0))
        .unwrap();
    assert_eq!(e_cache, -16_000);

    // Read-only role enforces query_only=ON.
    let ro = Connection::open(&vault_path).unwrap();
    apply_after_connect_pragmas(&ro, &det_key(0x31), ConnectionRole::VaultRagReader, false)
        .unwrap();
    let ro_cache: i64 = ro
        .query_row("PRAGMA cache_size;", [], |r| r.get(0))
        .unwrap();
    assert_eq!(ro_cache, -40_000);
    let qo: i64 = ro
        .query_row("PRAGMA query_only;", [], |r| r.get(0))
        .unwrap();
    assert_eq!(qo, 1);
    assert!(ro.execute("DELETE FROM tenants;", []).is_err());

    // RFC 3339 deterministic formatting check.
    assert_eq!(
        format_rfc3339_from_millis(0).unwrap(),
        "1970-01-01T00:00:00.000Z"
    );
}

#[test]
fn users_last_owner_and_tenant_keys_checks() {
    let dir = TestTempDir::new("owner_keys");
    let (vault, _ephem) = open_fresh_dual_in_dir(&dir, &det_key(0x41), &det_key(0x42));
    let clock = fake_clock();
    let now = ts_at(clock.as_ref());
    let later = ts_plus(&clock, 86_400_000);
    let earlier = ts_plus(&clock, -1_000);

    seed_tenant_and_owner(
        &vault,
        "tnt_1",
        "usr_owner_1",
        "hmac_o1",
        &now,
        &det_key(0x50),
        &det_key(0x51),
        1,
    );

    // Last active OWNER cannot be degraded, deactivated, or deleted.
    assert!(
        vault
            .execute(
                "UPDATE users SET role = 'MEMBER' WHERE id = 'usr_owner_1'",
                []
            )
            .is_err()
    );
    assert!(
        vault
            .execute("UPDATE users SET active = 0 WHERE id = 'usr_owner_1'", [])
            .is_err()
    );
    assert!(
        vault
            .execute("DELETE FROM users WHERE id = 'usr_owner_1'", [])
            .is_err()
    );

    // Adding a second OWNER allows demoting the first.
    vault
        .execute(
            "INSERT INTO users(id, tenant_id, username_hmac, display_name_enc, role, active, created_at)
             VALUES ('usr_owner_2', 'tnt_1', 'hmac_o2', X'01', 'OWNER', 1, ?1)",
            params![now],
        )
        .unwrap();
    vault
        .execute(
            "UPDATE users SET role = 'ADMIN' WHERE id = 'usr_owner_1'",
            [],
        )
        .unwrap();
    // Now usr_owner_2 is last active OWNER -> cannot be deleted.
    assert!(
        vault
            .execute("DELETE FROM users WHERE id = 'usr_owner_2'", [])
            .is_err()
    );

    // tenant_keys LOOKUP_ONLY requires expires_at IS NOT NULL and expires_at > created_at.
    assert!(
        vault
            .execute(
                "INSERT INTO tenant_keys(tenant_id, key_version, key_purpose, wrapped_dek_enc, kdf_params_json, expires_at, created_at)
                 VALUES ('tnt_1', 2, 'BLIND_INDEX_LOOKUP_ONLY', X'01', '{}', NULL, ?1)",
                params![now],
            )
            .is_err()
    );
    assert!(
        vault
            .execute(
                "INSERT INTO tenant_keys(tenant_id, key_version, key_purpose, wrapped_dek_enc, kdf_params_json, expires_at, created_at)
                 VALUES ('tnt_1', 2, 'BLIND_INDEX_LOOKUP_ONLY', X'01', '{}', ?1, ?2)",
                params![earlier, now],
            )
            .is_err()
    );
    vault
        .execute(
            "INSERT INTO tenant_keys(tenant_id, key_version, key_purpose, wrapped_dek_enc, kdf_params_json, expires_at, created_at)
             VALUES ('tnt_1', 2, 'BLIND_INDEX_LOOKUP_ONLY', X'01', '{}', ?1, ?2)",
            params![later, now],
        )
        .unwrap();

    // CRL max_age_days > 30 requires crl_policy_sig_es256.
    assert!(
        vault
            .execute(
                "UPDATE tenants SET crl_max_age_days = 60, crl_policy_sig_es256 = NULL WHERE id = 'tnt_1'",
                [],
            )
            .is_err()
    );
    vault
        .execute(
            "UPDATE tenants SET crl_max_age_days = 60, crl_policy_sig_es256 = X'3044' WHERE id = 'tnt_1'",
            [],
        )
        .unwrap();
}

#[test]
fn devices_taint_monotonic_and_profile_quarantine_checks() {
    let dir = TestTempDir::new("devices_taint");
    let (vault, _ephem) = open_fresh_dual_in_dir(&dir, &det_key(0x61), &det_key(0x62));
    let clock = fake_clock();
    let now = ts_at(clock.as_ref());

    seed_tenant_and_owner(
        &vault,
        "tnt_1",
        "usr_1",
        "hmac_u1",
        &now,
        &det_key(0x63),
        &det_key(0x64),
        10,
    );

    // SOFTWARE_AUDIT cannot claim VERIFIED_OFFLINE_CRL.
    assert!(
        vault
            .execute(
                "INSERT INTO devices(id, tenant_id, user_id, device_name_enc, platform, signing_alg, device_pubkey_spki, hardware_attestation_tier, crl_verification_status, created_at)
                 VALUES ('dev_bad', 'tnt_1', 'usr_1', X'01', 'android', 'ES256_DER_LOW_S', X'02', 'SOFTWARE_AUDIT', 'VERIFIED_OFFLINE_CRL', ?1)",
                params![now],
            )
            .is_err()
    );
    // Non-wyoming without SPKI rejected.
    assert!(
        vault
            .execute(
                "INSERT INTO devices(id, tenant_id, user_id, device_name_enc, platform, signing_alg, device_pubkey_spki, hardware_attestation_tier, created_at)
                 VALUES ('dev_nospki', 'tnt_1', 'usr_1', X'01', 'android', 'ES256_DER_LOW_S', NULL, 'STRONGBOX', ?1)",
                params![now],
            )
            .is_err()
    );
    // Valid wyoming LAN satellite accepted.
    vault
        .execute(
            "INSERT INTO devices(id, tenant_id, user_id, device_name_enc, platform, signing_alg, device_pubkey_spki, hardware_attestation_tier, created_at)
             VALUES ('dev_wyoming', 'tnt_1', 'usr_1', X'01', 'wyoming', 'NONE_LAN_SATELLITE', NULL, 'SOFTWARE_AUDIT', ?1)",
            params![now],
        )
        .unwrap();

    // CONFIDENTIAL conversation requires is_tainted=1; taint cannot downgrade.
    assert!(
        vault
            .execute(
                "INSERT INTO conversations(id, tenant_id, user_id, data_classification, is_tainted, created_at, updated_at)
                 VALUES ('conv_vlt_bad', 'tnt_1', 'usr_1', 'CONFIDENTIAL', 0, ?1, ?1)",
                params![now],
            )
            .is_err()
    );
    vault
        .execute(
            "INSERT INTO conversations(id, tenant_id, user_id, data_classification, is_tainted, created_at, updated_at)
             VALUES ('conv_vlt_1', 'tnt_1', 'usr_1', 'CONFIDENTIAL', 1, ?1, ?1)",
            params![now],
        )
        .unwrap();
    assert!(
        vault
            .execute(
                "UPDATE conversations SET is_tainted = 0 WHERE id = 'conv_vlt_1'",
                []
            )
            .is_err()
    );

    // user_profile_memories rejects tainted entries.
    assert!(
        vault
            .execute(
                "INSERT INTO user_profile_memories(id, tenant_id, user_id, category, data_classification, is_tainted, fact_summary_enc, updated_at)
                 VALUES ('mem_bad', 'tnt_1', 'usr_1', 'preference', 'PERSONAL', 1, X'01', ?1)",
                params![now],
            )
            .is_err()
    );
}

#[test]
fn l3_action_queue_checks_cloud_byo_inquiry_and_reconciliation_trigger() {
    let dir = TestTempDir::new("l3_checks");
    let (vault, ephem) = open_fresh_dual_in_dir(&dir, &det_key(0x71), &det_key(0x72));
    let clock = fake_clock();
    let now = ts_at(clock.as_ref());
    let later = ts_plus(&clock, 600_000);

    seed_tenant_and_owner(
        &vault,
        "tnt_1",
        "usr_1",
        "hmac_u1",
        &now,
        &det_key(0x73),
        &det_key(0x74),
        20,
    );

    // Ephemeral strictly forbids llm.escalate_cloud_byo.
    assert!(
        insert_valid_action(
            &ephem,
            "ephem_action_message_queue",
            "act_eph_bad",
            "wake_e1",
            "tnt_1",
            "usr_1",
            b"nonce_e1",
            &now,
            &later,
            "llm.escalate_cloud_byo",
            None,
            None,
        )
        .is_err()
    );

    // Vault rejects tainted cloud_byo escalation.
    assert!(
        insert_valid_action(
            &vault,
            "action_message_queue",
            "act_vlt_byo_tainted",
            "wake_v1",
            "tnt_1",
            "usr_1",
            b"nonce_v1",
            &now,
            &later,
            "llm.escalate_cloud_byo",
            Some("CONFIDENTIAL"),
            Some(1),
        )
        .is_err()
    );

    // Valid PENDING_REVIEW vault action.
    insert_valid_action(
        &vault,
        "action_message_queue",
        "act_vlt_1",
        "wake_v2",
        "tnt_1",
        "usr_1",
        b"nonce_v2",
        &now,
        &later,
        "mail.send",
        Some("PERSONAL"),
        Some(0),
    )
    .unwrap();

    // PROVIDE_DATA removed from decision CHECK.
    assert!(
        vault
            .execute(
                "UPDATE action_message_queue SET decision = 'PROVIDE_DATA' WHERE id = 'act_vlt_1'",
                [],
            )
            .is_err()
    );

    // Partial inquiry_response_* columns rejected.
    assert!(
        vault
            .execute(
                "UPDATE action_message_queue SET inquiry_response_enc = X'AA' WHERE id = 'act_vlt_1'",
                [],
            )
            .is_err()
    );
    // Complete inquiry_response_* keeps status=PENDING_REVIEW and decision=NULL.
    vault
        .execute(
            "UPDATE action_message_queue
             SET inquiry_response_enc = X'AA', inquiry_response_sig_es256 = X'BB', inquiry_answered_at = ?1
             WHERE id = 'act_vlt_1'",
            params![now],
        )
        .unwrap();

    // Move to UNKNOWN_EXTERNAL_OUTCOME with signed approval + lease.
    vault
        .execute(
            "UPDATE action_message_queue
             SET status = 'UNKNOWN_EXTERNAL_OUTCOME', decision = 'APPROVE',
                 effective_canonical_args_sha256 = 'sha', approved_by_device_id_snapshot = 'dev_1',
                 signed_resolution_jcs_enc = X'01', approval_signature_es256 = X'02',
                 client_timestamp = ?1, execution_lease_id = 'lease_1', execution_started_at = ?1
             WHERE id = 'act_vlt_1'",
            params![now],
        )
        .unwrap();

    // Direct exit without signed reconciliation must be rejected by trigger.
    assert!(
        vault
            .execute(
                "UPDATE action_message_queue SET status = 'EXECUTED' WHERE id = 'act_vlt_1'",
                [],
            )
            .is_err()
    );
    assert!(
        vault
            .execute(
                "UPDATE action_message_queue SET status = 'REJECTED', decision = 'REJECT' WHERE id = 'act_vlt_1'",
                [],
            )
            .is_err()
    );

    // Signed reconciliation to RECONCILED_NOT_EXECUTED succeeds.
    vault
        .execute(
            "UPDATE action_message_queue
             SET status = 'RECONCILED_NOT_EXECUTED',
                 reconciled_outcome = 'CONFIRMED_NOT_EXECUTED',
                 reconciled_by_device_id_snapshot = 'dev_1',
                 reconciled_at = ?1,
                 reconcile_signature_es256 = X'3045'
             WHERE id = 'act_vlt_1'",
            params![now],
        )
        .unwrap();
}

#[test]
fn audit_epoch_seals_tenant2_pk_and_integer_sentinel_zero() {
    let dir = TestTempDir::new("audit_seals_t2");
    let (vault, _ephem) = open_fresh_dual_in_dir(&dir, &det_key(0x81), &det_key(0x82));
    let clock = fake_clock();
    let now = ts_at(clock.as_ref());
    let later = ts_plus(&clock, 3_600_000);

    // Tenant #1 and Tenant #2 both start at epoch_id = 1 with integer sentinel 0.
    for tnt in ["tnt_1", "tnt_2"] {
        vault
            .execute(
                "INSERT INTO audit_epoch_seals(
                    tenant_id, epoch_id, seal_reason, prev_seal_hash,
                    last_purged_audit_id, last_purged_entry_mac, audit_key_epoch,
                    sealed_at, server_sig_ed25519
                ) VALUES (?1, 1, 'GENESIS', 'GENESIS', 0, ?2, 1, ?3, X'AA')",
                params![tnt, ZERO_MAC_64, now],
            )
            .expect("composite PK(tenant_id, epoch_id) must allow Tenant #2 epoch_id=1");
    }

    // Integer sentinel type check: text '0' or non-zero in GENESIS must fail.
    assert!(
        vault
            .execute(
                "INSERT INTO audit_epoch_seals(
                    tenant_id, epoch_id, seal_reason, prev_seal_hash,
                    last_purged_audit_id, last_purged_entry_mac, audit_key_epoch,
                    sealed_at, server_sig_ed25519
                ) VALUES ('tnt_2', 2, 'KEY_ROTATION', 'prev_2', 5, ?1, 2, ?2, X'AA')",
                params![ZERO_MAC_64, now],
            )
            .is_err()
    );
    // RETENTION_PURGE requires last_purged_audit_id > 0.
    assert!(
        vault
            .execute(
                "INSERT INTO audit_epoch_seals(
                    tenant_id, epoch_id, seal_reason, prev_seal_hash,
                    last_purged_audit_id, last_purged_entry_mac, audit_key_epoch,
                    sealed_at, server_sig_ed25519
                ) VALUES ('tnt_2', 2, 'RETENTION_PURGE', 'prev_2', 0, ?1, 1, ?2, X'AA')",
                params![ZERO_MAC_64, now],
            )
            .is_err()
    );

    // Append-only triggers block UPDATE and DELETE on audit_epoch_seals.
    assert!(
        vault
            .execute(
                "UPDATE audit_epoch_seals SET seal_reason = 'DR_RESTORE' WHERE tenant_id = 'tnt_2'",
                [],
            )
            .is_err()
    );
    assert!(
        vault
            .execute(
                "DELETE FROM audit_epoch_seals WHERE tenant_id = 'tnt_2'",
                []
            )
            .is_err()
    );

    // security_audit_logs blocks UPDATE and unsealed DELETE.
    vault
        .execute(
            "INSERT INTO security_audit_logs(
                tenant_id, epoch_id, audit_key_epoch, event_type,
                technical_metadata_json, prev_mac, entry_mac, timestamp, retain_until
            ) VALUES ('tnt_2', 1, 1, 'BOOT', '{}', ?1, 'mac1', ?2, ?2)",
            params![ZERO_MAC_64, now],
        )
        .unwrap();
    let audit_id: i64 = vault
        .query_row(
            "SELECT id FROM security_audit_logs WHERE tenant_id = 'tnt_2'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(
        vault
            .execute("UPDATE security_audit_logs SET event_type = 'MUT'", [])
            .is_err()
    );
    assert!(
        vault
            .execute(
                "DELETE FROM security_audit_logs WHERE id = ?1",
                params![audit_id]
            )
            .is_err()
    );

    // Adding a RETENTION_PURGE seal with sealed_at >= retain_until enables DELETE.
    vault
        .execute(
            "INSERT INTO audit_epoch_seals(
                tenant_id, epoch_id, seal_reason, prev_seal_hash,
                last_purged_audit_id, last_purged_entry_mac, audit_key_epoch,
                sealed_at, server_sig_ed25519
            ) VALUES ('tnt_2', 2, 'RETENTION_PURGE', 'hash_epoch_1', ?1, 'mac1', 1, ?2, X'BB')",
            params![audit_id, later],
        )
        .unwrap();
    vault
        .execute(
            "DELETE FROM security_audit_logs WHERE id = ?1",
            params![audit_id],
        )
        .unwrap();
}

#[test]
fn scoped_user_ctx_isolates_rag_vec_and_fts_across_tenants_and_users() {
    register_sqlite_vec_extension().expect("register sqlite-vec");
    let dir = TestTempDir::new("ctx_isolation");
    let (vault, _ephem) = open_fresh_dual_in_dir(&dir, &det_key(0x91), &det_key(0x92));
    let clock = fake_clock();
    let now = ts_at(clock.as_ref());

    seed_tenant_and_owner(
        &vault,
        "tnt_a",
        "usr_a1",
        "h_a1",
        &now,
        &det_key(0x93),
        &det_key(0x94),
        30,
    );
    vault
        .execute(
            "INSERT INTO users(id, tenant_id, username_hmac, display_name_enc, role, active, created_at)
             VALUES ('usr_a2', 'tnt_a', 'h_a2', X'01', 'MEMBER', 1, ?1)",
            params![now],
        )
        .unwrap();
    seed_tenant_and_owner(
        &vault,
        "tnt_b",
        "usr_b1",
        "h_b1",
        &now,
        &det_key(0x95),
        &det_key(0x96),
        40,
    );

    for (doc, tnt, usr) in [
        ("doc_a1", "tnt_a", "usr_a1"),
        ("doc_a2", "tnt_a", "usr_a2"),
        ("doc_b1", "tnt_b", "usr_b1"),
    ] {
        vault
            .execute(
                "INSERT INTO documents(id, tenant_id, owner_user_id, namespace, data_classification, is_tainted, source_module, filename_enc, sha256_hash, created_at)
                 VALUES (?1, ?2, ?3, 'personal', 'PERSONAL', 0, 'test', X'01', 'sha', ?4)",
                params![doc, tnt, usr, now],
            )
            .unwrap();
    }

    let emb = common::det_embedding(0, 100);
    for (chunk, doc, tnt, usr) in [
        ("chk_a1", "doc_a1", "tnt_a", "usr_a1"),
        ("chk_a2", "doc_a2", "tnt_a", "usr_a2"),
        ("chk_b1", "doc_b1", "tnt_b", "usr_b1"),
    ] {
        let input = RagChunkInput {
            chunk_id: chunk.to_owned(),
            document_id: doc.to_owned(),
            namespace: "personal".to_owned(),
            data_classification: "PERSONAL".to_owned(),
            is_tainted: false,
            key_version: 1,
            chunk_index: 0,
            page_number: Some(1),
            section_path_enc: None,
            char_start: Some(0),
            char_end: Some(12),
            content_enc: vec![1, 2, 3],
            tokens: "informacion exclusiva cifrada".to_owned(),
            embedding: emb,
            subject_hmac: None,
            blind_key_version: 1,
            expires_at: None,
            created_at: now.clone(),
        };
        insert_vault_rag_chunk(&vault, &scoped_ctx(tnt, usr), &input).unwrap();
    }

    let vec_hits =
        search_vault_vec(&vault, &scoped_ctx("tnt_a", "usr_a1"), "personal", &emb, 10).unwrap();
    assert_eq!(vec_hits.len(), 1);
    assert_eq!(vec_hits[0].chunk_id, "chk_a1");

    let fts_hits = search_vault_fts(
        &vault,
        &scoped_ctx("tnt_a", "usr_a2"),
        "personal",
        "informacion",
        10,
    )
    .unwrap();
    assert_eq!(fts_hits.len(), 1);
    assert_eq!(fts_hits[0].chunk_id, "chk_a2");
}
