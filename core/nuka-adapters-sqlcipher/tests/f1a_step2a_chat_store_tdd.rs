#![cfg(all(feature = "bundled-sqlcipher-vendored-openssl", feature = "sqlite-vec"))]
//! Gate 1 (TDD Red) tests for Nuka v5.4.0 Phase 1A Step 2A (`nuka-adapters-sqlcipher`):
//! - `nuka_adapters_sqlcipher::chat_store::*`:
//!   conversations, messages, 2-phase Taint Spillover, `fork_clean_conversation`,
//!   memories quarantine & CRUD, rules RBAC/validation, `record_ai_abuse_report`,
//!   and AEAD-at-rest verification (zero raw plaintext in SQLCipher columns).
//!
//! Strictly deterministic: `FakeClock` only, zero network calls, strict ASCII.

mod common;

use std::sync::Arc;

use common::{TestTempDir, fake_clock, scoped_ctx, test_seed_a, ts_at};
use nuka_adapters_sqlcipher::admin_ops::init_vault_tenant;
use nuka_adapters_sqlcipher::chat_store::{
    AppendMessageInput, CreateMemoryInput, UpsertRuleInput, append_conversation_message,
    create_conversation, create_memory, delete_memory, delete_rule, fork_clean_conversation,
    get_conversation, list_conversation_messages, list_conversations, list_memories, list_rules,
    record_ai_abuse_report, update_memory, upsert_rule,
};
use nuka_adapters_sqlcipher::error::StorageError;
use nuka_adapters_sqlcipher::pool::{
    DEFAULT_HIGH_PRIORITY_CAPACITY, DEFAULT_LOW_PRIORITY_CAPACITY, DualStorageConfig,
    DualStoragePool,
};
use nuka_adapters_sqlcipher::pragmas::format_rfc3339_from_millis;
use nuka_domain::autonomy::UserRole;
use nuka_domain::{DataClassification, DomainError};
use nuka_ports::Clock;
use rusqlite::params;
use sha2::{Digest, Sha256};

const TENANT_A: &str = "tnt_chat_a";
const TENANT_B: &str = "tnt_chat_b";
const OWNER_ID: &str = "usr_owner";
const ADMIN_ID: &str = "usr_admin";
const MEMBER_ID: &str = "usr_member";

fn setup_pool(
    prefix: &str,
) -> (
    TestTempDir,
    Arc<DualStoragePool>,
    Arc<nuka_ports::FakeClock>,
    [u8; 64],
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
    let pool = Arc::new(DualStoragePool::open_or_init(cfg, &seed, clock.clone()).unwrap());
    init_vault_tenant(
        &pool,
        &seed,
        TENANT_A,
        OWNER_ID,
        "owner@test.invalid",
        "Owner",
        "Chat Store Tenant",
        clock.as_ref(),
    )
    .unwrap();

    let now = ts_at(clock.as_ref());
    pool.write_high_priority_sync(move |conn| {
        conn.execute(
            "INSERT INTO users(id, tenant_id, username_hmac, display_name_enc, role, active, created_at)
             VALUES (?1, ?2, 'hmac_member_chat', X'01', 'MEMBER', 1, ?3);",
            params![MEMBER_ID, TENANT_A, now],
        )?;
        conn.execute(
            "INSERT INTO users(id, tenant_id, username_hmac, display_name_enc, role, active, created_at)
             VALUES (?1, ?2, 'hmac_admin_chat', X'01', 'ADMIN', 1, ?3);",
            params![ADMIN_ID, TENANT_A, now],
        )?;
        Ok(())
    })
    .unwrap();
    (dir, pool, clock, seed)
}

#[test]
fn conversations_crud_pagination_idor_and_aead_encryption() {
    let (_dir, pool, clock, seed) = setup_pool("conv_crud");
    let owner_ctx = scoped_ctx(TENANT_A, OWNER_ID);
    let member_ctx = scoped_ctx(TENANT_A, MEMBER_ID);
    let foreign_ctx = scoped_ctx(TENANT_B, OWNER_ID);

    let secret_title = "SENSITIVE_TITLE_SENTINEL_9041";
    let c1 = create_conversation(
        &pool,
        &owner_ctx,
        &seed,
        Some(secret_title),
        "es",
        clock.as_ref(),
    )
    .unwrap();
    let _ = clock.advance_millis(1000);
    let c2 = create_conversation(
        &pool,
        &owner_ctx,
        &seed,
        Some("Segunda nota"),
        "en",
        clock.as_ref(),
    )
    .unwrap();
    let _ = clock.advance_millis(1000);
    let c3 = create_conversation(&pool, &owner_ctx, &seed, None, "es", clock.as_ref()).unwrap();

    assert!(c1.conversation_id.starts_with("conv_vlt_"));
    assert!(!c1.is_tainted);
    assert_eq!(c1.title.as_deref(), Some(secret_title));

    // Raw DB column title_enc must NOT contain plaintext sentinel.
    let raw_title_bytes: Vec<u8> = pool
        .read_vault_interactive(|conn| {
            conn.query_row(
                "SELECT title_enc FROM conversations WHERE id = ?1;",
                params![c1.conversation_id],
                |r| r.get(0),
            )
            .map_err(Into::into)
        })
        .unwrap();
    assert!(
        !raw_title_bytes
            .windows(secret_title.len())
            .any(|w| w == secret_title.as_bytes()),
        "title_enc must be AEAD encrypted at rest"
    );

    // Cursor pagination (page size 2 -> 2 + 1).
    let page1 = list_conversations(&pool, &owner_ctx, &seed, None, 2).unwrap();
    assert_eq!(page1.items.len(), 2);
    assert!(page1.next_cursor.is_some());
    let page2 =
        list_conversations(&pool, &owner_ctx, &seed, page1.next_cursor.as_deref(), 2).unwrap();
    assert_eq!(page2.items.len(), 1);
    assert!(page2.next_cursor.is_none());

    // IDOR isolation: cross-user and cross-tenant see empty/None.
    assert!(
        get_conversation(&pool, &member_ctx, &seed, &c1.conversation_id)
            .unwrap()
            .is_none()
    );
    assert!(
        get_conversation(&pool, &foreign_ctx, &seed, &c1.conversation_id)
            .unwrap()
            .is_none()
    );
    assert!(
        list_conversations(&pool, &member_ctx, &seed, None, 10)
            .unwrap()
            .items
            .is_empty()
    );
    assert!(
        list_conversations(&pool, &foreign_ctx, &seed, None, 10)
            .unwrap()
            .items
            .is_empty()
    );

    let fetched = get_conversation(&pool, &owner_ctx, &seed, &c2.conversation_id)
        .unwrap()
        .expect("owner must read own conversation");
    assert_eq!(fetched.conversation_id, c2.conversation_id);
    assert_eq!(fetched.language, "en");
    assert!(c3.title.is_none());
}

#[test]
fn append_messages_personal_confidential_and_two_phase_terceros_spillover() {
    let (_dir, pool, clock, seed) = setup_pool("spillover");
    let owner_ctx = scoped_ctx(TENANT_A, OWNER_ID);

    let conv = create_conversation(
        &pool,
        &owner_ctx,
        &seed,
        Some("Proyecto"),
        "es",
        clock.as_ref(),
    )
    .unwrap();

    // 1. Personal message stays clean in vault.
    let personal_plaintext = "MSG_PERSONAL_SENTINEL_1111";
    let m1 = append_conversation_message(
        &pool,
        &owner_ctx,
        &seed,
        &AppendMessageInput {
            conversation_id: conv.conversation_id.clone(),
            role: "user".to_owned(),
            content: personal_plaintext.to_owned(),
            data_classification: DataClassification::Personal,
            model_used: None,
        },
        clock.as_ref(),
    )
    .unwrap();
    assert!(!m1.is_tainted);

    let raw_m1: Vec<u8> = pool
        .read_vault_interactive(|conn| {
            conn.query_row(
                "SELECT content_enc FROM messages WHERE id = ?1;",
                params![m1.message_id],
                |r| r.get(0),
            )
            .map_err(Into::into)
        })
        .unwrap();
    assert!(
        !raw_m1
            .windows(personal_plaintext.len())
            .any(|w| w == personal_plaintext.as_bytes()),
        "messages.content_enc must be AEAD encrypted"
    );

    // 2. Confidential message upgrades conversation to CONFIDENTIAL + is_tainted = 1 in vault.
    let _ = clock.advance_millis(1000);
    let m2 = append_conversation_message(
        &pool,
        &owner_ctx,
        &seed,
        &AppendMessageInput {
            conversation_id: conv.conversation_id.clone(),
            role: "assistant".to_owned(),
            content: "MSG_CONFIDENTIAL_SENTINEL_2222".to_owned(),
            data_classification: DataClassification::Confidential,
            model_used: Some("qwen3.5-4b".to_owned()),
        },
        clock.as_ref(),
    )
    .unwrap();
    assert!(m2.is_tainted);
    let conv_after_conf = get_conversation(&pool, &owner_ctx, &seed, &conv.conversation_id)
        .unwrap()
        .unwrap();
    assert!(conv_after_conf.is_tainted);
    assert_eq!(
        conv_after_conf.data_classification,
        DataClassification::Confidential
    );

    // 3. Terceros message executes 2-phase atomic Taint Spillover:
    //    vault gets system_marker 'COMMITTED' + ephemeral gets ephem_messages with 72-hour expiry.
    let _ = clock.advance_millis(1000);
    let m3_created_ms = clock.now_unix_millis();
    let expected_ephem_exp = format_rfc3339_from_millis(m3_created_ms + 72 * 3_600_000).unwrap();
    let m3 = append_conversation_message(
        &pool,
        &owner_ctx,
        &seed,
        &AppendMessageInput {
            conversation_id: conv.conversation_id.clone(),
            role: "user".to_owned(),
            content: "MSG_TERCEROS_SENTINEL_3333".to_owned(),
            data_classification: DataClassification::Terceros,
            model_used: None,
        },
        clock.as_ref(),
    )
    .unwrap();
    assert!(m3.is_tainted);

    let marker_count: i64 = pool
        .read_vault_interactive(|conn| {
            conn.query_row(
                "SELECT COUNT(*) FROM messages
                 WHERE conversation_id = ?1 AND role = 'system_marker' AND spillover_state = 'COMMITTED' AND is_tainted = 1;",
                params![conv.conversation_id],
                |r| r.get(0),
            )
            .map_err(Into::into)
        })
        .unwrap();
    assert_eq!(marker_count, 1);

    let (ephem_count, ephem_raw, ephem_msg_exp, ephem_conv_exp): (i64, Vec<u8>, String, String) =
        pool.with_ephemeral(|conn| {
            let (cnt, raw, msg_exp): (i64, Vec<u8>, String) = conn.query_row(
                "SELECT COUNT(*), content_enc, expires_at FROM ephem_messages WHERE conversation_id = ?1;",
                params![conv.conversation_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?;
            let conv_exp: String = conn.query_row(
                "SELECT expires_at FROM ephem_conversations WHERE id = ?1;",
                params![conv.conversation_id],
                |r| r.get(0),
            )?;
            Ok((cnt, raw, msg_exp, conv_exp))
        })
        .unwrap();
    assert_eq!(ephem_count, 1);
    assert_eq!(
        ephem_msg_exp, expected_ephem_exp,
        "ephem_messages.expires_at must equal created_at + 72h"
    );
    assert_eq!(
        ephem_conv_exp, expected_ephem_exp,
        "ephem_conversations.expires_at must equal created_at + 72h"
    );
    assert!(
        !ephem_raw
            .windows(b"MSG_TERCEROS_SENTINEL_3333".len())
            .any(|w| w == b"MSG_TERCEROS_SENTINEL_3333"),
        "ephem_messages.content_enc must be AEAD encrypted"
    );

    // 4. Follow-up message on a tainted spillover conversation must succeed without CHECK violation.
    let _ = clock.advance_millis(1000);
    let m4 = append_conversation_message(
        &pool,
        &owner_ctx,
        &seed,
        &AppendMessageInput {
            conversation_id: conv.conversation_id.clone(),
            role: "assistant".to_owned(),
            content: "MSG_FOLLOWUP_SENTINEL_4444".to_owned(),
            data_classification: DataClassification::Personal,
            model_used: Some("qwen3.5-4b".to_owned()),
        },
        clock.as_ref(),
    )
    .unwrap();
    assert!(m4.is_tainted);

    // 5. Chronological reconstruction across vault + ephemeral.
    let history =
        list_conversation_messages(&pool, &owner_ctx, &seed, &conv.conversation_id, None, 20)
            .unwrap();
    let contents: Vec<&str> = history.items.iter().map(|m| m.content.as_str()).collect();
    assert!(contents.contains(&"MSG_PERSONAL_SENTINEL_1111"));
    assert!(contents.contains(&"MSG_CONFIDENTIAL_SENTINEL_2222"));
    assert!(contents.contains(&"MSG_TERCEROS_SENTINEL_3333"));
    assert!(contents.contains(&"MSG_FOLLOWUP_SENTINEL_4444"));
    let p1 = contents
        .iter()
        .position(|c| *c == "MSG_PERSONAL_SENTINEL_1111")
        .unwrap();
    let p2 = contents
        .iter()
        .position(|c| *c == "MSG_CONFIDENTIAL_SENTINEL_2222")
        .unwrap();
    let p3 = contents
        .iter()
        .position(|c| *c == "MSG_TERCEROS_SENTINEL_3333")
        .unwrap();
    let p4 = contents
        .iter()
        .position(|c| *c == "MSG_FOLLOWUP_SENTINEL_4444")
        .unwrap();
    assert!(
        p1 < p2 && p2 < p3 && p3 < p4,
        "messages must stay chronologically ordered"
    );
}

#[test]
fn fork_clean_conversation_enforces_ownership_and_zero_inherited_context() {
    let (_dir, pool, clock, seed) = setup_pool("fork_clean");
    let owner_ctx = scoped_ctx(TENANT_A, OWNER_ID);
    let member_ctx = scoped_ctx(TENANT_A, MEMBER_ID);

    let parent = create_conversation(
        &pool,
        &owner_ctx,
        &seed,
        Some("Original tainted"),
        "es",
        clock.as_ref(),
    )
    .unwrap();
    let _ = append_conversation_message(
        &pool,
        &owner_ctx,
        &seed,
        &AppendMessageInput {
            conversation_id: parent.conversation_id.clone(),
            role: "user".to_owned(),
            content: "secreto confidencial".to_owned(),
            data_classification: DataClassification::Confidential,
            model_used: None,
        },
        clock.as_ref(),
    )
    .unwrap();

    // Non-owner cannot fork.
    assert!(matches!(
        fork_clean_conversation(
            &pool,
            &member_ctx,
            &seed,
            &parent.conversation_id,
            clock.as_ref()
        ),
        Err(StorageError::Domain(DomainError::Forbidden(_)))
    ));

    // Owner forks cleanly: conv_vlt_*, is_tainted = 0, parent link set, 0 messages, None title.
    let child = fork_clean_conversation(
        &pool,
        &owner_ctx,
        &seed,
        &parent.conversation_id,
        clock.as_ref(),
    )
    .unwrap();
    assert!(child.conversation_id.starts_with("conv_vlt_"));
    assert_ne!(child.conversation_id, parent.conversation_id);
    assert!(!child.is_tainted);
    assert_eq!(
        child.parent_conversation_id.as_deref(),
        Some(parent.conversation_id.as_str())
    );
    assert!(child.title.is_none());

    let child_msgs =
        list_conversation_messages(&pool, &owner_ctx, &seed, &child.conversation_id, None, 10)
            .unwrap();
    assert!(child_msgs.items.is_empty());
}

#[test]
fn memories_enforce_taint_quarantine_crud_idor_and_encryption() {
    let (_dir, pool, clock, seed) = setup_pool("memories");
    let owner_ctx = scoped_ctx(TENANT_A, OWNER_ID);
    let member_ctx = scoped_ctx(TENANT_A, MEMBER_ID);

    let clean_conv =
        create_conversation(&pool, &owner_ctx, &seed, None, "es", clock.as_ref()).unwrap();
    let tainted_conv =
        create_conversation(&pool, &owner_ctx, &seed, None, "es", clock.as_ref()).unwrap();
    let _ = append_conversation_message(
        &pool,
        &owner_ctx,
        &seed,
        &AppendMessageInput {
            conversation_id: tainted_conv.conversation_id.clone(),
            role: "user".to_owned(),
            content: "contenido contaminado".to_owned(),
            data_classification: DataClassification::Confidential,
            model_used: None,
        },
        clock.as_ref(),
    )
    .unwrap();

    // Tainted source conversation MUST be rejected with TaintViolation.
    let quarantined = create_memory(
        &pool,
        &owner_ctx,
        &seed,
        &CreateMemoryInput {
            category: "preference".to_owned(),
            content: "no debe guardarse".to_owned(),
            source_conversation_id: Some(tainted_conv.conversation_id),
            user_verified: false,
        },
        clock.as_ref(),
    );
    assert!(matches!(
        quarantined,
        Err(StorageError::Domain(DomainError::TaintViolation { .. }))
    ));

    // Clean memory succeeds and is encrypted at rest.
    let mem_sentinel = "MEMORY_FACT_SENTINEL_7731";
    let created = create_memory(
        &pool,
        &owner_ctx,
        &seed,
        &CreateMemoryInput {
            category: "preference".to_owned(),
            content: mem_sentinel.to_owned(),
            source_conversation_id: Some(clean_conv.conversation_id),
            user_verified: false,
        },
        clock.as_ref(),
    )
    .unwrap();
    assert!(!created.confirmed);

    let raw_mem: Vec<u8> = pool
        .read_vault_interactive(|conn| {
            conn.query_row(
                "SELECT fact_summary_enc FROM user_profile_memories WHERE id = ?1;",
                params![created.memory_id],
                |r| r.get(0),
            )
            .map_err(Into::into)
        })
        .unwrap();
    assert!(
        !raw_mem
            .windows(mem_sentinel.len())
            .any(|w| w == mem_sentinel.as_bytes()),
        "fact_summary_enc must be AEAD encrypted"
    );

    // Update confirms and edits; IDOR check rejects member.
    let updated = update_memory(
        &pool,
        &owner_ctx,
        &seed,
        &created.memory_id,
        "prefiere resumenes ejecutivos",
        true,
        clock.as_ref(),
    )
    .unwrap();
    assert!(updated.confirmed);
    assert_eq!(updated.content, "prefiere resumenes ejecutivos");

    assert!(delete_memory(&pool, &member_ctx, &created.memory_id).is_err());
    assert_eq!(
        list_memories(&pool, &member_ctx, &seed, None, 10)
            .unwrap()
            .items
            .len(),
        0
    );
    assert_eq!(
        list_memories(&pool, &owner_ctx, &seed, None, 10)
            .unwrap()
            .items
            .len(),
        1
    );

    delete_memory(&pool, &owner_ctx, &created.memory_id).unwrap();
    assert!(
        list_memories(&pool, &owner_ctx, &seed, None, 10)
            .unwrap()
            .items
            .is_empty()
    );
}

#[test]
fn rules_validate_autonomy_quiet_hours_rbac_floor_and_encryption() {
    let (_dir, pool, clock, seed) = setup_pool("rules");
    let owner_ctx = scoped_ctx(TENANT_A, OWNER_ID);
    let member_ctx = scoped_ctx(TENANT_A, MEMBER_ID);

    // Reject invalid autonomy level.
    assert!(
        upsert_rule(
            &pool,
            &owner_ctx,
            UserRole::Owner,
            &seed,
            &UpsertRuleInput {
                rule_id: None,
                capability_scope: "mail".to_owned(),
                max_autonomy_level: "L9".to_owned(),
                custom_instructions: "test".to_owned(),
                quiet_hours_json: None,
                preferred_tone: None,
            },
            clock.as_ref(),
        )
        .is_err()
    );

    // Reject invalid quiet_hours_json.
    assert!(
        upsert_rule(
            &pool,
            &owner_ctx,
            UserRole::Owner,
            &seed,
            &UpsertRuleInput {
                rule_id: None,
                capability_scope: "mail".to_owned(),
                max_autonomy_level: "L1".to_owned(),
                custom_instructions: "test".to_owned(),
                quiet_hours_json: Some("{not-json".to_owned()),
                preferred_tone: None,
            },
            clock.as_ref(),
        )
        .is_err()
    );

    // OWNER creates corporate floor rule capped at L1 with encrypted custom instructions.
    let instr_sentinel = "RULE_INSTR_SENTINEL_5520";
    let floor_rule = upsert_rule(
        &pool,
        &owner_ctx,
        UserRole::Owner,
        &seed,
        &UpsertRuleInput {
            rule_id: None,
            capability_scope: "mail".to_owned(),
            max_autonomy_level: "L1".to_owned(),
            custom_instructions: instr_sentinel.to_owned(),
            quiet_hours_json: Some(r#"{"start":"22:00","end":"07:00"}"#.to_owned()),
            preferred_tone: Some("conciso".to_owned()),
        },
        clock.as_ref(),
    )
    .unwrap();

    let raw_instr: Vec<u8> = pool
        .read_vault_interactive(|conn| {
            conn.query_row(
                "SELECT custom_instructions_enc FROM user_context_rules WHERE id = ?1;",
                params![floor_rule.rule_id],
                |r| r.get(0),
            )
            .map_err(Into::into)
        })
        .unwrap();
    assert!(
        !raw_instr
            .windows(instr_sentinel.len())
            .any(|w| w == instr_sentinel.as_bytes()),
        "custom_instructions_enc must be AEAD encrypted"
    );

    // RBAC: MEMBER must NOT relax an OWNER/ADMIN corporate floor rule from L1 -> L3.
    let relax_attempt = upsert_rule(
        &pool,
        &member_ctx,
        UserRole::Member,
        &seed,
        &UpsertRuleInput {
            rule_id: Some(floor_rule.rule_id.clone()),
            capability_scope: "mail".to_owned(),
            max_autonomy_level: "L3".to_owned(),
            custom_instructions: "allow everything".to_owned(),
            quiet_hours_json: None,
            preferred_tone: None,
        },
        clock.as_ref(),
    );
    assert!(matches!(
        relax_attempt,
        Err(StorageError::Domain(DomainError::Forbidden(_)))
    ));

    let member_rule = upsert_rule(
        &pool,
        &member_ctx,
        UserRole::Member,
        &seed,
        &UpsertRuleInput {
            rule_id: None,
            capability_scope: "chat".to_owned(),
            max_autonomy_level: "L1".to_owned(),
            custom_instructions: "estilo directo".to_owned(),
            quiet_hours_json: None,
            preferred_tone: None,
        },
        clock.as_ref(),
    )
    .unwrap();

    assert_eq!(
        list_rules(&pool, &member_ctx, &seed, None, 10)
            .unwrap()
            .items
            .len(),
        1
    );
    assert!(delete_rule(&pool, &member_ctx, &floor_rule.rule_id).is_err());
    delete_rule(&pool, &member_ctx, &member_rule.rule_id).unwrap();
    assert!(
        list_rules(&pool, &member_ctx, &seed, None, 10)
            .unwrap()
            .items
            .is_empty()
    );
}

#[test]
fn rules_admin_cannot_relax_owner_floor_or_probe_caller_pk_and_update_preserves_fields() {
    let (_dir, pool, clock, seed) = setup_pool("rules_sec2a05");
    let owner_ctx = scoped_ctx(TENANT_A, OWNER_ID);
    let admin_ctx = scoped_ctx(TENANT_A, ADMIN_ID);

    let owner_floor = upsert_rule(
        &pool,
        &owner_ctx,
        UserRole::Owner,
        &seed,
        &UpsertRuleInput {
            rule_id: None,
            capability_scope: "finance".to_owned(),
            max_autonomy_level: "L1".to_owned(),
            custom_instructions: "OWNER_SECRET_INSTR".to_owned(),
            quiet_hours_json: None,
            preferred_tone: Some("formal".to_owned()),
        },
        clock.as_ref(),
    )
    .unwrap();

    // ADMIN cannot INSERT a rule relaxing OWNER's L1 floor on the same scope.
    let admin_insert_relax = upsert_rule(
        &pool,
        &admin_ctx,
        UserRole::Admin,
        &seed,
        &UpsertRuleInput {
            rule_id: None,
            capability_scope: "finance".to_owned(),
            max_autonomy_level: "L2".to_owned(),
            custom_instructions: "try relax".to_owned(),
            quiet_hours_json: None,
            preferred_tone: None,
        },
        clock.as_ref(),
    );
    assert!(matches!(
        admin_insert_relax,
        Err(StorageError::Domain(DomainError::Forbidden(_)))
    ));

    // ADMIN cannot modify OWNER's rule directly.
    let admin_modify_owner = upsert_rule(
        &pool,
        &admin_ctx,
        UserRole::Admin,
        &seed,
        &UpsertRuleInput {
            rule_id: Some(owner_floor.rule_id.clone()),
            capability_scope: "finance".to_owned(),
            max_autonomy_level: "L0".to_owned(),
            custom_instructions: "hijack".to_owned(),
            quiet_hours_json: None,
            preferred_tone: None,
        },
        clock.as_ref(),
    );
    assert!(matches!(
        admin_modify_owner,
        Err(StorageError::Domain(DomainError::Forbidden(_)))
    ));

    // Caller-supplied unknown or cross-tenant rule_id MUST return Forbidden (never INSERT).
    let oracle_probe = upsert_rule(
        &pool,
        &owner_ctx,
        UserRole::Owner,
        &seed,
        &UpsertRuleInput {
            rule_id: Some("rul_vlt_attacker_chosen_pk".to_owned()),
            capability_scope: "finance".to_owned(),
            max_autonomy_level: "L0".to_owned(),
            custom_instructions: "oracle".to_owned(),
            quiet_hours_json: None,
            preferred_tone: None,
        },
        clock.as_ref(),
    );
    assert!(matches!(
        oracle_probe,
        Err(StorageError::Domain(DomainError::Forbidden(_)))
    ));

    // Updating existing rule with empty capability_scope / custom_instructions / None tone preserves them.
    let updated = upsert_rule(
        &pool,
        &owner_ctx,
        UserRole::Owner,
        &seed,
        &UpsertRuleInput {
            rule_id: Some(owner_floor.rule_id.clone()),
            capability_scope: String::new(),
            max_autonomy_level: "L0".to_owned(),
            custom_instructions: String::new(),
            quiet_hours_json: None,
            preferred_tone: None,
        },
        clock.as_ref(),
    )
    .unwrap();
    assert_eq!(updated.capability_scope, "finance");
    assert_eq!(updated.custom_instructions, "OWNER_SECRET_INSTR");
    assert_eq!(updated.preferred_tone, "formal");
    assert_eq!(updated.max_autonomy_level, "L0");
}

#[test]
fn record_ai_abuse_report_appends_hmac_chained_zero_pii_audit_event() {
    let (_dir, pool, clock, seed) = setup_pool("ai_abuse");
    let owner_ctx = scoped_ctx(TENANT_A, OWNER_ID);

    // Reject unknown/non-allowlisted category (including deprecated "hallucination").
    for bad_cat in ["hallucination", "arbitrary_category", ""] {
        let err = record_ai_abuse_report(
            &pool,
            &owner_ctx,
            &seed,
            bad_cat,
            Some("tr_0000000000000001"),
            None,
            clock.as_ref(),
        );
        assert!(
            matches!(err, Err(StorageError::InvalidArgument(_))),
            "category `{bad_cat}` must be rejected"
        );
    }

    // Reject malformed trace_id_ref.
    let long_tid = "a".repeat(129);
    for bad_tid in ["tr with space", "tr/../escape", long_tid.as_str()] {
        let err = record_ai_abuse_report(
            &pool,
            &owner_ctx,
            &seed,
            "harmful_content",
            Some(bad_tid),
            None,
            clock.as_ref(),
        );
        assert!(
            matches!(err, Err(StorageError::InvalidArgument(_))),
            "trace_id `{bad_tid}` must be rejected"
        );
    }

    let raw_note = "Sensitive free text with john.doe@example.invalid and 12345678Z";
    let expected_sha256 = {
        let mut h = Sha256::new();
        h.update(raw_note.as_bytes());
        hex::encode(h.finalize())
    };
    let report_id = record_ai_abuse_report(
        &pool,
        &owner_ctx,
        &seed,
        "pii_leak",
        Some("tr_0000000000000001"),
        Some(raw_note),
        clock.as_ref(),
    )
    .unwrap();
    assert!(!report_id.trim().is_empty());

    let (event_type, details_json): (String, String) = pool
        .read_vault_interactive(|conn| {
            conn.query_row(
                "SELECT event_type, technical_metadata_json FROM security_audit_logs
                 WHERE event_type = 'AI_ABUSE_REPORT' ORDER BY id DESC LIMIT 1;",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(Into::into)
        })
        .unwrap();
    assert_eq!(event_type, "AI_ABUSE_REPORT");
    let meta: serde_json::Value = serde_json::from_str(&details_json).unwrap();
    assert_eq!(meta["report_id"], report_id);
    assert_eq!(meta["category"], "pii_leak");
    assert_eq!(meta["trace_id"], "tr_0000000000000001");
    assert_eq!(meta["note_present"], true);
    assert_eq!(meta["note_sha256"], expected_sha256);
    assert!(meta.get("note").is_none());
    assert!(!details_json.contains("john.doe@example.invalid"));
    assert!(!details_json.contains("12345678Z"));
    assert!(!details_json.contains("Sensitive free text"));
}
