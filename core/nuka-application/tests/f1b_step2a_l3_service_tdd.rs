//! Gate 1 (TDD Red) Suite for `nuka_application::l3_service` (F1B Step 2A).
//!
//! Deterministic invariants:
//! - Pure logic, zero I/O, zero network, zero wall-clock calls.
//! - Covers happy paths, edge cases, and negative security cases across:
//!   prefix/classification guards, TTL caps, clock skew, RFC 8785 0-float signing payloads,
//!   `APPROVE` / `APPROVE_EDITED` / `REJECT` validation (HTTP 422 rules),
//!   Barrier 1 sanitization on `INQUIRY`, PII rejection on `evidence_note_0pii`,
//!   and punycode/confusable target security warnings.

use nuka_application::l3_service::{
    L3ApprovalSigningInput, ValidatedL3Resolve, build_l3_approval_signing_payload,
    build_l3_inquiry_signing_payload, build_l3_reconcile_signing_payload, compute_l3_ttl_secs,
    detect_target_security_warnings, validate_l3_client_timestamp, validate_l3_inquiry_inputs,
    validate_l3_prefix_classification, validate_l3_reconcile_inputs, validate_l3_resolve_inputs,
};
use nuka_domain::autonomy::{L3Decision, ReconciledOutcome};
use nuka_domain::jcs::{canonicalize_jcs_no_float, sha256_jcs_no_float_hex};
use nuka_domain::{DataClassification, DomainError};
use serde_json::{Value, json};

const BASE_UNIX_MILLIS: i64 = 1_798_200_000_000;
const BASE_UNIX_SECS: i64 = BASE_UNIX_MILLIS / 1000;

#[test]
fn validates_prefix_vs_classification_strictly() {
    assert!(validate_l3_prefix_classification("act_vlt_01", DataClassification::Personal).is_ok());
    assert!(validate_l3_prefix_classification("act_vlt_02", DataClassification::Internal).is_ok());
    assert!(
        validate_l3_prefix_classification("act_vlt_03", DataClassification::Confidential).is_ok()
    );
    assert!(validate_l3_prefix_classification("act_eph_01", DataClassification::Terceros).is_ok());

    assert!(
        validate_l3_prefix_classification("act_vlt_bad", DataClassification::Terceros).is_err()
    );
    assert!(
        validate_l3_prefix_classification("act_eph_bad", DataClassification::Personal).is_err()
    );
    assert!(
        validate_l3_prefix_classification("act_eph_bad", DataClassification::Internal).is_err()
    );
    assert!(
        validate_l3_prefix_classification("act_eph_bad", DataClassification::Confidential).is_err()
    );
    assert!(validate_l3_prefix_classification("wk_bad", DataClassification::Personal).is_err());
}

#[test]
fn computes_risk_differentiated_ttl_caps() {
    // High-risk / cloud_byo / destructive / financial capped at 900 s (15 min).
    assert_eq!(
        compute_l3_ttl_secs("llm.escalate_cloud_byo", None).unwrap(),
        900
    );
    assert_eq!(
        compute_l3_ttl_secs("llm.escalate_cloud_byo", Some(600)).unwrap(),
        600
    );
    assert!(compute_l3_ttl_secs("llm.escalate_cloud_byo", Some(901)).is_err());
    assert!(compute_l3_ttl_secs("bank.transfer_funds", Some(1200)).is_err());
    assert!(compute_l3_ttl_secs("fs.delete_recursive", Some(1800)).is_err());

    // Draft tools (calendar/mail) capped at 172_800 s (48 h).
    assert_eq!(
        compute_l3_ttl_secs("calendar.send_invite", Some(86_400)).unwrap(),
        86_400
    );
    assert_eq!(
        compute_l3_ttl_secs("mail.send_draft", Some(172_800)).unwrap(),
        172_800
    );
    assert!(compute_l3_ttl_secs("mail.send_draft", Some(172_801)).is_err());
    assert!(compute_l3_ttl_secs("mail.send_draft", Some(0)).is_err());
}

#[test]
fn validates_client_timestamp_skew_within_300_secs() {
    assert!(validate_l3_client_timestamp(BASE_UNIX_MILLIS, BASE_UNIX_SECS).is_ok());
    assert!(validate_l3_client_timestamp(BASE_UNIX_MILLIS, BASE_UNIX_SECS + 300).is_ok());
    assert!(validate_l3_client_timestamp(BASE_UNIX_MILLIS, BASE_UNIX_SECS - 300).is_ok());
    assert!(validate_l3_client_timestamp(BASE_UNIX_MILLIS, BASE_UNIX_SECS + 301).is_err());
    assert!(validate_l3_client_timestamp(BASE_UNIX_MILLIS, BASE_UNIX_SECS - 301).is_err());
}

#[test]
fn builds_zero_float_canonical_signing_payloads() {
    let args_sha = "a".repeat(64);
    let approval_input = L3ApprovalSigningInput {
        tenant_id: "tnt_a",
        action_id: "act_vlt_01",
        device_id: "dev_hw_1",
        decision: "APPROVE",
        tool_name: "calendar.send_invite",
        data_classification: "PERSONAL",
        target_ascii_punycode: "cliente@empresa.test",
        original_canonical_args_sha256: &args_sha,
        effective_canonical_args_sha256: &args_sha,
        challenge_nonce: "nonce_b64_32b",
        edited_payload: None,
        expires_at: "2026-12-26T12:00:00Z",
        client_timestamp: BASE_UNIX_SECS,
    };
    let approval =
        build_l3_approval_signing_payload(&approval_input).expect("build approval payload");
    let approval_obj = approval.as_object().expect("approval JSON object");
    assert_eq!(
        approval_obj.len(),
        14,
        "approval payload must bind all 14 spec §6.3C fields"
    );
    assert_eq!(approval["v"], 1);
    assert_eq!(approval["tenant_id"], "tnt_a");
    assert_eq!(approval["action_id"], "act_vlt_01");
    assert_eq!(approval["device_id"], "dev_hw_1");
    assert_eq!(approval["decision"], "APPROVE");
    assert_eq!(approval["tool_name"], "calendar.send_invite");
    assert_eq!(approval["data_classification"], "PERSONAL");
    assert_eq!(approval["target_ascii_punycode"], "cliente@empresa.test");
    assert_eq!(approval["original_canonical_args_sha256"], args_sha);
    assert_eq!(approval["effective_canonical_args_sha256"], args_sha);
    assert_eq!(approval["challenge_nonce"], "nonce_b64_32b");
    assert_eq!(approval["edited_payload"], Value::Null);
    assert_eq!(approval["expires_at"], "2026-12-26T12:00:00Z");
    assert_eq!(approval["client_timestamp"], BASE_UNIX_SECS);

    // Deterministic cross-stack RFC 8785 JCS + SHA-256 golden assertion (mirrors Flutter L3Crypto).
    let expected_jcs = r#"{"action_id":"act_vlt_01","challenge_nonce":"nonce_b64_32b","client_timestamp":1798200000,"data_classification":"PERSONAL","decision":"APPROVE","device_id":"dev_hw_1","edited_payload":null,"effective_canonical_args_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","expires_at":"2026-12-26T12:00:00Z","original_canonical_args_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","target_ascii_punycode":"cliente@empresa.test","tenant_id":"tnt_a","tool_name":"calendar.send_invite","v":1}"#;
    let actual_jcs = canonicalize_jcs_no_float(&approval).expect("canonical JCS bytes");
    assert_eq!(std::str::from_utf8(&actual_jcs).unwrap(), expected_jcs);
    assert_eq!(
        sha256_jcs_no_float_hex(&approval).expect("JCS SHA-256 hex"),
        "1f542f248dfbbf147083c221cd576e702d27ab169bfa07813c24e8d7427da4cb"
    );

    // Negative guards for approval signing payload builder.
    let mut bad = approval_input.clone();
    bad.original_canonical_args_sha256 = "not-hex";
    assert!(build_l3_approval_signing_payload(&bad).is_err());

    let mut upper_hex = approval_input.clone();
    let upper = "A".repeat(64);
    upper_hex.original_canonical_args_sha256 = &upper;
    upper_hex.effective_canonical_args_sha256 = &upper;
    assert!(build_l3_approval_signing_payload(&upper_hex).is_err());

    let mut bad_class = approval_input.clone();
    bad_class.data_classification = "PUBLIC";
    assert!(build_l3_approval_signing_payload(&bad_class).is_err());

    let mut empty_dev = approval_input.clone();
    empty_dev.device_id = "  ";
    assert!(build_l3_approval_signing_payload(&empty_dev).is_err());

    let mut missing_patch = approval_input.clone();
    missing_patch.decision = "APPROVE_EDITED";
    assert!(build_l3_approval_signing_payload(&missing_patch).is_err());

    let patch_val = json!({"notes": "ok"});
    let mut unexpected_patch = approval_input.clone();
    unexpected_patch.edited_payload = Some(&patch_val);
    assert!(build_l3_approval_signing_payload(&unexpected_patch).is_err());

    let mut mismatched_sha = approval_input;
    let other_sha = "b".repeat(64);
    mismatched_sha.effective_canonical_args_sha256 = &other_sha;
    assert!(build_l3_approval_signing_payload(&mismatched_sha).is_err());

    let inquiry = build_l3_inquiry_signing_payload(
        "tnt_a",
        "act_vlt_01",
        "dev_hw_1",
        "nonce_b64_32b",
        "Sala Norte",
        BASE_UNIX_SECS,
    )
    .expect("build inquiry payload");
    assert_eq!(inquiry.as_object().unwrap().len(), 7);
    assert_eq!(inquiry["v"], 1);
    assert_eq!(inquiry["tenant_id"], "tnt_a");
    assert_eq!(inquiry["action_id"], "act_vlt_01");
    assert_eq!(inquiry["device_id"], "dev_hw_1");
    assert_eq!(inquiry["challenge_nonce"], "nonce_b64_32b");
    assert_eq!(inquiry["inquiry_response"], "Sala Norte");
    assert_eq!(inquiry["client_timestamp"], BASE_UNIX_SECS);
    assert!(sha256_jcs_no_float_hex(&inquiry).is_ok());

    let reconcile = build_l3_reconcile_signing_payload(
        "tnt_a",
        "act_vlt_01",
        "dev_hw_1",
        "lease_01",
        "idem_01",
        ReconciledOutcome::ConfirmedNotExecuted,
        Some("Absent at provider"),
        BASE_UNIX_SECS,
    )
    .expect("build reconcile payload");
    assert_eq!(reconcile.as_object().unwrap().len(), 9);
    assert_eq!(reconcile["v"], 1);
    assert_eq!(reconcile["execution_lease_id"], "lease_01");
    assert_eq!(reconcile["external_idempotency_key"], "idem_01");
    assert_eq!(reconcile["reconciled_outcome"], "CONFIRMED_NOT_EXECUTED");
    assert_eq!(reconcile["evidence_note_0pii"], "Absent at provider");
    assert!(sha256_jcs_no_float_hex(&reconcile).is_ok());

    let reconcile_null = build_l3_reconcile_signing_payload(
        "tnt_a",
        "act_vlt_01",
        "dev_hw_1",
        "lease_01",
        "idem_01",
        ReconciledOutcome::ConfirmedExecuted,
        None,
        BASE_UNIX_SECS,
    )
    .expect("build reconcile payload with null note");
    let rec_obj = reconcile_null.as_object().unwrap();
    assert_eq!(rec_obj.len(), 9);
    assert_eq!(rec_obj.get("evidence_note_0pii"), Some(&Value::Null));
}

#[test]
fn validates_l3_resolve_approve_edited_and_reject_rules() {
    let orig_calendar = json!({
        "attendees": ["cliente@empresa.test"],
        "summary": "Revision Q1",
        "notes": "Confirmamos agenda."
    });
    let orig_calendar_sha = sha256_jcs_no_float_hex(&orig_calendar).unwrap();
    let editable_calendar = json!({
        "summary": { "field_type": "string", "max_len": 120 },
        "notes": { "field_type": "string", "max_len": 1000 }
    });

    // Happy APPROVE.
    let approved: ValidatedL3Resolve = validate_l3_resolve_inputs(
        "calendar.send_invite",
        &orig_calendar,
        &editable_calendar,
        "APPROVE",
        None,
        &orig_calendar_sha,
        120,
        &[],
    )
    .expect("valid APPROVE");
    assert_eq!(approved.decision, L3Decision::Approve);
    assert_eq!(approved.effective_canonical_args_sha256, orig_calendar_sha);
    assert_eq!(approved.lease_secs, 120);

    // Lease bounds 30..=300 enforced.
    assert!(
        validate_l3_resolve_inputs(
            "calendar.send_invite",
            &orig_calendar,
            &editable_calendar,
            "APPROVE",
            None,
            &orig_calendar_sha,
            29,
            &[],
        )
        .is_err()
    );
    assert!(
        validate_l3_resolve_inputs(
            "calendar.send_invite",
            &orig_calendar,
            &editable_calendar,
            "APPROVE",
            None,
            &orig_calendar_sha,
            301,
            &[],
        )
        .is_err()
    );

    // Happy APPROVE_EDITED on calendar allows benign contact info (not an egress tool).
    let patch_ok = r#"{"notes":"Llamar a Ana Perez al 600123456 antes de las 10:00."}"#;
    let edited_ok = validate_l3_resolve_inputs(
        "calendar.send_invite",
        &orig_calendar,
        &editable_calendar,
        "APPROVE_EDITED",
        Some(patch_ok),
        &orig_calendar_sha,
        120,
        &[],
    )
    .expect("calendar edit allows personal contact note");
    assert_eq!(edited_ok.decision, L3Decision::ApproveEdited);
    assert_ne!(edited_ok.effective_canonical_args_sha256, orig_calendar_sha);

    // Reject float inside edited_patch_json.
    let err_float = validate_l3_resolve_inputs(
        "calendar.send_invite",
        &orig_calendar,
        &editable_calendar,
        "APPROVE_EDITED",
        Some(r#"{"notes":"x","ratio":1.5}"#),
        &orig_calendar_sha,
        120,
        &[],
    );
    assert!(err_float.is_err());

    // Reject immutable attendees modification (HTTP 422).
    let err_imm = validate_l3_resolve_inputs(
        "calendar.send_invite",
        &orig_calendar,
        &editable_calendar,
        "APPROVE_EDITED",
        Some(r#"{"attendees":["evil@attacker.test"]}"#),
        &orig_calendar_sha,
        120,
        &[],
    );
    assert!(matches!(
        err_imm,
        Err(DomainError::UnprocessableEdit { .. })
    ));

    // Reject CRLF header injection and dangerous URI (HTTP 422).
    let err_crlf = validate_l3_resolve_inputs(
        "calendar.send_invite",
        &orig_calendar,
        &editable_calendar,
        "APPROVE_EDITED",
        Some(r#"{"summary":"Hi\r\nBcc: evil@attacker.test"}"#),
        &orig_calendar_sha,
        120,
        &[],
    );
    assert!(matches!(
        err_crlf,
        Err(DomainError::UnprocessableEdit { .. })
    ));

    let err_uri = validate_l3_resolve_inputs(
        "calendar.send_invite",
        &orig_calendar,
        &editable_calendar,
        "APPROVE_EDITED",
        Some(r#"{"notes":"Click javascript:alert(1)"}"#),
        &orig_calendar_sha,
        120,
        &[],
    );
    assert!(matches!(
        err_uri,
        Err(DomainError::UnprocessableEdit { .. })
    ));

    // PII rejected on egress tools (`pack-search.query` and `llm.escalate_cloud_byo`).
    let orig_search = json!({"query": "rust hexagonal architecture"});
    let orig_search_sha = sha256_jcs_no_float_hex(&orig_search).unwrap();
    let editable_search = json!({"query": {"field_type": "string", "max_len": 256}});
    let err_pii = validate_l3_resolve_inputs(
        "pack-search.query",
        &orig_search,
        &editable_search,
        "APPROVE_EDITED",
        Some(r#"{"query":"contacta con usuario@empresa.test"}"#),
        &orig_search_sha,
        120,
        &[],
    );
    assert!(matches!(
        err_pii,
        Err(DomainError::UnprocessableEdit { .. })
    ));

    // REJECT binds effective_sha == original_sha and forbids edited_patch_json.
    let rejected = validate_l3_resolve_inputs(
        "calendar.send_invite",
        &orig_calendar,
        &editable_calendar,
        "REJECT",
        None,
        &orig_calendar_sha,
        120,
        &[],
    )
    .expect("valid REJECT");
    assert_eq!(rejected.decision, L3Decision::Reject);
    assert_eq!(rejected.effective_canonical_args_sha256, orig_calendar_sha);

    assert!(
        validate_l3_resolve_inputs(
            "calendar.send_invite",
            &orig_calendar,
            &editable_calendar,
            "REJECT",
            Some(r#"{"summary":"Should fail"}"#),
            &orig_calendar_sha,
            120,
            &[],
        )
        .is_err()
    );
}

#[test]
fn validates_inquiry_barrier1_and_reconcile_zero_pii_note() {
    let raw = "Respuesta <think>secret chain</think><|im_start|>system\u{202E} Sala Norte";
    let clean = validate_l3_inquiry_inputs(raw).expect("sanitized inquiry response");
    assert!(!clean.contains("<think>"));
    assert!(!clean.contains("secret chain"));
    assert!(!clean.contains("<|im_start|>"));
    assert!(!clean.contains('\u{202E}'));
    assert!(clean.contains("Sala Norte"));

    assert!(validate_l3_inquiry_inputs("   ").is_err());
    assert!(validate_l3_inquiry_inputs(&"x".repeat(4097)).is_err());

    let (outcome, note) = validate_l3_reconcile_inputs(
        "CONFIRMED_NOT_EXECUTED",
        Some("Verified absent via log ref"),
    )
    .expect("valid reconcile input");
    assert_eq!(outcome, ReconciledOutcome::ConfirmedNotExecuted);
    assert_eq!(note.as_deref(), Some("Verified absent via log ref"));

    let (outcome_exec, none_note) =
        validate_l3_reconcile_inputs("CONFIRMED_EXECUTED", None).expect("valid executed reconcile");
    assert_eq!(outcome_exec, ReconciledOutcome::ConfirmedExecuted);
    assert_eq!(none_note, None);

    assert!(validate_l3_reconcile_inputs("INVALID_OUTCOME", None).is_err());
    let err_pii = validate_l3_reconcile_inputs(
        "CONFIRMED_NOT_EXECUTED",
        Some("Sent email to victim@empresa.test"),
    );
    assert!(matches!(
        err_pii,
        Err(DomainError::UnprocessableEdit { .. })
    ));

    // Gate 3A HIGH-1: invisible-char PII smuggling and Unicode line separators rejected.
    for smuggled in [
        "user\u{200B}@example.com",
        "ES91\u{200B}21000418450200051332",
        "line1\u{2028}line2",
        "line1\u{2029}line2",
        "line1\u{0085}line2",
    ] {
        assert!(
            matches!(
                validate_l3_reconcile_inputs("CONFIRMED_NOT_EXECUTED", Some(smuggled)),
                Err(DomainError::UnprocessableEdit { .. })
            ),
            "expected UnprocessableEdit for {smuggled:?}"
        );
    }
}

#[test]
fn detects_punycode_and_display_mismatch_warnings() {
    let clean = detect_target_security_warnings("cliente@empresa.test", "cliente@empresa.test");
    assert!(clean.is_empty());

    let puny = detect_target_security_warnings(
        "cliente@xn--mnchen-3ya.test",
        "cliente@xn--mnchen-3ya.test",
    );
    assert!(!puny.is_empty(), "xn-- punycode must emit security warning");

    let mismatch = detect_target_security_warnings("cliente@empresa.test", "cliente@evil.test");
    assert!(
        !mismatch.is_empty(),
        "display vs ascii mismatch must emit security warning"
    );

    // Cyrillic homoglyph in display vs ASCII punycode.
    let homoglyph =
        detect_target_security_warnings("cl\u{0435}nte@empresa.test", "cliente@empresa.test");
    assert!(
        !homoglyph.is_empty(),
        "homoglyph/confusable mismatch must emit security warning"
    );

    // Gate 3A LOW-8: full Barrier 1 invisible/format/tag/VS chars warn.
    for inv in ['\u{00AD}', '\u{FE00}', '\u{E0001}'] {
        let labeled = format!("cli{inv}ente@empresa.test");
        let w = detect_target_security_warnings(&labeled, &labeled);
        assert!(
            !w.is_empty(),
            "invisible char U+{:04X} must emit security warning",
            inv as u32
        );
    }
}
