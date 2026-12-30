//! Pure L3 approval, `INQUIRY`, and `UNKNOWN_EXTERNAL_OUTCOME` reconciliation service
//! (`#![forbid(unsafe_code)]`, zero I/O, zero network, zero wall-clock calls).

use std::collections::BTreeMap;

use nuka_domain::autonomy::{
    EditableFieldSpec, EditableFieldsPolicy, FieldType, L3Decision, MAX_L3_LEASE_SECS,
    MIN_L3_LEASE_SECS, ReconciledOutcome, merge_rfc7396, validate_approve_edited_patch,
};
use nuka_domain::barrier1::sanitize_untrusted_text;
use nuka_domain::jcs::{parse_json_no_float, sha256_jcs_no_float_hex, validate_no_float};
use nuka_domain::pii::scrub_pii;
use nuka_domain::{ActionId, ActionStorageScope, DataClassification, DomainError};
use serde_json::{Map, Value};

/// Maximum tolerated clock skew between server clock and client signature timestamp (seconds).
pub const L3_CLOCK_SKEW_MAX_SECS: i64 = 300;
/// Maximum TTL for high-risk, destructive, financial, or `cloud_byo` L3 actions (15 min).
pub const L3_TTL_HIGH_RISK_SECS: u64 = 900;
/// Maximum TTL for draft tools such as `calendar.*` and `mail.*` (48 h).
pub const L3_TTL_DRAFT_SECS: u64 = 172_800;
/// Maximum character count accepted for an `INQUIRY` user response.
pub const L3_INQUIRY_MAX_CHARS: usize = 4_096;
/// Maximum character count accepted for a zero-PII reconciliation evidence note.
pub const L3_EVIDENCE_NOTE_MAX_CHARS: usize = 512;

/// Cryptographic domain separation tags (`docs/03_Documento_de_Arquitectura.md` §6.3).
pub const L3_APPROVAL_DOMAIN_TAG: &[u8] = b"nuka-l3-approval-v1\0";
pub const L3_INQUIRY_DOMAIN_TAG: &[u8] = b"nuka-l3-inquiry-v1\0";
pub const L3_RECONCILE_DOMAIN_TAG: &[u8] = b"nuka-l3-reconcile-v1\0";

/// Result of validating an L3 resolution request before hardware `ES256` verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedL3Resolve {
    pub decision: L3Decision,
    pub effective_args: Value,
    pub effective_canonical_args_sha256: String,
    pub edited_payload: Option<Value>,
    pub lease_secs: u64,
}

fn constant_time_eq_str(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn require_non_empty(field: &'static str, value: &str) -> Result<(), DomainError> {
    if value.trim().is_empty() {
        return Err(DomainError::InvalidIdentifier {
            field,
            reason: "must not be empty".to_owned(),
        });
    }
    Ok(())
}

/// Validates strict cross-DB isolation between `action_id` prefix and `DataClassification`:
/// - `act_eph_*` is reserved strictly for `TERCEROS`.
/// - `act_vlt_*` is reserved strictly for `PERSONAL`, `INTERNAL`, and `CONFIDENTIAL`.
pub fn validate_l3_prefix_classification(
    action_id: &str,
    classification: DataClassification,
) -> Result<ActionStorageScope, DomainError> {
    let parsed = ActionId::new(action_id)?;
    let scope = parsed.storage_scope();
    let matches = matches!(
        (scope, classification),
        (ActionStorageScope::Ephemeral, DataClassification::Terceros)
            | (
                ActionStorageScope::Vault,
                DataClassification::Personal
                    | DataClassification::Internal
                    | DataClassification::Confidential
            )
    );
    if !matches {
        return Err(DomainError::Forbidden(format!(
            "action_id scope {scope:?} is forbidden for classification {classification:?}"
        )));
    }
    Ok(scope)
}

fn is_high_risk_tool(tool_name: &str) -> bool {
    let lower = tool_name.trim().to_ascii_lowercase();
    if lower == "llm.escalate_cloud_byo" {
        return true;
    }
    const HIGH_RISK_TOKENS: &[&str] = &[
        "delete", "destroy", "wipe", "purge", "revoke", "transfer", "payment", "pay", "wire",
        "bank", "shell", "exec", "drop", "truncate", "shutdown", "reboot", "unlock", "escalate",
        "disarm", "remove", "rm_",
    ];
    HIGH_RISK_TOKENS.iter().any(|tok| lower.contains(tok))
}

fn is_draft_tool(tool_name: &str) -> bool {
    let lower = tool_name.trim().to_ascii_lowercase();
    lower.starts_with("calendar.")
        || lower.starts_with("mail.")
        || lower.starts_with("email.")
        || lower.starts_with("draft.")
        || lower.starts_with("message.")
}

/// Computes the allowed L3 action TTL enforcing risk-differentiated caps:
/// - `<= 900 s` (15 min) for `llm.escalate_cloud_byo`, destructive, financial, or unknown tools.
/// - `<= 172_800 s` (48 h) for draft tools (`calendar.*`, `mail.*`, etc.).
pub fn compute_l3_ttl_secs(
    tool_name: &str,
    requested_ttl_secs: Option<u64>,
) -> Result<u64, DomainError> {
    let cap = if is_high_risk_tool(tool_name) {
        L3_TTL_HIGH_RISK_SECS
    } else if is_draft_tool(tool_name) {
        L3_TTL_DRAFT_SECS
    } else {
        L3_TTL_HIGH_RISK_SECS
    };
    match requested_ttl_secs {
        None => Ok(cap),
        Some(0) => Err(DomainError::PolicyViolation(
            "L3 TTL must be at least 1 second".to_owned(),
        )),
        Some(secs) if secs > cap => Err(DomainError::PolicyViolation(format!(
            "requested L3 TTL {secs}s exceeds cap {cap}s for tool `{tool_name}`"
        ))),
        Some(secs) => Ok(secs),
    }
}

/// Verifies `|server_now - client_timestamp| <= 300 s` using deterministic clock inputs.
pub fn validate_l3_client_timestamp(
    server_now_unix_millis: i64,
    client_timestamp_unix_secs: i64,
) -> Result<(), DomainError> {
    let server_now_secs = server_now_unix_millis.div_euclid(1_000);
    let skew = i128::from(server_now_secs) - i128::from(client_timestamp_unix_secs);
    if skew.abs() > i128::from(L3_CLOCK_SKEW_MAX_SECS) {
        return Err(DomainError::PolicyViolation(format!(
            "client_timestamp skew {skew}s exceeds allowed +/-{L3_CLOCK_SKEW_MAX_SECS}s"
        )));
    }
    Ok(())
}

/// Normative input for building the 14-field RFC 8785 JCS approval signing payload
/// (`docs/03_Documento_de_Arquitectura.md` §6.3C, tag `nuka-l3-approval-v1\0`).
#[derive(Debug, Clone)]
pub struct L3ApprovalSigningInput<'a> {
    pub tenant_id: &'a str,
    pub action_id: &'a str,
    pub device_id: &'a str,
    pub decision: &'a str,
    pub tool_name: &'a str,
    pub data_classification: &'a str,
    pub target_ascii_punycode: &'a str,
    pub original_canonical_args_sha256: &'a str,
    pub effective_canonical_args_sha256: &'a str,
    pub challenge_nonce: &'a str,
    pub edited_payload: Option<&'a Value>,
    pub expires_at: &'a str,
    pub client_timestamp: i64,
}

fn require_sha256_hex(field: &'static str, value: &str) -> Result<(), DomainError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(DomainError::InvalidIdentifier {
            field,
            reason: "must be 64 lowercase hexadecimal characters".to_owned(),
        });
    }
    Ok(())
}

fn validate_classification_str(value: &str) -> Result<(), DomainError> {
    match value {
        "PERSONAL" | "INTERNAL" | "CONFIDENTIAL" | "TERCEROS" => Ok(()),
        _ => Err(DomainError::PolicyViolation(format!(
            "unsupported data_classification `{value}`"
        ))),
    }
}

/// Builds the exact 14-field zero-float canonical JCS signing payload for `nuka-l3-approval-v1\0`
/// (`docs/03_Documento_de_Arquitectura.md` §6.3C).
pub fn build_l3_approval_signing_payload(
    input: &L3ApprovalSigningInput<'_>,
) -> Result<Value, DomainError> {
    require_non_empty("tenant_id", input.tenant_id)?;
    require_non_empty("action_id", input.action_id)?;
    require_non_empty("device_id", input.device_id)?;
    require_non_empty("tool_name", input.tool_name)?;
    validate_classification_str(input.data_classification)?;
    require_non_empty("target_ascii_punycode", input.target_ascii_punycode)?;
    require_sha256_hex(
        "original_canonical_args_sha256",
        input.original_canonical_args_sha256,
    )?;
    require_sha256_hex(
        "effective_canonical_args_sha256",
        input.effective_canonical_args_sha256,
    )?;
    require_non_empty("challenge_nonce", input.challenge_nonce)?;
    require_non_empty("expires_at", input.expires_at)?;

    let decision = parse_decision(input.decision)?;
    let edited_value = match (decision, input.edited_payload) {
        (L3Decision::ApproveEdited, Some(patch)) => {
            validate_no_float(patch)?;
            patch.clone()
        }
        (L3Decision::ApproveEdited, None) => {
            return Err(DomainError::PolicyViolation(
                "APPROVE_EDITED signing payload requires edited_payload".to_owned(),
            ));
        }
        (L3Decision::Approve | L3Decision::Reject, None) => {
            if !constant_time_eq_str(
                input.original_canonical_args_sha256,
                input.effective_canonical_args_sha256,
            ) {
                return Err(DomainError::PolicyViolation(
                    "APPROVE/REJECT requires effective_canonical_args_sha256 == original_canonical_args_sha256".to_owned(),
                ));
            }
            Value::Null
        }
        (L3Decision::Approve | L3Decision::Reject, Some(_)) => {
            return Err(DomainError::PolicyViolation(
                "APPROVE/REJECT signing payload forbids edited_payload".to_owned(),
            ));
        }
    };

    let mut map = Map::new();
    map.insert("v".to_owned(), Value::from(1));
    map.insert(
        "tenant_id".to_owned(),
        Value::String(input.tenant_id.to_owned()),
    );
    map.insert(
        "action_id".to_owned(),
        Value::String(input.action_id.to_owned()),
    );
    map.insert(
        "device_id".to_owned(),
        Value::String(input.device_id.to_owned()),
    );
    map.insert(
        "decision".to_owned(),
        Value::String(input.decision.to_owned()),
    );
    map.insert(
        "tool_name".to_owned(),
        Value::String(input.tool_name.to_owned()),
    );
    map.insert(
        "data_classification".to_owned(),
        Value::String(input.data_classification.to_owned()),
    );
    map.insert(
        "target_ascii_punycode".to_owned(),
        Value::String(input.target_ascii_punycode.to_owned()),
    );
    map.insert(
        "original_canonical_args_sha256".to_owned(),
        Value::String(input.original_canonical_args_sha256.to_owned()),
    );
    map.insert(
        "effective_canonical_args_sha256".to_owned(),
        Value::String(input.effective_canonical_args_sha256.to_owned()),
    );
    map.insert(
        "challenge_nonce".to_owned(),
        Value::String(input.challenge_nonce.to_owned()),
    );
    map.insert("edited_payload".to_owned(), edited_value);
    map.insert(
        "expires_at".to_owned(),
        Value::String(input.expires_at.to_owned()),
    );
    map.insert(
        "client_timestamp".to_owned(),
        Value::from(input.client_timestamp),
    );

    let payload = Value::Object(map);
    validate_no_float(&payload)?;
    Ok(payload)
}

/// Builds the zero-float canonical JCS signing payload for `nuka-l3-inquiry-v1\0`
/// (`docs/03_Documento_de_Arquitectura.md` §6.3).
pub fn build_l3_inquiry_signing_payload(
    tenant_id: &str,
    action_id: &str,
    device_id: &str,
    challenge_nonce: &str,
    inquiry_response: &str,
    client_timestamp: i64,
) -> Result<Value, DomainError> {
    require_non_empty("tenant_id", tenant_id)?;
    require_non_empty("action_id", action_id)?;
    require_non_empty("device_id", device_id)?;
    require_non_empty("challenge_nonce", challenge_nonce)?;
    require_non_empty("inquiry_response", inquiry_response)?;

    let mut map = Map::new();
    map.insert("v".to_owned(), Value::from(1));
    map.insert("tenant_id".to_owned(), Value::String(tenant_id.to_owned()));
    map.insert("action_id".to_owned(), Value::String(action_id.to_owned()));
    map.insert("device_id".to_owned(), Value::String(device_id.to_owned()));
    map.insert(
        "challenge_nonce".to_owned(),
        Value::String(challenge_nonce.to_owned()),
    );
    map.insert(
        "inquiry_response".to_owned(),
        Value::String(inquiry_response.to_owned()),
    );
    map.insert("client_timestamp".to_owned(), Value::from(client_timestamp));

    let payload = Value::Object(map);
    validate_no_float(&payload)?;
    Ok(payload)
}

/// Builds the zero-float canonical JCS signing payload for `nuka-l3-reconcile-v1\0`
/// (`docs/03_Documento_de_Arquitectura.md` §6.3).
#[allow(clippy::too_many_arguments)]
pub fn build_l3_reconcile_signing_payload(
    tenant_id: &str,
    action_id: &str,
    device_id: &str,
    execution_lease_id: &str,
    external_idempotency_key: &str,
    reconciled_outcome: ReconciledOutcome,
    evidence_note_0pii: Option<&str>,
    client_timestamp: i64,
) -> Result<Value, DomainError> {
    require_non_empty("tenant_id", tenant_id)?;
    require_non_empty("action_id", action_id)?;
    require_non_empty("device_id", device_id)?;
    require_non_empty("execution_lease_id", execution_lease_id)?;
    require_non_empty("external_idempotency_key", external_idempotency_key)?;

    let outcome_str = match reconciled_outcome {
        ReconciledOutcome::ConfirmedExecuted => "CONFIRMED_EXECUTED",
        ReconciledOutcome::ConfirmedNotExecuted => "CONFIRMED_NOT_EXECUTED",
    };

    let mut map = Map::new();
    map.insert("v".to_owned(), Value::from(1));
    map.insert("tenant_id".to_owned(), Value::String(tenant_id.to_owned()));
    map.insert("action_id".to_owned(), Value::String(action_id.to_owned()));
    map.insert("device_id".to_owned(), Value::String(device_id.to_owned()));
    map.insert(
        "execution_lease_id".to_owned(),
        Value::String(execution_lease_id.to_owned()),
    );
    map.insert(
        "external_idempotency_key".to_owned(),
        Value::String(external_idempotency_key.to_owned()),
    );
    map.insert(
        "reconciled_outcome".to_owned(),
        Value::String(outcome_str.to_owned()),
    );
    map.insert(
        "evidence_note_0pii".to_owned(),
        match evidence_note_0pii {
            Some(note) => Value::String(note.to_owned()),
            None => Value::Null,
        },
    );
    map.insert("client_timestamp".to_owned(), Value::from(client_timestamp));

    let payload = Value::Object(map);
    validate_no_float(&payload)?;
    Ok(payload)
}

fn parse_decision(raw: &str) -> Result<L3Decision, DomainError> {
    match raw {
        "APPROVE" => Ok(L3Decision::Approve),
        "APPROVE_EDITED" => Ok(L3Decision::ApproveEdited),
        "REJECT" => Ok(L3Decision::Reject),
        _ => Err(DomainError::PolicyViolation(format!(
            "unsupported L3 decision `{raw}`"
        ))),
    }
}

fn parse_editable_fields_policy(
    tool_name: &str,
    editable_fields_json: &Value,
) -> Result<EditableFieldsPolicy, DomainError> {
    let obj = editable_fields_json
        .as_object()
        .ok_or_else(|| DomainError::UnprocessableEdit {
            code: "INVALID_EDITABLE_POLICY",
            reason: "editable_fields_json must be a JSON object".to_owned(),
        })?;

    let mut editable_fields = BTreeMap::new();
    for (field_name, raw_spec) in obj {
        let spec_obj = raw_spec
            .as_object()
            .ok_or_else(|| DomainError::UnprocessableEdit {
                code: "INVALID_EDITABLE_POLICY",
                reason: format!("editable field spec `{field_name}` must be an object"),
            })?;
        let type_str = spec_obj
            .get("field_type")
            .or_else(|| spec_obj.get("type"))
            .and_then(Value::as_str)
            .ok_or_else(|| DomainError::UnprocessableEdit {
                code: "INVALID_EDITABLE_POLICY",
                reason: format!("editable field `{field_name}` missing string field_type"),
            })?;
        let field_type = match type_str {
            "string" => FieldType::String,
            "integer" => FieldType::Integer,
            "boolean" => FieldType::Boolean,
            _ => {
                return Err(DomainError::UnprocessableEdit {
                    code: "INVALID_EDITABLE_POLICY",
                    reason: format!(
                        "editable field `{field_name}` has unsupported type `{type_str}`"
                    ),
                });
            }
        };
        let max_len = match spec_obj.get("max_len") {
            None | Some(Value::Null) => None,
            Some(v) => {
                let n = v.as_u64().ok_or_else(|| DomainError::UnprocessableEdit {
                    code: "INVALID_EDITABLE_POLICY",
                    reason: format!("editable field `{field_name}` max_len must be an integer"),
                })?;
                Some(
                    usize::try_from(n).map_err(|_| DomainError::UnprocessableEdit {
                        code: "INVALID_EDITABLE_POLICY",
                        reason: format!("editable field `{field_name}` max_len overflows usize"),
                    })?,
                )
            }
        };
        let pattern = match spec_obj.get("pattern") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => Some(s.clone()),
            Some(_) => {
                return Err(DomainError::UnprocessableEdit {
                    code: "INVALID_EDITABLE_POLICY",
                    reason: format!("editable field `{field_name}` pattern must be a string"),
                });
            }
        };
        editable_fields.insert(
            field_name.clone(),
            EditableFieldSpec {
                field_type,
                max_len,
                pattern,
            },
        );
    }

    Ok(EditableFieldsPolicy {
        tool_name: tool_name.to_owned(),
        editable_fields,
        immutable_fields: Vec::new(),
    })
}

/// Validates L3 resolution inputs (`APPROVE`, `APPROVE_EDITED`, `REJECT`) including lease bounds
/// (`30..=300` s), zero-float JCS digest verification of `original_args`, and RFC 7396 HTTP 422
/// edit enforcement.
#[allow(clippy::too_many_arguments)]
pub fn validate_l3_resolve_inputs(
    tool_name: &str,
    original_args: &Value,
    editable_fields_json: &Value,
    decision_raw: &str,
    edited_patch_json: Option<&str>,
    expected_original_sha256: &str,
    lease_secs: u64,
    custom_pii_terms: &[String],
) -> Result<ValidatedL3Resolve, DomainError> {
    let decision = parse_decision(decision_raw)?;
    if !(MIN_L3_LEASE_SECS..=MAX_L3_LEASE_SECS).contains(&lease_secs) {
        return Err(DomainError::PolicyViolation(format!(
            "L3 lease {lease_secs}s outside allowed {MIN_L3_LEASE_SECS}..={MAX_L3_LEASE_SECS}s"
        )));
    }

    let original_sha = sha256_jcs_no_float_hex(original_args)?;
    if !constant_time_eq_str(&original_sha, expected_original_sha256) {
        return Err(DomainError::UnprocessableEdit {
            code: "ORIGINAL_SHA256_MISMATCH",
            reason: "original_canonical_args_sha256 does not match RFC 8785 JCS hash".to_owned(),
        });
    }

    match decision {
        L3Decision::Approve | L3Decision::Reject => {
            if edited_patch_json.is_some() {
                return Err(DomainError::UnprocessableEdit {
                    code: "UNEXPECTED_PATCH",
                    reason: "edited_patch_json is forbidden for APPROVE and REJECT".to_owned(),
                });
            }
            Ok(ValidatedL3Resolve {
                decision,
                effective_args: original_args.clone(),
                effective_canonical_args_sha256: original_sha,
                edited_payload: None,
                lease_secs,
            })
        }
        L3Decision::ApproveEdited => {
            let raw_patch = edited_patch_json.ok_or_else(|| DomainError::UnprocessableEdit {
                code: "MISSING_PATCH",
                reason: "APPROVE_EDITED requires edited_patch_json".to_owned(),
            })?;
            let patch = parse_json_no_float(raw_patch)?;
            let policy = parse_editable_fields_policy(tool_name, editable_fields_json)?;
            let merged = merge_rfc7396(original_args, &patch)?;
            let effective_sha = sha256_jcs_no_float_hex(&merged)?;
            let approved = validate_approve_edited_patch(
                original_args,
                &patch,
                &policy,
                &effective_sha,
                custom_pii_terms,
            )?;
            Ok(ValidatedL3Resolve {
                decision,
                effective_args: approved.effective_args,
                effective_canonical_args_sha256: approved.effective_canonical_args_sha256,
                edited_payload: Some(patch),
                lease_secs,
            })
        }
    }
}

/// Verifies a client-claimed effective SHA-256 digest in constant time against a validated resolution.
pub fn verify_effective_sha256(
    resolved: &ValidatedL3Resolve,
    claimed_effective_sha256: &str,
) -> Result<(), DomainError> {
    if !constant_time_eq_str(
        &resolved.effective_canonical_args_sha256,
        claimed_effective_sha256,
    ) {
        return Err(DomainError::UnprocessableEdit {
            code: "SHA256_MISMATCH",
            reason: "effective_canonical_args_sha256 does not match RFC 8785 JCS hash".to_owned(),
        });
    }
    Ok(())
}

/// Validates and sanitizes an `INQUIRY` user response through Barrier 1.
pub fn validate_l3_inquiry_inputs(raw_response: &str) -> Result<String, DomainError> {
    if raw_response.trim().is_empty() {
        return Err(DomainError::PolicyViolation(
            "inquiry_response must not be empty".to_owned(),
        ));
    }
    if raw_response.chars().count() > L3_INQUIRY_MAX_CHARS {
        return Err(DomainError::PolicyViolation(format!(
            "inquiry_response exceeds maximum length of {L3_INQUIRY_MAX_CHARS} characters"
        )));
    }
    let clean = sanitize_untrusted_text(raw_response);
    let trimmed = clean.trim();
    if trimmed.is_empty() {
        return Err(DomainError::PolicyViolation(
            "inquiry_response is empty after Barrier 1 sanitization".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

/// Validates `UNKNOWN_EXTERNAL_OUTCOME` reconciliation inputs and enforces zero PII in
/// `evidence_note_0pii`.
pub fn validate_l3_reconcile_inputs(
    outcome_raw: &str,
    evidence_note_0pii: Option<&str>,
) -> Result<(ReconciledOutcome, Option<String>), DomainError> {
    let outcome = match outcome_raw {
        "CONFIRMED_EXECUTED" => ReconciledOutcome::ConfirmedExecuted,
        "CONFIRMED_NOT_EXECUTED" => ReconciledOutcome::ConfirmedNotExecuted,
        _ => {
            return Err(DomainError::PolicyViolation(format!(
                "invalid reconciled_outcome `{outcome_raw}`"
            )));
        }
    };

    let sanitized_note = match evidence_note_0pii {
        None => None,
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else {
                if trimmed.chars().count() > L3_EVIDENCE_NOTE_MAX_CHARS {
                    return Err(DomainError::UnprocessableEdit {
                        code: "EVIDENCE_NOTE_TOO_LONG",
                        reason: format!(
                            "evidence_note_0pii exceeds {L3_EVIDENCE_NOTE_MAX_CHARS} characters"
                        ),
                    });
                }
                if trimmed
                    .chars()
                    .any(|c| matches!(c, '\r' | '\n' | '\u{0085}' | '\u{2028}' | '\u{2029}'))
                {
                    return Err(DomainError::UnprocessableEdit {
                        code: "CRLF_INJECTION",
                        reason: "evidence_note_0pii must be a single line".to_owned(),
                    });
                }
                let clean = sanitize_untrusted_text(trimmed);
                let clean_trimmed = clean.trim();
                if scrub_pii(trimmed, &[]).has_pii() || scrub_pii(clean_trimmed, &[]).has_pii() {
                    return Err(DomainError::UnprocessableEdit {
                        code: "PII_IN_EVIDENCE_NOTE",
                        reason: "evidence_note_0pii must not contain PII".to_owned(),
                    });
                }
                if clean_trimmed.is_empty() {
                    None
                } else {
                    Some(clean_trimmed.to_owned())
                }
            }
        }
    };

    Ok((outcome, sanitized_note))
}

fn contains_invisible_or_bidi(s: &str) -> bool {
    s.chars().any(|ch| {
        matches!(
            ch,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{061C}'
                | '\u{115F}'..='\u{1160}'
                | '\u{17B4}'..='\u{17B5}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{2069}'
                | '\u{206A}'..='\u{206F}'
                | '\u{3164}'
                | '\u{FE00}'..='\u{FE0F}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{FFF9}'..='\u{FFFB}'
                | '\u{E0000}'..='\u{E007F}'
                | '\u{E0100}'..='\u{E01EF}'
        )
    })
}

/// Detects Punycode (`xn--`), display-vs-ASCII mismatches, non-ASCII homoglyphs, and
/// invisible/bidi spoofing characters for L3 approval cards.
pub fn detect_target_security_warnings(
    target_display: &str,
    target_ascii_punycode: &str,
) -> Vec<String> {
    let mut warnings = Vec::new();
    let display = target_display.trim();
    let ascii = target_ascii_punycode.trim();

    if display.to_ascii_lowercase().contains("xn--") || ascii.to_ascii_lowercase().contains("xn--")
    {
        warnings.push(
            "Target contains Punycode (IDN xn--) label; verify exact destination.".to_owned(),
        );
    }
    if !display.eq_ignore_ascii_case(ascii) {
        warnings.push(
            "Target display label differs from canonical ASCII/Punycode destination.".to_owned(),
        );
    }
    if !display.is_ascii() {
        warnings.push(
            "Target display label contains non-ASCII characters (possible homoglyph/confusable)."
                .to_owned(),
        );
    }
    if contains_invisible_or_bidi(display) || contains_invisible_or_bidi(ascii) {
        warnings.push("Target contains invisible or bidi override control characters.".to_owned());
    }
    warnings
}
