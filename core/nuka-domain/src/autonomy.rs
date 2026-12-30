//! L0-L3 autonomy policies, HA L2 whitelist, RBAC, device L3 eligibility,
//! L3 crash-safe state machine, and RFC 7396 `APPROVE_EDITED` HTTP 422 validation.

use std::collections::BTreeMap;

use crate::jcs::{sha256_jcs_no_float_hex, validate_no_float};
use crate::markdown_ast::{is_dangerous_uri, is_dangerous_uri_scheme_only};
use crate::pii::scrub_pii;
use crate::{DataClassification, DomainError, LanguageCode, TaintState};
use regex::RegexBuilder;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use unicode_normalization::UnicodeNormalization;

/// Runtime deployment profile governing offline CRL trust requirements.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DeploymentMode {
    PersonalF0F3,
    B2bF40,
}

/// 4-role RBAC model (`AUDITOR` acts as DPO).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum UserRole {
    Owner,
    Admin,
    Member,
    Auditor,
}

/// Device authentication mechanism. OIDC-only sessions are forbidden from L3 approvals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AuthMethod {
    HardwareEs256,
    OidcOnly,
}

/// Hardware attestation tier reported during device pairing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AttestationTier {
    StrongBox,
    Tee,
    Tpm2,
    SoftwareAudit,
}

/// Offline CRL verification status for a paired device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CrlStatus {
    VerifiedOfflineCrl,
    UnverifiedOffline,
    Revoked,
}

/// Validates whether `actor` can revoke or deactivate `target`.
/// `ADMIN` can never revoke/deactivate an `OWNER`.
pub fn can_manage_user(actor: UserRole, target: UserRole) -> Result<(), DomainError> {
    match (actor, target) {
        (UserRole::Owner, _) => Ok(()),
        (UserRole::Admin, UserRole::Member | UserRole::Auditor) => Ok(()),
        _ => Err(DomainError::Forbidden(format!(
            "role {actor:?} cannot manage role {target:?}"
        ))),
    }
}

/// Checks whether a device + auth method is eligible to sign L3 decisions.
pub fn check_l3_device_eligibility(
    mode: DeploymentMode,
    auth: AuthMethod,
    tier: AttestationTier,
    crl: CrlStatus,
    host_spki_confirmed: bool,
) -> Result<(), DomainError> {
    if auth != AuthMethod::HardwareEs256 {
        return Err(DomainError::Forbidden(
            "OIDC-only sessions cannot approve L3 actions".to_owned(),
        ));
    }
    if !host_spki_confirmed {
        return Err(DomainError::Forbidden(
            "host SPKI pin is not confirmed on device".to_owned(),
        ));
    }
    if !matches!(
        tier,
        AttestationTier::StrongBox | AttestationTier::Tee | AttestationTier::Tpm2
    ) {
        return Err(DomainError::Forbidden(
            "hardware attestation tier required for L3".to_owned(),
        ));
    }
    match crl {
        CrlStatus::Revoked => {
            return Err(DomainError::Forbidden(
                "device is revoked by CRL".to_owned(),
            ));
        }
        CrlStatus::UnverifiedOffline if mode == DeploymentMode::B2bF40 => {
            return Err(DomainError::Forbidden(
                "F4.0 B2B mode requires VERIFIED_OFFLINE_CRL".to_owned(),
            ));
        }
        CrlStatus::VerifiedOfflineCrl | CrlStatus::UnverifiedOffline => {}
    }
    Ok(())
}

/// Validates strict Home Assistant L2 service allowlist (`16..=28` C for `climate`, `Clean` only).
pub fn validate_ha_l2_service(
    domain: &str,
    service: &str,
    target_temp_celsius: Option<i32>,
    taint: TaintState,
) -> Result<(), DomainError> {
    if taint.is_tainted() {
        return Err(DomainError::TaintViolation {
            operation: "ha.l2_service",
        });
    }
    if service.trim().is_empty() {
        return Err(DomainError::PolicyViolation(
            "empty Home Assistant service name".to_owned(),
        ));
    }
    let d = domain.trim().to_ascii_lowercase();
    match d.as_str() {
        "light" | "scene" | "media_player" | "tts" | "wyoming" => Ok(()),
        "climate" => {
            if let Some(temp) = target_temp_celsius
                && !(16..=28).contains(&temp)
            {
                return Err(DomainError::PolicyViolation(format!(
                    "climate temperature {temp}C outside safe L2 range 16..=28C"
                )));
            }
            Ok(())
        }
        _ => Err(DomainError::PolicyViolation(format!(
            "domain `{domain}` is excluded from autonomous L2; requires L3"
        ))),
    }
}

/// Blocks autonomous `search.query` whenever context is `Tainted`.
pub fn validate_autonomous_search(taint: TaintState) -> Result<(), DomainError> {
    if taint.is_tainted() {
        return Err(DomainError::TaintViolation {
            operation: "search.query",
        });
    }
    Ok(())
}

/// Full policy guard for `llm.escalate_cloud_byo` combining taint, classification, and language pack.
pub fn validate_cloud_byo_policy(
    taint: TaintState,
    classification: DataClassification,
    lang: LanguageCode,
    is_l3_hardware_approved: bool,
) -> Result<(), DomainError> {
    if taint.is_tainted() {
        return Err(DomainError::TaintViolation {
            operation: "llm.escalate_cloud_byo",
        });
    }
    if matches!(
        classification,
        DataClassification::Confidential | DataClassification::Terceros
    ) {
        return Err(DomainError::PolicyViolation(format!(
            "classification {classification:?} is forbidden from cloud_byo escalation"
        )));
    }
    if !lang.is_pii_ner_verified() {
        return Err(DomainError::UnverifiedLanguage {
            code: lang.as_iso639_1(),
        });
    }
    if !is_l3_hardware_approved {
        return Err(DomainError::PolicyViolation(
            "cloud_byo escalation requires L3 hardware approval".to_owned(),
        ));
    }
    Ok(())
}

/// L3 / INQUIRY lifecycle states matching the dual-DB SQL triggers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum L3ActionStatus {
    WaitingData,
    PendingReview,
    ExecutingL3,
    UnknownExternalOutcome,
    Executed,
    ReconciledNotExecuted,
    Rejected,
    Expired,
}

/// L3 user decision recorded after hardware `ES256` verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum L3Decision {
    Approve,
    ApproveEdited,
    Reject,
}

/// Reconciliation outcome resolving `UNKNOWN_EXTERNAL_OUTCOME`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ReconciledOutcome {
    ConfirmedExecuted,
    ConfirmedNotExecuted,
}

/// Default L3 execution lease duration (120 s) and allowed bounds (30..=300 s).
pub const DEFAULT_L3_LEASE_SECS: u64 = 120;
pub const MIN_L3_LEASE_SECS: u64 = 30;
pub const MAX_L3_LEASE_SECS: u64 = 300;

/// Crash-safe L3 action state machine (zero blind retries after `EXECUTING_L3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct L3ActionMachine {
    pub action_id: String,
    pub status: L3ActionStatus,
    pub decision: Option<L3Decision>,
    pub inquiry_response: Option<String>,
    pub lease_secs: Option<u64>,
    pub reconciled_outcome: Option<ReconciledOutcome>,
}

impl L3ActionMachine {
    pub fn new_waiting_data(action_id: impl Into<String>) -> Self {
        Self {
            action_id: action_id.into(),
            status: L3ActionStatus::WaitingData,
            decision: None,
            inquiry_response: None,
            lease_secs: None,
            reconciled_outcome: None,
        }
    }

    pub fn new_pending_review(action_id: impl Into<String>) -> Self {
        Self {
            action_id: action_id.into(),
            status: L3ActionStatus::PendingReview,
            decision: None,
            inquiry_response: None,
            lease_secs: None,
            reconciled_outcome: None,
        }
    }

    /// Transitions `WaitingData -> PendingReview` with `decision = None`.
    pub fn record_inquiry_response(
        &mut self,
        sanitized_response: impl Into<String>,
    ) -> Result<(), DomainError> {
        if self.status != L3ActionStatus::WaitingData {
            return Err(DomainError::InvalidStateTransition {
                from: format!("{:?}", self.status),
                to: format!("{:?}", L3ActionStatus::PendingReview),
            });
        }
        self.inquiry_response = Some(sanitized_response.into());
        self.status = L3ActionStatus::PendingReview;
        self.decision = None;
        Ok(())
    }

    /// Transitions `PendingReview -> ExecutingL3` with a validated lease (`30..=300` s).
    pub fn begin_execution(
        &mut self,
        decision: L3Decision,
        lease_secs: u64,
    ) -> Result<(), DomainError> {
        if self.status != L3ActionStatus::PendingReview {
            return Err(DomainError::InvalidStateTransition {
                from: format!("{:?}", self.status),
                to: format!("{:?}", L3ActionStatus::ExecutingL3),
            });
        }
        if decision == L3Decision::Reject {
            return Err(DomainError::InvalidStateTransition {
                from: "PendingReview(REJECT)".to_owned(),
                to: format!("{:?}", L3ActionStatus::ExecutingL3),
            });
        }
        if !(MIN_L3_LEASE_SECS..=MAX_L3_LEASE_SECS).contains(&lease_secs) {
            return Err(DomainError::PolicyViolation(format!(
                "L3 lease {lease_secs}s outside allowed {MIN_L3_LEASE_SECS}..={MAX_L3_LEASE_SECS}s"
            )));
        }
        self.decision = Some(decision);
        self.lease_secs = Some(lease_secs);
        self.status = L3ActionStatus::ExecutingL3;
        Ok(())
    }

    /// Transitions `ExecutingL3 -> UnknownExternalOutcome` on timeout or crash.
    pub fn mark_unknown_external_outcome(&mut self) -> Result<(), DomainError> {
        if self.status != L3ActionStatus::ExecutingL3 {
            return Err(DomainError::InvalidStateTransition {
                from: format!("{:?}", self.status),
                to: format!("{:?}", L3ActionStatus::UnknownExternalOutcome),
            });
        }
        self.status = L3ActionStatus::UnknownExternalOutcome;
        Ok(())
    }

    /// Transitions `UnknownExternalOutcome -> Executed | ReconciledNotExecuted` exclusively.
    pub fn reconcile(&mut self, outcome: ReconciledOutcome) -> Result<(), DomainError> {
        if self.status != L3ActionStatus::UnknownExternalOutcome {
            return Err(DomainError::InvalidStateTransition {
                from: format!("{:?}", self.status),
                to: format!("{outcome:?}"),
            });
        }
        self.reconciled_outcome = Some(outcome);
        self.status = match outcome {
            ReconciledOutcome::ConfirmedExecuted => L3ActionStatus::Executed,
            ReconciledOutcome::ConfirmedNotExecuted => L3ActionStatus::ReconciledNotExecuted,
        };
        Ok(())
    }
}

/// Supported JSON field types for `editable_fields_json` schema validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FieldType {
    String,
    Integer,
    Boolean,
}

/// Schema rule for a single editable field in `APPROVE_EDITED`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditableFieldSpec {
    pub field_type: FieldType,
    pub max_len: Option<usize>,
    pub pattern: Option<String>,
}

/// Server-authored policy describing which fields are editable for a tool call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditableFieldsPolicy {
    pub tool_name: String,
    pub editable_fields: BTreeMap<String, EditableFieldSpec>,
    pub immutable_fields: Vec<String>,
}

/// Verified result of applying an RFC 7396 `APPROVE_EDITED` merge patch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovedEditResult {
    pub effective_args: Value,
    pub effective_canonical_args_sha256: String,
}

fn merge_rfc7396_inner(original: &Value, patch: &Value) -> Value {
    let Some(patch_obj) = patch.as_object() else {
        return patch.clone();
    };
    let mut target: Map<String, Value> = match original.as_object() {
        Some(obj) => obj.clone(),
        None => Map::new(),
    };
    for (k, v) in patch_obj {
        if v.is_null() {
            target.remove(k);
        } else {
            let base = target.get(k).unwrap_or(&Value::Null);
            let merged = merge_rfc7396_inner(base, v);
            target.insert(k.clone(), merged);
        }
    }
    Value::Object(target)
}

/// Applies RFC 7396 JSON Merge Patch strictly (0-float).
pub fn merge_rfc7396(original: &Value, patch: &Value) -> Result<Value, DomainError> {
    validate_no_float(original)?;
    validate_no_float(patch)?;
    Ok(merge_rfc7396_inner(original, patch))
}

const DEFAULT_IMMUTABLE_FIELDS: &[&str] =
    &["attendees", "recipients", "to", "cc", "bcc", "attachments"];

fn is_pii_egress_tool(tool_name: &str) -> bool {
    tool_name == "llm.escalate_cloud_byo"
        || tool_name == "search.query"
        || tool_name.starts_with("pack-search.")
}

fn header_injection_regex() -> &'static regex::Regex {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(r"(?im)\n[a-z0-9\-]+[ \t]*:")
            .expect("static header injection regex is valid")
    })
}

fn normalize_for_edit_security(s: &str) -> String {
    let stripped: String = s
        .chars()
        .filter(|ch| !crate::barrier1::is_forbidden_invisible(*ch))
        .map(|ch| match ch {
            '\u{0085}' | '\u{2028}' | '\u{2029}' => '\n',
            other => other,
        })
        .collect();
    stripped
        .nfkc()
        .filter(|ch| !crate::barrier1::is_forbidden_invisible(*ch))
        .map(|ch| match ch {
            '\u{0085}' | '\u{2028}' | '\u{2029}' => '\n',
            other => other,
        })
        .collect()
}

fn contains_header_injection(s: &str) -> bool {
    if s.contains('\r') || s.contains("\n\n") {
        return true;
    }
    header_injection_regex().is_match(s)
}

fn contains_dangerous_uri_token(s: &str) -> bool {
    if is_dangerous_uri(s) {
        return true;
    }
    for tok in s.split(|ch: char| {
        ch.is_whitespace()
            || matches!(
                ch,
                '"' | '\'' | '<' | '>' | '(' | ')' | '[' | ']' | '{' | '}' | '=' | ',' | ';'
            )
    }) {
        if tok.is_empty() {
            continue;
        }
        if is_dangerous_uri(tok) {
            return true;
        }
        // Scan after each `:` to catch delimiter-joined schemes such as `click:data:text/html,...`
        // while allowing benign `https://...` / `click:https://...`.
        let mut rest = tok;
        while let Some((_, after)) = rest.split_once(':') {
            if is_dangerous_uri_scheme_only(after) {
                return true;
            }
            rest = after;
        }
    }
    false
}

fn constant_time_eq_hex(a: &str, b: &str) -> bool {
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

/// Validates an `APPROVE_EDITED` RFC 7396 patch under HTTP 422 rules (`9a`, `9b`, `9c`)
/// and verifies `effective_canonical_args_sha256 == SHA-256(JCS(merged))`.
pub fn validate_approve_edited_patch(
    original_args: &Value,
    patch: &Value,
    policy: &EditableFieldsPolicy,
    claimed_effective_sha256: &str,
    custom_pii_terms: &[String],
) -> Result<ApprovedEditResult, DomainError> {
    let patch_obj = patch
        .as_object()
        .ok_or_else(|| DomainError::UnprocessableEdit {
            code: "INVALID_PATCH_TYPE",
            reason: "RFC 7396 APPROVE_EDITED patch must be a JSON object".to_owned(),
        })?;

    let effective_args = merge_rfc7396(original_args, patch)?;
    let enforce_pii = is_pii_egress_tool(&policy.tool_name);

    for (key, value) in patch_obj {
        if DEFAULT_IMMUTABLE_FIELDS.contains(&key.as_str())
            || policy.immutable_fields.iter().any(|f| f == key)
        {
            return Err(DomainError::UnprocessableEdit {
                code: "IMMUTABLE_FIELD",
                reason: format!("field `{key}` is immutable"),
            });
        }

        let spec =
            policy
                .editable_fields
                .get(key)
                .ok_or_else(|| DomainError::UnprocessableEdit {
                    code: "FIELD_NOT_EDITABLE",
                    reason: format!("field `{key}` is not listed in editable_fields_json"),
                })?;

        match (spec.field_type, value) {
            (FieldType::String, Value::String(s)) => {
                if let Some(max_len) = spec.max_len
                    && s.len() > max_len
                {
                    return Err(DomainError::UnprocessableEdit {
                        code: "MAX_LEN_EXCEEDED",
                        reason: format!("field `{key}` exceeds max_len {max_len}"),
                    });
                }
                if let Some(pattern) = &spec.pattern {
                    let re = RegexBuilder::new(pattern)
                        .size_limit(65_536)
                        .build()
                        .map_err(|e| DomainError::UnprocessableEdit {
                            code: "INVALID_POLICY_PATTERN",
                            reason: e.to_string(),
                        })?;
                    if !re.is_match(s) {
                        return Err(DomainError::UnprocessableEdit {
                            code: "PATTERN_MISMATCH",
                            reason: format!("field `{key}` does not match required pattern"),
                        });
                    }
                }
                let normalized = normalize_for_edit_security(s);
                // Rule 9b (ALL tools): CRLF/header injection and dangerous URIs (raw + normalized)
                if contains_header_injection(s) || contains_header_injection(&normalized) {
                    return Err(DomainError::UnprocessableEdit {
                        code: "CRLF_INJECTION",
                        reason: format!("field `{key}` contains forbidden CRLF/header injection"),
                    });
                }
                if contains_dangerous_uri_token(s) || contains_dangerous_uri_token(&normalized) {
                    return Err(DomainError::UnprocessableEdit {
                        code: "DANGEROUS_URI",
                        reason: format!("field `{key}` contains a forbidden URI scheme"),
                    });
                }
                // Rule 9a (egress tools ONLY): PII rejection (raw + normalized)
                if enforce_pii
                    && (scrub_pii(s, custom_pii_terms).has_pii()
                        || scrub_pii(&normalized, custom_pii_terms).has_pii())
                {
                    return Err(DomainError::UnprocessableEdit {
                        code: "PII_EGRESS_BLOCKED",
                        reason: format!(
                            "field `{key}` contains PII forbidden for `{}`",
                            policy.tool_name
                        ),
                    });
                }
            }
            (FieldType::Integer, Value::Number(n)) if n.is_i64() || n.is_u64() => {}
            (FieldType::Boolean, Value::Bool(_)) => {}
            _ => {
                return Err(DomainError::UnprocessableEdit {
                    code: "TYPE_MISMATCH",
                    reason: format!(
                        "field `{key}` does not match expected type {:?}",
                        spec.field_type
                    ),
                });
            }
        }
    }

    let actual_sha = sha256_jcs_no_float_hex(&effective_args)?;
    if !constant_time_eq_hex(&actual_sha, claimed_effective_sha256) {
        return Err(DomainError::UnprocessableEdit {
            code: "SHA256_MISMATCH",
            reason: "effective_canonical_args_sha256 does not match RFC 8785 JCS hash".to_owned(),
        });
    }

    Ok(ApprovedEditResult {
        effective_args,
        effective_canonical_args_sha256: actual_sha,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn covers_invalid_state_transitions_and_pattern_validation() {
        let mut m = L3ActionMachine::new_pending_review("act_vlt_1");
        assert!(m.record_inquiry_response("x").is_err());
        assert!(m.mark_unknown_external_outcome().is_err());
        assert!(m.reconcile(ReconciledOutcome::ConfirmedExecuted).is_err());
        assert!(m.begin_execution(L3Decision::Reject, 120).is_err());

        let mut editable_fields = BTreeMap::new();
        editable_fields.insert(
            "code".to_owned(),
            EditableFieldSpec {
                field_type: FieldType::String,
                max_len: Some(16),
                pattern: Some(r"^[A-Z]{2}-\d{2}$".to_owned()),
            },
        );
        editable_fields.insert(
            "count".to_owned(),
            EditableFieldSpec {
                field_type: FieldType::Integer,
                max_len: None,
                pattern: None,
            },
        );
        editable_fields.insert(
            "enabled".to_owned(),
            EditableFieldSpec {
                field_type: FieldType::Boolean,
                max_len: None,
                pattern: None,
            },
        );
        let policy = EditableFieldsPolicy {
            tool_name: "pack-search.query".to_owned(),
            editable_fields,
            immutable_fields: vec![],
        };

        let orig = json!({"code": "AA-01", "drop_me": "x"});
        let patch_ok = json!({"code": "BB-02", "count": 5, "enabled": true});
        let sha_ok = sha256_jcs_no_float_hex(&merge_rfc7396(&orig, &patch_ok).unwrap()).unwrap();
        assert!(validate_approve_edited_patch(&orig, &patch_ok, &policy, &sha_ok, &[]).is_ok());

        let patch_bad_pat = json!({"code": "bad"});
        let sha_bad =
            sha256_jcs_no_float_hex(&merge_rfc7396(&orig, &patch_bad_pat).unwrap()).unwrap();
        assert!(
            validate_approve_edited_patch(&orig, &patch_bad_pat, &policy, &sha_bad, &[]).is_err()
        );

        let merged_null = merge_rfc7396(&orig, &json!({"drop_me": null})).unwrap();
        assert!(merged_null.get("drop_me").is_none());
        assert_eq!(
            merge_rfc7396(&json!(1), &json!("scalar")).unwrap(),
            json!("scalar")
        );
        assert!(
            validate_approve_edited_patch(&orig, &json!("bad"), &policy, &sha_ok, &[]).is_err()
        );
    }

    #[test]
    fn covers_ha_empty_service_and_cloud_byo_unapproved() {
        assert!(validate_ha_l2_service("light", "  ", None, TaintState::Clean).is_err());
        assert!(
            validate_cloud_byo_policy(
                TaintState::Clean,
                DataClassification::Personal,
                LanguageCode::Es,
                false
            )
            .is_err()
        );
    }

    #[test]
    fn blocks_delimiter_joined_uris_and_extended_header_injection() {
        let mut editable_fields = BTreeMap::new();
        editable_fields.insert(
            "body".to_owned(),
            EditableFieldSpec {
                field_type: FieldType::String,
                max_len: Some(256),
                pattern: None,
            },
        );
        let policy = EditableFieldsPolicy {
            tool_name: "mail.send_draft".to_owned(),
            editable_fields,
            immutable_fields: vec![],
        };
        let orig = json!({"body": "hello"});

        for bad in [
            "url=javascript:alert(1)",
            "click:data:text/html,boom",
            "line1\nX-Custom: foo",
            "line1\nbcc : drop@evil.test",
            "line1\n\nBody",
        ] {
            let patch = json!({"body": bad});
            let sha = sha256_jcs_no_float_hex(&merge_rfc7396(&orig, &patch).unwrap()).unwrap();
            assert!(
                validate_approve_edited_patch(&orig, &patch, &policy, &sha, &[]).is_err(),
                "expected rejection for {bad:?}"
            );
        }

        // Benign single-newline prose without Header: syntax stays allowed
        let benign = json!({"body": "Line one.\nLine two."});
        let sha_ok = sha256_jcs_no_float_hex(&merge_rfc7396(&orig, &benign).unwrap()).unwrap();
        assert!(validate_approve_edited_patch(&orig, &benign, &policy, &sha_ok, &[]).is_ok());

        // Gate 3A HIGH-1: invisible chars, NFKC fullwidth schemes, and Unicode line separators
        for obfuscated in [
            "java\u{200B}script:alert(1)",
            "\u{FF4A}avascript:alert(1)",
            "line1\u{2028}X-Injected: 1",
            "line1\u{2029}Bcc: evil@attacker.test",
            "line1\u{0085}X-Injected: 1",
        ] {
            let patch = json!({"body": obfuscated});
            let sha = sha256_jcs_no_float_hex(&merge_rfc7396(&orig, &patch).unwrap()).unwrap();
            assert!(
                matches!(
                    validate_approve_edited_patch(&orig, &patch, &policy, &sha, &[]),
                    Err(DomainError::UnprocessableEdit { .. })
                ),
                "expected UnprocessableEdit for {obfuscated:?}"
            );
        }

        // Egress tool rejects invisible-char PII smuggling (email + IBAN).
        let mut search_fields = BTreeMap::new();
        search_fields.insert(
            "query".to_owned(),
            EditableFieldSpec {
                field_type: FieldType::String,
                max_len: Some(256),
                pattern: None,
            },
        );
        let search_policy = EditableFieldsPolicy {
            tool_name: "pack-search.query".to_owned(),
            editable_fields: search_fields,
            immutable_fields: vec![],
        };
        let search_orig = json!({"query": "rust"});
        for pii_bypass in [
            "user\u{200B}@example.com",
            "ES91\u{200B}21000418450200051332",
        ] {
            let patch = json!({"query": pii_bypass});
            let sha =
                sha256_jcs_no_float_hex(&merge_rfc7396(&search_orig, &patch).unwrap()).unwrap();
            assert!(
                matches!(
                    validate_approve_edited_patch(&search_orig, &patch, &search_policy, &sha, &[]),
                    Err(DomainError::UnprocessableEdit {
                        code: "PII_EGRESS_BLOCKED",
                        ..
                    })
                ),
                "expected PII_EGRESS_BLOCKED for {pii_bypass:?}"
            );
        }
    }
}
