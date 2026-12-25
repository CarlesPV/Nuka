#![forbid(unsafe_code)]

//! Pure domain entities and invariants for Nuka v5.4.0.
//! Zero workspace dependencies, zero I/O, zero network, zero wall clock.

pub mod autonomy;
pub mod barrier1;
pub mod jcs;
pub mod language;
pub mod markdown_ast;
pub mod pii;
pub mod revocation;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Tenant identifier (single-tenant strict on-premise per SME in F4.0, composite PK ready).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TenantId(String);

impl TenantId {
    pub fn new(value: impl Into<String>) -> Result<Self, DomainError> {
        let s = value.into();
        if s.trim().is_empty() {
            return Err(DomainError::InvalidIdentifier {
                field: "tenant_id",
                reason: "must not be empty".to_owned(),
            });
        }
        Ok(Self(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// User identifier within a tenant.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct UserId(String);

impl UserId {
    pub fn new(value: impl Into<String>) -> Result<Self, DomainError> {
        let s = value.into();
        if s.trim().is_empty() {
            return Err(DomainError::InvalidIdentifier {
                field: "user_id",
                reason: "must not be empty".to_owned(),
            });
        }
        Ok(Self(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Device identifier bound to hardware attestation.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DeviceId(String);

impl DeviceId {
    pub fn new(value: impl Into<String>) -> Result<Self, DomainError> {
        let s = value.into();
        if s.trim().is_empty() {
            return Err(DomainError::InvalidIdentifier {
                field: "device_id",
                reason: "must not be empty".to_owned(),
            });
        }
        Ok(Self(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Authenticated device session identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SessionId(String);

impl SessionId {
    pub fn new(value: impl Into<String>) -> Result<Self, DomainError> {
        let s = value.into();
        if s.trim().is_empty() {
            return Err(DomainError::InvalidIdentifier {
                field: "session_id",
                reason: "must not be empty".to_owned(),
            });
        }
        Ok(Self(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Storage scope encoded directly in an `ActionId` prefix to prevent cross-DB collisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ActionStorageScope {
    Vault,
    Ephemeral,
}

/// Cross-DB safe L3/INQUIRY action identifier (`act_vlt_*` or `act_eph_*`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ActionId(String);

impl ActionId {
    pub fn new(value: impl Into<String>) -> Result<Self, DomainError> {
        let s = value.into();
        let suffix = s
            .strip_prefix("act_vlt_")
            .or_else(|| s.strip_prefix("act_eph_"))
            .ok_or_else(|| DomainError::InvalidIdentifier {
                field: "action_id",
                reason: "must start with act_vlt_ or act_eph_".to_owned(),
            })?;
        if suffix.trim().is_empty() || suffix.chars().any(char::is_whitespace) {
            return Err(DomainError::InvalidIdentifier {
                field: "action_id",
                reason: "suffix after scope prefix must be non-empty without whitespace".to_owned(),
            });
        }
        Ok(Self(s))
    }

    pub fn storage_scope(&self) -> ActionStorageScope {
        if self.0.starts_with("act_vlt_") {
            ActionStorageScope::Vault
        } else {
            ActionStorageScope::Ephemeral
        }
    }

    pub fn ensure_scope(&self, expected: ActionStorageScope) -> Result<(), DomainError> {
        let actual = self.storage_scope();
        if actual != expected {
            return Err(DomainError::Forbidden(format!(
                "action_id scope mismatch: expected {expected:?}, got {actual:?}"
            )));
        }
        Ok(())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Mandatory authorization scope passed to repositories and vector queries.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ScopedUserCtx {
    tenant_id: TenantId,
    owner_user_id: UserId,
}

impl ScopedUserCtx {
    pub fn new(tenant_id: TenantId, owner_user_id: UserId) -> Self {
        Self {
            tenant_id,
            owner_user_id,
        }
    }

    pub fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    pub fn owner_user_id(&self) -> &UserId {
        &self.owner_user_id
    }
}

/// ISO 639-1 language code plus `Und` (undetermined).
/// v5.4.0 certifies `Es` and `En` for verified PII NER gating.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LanguageCode {
    Es,
    En,
    Fr,
    De,
    It,
    Pt,
    Ca,
    Eu,
    Gl,
    Und,
}

impl LanguageCode {
    pub const fn as_iso639_1(self) -> &'static str {
        match self {
            Self::Es => "es",
            Self::En => "en",
            Self::Fr => "fr",
            Self::De => "de",
            Self::It => "it",
            Self::Pt => "pt",
            Self::Ca => "ca",
            Self::Eu => "eu",
            Self::Gl => "gl",
            Self::Und => "und",
        }
    }

    /// Fail-closed check: only `es` and `en` have verified PII NER in v5.4.0.
    pub const fn is_pii_ner_verified(self) -> bool {
        matches!(self, Self::Es | Self::En)
    }
}

/// Authoritative L0-L3 risk classification for agent actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RiskLevel {
    L0,
    L1,
    L2,
    L3,
}

/// Data classification ordered from least to most sensitive for anti-downgrade rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DataClassification {
    Personal,
    Internal,
    Confidential,
    Terceros,
}

impl DataClassification {
    /// Anti-downgrade transition check:
    /// - `Confidential` cannot downgrade to `Internal` or `Personal`.
    /// - `Internal` cannot downgrade to `Personal`.
    /// - `Terceros` cannot downgrade to any lower classification.
    pub fn try_transition(self, target: Self) -> Result<Self, DomainError> {
        if target < self {
            return Err(DomainError::ClassificationDowngrade {
                from: self,
                to: target,
            });
        }
        Ok(target)
    }
}

/// Atomic fail-closed taint spillover state between `nuka_vault.db` and `nuka_ephemeral.db`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SpilloverState {
    Pending,
    Committed,
    AbortedCrash,
}

impl SpilloverState {
    pub fn try_transition(self, next: Self) -> Result<Self, DomainError> {
        match (self, next) {
            (Self::Pending, Self::Committed | Self::AbortedCrash) => Ok(next),
            _ => Err(DomainError::InvalidStateTransition {
                from: format!("{self:?}"),
                to: format!("{next:?}"),
            }),
        }
    }
}

/// Monotonic taint state. Once `Tainted`, a context or record can never revert to `Clean`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum TaintState {
    #[default]
    Clean,
    Tainted,
}

impl TaintState {
    pub const fn is_tainted(self) -> bool {
        matches!(self, Self::Tainted)
    }

    /// Monotonic lattice join: `Tainted` always dominates `Clean`.
    pub const fn join(self, other: Self) -> Self {
        match (self, other) {
            (Self::Clean, Self::Clean) => Self::Clean,
            _ => Self::Tainted,
        }
    }

    /// In-place monotonic taint transition.
    pub fn taint(&mut self) {
        *self = Self::Tainted;
    }
}

/// Conversation-level taint, classification, title/summary freeze, and spillover model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversationTaintModel {
    pub conversation_id: String,
    pub classification: DataClassification,
    pub taint: TaintState,
    pub metadata_frozen: bool,
    pub spillover_state: Option<SpilloverState>,
    pub title: Option<String>,
    pub compacted_summary: Option<String>,
    pub message_count: usize,
}

impl ConversationTaintModel {
    pub fn new(conversation_id: impl Into<String>, classification: DataClassification) -> Self {
        let is_sensitive = classification >= DataClassification::Confidential;
        let taint = if is_sensitive {
            TaintState::Tainted
        } else {
            TaintState::Clean
        };
        let spillover_state = if classification == DataClassification::Terceros {
            Some(SpilloverState::Pending)
        } else {
            None
        };
        Self {
            conversation_id: conversation_id.into(),
            classification,
            taint,
            metadata_frozen: is_sensitive,
            spillover_state,
            title: None,
            compacted_summary: None,
            message_count: 0,
        }
    }

    pub fn reclassify(&mut self, next: DataClassification) -> Result<(), DomainError> {
        let validated = self.classification.try_transition(next)?;
        self.classification = validated;
        if validated >= DataClassification::Confidential {
            self.taint.taint();
            self.metadata_frozen = true;
        }
        if validated == DataClassification::Terceros && self.spillover_state.is_none() {
            self.spillover_state = Some(SpilloverState::Pending);
        }
        Ok(())
    }

    pub fn ingest_classification(&mut self, next: DataClassification) -> Result<(), DomainError> {
        if next > self.classification {
            self.reclassify(next)?;
        }
        Ok(())
    }

    pub fn complete_spillover(&mut self, state: SpilloverState) -> Result<(), DomainError> {
        let current = self
            .spillover_state
            .ok_or_else(|| DomainError::InvalidStateTransition {
                from: "None".to_owned(),
                to: format!("{state:?}"),
            })?;
        let next = current.try_transition(state)?;
        self.spillover_state = Some(next);
        self.taint.taint();
        Ok(())
    }

    pub fn update_title(&mut self, new_title: impl Into<String>) -> Result<(), DomainError> {
        if self.metadata_frozen {
            return Err(DomainError::TaintViolation {
                operation: "conversation.update_title",
            });
        }
        self.title = Some(new_title.into());
        Ok(())
    }

    pub fn update_summary(&mut self, new_summary: impl Into<String>) -> Result<(), DomainError> {
        if self.metadata_frozen {
            return Err(DomainError::TaintViolation {
                operation: "conversation.update_summary",
            });
        }
        self.compacted_summary = Some(new_summary.into());
        Ok(())
    }

    /// Creates a brand-new untainted conversation with 0 inherited messages or summaries.
    pub fn fork_clean(&self, new_conversation_id: impl Into<String>) -> Self {
        Self::new(new_conversation_id, DataClassification::Personal)
    }
}

/// Pure domain errors returned across core crates and ports.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DomainError {
    #[error("invalid identifier `{field}`: {reason}")]
    InvalidIdentifier { field: &'static str, reason: String },

    #[error("fail-closed policy violation: {0}")]
    PolicyViolation(String),

    #[error("taint violation: tainted context cannot execute `{operation}`")]
    TaintViolation { operation: &'static str },

    #[error("unverified language for cloud_byo: `{code}`")]
    UnverifiedLanguage { code: &'static str },

    #[error("classification downgrade rejected: {from:?} -> {to:?}")]
    ClassificationDowngrade {
        from: DataClassification,
        to: DataClassification,
    },

    #[error("invalid state transition: {from} -> {to}")]
    InvalidStateTransition { from: String, to: String },

    #[error("jcs error: {0}")]
    JcsError(String),

    #[error("unprocessable edit (HTTP 422): {code}: {reason}")]
    UnprocessableEdit { code: &'static str, reason: String },

    #[error("forbidden (HTTP 403): {0}")]
    Forbidden(String),

    #[error("port error: {0}")]
    PortFailure(String),
}

/// Fail-closed guard for cloud_byo escalation.
pub fn validate_cloud_byo_allowed(
    taint: TaintState,
    lang: LanguageCode,
    risk: RiskLevel,
) -> Result<(), DomainError> {
    if taint.is_tainted() {
        return Err(DomainError::TaintViolation {
            operation: "llm.escalate_cloud_byo",
        });
    }
    if !lang.is_pii_ner_verified() {
        return Err(DomainError::UnverifiedLanguage {
            code: lang.as_iso639_1(),
        });
    }
    if risk != RiskLevel::L3 {
        return Err(DomainError::PolicyViolation(
            "cloud_byo escalation requires L3 hardware approval".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn taint_is_strictly_monotonic() {
        let mut s = TaintState::Clean;
        assert!(!s.is_tainted());
        assert_eq!(s.join(TaintState::Clean), TaintState::Clean);
        assert_eq!(s.join(TaintState::Tainted), TaintState::Tainted);
        s.taint();
        assert!(s.is_tainted());
        assert_eq!(s.join(TaintState::Clean), TaintState::Tainted);
    }

    #[test]
    fn cloud_byo_policy_is_fail_closed() {
        assert!(
            validate_cloud_byo_allowed(TaintState::Clean, LanguageCode::Es, RiskLevel::L3).is_ok()
        );
        assert!(
            validate_cloud_byo_allowed(TaintState::Clean, LanguageCode::En, RiskLevel::L3).is_ok()
        );
        assert!(
            validate_cloud_byo_allowed(TaintState::Tainted, LanguageCode::Es, RiskLevel::L3)
                .is_err()
        );
        assert!(
            validate_cloud_byo_allowed(TaintState::Clean, LanguageCode::Und, RiskLevel::L3)
                .is_err()
        );
        assert!(
            validate_cloud_byo_allowed(TaintState::Clean, LanguageCode::Fr, RiskLevel::L3).is_err()
        );
        assert!(
            validate_cloud_byo_allowed(TaintState::Clean, LanguageCode::Es, RiskLevel::L2).is_err()
        );
    }

    #[test]
    fn accessors_and_edge_cases() {
        let t = TenantId::new("tnt_a").unwrap();
        let u = UserId::new("usr_a").unwrap();
        let d = DeviceId::new("dev_a").unwrap();
        let s = SessionId::new("ses_a").unwrap();
        let ctx = ScopedUserCtx::new(t.clone(), u.clone());
        assert_eq!(t.as_str(), "tnt_a");
        assert_eq!(u.as_str(), "usr_a");
        assert_eq!(d.as_str(), "dev_a");
        assert_eq!(s.as_str(), "ses_a");
        assert_eq!(ctx.tenant_id(), &t);
        assert_eq!(ctx.owner_user_id(), &u);

        let a = ActionId::new("act_vlt_123").unwrap();
        assert_eq!(a.as_str(), "act_vlt_123");
        assert!(ActionId::new("act_vlt_bad id").is_err());

        let mut c = ConversationTaintModel::new("c1", DataClassification::Personal);
        assert!(c.complete_spillover(SpilloverState::Committed).is_err());
        c.ingest_classification(DataClassification::Personal)
            .unwrap();
        assert_eq!(c.classification, DataClassification::Personal);

        let c_ter = ConversationTaintModel::new("c2", DataClassification::Terceros);
        assert_eq!(c_ter.spillover_state, Some(SpilloverState::Pending));
        assert!(c_ter.metadata_frozen);
        assert_eq!(c_ter.taint, TaintState::Tainted);
    }

    proptest! {
        #[test]
        fn taint_join_is_commutative_and_absorbing(a in any::<bool>(), b in any::<bool>()) {
            let ta = if a { TaintState::Tainted } else { TaintState::Clean };
            let tb = if b { TaintState::Tainted } else { TaintState::Clean };
            prop_assert_eq!(ta.join(tb), tb.join(ta));
            prop_assert_eq!(ta.join(TaintState::Tainted), TaintState::Tainted);
        }
    }
}
