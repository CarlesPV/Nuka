#![forbid(unsafe_code)]

//! Pure domain entities and invariants for Nuka v5.4.0.
//! Zero workspace dependencies, zero I/O, zero network, zero wall clock.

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
