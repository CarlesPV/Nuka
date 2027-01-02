#![forbid(unsafe_code)]

//! Application orchestration services for Nuka v5.4.0.
//! Depends exclusively on `nuka-domain` and `nuka-ports`.

pub mod chat_service;
pub mod context_budget;
pub mod l3_service;
pub mod rag_service;
pub mod router;
pub mod tool_loop;

use nuka_domain::{DomainError, LanguageCode, RiskLevel, TaintState, validate_cloud_byo_allowed};
use nuka_ports::Clock;

/// Minimal turn orchestrator scaffold enforcing deterministic time and taint checks.
pub struct TurnGuard<'a> {
    clock: &'a dyn Clock,
}

impl<'a> TurnGuard<'a> {
    pub fn new(clock: &'a dyn Clock) -> Self {
        Self { clock }
    }

    pub fn timestamp_millis(&self) -> i64 {
        self.clock.now_unix_millis()
    }

    pub fn authorize_cloud_byo(
        &self,
        taint: TaintState,
        lang: LanguageCode,
        risk: RiskLevel,
    ) -> Result<i64, DomainError> {
        validate_cloud_byo_allowed(taint, lang, risk)?;
        Ok(self.clock.now_unix_millis())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nuka_ports::FakeClock;

    #[test]
    fn turn_guard_uses_injected_clock() {
        let clock = FakeClock::new(123_456);
        let guard = TurnGuard::new(&clock);
        assert_eq!(guard.timestamp_millis(), 123_456);
        assert_eq!(
            guard.authorize_cloud_byo(TaintState::Clean, LanguageCode::Es, RiskLevel::L3),
            Ok(123_456)
        );
        assert!(
            guard
                .authorize_cloud_byo(TaintState::Tainted, LanguageCode::Es, RiskLevel::L3)
                .is_err()
        );
    }
}
