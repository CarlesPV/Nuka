//! Cross-DB `RwLock` revocation cache preventing stale access after device/user/session revocation.

use std::collections::{HashMap, HashSet};
use std::sync::RwLock;

use crate::{DeviceId, DomainError, SessionId, TenantId, UserId};

#[derive(Default)]
struct RevocationState {
    tenant_epochs: HashMap<String, u32>,
    revoked_devices: HashSet<String>,
    deactivated_users: HashSet<String>,
    revoked_sessions: HashSet<String>,
}

/// In-memory fail-closed revocation cache shared across vault and ephemeral handlers.
///
/// Lock-poisoning policy:
/// - Read operations (`check_access`, `with_read_guard`) fail closed with
///   `DomainError::PolicyViolation` if the `RwLock` is poisoned.
/// - Write mutators (`set_tenant_auth_epoch`, `revoke_device`, `deactivate_user`,
///   `revoke_session`) recover via `unwrap_or_else(|e| e.into_inner())` so a security
///   revocation can never be silently dropped after an unrelated panic.
pub struct RevocationCache {
    state: RwLock<RevocationState>,
}

impl Default for RevocationCache {
    fn default() -> Self {
        Self::new()
    }
}

impl RevocationCache {
    pub fn new() -> Self {
        Self {
            state: RwLock::new(RevocationState::default()),
        }
    }

    pub fn set_tenant_auth_epoch(&self, tenant_id: &TenantId, epoch: u32) {
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        guard
            .tenant_epochs
            .insert(tenant_id.as_str().to_owned(), epoch);
    }

    pub fn revoke_device(&self, device_id: &DeviceId) {
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        guard.revoked_devices.insert(device_id.as_str().to_owned());
    }

    pub fn deactivate_user(&self, user_id: &UserId) {
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        guard.deactivated_users.insert(user_id.as_str().to_owned());
    }

    pub fn revoke_session(&self, session_id: &SessionId) {
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        guard
            .revoked_sessions
            .insert(session_id.as_str().to_owned());
    }

    /// Fail-closed check: denies access if device/user/session is revoked or `token_auth_epoch` is stale.
    pub fn check_access(
        &self,
        tenant_id: &TenantId,
        user_id: &UserId,
        device_id: &DeviceId,
        session_id: &SessionId,
        token_auth_epoch: u32,
    ) -> Result<(), DomainError> {
        let guard = self
            .state
            .read()
            .map_err(|_| DomainError::PolicyViolation("revocation lock poisoned".to_owned()))?;
        if guard.revoked_devices.contains(device_id.as_str()) {
            return Err(DomainError::Forbidden("device revoked".to_owned()));
        }
        if guard.deactivated_users.contains(user_id.as_str()) {
            return Err(DomainError::Forbidden("user deactivated".to_owned()));
        }
        if guard.revoked_sessions.contains(session_id.as_str()) {
            return Err(DomainError::Forbidden("session revoked".to_owned()));
        }
        let current_epoch = guard
            .tenant_epochs
            .get(tenant_id.as_str())
            .copied()
            .unwrap_or(0);
        if token_auth_epoch != current_epoch {
            return Err(DomainError::Forbidden("stale tenant auth_epoch".to_owned()));
        }
        Ok(())
    }

    /// Runs `f` while holding an internal read guard serialized against `revoke_device` write locks.
    pub fn with_read_guard<R>(&self, f: impl FnOnce() -> R) -> Result<R, DomainError> {
        let _guard = self
            .state
            .read()
            .map_err(|_| DomainError::PolicyViolation("revocation lock poisoned".to_owned()))?;
        Ok(f())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_cache_starts_at_epoch_zero() {
        let cache = RevocationCache::default();
        let t = TenantId::new("t0").unwrap();
        let u = UserId::new("u0").unwrap();
        let d = DeviceId::new("d0").unwrap();
        let s = SessionId::new("s0").unwrap();
        assert!(cache.check_access(&t, &u, &d, &s, 0).is_ok());
        assert!(cache.check_access(&t, &u, &d, &s, 1).is_err());
    }
}
