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
/// - Read operations (`check_access`, `with_read_guard`, `with_checked_read_guard`)
///   fail closed with `DomainError::PolicyViolation` if the `RwLock` is poisoned.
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
            .entry(tenant_id.as_str().to_owned())
            .and_modify(|e| *e = (*e).max(epoch))
            .or_insert(epoch);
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

    fn check_access_locked(
        state: &RevocationState,
        tenant_id: &TenantId,
        user_id: &UserId,
        device_id: &DeviceId,
        session_id: &SessionId,
        token_auth_epoch: u32,
    ) -> Result<(), DomainError> {
        if state.revoked_devices.contains(device_id.as_str()) {
            return Err(DomainError::Forbidden("device revoked".to_owned()));
        }
        if state.deactivated_users.contains(user_id.as_str()) {
            return Err(DomainError::Forbidden("user deactivated".to_owned()));
        }
        if state.revoked_sessions.contains(session_id.as_str()) {
            return Err(DomainError::Forbidden("session revoked".to_owned()));
        }
        let Some(&current_epoch) = state.tenant_epochs.get(tenant_id.as_str()) else {
            return Err(DomainError::Forbidden(
                "tenant auth_epoch not loaded".to_owned(),
            ));
        };
        if token_auth_epoch != current_epoch {
            return Err(DomainError::Forbidden("stale tenant auth_epoch".to_owned()));
        }
        Ok(())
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
        Self::check_access_locked(
            &guard,
            tenant_id,
            user_id,
            device_id,
            session_id,
            token_auth_epoch,
        )
    }

    /// Acquires the read lock once, verifies access against the live revocation state,
    /// and executes `f` while still holding the read guard so revocations cannot race
    /// between check and execution.
    pub fn with_checked_read_guard<R>(
        &self,
        tenant_id: &TenantId,
        user_id: &UserId,
        device_id: &DeviceId,
        session_id: &SessionId,
        token_auth_epoch: u32,
        f: impl FnOnce() -> R,
    ) -> Result<R, DomainError> {
        let guard = self
            .state
            .read()
            .map_err(|_| DomainError::PolicyViolation("revocation lock poisoned".to_owned()))?;
        Self::check_access_locked(
            &guard,
            tenant_id,
            user_id,
            device_id,
            session_id,
            token_auth_epoch,
        )?;
        Ok(f())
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
    fn default_cache_fails_closed_for_unknown_tenant_and_prevents_epoch_downgrade() {
        let cache = RevocationCache::default();
        let t = TenantId::new("t0").unwrap();
        let u = UserId::new("u0").unwrap();
        let d = DeviceId::new("d0").unwrap();
        let s = SessionId::new("s0").unwrap();
        assert!(matches!(
            cache.check_access(&t, &u, &d, &s, 0),
            Err(DomainError::Forbidden(ref msg)) if msg == "tenant auth_epoch not loaded"
        ));
        assert!(matches!(
            cache.check_access(&t, &u, &d, &s, 1),
            Err(DomainError::Forbidden(ref msg)) if msg == "tenant auth_epoch not loaded"
        ));

        cache.set_tenant_auth_epoch(&t, 3);
        assert!(cache.check_access(&t, &u, &d, &s, 3).is_ok());
        assert!(cache.check_access(&t, &u, &d, &s, 2).is_err());

        // Attempted downgrade must be ignored (monotonic epoch).
        cache.set_tenant_auth_epoch(&t, 1);
        assert!(cache.check_access(&t, &u, &d, &s, 3).is_ok());
        assert!(cache.check_access(&t, &u, &d, &s, 1).is_err());

        // Upgrade succeeds.
        cache.set_tenant_auth_epoch(&t, 4);
        assert!(cache.check_access(&t, &u, &d, &s, 4).is_ok());
        assert!(cache.check_access(&t, &u, &d, &s, 3).is_err());
    }

    #[test]
    fn with_checked_read_guard_allows_active_and_rejects_revoked_without_running_closure() {
        let cache = RevocationCache::new();
        let t = TenantId::new("t1").unwrap();
        let u = UserId::new("u1").unwrap();
        let d = DeviceId::new("d1").unwrap();
        let s = SessionId::new("s1").unwrap();
        cache.set_tenant_auth_epoch(&t, 2);

        let allowed = cache
            .with_checked_read_guard(&t, &u, &d, &s, 2, || 7usize)
            .expect("active identity should pass");
        assert_eq!(allowed, 7);

        let mut called = false;
        let stale = cache.with_checked_read_guard(&t, &u, &d, &s, 1, || {
            called = true;
        });
        assert!(matches!(stale, Err(DomainError::Forbidden(_))));
        assert!(!called);

        let s_rev = SessionId::new("s_rev").unwrap();
        cache.revoke_session(&s_rev);
        assert!(matches!(
            cache.with_checked_read_guard(&t, &u, &d, &s_rev, 2, || {
                called = true;
            }),
            Err(DomainError::Forbidden(_))
        ));
        assert!(!called);

        let u_rev = UserId::new("u_rev").unwrap();
        cache.deactivate_user(&u_rev);
        assert!(matches!(
            cache.with_checked_read_guard(&t, &u_rev, &d, &s, 2, || {
                called = true;
            }),
            Err(DomainError::Forbidden(_))
        ));
        assert!(!called);

        let d_rev = DeviceId::new("d_rev").unwrap();
        cache.revoke_device(&d_rev);
        assert!(matches!(
            cache.with_checked_read_guard(&t, &u, &d_rev, &s, 2, || {
                called = true;
            }),
            Err(DomainError::Forbidden(_))
        ));
        assert!(!called);
    }

    #[test]
    fn with_checked_read_guard_fails_closed_when_lock_poisoned() {
        let cache = RevocationCache::new();
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = cache.state.write().unwrap();
            panic!("poison write lock for test");
        }));

        let t = TenantId::new("t1").unwrap();
        let u = UserId::new("u1").unwrap();
        let d = DeviceId::new("d1").unwrap();
        let s = SessionId::new("s1").unwrap();
        let mut called = false;
        let res = cache.with_checked_read_guard(&t, &u, &d, &s, 0, || {
            called = true;
        });
        assert!(matches!(res, Err(DomainError::PolicyViolation(_))));
        assert!(!called);
    }
}
