//! Encrypted persistence for F1A Auth, Devices, Pairing, and Sessions:
//! `register_pending_device`, `confirm_device_sas_and_create_session`,
//! `fail_pending_device_sas`, `lookup_session_by_refresh_hash`, `rotate_refresh_session`,
//! `revoke_token_family`, `list_devices_paginated`, `get_user_role_and_active`,
//! `get_device_with_user_role`, `rotate_device_pubkey`, and `revoke_device_api`.
//!
//! Security & determinism invariants:
//! - `device_name_enc` is encrypted with AES-256-GCM using the tenant's active `AEAD_DEK`
//!   (unwrapped via `derive_app_aead_kek(seed_512, tenant_id)`), canonical `nuka-aad-v1\0`
//!   column AAD, and a fresh 12-byte CSPRNG nonce (`ring::rand::SystemRandom`).
//! - All write mutations execute inside `pool.write_high_priority_sync` with `BEGIN IMMEDIATE`
//!   and explicit rollback on error, appending a chained audit record in the same transaction.
//! - Refresh rotation enforces atomic single-use (`WHERE rotated_at IS NULL AND revoked_at IS NULL`).
//! - Max 3 active sessions per device; oldest active sessions are revoked deterministically.
//! - Zero wall-clock calls, zero SQL clock functions, zero `unwrap()`/`expect()`.

use std::collections::BTreeMap;

use nuka_domain::autonomy::UserRole;
use nuka_domain::{DomainError, ScopedUserCtx};
use nuka_infra_common::crypto::aead::{
    AadColumnContext, DekWrapContext, decrypt_column_aead, encrypt_column_aead, unwrap_dek,
};
use nuka_infra_common::crypto::kdf::derive_app_aead_kek;
use nuka_ports::Clock;
use ring::rand::{SecureRandom, SystemRandom};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::json;
use zeroize::Zeroizing;

use crate::audit::append_typed_audit_event_in_conn;
use crate::chat_store::Page;
use crate::error::StorageError;
use crate::pool::DualStoragePool;
use crate::pragmas::{format_rfc3339_from_millis, format_rfc3339_utc};

/// Maximum concurrent active (unrotated, unrevoked) sessions allowed per device.
pub const MAX_ACTIVE_SESSIONS_PER_DEVICE: usize = 3;

const MAX_DEVICE_LABEL_LEN: usize = 128;
const MAX_PAGE_LIMIT: usize = 100;
const ALLOWED_PAIR_PLATFORMS: &[&str] = &["android", "windows", "linux"];
const ALLOWED_HW_TIERS: &[&str] = &["STRONGBOX", "TEE", "TPM2", "SOFTWARE_AUDIT"];

/// Input payload for registering a new device in `PENDING_SAS_CONFIRMATION` state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingDeviceInput {
    pub device_id: String,
    pub tenant_id: String,
    pub user_id: String,
    pub device_label: String,
    pub platform: String,
    pub device_pubkey_spki: Vec<u8>,
    pub hardware_attestation_tier: String,
}

/// Non-secret device inventory metadata (zero plaintext device label exposed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRecord {
    pub device_id: String,
    pub tenant_id: String,
    pub user_id: String,
    pub pairing_state: String,
    pub hardware_attestation_tier: String,
    pub crl_verification_status: String,
    pub host_spki_confirmed: bool,
    pub revoked_at: Option<String>,
}

/// Device metadata paired with its owning user's RBAC role, active flag, and SPKI key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceWithUserRole {
    pub device: DeviceRecord,
    pub owner_role: UserRole,
    pub owner_active: bool,
    pub device_pubkey_spki: Vec<u8>,
}

/// Outcome of confirming SAS/OTP and activating a paired device with a fresh session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmSasResult {
    pub device: DeviceRecord,
    pub session_id: String,
    pub token_family_id: String,
    pub expires_at: String,
    pub revoked_session_ids: Vec<String>,
}

/// Joined session, device, and user state fetched by refresh-token SHA-256 hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionLookupRecord {
    pub session_id: String,
    pub tenant_id: String,
    pub device_id: String,
    pub user_id: String,
    pub auth_epoch: u32,
    pub token_family_id: String,
    pub expires_at: String,
    pub rotated_at: Option<String>,
    pub revoked_at: Option<String>,
    pub pairing_state: String,
    pub host_spki_confirmed: bool,
    pub crl_verification_status: String,
    pub hardware_attestation_tier: String,
    pub user_active: bool,
    pub device_pubkey_spki: Vec<u8>,
}

/// Outcome of rotating a refresh session within the same `token_family_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotatedSessionRecord {
    pub session_id: String,
    pub tenant_id: String,
    pub device_id: String,
    pub user_id: String,
    pub auth_epoch: u32,
    pub token_family_id: String,
    pub expires_at: String,
    pub revoked_session_ids: Vec<String>,
}

fn random_nonce_12() -> Result<[u8; 12], StorageError> {
    let mut nonce = [0u8; 12];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| StorageError::Pool("CSPRNG failure".to_owned()))?;
    Ok(nonce)
}

fn parse_key_version(raw: i64) -> Result<u32, StorageError> {
    if raw < 1 {
        return Err(StorageError::Integrity(format!(
            "invalid key_version {raw}: must be >= 1"
        )));
    }
    u32::try_from(raw).map_err(|_| StorageError::Integrity(format!("key_version overflow: {raw}")))
}

fn parse_auth_epoch(raw: i64) -> Result<u32, StorageError> {
    if raw < 1 {
        return Err(StorageError::Integrity(format!(
            "invalid auth_epoch {raw}: must be >= 1"
        )));
    }
    u32::try_from(raw).map_err(|_| StorageError::Integrity(format!("auth_epoch overflow: {raw}")))
}

fn parse_user_role(raw: &str) -> Result<UserRole, StorageError> {
    match raw {
        "OWNER" => Ok(UserRole::Owner),
        "ADMIN" => Ok(UserRole::Admin),
        "MEMBER" => Ok(UserRole::Member),
        "AUDITOR" => Ok(UserRole::Auditor),
        other => Err(StorageError::Integrity(format!(
            "unknown user role `{other}`"
        ))),
    }
}

fn validate_non_empty_id(value: &str, field: &str) -> Result<(), StorageError> {
    if value.trim().is_empty() {
        return Err(StorageError::InvalidArgument(format!(
            "{field} must be non-empty"
        )));
    }
    Ok(())
}

fn validate_platform(platform: &str) -> Result<(), StorageError> {
    if ALLOWED_PAIR_PLATFORMS.contains(&platform) {
        Ok(())
    } else {
        Err(StorageError::InvalidArgument(format!(
            "unsupported device platform `{platform}`"
        )))
    }
}

fn validate_hw_tier(tier: &str) -> Result<(), StorageError> {
    if ALLOWED_HW_TIERS.contains(&tier) {
        Ok(())
    } else {
        Err(StorageError::InvalidArgument(format!(
            "unsupported hardware_attestation_tier `{tier}`"
        )))
    }
}

fn split_cursor(cursor: Option<&str>) -> Result<Option<(String, String)>, StorageError> {
    let Some(raw) = cursor else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let Some((ts, id)) = trimmed.split_once('|') else {
        return Err(StorageError::InvalidArgument(
            "invalid pagination cursor format".to_owned(),
        ));
    };
    if ts.is_empty() || id.is_empty() {
        return Err(StorageError::InvalidArgument(
            "pagination cursor components must be non-empty".to_owned(),
        ));
    }
    Ok(Some((ts.to_owned(), id.to_owned())))
}

fn run_in_immediate_tx<T>(
    conn: &Connection,
    f: impl FnOnce(&Connection) -> Result<T, StorageError>,
) -> Result<T, StorageError> {
    conn.execute_batch("BEGIN IMMEDIATE;")?;
    match f(conn) {
        Ok(val) => {
            conn.execute_batch("COMMIT;")?;
            Ok(val)
        }
        Err(err) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(err)
        }
    }
}

fn load_active_aead_dek(
    conn: &Connection,
    tenant_id: &str,
    app_aead_kek: &[u8; 32],
) -> Result<(u32, Zeroizing<[u8; 32]>), StorageError> {
    let active_kv_raw: i64 = conn
        .query_row(
            "SELECT active_key_version FROM tenants WHERE id = ?1;",
            params![tenant_id],
            |r| r.get(0),
        )
        .optional()?
        .ok_or_else(|| {
            StorageError::Domain(DomainError::Forbidden(format!(
                "tenant `{tenant_id}` not found"
            )))
        })?;
    let active_kv = parse_key_version(active_kv_raw)?;
    let wrapped: Vec<u8> = conn
        .query_row(
            "SELECT wrapped_dek_enc FROM tenant_keys
             WHERE tenant_id = ?1 AND key_purpose = 'AEAD_DEK' AND key_version = ?2;",
            params![tenant_id, i64::from(active_kv)],
            |r| r.get(0),
        )
        .optional()?
        .ok_or_else(|| {
            StorageError::Integrity(format!(
                "missing AEAD_DEK for tenant `{tenant_id}` key_version {active_kv}"
            ))
        })?;
    let ctx = DekWrapContext {
        tenant_id: tenant_id.to_owned(),
        key_version: active_kv,
        key_purpose: "AEAD_DEK".to_owned(),
    };
    Ok((
        active_kv,
        Zeroizing::new(unwrap_dek(app_aead_kek, &ctx, &wrapped)?),
    ))
}

fn load_device_record_in_conn(
    conn: &Connection,
    tenant_id: &str,
    device_id: &str,
) -> Result<DeviceRecord, StorageError> {
    conn.query_row(
        "SELECT id, tenant_id, user_id, pairing_state, hardware_attestation_tier,
                crl_verification_status, host_spki_confirmed, revoked_at
         FROM devices
         WHERE tenant_id = ?1 AND id = ?2;",
        params![tenant_id, device_id],
        |r| {
            let confirmed: i64 = r.get(6)?;
            Ok(DeviceRecord {
                device_id: r.get(0)?,
                tenant_id: r.get(1)?,
                user_id: r.get(2)?,
                pairing_state: r.get(3)?,
                hardware_attestation_tier: r.get(4)?,
                crl_verification_status: r.get(5)?,
                host_spki_confirmed: confirmed != 0,
                revoked_at: r.get(7)?,
            })
        },
    )
    .optional()?
    .ok_or_else(|| StorageError::Integrity(format!("device `{device_id}` not found")))
}

/// Revokes the oldest active sessions for `(tenant_id, device_id)` so that after inserting
/// `1` new session, at most `MAX_ACTIVE_SESSIONS_PER_DEVICE` remain active.
fn enforce_session_cap_in_conn(
    conn: &Connection,
    tenant_id: &str,
    device_id: &str,
    now_rfc3339: &str,
) -> Result<Vec<String>, StorageError> {
    let mut stmt = conn.prepare(
        "SELECT id FROM sessions
         WHERE tenant_id = ?1 AND device_id = ?2
           AND rotated_at IS NULL AND revoked_at IS NULL
         ORDER BY created_at ASC, id ASC;",
    )?;
    let active_ids: Vec<String> = stmt
        .query_map(params![tenant_id, device_id], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    let keep_before_insert = MAX_ACTIVE_SESSIONS_PER_DEVICE.saturating_sub(1);
    if active_ids.len() <= keep_before_insert {
        return Ok(Vec::new());
    }
    let to_revoke_count = active_ids.len() - keep_before_insert;
    let mut revoked = Vec::with_capacity(to_revoke_count);
    for sid in active_ids.into_iter().take(to_revoke_count) {
        conn.execute(
            "UPDATE sessions SET revoked_at = ?1
             WHERE tenant_id = ?2 AND id = ?3 AND revoked_at IS NULL;",
            params![now_rfc3339, tenant_id, sid],
        )?;
        revoked.push(sid);
    }
    Ok(revoked)
}

/// Registers a new device in `PENDING_SAS_CONFIRMATION` state with AEAD-encrypted `device_name_enc`.
pub fn register_pending_device(
    pool: &DualStoragePool,
    seed_512: &[u8; 64],
    input: &PendingDeviceInput,
    clock: &dyn Clock,
) -> Result<DeviceRecord, StorageError> {
    validate_non_empty_id(&input.device_id, "device_id")?;
    validate_non_empty_id(&input.tenant_id, "tenant_id")?;
    validate_non_empty_id(&input.user_id, "user_id")?;
    let label_trimmed = input.device_label.trim();
    if label_trimmed.is_empty() || label_trimmed.chars().count() > MAX_DEVICE_LABEL_LEN {
        return Err(StorageError::InvalidArgument(
            "device_label length must be 1..=128 characters".to_owned(),
        ));
    }
    validate_platform(&input.platform)?;
    validate_hw_tier(&input.hardware_attestation_tier)?;
    if input.device_pubkey_spki.is_empty() {
        return Err(StorageError::InvalidArgument(
            "device_pubkey_spki must be non-empty".to_owned(),
        ));
    }

    let now = format_rfc3339_utc(clock)?;
    let app_aead_kek = Zeroizing::new(derive_app_aead_kek(seed_512, &input.tenant_id)?);
    let seed_copy = Zeroizing::new(*seed_512);
    let inp = input.clone();
    let label_owned = label_trimmed.to_owned();
    let clock_ms = clock.now_unix_millis();

    pool.write_high_priority_sync(move |conn| {
        let fixed_clock = nuka_ports::FakeClock::new(clock_ms);
        run_in_immediate_tx(conn, |c| {
            let active_opt: Option<i64> = c
                .query_row(
                    "SELECT active FROM users WHERE tenant_id = ?1 AND id = ?2;",
                    params![inp.tenant_id, inp.user_id],
                    |r| r.get(0),
                )
                .optional()?;
            match active_opt {
                Some(1) => {}
                _ => {
                    return Err(StorageError::Domain(DomainError::Forbidden(
                        "user not found or inactive in tenant".to_owned(),
                    )));
                }
            }

            let (active_kv, dek) = load_active_aead_dek(c, &inp.tenant_id, &app_aead_kek)?;
            let nonce = random_nonce_12()?;
            let aad = AadColumnContext {
                tenant_id: inp.tenant_id.clone(),
                table: "devices".to_owned(),
                row_id: inp.device_id.clone(),
                column: "device_name_enc".to_owned(),
                key_version: active_kv,
            };
            let device_name_enc = encrypt_column_aead(&dek, &nonce, &aad, label_owned.as_bytes())?;

            c.execute(
                "INSERT INTO devices(
                    id, tenant_id, user_id, device_name_enc, platform, pairing_state,
                    signing_alg, device_pubkey_spki, hardware_attestation_tier,
                    crl_verification_status, host_spki_confirmed, key_version, created_at
                ) VALUES (
                    ?1, ?2, ?3, ?4, ?5, 'PENDING_SAS_CONFIRMATION',
                    'ES256_DER_LOW_S', ?6, ?7,
                    'UNVERIFIED_OFFLINE', 0, ?8, ?9
                );",
                params![
                    inp.device_id,
                    inp.tenant_id,
                    inp.user_id,
                    device_name_enc,
                    inp.platform,
                    inp.device_pubkey_spki,
                    inp.hardware_attestation_tier,
                    i64::from(active_kv),
                    now,
                ],
            )?;

            let meta = json!({
                "device_id": inp.device_id,
                "platform": inp.platform,
                "hardware_attestation_tier": inp.hardware_attestation_tier,
            })
            .to_string();
            append_typed_audit_event_in_conn(
                c,
                &inp.tenant_id,
                "DEVICE_PAIR_PENDING",
                Some("L2"),
                &meta,
                &seed_copy,
                &fixed_clock,
            )?;

            load_device_record_in_conn(c, &inp.tenant_id, &inp.device_id)
        })
    })
}

/// Atomically confirms a `PENDING_SAS_CONFIRMATION` device, marks `host_spki_confirmed = 1`,
/// enforces the 3-session-per-device cap, creates the initial session row, and logs an audit event.
#[allow(clippy::too_many_arguments)]
pub fn confirm_device_sas_and_create_session(
    pool: &DualStoragePool,
    seed_512: &[u8; 64],
    tenant_id: &str,
    device_id: &str,
    session_id: &str,
    token_family_id: &str,
    refresh_token_hash: &[u8; 32],
    auth_epoch: u32,
    session_ttl_ms: i64,
    clock: &dyn Clock,
) -> Result<ConfirmSasResult, StorageError> {
    validate_non_empty_id(tenant_id, "tenant_id")?;
    validate_non_empty_id(device_id, "device_id")?;
    validate_non_empty_id(session_id, "session_id")?;
    validate_non_empty_id(token_family_id, "token_family_id")?;
    if auth_epoch < 1 {
        return Err(StorageError::InvalidArgument(
            "auth_epoch must be >= 1".to_owned(),
        ));
    }
    if session_ttl_ms <= 0 {
        return Err(StorageError::InvalidArgument(
            "session_ttl_ms must be > 0".to_owned(),
        ));
    }

    let now_ms = clock.now_unix_millis();
    let now = format_rfc3339_utc(clock)?;
    let expires_at = format_rfc3339_from_millis(now_ms.saturating_add(session_ttl_ms))?;
    let tenant = tenant_id.to_owned();
    let dev = device_id.to_owned();
    let ses = session_id.to_owned();
    let fam = token_family_id.to_owned();
    let hash = *refresh_token_hash;
    let seed_copy = Zeroizing::new(*seed_512);

    pool.write_high_priority_sync(move |conn| {
        let fixed_clock = nuka_ports::FakeClock::new(now_ms);
        run_in_immediate_tx(conn, |c| {
            let updated = c.execute(
                "UPDATE devices
                 SET pairing_state = 'ACTIVE', host_spki_confirmed = 1, last_seen_at = ?1
                 WHERE tenant_id = ?2 AND id = ?3
                   AND pairing_state = 'PENDING_SAS_CONFIRMATION'
                   AND revoked_at IS NULL;",
                params![now, tenant, dev],
            )?;
            if updated != 1 {
                return Err(StorageError::Domain(DomainError::Forbidden(
                    "device is not in PENDING_SAS_CONFIRMATION state".to_owned(),
                )));
            }

            let revoked_session_ids = enforce_session_cap_in_conn(c, &tenant, &dev, &now)?;

            c.execute(
                "INSERT INTO sessions(
                    id, tenant_id, device_id, auth_epoch, token_family_id,
                    refresh_token_hash, expires_at, created_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8);",
                params![
                    ses,
                    tenant,
                    dev,
                    i64::from(auth_epoch),
                    fam,
                    hash.as_slice(),
                    expires_at,
                    now,
                ],
            )?;

            let meta = json!({
                "device_id": dev,
                "session_id": ses,
                "auth_epoch": auth_epoch,
                "evicted_sessions": revoked_session_ids.len(),
            })
            .to_string();
            append_typed_audit_event_in_conn(
                c,
                &tenant,
                "DEVICE_SAS_CONFIRMED",
                Some("L2"),
                &meta,
                &seed_copy,
                &fixed_clock,
            )?;

            let device = load_device_record_in_conn(c, &tenant, &dev)?;
            Ok(ConfirmSasResult {
                device,
                session_id: ses,
                token_family_id: fam,
                expires_at,
                revoked_session_ids,
            })
        })
    })
}

/// Fail-closed transition marking a `PENDING_SAS_CONFIRMATION` device as `REVOKED` after SAS/OTP failure.
/// Refuses to alter devices already in `ACTIVE` or `REVOKED` state.
pub fn fail_pending_device_sas(
    pool: &DualStoragePool,
    seed_512: &[u8; 64],
    tenant_id: &str,
    device_id: &str,
    clock: &dyn Clock,
) -> Result<(), StorageError> {
    validate_non_empty_id(tenant_id, "tenant_id")?;
    validate_non_empty_id(device_id, "device_id")?;

    let now_ms = clock.now_unix_millis();
    let now = format_rfc3339_utc(clock)?;
    let tenant = tenant_id.to_owned();
    let dev = device_id.to_owned();
    let seed_copy = Zeroizing::new(*seed_512);

    pool.write_high_priority_sync(move |conn| {
        let fixed_clock = nuka_ports::FakeClock::new(now_ms);
        run_in_immediate_tx(conn, |c| {
            let updated = c.execute(
                "UPDATE devices
                 SET pairing_state = 'REVOKED', host_spki_confirmed = 0, revoked_at = ?1
                 WHERE tenant_id = ?2 AND id = ?3
                   AND pairing_state = 'PENDING_SAS_CONFIRMATION'
                   AND revoked_at IS NULL;",
                params![now, tenant, dev],
            )?;
            if updated != 1 {
                return Err(StorageError::Domain(DomainError::Forbidden(
                    "device is not in PENDING_SAS_CONFIRMATION state".to_owned(),
                )));
            }

            let meta = json!({
                "device_id": dev,
                "reason_code": "sas_otp_verification_failed",
            })
            .to_string();
            append_typed_audit_event_in_conn(
                c,
                &tenant,
                "DEVICE_SAS_FAILED",
                Some("L2"),
                &meta,
                &seed_copy,
                &fixed_clock,
            )?;
            Ok(())
        })
    })
}

/// Looks up a session joined with device and user status by SHA-256 hash of the refresh token.
pub fn lookup_session_by_refresh_hash(
    pool: &DualStoragePool,
    tenant_id: &str,
    refresh_token_hash: &[u8; 32],
) -> Result<Option<SessionLookupRecord>, StorageError> {
    validate_non_empty_id(tenant_id, "tenant_id")?;
    let tenant = tenant_id.to_owned();
    let hash = *refresh_token_hash;

    pool.read_vault_interactive(move |conn| {
        let row = conn
            .query_row(
                "SELECT s.id, s.tenant_id, s.device_id, d.user_id, s.auth_epoch,
                        s.token_family_id, s.expires_at, s.rotated_at, s.revoked_at,
                        d.pairing_state, d.host_spki_confirmed, d.crl_verification_status,
                        d.hardware_attestation_tier, u.active, d.device_pubkey_spki
                 FROM sessions s
                 INNER JOIN devices d
                    ON d.tenant_id = s.tenant_id AND d.id = s.device_id
                 INNER JOIN users u
                    ON u.tenant_id = d.tenant_id AND u.id = d.user_id
                 WHERE s.tenant_id = ?1 AND s.refresh_token_hash = ?2;",
                params![tenant, hash.as_slice()],
                |r| {
                    let epoch_raw: i64 = r.get(4)?;
                    let host_conf: i64 = r.get(10)?;
                    let active_raw: i64 = r.get(13)?;
                    let spki_opt: Option<Vec<u8>> = r.get(14)?;
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        epoch_raw,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, Option<String>>(7)?,
                        r.get::<_, Option<String>>(8)?,
                        r.get::<_, String>(9)?,
                        host_conf != 0,
                        r.get::<_, String>(11)?,
                        r.get::<_, String>(12)?,
                        active_raw != 0,
                        spki_opt.unwrap_or_default(),
                    ))
                },
            )
            .optional()?;

        let Some(t) = row else {
            return Ok(None);
        };
        Ok(Some(SessionLookupRecord {
            session_id: t.0,
            tenant_id: t.1,
            device_id: t.2,
            user_id: t.3,
            auth_epoch: parse_auth_epoch(t.4)?,
            token_family_id: t.5,
            expires_at: t.6,
            rotated_at: t.7,
            revoked_at: t.8,
            pairing_state: t.9,
            host_spki_confirmed: t.10,
            crl_verification_status: t.11,
            hardware_attestation_tier: t.12,
            user_active: t.13,
            device_pubkey_spki: t.14,
        }))
    })
}

/// Atomically rotates an active unrotated, unrevoked refresh session to a new row within the
/// same `token_family_id`, enforcing single-use and the max-3-active-sessions-per-device cap.
#[allow(clippy::too_many_arguments)]
pub fn rotate_refresh_session(
    pool: &DualStoragePool,
    seed_512: &[u8; 64],
    tenant_id: &str,
    old_session_id: &str,
    new_session_id: &str,
    new_refresh_token_hash: &[u8; 32],
    auth_epoch: u32,
    session_ttl_ms: i64,
    clock: &dyn Clock,
) -> Result<RotatedSessionRecord, StorageError> {
    validate_non_empty_id(tenant_id, "tenant_id")?;
    validate_non_empty_id(old_session_id, "old_session_id")?;
    validate_non_empty_id(new_session_id, "new_session_id")?;
    if auth_epoch < 1 {
        return Err(StorageError::InvalidArgument(
            "auth_epoch must be >= 1".to_owned(),
        ));
    }
    if session_ttl_ms <= 0 {
        return Err(StorageError::InvalidArgument(
            "session_ttl_ms must be > 0".to_owned(),
        ));
    }

    let now_ms = clock.now_unix_millis();
    let now = format_rfc3339_utc(clock)?;
    let expires_at = format_rfc3339_from_millis(now_ms.saturating_add(session_ttl_ms))?;
    let tenant = tenant_id.to_owned();
    let old_ses = old_session_id.to_owned();
    let new_ses = new_session_id.to_owned();
    let new_hash = *new_refresh_token_hash;
    let seed_copy = Zeroizing::new(*seed_512);

    pool.write_high_priority_sync(move |conn| {
        let fixed_clock = nuka_ports::FakeClock::new(now_ms);
        run_in_immediate_tx(conn, |c| {
            let meta_row: Option<(String, String, String)> = c
                .query_row(
                    "SELECT s.device_id, s.token_family_id, d.user_id
                     FROM sessions s
                     INNER JOIN devices d
                        ON d.tenant_id = s.tenant_id AND d.id = s.device_id
                     INNER JOIN users u
                        ON u.tenant_id = d.tenant_id AND u.id = d.user_id
                     WHERE s.tenant_id = ?1 AND s.id = ?2
                       AND s.rotated_at IS NULL AND s.revoked_at IS NULL
                       AND d.pairing_state = 'ACTIVE' AND d.revoked_at IS NULL
                       AND u.active = 1;",
                    params![tenant, old_ses],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            let Some((device_id, token_family_id, user_id)) = meta_row else {
                return Err(StorageError::Domain(DomainError::Forbidden(
                    "session is rotated, revoked, or inactive".to_owned(),
                )));
            };

            let rotated = c.execute(
                "UPDATE sessions
                 SET rotated_at = ?1
                 WHERE tenant_id = ?2 AND id = ?3
                   AND rotated_at IS NULL AND revoked_at IS NULL;",
                params![now, tenant, old_ses],
            )?;
            if rotated != 1 {
                return Err(StorageError::Domain(DomainError::Forbidden(
                    "session already rotated or revoked".to_owned(),
                )));
            }

            let revoked_session_ids = enforce_session_cap_in_conn(c, &tenant, &device_id, &now)?;

            c.execute(
                "INSERT INTO sessions(
                    id, tenant_id, device_id, auth_epoch, token_family_id,
                    refresh_token_hash, expires_at, created_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8);",
                params![
                    new_ses,
                    tenant,
                    device_id,
                    i64::from(auth_epoch),
                    token_family_id,
                    new_hash.as_slice(),
                    expires_at,
                    now,
                ],
            )?;
            c.execute(
                "UPDATE devices SET last_seen_at = ?1 WHERE tenant_id = ?2 AND id = ?3;",
                params![now, tenant, device_id],
            )?;

            let meta = json!({
                "device_id": device_id,
                "old_session_id": old_ses,
                "new_session_id": new_ses,
                "auth_epoch": auth_epoch,
            })
            .to_string();
            append_typed_audit_event_in_conn(
                c,
                &tenant,
                "AUTH_REFRESH_ROTATED",
                Some("L1"),
                &meta,
                &seed_copy,
                &fixed_clock,
            )?;

            Ok(RotatedSessionRecord {
                session_id: new_ses,
                tenant_id: tenant,
                device_id,
                user_id,
                auth_epoch,
                token_family_id,
                expires_at,
                revoked_session_ids,
            })
        })
    })
}

/// Revokes every session belonging to `(tenant_id, token_family_id)` (e.g. refresh token reuse)
/// and returns all session IDs in the compromised family so in-memory caches can block them.
pub fn revoke_token_family(
    pool: &DualStoragePool,
    seed_512: &[u8; 64],
    tenant_id: &str,
    token_family_id: &str,
    reason_code: &str,
    clock: &dyn Clock,
) -> Result<Vec<String>, StorageError> {
    validate_non_empty_id(tenant_id, "tenant_id")?;
    validate_non_empty_id(token_family_id, "token_family_id")?;
    validate_non_empty_id(reason_code, "reason_code")?;

    let now_ms = clock.now_unix_millis();
    let now = format_rfc3339_utc(clock)?;
    let tenant = tenant_id.to_owned();
    let fam = token_family_id.to_owned();
    let reason = reason_code.to_owned();
    let seed_copy = Zeroizing::new(*seed_512);

    pool.write_high_priority_sync(move |conn| {
        let fixed_clock = nuka_ports::FakeClock::new(now_ms);
        run_in_immediate_tx(conn, |c| {
            let mut stmt = c.prepare(
                "SELECT id FROM sessions
                 WHERE tenant_id = ?1 AND token_family_id = ?2
                 ORDER BY id ASC;",
            )?;
            let family_ids: Vec<String> = stmt
                .query_map(params![tenant, fam], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;

            c.execute(
                "UPDATE sessions
                 SET revoked_at = COALESCE(revoked_at, ?1)
                 WHERE tenant_id = ?2 AND token_family_id = ?3;",
                params![now, tenant, fam],
            )?;

            let meta = json!({
                "reason_code": reason,
                "sessions_revoked": family_ids.len(),
            })
            .to_string();
            append_typed_audit_event_in_conn(
                c,
                &tenant,
                "AUTH_TOKEN_FAMILY_REVOKED",
                Some("L2"),
                &meta,
                &seed_copy,
                &fixed_clock,
            )?;

            Ok(family_ids)
        })
    })
}

/// Cursor-paginated device inventory strictly isolated to `tenant_id` and optionally `user_id_filter`.
pub fn list_devices_paginated(
    pool: &DualStoragePool,
    tenant_id: &str,
    user_id_filter: Option<&str>,
    cursor: Option<&str>,
    limit: usize,
) -> Result<Page<DeviceRecord>, StorageError> {
    validate_non_empty_id(tenant_id, "tenant_id")?;
    if limit == 0 {
        return Err(StorageError::InvalidArgument(
            "limit must be >= 1".to_owned(),
        ));
    }
    let page_limit = limit.min(MAX_PAGE_LIMIT);
    let fetch_limit = (page_limit + 1) as i64;
    let cur = split_cursor(cursor)?;
    let tenant = tenant_id.to_owned();
    let user_filter = user_id_filter.map(ToOwned::to_owned);

    pool.read_vault_interactive(move |conn| {
        let map_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<(String, DeviceRecord)> {
            let confirmed: i64 = r.get(6)?;
            let created_at: String = r.get(8)?;
            Ok((
                created_at,
                DeviceRecord {
                    device_id: r.get(0)?,
                    tenant_id: r.get(1)?,
                    user_id: r.get(2)?,
                    pairing_state: r.get(3)?,
                    hardware_attestation_tier: r.get(4)?,
                    crl_verification_status: r.get(5)?,
                    host_spki_confirmed: confirmed != 0,
                    revoked_at: r.get(7)?,
                },
            ))
        };

        let mut rows: Vec<(String, DeviceRecord)> = match (user_filter.as_deref(), cur) {
            (None, None) => {
                let mut stmt = conn.prepare(
                    "SELECT id, tenant_id, user_id, pairing_state, hardware_attestation_tier,
                            crl_verification_status, host_spki_confirmed, revoked_at, created_at
                     FROM devices
                     WHERE tenant_id = ?1
                     ORDER BY created_at ASC, id ASC
                     LIMIT ?2;",
                )?;
                stmt.query_map(params![tenant, fetch_limit], map_row)?
                    .collect::<rusqlite::Result<Vec<_>>>()?
            }
            (None, Some((cur_ts, cur_id))) => {
                let mut stmt = conn.prepare(
                    "SELECT id, tenant_id, user_id, pairing_state, hardware_attestation_tier,
                            crl_verification_status, host_spki_confirmed, revoked_at, created_at
                     FROM devices
                     WHERE tenant_id = ?1 AND (created_at > ?2 OR (created_at = ?2 AND id > ?3))
                     ORDER BY created_at ASC, id ASC
                     LIMIT ?4;",
                )?;
                stmt.query_map(params![tenant, cur_ts, cur_id, fetch_limit], map_row)?
                    .collect::<rusqlite::Result<Vec<_>>>()?
            }
            (Some(uid), None) => {
                let mut stmt = conn.prepare(
                    "SELECT id, tenant_id, user_id, pairing_state, hardware_attestation_tier,
                            crl_verification_status, host_spki_confirmed, revoked_at, created_at
                     FROM devices
                     WHERE tenant_id = ?1 AND user_id = ?2
                     ORDER BY created_at ASC, id ASC
                     LIMIT ?3;",
                )?;
                stmt.query_map(params![tenant, uid, fetch_limit], map_row)?
                    .collect::<rusqlite::Result<Vec<_>>>()?
            }
            (Some(uid), Some((cur_ts, cur_id))) => {
                let mut stmt = conn.prepare(
                    "SELECT id, tenant_id, user_id, pairing_state, hardware_attestation_tier,
                            crl_verification_status, host_spki_confirmed, revoked_at, created_at
                     FROM devices
                     WHERE tenant_id = ?1 AND user_id = ?2
                       AND (created_at > ?3 OR (created_at = ?3 AND id > ?4))
                     ORDER BY created_at ASC, id ASC
                     LIMIT ?5;",
                )?;
                stmt.query_map(params![tenant, uid, cur_ts, cur_id, fetch_limit], map_row)?
                    .collect::<rusqlite::Result<Vec<_>>>()?
            }
        };

        let has_more = rows.len() > page_limit;
        if has_more {
            rows.truncate(page_limit);
        }
        let next_cursor = if has_more {
            rows.last()
                .map(|(ts, rec)| format!("{ts}|{}", rec.device_id))
        } else {
            None
        };
        let items = rows.into_iter().map(|(_, rec)| rec).collect();
        Ok(Page { items, next_cursor })
    })
}

/// Fetches a user's RBAC role and `active` flag scoped strictly to `tenant_id`.
pub fn get_user_role_and_active(
    pool: &DualStoragePool,
    tenant_id: &str,
    user_id: &str,
) -> Result<Option<(UserRole, bool)>, StorageError> {
    validate_non_empty_id(tenant_id, "tenant_id")?;
    validate_non_empty_id(user_id, "user_id")?;
    let tenant = tenant_id.to_owned();
    let uid = user_id.to_owned();

    pool.read_vault_interactive(move |conn| {
        let row: Option<(String, i64)> = conn
            .query_row(
                "SELECT role, active FROM users WHERE tenant_id = ?1 AND id = ?2;",
                params![tenant, uid],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        match row {
            Some((role_str, active_raw)) => {
                Ok(Some((parse_user_role(&role_str)?, active_raw != 0)))
            }
            None => Ok(None),
        }
    })
}

/// Fetches a device together with its owning user's RBAC role, active flag, and DER SPKI public key.
pub fn get_device_with_user_role(
    pool: &DualStoragePool,
    tenant_id: &str,
    device_id: &str,
) -> Result<Option<DeviceWithUserRole>, StorageError> {
    validate_non_empty_id(tenant_id, "tenant_id")?;
    validate_non_empty_id(device_id, "device_id")?;
    let tenant = tenant_id.to_owned();
    let dev = device_id.to_owned();

    pool.read_vault_interactive(move |conn| {
        let row = conn
            .query_row(
                "SELECT d.id, d.tenant_id, d.user_id, d.pairing_state, d.hardware_attestation_tier,
                        d.crl_verification_status, d.host_spki_confirmed, d.revoked_at,
                        u.role, u.active, d.device_pubkey_spki
                 FROM devices d
                 INNER JOIN users u
                    ON u.tenant_id = d.tenant_id AND u.id = d.user_id
                 WHERE d.tenant_id = ?1 AND d.id = ?2;",
                params![tenant, dev],
                |r| {
                    let confirmed: i64 = r.get(6)?;
                    let role_str: String = r.get(8)?;
                    let active_raw: i64 = r.get(9)?;
                    let spki_opt: Option<Vec<u8>> = r.get(10)?;
                    Ok((
                        DeviceRecord {
                            device_id: r.get(0)?,
                            tenant_id: r.get(1)?,
                            user_id: r.get(2)?,
                            pairing_state: r.get(3)?,
                            hardware_attestation_tier: r.get(4)?,
                            crl_verification_status: r.get(5)?,
                            host_spki_confirmed: confirmed != 0,
                            revoked_at: r.get(7)?,
                        },
                        role_str,
                        active_raw != 0,
                        spki_opt.unwrap_or_default(),
                    ))
                },
            )
            .optional()?;
        match row {
            Some((device, role_str, owner_active, device_pubkey_spki)) => {
                Ok(Some(DeviceWithUserRole {
                    device,
                    owner_role: parse_user_role(&role_str)?,
                    owner_active,
                    device_pubkey_spki,
                }))
            }
            None => Ok(None),
        }
    })
}

/// Rotates an `ACTIVE` device's public key SPKI and attestation tier, resetting
/// `crl_verification_status` to `UNVERIFIED_OFFLINE` and recording an audit entry.
pub fn rotate_device_pubkey(
    pool: &DualStoragePool,
    seed_512: &[u8; 64],
    tenant_id: &str,
    device_id: &str,
    new_spki_der: &[u8],
    new_hw_tier: &str,
    clock: &dyn Clock,
) -> Result<DeviceRecord, StorageError> {
    validate_non_empty_id(tenant_id, "tenant_id")?;
    validate_non_empty_id(device_id, "device_id")?;
    validate_hw_tier(new_hw_tier)?;
    if new_spki_der.is_empty() {
        return Err(StorageError::InvalidArgument(
            "new_spki_der must be non-empty".to_owned(),
        ));
    }

    let now_ms = clock.now_unix_millis();
    let now = format_rfc3339_utc(clock)?;
    let tenant = tenant_id.to_owned();
    let dev = device_id.to_owned();
    let spki = new_spki_der.to_vec();
    let tier = new_hw_tier.to_owned();
    let seed_copy = Zeroizing::new(*seed_512);

    pool.write_high_priority_sync(move |conn| {
        let fixed_clock = nuka_ports::FakeClock::new(now_ms);
        run_in_immediate_tx(conn, |c| {
            let updated = c.execute(
                "UPDATE devices
                 SET device_pubkey_spki = ?1,
                     hardware_attestation_tier = ?2,
                     crl_verification_status = 'UNVERIFIED_OFFLINE',
                     last_seen_at = ?3
                 WHERE tenant_id = ?4 AND id = ?5
                   AND pairing_state = 'ACTIVE'
                   AND revoked_at IS NULL;",
                params![spki, tier, now, tenant, dev],
            )?;
            if updated != 1 {
                return Err(StorageError::Domain(DomainError::Forbidden(
                    "device is not ACTIVE or does not exist in tenant".to_owned(),
                )));
            }

            let meta = json!({
                "device_id": dev,
                "hardware_attestation_tier": tier,
                "crl_verification_status": "UNVERIFIED_OFFLINE",
            })
            .to_string();
            append_typed_audit_event_in_conn(
                c,
                &tenant,
                "DEVICE_KEY_ROTATED",
                Some("L2"),
                &meta,
                &seed_copy,
                &fixed_clock,
            )?;

            load_device_record_in_conn(c, &tenant, &dev)
        })
    })
}

/// Revokes a device and all its currently unrevoked sessions atomically, returning the list
/// of newly revoked session IDs and appending a chained audit record.
pub fn revoke_device_api(
    pool: &DualStoragePool,
    seed_512: &[u8; 64],
    tenant_id: &str,
    device_id: &str,
    actor_user_id: &str,
    reason_code: &str,
    clock: &dyn Clock,
) -> Result<Vec<String>, StorageError> {
    validate_non_empty_id(tenant_id, "tenant_id")?;
    validate_non_empty_id(device_id, "device_id")?;
    validate_non_empty_id(actor_user_id, "actor_user_id")?;
    validate_non_empty_id(reason_code, "reason_code")?;

    let now_ms = clock.now_unix_millis();
    let now = format_rfc3339_utc(clock)?;
    let tenant = tenant_id.to_owned();
    let dev = device_id.to_owned();
    let actor = actor_user_id.to_owned();
    let reason = reason_code.to_owned();
    let seed_copy = Zeroizing::new(*seed_512);

    pool.write_high_priority_sync(move |conn| {
        let fixed_clock = nuka_ports::FakeClock::new(now_ms);
        run_in_immediate_tx(conn, |c| {
            let exists: Option<String> = c
                .query_row(
                    "SELECT id FROM devices WHERE tenant_id = ?1 AND id = ?2;",
                    params![tenant, dev],
                    |r| r.get(0),
                )
                .optional()?;
            if exists.is_none() {
                return Err(StorageError::Domain(DomainError::Forbidden(
                    "device not found in tenant".to_owned(),
                )));
            }

            c.execute(
                "UPDATE devices
                 SET pairing_state = 'REVOKED', revoked_at = COALESCE(revoked_at, ?1)
                 WHERE tenant_id = ?2 AND id = ?3;",
                params![now, tenant, dev],
            )?;

            let mut stmt = c.prepare(
                "SELECT id FROM sessions
                 WHERE tenant_id = ?1 AND device_id = ?2 AND revoked_at IS NULL
                 ORDER BY id ASC;",
            )?;
            let revoked_ids: Vec<String> = stmt
                .query_map(params![tenant, dev], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;

            c.execute(
                "UPDATE sessions
                 SET revoked_at = ?1
                 WHERE tenant_id = ?2 AND device_id = ?3 AND revoked_at IS NULL;",
                params![now, tenant, dev],
            )?;

            let meta = json!({
                "device_id": dev,
                "actor_user_id": actor,
                "reason_code": reason,
                "sessions_revoked": revoked_ids.len(),
            })
            .to_string();
            append_typed_audit_event_in_conn(
                c,
                &tenant,
                "DEVICE_REVOKED",
                Some("L2"),
                &meta,
                &seed_copy,
                &fixed_clock,
            )?;

            Ok(revoked_ids)
        })
    })
}

const ALLOWED_PUSH_PROVIDERS: &[&str] = &["unifiedpush_ntfy"];
const MAX_PUSH_ENDPOINT_URL_LEN: usize = 2048;

fn load_aead_dek_by_version(
    conn: &Connection,
    tenant_id: &str,
    app_aead_kek: &[u8; 32],
    key_version: u32,
) -> Result<Zeroizing<[u8; 32]>, StorageError> {
    let wrapped: Vec<u8> = conn
        .query_row(
            "SELECT wrapped_dek_enc FROM tenant_keys
             WHERE tenant_id = ?1 AND key_purpose = 'AEAD_DEK' AND key_version = ?2;",
            params![tenant_id, i64::from(key_version)],
            |r| r.get(0),
        )
        .optional()?
        .ok_or_else(|| {
            StorageError::Integrity(format!(
                "missing AEAD_DEK for tenant `{tenant_id}` key_version {key_version}"
            ))
        })?;
    let ctx = DekWrapContext {
        tenant_id: tenant_id.to_owned(),
        key_version,
        key_purpose: "AEAD_DEK".to_owned(),
    };
    Ok(Zeroizing::new(unwrap_dek(app_aead_kek, &ctx, &wrapped)?))
}

/// Encrypts and persists a device's UnifiedPush (`unifiedpush_ntfy`) endpoint URL under the
/// tenant's active `AEAD_DEK` with canonical `nuka-aad-v1\0` column AAD (`devices.push_endpoint_enc`)
/// and a fresh 12-byte CSPRNG nonce. Emits a zero-PII `DEVICE_PUSH_ENDPOINT_UPDATED` audit event.
pub fn update_device_push_endpoint(
    pool: &DualStoragePool,
    seed_512: &[u8; 64],
    ctx: &ScopedUserCtx,
    device_id: &str,
    push_provider: &str,
    push_endpoint_url: &str,
    clock: &dyn Clock,
) -> Result<(), StorageError> {
    validate_non_empty_id(device_id, "device_id")?;
    if !ALLOWED_PUSH_PROVIDERS.contains(&push_provider) {
        return Err(StorageError::InvalidArgument(format!(
            "unsupported push_provider `{push_provider}`"
        )));
    }
    let endpoint_trimmed = push_endpoint_url.trim();
    if endpoint_trimmed.is_empty() || endpoint_trimmed.len() > MAX_PUSH_ENDPOINT_URL_LEN {
        return Err(StorageError::InvalidArgument(
            "push_endpoint_url length must be 1..=2048 bytes".to_owned(),
        ));
    }

    let tenant = ctx.tenant_id().as_str().to_owned();
    let user = ctx.owner_user_id().as_str().to_owned();
    let dev = device_id.to_owned();
    let provider = push_provider.to_owned();
    let endpoint = endpoint_trimmed.to_owned();
    let now_ms = clock.now_unix_millis();
    let now = format_rfc3339_utc(clock)?;
    let app_aead_kek = Zeroizing::new(derive_app_aead_kek(seed_512, &tenant)?);
    let seed_copy = Zeroizing::new(*seed_512);

    pool.write_high_priority_sync(move |conn| {
        let fixed_clock = nuka_ports::FakeClock::new(now_ms);
        run_in_immediate_tx(conn, |c| {
            let row_opt: Option<(i64, Vec<u8>)> = c
                .query_row(
                    "SELECT key_version, device_name_enc FROM devices
                     WHERE tenant_id = ?1 AND user_id = ?2 AND id = ?3
                       AND pairing_state = 'ACTIVE' AND revoked_at IS NULL;",
                    params![tenant, user, dev],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let Some((device_kv_raw, device_name_enc)) = row_opt else {
                return Err(StorageError::Domain(DomainError::Forbidden(
                    "device is not ACTIVE or not found for user in tenant".to_owned(),
                )));
            };
            let device_kv = parse_key_version(device_kv_raw)?;
            let (active_kv, active_dek) = load_active_aead_dek(c, &tenant, &app_aead_kek)?;

            let updated_device_name_enc = if device_kv != active_kv {
                let old_dek = load_aead_dek_by_version(c, &tenant, &app_aead_kek, device_kv)?;
                let old_aad = AadColumnContext {
                    tenant_id: tenant.clone(),
                    table: "devices".to_owned(),
                    row_id: dev.clone(),
                    column: "device_name_enc".to_owned(),
                    key_version: device_kv,
                };
                let pt = Zeroizing::new(decrypt_column_aead(&old_dek, &old_aad, &device_name_enc)?);
                let new_nonce = random_nonce_12()?;
                let new_aad = AadColumnContext {
                    tenant_id: tenant.clone(),
                    table: "devices".to_owned(),
                    row_id: dev.clone(),
                    column: "device_name_enc".to_owned(),
                    key_version: active_kv,
                };
                encrypt_column_aead(&active_dek, &new_nonce, &new_aad, &pt)?
            } else {
                device_name_enc
            };

            let nonce = random_nonce_12()?;
            let aad = AadColumnContext {
                tenant_id: tenant.clone(),
                table: "devices".to_owned(),
                row_id: dev.clone(),
                column: "push_endpoint_enc".to_owned(),
                key_version: active_kv,
            };
            let push_endpoint_enc =
                encrypt_column_aead(&active_dek, &nonce, &aad, endpoint.as_bytes())?;

            let updated = c.execute(
                "UPDATE devices
                 SET device_name_enc = ?1,
                     push_provider = ?2,
                     push_endpoint_enc = ?3,
                     key_version = ?4,
                     last_seen_at = ?5
                 WHERE tenant_id = ?6 AND user_id = ?7 AND id = ?8
                   AND pairing_state = 'ACTIVE' AND revoked_at IS NULL;",
                params![
                    updated_device_name_enc,
                    provider,
                    push_endpoint_enc,
                    i64::from(active_kv),
                    now,
                    tenant,
                    user,
                    dev,
                ],
            )?;
            if updated != 1 {
                return Err(StorageError::Domain(DomainError::Forbidden(
                    "device is not ACTIVE or was concurrently revoked".to_owned(),
                )));
            }

            let meta = json!({
                "device_id": dev,
                "push_provider": provider,
            })
            .to_string();
            append_typed_audit_event_in_conn(
                c,
                &tenant,
                "DEVICE_PUSH_ENDPOINT_UPDATED",
                Some("L2"),
                &meta,
                &seed_copy,
                &fixed_clock,
            )?;
            Ok(())
        })
    })
}

/// Lists decrypted `(device_id, push_endpoint_url)` pairs strictly for `ACTIVE`, unrevoked
/// devices belonging to `ctx` that have both `push_provider` and `push_endpoint_enc` set.
pub fn list_active_user_push_endpoints(
    pool: &DualStoragePool,
    seed_512: &[u8; 64],
    ctx: &ScopedUserCtx,
) -> Result<Vec<(String, String)>, StorageError> {
    let tenant = ctx.tenant_id().as_str().to_owned();
    let user = ctx.owner_user_id().as_str().to_owned();
    let app_aead_kek = Zeroizing::new(derive_app_aead_kek(seed_512, &tenant)?);

    pool.read_vault_interactive(move |conn| {
        let mut stmt = conn.prepare(
            "SELECT id, push_endpoint_enc, key_version
             FROM devices
             WHERE tenant_id = ?1 AND user_id = ?2
               AND pairing_state = 'ACTIVE'
               AND revoked_at IS NULL
               AND push_provider IS NOT NULL
               AND push_endpoint_enc IS NOT NULL
             ORDER BY id ASC;",
        )?;
        let rows: Vec<(String, Vec<u8>, i64)> = stmt
            .query_map(params![tenant, user], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;

        let mut dek_cache: BTreeMap<u32, Zeroizing<[u8; 32]>> = BTreeMap::new();
        let mut out = Vec::with_capacity(rows.len());
        for (dev_id, ct, kv_raw) in rows {
            let kv = parse_key_version(kv_raw)?;
            if let std::collections::btree_map::Entry::Vacant(e) = dek_cache.entry(kv) {
                let dek = load_aead_dek_by_version(conn, &tenant, &app_aead_kek, kv)?;
                e.insert(dek);
            }
            let dek = dek_cache
                .get(&kv)
                .ok_or_else(|| StorageError::Integrity("DEK cache lookup failed".to_owned()))?;
            let aad = AadColumnContext {
                tenant_id: tenant.clone(),
                table: "devices".to_owned(),
                row_id: dev_id.clone(),
                column: "push_endpoint_enc".to_owned(),
                key_version: kv,
            };
            let pt = Zeroizing::new(decrypt_column_aead(dek, &aad, &ct)?);
            let url = std::str::from_utf8(&pt).map_err(|_| {
                StorageError::Integrity(format!(
                    "non-UTF-8 plaintext in devices.push_endpoint_enc for `{dev_id}`"
                ))
            })?;
            out.push((dev_id, url.to_owned()));
        }
        Ok(out)
    })
}
