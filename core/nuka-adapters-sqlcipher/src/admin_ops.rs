//! Operational admin persistence workflows for `nuka-server admin`:
//! `init_vault_tenant`, `revoke_device_bip39`, `import_crl_bundle`, `kill_switch_freeze`,
//! `restore_dr_vault`, `load_revocation_cache`, and `lookup_device_for_dr_ack`.
//! Zero secrets/PII in logs or error strings, zero wall-clock calls, zero SQL clock functions.

use std::collections::BTreeMap;
use std::path::Path;

use jiff::SignedDuration;
use nuka_domain::revocation::RevocationCache;
use nuka_domain::{DeviceId, SessionId, TenantId, UserId};
use nuka_infra_common::crypto::aead::{
    AadColumnContext, DekWrapContext, VaultHeaderEpochs, encrypt_column_aead, wrap_dek,
};
use nuka_infra_common::crypto::kdf::{
    derive_app_aead_kek, derive_blind_index_key, derive_server_ed25519_audit_seed,
    derive_sqlcipher_vault_kek, hmac_sha256,
};
use nuka_infra_common::crypto::signing::sign_domain_jcs_ed25519;
use nuka_infra_common::crypto::tags;
use nuka_infra_common::crypto::x509_crl::{CrlBundle, CrlVerificationResult, verify_crl_bundle};
use nuka_ports::Clock;
use ring::rand::{SecureRandom, SystemRandom};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::audit::{ZERO_MAC_64, append_typed_audit_event_in_conn, verify_audit_chain};
use crate::error::StorageError;
use crate::nukt_store::NuktFileStore;
use crate::pool::{DualStoragePool, ephemeral_key_path};
use crate::pragmas::{
    ConnectionRole, apply_after_connect_pragmas, format_rfc3339_from_millis, format_rfc3339_utc,
};
use crate::rekey::{
    open_or_recreate_ephemeral, probe_dr_sqlcipher_epoch, remove_wal_shm_sidecars,
    verify_sqlite_integrity_check,
};
use crate::vault_header::{
    seal_vault_header_file, write_bytes_atomic_0600, write_vault_header_atomic,
};

const THREE_YEARS_SECS: i64 = 3 * 365 * 86_400;

/// Report returned by `init_vault_tenant`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InitVaultReport {
    pub tenant_id: String,
    pub owner_user_id: String,
    pub genesis_epoch_id: i64,
    pub initial_audit_id: i64,
}

/// Report returned by `revoke_device_bip39`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokeDeviceReport {
    pub tenant_id: String,
    pub device_id: String,
    pub sessions_revoked: usize,
    pub new_auth_epoch: u32,
    pub audit_id: i64,
}

/// Report returned by `import_crl_bundle`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportCrlReport {
    pub tenant_id: String,
    pub devices_checked: usize,
    pub devices_verified: usize,
    pub devices_revoked: usize,
    pub devices_unverified: usize,
    pub audit_id: i64,
}

/// Report returned by `kill_switch_freeze`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KillSwitchReport {
    pub tenant_id: String,
    pub vault_actions_expired: usize,
    pub vault_actions_unknown: usize,
    pub vault_async_cancelled: usize,
    pub vault_conf_cancelled: usize,
    pub ephem_actions_expired: usize,
    pub ephem_actions_unknown: usize,
    pub ephem_async_cancelled: usize,
    pub audit_id: i64,
}

/// Report returned by `restore_dr_vault`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreDrReport {
    pub tenant_id: String,
    pub discovered_epoch: u32,
    pub auth_epoch: u32,
    pub audit_key_epoch: u32,
    pub blind_key_version: u32,
    pub tombstones_replayed: usize,
    pub rows_erased_by_replay: usize,
    pub audit_entries_verified: usize,
    pub ephemeral_recreated: bool,
    pub audit_id: i64,
}

/// Device + owner authorization record loaded for `POST /api/v1/audit/dr-ack`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceAuthRecord {
    pub device_id: String,
    pub tenant_id: String,
    pub user_id: String,
    pub user_role: String,
    pub user_active: bool,
    pub pairing_state: String,
    pub hardware_attestation_tier: String,
    pub crl_verification_status: String,
    pub device_pubkey_spki: Option<Vec<u8>>,
    pub host_spki_confirmed: bool,
}

fn random_bytes<const N: usize>() -> Result<[u8; N], StorageError> {
    let rng = SystemRandom::new();
    let mut out = [0u8; N];
    rng.fill(&mut out)
        .map_err(|_| StorageError::Integrity("CSPRNG failure".to_owned()))?;
    Ok(out)
}

fn parse_u32_epoch(val: i64, label: &str) -> Result<u32, StorageError> {
    if val < 1 {
        return Err(StorageError::Integrity(format!(
            "invalid {label} {val}: must be >= 1"
        )));
    }
    u32::try_from(val).map_err(|_| StorageError::Integrity(format!("{label} overflow: {val}")))
}

/// Initializes a tenant, initial wrapped `AEAD_DEK` and `BLIND_INDEX_ACTIVE` keys,
/// first `OWNER` user, `GENESIS` audit seal (`epoch_id = 1`), and initial audit entry atomically.
#[allow(clippy::too_many_arguments)]
pub fn init_vault_tenant(
    pool: &DualStoragePool,
    seed_512: &[u8; 64],
    tenant_id: &str,
    owner_user_id: &str,
    owner_email: &str,
    owner_display_name: &str,
    tenant_display_name: &str,
    clock: &dyn Clock,
) -> Result<InitVaultReport, StorageError> {
    let tenant = tenant_id.to_owned();
    let owner_id = owner_user_id.to_owned();
    let normalized_email = owner_email.trim().to_ascii_lowercase();
    let owner_name = owner_display_name.to_owned();
    let tenant_name = tenant_display_name.to_owned();
    let seed_copy = Zeroizing::new(*seed_512);
    let now = format_rfc3339_utc(clock)?;
    let clock_millis = clock.now_unix_millis();

    let app_aead_kek = Zeroizing::new(derive_app_aead_kek(&seed_copy, &tenant)?);
    let blind_key = Zeroizing::new(derive_blind_index_key(&seed_copy, &tenant, 1)?);
    let audit_ed25519_seed =
        Zeroizing::new(derive_server_ed25519_audit_seed(&seed_copy, &tenant, 1)?);

    let aead_dek = Zeroizing::new(random_bytes::<32>()?);
    let tenant_name_enc = encrypt_column_aead(
        &aead_dek,
        &random_bytes::<12>()?,
        &AadColumnContext {
            tenant_id: tenant.clone(),
            table: "tenants".to_owned(),
            row_id: tenant.clone(),
            column: "display_name_enc".to_owned(),
            key_version: 1,
        },
        tenant_name.as_bytes(),
    )?;
    let owner_name_enc = encrypt_column_aead(
        &aead_dek,
        &random_bytes::<12>()?,
        &AadColumnContext {
            tenant_id: tenant.clone(),
            table: "users".to_owned(),
            row_id: owner_id.clone(),
            column: "display_name_enc".to_owned(),
            key_version: 1,
        },
        owner_name.as_bytes(),
    )?;
    let wrapped_dek = wrap_dek(
        &app_aead_kek,
        &random_bytes::<12>()?,
        &DekWrapContext {
            tenant_id: tenant.clone(),
            key_version: 1,
            key_purpose: "AEAD_DEK".to_owned(),
        },
        &aead_dek,
    )?;
    let wrapped_blind = wrap_dek(
        &app_aead_kek,
        &random_bytes::<12>()?,
        &DekWrapContext {
            tenant_id: tenant.clone(),
            key_version: 1,
            key_purpose: "BLIND_INDEX_ACTIVE".to_owned(),
        },
        &blind_key,
    )?;
    let owner_username_hmac =
        hex::encode(hmac_sha256(&blind_key[..], normalized_email.as_bytes())?);

    let genesis_doc = serde_json::json!({
        "tenant_id": tenant,
        "epoch_id": 1,
        "seal_reason": "GENESIS",
        "prev_seal_hash": "GENESIS",
        "last_purged_audit_id": 0,
        "last_purged_entry_mac": ZERO_MAC_64,
        "audit_key_epoch": 1,
        "sealed_at": now,
    });
    let genesis_sig = sign_domain_jcs_ed25519(&audit_ed25519_seed, tags::AUDIT_SEAL, &genesis_doc)?;

    pool.write_high_priority_sync(move |conn| {
        let fixed_clock = nuka_ports::FakeClock::new(clock_millis);
        conn.execute_batch("BEGIN IMMEDIATE;")?;
        let res: Result<InitVaultReport, StorageError> = (|| {
            conn.execute(
                "INSERT INTO tenants(id, display_name_enc, created_at) VALUES (?1, ?2, ?3);",
                params![tenant, tenant_name_enc, now],
            )?;
            conn.execute(
                "INSERT INTO tenant_keys(tenant_id, key_version, key_purpose, wrapped_dek_enc, kdf_params_json, created_at)
                 VALUES (?1, 1, 'AEAD_DEK', ?2, '{\"alg\":\"csprng-256\"}', ?3);",
                params![tenant, wrapped_dek, now],
            )?;
            conn.execute(
                "INSERT INTO tenant_keys(tenant_id, key_version, key_purpose, wrapped_dek_enc, kdf_params_json, created_at)
                 VALUES (?1, 1, 'BLIND_INDEX_ACTIVE', ?2, '{\"alg\":\"hkdf-sha256\"}', ?3);",
                params![tenant, wrapped_blind, now],
            )?;
            conn.execute(
                "INSERT INTO users(id, tenant_id, username_hmac, display_name_enc, role, active, created_at)
                 VALUES (?1, ?2, ?3, ?4, 'OWNER', 1, ?5);",
                params![owner_id, tenant, owner_username_hmac, owner_name_enc, now],
            )?;
            conn.execute(
                "INSERT INTO audit_epoch_seals(
                    tenant_id, epoch_id, seal_reason, prev_seal_hash,
                    last_purged_audit_id, last_purged_entry_mac, audit_key_epoch,
                    sealed_at, server_sig_ed25519
                ) VALUES (?1, 1, 'GENESIS', 'GENESIS', 0, ?2, 1, ?3, ?4);",
                params![tenant, ZERO_MAC_64, now, &genesis_sig[..]],
            )?;
            let meta = serde_json::json!({
                "owner_user_id": owner_id,
                "genesis_epoch_id": 1,
            })
            .to_string();
            let audit_id = append_typed_audit_event_in_conn(
                conn,
                &tenant,
                "VAULT_TENANT_INITIALIZED",
                Some("L1"),
                &meta,
                &seed_copy,
                &fixed_clock,
            )?;
            Ok(InitVaultReport {
                tenant_id: tenant,
                owner_user_id: owner_id,
                genesis_epoch_id: 1,
                initial_audit_id: audit_id,
            })
        })();
        match res {
            Ok(rep) => {
                conn.execute_batch("COMMIT;")?;
                Ok(rep)
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK;");
                Err(e)
            }
        }
    })
}

/// Revokes a device via BIP-39 recovery: marks `REVOKED`, revokes all active sessions for that
/// device, bumps `tenants.auth_epoch`, syncs `vault_header.json`, and appends an audit entry.
pub fn revoke_device_bip39(
    pool: &DualStoragePool,
    seed_512: &[u8; 64],
    tenant_id: &str,
    device_id: &str,
    clock: &dyn Clock,
) -> Result<RevokeDeviceReport, StorageError> {
    let tenant = tenant_id.to_owned();
    let dev_id = device_id.to_owned();
    let seed_copy = Zeroizing::new(*seed_512);
    let vault_kek = Zeroizing::new(derive_sqlcipher_vault_kek(&seed_copy, &tenant)?);
    let now = format_rfc3339_utc(clock)?;
    let clock_millis = clock.now_unix_millis();

    let rep = pool.write_high_priority_sync(move |conn| {
        let fixed_clock = nuka_ports::FakeClock::new(clock_millis);
        conn.execute_batch("BEGIN IMMEDIATE;")?;
        let res: Result<RevokeDeviceReport, StorageError> = (|| {
            let updated = conn.execute(
                "UPDATE devices SET pairing_state = 'REVOKED', revoked_at = ?1
                 WHERE tenant_id = ?2 AND id = ?3;",
                params![now, tenant, dev_id],
            )?;
            if updated != 1 {
                return Err(StorageError::InvalidArgument(format!(
                    "device `{dev_id}` not found in tenant `{tenant}`"
                )));
            }
            let sessions_revoked = conn.execute(
                "UPDATE sessions SET revoked_at = ?1
                 WHERE tenant_id = ?2 AND device_id = ?3 AND revoked_at IS NULL;",
                params![now, tenant, dev_id],
            )?;
            conn.execute(
                "UPDATE tenants SET auth_epoch = auth_epoch + 1 WHERE id = ?1;",
                params![tenant],
            )?;
            let new_auth_epoch_raw: i64 = conn.query_row(
                "SELECT auth_epoch FROM tenants WHERE id = ?1;",
                params![tenant],
                |r| r.get(0),
            )?;
            let new_auth_epoch = parse_u32_epoch(new_auth_epoch_raw, "auth_epoch")?;
            let meta = serde_json::json!({
                "device_id": dev_id,
                "sessions_revoked": sessions_revoked,
                "new_auth_epoch": new_auth_epoch,
            })
            .to_string();
            let audit_id = append_typed_audit_event_in_conn(
                conn,
                &tenant,
                "DEVICE_REVOKED_BIP39_RECOVERY",
                Some("L3"),
                &meta,
                &seed_copy,
                &fixed_clock,
            )?;
            Ok(RevokeDeviceReport {
                tenant_id: tenant,
                device_id: dev_id,
                sessions_revoked,
                new_auth_epoch,
                audit_id,
            })
        })();
        match res {
            Ok(r) => {
                conn.execute_batch("COMMIT;")?;
                Ok(r)
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK;");
                Err(e)
            }
        }
    })?;

    // Keep vault_header.json `auth_epoch` synchronized with `tenants.auth_epoch`.
    pool.update_vault_header_auth_epoch(&vault_kek, rep.new_auth_epoch)?;
    Ok(rep)
}

/// Imports and verifies a delegated CRL bundle against all devices in `tenant_id`.
/// Never marks `SOFTWARE_AUDIT` devices as `VERIFIED_OFFLINE_CRL`.
pub fn import_crl_bundle(
    pool: &DualStoragePool,
    seed_512: &[u8; 64],
    tenant_id: &str,
    bundle: &CrlBundle,
    delegated_signer_pubkey: &[u8; 32],
    clock: &dyn Clock,
) -> Result<ImportCrlReport, StorageError> {
    let tenant = tenant_id.to_owned();
    let seed_copy = Zeroizing::new(*seed_512);
    let bundle_clone = bundle.clone();
    let signer_pk = *delegated_signer_pubkey;
    let now = format_rfc3339_utc(clock)?;
    let clock_millis = clock.now_unix_millis();

    pool.write_high_priority_sync(move |conn| {
        let fixed_clock = nuka_ports::FakeClock::new(clock_millis);
        conn.execute_batch("BEGIN IMMEDIATE;")?;
        let res: Result<ImportCrlReport, StorageError> = (|| {
            let max_age_days_raw: i64 = conn.query_row(
                "SELECT crl_max_age_days FROM tenants WHERE id = ?1;",
                params![tenant],
                |r| r.get(0),
            )?;
            let policy_max_age_days = parse_u32_epoch(max_age_days_raw, "crl_max_age_days")?;

            // Always verify bundle signature and policy bounds even if only SOFTWARE_AUDIT devices exist.
            let _ = verify_crl_bundle(
                &bundle_clone,
                &signer_pk,
                "0",
                policy_max_age_days,
                &fixed_clock,
            )?;

            struct CrlDeviceRow {
                id: String,
                tier: String,
                spki: Option<Vec<u8>>,
                pairing_state: String,
                crl_status: String,
                revoked_at: Option<String>,
            }
            let devices: Vec<CrlDeviceRow> = {
                let mut stmt = conn.prepare(
                    "SELECT id, hardware_attestation_tier, device_pubkey_spki,
                            pairing_state, crl_verification_status, revoked_at
                     FROM devices WHERE tenant_id = ?1;",
                )?;
                stmt.query_map(params![tenant], |r| {
                    Ok(CrlDeviceRow {
                        id: r.get(0)?,
                        tier: r.get(1)?,
                        spki: r.get(2)?,
                        pairing_state: r.get(3)?,
                        crl_status: r.get(4)?,
                        revoked_at: r.get(5)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?
            };

            let mut devices_checked = 0usize;
            let mut devices_verified = 0usize;
            let mut devices_revoked = 0usize;
            let mut devices_unverified = 0usize;

            for dev in devices {
                let CrlDeviceRow {
                    id: dev_id,
                    tier,
                    spki: maybe_spki,
                    pairing_state,
                    crl_status,
                    revoked_at,
                } = dev;
                devices_checked += 1;
                let already_revoked =
                    pairing_state == "REVOKED" || crl_status == "REVOKED" || revoked_at.is_some();
                if tier == "SOFTWARE_AUDIT" || maybe_spki.is_none() {
                    if already_revoked {
                        devices_revoked += 1;
                    } else {
                        conn.execute(
                            "UPDATE devices SET crl_verification_status = 'UNVERIFIED_OFFLINE'
                             WHERE tenant_id = ?1 AND id = ?2
                               AND crl_verification_status != 'REVOKED'
                               AND pairing_state != 'REVOKED'
                               AND revoked_at IS NULL;",
                            params![tenant, dev_id],
                        )?;
                        devices_unverified += 1;
                    }
                    continue;
                }
                let spki = maybe_spki.ok_or_else(|| {
                    StorageError::Integrity("missing SPKI on hardware device".to_owned())
                })?;
                let serial_hex = hex::encode(Sha256::digest(&spki));
                let status = verify_crl_bundle(
                    &bundle_clone,
                    &signer_pk,
                    &serial_hex,
                    policy_max_age_days,
                    &fixed_clock,
                )?;
                match status {
                    CrlVerificationResult::VerifiedOfflineCrl => {
                        if already_revoked {
                            devices_revoked += 1;
                        } else {
                            conn.execute(
                                "UPDATE devices SET crl_verification_status = 'VERIFIED_OFFLINE_CRL'
                                 WHERE tenant_id = ?1 AND id = ?2
                                   AND crl_verification_status != 'REVOKED'
                                   AND pairing_state != 'REVOKED'
                                   AND revoked_at IS NULL;",
                                params![tenant, dev_id],
                            )?;
                            devices_verified += 1;
                        }
                    }
                    CrlVerificationResult::UnverifiedOffline => {
                        if already_revoked {
                            devices_revoked += 1;
                        } else {
                            conn.execute(
                                "UPDATE devices SET crl_verification_status = 'UNVERIFIED_OFFLINE'
                                 WHERE tenant_id = ?1 AND id = ?2
                                   AND crl_verification_status != 'REVOKED'
                                   AND pairing_state != 'REVOKED'
                                   AND revoked_at IS NULL;",
                                params![tenant, dev_id],
                            )?;
                            devices_unverified += 1;
                        }
                    }
                    CrlVerificationResult::Revoked => {
                        conn.execute(
                            "UPDATE devices
                             SET crl_verification_status = 'REVOKED',
                                 pairing_state = 'REVOKED',
                                 revoked_at = COALESCE(revoked_at, ?1)
                             WHERE tenant_id = ?2 AND id = ?3;",
                            params![now, tenant, dev_id],
                        )?;
                        conn.execute(
                            "UPDATE sessions SET revoked_at = ?1
                             WHERE tenant_id = ?2 AND device_id = ?3 AND revoked_at IS NULL;",
                            params![now, tenant, dev_id],
                        )?;
                        devices_revoked += 1;
                    }
                }
            }

            let meta = serde_json::json!({
                "devices_checked": devices_checked,
                "devices_verified": devices_verified,
                "devices_revoked": devices_revoked,
                "devices_unverified": devices_unverified,
            })
            .to_string();
            let audit_id = append_typed_audit_event_in_conn(
                conn,
                &tenant,
                "CRL_BUNDLE_IMPORTED",
                Some("L2"),
                &meta,
                &seed_copy,
                &fixed_clock,
            )?;
            Ok(ImportCrlReport {
                tenant_id: tenant,
                devices_checked,
                devices_verified,
                devices_revoked,
                devices_unverified,
                audit_id,
            })
        })();
        match res {
            Ok(r) => {
                conn.execute_batch("COMMIT;")?;
                Ok(r)
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK;");
                Err(e)
            }
        }
    })
}

/// Freezes all 5 action/async tables across `nuka_ephemeral.db` and `nuka_vault.db`
/// in compliance with DDL CHECK constraints and appends `KILL_SWITCH_ACTIVATED`.
pub fn kill_switch_freeze(
    pool: &DualStoragePool,
    seed_512: &[u8; 64],
    tenant_id: &str,
    clock: &dyn Clock,
) -> Result<KillSwitchReport, StorageError> {
    let tenant = tenant_id.to_owned();
    let seed_copy = Zeroizing::new(*seed_512);
    let clock_millis = clock.now_unix_millis();

    let (ephem_actions_expired, ephem_actions_unknown, ephem_async_cancelled) = pool
        .with_ephemeral(|conn| {
            let tx = conn.unchecked_transaction()?;
            let expired = tx.execute(
                "UPDATE ephem_action_message_queue SET status = 'EXPIRED'
                 WHERE tenant_id = ?1 AND status IN ('PENDING_REVIEW', 'WAITING_DATA');",
                params![tenant],
            )?;
            let unknown = tx.execute(
                "UPDATE ephem_action_message_queue SET status = 'UNKNOWN_EXTERNAL_OUTCOME'
                 WHERE tenant_id = ?1 AND status = 'EXECUTING_L3';",
                params![tenant],
            )?;
            let async_c = tx.execute(
                "UPDATE ephem_async_jobs
                 SET status = 'CANCELLED', lease_owner = NULL, locked_until = NULL
                 WHERE tenant_id = ?1 AND status IN ('QUEUED', 'RUNNING');",
                params![tenant],
            )?;
            tx.commit()?;
            Ok((expired, unknown, async_c))
        })?;

    pool.write_high_priority_sync(move |conn| {
        let fixed_clock = nuka_ports::FakeClock::new(clock_millis);
        conn.execute_batch("BEGIN IMMEDIATE;")?;
        let res: Result<KillSwitchReport, StorageError> = (|| {
            let vault_actions_expired = conn.execute(
                "UPDATE action_message_queue SET status = 'EXPIRED'
                 WHERE tenant_id = ?1 AND status IN ('PENDING_REVIEW', 'WAITING_DATA');",
                params![tenant],
            )?;
            let vault_actions_unknown = conn.execute(
                "UPDATE action_message_queue SET status = 'UNKNOWN_EXTERNAL_OUTCOME'
                 WHERE tenant_id = ?1 AND status = 'EXECUTING_L3';",
                params![tenant],
            )?;
            let vault_async_cancelled = conn.execute(
                "UPDATE async_jobs_and_outbox
                 SET status = 'CANCELLED', lease_owner = NULL, locked_until = NULL
                 WHERE tenant_id = ?1 AND status IN ('QUEUED', 'RUNNING');",
                params![tenant],
            )?;
            let vault_conf_cancelled = conn.execute(
                "UPDATE vault_confidential_jobs
                 SET status = 'CANCELLED', lease_owner = NULL, locked_until = NULL
                 WHERE tenant_id = ?1 AND status IN ('QUEUED', 'RUNNING');",
                params![tenant],
            )?;
            let meta = serde_json::json!({
                "vault_actions_expired": vault_actions_expired,
                "vault_actions_unknown": vault_actions_unknown,
                "vault_async_cancelled": vault_async_cancelled,
                "vault_conf_cancelled": vault_conf_cancelled,
                "ephem_actions_expired": ephem_actions_expired,
                "ephem_actions_unknown": ephem_actions_unknown,
                "ephem_async_cancelled": ephem_async_cancelled,
            })
            .to_string();
            let audit_id = append_typed_audit_event_in_conn(
                conn,
                &tenant,
                "KILL_SWITCH_ACTIVATED",
                Some("L3"),
                &meta,
                &seed_copy,
                &fixed_clock,
            )?;
            Ok(KillSwitchReport {
                tenant_id: tenant,
                vault_actions_expired,
                vault_actions_unknown,
                vault_async_cancelled,
                vault_conf_cancelled,
                ephem_actions_expired,
                ephem_actions_unknown,
                ephem_async_cancelled,
                audit_id,
            })
        })();
        match res {
            Ok(r) => {
                conn.execute_batch("COMMIT;")?;
                Ok(r)
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK;");
                Err(e)
            }
        }
    })
}

/// Executes deterministic BIP-39 disaster recovery:
/// probes `1..=max_epoch`, checks SQLite integrity, reconstructs `vault_header.json` (`0600`),
/// recreates clean `nuka_ephemeral.db` + `.key` (`0600`), replays `NUKT` tombstones,
/// verifies the audit chain, and appends `DR_RESTORE_COMPLETED`.
#[allow(clippy::too_many_arguments)]
pub fn restore_dr_vault(
    vault_path: &Path,
    header_path: &Path,
    ephemeral_path: &Path,
    nukt_ledger_path: &Path,
    nukt_manifest_path: &Path,
    seed_512: &[u8; 64],
    tenant_id: &str,
    max_epoch: u16,
    min_nukt_record_count: u64,
    clock: &dyn Clock,
) -> Result<RestoreDrReport, StorageError> {
    #[cfg(feature = "sqlite-vec")]
    crate::ffi::register_sqlite_vec_extension()?;

    let probe = probe_dr_sqlcipher_epoch(vault_path, seed_512, tenant_id, max_epoch)?;
    let now = format_rfc3339_utc(clock)?;
    let retain_until = format_rfc3339_from_millis(
        clock
            .now_unix_millis()
            .saturating_add(SignedDuration::from_secs(THREE_YEARS_SECS).as_millis() as i64),
    )?;

    let conn = Connection::open(vault_path)?;
    apply_after_connect_pragmas(&conn, &probe.dek, ConnectionRole::VaultWriter, false)?;
    verify_sqlite_integrity_check(&conn)?;

    let (auth_epoch_raw, audit_key_epoch_raw, blind_key_version_raw): (i64, i64, i64) = conn
        .query_row(
            "SELECT auth_epoch, audit_key_epoch, blind_key_version FROM tenants WHERE id = ?1;",
            params![tenant_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
    let auth_epoch = parse_u32_epoch(auth_epoch_raw, "auth_epoch")?;
    let audit_key_epoch = parse_u32_epoch(audit_key_epoch_raw, "audit_key_epoch")?;
    let blind_key_version = parse_u32_epoch(blind_key_version_raw, "blind_key_version")?;

    // Validate `NUKT` ledger & manifest and verify audit chain BEFORE mutating
    // `vault_header.json`, `nuka_ephemeral.db`, or replaying tombstones onto the vault.
    let nukt_opt = if nukt_ledger_path.exists() || nukt_manifest_path.exists() {
        let app_aead_kek = Zeroizing::new(derive_app_aead_kek(seed_512, tenant_id)?);
        let audit_seed = Zeroizing::new(derive_server_ed25519_audit_seed(
            seed_512,
            tenant_id,
            audit_key_epoch,
        )?);
        Some(NuktFileStore::create_or_open(
            nukt_ledger_path.to_path_buf(),
            nukt_manifest_path.to_path_buf(),
            tenant_id,
            *app_aead_kek,
            *audit_seed,
            blind_key_version,
            min_nukt_record_count,
        )?)
    } else if min_nukt_record_count > 0 {
        return Err(StorageError::Integrity(format!(
            "NUKT ledger missing with required watermark {min_nukt_record_count}"
        )));
    } else {
        None
    };

    // Verify existing audit chain before any on-disk mutations or completion record.
    let verified = verify_audit_chain(&conn, tenant_id, seed_512)?;

    // Replay verified `NUKT` tombstones before replacing header/ephemeral files.
    let (tombstones_replayed, rows_erased_by_replay) = if let Some(nukt) = nukt_opt {
        let replay = nukt.replay_tombstones_on_vault(&conn, tenant_id, &now, &retain_until)?;
        (replay.tombstones_processed, replay.rows_deleted)
    } else {
        (0, 0)
    };

    // Reconstruct and atomically write `vault_header.json` (`0600`).
    let vault_kek = Zeroizing::new(derive_sqlcipher_vault_kek(seed_512, tenant_id)?);
    let epochs = VaultHeaderEpochs {
        sqlcipher_key_epoch: probe.epoch,
        auth_epoch,
        audit_key_epoch,
        blind_key_version,
    };
    let hdr = seal_vault_header_file(
        &vault_kek,
        &random_bytes::<12>()?,
        tenant_id,
        epochs,
        &probe.dek,
        now.clone(),
    )?;
    write_vault_header_atomic(header_path, &hdr)?;

    // Recreate clean `nuka_ephemeral.db` + `.key` (`0600`).
    let ephem_key_file = ephemeral_key_path(ephemeral_path);
    remove_wal_shm_sidecars(ephemeral_path);
    let _ = std::fs::remove_file(ephemeral_path);
    let _ = std::fs::remove_file(&ephem_key_file);
    let fresh_ephem_key = Zeroizing::new(random_bytes::<32>()?);
    let (ephem_conn, ephemeral_recreated) =
        open_or_recreate_ephemeral(ephemeral_path, &fresh_ephem_key)?;
    drop(ephem_conn);
    write_bytes_atomic_0600(&ephem_key_file, &fresh_ephem_key[..])?;
    let meta = serde_json::json!({
        "discovered_epoch": probe.epoch,
        "auth_epoch": auth_epoch,
        "audit_key_epoch": audit_key_epoch,
        "blind_key_version": blind_key_version,
        "tombstones_replayed": tombstones_replayed,
        "rows_erased_by_replay": rows_erased_by_replay,
        "audit_entries_verified": verified.entries_verified,
    })
    .to_string();
    let audit_id = append_typed_audit_event_in_conn(
        &conn,
        tenant_id,
        "DR_RESTORE_COMPLETED",
        Some("L3"),
        &meta,
        seed_512,
        clock,
    )?;

    Ok(RestoreDrReport {
        tenant_id: tenant_id.to_owned(),
        discovered_epoch: probe.epoch,
        auth_epoch,
        audit_key_epoch,
        blind_key_version,
        tombstones_replayed,
        rows_erased_by_replay,
        audit_entries_verified: verified.entries_verified,
        ephemeral_recreated,
        audit_id,
    })
}

/// Loads `tenants.auth_epoch` and all revoked devices/users/sessions into a `RevocationCache`.
pub fn load_revocation_cache(
    pool: &DualStoragePool,
    tenant_id: &str,
) -> Result<RevocationCache, StorageError> {
    let cache = RevocationCache::new();
    let t_id = TenantId::new(tenant_id)?;
    pool.read_vault_interactive(|conn| {
        let auth_epoch_raw: i64 = conn.query_row(
            "SELECT auth_epoch FROM tenants WHERE id = ?1;",
            params![tenant_id],
            |r| r.get(0),
        )?;
        let auth_epoch = parse_u32_epoch(auth_epoch_raw, "auth_epoch")?;
        cache.set_tenant_auth_epoch(&t_id, auth_epoch);

        {
            let mut stmt = conn.prepare(
                "SELECT id FROM devices
                 WHERE tenant_id = ?1
                   AND (pairing_state = 'REVOKED'
                        OR crl_verification_status = 'REVOKED'
                        OR revoked_at IS NOT NULL);",
            )?;
            let ids = stmt
                .query_map(params![tenant_id], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            for id in ids {
                cache.revoke_device(&DeviceId::new(id)?);
            }
        }
        {
            let mut stmt =
                conn.prepare("SELECT id FROM users WHERE tenant_id = ?1 AND active = 0;")?;
            let ids = stmt
                .query_map(params![tenant_id], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            for id in ids {
                cache.deactivate_user(&UserId::new(id)?);
            }
        }
        {
            let mut stmt = conn.prepare(
                "SELECT id FROM sessions WHERE tenant_id = ?1 AND revoked_at IS NOT NULL;",
            )?;
            let ids = stmt
                .query_map(params![tenant_id], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            for id in ids {
                cache.revoke_session(&SessionId::new(id)?);
            }
        }
        Ok(())
    })?;
    Ok(cache)
}

/// Looks up a device joined with its owning user for `POST /api/v1/audit/dr-ack` authorization.
pub fn lookup_device_for_dr_ack(
    pool: &DualStoragePool,
    tenant_id: &str,
    device_id: &str,
    user_id: &str,
) -> Result<Option<DeviceAuthRecord>, StorageError> {
    pool.read_vault_interactive(|conn| {
        let row = conn
            .query_row(
                "SELECT d.id, d.tenant_id, d.user_id, u.role, u.active,
                        d.pairing_state, d.hardware_attestation_tier,
                        d.crl_verification_status, d.device_pubkey_spki,
                        d.host_spki_confirmed
                 FROM devices d
                 JOIN users u ON u.tenant_id = d.tenant_id AND u.id = d.user_id
                 WHERE d.tenant_id = ?1 AND d.id = ?2 AND d.user_id = ?3
                   AND d.revoked_at IS NULL;",
                params![tenant_id, device_id, user_id],
                |r| {
                    let user_active: i64 = r.get(4)?;
                    let host_spki_confirmed: i64 = r.get(9)?;
                    Ok(DeviceAuthRecord {
                        device_id: r.get(0)?,
                        tenant_id: r.get(1)?,
                        user_id: r.get(2)?,
                        user_role: r.get(3)?,
                        user_active: user_active == 1,
                        pairing_state: r.get(5)?,
                        hardware_attestation_tier: r.get(6)?,
                        crl_verification_status: r.get(7)?,
                        device_pubkey_spki: r.get(8)?,
                        host_spki_confirmed: host_spki_confirmed == 1,
                    })
                },
            )
            .optional()?;
        Ok(row)
    })
}

const L3_CANONICAL_STATUSES: &[&str] = &[
    "PENDING_REVIEW",
    "WAITING_DATA",
    "EXECUTING_L3",
    "UNKNOWN_EXTERNAL_OUTCOME",
    "EXECUTED",
    "RECONCILED_NOT_EXECUTED",
    "REJECTED",
    "EXPIRED",
];

const ASYNC_CANONICAL_STATUSES: &[&str] = &[
    "QUEUED",
    "RUNNING",
    "COMPLETED",
    "FAILED",
    "CANCELLED",
    "DEAD_LETTER",
];

/// Tenant-scoped storage metrics snapshot collected across vault and ephemeral databases
/// for OpenMetrics exposition (zero PII, zero raw payloads).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageMetricsSnapshot {
    pub sqlcipher_queue_depth: u64,
    pub l3_queue_depth: BTreeMap<String, u64>,
    pub async_jobs_depth: BTreeMap<String, u64>,
    pub audit_chain_head_id: i64,
}

fn add_grouped_status_counts(
    conn: &Connection,
    sql: &str,
    tenant_id: &str,
    target: &mut BTreeMap<String, u64>,
) -> Result<(), StorageError> {
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map(params![tenant_id], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
    })?;
    for row in rows {
        let (status, count) = row?;
        let add = u64::try_from(count.max(0)).unwrap_or(0);
        let entry = target.entry(status).or_insert(0);
        *entry = entry.saturating_add(add);
    }
    Ok(())
}

/// Collects queue depths across all 5 L3/async tables (vault + ephemeral) and the latest
/// `security_audit_logs.id` strictly scoped to `tenant_id`.
pub fn collect_storage_metrics(
    pool: &DualStoragePool,
    tenant_id: &str,
) -> Result<StorageMetricsSnapshot, StorageError> {
    let mut l3_queue_depth = BTreeMap::new();
    for status in L3_CANONICAL_STATUSES {
        l3_queue_depth.insert((*status).to_owned(), 0);
    }

    let mut async_jobs_depth = BTreeMap::new();
    for status in ASYNC_CANONICAL_STATUSES {
        async_jobs_depth.insert((*status).to_owned(), 0);
    }

    let audit_chain_head_id = pool.read_vault_interactive(|conn| {
        add_grouped_status_counts(
            conn,
            "SELECT status, COUNT(*) FROM action_message_queue WHERE tenant_id = ?1 GROUP BY status;",
            tenant_id,
            &mut l3_queue_depth,
        )?;
        add_grouped_status_counts(
            conn,
            "SELECT status, COUNT(*) FROM async_jobs_and_outbox WHERE tenant_id = ?1 GROUP BY status;",
            tenant_id,
            &mut async_jobs_depth,
        )?;
        add_grouped_status_counts(
            conn,
            "SELECT status, COUNT(*) FROM vault_confidential_jobs WHERE tenant_id = ?1 GROUP BY status;",
            tenant_id,
            &mut async_jobs_depth,
        )?;
        let head_id: i64 = conn.query_row(
            "SELECT COALESCE(MAX(id), 0) FROM security_audit_logs WHERE tenant_id = ?1;",
            params![tenant_id],
            |r| r.get(0),
        )?;
        Ok(head_id)
    })?;

    pool.with_ephemeral(|conn| {
        add_grouped_status_counts(
            conn,
            "SELECT status, COUNT(*) FROM ephem_action_message_queue WHERE tenant_id = ?1 GROUP BY status;",
            tenant_id,
            &mut l3_queue_depth,
        )?;
        add_grouped_status_counts(
            conn,
            "SELECT status, COUNT(*) FROM ephem_async_jobs WHERE tenant_id = ?1 GROUP BY status;",
            tenant_id,
            &mut async_jobs_depth,
        )?;
        Ok(())
    })?;

    Ok(StorageMetricsSnapshot {
        sqlcipher_queue_depth: pool.pending_writer_queue_depth() as u64,
        l3_queue_depth,
        async_jobs_depth,
        audit_chain_head_id,
    })
}
