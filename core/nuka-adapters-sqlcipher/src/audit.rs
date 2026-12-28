//! Chained audit verification, append-only `DR_RESTORE` epoch seals (+16 window),
//! cursor-paginated seal listing, and Ed25519-signed audit checkpoints.
//! Zero wall-clock calls, zero SQL clock functions, constant-time MAC verification.

use std::collections::BTreeMap;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::SigningKey;
use nuka_infra_common::crypto::kdf::{
    derive_audit_hmac_key, derive_server_ed25519_audit_seed, hmac_sha256,
};
use nuka_infra_common::crypto::signing::{
    sign_domain_jcs_ed25519, validate_dr_ack_epoch_window, verify_domain_jcs_ed25519,
};
use nuka_infra_common::crypto::tags;
use nuka_ports::Clock;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::StorageError;
use crate::pool::DualStoragePool;
use crate::pragmas::{format_rfc3339_from_millis, format_rfc3339_utc};

pub(crate) const ZERO_MAC_64: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";
pub(crate) const AUDIT_RETENTION_MILLIS_12M: i64 = 365 * 86_400_000;
const MAX_SEAL_PAGE_LIMIT: usize = 100;

/// Typed representation of a row in `audit_epoch_seals`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditSealRecord {
    pub tenant_id: String,
    pub epoch_id: i64,
    pub seal_reason: String,
    pub prev_seal_hash: String,
    pub last_purged_audit_id: i64,
    pub last_purged_entry_mac: String,
    pub audit_key_epoch: u32,
    pub sealed_at: String,
    pub server_sig_ed25519: Vec<u8>,
}

/// Ed25519-signed checkpoint anchored to the latest audit seal and log entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditCheckpoint {
    pub max_id: i64,
    pub epoch_id: i64,
    pub audit_key_epoch: u32,
    pub entry_mac: String,
    pub server_sig_ed25519: String,
}

/// Summary returned by `verify_audit_chain`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditVerificationReport {
    pub tenant_id: String,
    pub seals_verified: usize,
    pub entries_verified: usize,
    pub latest_epoch_id: i64,
    pub latest_audit_id: i64,
    pub latest_audit_key_epoch: u32,
    pub latest_entry_mac: String,
}

struct AuditLogRow {
    id: i64,
    epoch_id: i64,
    audit_key_epoch: u32,
    event_type: String,
    technical_metadata_json: String,
    prev_mac: String,
    entry_mac: String,
    timestamp: String,
}

fn append_lp(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = bytes.len() as u32;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

fn is_hex_64(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn compute_seal_hash_hex(
    tenant_id: &str,
    epoch_id: i64,
    seal_reason: &str,
    prev_seal_hash: &str,
    last_purged_audit_id: i64,
    last_purged_entry_mac: &str,
    audit_key_epoch: u32,
    sealed_at: &str,
) -> String {
    let mut input = Vec::new();
    append_lp(&mut input, tenant_id.as_bytes());
    input.extend_from_slice(&epoch_id.to_be_bytes());
    append_lp(&mut input, seal_reason.as_bytes());
    append_lp(&mut input, prev_seal_hash.as_bytes());
    input.extend_from_slice(&last_purged_audit_id.to_be_bytes());
    append_lp(&mut input, last_purged_entry_mac.as_bytes());
    input.extend_from_slice(&audit_key_epoch.to_be_bytes());
    append_lp(&mut input, sealed_at.as_bytes());
    hex::encode(Sha256::digest(&input))
}

#[allow(clippy::too_many_arguments)]
fn seal_signing_doc(
    tenant_id: &str,
    epoch_id: i64,
    seal_reason: &str,
    prev_seal_hash: &str,
    last_purged_audit_id: i64,
    last_purged_entry_mac: &str,
    audit_key_epoch: u32,
    sealed_at: &str,
) -> serde_json::Value {
    serde_json::json!({
        "tenant_id": tenant_id,
        "epoch_id": epoch_id,
        "seal_reason": seal_reason,
        "prev_seal_hash": prev_seal_hash,
        "last_purged_audit_id": last_purged_audit_id,
        "last_purged_entry_mac": last_purged_entry_mac,
        "audit_key_epoch": audit_key_epoch,
        "sealed_at": sealed_at,
    })
}

fn checkpoint_signing_doc(
    max_id: i64,
    epoch_id: i64,
    audit_key_epoch: u32,
    entry_mac: &str,
) -> serde_json::Value {
    serde_json::json!({
        "max_id": max_id,
        "epoch_id": epoch_id,
        "audit_key_epoch": audit_key_epoch,
        "entry_mac": entry_mac,
    })
}

pub(crate) fn parse_audit_key_epoch(raw: i64) -> Result<u32, StorageError> {
    if raw < 1 {
        return Err(StorageError::Integrity(format!(
            "invalid audit_key_epoch {raw}: must be >= 1"
        )));
    }
    u32::try_from(raw)
        .map_err(|_| StorageError::Integrity(format!("audit_key_epoch overflow: {raw}")))
}

/// Computes the canonical `prev_mac` for the next audit entry in `tenant_id`.
/// Anchors to the latest surviving log entry, else latest `RETENTION_PURGE` seal, else `ZERO_MAC_64`.
pub(crate) fn compute_next_prev_mac(
    conn: &Connection,
    tenant_id: &str,
) -> Result<String, StorageError> {
    if let Some(mac) = conn
        .query_row(
            "SELECT entry_mac FROM security_audit_logs
             WHERE tenant_id = ?1 ORDER BY id DESC LIMIT 1;",
            params![tenant_id],
            |r| r.get::<_, String>(0),
        )
        .optional()?
    {
        return Ok(mac);
    }
    if let Some(purged_mac) = conn
        .query_row(
            "SELECT last_purged_entry_mac FROM audit_epoch_seals
             WHERE tenant_id = ?1 AND seal_reason = 'RETENTION_PURGE'
             ORDER BY epoch_id DESC LIMIT 1;",
            params![tenant_id],
            |r| r.get::<_, String>(0),
        )
        .optional()?
    {
        return Ok(purged_mac);
    }
    Ok(ZERO_MAC_64.to_owned())
}

/// Canonical length-prefixed HMAC-SHA256 input shared by `SqlCipherAuditRepo` and `audit.rs`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn compute_audit_entry_mac(
    audit_hmac_key: &[u8; 32],
    tenant_id: &str,
    epoch_id: i64,
    audit_key_epoch: u32,
    event_type: &str,
    prev_mac: &str,
    timestamp: &str,
    metadata_json: &str,
) -> Result<String, StorageError> {
    let mut mac_input = Vec::new();
    append_lp(&mut mac_input, tenant_id.as_bytes());
    mac_input.extend_from_slice(&(epoch_id.max(0) as u64).to_be_bytes());
    mac_input.extend_from_slice(&audit_key_epoch.to_be_bytes());
    append_lp(&mut mac_input, event_type.as_bytes());
    append_lp(&mut mac_input, prev_mac.as_bytes());
    append_lp(&mut mac_input, timestamp.as_bytes());
    append_lp(&mut mac_input, metadata_json.as_bytes());
    Ok(hex::encode(hmac_sha256(audit_hmac_key, &mac_input)?))
}

/// Appends a typed audit entry on an already-borrowed writer connection (caller owns transaction).
#[allow(clippy::too_many_arguments)]
pub(crate) fn append_typed_audit_event_in_conn(
    conn: &Connection,
    tenant_id: &str,
    event_type: &str,
    risk_level: Option<&str>,
    technical_metadata_json: &str,
    seed_512: &[u8; 64],
    clock: &dyn Clock,
) -> Result<i64, StorageError> {
    // Validate JSON upfront before persisting.
    let _: serde_json::Value = serde_json::from_str(technical_metadata_json)?;
    let now_millis = clock.now_unix_millis();
    let now = format_rfc3339_utc(clock)?;
    let retain_until =
        format_rfc3339_from_millis(now_millis.saturating_add(AUDIT_RETENTION_MILLIS_12M))?;

    let (epoch_id, audit_key_epoch_raw): (i64, i64) = conn.query_row(
        "SELECT epoch_id, audit_key_epoch FROM audit_epoch_seals
         WHERE tenant_id = ?1 ORDER BY epoch_id DESC LIMIT 1;",
        params![tenant_id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let audit_key_epoch = parse_audit_key_epoch(audit_key_epoch_raw)?;
    let hmac_key = Zeroizing::new(derive_audit_hmac_key(seed_512, tenant_id, audit_key_epoch)?);
    let prev_mac = compute_next_prev_mac(conn, tenant_id)?;
    let entry_mac = compute_audit_entry_mac(
        &hmac_key,
        tenant_id,
        epoch_id,
        audit_key_epoch,
        event_type,
        &prev_mac,
        &now,
        technical_metadata_json,
    )?;

    conn.execute(
        "INSERT INTO security_audit_logs(
            tenant_id, epoch_id, audit_key_epoch, event_type, risk_level,
            technical_metadata_json, prev_mac, entry_mac, timestamp, retain_until
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10);",
        params![
            tenant_id,
            epoch_id,
            i64::from(audit_key_epoch),
            event_type,
            risk_level,
            technical_metadata_json,
            prev_mac,
            entry_mac,
            now,
            retain_until,
        ],
    )?;
    Ok(conn.last_insert_rowid())
}

/// Strictly serialized typed audit append using `pool.write_high_priority_sync` + `BEGIN IMMEDIATE`.
#[allow(clippy::too_many_arguments)]
pub fn append_typed_audit_event(
    pool: &DualStoragePool,
    tenant_id: &str,
    event_type: &str,
    risk_level: Option<&str>,
    technical_metadata_json: &str,
    seed_512: &[u8; 64],
    clock: &dyn Clock,
) -> Result<i64, StorageError> {
    let tenant = tenant_id.to_owned();
    let event = event_type.to_owned();
    let risk = risk_level.map(ToOwned::to_owned);
    let meta = technical_metadata_json.to_owned();
    let seed_copy = Zeroizing::new(*seed_512);
    let now_millis = clock.now_unix_millis();
    let now = format_rfc3339_utc(clock)?;
    let retain_until =
        format_rfc3339_from_millis(now_millis.saturating_add(AUDIT_RETENTION_MILLIS_12M))?;
    // Validate JSON upfront.
    let _: serde_json::Value = serde_json::from_str(&meta)?;

    pool.write_high_priority_sync(move |conn| {
        conn.execute_batch("BEGIN IMMEDIATE;")?;
        let res: Result<i64, StorageError> = (|| {
            let (epoch_id, audit_key_epoch_raw): (i64, i64) = conn.query_row(
                "SELECT epoch_id, audit_key_epoch FROM audit_epoch_seals
                 WHERE tenant_id = ?1 ORDER BY epoch_id DESC LIMIT 1;",
                params![tenant],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            let audit_key_epoch = parse_audit_key_epoch(audit_key_epoch_raw)?;
            let hmac_key =
                Zeroizing::new(derive_audit_hmac_key(&seed_copy, &tenant, audit_key_epoch)?);
            let prev_mac = compute_next_prev_mac(conn, &tenant)?;
            let entry_mac = compute_audit_entry_mac(
                &hmac_key,
                &tenant,
                epoch_id,
                audit_key_epoch,
                &event,
                &prev_mac,
                &now,
                &meta,
            )?;

            conn.execute(
                "INSERT INTO security_audit_logs(
                    tenant_id, epoch_id, audit_key_epoch, event_type, risk_level,
                    technical_metadata_json, prev_mac, entry_mac, timestamp, retain_until
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10);",
                params![
                    tenant,
                    epoch_id,
                    i64::from(audit_key_epoch),
                    event,
                    risk.as_deref(),
                    meta,
                    prev_mac,
                    entry_mac,
                    now,
                    retain_until,
                ],
            )?;
            Ok(conn.last_insert_rowid())
        })();
        match res {
            Ok(id) => {
                conn.execute_batch("COMMIT;")?;
                Ok(id)
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK;");
                Err(e)
            }
        }
    })
}

fn load_all_seals(
    conn: &Connection,
    tenant_id: &str,
) -> Result<Vec<AuditSealRecord>, StorageError> {
    let mut stmt = conn.prepare(
        "SELECT tenant_id, epoch_id, seal_reason, prev_seal_hash,
                last_purged_audit_id, last_purged_entry_mac, audit_key_epoch,
                sealed_at, server_sig_ed25519
         FROM audit_epoch_seals
         WHERE tenant_id = ?1
         ORDER BY epoch_id ASC;",
    )?;
    let rows = stmt
        .query_map(params![tenant_id], |r| {
            let raw_a_ep: i64 = r.get(6)?;
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, String>(5)?,
                raw_a_ep,
                r.get::<_, String>(7)?,
                r.get::<_, Vec<u8>>(8)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    let mut seals = Vec::with_capacity(rows.len());
    for (
        tenant_id,
        epoch_id,
        seal_reason,
        prev_seal_hash,
        last_purged_audit_id,
        last_purged_entry_mac,
        raw_a_ep,
        sealed_at,
        server_sig_ed25519,
    ) in rows
    {
        seals.push(AuditSealRecord {
            tenant_id,
            epoch_id,
            seal_reason,
            prev_seal_hash,
            last_purged_audit_id,
            last_purged_entry_mac,
            audit_key_epoch: parse_audit_key_epoch(raw_a_ep)?,
            sealed_at,
            server_sig_ed25519,
        });
    }
    Ok(seals)
}

/// Verifies every `audit_epoch_seals` row (hash chain, sentinels, monotonic epochs, Ed25519 sig)
/// and every surviving `security_audit_logs` row (constant-time `prev_mac` and HMAC-SHA256).
/// Fails closed on empty seals, broken links, tampered signatures, or tampered MACs.
pub fn verify_audit_chain(
    conn: &Connection,
    tenant_id: &str,
    seed_512: &[u8; 64],
) -> Result<AuditVerificationReport, StorageError> {
    let seals = load_all_seals(conn, tenant_id)?;
    if seals.is_empty() {
        return Err(StorageError::Integrity(format!(
            "no audit_epoch_seals found for tenant `{tenant_id}`"
        )));
    }

    let last_key_rotation_epoch_id: Option<i64> = seals
        .iter()
        .filter(|s| s.seal_reason == "KEY_ROTATION")
        .map(|s| s.epoch_id)
        .max();

    let mut seal_key_epochs: BTreeMap<i64, u32> = BTreeMap::new();
    let mut purge_anchors: Vec<(i64, String)> = Vec::new();
    let mut pubkey_cache: BTreeMap<u32, [u8; 32]> = BTreeMap::new();
    let mut prev_seal: Option<&AuditSealRecord> = None;

    for seal in &seals {
        if let Some(prev) = prev_seal {
            let expected_hash = compute_seal_hash_hex(
                tenant_id,
                prev.epoch_id,
                &prev.seal_reason,
                &prev.prev_seal_hash,
                prev.last_purged_audit_id,
                &prev.last_purged_entry_mac,
                prev.audit_key_epoch,
                &prev.sealed_at,
            );
            if !bool::from(
                seal.prev_seal_hash
                    .as_bytes()
                    .ct_eq(expected_hash.as_bytes()),
            ) {
                return Err(StorageError::Integrity(format!(
                    "prev_seal_hash chain mismatch at epoch_id {}",
                    seal.epoch_id
                )));
            }
            if seal.audit_key_epoch < prev.audit_key_epoch {
                return Err(StorageError::Integrity(format!(
                    "audit_key_epoch regressed from {} to {} at epoch_id {}",
                    prev.audit_key_epoch, seal.audit_key_epoch, seal.epoch_id
                )));
            }
            if seal.seal_reason == "DR_RESTORE" {
                if seal.epoch_id <= prev.epoch_id {
                    return Err(StorageError::Integrity(format!(
                        "DR_RESTORE epoch_id {} must exceed previous {}",
                        seal.epoch_id, prev.epoch_id
                    )));
                }
            } else if seal.epoch_id != prev.epoch_id.saturating_add(1) {
                return Err(StorageError::Integrity(format!(
                    "non-DR_RESTORE epoch_id {} must equal previous {} + 1",
                    seal.epoch_id, prev.epoch_id
                )));
            }
        } else if seal.epoch_id != 1 || seal.prev_seal_hash != "GENESIS" {
            return Err(StorageError::Integrity(format!(
                "first audit seal must have epoch_id=1 and prev_seal_hash='GENESIS' (got {}, '{}')",
                seal.epoch_id, seal.prev_seal_hash
            )));
        }

        if seal.seal_reason == "RETENTION_PURGE" {
            if seal.last_purged_audit_id <= 0 || !is_hex_64(&seal.last_purged_entry_mac) {
                return Err(StorageError::Integrity(format!(
                    "RETENTION_PURGE seal at epoch_id {} has invalid purge anchor",
                    seal.epoch_id
                )));
            }
            purge_anchors.push((
                seal.last_purged_audit_id,
                seal.last_purged_entry_mac.clone(),
            ));
        } else if seal.last_purged_audit_id != 0 || seal.last_purged_entry_mac != ZERO_MAC_64 {
            return Err(StorageError::Integrity(format!(
                "non-RETENTION_PURGE seal at epoch_id {} violates sentinel 0/ZERO_MAC_64",
                seal.epoch_id
            )));
        }

        let sig_64: [u8; 64] = seal.server_sig_ed25519.as_slice().try_into().map_err(|_| {
            StorageError::Integrity(format!(
                "invalid Ed25519 signature length on seal epoch_id {}",
                seal.epoch_id
            ))
        })?;
        // Pre-KEY_ROTATION seals were signed under the discarded compromised seed;
        // their hash chain, sentinels, monotonic epoch, and 64-byte sig presence are enforced above.
        // Seals at or after the latest KEY_ROTATION (or all seals if none) require strict Ed25519 verification.
        let requires_sig_verify = last_key_rotation_epoch_id
            .map(|kr_ep| seal.epoch_id >= kr_ep)
            .unwrap_or(true);
        if requires_sig_verify {
            let pubkey = if let Some(pk) = pubkey_cache.get(&seal.audit_key_epoch) {
                *pk
            } else {
                let audit_seed = Zeroizing::new(derive_server_ed25519_audit_seed(
                    seed_512,
                    tenant_id,
                    seal.audit_key_epoch,
                )?);
                let pk = SigningKey::from_bytes(&audit_seed)
                    .verifying_key()
                    .to_bytes();
                pubkey_cache.insert(seal.audit_key_epoch, pk);
                pk
            };
            let doc = seal_signing_doc(
                &seal.tenant_id,
                seal.epoch_id,
                &seal.seal_reason,
                &seal.prev_seal_hash,
                seal.last_purged_audit_id,
                &seal.last_purged_entry_mac,
                seal.audit_key_epoch,
                &seal.sealed_at,
            );
            verify_domain_jcs_ed25519(&pubkey, tags::AUDIT_SEAL, &doc, &sig_64)?;
        }

        seal_key_epochs.insert(seal.epoch_id, seal.audit_key_epoch);
        prev_seal = Some(seal);
    }

    let last_seal = prev_seal.ok_or_else(|| StorageError::Integrity("missing last seal".into()))?;

    let mut stmt = conn.prepare(
        "SELECT id, epoch_id, audit_key_epoch, event_type,
                technical_metadata_json, prev_mac, entry_mac, timestamp
         FROM security_audit_logs
         WHERE tenant_id = ?1
         ORDER BY id ASC;",
    )?;
    let raw_entries = stmt
        .query_map(params![tenant_id], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, String>(7)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    let mut entries = Vec::with_capacity(raw_entries.len());
    for (
        id,
        epoch_id,
        raw_a_ep,
        event_type,
        technical_metadata_json,
        prev_mac,
        entry_mac,
        timestamp,
    ) in raw_entries
    {
        entries.push(AuditLogRow {
            id,
            epoch_id,
            audit_key_epoch: parse_audit_key_epoch(raw_a_ep)?,
            event_type,
            technical_metadata_json,
            prev_mac,
            entry_mac,
            timestamp,
        });
    }

    let mut hmac_key_cache: BTreeMap<u32, Zeroizing<[u8; 32]>> = BTreeMap::new();
    let mut prev_entry_mac = ZERO_MAC_64.to_owned();
    let mut latest_audit_id = 0i64;
    let mut latest_audit_key_epoch = last_seal.audit_key_epoch;
    let mut latest_entry_mac = ZERO_MAC_64.to_owned();

    if entries.is_empty() {
        if let Some((pid, pmac)) = purge_anchors.iter().max_by_key(|(pid, _)| *pid) {
            latest_audit_id = *pid;
            latest_entry_mac = pmac.clone();
        }
    } else {
        for (idx, entry) in entries.iter().enumerate() {
            match seal_key_epochs.get(&entry.epoch_id) {
                Some(&expected_key_epoch) if expected_key_epoch == entry.audit_key_epoch => {}
                Some(&expected_key_epoch) => {
                    return Err(StorageError::Integrity(format!(
                        "audit entry id {} audit_key_epoch {} does not match seal epoch_id {} audit_key_epoch {}",
                        entry.id, entry.audit_key_epoch, entry.epoch_id, expected_key_epoch
                    )));
                }
                None => {
                    return Err(StorageError::Integrity(format!(
                        "audit entry id {} references unknown epoch_id {}",
                        entry.id, entry.epoch_id
                    )));
                }
            }

            let expected_prev_mac = if idx == 0 {
                if let Some((_, purged_mac)) = purge_anchors
                    .iter()
                    .filter(|(pid, _)| *pid < entry.id)
                    .max_by_key(|(pid, _)| *pid)
                {
                    purged_mac.as_str()
                } else {
                    ZERO_MAC_64
                }
            } else {
                prev_entry_mac.as_str()
            };

            if !bool::from(
                entry
                    .prev_mac
                    .as_bytes()
                    .ct_eq(expected_prev_mac.as_bytes()),
            ) {
                return Err(StorageError::Integrity(format!(
                    "audit prev_mac chain mismatch at entry id {}",
                    entry.id
                )));
            }

            // Entries at or after the latest KEY_ROTATION (or all entries if none) require strict HMAC verification.
            let requires_mac_verify = last_key_rotation_epoch_id
                .map(|kr_ep| entry.epoch_id >= kr_ep)
                .unwrap_or(true);
            if requires_mac_verify {
                let hmac_key = if let Some(k) = hmac_key_cache.get(&entry.audit_key_epoch) {
                    k
                } else {
                    let derived = Zeroizing::new(derive_audit_hmac_key(
                        seed_512,
                        tenant_id,
                        entry.audit_key_epoch,
                    )?);
                    hmac_key_cache.insert(entry.audit_key_epoch, derived);
                    hmac_key_cache.get(&entry.audit_key_epoch).ok_or_else(|| {
                        StorageError::Integrity("audit hmac key cache lookup failed".to_owned())
                    })?
                };

                let recomputed = compute_audit_entry_mac(
                    hmac_key,
                    tenant_id,
                    entry.epoch_id,
                    entry.audit_key_epoch,
                    &entry.event_type,
                    &entry.prev_mac,
                    &entry.timestamp,
                    &entry.technical_metadata_json,
                )?;
                if !bool::from(entry.entry_mac.as_bytes().ct_eq(recomputed.as_bytes())) {
                    return Err(StorageError::Integrity(format!(
                        "audit entry_mac verification failed at entry id {}",
                        entry.id
                    )));
                }
            } else if !is_hex_64(&entry.entry_mac) {
                return Err(StorageError::Integrity(format!(
                    "pre-rotation audit entry id {} has malformed entry_mac",
                    entry.id
                )));
            }

            prev_entry_mac = entry.entry_mac.clone();
            latest_audit_id = entry.id;
            latest_audit_key_epoch = entry.audit_key_epoch;
            latest_entry_mac = entry.entry_mac.clone();
        }
    }

    Ok(AuditVerificationReport {
        tenant_id: tenant_id.to_owned(),
        seals_verified: seals.len(),
        entries_verified: entries.len(),
        latest_epoch_id: last_seal.epoch_id,
        latest_audit_id,
        latest_audit_key_epoch,
        latest_entry_mac,
    })
}

/// Cursor-paginated read-only listing of `audit_epoch_seals` (`limit` clamped to `1..=100`).
pub fn list_audit_epoch_seals(
    conn: &Connection,
    tenant_id: &str,
    after_epoch_id: Option<i64>,
    limit: usize,
) -> Result<Vec<AuditSealRecord>, StorageError> {
    let clamped = limit.clamp(1, MAX_SEAL_PAGE_LIMIT) as i64;
    let cursor = after_epoch_id.unwrap_or(0).max(0);
    let mut stmt = conn.prepare(
        "SELECT tenant_id, epoch_id, seal_reason, prev_seal_hash,
                last_purged_audit_id, last_purged_entry_mac, audit_key_epoch,
                sealed_at, server_sig_ed25519
         FROM audit_epoch_seals
         WHERE tenant_id = ?1 AND epoch_id > ?2
         ORDER BY epoch_id ASC
         LIMIT ?3;",
    )?;
    let rows = stmt
        .query_map(params![tenant_id, cursor, clamped], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, i64>(6)?,
                r.get::<_, String>(7)?,
                r.get::<_, Vec<u8>>(8)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    let mut out = Vec::with_capacity(rows.len());
    for (
        tenant_id,
        epoch_id,
        seal_reason,
        prev_seal_hash,
        last_purged_audit_id,
        last_purged_entry_mac,
        raw_a_ep,
        sealed_at,
        server_sig_ed25519,
    ) in rows
    {
        out.push(AuditSealRecord {
            tenant_id,
            epoch_id,
            seal_reason,
            prev_seal_hash,
            last_purged_audit_id,
            last_purged_entry_mac,
            audit_key_epoch: parse_audit_key_epoch(raw_a_ep)?,
            sealed_at,
            server_sig_ed25519,
        });
    }
    Ok(out)
}

/// Inserts a signed `DR_RESTORE` epoch seal enforcing the `<= restored_epoch_id + 16` window
/// and strictly monotonic `new_epoch_id = max(restored_epoch_id, client_prev_known_epoch) + 1`.
pub fn insert_dr_restore_seal(
    conn: &Connection,
    tenant_id: &str,
    restored_epoch_id: i64,
    client_prev_known_epoch: i64,
    audit_key_epoch: u32,
    sealed_at: &str,
    audit_ed25519_seed: &[u8; 32],
) -> Result<AuditSealRecord, StorageError> {
    if restored_epoch_id < 1 {
        return Err(StorageError::InvalidArgument(format!(
            "restored_epoch_id must be >= 1, got {restored_epoch_id}"
        )));
    }
    if client_prev_known_epoch < 0 {
        return Err(StorageError::InvalidArgument(format!(
            "client_prev_known_epoch must be >= 0, got {client_prev_known_epoch}"
        )));
    }
    if audit_key_epoch < 1 {
        return Err(StorageError::InvalidArgument(format!(
            "audit_key_epoch must be >= 1, got {audit_key_epoch}"
        )));
    }
    validate_dr_ack_epoch_window(restored_epoch_id as u64, client_prev_known_epoch as u64)?;

    conn.execute_batch("BEGIN IMMEDIATE;")?;
    let res: Result<AuditSealRecord, StorageError> = (|| {
        let prev_row: Option<(i64, String, String, i64, String, i64, String)> = conn
            .query_row(
                "SELECT epoch_id, seal_reason, prev_seal_hash, last_purged_audit_id,
                        last_purged_entry_mac, audit_key_epoch, sealed_at
                 FROM audit_epoch_seals
                 WHERE tenant_id = ?1
                 ORDER BY epoch_id DESC LIMIT 1;",
                params![tenant_id],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                    ))
                },
            )
            .optional()?;
        let (ep, reason, prev_hash, lp_id, lp_mac, raw_a_ep, ts) = prev_row.ok_or_else(|| {
            StorageError::Integrity(format!(
                "no existing audit_epoch_seals for tenant `{tenant_id}`"
            ))
        })?;
        if ep != restored_epoch_id {
            return Err(StorageError::Integrity(format!(
                "latest epoch_id {ep} does not match expected restored_epoch_id {restored_epoch_id}"
            )));
        }
        let prev_a_ep = parse_audit_key_epoch(raw_a_ep)?;
        let prev_seal_hash = compute_seal_hash_hex(
            tenant_id, ep, &reason, &prev_hash, lp_id, &lp_mac, prev_a_ep, &ts,
        );
        let new_epoch_id = restored_epoch_id
            .max(client_prev_known_epoch)
            .checked_add(1)
            .ok_or_else(|| StorageError::Integrity("DR_RESTORE epoch_id overflow".to_owned()))?;
        let doc = seal_signing_doc(
            tenant_id,
            new_epoch_id,
            "DR_RESTORE",
            &prev_seal_hash,
            0,
            ZERO_MAC_64,
            audit_key_epoch,
            sealed_at,
        );
        let sig = sign_domain_jcs_ed25519(audit_ed25519_seed, tags::AUDIT_SEAL, &doc)?;
        conn.execute(
            "INSERT INTO audit_epoch_seals(
                tenant_id, epoch_id, seal_reason, prev_seal_hash,
                last_purged_audit_id, last_purged_entry_mac, audit_key_epoch,
                sealed_at, server_sig_ed25519
            ) VALUES (?1, ?2, 'DR_RESTORE', ?3, 0, ?4, ?5, ?6, ?7);",
            params![
                tenant_id,
                new_epoch_id,
                prev_seal_hash,
                ZERO_MAC_64,
                i64::from(audit_key_epoch),
                sealed_at,
                &sig[..],
            ],
        )?;
        Ok(AuditSealRecord {
            tenant_id: tenant_id.to_owned(),
            epoch_id: new_epoch_id,
            seal_reason: "DR_RESTORE".to_owned(),
            prev_seal_hash,
            last_purged_audit_id: 0,
            last_purged_entry_mac: ZERO_MAC_64.to_owned(),
            audit_key_epoch,
            sealed_at: sealed_at.to_owned(),
            server_sig_ed25519: sig.to_vec(),
        })
    })();
    match res {
        Ok(seal) => {
            conn.execute_batch("COMMIT;")?;
            Ok(seal)
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    }
}

/// Signs the latest audit checkpoint anchored to the latest seal's `(epoch_id, audit_key_epoch)`
/// and latest log entry's `(max_id, entry_mac)` (or latest `RETENTION_PURGE` / zero anchor).
pub fn sign_latest_audit_checkpoint(
    conn: &Connection,
    tenant_id: &str,
    seed_512: &[u8; 64],
) -> Result<AuditCheckpoint, StorageError> {
    let (latest_epoch_id, latest_a_ep_raw): (i64, i64) = conn
        .query_row(
            "SELECT epoch_id, audit_key_epoch FROM audit_epoch_seals
             WHERE tenant_id = ?1 ORDER BY epoch_id DESC LIMIT 1;",
            params![tenant_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?
        .ok_or_else(|| {
            StorageError::Integrity(format!(
                "no audit_epoch_seals found for tenant `{tenant_id}`"
            ))
        })?;
    let audit_key_epoch = parse_audit_key_epoch(latest_a_ep_raw)?;

    let (max_id, entry_mac): (i64, String) = if let Some(row) = conn
        .query_row(
            "SELECT id, entry_mac FROM security_audit_logs
             WHERE tenant_id = ?1 ORDER BY id DESC LIMIT 1;",
            params![tenant_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?
    {
        row
    } else if let Some(purged) = conn
        .query_row(
            "SELECT last_purged_audit_id, last_purged_entry_mac FROM audit_epoch_seals
             WHERE tenant_id = ?1 AND seal_reason = 'RETENTION_PURGE'
             ORDER BY epoch_id DESC LIMIT 1;",
            params![tenant_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?
    {
        purged
    } else {
        (0, ZERO_MAC_64.to_owned())
    };

    let audit_seed = Zeroizing::new(derive_server_ed25519_audit_seed(
        seed_512,
        tenant_id,
        audit_key_epoch,
    )?);
    let doc = checkpoint_signing_doc(max_id, latest_epoch_id, audit_key_epoch, &entry_mac);
    let sig = sign_domain_jcs_ed25519(&audit_seed, tags::AUDIT_CKPT, &doc)?;

    Ok(AuditCheckpoint {
        max_id,
        epoch_id: latest_epoch_id,
        audit_key_epoch,
        entry_mac,
        server_sig_ed25519: STANDARD.encode(sig),
    })
}

/// Verifies an `AuditCheckpoint` signature strictly under `tags::AUDIT_CKPT`.
pub fn verify_audit_checkpoint(
    checkpoint: &AuditCheckpoint,
    audit_pubkey_32: &[u8; 32],
) -> Result<(), StorageError> {
    let sig_bytes = STANDARD
        .decode(&checkpoint.server_sig_ed25519)
        .map_err(|e| {
            StorageError::Integrity(format!("invalid checkpoint signature base64: {e}"))
        })?;
    let sig_64: [u8; 64] = sig_bytes.as_slice().try_into().map_err(|_| {
        StorageError::Integrity("invalid checkpoint Ed25519 signature length".to_owned())
    })?;
    let doc = checkpoint_signing_doc(
        checkpoint.max_id,
        checkpoint.epoch_id,
        checkpoint.audit_key_epoch,
        &checkpoint.entry_mac,
    );
    verify_domain_jcs_ed25519(audit_pubkey_32, tags::AUDIT_CKPT, &doc, &sig_64)?;
    Ok(())
}
