//! Persistent `tombstones_ledger.enc` (`NUKT`) file store with signed anti-truncation
//! manifest, `0600` atomic writes, key rotation re-encryption, and Art. 17 vault replay.

use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use ed25519_dalek::SigningKey;
use nuka_domain::DomainError;
use nuka_infra_common::crypto::nukt::{NuktLedger, NuktManifest};
use nuka_ports::TombstoneLedger;
use ring::rand::{SecureRandom, SystemRandom};
use rusqlite::{Connection, params};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::error::StorageError;
use crate::vault_header::{fsync_parent_dir, sibling_temp_path, write_bytes_atomic_0600};
#[cfg(feature = "sqlite-vec")]
use crate::vector_fts::purge_vault_vec0_atomic;

/// Result of replaying Art. 17 tombstones against `nuka_vault.db`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayReport {
    pub tombstones_processed: usize,
    pub rows_deleted: usize,
}

struct NuktInner {
    app_aead_kek: Zeroizing<[u8; 32]>,
    audit_ed25519_seed: Zeroizing<[u8; 32]>,
    blind_key_version: u32,
    min_record_count: u64,
    ledger: NuktLedger,
    manifest: NuktManifest,
}

/// File-backed append-only encrypted `NUKT` tombstone ledger.
pub struct NuktFileStore {
    ledger_path: PathBuf,
    manifest_path: PathBuf,
    tenant_id: String,
    rng: SystemRandom,
    inner: Mutex<NuktInner>,
}

fn random_nonce(rng: &SystemRandom) -> Result<[u8; 12], StorageError> {
    let mut nonce = [0u8; 12];
    rng.fill(&mut nonce)
        .map_err(|_| StorageError::Integrity("CSPRNG failed generating NUKT nonce".to_owned()))?;
    Ok(nonce)
}

fn write_manifest_atomic(path: &Path, manifest: &NuktManifest) -> Result<(), StorageError> {
    let json = serde_json::to_vec_pretty(manifest)?;
    write_bytes_atomic_0600(path, &json)
}

fn write_temp_0600_fsync(tmp_path: &Path, bytes: &[u8]) -> Result<(), StorageError> {
    if let Some(parent) = tmp_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let _ = std::fs::remove_file(tmp_path);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(tmp_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

/// Persists both ledger and manifest via staged `0600` temp files + `fsync` before renaming
/// either live file into place, followed by parent directory `fsync`.
fn persist_ledger_and_manifest_atomic(
    ledger_path: &Path,
    ledger: &NuktLedger,
    manifest_path: &Path,
    manifest: &NuktManifest,
) -> Result<(), StorageError> {
    if ledger_path.is_dir() {
        return Err(StorageError::Io(std::io::Error::new(
            std::io::ErrorKind::IsADirectory,
            "NUKT ledger path is a directory",
        )));
    }
    if manifest_path.is_dir() {
        return Err(StorageError::Io(std::io::Error::new(
            std::io::ErrorKind::IsADirectory,
            "NUKT manifest path is a directory",
        )));
    }
    let ledger_tmp = sibling_temp_path(ledger_path, ".tmp");
    let manifest_tmp = sibling_temp_path(manifest_path, ".tmp");
    let manifest_json = serde_json::to_vec_pretty(manifest)?;

    if let Err(err) = write_temp_0600_fsync(&ledger_tmp, &ledger.to_bytes()) {
        let _ = std::fs::remove_file(&ledger_tmp);
        return Err(err);
    }
    if let Err(err) = write_temp_0600_fsync(&manifest_tmp, &manifest_json) {
        let _ = std::fs::remove_file(&ledger_tmp);
        let _ = std::fs::remove_file(&manifest_tmp);
        return Err(err);
    }
    if let Err(err) = std::fs::rename(&ledger_tmp, ledger_path) {
        let _ = std::fs::remove_file(&ledger_tmp);
        let _ = std::fs::remove_file(&manifest_tmp);
        return Err(err.into());
    }
    if let Err(err) = std::fs::rename(&manifest_tmp, manifest_path) {
        let _ = std::fs::remove_file(&manifest_tmp);
        return Err(err.into());
    }
    fsync_parent_dir(ledger_path)?;
    if ledger_path.parent() != manifest_path.parent() {
        fsync_parent_dir(manifest_path)?;
    }
    Ok(())
}

fn audit_pubkey_from_seed(seed: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

fn parse_subject_hmac_strict(record: &[u8]) -> Result<String, StorageError> {
    let val: Value = serde_json::from_slice(record).map_err(|e| {
        StorageError::Integrity(format!("malformed NUKT tombstone JSON record: {e}"))
    })?;
    let sub = val
        .get("subject_hmac")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            StorageError::Integrity(
                "NUKT tombstone record missing non-empty subject_hmac".to_owned(),
            )
        })?;
    Ok(sub.to_owned())
}

impl NuktFileStore {
    /// Creates a new empty `NUKT` ledger + signed manifest, or opens and verifies an existing pair
    /// against `min_record_count` (fail-closed anti-truncation watermark), preserving the exact
    /// on-disk bytes, `record_count`, and `head_hash` for future appends.
    pub fn create_or_open(
        ledger_path: PathBuf,
        manifest_path: PathBuf,
        tenant_id: impl Into<String>,
        app_aead_kek: [u8; 32],
        audit_ed25519_seed: [u8; 32],
        blind_key_version: u32,
        min_record_count: u64,
    ) -> Result<Self, StorageError> {
        let tenant_id = tenant_id.into();
        let rng = SystemRandom::new();
        let kek_z = Zeroizing::new(app_aead_kek);
        let seed_z = Zeroizing::new(audit_ed25519_seed);

        let (ledger, manifest) = if ledger_path.exists() || manifest_path.exists() {
            if !ledger_path.exists() || !manifest_path.exists() {
                return Err(StorageError::Integrity(
                    "NUKT ledger/manifest pair incomplete".to_owned(),
                ));
            }
            let ledger_bytes = std::fs::read(&ledger_path)?;
            let manifest_bytes = std::fs::read(&manifest_path)?;
            let manifest: NuktManifest = serde_json::from_slice(&manifest_bytes)?;
            let pubkey = audit_pubkey_from_seed(&seed_z);
            NuktLedger::verify_manifest_and_ledger(
                &ledger_bytes,
                &kek_z,
                &manifest,
                &pubkey,
                min_record_count,
            )?;
            let (exact_ledger, _) =
                NuktLedger::from_verified_bytes(ledger_bytes, &kek_z, &tenant_id)?;
            (exact_ledger, manifest)
        } else {
            if min_record_count > 0 {
                return Err(StorageError::Integrity(format!(
                    "NUKT ledger missing with required watermark {min_record_count}"
                )));
            }
            let ledger = NuktLedger::new(tenant_id.clone());
            let manifest = ledger.sign_manifest(&seed_z)?;
            write_bytes_atomic_0600(&ledger_path, &ledger.to_bytes())?;
            write_manifest_atomic(&manifest_path, &manifest)?;
            (ledger, manifest)
        };

        let effective_watermark = min_record_count.max(manifest.record_count);
        Ok(Self {
            ledger_path,
            manifest_path,
            tenant_id,
            rng,
            inner: Mutex::new(NuktInner {
                app_aead_kek: kek_z,
                audit_ed25519_seed: seed_z,
                blind_key_version,
                min_record_count: effective_watermark,
                ledger,
                manifest,
            }),
        })
    }

    /// Appends an encrypted record with a fresh 12-byte CSPRNG nonce, signs the updated
    /// anti-truncation manifest, and atomically persists both files (`0600`).
    /// In-memory state is committed ONLY after both disk writes succeed.
    pub fn append_record(
        &self,
        blind_key_version: u32,
        plaintext: &[u8],
    ) -> Result<NuktManifest, StorageError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| StorageError::Pool("NUKT store mutex poisoned".to_owned()))?;
        let nonce = random_nonce(&self.rng)?;
        let kek = *guard.app_aead_kek;
        let seed = *guard.audit_ed25519_seed;
        let mut candidate_ledger = guard.ledger.clone();
        candidate_ledger.append(&kek, &nonce, blind_key_version, plaintext)?;
        let candidate_manifest = candidate_ledger.sign_manifest(&seed)?;
        persist_ledger_and_manifest_atomic(
            &self.ledger_path,
            &candidate_ledger,
            &self.manifest_path,
            &candidate_manifest,
        )?;
        guard.min_record_count = guard.min_record_count.max(candidate_manifest.record_count);
        guard.ledger = candidate_ledger;
        guard.manifest = candidate_manifest.clone();
        Ok(candidate_manifest)
    }

    /// Re-reads the ledger and manifest from disk and verifies chain integrity, Ed25519 signature,
    /// and anti-truncation watermark `>= min_record_count`.
    pub fn verify_and_read_all(
        &self,
        min_record_count: u64,
    ) -> Result<(Vec<Vec<u8>>, NuktManifest), StorageError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| StorageError::Pool("NUKT store mutex poisoned".to_owned()))?;
        let effective_min = min_record_count.max(guard.min_record_count);
        let ledger_bytes = std::fs::read(&self.ledger_path)?;
        let manifest_bytes = std::fs::read(&self.manifest_path)?;
        let manifest: NuktManifest = serde_json::from_slice(&manifest_bytes)?;
        let pubkey = audit_pubkey_from_seed(&guard.audit_ed25519_seed);
        NuktLedger::verify_manifest_and_ledger(
            &ledger_bytes,
            &guard.app_aead_kek,
            &manifest,
            &pubkey,
            effective_min,
        )?;
        let (records, _) =
            NuktLedger::verify_and_read_all(&ledger_bytes, &guard.app_aead_kek, &self.tenant_id)?;
        Ok((records, manifest))
    }

    /// Re-encrypts every record in the ledger under new `app_aead_kek` and `audit_ed25519_seed`
    /// while preserving each historical record's original `blind_key_version`.
    /// Future appends use `new_blind_key_version`.
    pub fn reencrypt_ledger(
        &self,
        new_app_aead_kek: [u8; 32],
        new_audit_ed25519_seed: [u8; 32],
        new_blind_key_version: u32,
    ) -> Result<NuktManifest, StorageError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| StorageError::Pool("NUKT store mutex poisoned".to_owned()))?;
        let ledger_bytes = std::fs::read(&self.ledger_path)?;
        let (records, _) = NuktLedger::verify_and_read_records(
            &ledger_bytes,
            &guard.app_aead_kek,
            &self.tenant_id,
        )?;

        let new_kek_z = Zeroizing::new(new_app_aead_kek);
        let new_seed_z = Zeroizing::new(new_audit_ed25519_seed);
        let mut new_ledger = NuktLedger::new(self.tenant_id.clone());
        for (rec_blind_ver, pt) in records {
            let nonce = random_nonce(&self.rng)?;
            new_ledger.append(&new_kek_z, &nonce, rec_blind_ver, &pt)?;
        }
        let new_manifest = new_ledger.sign_manifest(&new_seed_z)?;
        persist_ledger_and_manifest_atomic(
            &self.ledger_path,
            &new_ledger,
            &self.manifest_path,
            &new_manifest,
        )?;

        guard.app_aead_kek = new_kek_z;
        guard.audit_ed25519_seed = new_seed_z;
        guard.blind_key_version = new_blind_key_version;
        guard.min_record_count = guard.min_record_count.max(new_manifest.record_count);
        guard.ledger = new_ledger;
        guard.manifest = new_manifest.clone();
        Ok(new_manifest)
    }

    /// Returns a clone of the currently verified manifest.
    pub fn manifest(&self) -> Result<NuktManifest, StorageError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| StorageError::Pool("NUKT store mutex poisoned".to_owned()))?;
        Ok(guard.manifest.clone())
    }

    /// Replays all verified Art. 17 tombstones against `nuka_vault.db`, preserving each record's
    /// exact `blind_key_version`, failing closed on malformed records, erasing or redacting linked
    /// rows across all 7 `subject_links` tables, and purging `vec0` if documents were deleted.
    pub fn replay_tombstones_on_vault(
        &self,
        conn: &Connection,
        tenant_id: &str,
        erased_at: &str,
        retain_until: &str,
    ) -> Result<ReplayReport, StorageError> {
        let (records, _manifest) = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| StorageError::Pool("NUKT store mutex poisoned".to_owned()))?;
            let ledger_bytes = std::fs::read(&self.ledger_path)?;
            let manifest_bytes = std::fs::read(&self.manifest_path)?;
            let manifest: NuktManifest = serde_json::from_slice(&manifest_bytes)?;
            let pubkey = audit_pubkey_from_seed(&guard.audit_ed25519_seed);
            NuktLedger::verify_manifest_and_ledger(
                &ledger_bytes,
                &guard.app_aead_kek,
                &manifest,
                &pubkey,
                guard.min_record_count,
            )?;
            let (recs, _) = NuktLedger::verify_and_read_records(
                &ledger_bytes,
                &guard.app_aead_kek,
                &self.tenant_id,
            )?;
            (recs, manifest)
        };

        let mut tombstones: BTreeSet<(u32, String)> = BTreeSet::new();
        for (blind_ver, rec) in &records {
            let sub = parse_subject_hmac_strict(rec)?;
            tombstones.insert((*blind_ver, sub));
        }

        let mut rows_deleted = 0usize;
        let mut docs_deleted = false;
        let tx = conn.unchecked_transaction()?;
        for (blind_ver, subject) in &tombstones {
            rows_deleted += erase_subject_in_tx(
                &tx,
                tenant_id,
                subject,
                *blind_ver,
                erased_at,
                retain_until,
                &mut docs_deleted,
            )?;
        }
        tx.commit()?;

        if docs_deleted {
            #[cfg(feature = "sqlite-vec")]
            let _ = purge_vault_vec0_atomic(conn)?;
        }

        Ok(ReplayReport {
            tombstones_processed: tombstones.len(),
            rows_deleted,
        })
    }
}

/// Deletes or redacts all rows linked to `(subject_hmac, blind_key_version)` in `subject_links`
/// (7 allowlisted tables) and records the durable tombstone in `rgpd_erasure_tombstones`.
pub(crate) fn erase_subject_in_tx(
    conn: &Connection,
    tenant_id: &str,
    subject_hmac: &str,
    blind_key_version: u32,
    erased_at: &str,
    retain_until: &str,
    docs_deleted: &mut bool,
) -> Result<usize, StorageError> {
    let links: Vec<(String, String, String)> = {
        let mut stmt = conn.prepare(
            "SELECT entity_table, entity_id, deletion_mode
             FROM subject_links
             WHERE tenant_id = ?1 AND subject_hmac = ?2 AND blind_key_version = ?3;",
        )?;
        stmt.query_map(
            params![tenant_id, subject_hmac, i64::from(blind_key_version)],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?
    };

    let mut affected = 0usize;
    for (table, entity_id, mode) in links {
        match (table.as_str(), mode.as_str()) {
            ("documents", "DELETE_ROW") => {
                *docs_deleted = true;
                affected += conn.execute(
                    "DELETE FROM documents WHERE tenant_id = ?1 AND id = ?2;",
                    params![tenant_id, entity_id],
                )?;
            }
            ("conversations", "DELETE_ROW") => {
                affected += conn.execute(
                    "DELETE FROM conversations WHERE tenant_id = ?1 AND id = ?2;",
                    params![tenant_id, entity_id],
                )?;
            }
            ("user_profile_memories", "DELETE_ROW") => {
                affected += conn.execute(
                    "DELETE FROM user_profile_memories WHERE tenant_id = ?1 AND id = ?2;",
                    params![tenant_id, entity_id],
                )?;
            }
            ("action_message_queue", "DELETE_ROW") => {
                affected += conn.execute(
                    "DELETE FROM action_message_queue WHERE tenant_id = ?1 AND id = ?2;",
                    params![tenant_id, entity_id],
                )?;
            }
            ("user_context_rules", "DELETE_ROW") => {
                affected += conn.execute(
                    "DELETE FROM user_context_rules WHERE tenant_id = ?1 AND id = ?2;",
                    params![tenant_id, entity_id],
                )?;
            }
            ("async_jobs_and_outbox", "DELETE_ROW") => {
                affected += conn.execute(
                    "DELETE FROM async_jobs_and_outbox WHERE tenant_id = ?1 AND id = ?2;",
                    params![tenant_id, entity_id],
                )?;
            }
            ("vault_confidential_jobs", "DELETE_ROW") => {
                affected += conn.execute(
                    "DELETE FROM vault_confidential_jobs WHERE tenant_id = ?1 AND id = ?2;",
                    params![tenant_id, entity_id],
                )?;
            }
            ("documents", "REDACT_SUBJECT") => {
                affected += conn.execute(
                    "UPDATE documents SET subject_hmac = NULL WHERE tenant_id = ?1 AND id = ?2;",
                    params![tenant_id, entity_id],
                )?;
            }
            ("user_context_rules", "REDACT_SUBJECT") => {
                affected += conn.execute(
                    "UPDATE user_context_rules SET target_hmac = NULL WHERE tenant_id = ?1 AND id = ?2;",
                    params![tenant_id, entity_id],
                )?;
            }
            ("action_message_queue", "REDACT_SUBJECT") => {
                let redacted = format!("REDACTED:{entity_id}");
                affected += conn.execute(
                    "UPDATE action_message_queue SET sender_or_target_hmac = ?3
                     WHERE tenant_id = ?1 AND id = ?2;",
                    params![tenant_id, entity_id, redacted],
                )?;
            }
            _ => {
                return Err(StorageError::InvalidArgument(format!(
                    "unsupported subject_links target ({table}, {mode})"
                )));
            }
        }
    }

    conn.execute(
        "DELETE FROM subject_links
         WHERE tenant_id = ?1 AND subject_hmac = ?2 AND blind_key_version = ?3;",
        params![tenant_id, subject_hmac, i64::from(blind_key_version)],
    )?;
    conn.execute(
        "INSERT OR IGNORE INTO rgpd_erasure_tombstones(
            tenant_id, blind_key_version, subject_hmac, erased_at, retain_until
        ) VALUES (?1, ?2, ?3, ?4, ?5);",
        params![
            tenant_id,
            i64::from(blind_key_version),
            subject_hmac,
            erased_at,
            retain_until
        ],
    )?;
    Ok(affected)
}

impl TombstoneLedger for NuktFileStore {
    fn append_tombstone(&self, subject_hash: &[u8; 32]) -> Result<(), DomainError> {
        let blind_ver = self
            .inner
            .lock()
            .map_err(|_| DomainError::PortFailure("NUKT store mutex poisoned".to_owned()))?
            .blind_key_version;
        let payload = serde_json::json!({
            "subject_hmac": hex::encode(subject_hash),
        });
        let bytes = serde_json::to_vec(&payload)
            .map_err(|e| DomainError::PortFailure(format!("tombstone json encode: {e}")))?;
        self.append_record(blind_ver, &bytes)
            .map_err(DomainError::from)?;
        Ok(())
    }
}
