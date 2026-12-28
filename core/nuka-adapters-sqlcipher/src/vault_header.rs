//! `vault_header.json` persistence with 4-epoch AAD (`"nuka-vault-hdr-v1\0"`),
//! downgrade rejection, `0600` permissions on Unix, and atomic `fsync` + `rename`.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use nuka_infra_common::crypto::aead::{
    VaultHeader, VaultHeaderEpochs, open_vault_header, seal_vault_header,
};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::error::StorageError;

/// Frozen JSON format version for `vault_header.json`.
pub const VAULT_HEADER_FORMAT_VERSION: u32 = 1;

/// On-disk `vault_header.json` structure protecting all 4 monotonic epochs inside AAD.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultHeaderFile {
    pub version: u32,
    pub tenant_id: String,
    pub sqlcipher_key_epoch: u32,
    pub auth_epoch: u32,
    pub audit_key_epoch: u32,
    pub blind_key_version: u32,
    pub wrapped_sqlcipher_key_b64: String,
    pub updated_at: String,
}

impl VaultHeaderFile {
    pub fn epochs(&self) -> VaultHeaderEpochs {
        VaultHeaderEpochs {
            sqlcipher_key_epoch: self.sqlcipher_key_epoch,
            auth_epoch: self.auth_epoch,
            audit_key_epoch: self.audit_key_epoch,
            blind_key_version: self.blind_key_version,
        }
    }
}

/// Seals `sqlcipher_dek` under `sqlcipher_vault_kek` with 4-epoch AAD binding.
pub fn seal_vault_header_file(
    sqlcipher_vault_kek: &[u8; 32],
    nonce: &[u8; 12],
    tenant_id: &str,
    epochs: VaultHeaderEpochs,
    sqlcipher_dek: &[u8; 32],
    updated_at: String,
) -> Result<VaultHeaderFile, StorageError> {
    let sealed = seal_vault_header(sqlcipher_vault_kek, nonce, tenant_id, epochs, sqlcipher_dek)?;
    Ok(VaultHeaderFile {
        version: VAULT_HEADER_FORMAT_VERSION,
        tenant_id: tenant_id.to_owned(),
        sqlcipher_key_epoch: epochs.sqlcipher_key_epoch,
        auth_epoch: epochs.auth_epoch,
        audit_key_epoch: epochs.audit_key_epoch,
        blind_key_version: epochs.blind_key_version,
        wrapped_sqlcipher_key_b64: STANDARD.encode(sealed.sealed_payload),
        updated_at,
    })
}

/// Opens and authenticates `VaultHeaderFile`, rejecting any epoch tampering or downgrade.
pub fn open_vault_header_file(
    sqlcipher_vault_kek: &[u8; 32],
    header: &VaultHeaderFile,
    min_known_epochs: Option<VaultHeaderEpochs>,
) -> Result<Zeroizing<[u8; 32]>, StorageError> {
    if header.version != VAULT_HEADER_FORMAT_VERSION {
        return Err(StorageError::InvalidArgument(format!(
            "unsupported vault header version {}",
            header.version
        )));
    }
    let sealed_payload = STANDARD
        .decode(&header.wrapped_sqlcipher_key_b64)
        .map_err(|e| StorageError::Serde(format!("invalid base64 wrapped key: {e}")))?;
    let vh = VaultHeader {
        tenant_id: header.tenant_id.clone(),
        epochs: header.epochs(),
        sealed_payload,
    };
    let mut pt = open_vault_header(sqlcipher_vault_kek, &vh, min_known_epochs)?;
    if pt.len() != 32 {
        pt.zeroize();
        return Err(StorageError::Integrity(format!(
            "unwrapped sqlcipher DEK has invalid length {}",
            pt.len()
        )));
    }
    let mut dek = Zeroizing::new([0u8; 32]);
    dek.copy_from_slice(&pt);
    pt.zeroize();
    Ok(dek)
}

/// Returns a sibling temporary path with the given suffix.
pub(crate) fn sibling_temp_path(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

/// Synchronizes a directory entry so renames and unlinks are durable across crashes.
pub(crate) fn fsync_parent_dir(path: &Path) -> Result<(), StorageError> {
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    #[cfg(unix)]
    {
        File::open(dir)?.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

/// Enforces `0600` permissions on an existing file on Unix (no-op elsewhere).
pub(crate) fn ensure_file_0600(path: &Path) -> Result<(), StorageError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// Pre-creates a file with `0600` permissions on Unix so newly created SQLCipher DBs
/// are never momentarily world-readable.
pub(crate) fn precreate_db_file_0600(path: &Path) -> Result<(), StorageError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    if path.is_dir() {
        return Err(StorageError::Io(std::io::Error::new(
            std::io::ErrorKind::IsADirectory,
            "database path is a directory",
        )));
    }
    if path.exists() {
        return ensure_file_0600(path);
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    drop(file);
    Ok(())
}

/// Writes `bytes` to a sibling temp file (`0600` on Unix), `fsync`s it, atomically renames
/// into place, and `fsync`s the parent directory.
pub(crate) fn write_bytes_atomic_0600(path: &Path, bytes: &[u8]) -> Result<(), StorageError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let tmp_path = sibling_temp_path(path, ".tmp");
    let _ = std::fs::remove_file(&tmp_path);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&tmp_path, path)?;
    fsync_parent_dir(path)?;
    Ok(())
}

/// Atomically persists `VaultHeaderFile` with `0600` permissions on Unix.
pub fn write_vault_header_atomic(
    path: &Path,
    header: &VaultHeaderFile,
) -> Result<(), StorageError> {
    let json = serde_json::to_vec_pretty(header)?;
    write_bytes_atomic_0600(path, &json)
}

/// Reads and deserializes `VaultHeaderFile` from disk.
pub fn read_vault_header_file(path: &Path) -> Result<VaultHeaderFile, StorageError> {
    let bytes = std::fs::read(path)?;
    Ok(serde_json::from_slice(&bytes)?)
}
