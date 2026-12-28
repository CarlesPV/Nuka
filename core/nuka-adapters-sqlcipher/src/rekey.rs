//! Crash-safe copy-to-temp `rekey` for `nuka_vault.db` and `nuka_ephemeral.db`,
//! `{epoch, epoch+1}` startup crash-repair probe (strictly on `SQLITE_NOTADB` / decrypt error),
//! and BIP-39 DR epoch probing (`1..=4096`).

use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

use nuka_infra_common::crypto::aead::VaultHeaderEpochs;
use nuka_infra_common::crypto::kdf::{derive_sqlcipher_dek, derive_sqlcipher_vault_kek};
use nuka_ports::Clock;
use ring::rand::{SecureRandom, SystemRandom};
use rusqlite::{Connection, ErrorCode};
use zeroize::Zeroizing;

use crate::error::StorageError;
use crate::migrations::{apply_ephemeral_migrations, apply_vault_migrations};
#[cfg(feature = "bundled-sqlcipher-vendored-openssl")]
use crate::pragmas::wal_checkpoint_truncate;
use crate::pragmas::{
    CIPHER_PAGE_SIZE, ConnectionRole, apply_after_connect_pragmas, format_rfc3339_utc,
};
use crate::vault_header::{
    VaultHeaderFile, ensure_file_0600, fsync_parent_dir, open_vault_header_file,
    precreate_db_file_0600, read_vault_header_file, seal_vault_header_file, sibling_temp_path,
    write_vault_header_atomic,
};

/// Optional fault injection hook for deterministic crash-recovery testing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RekeyFaultInjection {
    #[default]
    None,
    CrashAfterDbRenameBeforeHeaderRename,
}

/// Output of a completed `rekey_vault_copy_to_temp` operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RekeyResult {
    pub new_epoch: u32,
    pub header: VaultHeaderFile,
}

/// Output of deterministic BIP-39 DR epoch discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrProbeResult {
    pub epoch: u32,
    pub dek: Zeroizing<[u8; 32]>,
}

fn random_nonce() -> Result<[u8; 12], StorageError> {
    let rng = SystemRandom::new();
    let mut nonce = [0u8; 12];
    rng.fill(&mut nonce)
        .map_err(|_| StorageError::Rekey("CSPRNG failed generating header nonce".to_owned()))?;
    Ok(nonce)
}

pub(crate) fn remove_wal_shm_sidecars(db_path: &Path) {
    let _ = std::fs::remove_file(sibling_temp_path(db_path, "-wal"));
    let _ = std::fs::remove_file(sibling_temp_path(db_path, "-shm"));
}

pub(crate) fn fsync_file(path: &Path) -> Result<(), StorageError> {
    #[cfg(unix)]
    {
        std::fs::File::open(path)?.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn write_temp_file_0600(tmp_path: &Path, bytes: &[u8]) -> Result<(), StorageError> {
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

fn sql_escape_path(path: &Path) -> Result<String, StorageError> {
    let s = path.to_string_lossy();
    if s.contains('\0') {
        return Err(StorageError::InvalidArgument(
            "path contains interior NUL byte".to_owned(),
        ));
    }
    Ok(s.replace('\'', "''"))
}

fn is_notadb_or_decrypt_rusqlite_error(err: &rusqlite::Error) -> bool {
    if let rusqlite::Error::SqliteFailure(ffi_err, _) = err
        && ffi_err.code == ErrorCode::NotADatabase
    {
        return true;
    }
    let msg = err.to_string().to_ascii_lowercase();
    msg.contains("file is not a database")
        || msg.contains("hmac check failed")
        || msg.contains("error decrypting page")
}

/// Verifies `PRAGMA integrity_check` returns `"ok"`.
pub(crate) fn verify_sqlite_integrity_check(conn: &Connection) -> Result<(), StorageError> {
    let res: String = conn.query_row("PRAGMA integrity_check;", [], |r| r.get(0))?;
    if res.eq_ignore_ascii_case("ok") {
        Ok(())
    } else {
        Err(StorageError::Integrity(format!(
            "PRAGMA integrity_check failed: {res}"
        )))
    }
}

/// Copies an open SQLCipher database into `tmp_path` encrypted with `new_key`,
/// preserving `cipher_page_size = 16384`, `auto_vacuum = INCREMENTAL`, `user_version`, and `0600`.
fn copy_to_temp_sqlcipher_export(
    src_path: &Path,
    old_key: &[u8; 32],
    new_key: &[u8; 32],
    role: ConnectionRole,
    tmp_path: &Path,
) -> Result<(), StorageError> {
    let _ = std::fs::remove_file(tmp_path);
    remove_wal_shm_sidecars(tmp_path);

    #[cfg(not(feature = "bundled-sqlcipher-vendored-openssl"))]
    {
        let _ = (
            src_path,
            old_key,
            new_key,
            role,
            CIPHER_PAGE_SIZE,
            sql_escape_path(tmp_path)?,
        );
        Err(StorageError::UnsupportedFeature(
            "bundled-sqlcipher-vendored-openssl",
        ))
    }

    #[cfg(feature = "bundled-sqlcipher-vendored-openssl")]
    {
        // 1. Open source, checkpoint WAL completely so all pages live in the main DB file.
        let src_conn = Connection::open(src_path)?;
        apply_after_connect_pragmas(&src_conn, old_key, role, false)?;
        let _ = wal_checkpoint_truncate(&src_conn, true)?;
        let user_version: i32 = src_conn.query_row("PRAGMA user_version;", [], |r| r.get(0))?;

        // 2. Pre-create temp DB with 0600 from byte 0, attach, and export directly via SQLCipher.
        precreate_db_file_0600(tmp_path)?;
        let new_hex = Zeroizing::new(hex::encode(new_key));
        let escaped_tmp = sql_escape_path(tmp_path)?;
        let attach_sql = Zeroizing::new(format!(
            "PRAGMA foreign_keys = OFF;\
             ATTACH DATABASE '{escaped_tmp}' AS rekey_tmp KEY \"x'{}'\";\
             PRAGMA rekey_tmp.cipher_page_size = {CIPHER_PAGE_SIZE};\
             PRAGMA rekey_tmp.auto_vacuum = INCREMENTAL;",
            new_hex.as_str()
        ));
        src_conn.execute_batch(attach_sql.as_str())?;
        let export_res =
            src_conn.query_row("SELECT sqlcipher_export('rekey_tmp');", [], |_| Ok(()));
        let detach_res = src_conn.execute_batch("DETACH DATABASE rekey_tmp;");
        if let Err(e) = export_res {
            let _ = detach_res;
            drop(src_conn);
            let _ = std::fs::remove_file(tmp_path);
            return Err(StorageError::Rekey(format!("sqlcipher_export failed: {e}")));
        }
        detach_res?;
        drop(src_conn);
        ensure_file_0600(tmp_path)?;

        // 3. Reopen target temp DB with new key, stamp user_version, verify integrity_check, checkpoint & fsync.
        let tmp_conn = Connection::open(tmp_path)?;
        apply_after_connect_pragmas(&tmp_conn, new_key, role, false)?;
        tmp_conn.execute_batch(&format!("PRAGMA user_version = {user_version};"))?;
        verify_sqlite_integrity_check(&tmp_conn)?;
        let _ = wal_checkpoint_truncate(&tmp_conn, false)?;
        drop(tmp_conn);
        remove_wal_shm_sidecars(tmp_path);
        ensure_file_0600(tmp_path)?;
        fsync_file(tmp_path)?;
        Ok(())
    }
}

/// Performs a crash-safe copy-to-temp `rekey` on `nuka_vault.db`, advancing `sqlcipher_key_epoch`
/// by 1 (preserving `auth_epoch`, `audit_key_epoch`, and `blind_key_version`).
/// Callers MUST have physically dropped all reader connections prior to calling this function.
pub fn rekey_vault_copy_to_temp(
    vault_path: &Path,
    header_path: &Path,
    sqlcipher_vault_kek: &[u8; 32],
    current_header: &VaultHeaderFile,
    clock: &dyn Clock,
    fault: RekeyFaultInjection,
) -> Result<RekeyResult, StorageError> {
    let cur_epochs = current_header.epochs();
    let new_epoch = cur_epochs
        .sqlcipher_key_epoch
        .checked_add(1)
        .ok_or_else(|| StorageError::Rekey("sqlcipher_key_epoch overflow".to_owned()))?;
    let new_epochs = VaultHeaderEpochs {
        sqlcipher_key_epoch: new_epoch,
        ..cur_epochs
    };
    rekey_vault_with_epochs(
        vault_path,
        header_path,
        sqlcipher_vault_kek,
        current_header,
        sqlcipher_vault_kek,
        new_epochs,
        clock,
        fault,
    )
}

/// Internal helper supporting both same-KEK epoch rekey and new-KEK `REENCRYPT_ALL` rotation.
#[allow(clippy::too_many_arguments)]
pub(crate) fn rekey_vault_with_epochs(
    vault_path: &Path,
    header_path: &Path,
    old_vault_kek: &[u8; 32],
    current_header: &VaultHeaderFile,
    new_vault_kek: &[u8; 32],
    new_epochs: VaultHeaderEpochs,
    clock: &dyn Clock,
    fault: RekeyFaultInjection,
) -> Result<RekeyResult, StorageError> {
    #[cfg(feature = "sqlite-vec")]
    crate::ffi::register_sqlite_vec_extension()?;

    let old_dek = open_vault_header_file(old_vault_kek, current_header, None)?;
    let new_dek = Zeroizing::new(derive_sqlcipher_dek(
        new_vault_kek,
        &current_header.tenant_id,
        new_epochs.sqlcipher_key_epoch,
    )?);
    let updated_at = format_rfc3339_utc(clock)?;
    let nonce = random_nonce()?;
    let new_header = seal_vault_header_file(
        new_vault_kek,
        &nonce,
        &current_header.tenant_id,
        new_epochs,
        &new_dek,
        updated_at,
    )?;

    let tmp_db = sibling_temp_path(vault_path, ".rekey.tmp");
    let tmp_hdr = sibling_temp_path(header_path, ".tmp");

    copy_to_temp_sqlcipher_export(
        vault_path,
        &old_dek,
        &new_dek,
        ConnectionRole::VaultWriter,
        &tmp_db,
    )?;

    // Stage header temp file with strict 0600 perms + fsync before swapping DB.
    let hdr_bytes = serde_json::to_vec_pretty(&new_header)?;
    write_temp_file_0600(&tmp_hdr, &hdr_bytes)?;

    // Remove orphan -wal/-shm from the old database before atomic rename.
    remove_wal_shm_sidecars(vault_path);

    // Atomic DB rename.
    std::fs::rename(&tmp_db, vault_path)?;
    fsync_parent_dir(vault_path)?;

    if matches!(
        fault,
        RekeyFaultInjection::CrashAfterDbRenameBeforeHeaderRename
    ) {
        let _ = std::fs::remove_file(&tmp_hdr);
        return Err(StorageError::Rekey(
            "fault injection: stopped after db rename before header rename".to_owned(),
        ));
    }

    // Atomic header rename + parent directory fsync.
    std::fs::rename(&tmp_hdr, header_path)?;
    fsync_parent_dir(header_path)?;

    Ok(RekeyResult {
        new_epoch: new_epochs.sqlcipher_key_epoch,
        header: new_header,
    })
}

enum OpenProbeError {
    NotADb(StorageError),
    Other(StorageError),
}

fn try_open_vault_strict(vault_path: &Path, key: &[u8; 32]) -> Result<Connection, OpenProbeError> {
    if !vault_path.exists() {
        return Err(OpenProbeError::Other(StorageError::Io(
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "vault database file not found",
            ),
        )));
    }
    let conn = Connection::open(vault_path).map_err(|e| {
        if is_notadb_or_decrypt_rusqlite_error(&e) {
            OpenProbeError::NotADb(e.into())
        } else {
            OpenProbeError::Other(e.into())
        }
    })?;
    if let Err(e) = apply_after_connect_pragmas(&conn, key, ConnectionRole::VaultWriter, false) {
        let is_decrypt = matches!(&e, StorageError::Sqlite(msg) if {
            let low = msg.to_ascii_lowercase();
            low.contains("file is not a database")
                || low.contains("hmac check failed")
                || low.contains("error decrypting page")
        });
        return if is_decrypt {
            Err(OpenProbeError::NotADb(e))
        } else {
            Err(OpenProbeError::Other(e))
        };
    }
    if let Err(e) = verify_sqlite_integrity_check(&conn) {
        return Err(OpenProbeError::Other(e));
    }
    Ok(conn)
}

/// Opens `nuka_vault.db` probing `{epoch, epoch + 1}` from `vault_header.json`.
/// Only probes `epoch + 1` when `epoch` fails with `SQLITE_NOTADB` / SQLCipher decryption error.
/// Fails fast on missing file, I/O, or permission errors.
#[allow(clippy::type_complexity)]
pub fn open_vault_with_epoch_probe(
    vault_path: &Path,
    header_path: &Path,
    sqlcipher_vault_kek: &[u8; 32],
    clock: &dyn Clock,
) -> Result<(Connection, VaultHeaderFile, Zeroizing<[u8; 32]>, bool), StorageError> {
    #[cfg(feature = "sqlite-vec")]
    crate::ffi::register_sqlite_vec_extension()?;

    if !vault_path.exists() {
        return Err(StorageError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "vault database file not found",
        )));
    }
    let header = read_vault_header_file(header_path)?;
    let dek = open_vault_header_file(sqlcipher_vault_kek, &header, None)?;

    match try_open_vault_strict(vault_path, &dek) {
        Ok(conn) => Ok((conn, header, dek, false)),
        Err(OpenProbeError::Other(err)) => Err(err),
        Err(OpenProbeError::NotADb(first_err)) => {
            let next_epoch = header.sqlcipher_key_epoch.checked_add(1).ok_or(first_err)?;
            let next_dek = Zeroizing::new(derive_sqlcipher_dek(
                sqlcipher_vault_kek,
                &header.tenant_id,
                next_epoch,
            )?);
            let conn = match try_open_vault_strict(vault_path, &next_dek) {
                Ok(c) => c,
                Err(OpenProbeError::NotADb(e) | OpenProbeError::Other(e)) => return Err(e),
            };
            let repaired_epochs = VaultHeaderEpochs {
                sqlcipher_key_epoch: next_epoch,
                ..header.epochs()
            };
            let nonce = random_nonce()?;
            let updated_at = format_rfc3339_utc(clock)?;
            let repaired_header = seal_vault_header_file(
                sqlcipher_vault_kek,
                &nonce,
                &header.tenant_id,
                repaired_epochs,
                &next_dek,
                updated_at,
            )?;
            write_vault_header_atomic(header_path, &repaired_header)?;
            Ok((conn, repaired_header, next_dek, true))
        }
    }
}

/// Deterministic BIP-39 DR recovery probe across `sqlcipher_key_epoch` in `1..=max_epoch`
/// (`max_epoch` must be in `1..=4096`). Fails fast if `vault_path` does not exist.
pub fn probe_dr_sqlcipher_epoch(
    vault_path: &Path,
    seed_512: &[u8; 64],
    tenant_id: &str,
    max_epoch: u16,
) -> Result<DrProbeResult, StorageError> {
    if max_epoch == 0 || max_epoch > 4096 {
        return Err(StorageError::InvalidArgument(format!(
            "max_epoch must be in 1..=4096, got {max_epoch}"
        )));
    }
    if !vault_path.exists() {
        return Err(StorageError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "vault database file not found",
        )));
    }
    // Verify readability before probing up to 4096 epochs.
    let _ = std::fs::File::open(vault_path)?;

    #[cfg(feature = "sqlite-vec")]
    crate::ffi::register_sqlite_vec_extension()?;

    let vault_kek = Zeroizing::new(derive_sqlcipher_vault_kek(seed_512, tenant_id)?);
    for epoch in 1..=u32::from(max_epoch) {
        let candidate = Zeroizing::new(derive_sqlcipher_dek(&vault_kek, tenant_id, epoch)?);
        match try_open_vault_strict(vault_path, &candidate) {
            Ok(_) => {
                return Ok(DrProbeResult {
                    epoch,
                    dek: candidate,
                });
            }
            Err(OpenProbeError::NotADb(_)) => continue,
            Err(OpenProbeError::Other(e)) => return Err(e),
        }
    }

    Err(StorageError::Rekey(format!(
        "no valid sqlcipher_key_epoch found in 1..={max_epoch}"
    )))
}

/// Performs a crash-safe copy-to-temp 24h `rekey` on `nuka_ephemeral.db` with a fresh CSPRNG key.
pub fn rekey_ephemeral_copy_to_temp(
    ephem_path: &Path,
    old_key: &[u8; 32],
    new_key: &[u8; 32],
) -> Result<(), StorageError> {
    #[cfg(feature = "sqlite-vec")]
    crate::ffi::register_sqlite_vec_extension()?;

    let tmp_db = sibling_temp_path(ephem_path, ".rekey.tmp");
    copy_to_temp_sqlcipher_export(
        ephem_path,
        old_key,
        new_key,
        ConnectionRole::Ephemeral,
        &tmp_db,
    )?;
    remove_wal_shm_sidecars(ephem_path);
    std::fs::rename(&tmp_db, ephem_path)?;
    fsync_parent_dir(ephem_path)?;
    Ok(())
}

/// Opens an existing `nuka_ephemeral.db` with `key`. If missing, corrupted, or encrypted with a
/// mismatched key (e.g. mid-rekey crash), destroys and recreates a clean empty ephemeral DB (`0600`).
pub fn open_or_recreate_ephemeral(
    ephem_path: &Path,
    key: &[u8; 32],
) -> Result<(Connection, bool), StorageError> {
    #[cfg(feature = "sqlite-vec")]
    crate::ffi::register_sqlite_vec_extension()?;

    if ephem_path.exists()
        && let Ok(conn) = Connection::open(ephem_path)
        && apply_after_connect_pragmas(&conn, key, ConnectionRole::Ephemeral, false).is_ok()
        && verify_sqlite_integrity_check(&conn).is_ok()
    {
        return Ok((conn, false));
    }

    remove_wal_shm_sidecars(ephem_path);
    let _ = std::fs::remove_file(ephem_path);
    precreate_db_file_0600(ephem_path)?;
    let conn = Connection::open(ephem_path)?;
    apply_after_connect_pragmas(&conn, key, ConnectionRole::Ephemeral, true)?;
    apply_ephemeral_migrations(&conn)?;
    ensure_file_0600(ephem_path)?;
    Ok((conn, true))
}

/// Helper to initialize a brand-new `nuka_vault.db` with `0001_vault_schema.sql` (`0600`).
pub(crate) fn create_fresh_vault(
    vault_path: &Path,
    key: &[u8; 32],
) -> Result<Connection, StorageError> {
    #[cfg(feature = "sqlite-vec")]
    crate::ffi::register_sqlite_vec_extension()?;
    precreate_db_file_0600(vault_path)?;
    let conn = Connection::open(vault_path)?;
    apply_after_connect_pragmas(&conn, key, ConnectionRole::VaultWriter, true)?;
    apply_vault_migrations(&conn)?;
    ensure_file_0600(vault_path)?;
    Ok(conn)
}
