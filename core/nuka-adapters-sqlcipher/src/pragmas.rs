//! Strict `after_connect` PRAGMA ordering, memory budgets, WAL checkpointing,
//! and deterministic RFC 3339 UTC timestamp formatting via `nuka_ports::Clock`.

use jiff::Timestamp;
use nuka_ports::Clock;
use rusqlite::Connection;
use zeroize::Zeroizing;

use crate::error::StorageError;

/// SQLCipher page size in bytes (16 KiB).
pub const CIPHER_PAGE_SIZE: i64 = 16_384;

/// Total closed SQLite cache budget across all 4 roles: 72,000 KiB (70.3 MiB <= 72 MiB).
pub const TOTAL_CACHE_BUDGET_KIB: i64 = 72_000;

/// Connection role governing cache allocation, durability mode, and write permissions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionRole {
    VaultWriter,
    VaultInteractiveReader,
    VaultRagReader,
    Ephemeral,
}

impl ConnectionRole {
    pub const fn cache_kib(self) -> i64 {
        match self {
            Self::VaultWriter => -8_000,
            Self::VaultInteractiveReader => -8_000,
            Self::VaultRagReader => -40_000,
            Self::Ephemeral => -16_000,
        }
    }

    pub const fn synchronous_mode(self) -> &'static str {
        match self {
            Self::VaultWriter | Self::VaultInteractiveReader | Self::VaultRagReader => "FULL",
            Self::Ephemeral => "NORMAL",
        }
    }

    pub const fn is_read_only(self) -> bool {
        matches!(self, Self::VaultInteractiveReader | Self::VaultRagReader)
    }
}

/// Result returned by `PRAGMA wal_checkpoint(TRUNCATE)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckpointStats {
    pub busy: i32,
    pub log: i32,
    pub checkpointed: i32,
}

/// Applies the mandatory `after_connect` PRAGMA sequence in exact order.
/// Uses `Zeroizing` for hex-encoded key material so raw key bytes are wiped on drop.
pub fn apply_after_connect_pragmas(
    conn: &Connection,
    key: &[u8; 32],
    role: ConnectionRole,
    is_initial_create: bool,
) -> Result<(), StorageError> {
    let key_hex = Zeroizing::new(hex::encode(key));

    // 1. Key and cipher page size MUST ALWAYS be applied first.
    #[cfg(feature = "bundled-sqlcipher-vendored-openssl")]
    {
        let key_sql = Zeroizing::new(format!(
            "PRAGMA key = \"x'{}'\"; PRAGMA cipher_page_size = {CIPHER_PAGE_SIZE};",
            key_hex.as_str()
        ));
        conn.execute_batch(key_sql.as_str())?;
    }
    #[cfg(not(feature = "bundled-sqlcipher-vendored-openssl"))]
    {
        let _ = key_hex;
    }

    // Ensure `sqlite-vec` (`vec0`) is active both globally and on this connection.
    #[cfg(feature = "sqlite-vec")]
    crate::ffi::ensure_sqlite_vec_on_conn(conn)?;

    // 2. Initial creation PRAGMAs before any tables exist.
    if is_initial_create {
        conn.execute_batch("PRAGMA auto_vacuum = INCREMENTAL;")?;
    }

    // 3. Per-connection durability, integrity, and memory bounds.
    let sync_mode = role.synchronous_mode();
    let cache_kib = role.cache_kib();
    let mut batch = format!(
        "PRAGMA journal_mode = WAL;\
         PRAGMA temp_store = MEMORY;\
         PRAGMA synchronous = {sync_mode};\
         PRAGMA foreign_keys = ON;\
         PRAGMA recursive_triggers = ON;\
         PRAGMA secure_delete = ON;\
         PRAGMA busy_timeout = 5000;\
         PRAGMA cache_size = {cache_kib};"
    );
    if role.is_read_only() {
        batch.push_str("PRAGMA query_only = ON;");
    }
    conn.execute_batch(&batch)?;

    // Touch schema metadata to fail closed immediately on wrong key / corrupt file.
    if !is_initial_create {
        let _: i64 = conn.query_row("SELECT count(*) FROM sqlite_master;", [], |r| r.get(0))?;
    }

    Ok(())
}

/// Releases unused SQLite page cache memory (`PRAGMA shrink_memory;`).
pub fn shrink_connection_memory(conn: &Connection) -> Result<(), StorageError> {
    conn.execute_batch("PRAGMA shrink_memory;")?;
    Ok(())
}

/// Executes `PRAGMA wal_checkpoint(TRUNCATE);` and optionally fails if `busy != 0`.
pub fn wal_checkpoint_truncate(
    conn: &Connection,
    require_not_busy: bool,
) -> Result<CheckpointStats, StorageError> {
    let stats = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |row| {
        Ok(CheckpointStats {
            busy: row.get(0)?,
            log: row.get(1)?,
            checkpointed: row.get(2)?,
        })
    })?;
    if require_not_busy && stats.busy != 0 {
        return Err(StorageError::CheckpointBusy(stats.busy));
    }
    Ok(stats)
}

/// Reclaims up to `pages` freelist pages under `auto_vacuum = INCREMENTAL`.
pub fn incremental_vacuum(conn: &Connection, pages: u32) -> Result<(), StorageError> {
    conn.execute_batch(&format!("PRAGMA incremental_vacuum({pages});"))?;
    Ok(())
}

/// Formats the current timestamp from `nuka_ports::Clock` as RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SS.sssZ`).
pub fn format_rfc3339_utc(clock: &dyn Clock) -> Result<String, StorageError> {
    format_rfc3339_from_millis(clock.now_unix_millis())
}

/// Formats `unix_millis` as deterministic RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SS.sssZ`) using `jiff`.
pub fn format_rfc3339_from_millis(unix_millis: i64) -> Result<String, StorageError> {
    let ts = Timestamp::from_millisecond(unix_millis)
        .map_err(|e| StorageError::InvalidArgument(format!("invalid unix millis: {e}")))?;
    let dt = jiff::tz::TimeZone::UTC.to_datetime(ts);
    let millis = unix_millis.rem_euclid(1_000);
    Ok(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        dt.year(),
        dt.month(),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second(),
        millis
    ))
}
