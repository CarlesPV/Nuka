//! Dual SQLCipher connection pool with closed 4-role cache budget (72,000 KiB = 70.3 MiB),
//! bounded 2-queue `mpsc` writer actor (`high_priority` > `low_priority`), `RwLock` barrier for
//! `Online Backup API` / `wal_checkpoint(TRUNCATE)` / crash-safe copy-to-temp `rekey`.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;

use nuka_infra_common::crypto::aead::VaultHeaderEpochs;
use nuka_infra_common::crypto::kdf::{derive_sqlcipher_dek, derive_sqlcipher_vault_kek};
use nuka_ports::Clock;
use ring::rand::{SecureRandom, SystemRandom};
use rusqlite::Connection;
use tokio::sync::{mpsc, oneshot};
use zeroize::Zeroizing;

use crate::error::StorageError;
use crate::migrations::{StartupIntegrityReport, verify_startup_integrity};
use crate::pragmas::{
    CheckpointStats, ConnectionRole, apply_after_connect_pragmas, format_rfc3339_utc,
    shrink_connection_memory, wal_checkpoint_truncate,
};
use crate::rekey::{
    RekeyFaultInjection, RekeyResult, create_fresh_vault, fsync_file, open_or_recreate_ephemeral,
    open_vault_with_epoch_probe, rekey_ephemeral_copy_to_temp, rekey_vault_copy_to_temp,
    remove_wal_shm_sidecars, verify_sqlite_integrity_check,
};
use crate::vault_header::{
    VaultHeaderFile, ensure_file_0600, fsync_parent_dir, open_vault_header_file,
    precreate_db_file_0600, seal_vault_header_file, sibling_temp_path, write_bytes_atomic_0600,
    write_vault_header_atomic,
};
use crate::vector_fts::{purge_ephem_vec0_atomic, purge_vault_vec0_atomic};

/// Maximum RAG chunk inserts allowed per low-priority transaction before cooperative yield.
pub const MAX_LOW_PRIORITY_CHUNKS_PER_TX: usize = 50;

/// Default bounded capacity for high-priority writes (chat, auth, L3, audit).
pub const DEFAULT_HIGH_PRIORITY_CAPACITY: usize = 256;

/// Default bounded capacity for low-priority writes (RAG ingestion).
pub const DEFAULT_LOW_PRIORITY_CAPACITY: usize = 64;

/// Configuration for `DualStoragePool`.
#[derive(Debug, Clone)]
pub struct DualStorageConfig {
    pub vault_path: PathBuf,
    pub header_path: PathBuf,
    pub ephemeral_path: PathBuf,
    pub tenant_id: String,
    pub high_priority_capacity: usize,
    pub low_priority_capacity: usize,
}

/// Manifest emitted after an atomic `Online Backup API` vault snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupManifest {
    pub vault_backup_path: PathBuf,
    pub header_backup_path: PathBuf,
    pub referenced_blob_count: usize,
    pub checkpoint_stats: CheckpointStats,
}

type WriterClosure = Box<dyn FnOnce(&mut Connection) + Send + 'static>;
type DropAndExecOp =
    Box<dyn FnOnce() -> Result<Option<Zeroizing<[u8; 32]>>, StorageError> + Send + 'static>;

enum WriterCommand {
    Run(WriterClosure),
    DropAndExecute {
        op: DropAndExecOp,
        reply: std::sync::mpsc::Sender<Result<(), StorageError>>,
    },
    Shutdown,
}

struct PoolInner {
    vault_interactive_reader: Mutex<Option<Connection>>,
    vault_rag_reader: Mutex<Option<Connection>>,
    ephemeral: Mutex<Option<Connection>>,
    header: VaultHeaderFile,
    vault_dek: Zeroizing<[u8; 32]>,
    ephemeral_key: Zeroizing<[u8; 32]>,
}

/// Thread-safe coordinator over `nuka_vault.db` (writer actor + 2 dedicated readers)
/// and `nuka_ephemeral.db` (isolated CSPRNG-keyed volatile DB with `0600` runtime key file).
pub struct DualStoragePool {
    config: DualStorageConfig,
    clock: Arc<dyn Clock>,
    header_repaired_on_boot: bool,
    barrier: Arc<RwLock<PoolInner>>,
    writer_tx_high: Option<mpsc::Sender<WriterCommand>>,
    writer_tx_low: Option<mpsc::Sender<WriterCommand>>,
    writer_thread: Mutex<Option<thread::JoinHandle<()>>>,
}

/// Returns the sibling `0600` runtime key path for `nuka_ephemeral.db`.
pub(crate) fn ephemeral_key_path(ephem_path: &Path) -> PathBuf {
    sibling_temp_path(ephem_path, ".key")
}

fn random_bytes<const N: usize>() -> Result<[u8; N], StorageError> {
    let rng = SystemRandom::new();
    let mut out = [0u8; N];
    rng.fill(&mut out)
        .map_err(|_| StorageError::Pool("CSPRNG failure".to_owned()))?;
    Ok(out)
}

fn open_reader(
    path: &Path,
    key: &[u8; 32],
    role: ConnectionRole,
) -> Result<Connection, StorageError> {
    let conn = Connection::open(path)?;
    apply_after_connect_pragmas(&conn, key, role, false)?;
    Ok(conn)
}

fn read_ephemeral_key_strict(key_path: &Path) -> Option<Zeroizing<[u8; 32]>> {
    use std::io::Read;

    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let f = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(key_path)
            .ok()?;
        let meta = f.metadata().ok()?;
        if !meta.file_type().is_file() || (meta.permissions().mode() & 0o077) != 0 {
            return None;
        }
        if meta.len() != 32 {
            return None;
        }
        f
    };

    #[cfg(not(unix))]
    let mut file = {
        let meta = std::fs::symlink_metadata(key_path).ok()?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() || meta.len() != 32 {
            return None;
        }
        std::fs::File::open(key_path).ok()?
    };

    let mut key = Zeroizing::new([0u8; 32]);
    file.read_exact(key.as_mut()).ok()?;
    Some(key)
}

fn load_or_create_ephemeral(
    ephem_path: &Path,
) -> Result<(Connection, Zeroizing<[u8; 32]>), StorageError> {
    let key_path = ephemeral_key_path(ephem_path);
    if ephem_path.exists()
        && let Some(key) = read_ephemeral_key_strict(&key_path)
        && let Ok((conn, false)) = open_or_recreate_ephemeral(ephem_path, &key)
    {
        return Ok((conn, key));
    }

    // Missing, symlink, bad mode, corrupted, or mid-rekey crash mismatch:
    // destroy and recreate clean with a fresh CSPRNG key (0600).
    remove_wal_shm_sidecars(ephem_path);
    let _ = std::fs::remove_file(ephem_path);
    let _ = std::fs::remove_file(&key_path);
    let fresh_key = Zeroizing::new(random_bytes::<32>()?);
    let (conn, _recreated) = open_or_recreate_ephemeral(ephem_path, &fresh_key)?;
    write_bytes_atomic_0600(&key_path, &fresh_key[..])?;
    Ok((conn, fresh_key))
}

impl DualStoragePool {
    /// Opens an existing dual database pair (with `{epoch, epoch+1}` crash probe) or initializes
    /// a brand-new pair with `0001_vault_schema.sql` and `0001_ephemeral_schema.sql`.
    /// Fails closed if only one of `vault_path` or `header_path` exists.
    pub fn open_or_init(
        config: DualStorageConfig,
        seed_512: &[u8; 64],
        clock: Arc<dyn Clock>,
    ) -> Result<Self, StorageError> {
        let _ = crate::ffi::enforce_soft_heap_limit_96_mib();
        #[cfg(feature = "sqlite-vec")]
        crate::ffi::register_sqlite_vec_extension()?;

        let vault_exists = config.vault_path.exists();
        let header_exists = config.header_path.exists();
        if vault_exists != header_exists {
            return Err(StorageError::Integrity(format!(
                "incomplete vault/header pair (vault_exists={vault_exists}, header_exists={header_exists}); refusing to overwrite - run `nuka-server admin restore-dr`"
            )));
        }

        let vault_kek = Zeroizing::new(derive_sqlcipher_vault_kek(seed_512, &config.tenant_id)?);

        let (writer_conn, header, vault_dek, repaired) = if vault_exists && header_exists {
            open_vault_with_epoch_probe(
                &config.vault_path,
                &config.header_path,
                &vault_kek,
                clock.as_ref(),
            )?
        } else {
            let dek = Zeroizing::new(derive_sqlcipher_dek(&vault_kek, &config.tenant_id, 1)?);
            let conn = create_fresh_vault(&config.vault_path, &dek)?;
            let epochs = VaultHeaderEpochs {
                sqlcipher_key_epoch: 1,
                auth_epoch: 1,
                audit_key_epoch: 1,
                blind_key_version: 1,
            };
            let nonce = random_bytes::<12>()?;
            let updated_at = format_rfc3339_utc(clock.as_ref())?;
            let hdr = seal_vault_header_file(
                &vault_kek,
                &nonce,
                &config.tenant_id,
                epochs,
                &dek,
                updated_at,
            )?;
            write_vault_header_atomic(&config.header_path, &hdr)?;
            (conn, hdr, dek, false)
        };

        let interactive_reader = open_reader(
            &config.vault_path,
            &vault_dek,
            ConnectionRole::VaultInteractiveReader,
        )?;
        let rag_reader = open_reader(
            &config.vault_path,
            &vault_dek,
            ConnectionRole::VaultRagReader,
        )?;

        let (ephem_conn, ephem_key) = load_or_create_ephemeral(&config.ephemeral_path)?;

        let hi_cap = config.high_priority_capacity.max(1);
        let lo_cap = config.low_priority_capacity.max(1);
        let (high_tx, mut high_rx) = mpsc::channel::<WriterCommand>(hi_cap);
        let (low_tx, mut low_rx) = mpsc::channel::<WriterCommand>(lo_cap);
        let vault_path_for_thread = config.vault_path.clone();

        let (init_tx, init_rx) = std::sync::mpsc::channel::<Result<(), StorageError>>();
        let writer_thread = thread::Builder::new()
            .name("nuka-vault-writer".to_owned())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread().build() {
                    Ok(rt) => {
                        let _ = init_tx.send(Ok(()));
                        rt
                    }
                    Err(e) => {
                        let _ = init_tx.send(Err(StorageError::Pool(format!(
                            "failed to build writer runtime: {e}"
                        ))));
                        return;
                    }
                };
                let mut conn_opt = Some(writer_conn);
                rt.block_on(async move {
                    loop {
                        let cmd = tokio::select! {
                            biased;
                            hi = high_rx.recv() => hi,
                            lo = low_rx.recv() => lo,
                        };
                        let Some(cmd) = cmd else {
                            break;
                        };
                        match cmd {
                            WriterCommand::Run(job) => {
                                if let Some(conn) = conn_opt.as_mut() {
                                    job(conn);
                                }
                            }
                            WriterCommand::DropAndExecute { op, reply } => {
                                if let Some(conn) = conn_opt.take() {
                                    let _ = wal_checkpoint_truncate(&conn, false);
                                    drop(conn);
                                }
                                let res = op();
                                match res {
                                    Ok(Some(new_key)) => {
                                        match open_reader(
                                            &vault_path_for_thread,
                                            &new_key,
                                            ConnectionRole::VaultWriter,
                                        ) {
                                            Ok(reopened) => {
                                                conn_opt = Some(reopened);
                                                let _ = reply.send(Ok(()));
                                            }
                                            Err(e) => {
                                                let _ = reply.send(Err(e));
                                            }
                                        }
                                    }
                                    Ok(None) => {
                                        let _ = reply.send(Ok(()));
                                    }
                                    Err(e) => {
                                        let _ = reply.send(Err(e));
                                    }
                                }
                            }
                            WriterCommand::Shutdown => {
                                break;
                            }
                        }
                    }
                });
            })?;

        init_rx
            .recv()
            .map_err(|_| StorageError::Pool("writer thread exited during startup".to_owned()))??;

        Ok(Self {
            config,
            clock,
            header_repaired_on_boot: repaired,
            barrier: Arc::new(RwLock::new(PoolInner {
                vault_interactive_reader: Mutex::new(Some(interactive_reader)),
                vault_rag_reader: Mutex::new(Some(rag_reader)),
                ephemeral: Mutex::new(Some(ephem_conn)),
                header,
                vault_dek,
                ephemeral_key: ephem_key,
            })),
            writer_tx_high: Some(high_tx),
            writer_tx_low: Some(low_tx),
            writer_thread: Mutex::new(Some(writer_thread)),
        })
    }

    pub fn header(&self) -> VaultHeaderFile {
        self.barrier
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .header
            .clone()
    }

    pub fn header_repaired_on_boot(&self) -> bool {
        self.header_repaired_on_boot
    }

    pub fn config(&self) -> &DualStorageConfig {
        &self.config
    }

    /// Returns the lock-free count of queued writer jobs across both high- and low-priority
    /// bounded `mpsc` channels (`max_capacity - capacity`).
    pub fn pending_writer_queue_depth(&self) -> usize {
        let high = self
            .writer_tx_high
            .as_ref()
            .map_or(0, |tx| tx.max_capacity().saturating_sub(tx.capacity()));
        let low = self
            .writer_tx_low
            .as_ref()
            .map_or(0, |tx| tx.max_capacity().saturating_sub(tx.capacity()));
        high.saturating_add(low)
    }

    /// Re-seals `vault_header.json` with an updated (monotonic) `auth_epoch` under the current
    /// `vault_dek`, persists it atomically with `0600` permissions, and updates cached header state.
    pub fn update_vault_header_auth_epoch(
        &self,
        sqlcipher_vault_kek: &[u8; 32],
        new_auth_epoch: u32,
    ) -> Result<VaultHeaderFile, StorageError> {
        let mut guard = self
            .barrier
            .write()
            .map_err(|_| StorageError::Pool("barrier lock poisoned".to_owned()))?;
        let mut epochs = guard.header.epochs();
        if new_auth_epoch < epochs.auth_epoch {
            return Err(StorageError::InvalidArgument(format!(
                "refusing auth_epoch downgrade from {} to {new_auth_epoch}",
                epochs.auth_epoch
            )));
        }
        epochs.auth_epoch = new_auth_epoch;
        let nonce = random_bytes::<12>()?;
        let updated_at = format_rfc3339_utc(self.clock.as_ref())?;
        let new_header = seal_vault_header_file(
            sqlcipher_vault_kek,
            &nonce,
            &guard.header.tenant_id,
            epochs,
            &guard.vault_dek,
            updated_at,
        )?;
        write_vault_header_atomic(&self.config.header_path, &new_header)?;
        guard.header = new_header.clone();
        Ok(new_header)
    }

    fn send_cmd_sync_to(
        tx: Option<&mpsc::Sender<WriterCommand>>,
        queue_label: &str,
        cmd: WriterCommand,
    ) -> Result<(), StorageError> {
        const MAX_RETRIES: usize = 20_000;
        let tx = tx.ok_or_else(|| StorageError::Pool("writer actor closed".to_owned()))?;
        let mut cmd_opt = Some(cmd);
        let mut attempts = 0usize;
        loop {
            let next = cmd_opt
                .take()
                .ok_or_else(|| StorageError::Pool("internal enqueue state error".to_owned()))?;
            match tx.try_send(next) {
                Ok(()) => return Ok(()),
                Err(mpsc::error::TrySendError::Full(returned)) => {
                    attempts += 1;
                    if attempts >= MAX_RETRIES {
                        return Err(StorageError::Pool(format!(
                            "{queue_label} writer queue remained full after bounded backoff"
                        )));
                    }
                    cmd_opt = Some(returned);
                    thread::sleep(std::time::Duration::from_micros(50));
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Err(StorageError::Pool("writer actor closed".to_owned()));
                }
            }
        }
    }

    fn send_cmd_sync(&self, cmd: WriterCommand) -> Result<(), StorageError> {
        Self::send_cmd_sync_to(self.writer_tx_high.as_ref(), "high-priority", cmd)
    }

    /// Submits a high-priority write job to the bounded writer actor queue.
    pub async fn write_high_priority<F, T>(&self, f: F) -> Result<T, StorageError>
    where
        F: FnOnce(&mut Connection) -> Result<T, StorageError> + Send + 'static,
        T: Send + 'static,
    {
        let tx_high = self
            .writer_tx_high
            .as_ref()
            .ok_or_else(|| StorageError::Pool("writer actor closed".to_owned()))?;
        let (tx, rx) = oneshot::channel();
        let cmd = WriterCommand::Run(Box::new(move |conn| {
            let _ = tx.send(f(conn));
        }));
        tx_high
            .send(cmd)
            .await
            .map_err(|_| StorageError::Pool("writer actor closed".to_owned()))?;
        rx.await
            .map_err(|_| StorageError::Pool("writer reply dropped".to_owned()))?
    }

    /// Submits a low-priority write job (e.g. RAG batch ingestion) to the bounded writer actor queue.
    pub async fn write_low_priority<F, T>(&self, f: F) -> Result<T, StorageError>
    where
        F: FnOnce(&mut Connection) -> Result<T, StorageError> + Send + 'static,
        T: Send + 'static,
    {
        let tx_low = self
            .writer_tx_low
            .as_ref()
            .ok_or_else(|| StorageError::Pool("writer actor closed".to_owned()))?;
        let (tx, rx) = oneshot::channel();
        let cmd = WriterCommand::Run(Box::new(move |conn| {
            let _ = tx.send(f(conn));
        }));
        tx_low
            .send(cmd)
            .await
            .map_err(|_| StorageError::Pool("writer actor closed".to_owned()))?;
        rx.await
            .map_err(|_| StorageError::Pool("writer reply dropped".to_owned()))?
    }

    /// Executes a high-priority write synchronously without blocking a Tokio runtime worker.
    /// Safe to invoke from sync trait implementations inside `#[tokio::test]` contexts.
    pub fn write_high_priority_sync<F, T>(&self, f: F) -> Result<T, StorageError>
    where
        F: FnOnce(&mut Connection) -> Result<T, StorageError> + Send + 'static,
        T: Send + 'static,
    {
        let (tx, rx) = std::sync::mpsc::channel();
        let cmd = WriterCommand::Run(Box::new(move |conn| {
            let _ = tx.send(f(conn));
        }));
        self.send_cmd_sync(cmd)?;
        rx.recv()
            .map_err(|_| StorageError::Pool("writer reply dropped".to_owned()))?
    }

    /// Executes a low-priority write (e.g. RAG batch ingestion <= 50 chunks) synchronously
    /// via the dedicated `low_priority` writer queue.
    pub fn write_low_priority_sync<F, T>(&self, f: F) -> Result<T, StorageError>
    where
        F: FnOnce(&mut Connection) -> Result<T, StorageError> + Send + 'static,
        T: Send + 'static,
    {
        let (tx, rx) = std::sync::mpsc::channel();
        let cmd = WriterCommand::Run(Box::new(move |conn| {
            let _ = tx.send(f(conn));
        }));
        Self::send_cmd_sync_to(self.writer_tx_low.as_ref(), "low-priority", cmd)?;
        rx.recv()
            .map_err(|_| StorageError::Pool("writer reply dropped".to_owned()))?
    }

    /// Non-blocking enqueue onto the high-priority writer queue for backpressure handling.
    pub fn try_write_high_priority<F, T>(
        &self,
        f: F,
    ) -> Result<oneshot::Receiver<Result<T, StorageError>>, StorageError>
    where
        F: FnOnce(&mut Connection) -> Result<T, StorageError> + Send + 'static,
        T: Send + 'static,
    {
        let tx_high = self
            .writer_tx_high
            .as_ref()
            .ok_or_else(|| StorageError::Pool("writer actor closed".to_owned()))?;
        let (tx, rx) = oneshot::channel();
        let cmd = WriterCommand::Run(Box::new(move |conn| {
            let _ = tx.send(f(conn));
        }));
        tx_high
            .try_send(cmd)
            .map_err(|_| StorageError::Pool("high-priority queue full or closed".to_owned()))?;
        Ok(rx)
    }

    /// Executes a read closure on `vault_interactive_reader` (`cache_size = -8000`).
    pub fn read_vault_interactive<F, T>(&self, f: F) -> Result<T, StorageError>
    where
        F: FnOnce(&Connection) -> Result<T, StorageError>,
    {
        let guard = self
            .barrier
            .read()
            .map_err(|_| StorageError::Pool("barrier lock poisoned".to_owned()))?;
        let conn_guard = guard
            .vault_interactive_reader
            .lock()
            .map_err(|_| StorageError::Pool("reader mutex poisoned".to_owned()))?;
        let conn = conn_guard
            .as_ref()
            .ok_or_else(|| StorageError::Pool("vault_interactive_reader unavailable".to_owned()))?;
        f(conn)
    }

    /// Executes a read closure on `vault_rag_reader` (`cache_size = -40000`).
    pub fn read_vault_rag<F, T>(&self, f: F) -> Result<T, StorageError>
    where
        F: FnOnce(&Connection) -> Result<T, StorageError>,
    {
        let guard = self
            .barrier
            .read()
            .map_err(|_| StorageError::Pool("barrier lock poisoned".to_owned()))?;
        let conn_guard = guard
            .vault_rag_reader
            .lock()
            .map_err(|_| StorageError::Pool("rag reader mutex poisoned".to_owned()))?;
        let conn = conn_guard
            .as_ref()
            .ok_or_else(|| StorageError::Pool("vault_rag_reader unavailable".to_owned()))?;
        f(conn)
    }

    /// Executes an operation on `nuka_ephemeral.db` (`cache_size = -16000`, `NORMAL`).
    pub fn with_ephemeral<F, T>(&self, f: F) -> Result<T, StorageError>
    where
        F: FnOnce(&Connection) -> Result<T, StorageError>,
    {
        let guard = self
            .barrier
            .read()
            .map_err(|_| StorageError::Pool("barrier lock poisoned".to_owned()))?;
        let conn_guard = guard
            .ephemeral
            .lock()
            .map_err(|_| StorageError::Pool("ephemeral mutex poisoned".to_owned()))?;
        let conn = conn_guard
            .as_ref()
            .ok_or_else(|| StorageError::Pool("ephemeral connection unavailable".to_owned()))?;
        f(conn)
    }

    /// Executes a read closure on `nuka_ephemeral.db` (convenience wrapper over `with_ephemeral`).
    pub fn read_ephemeral<F, T>(&self, f: F) -> Result<T, StorageError>
    where
        F: FnOnce(&Connection) -> Result<T, StorageError>,
    {
        self.with_ephemeral(f)
    }

    /// Verifies triggers, FTS5 integrity, recovers pending spillover rows, and detects orphan consents.
    pub fn verify_startup_integrity(&self) -> Result<StartupIntegrityReport, StorageError> {
        let guard = self
            .barrier
            .read()
            .map_err(|_| StorageError::Pool("barrier lock poisoned".to_owned()))?;
        let ephem_path = self.config.ephemeral_path.clone();
        let ephem_key = guard.ephemeral_key.clone();
        self.write_high_priority_sync(move |vault_conn| {
            let ephem_conn = open_reader(&ephem_path, &ephem_key, ConnectionRole::Ephemeral)?;
            verify_startup_integrity(vault_conn, &ephem_conn)
        })
    }

    /// Captures an atomic backup of `nuka_vault.db` via SQLite's `Online Backup API` plus
    /// `vault_header.json`, runs `PRAGMA integrity_check` on the snapshot, enforces `0600`
    /// permissions, and `fsync`s both files and parent directory.
    pub fn online_backup_vault(
        &self,
        dest_db: &Path,
        dest_header: &Path,
    ) -> Result<BackupManifest, StorageError> {
        let guard = self
            .barrier
            .write()
            .map_err(|_| StorageError::Pool("barrier lock poisoned".to_owned()))?;
        let header_copy = guard.header.clone();
        let dest_db_buf = dest_db.to_path_buf();
        let vault_dek = guard.vault_dek.clone();

        let (referenced_blob_count, checkpoint_stats) =
            self.write_high_priority_sync(move |src_conn| {
                if let Some(parent) = dest_db_buf.parent()
                    && !parent.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(parent)?;
                }
                remove_wal_shm_sidecars(&dest_db_buf);
                let _ = std::fs::remove_file(&dest_db_buf);
                precreate_db_file_0600(&dest_db_buf)?;
                let mut dst_conn = Connection::open(&dest_db_buf)?;
                apply_after_connect_pragmas(
                    &dst_conn,
                    &vault_dek,
                    ConnectionRole::VaultWriter,
                    true,
                )?;
                {
                    let backup = rusqlite::backup::Backup::new(src_conn, &mut dst_conn)?;
                    backup.run_to_completion(128, std::time::Duration::from_millis(5), None)?;
                }
                verify_sqlite_integrity_check(&dst_conn)?;
                let _ = wal_checkpoint_truncate(&dst_conn, false)?;
                drop(dst_conn);
                remove_wal_shm_sidecars(&dest_db_buf);
                ensure_file_0600(&dest_db_buf)?;
                fsync_file(&dest_db_buf)?;
                fsync_parent_dir(&dest_db_buf)?;

                let blob_count: i64 = src_conn.query_row(
                    "SELECT COUNT(*) FROM documents WHERE blob_path_enc IS NOT NULL;",
                    [],
                    |r| r.get(0),
                )?;
                let stats = wal_checkpoint_truncate(src_conn, false)?;
                Ok((blob_count.max(0) as usize, stats))
            })?;

        write_vault_header_atomic(dest_header, &header_copy)?;
        ensure_file_0600(dest_header)?;
        Ok(BackupManifest {
            vault_backup_path: dest_db.to_path_buf(),
            header_backup_path: dest_header.to_path_buf(),
            referenced_blob_count,
            checkpoint_stats,
        })
    }

    /// Runs `PRAGMA wal_checkpoint(TRUNCATE)` with readers drained (`busy == 0` required).
    pub fn wal_checkpoint_vault_truncate(&self) -> Result<CheckpointStats, StorageError> {
        let guard = self
            .barrier
            .write()
            .map_err(|_| StorageError::Pool("barrier lock poisoned".to_owned()))?;
        let vault_dek = guard.vault_dek.clone();
        *guard
            .vault_interactive_reader
            .lock()
            .map_err(|_| StorageError::Pool("reader mutex poisoned".to_owned()))? = None;
        *guard
            .vault_rag_reader
            .lock()
            .map_err(|_| StorageError::Pool("rag reader mutex poisoned".to_owned()))? = None;

        let res = self.write_high_priority_sync(|conn| wal_checkpoint_truncate(conn, true));

        *guard
            .vault_interactive_reader
            .lock()
            .map_err(|_| StorageError::Pool("reader mutex poisoned".to_owned()))? =
            Some(open_reader(
                &self.config.vault_path,
                &vault_dek,
                ConnectionRole::VaultInteractiveReader,
            )?);
        *guard
            .vault_rag_reader
            .lock()
            .map_err(|_| StorageError::Pool("rag reader mutex poisoned".to_owned()))? =
            Some(open_reader(
                &self.config.vault_path,
                &vault_dek,
                ConnectionRole::VaultRagReader,
            )?);
        res
    }

    /// Releases unused SQLite page cache memory across all 4 connections.
    pub fn shrink_idle_memory(&self) -> Result<(), StorageError> {
        let guard = self
            .barrier
            .read()
            .map_err(|_| StorageError::Pool("barrier lock poisoned".to_owned()))?;
        if let Some(c) = guard
            .vault_interactive_reader
            .lock()
            .map_err(|_| StorageError::Pool("reader mutex poisoned".to_owned()))?
            .as_ref()
        {
            shrink_connection_memory(c)?;
        }
        if let Some(c) = guard
            .vault_rag_reader
            .lock()
            .map_err(|_| StorageError::Pool("rag reader mutex poisoned".to_owned()))?
            .as_ref()
        {
            shrink_connection_memory(c)?;
        }
        if let Some(c) = guard
            .ephemeral
            .lock()
            .map_err(|_| StorageError::Pool("ephemeral mutex poisoned".to_owned()))?
            .as_ref()
        {
            shrink_connection_memory(c)?;
        }
        self.write_high_priority_sync(|conn| shrink_connection_memory(conn))
    }

    /// Drains readers and executes in-place atomic `vec0` rebuild on `nuka_vault.db`.
    pub fn purge_vault_vec0(&self) -> Result<CheckpointStats, StorageError> {
        let guard = self
            .barrier
            .write()
            .map_err(|_| StorageError::Pool("barrier lock poisoned".to_owned()))?;
        let vault_dek = guard.vault_dek.clone();
        *guard
            .vault_interactive_reader
            .lock()
            .map_err(|_| StorageError::Pool("reader mutex poisoned".to_owned()))? = None;
        *guard
            .vault_rag_reader
            .lock()
            .map_err(|_| StorageError::Pool("rag reader mutex poisoned".to_owned()))? = None;

        let res = self.write_high_priority_sync(|conn| purge_vault_vec0_atomic(conn));

        *guard
            .vault_interactive_reader
            .lock()
            .map_err(|_| StorageError::Pool("reader mutex poisoned".to_owned()))? =
            Some(open_reader(
                &self.config.vault_path,
                &vault_dek,
                ConnectionRole::VaultInteractiveReader,
            )?);
        *guard
            .vault_rag_reader
            .lock()
            .map_err(|_| StorageError::Pool("rag reader mutex poisoned".to_owned()))? =
            Some(open_reader(
                &self.config.vault_path,
                &vault_dek,
                ConnectionRole::VaultRagReader,
            )?);
        res
    }

    /// Executes in-place atomic `vec0` rebuild on `nuka_ephemeral.db`.
    pub fn purge_ephem_vec0(&self) -> Result<CheckpointStats, StorageError> {
        let guard = self
            .barrier
            .write()
            .map_err(|_| StorageError::Pool("barrier lock poisoned".to_owned()))?;
        let ephem_guard = guard
            .ephemeral
            .lock()
            .map_err(|_| StorageError::Pool("ephemeral mutex poisoned".to_owned()))?;
        let conn = ephem_guard
            .as_ref()
            .ok_or_else(|| StorageError::Pool("ephemeral connection unavailable".to_owned()))?;
        purge_ephem_vec0_atomic(conn)
    }

    /// Crash-safe copy-to-temp `rekey` on `nuka_vault.db`. Physically drops all reader connections
    /// and writer connection before the atomic swap, then reopens every connection with the new key.
    pub fn rekey_vault(
        &self,
        sqlcipher_vault_kek: &[u8; 32],
        fault: RekeyFaultInjection,
    ) -> Result<RekeyResult, StorageError> {
        let mut guard = self
            .barrier
            .write()
            .map_err(|_| StorageError::Pool("barrier lock poisoned".to_owned()))?;
        let cur_header = guard.header.clone();
        let old_dek = guard.vault_dek.clone();

        *guard
            .vault_interactive_reader
            .lock()
            .map_err(|_| StorageError::Pool("reader mutex poisoned".to_owned()))? = None;
        *guard
            .vault_rag_reader
            .lock()
            .map_err(|_| StorageError::Pool("rag reader mutex poisoned".to_owned()))? = None;

        let vault_path = self.config.vault_path.clone();
        let header_path = self.config.header_path.clone();
        let kek_copy = Zeroizing::new(*sqlcipher_vault_kek);
        let clock = Arc::clone(&self.clock);
        let result_slot: Arc<Mutex<Option<RekeyResult>>> = Arc::new(Mutex::new(None));
        let result_slot_tx = Arc::clone(&result_slot);

        let (reply_tx, reply_rx) = std::sync::mpsc::channel();
        let cmd = WriterCommand::DropAndExecute {
            op: Box::new(move || {
                let res = rekey_vault_copy_to_temp(
                    &vault_path,
                    &header_path,
                    &kek_copy,
                    &cur_header,
                    clock.as_ref(),
                    fault,
                )?;
                let new_dek = open_vault_header_file(&kek_copy, &res.header, None)?;
                let mut slot = result_slot_tx
                    .lock()
                    .map_err(|_| StorageError::Pool("result slot mutex poisoned".to_owned()))?;
                *slot = Some(res);
                Ok(Some(new_dek))
            }),
            reply: reply_tx,
        };
        self.send_cmd_sync(cmd)?;
        let op_res = reply_rx
            .recv()
            .map_err(|_| StorageError::Pool("writer reply dropped".to_owned()))?;

        match op_res {
            Ok(()) => {
                let rekey_res = result_slot
                    .lock()
                    .map_err(|_| StorageError::Pool("result slot mutex poisoned".to_owned()))?
                    .take()
                    .ok_or_else(|| StorageError::Rekey("missing rekey result".to_owned()))?;
                let new_dek = open_vault_header_file(sqlcipher_vault_kek, &rekey_res.header, None)?;
                *guard
                    .vault_interactive_reader
                    .lock()
                    .map_err(|_| StorageError::Pool("reader mutex poisoned".to_owned()))? =
                    Some(open_reader(
                        &self.config.vault_path,
                        &new_dek,
                        ConnectionRole::VaultInteractiveReader,
                    )?);
                *guard
                    .vault_rag_reader
                    .lock()
                    .map_err(|_| StorageError::Pool("rag reader mutex poisoned".to_owned()))? =
                    Some(open_reader(
                        &self.config.vault_path,
                        &new_dek,
                        ConnectionRole::VaultRagReader,
                    )?);
                guard.header = rekey_res.header.clone();
                guard.vault_dek = new_dek;
                Ok(rekey_res)
            }
            Err(e) => {
                if let Ok(r) = open_reader(
                    &self.config.vault_path,
                    &old_dek,
                    ConnectionRole::VaultInteractiveReader,
                ) && let Ok(mut slot) = guard.vault_interactive_reader.lock()
                {
                    *slot = Some(r);
                }
                if let Ok(r) = open_reader(
                    &self.config.vault_path,
                    &old_dek,
                    ConnectionRole::VaultRagReader,
                ) && let Ok(mut slot) = guard.vault_rag_reader.lock()
                {
                    *slot = Some(r);
                }
                Err(e)
            }
        }
    }

    /// Rotates `nuka_ephemeral.db` to a fresh CSPRNG 256-bit key via copy-to-temp `rekey`
    /// and atomically updates the `0600` sibling runtime key file.
    /// On failure before the DB swap completes, performs best-effort reopen of the previous
    /// connection under `old_key` so the pool remains usable.
    pub fn rekey_ephemeral(&self) -> Result<(), StorageError> {
        let mut guard = self
            .barrier
            .write()
            .map_err(|_| StorageError::Pool("barrier lock poisoned".to_owned()))?;
        let old_key = guard.ephemeral_key.clone();
        let new_key = Zeroizing::new(random_bytes::<32>()?);
        *guard
            .ephemeral
            .lock()
            .map_err(|_| StorageError::Pool("ephemeral mutex poisoned".to_owned()))? = None;

        if let Err(e) =
            rekey_ephemeral_copy_to_temp(&self.config.ephemeral_path, &old_key, &new_key)
        {
            // DB swap did not succeed; best-effort restore under old_key.
            if let Ok(conn) = open_reader(
                &self.config.ephemeral_path,
                &old_key,
                ConnectionRole::Ephemeral,
            ) && let Ok(mut slot) = guard.ephemeral.lock()
            {
                *slot = Some(conn);
            }
            guard.ephemeral_key = old_key;
            return Err(e);
        }

        // DB file on disk is now encrypted under `new_key`; keep in-memory key in sync.
        guard.ephemeral_key = new_key.clone();

        if let Err(e) = write_bytes_atomic_0600(
            &ephemeral_key_path(&self.config.ephemeral_path),
            &new_key[..],
        ) {
            if let Ok(conn) = open_reader(
                &self.config.ephemeral_path,
                &new_key,
                ConnectionRole::Ephemeral,
            ) && let Ok(mut slot) = guard.ephemeral.lock()
            {
                *slot = Some(conn);
            }
            return Err(e);
        }

        let reopened = open_reader(
            &self.config.ephemeral_path,
            &new_key,
            ConnectionRole::Ephemeral,
        )?;
        *guard
            .ephemeral
            .lock()
            .map_err(|_| StorageError::Pool("ephemeral mutex poisoned".to_owned()))? =
            Some(reopened);
        Ok(())
    }
}

impl Drop for DualStoragePool {
    fn drop(&mut self) {
        if let Some(tx) = self.writer_tx_high.as_ref() {
            let _ = tx.try_send(WriterCommand::Shutdown);
        }
        // Drop both senders before joining so the writer actor exits even if queues were full.
        drop(self.writer_tx_high.take());
        drop(self.writer_tx_low.take());
        if let Ok(mut slot) = self.writer_thread.lock()
            && let Some(handle) = slot.take()
        {
            let _ = handle.join();
        }
    }
}
