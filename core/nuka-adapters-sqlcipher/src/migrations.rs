//! Embedded SQL migrations (`0001_vault_schema.sql` & `0001_ephemeral_schema.sql`),
//! version-skew validation, and startup integrity / crash recovery checks.

use std::collections::BTreeSet;

use rusqlite::{Connection, params};

use crate::error::StorageError;
use crate::vector_fts::verify_fts5_integrity;

/// Frozen schema version for both `nuka_vault.db` and `nuka_ephemeral.db`.
pub const SCHEMA_USER_VERSION: i32 = 1;

/// Embedded DDL for `nuka_vault.db` (21 tables + 2 virtual tables, 15 triggers, 22 indexes).
pub const VAULT_MIGRATION_0001: &str = include_str!("../migrations/0001_vault_schema.sql");

/// Embedded DDL for `nuka_ephemeral.db` (6 tables + 2 virtual tables, 4 triggers, 12 indexes).
pub const EPHEMERAL_MIGRATION_0001: &str = include_str!("../migrations/0001_ephemeral_schema.sql");

/// All 15 mandatory triggers required in `nuka_vault.db`.
pub const REQUIRED_VAULT_TRIGGERS: &[&str] = &[
    "trg_users_keep_last_owner_update",
    "trg_users_keep_last_owner_delete",
    "trg_conversations_no_taint_downgrade",
    "trg_messages_no_taint_downgrade",
    "trg_documents_no_taint_downgrade",
    "trg_documents_no_classification_downgrade",
    "trg_rag_chunks_no_update",
    "trg_rag_chunks_after_delete",
    "trg_action_queue_no_taint_downgrade",
    "trg_action_queue_reconcile_from_unknown",
    "trg_conversations_before_delete",
    "trg_audit_epoch_seals_no_update",
    "trg_audit_epoch_seals_no_delete",
    "trg_security_audit_logs_no_update",
    "trg_security_audit_logs_delete_only_purged",
];

/// All 4 mandatory triggers required in `nuka_ephemeral.db`.
pub const REQUIRED_EPHEMERAL_TRIGGERS: &[&str] = &[
    "trg_ephem_rag_chunks_no_update",
    "trg_ephem_rag_chunks_after_delete",
    "trg_ephem_action_queue_reconcile_from_unknown",
    "trg_ephem_conversations_before_delete",
];

/// Report returned by startup integrity and crash-recovery checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupIntegrityReport {
    pub vault_triggers_ok: bool,
    pub ephemeral_triggers_ok: bool,
    pub vault_fts_ok: bool,
    pub ephemeral_fts_ok: bool,
    pub recovered_spillover_committed: usize,
    pub recovered_spillover_aborted: usize,
    pub recovered_l3_unknown_outcome: usize,
    pub orphan_consent_job_ids: Vec<String>,
}

fn read_user_version(conn: &Connection) -> Result<i32, StorageError> {
    Ok(conn.query_row("PRAGMA user_version;", [], |r| r.get(0))?)
}

fn apply_migration_idempotent(conn: &Connection, sql: &str) -> Result<(), StorageError> {
    let ver = read_user_version(conn)?;
    if ver == SCHEMA_USER_VERSION {
        return Ok(());
    }
    if ver > SCHEMA_USER_VERSION {
        return Err(StorageError::Integrity(format!(
            "database user_version {ver} is newer than supported {SCHEMA_USER_VERSION}"
        )));
    }
    // `auto_vacuum = INCREMENTAL` must execute outside a transaction before any table is created.
    conn.execute_batch("PRAGMA auto_vacuum = INCREMENTAL;")?;
    let tx = conn.unchecked_transaction()?;
    tx.execute_batch(sql)?;
    tx.execute_batch(&format!("PRAGMA user_version = {SCHEMA_USER_VERSION};"))?;
    tx.commit()?;
    Ok(())
}

/// Applies `0001_vault_schema.sql` transactionally and idempotently.
pub fn apply_vault_migrations(conn: &Connection) -> Result<(), StorageError> {
    #[cfg(feature = "sqlite-vec")]
    crate::ffi::register_sqlite_vec_extension()?;
    apply_migration_idempotent(conn, VAULT_MIGRATION_0001)
}

/// Applies `0001_ephemeral_schema.sql` transactionally and idempotently.
pub fn apply_ephemeral_migrations(conn: &Connection) -> Result<(), StorageError> {
    #[cfg(feature = "sqlite-vec")]
    crate::ffi::register_sqlite_vec_extension()?;
    apply_migration_idempotent(conn, EPHEMERAL_MIGRATION_0001)
}

/// Fails closed if `vault` and `ephemeral` schema versions diverge or differ from `SCHEMA_USER_VERSION`.
pub fn verify_schema_version_skew(
    vault_conn: &Connection,
    ephem_conn: &Connection,
) -> Result<(), StorageError> {
    let vault = read_user_version(vault_conn)?;
    let ephemeral = read_user_version(ephem_conn)?;
    if vault != ephemeral || vault != SCHEMA_USER_VERSION {
        return Err(StorageError::SchemaVersionSkew { vault, ephemeral });
    }
    Ok(())
}

fn check_required_triggers(
    conn: &Connection,
    required: &[&str],
) -> Result<(bool, Vec<String>), StorageError> {
    let mut stmt = conn.prepare("SELECT name FROM sqlite_master WHERE type = 'trigger';")?;
    let present: BTreeSet<String> = stmt
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<BTreeSet<_>>>()?;
    let missing: Vec<String> = required
        .iter()
        .filter(|name| !present.contains(**name))
        .map(|name| (*name).to_owned())
        .collect();
    Ok((missing.is_empty(), missing))
}

/// Verifies triggers, FTS5 integrity, recovers `messages.spillover_state = 'PENDING'`,
/// and detects orphaned `ephem_async_jobs.consent_record_id` references across DBs.
pub fn verify_startup_integrity(
    vault_conn: &Connection,
    ephem_conn: &Connection,
) -> Result<StartupIntegrityReport, StorageError> {
    verify_schema_version_skew(vault_conn, ephem_conn)?;

    let (vault_triggers_ok, missing_v) =
        check_required_triggers(vault_conn, REQUIRED_VAULT_TRIGGERS)?;
    let (ephemeral_triggers_ok, missing_e) =
        check_required_triggers(ephem_conn, REQUIRED_EPHEMERAL_TRIGGERS)?;
    if !vault_triggers_ok || !ephemeral_triggers_ok {
        return Err(StorageError::Integrity(format!(
            "missing triggers: vault={missing_v:?}, ephemeral={missing_e:?}"
        )));
    }

    let vault_fts_ok = verify_fts5_integrity(vault_conn, "fts_rag_chunks").is_ok();
    let ephemeral_fts_ok = verify_fts5_integrity(ephem_conn, "ephem_fts_rag_chunks").is_ok();

    // Recover interrupted Taint Spillover markers preserving `is_tainted = 1`.
    let pending_rows: Vec<(String, String, String)> = {
        let mut stmt = vault_conn.prepare(
            "SELECT id, tenant_id, conversation_id FROM messages
             WHERE role = 'system_marker' AND spillover_state = 'PENDING';",
        )?;
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };

    let mut recovered_spillover_committed = 0usize;
    let mut recovered_spillover_aborted = 0usize;
    for (msg_id, tenant_id, conv_id) in pending_rows {
        let exists_in_ephem: i64 = ephem_conn.query_row(
            "SELECT COUNT(*) FROM ephem_conversations WHERE tenant_id = ?1 AND id = ?2;",
            params![tenant_id, conv_id],
            |r| r.get(0),
        )?;
        if exists_in_ephem > 0 {
            vault_conn.execute(
                "UPDATE messages SET spillover_state = 'COMMITTED', is_tainted = 1
                 WHERE id = ?1 AND tenant_id = ?2;",
                params![msg_id, tenant_id],
            )?;
            recovered_spillover_committed += 1;
        } else {
            vault_conn.execute(
                "UPDATE messages SET spillover_state = 'ABORTED_CRASH', is_tainted = 1
                 WHERE id = ?1 AND tenant_id = ?2;",
                params![msg_id, tenant_id],
            )?;
            recovered_spillover_aborted += 1;
        }
    }

    // Detect orphan `ephem_async_jobs.consent_record_id` referencing missing `vault.meeting_consent_records`.
    let jobs_with_consent: Vec<(String, String, String)> = {
        let mut stmt = ephem_conn.prepare(
            "SELECT id, tenant_id, consent_record_id FROM ephem_async_jobs
             WHERE consent_record_id IS NOT NULL ORDER BY id ASC;",
        )?;
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };

    let mut orphan_consent_job_ids = Vec::new();
    for (job_id, tenant_id, consent_id) in jobs_with_consent {
        let exists: i64 = vault_conn.query_row(
            "SELECT COUNT(*) FROM meeting_consent_records WHERE tenant_id = ?1 AND id = ?2;",
            params![tenant_id, consent_id],
            |r| r.get(0),
        )?;
        if exists == 0 {
            orphan_consent_job_ids.push(job_id);
        }
    }

    let recovered_l3_unknown_outcome =
        crate::l3_store::recover_all_executing_l3_in_conns(vault_conn, ephem_conn)?;

    Ok(StartupIntegrityReport {
        vault_triggers_ok,
        ephemeral_triggers_ok,
        vault_fts_ok,
        ephemeral_fts_ok,
        recovered_spillover_committed,
        recovered_spillover_aborted,
        recovered_l3_unknown_outcome,
        orphan_consent_job_ids,
    })
}
