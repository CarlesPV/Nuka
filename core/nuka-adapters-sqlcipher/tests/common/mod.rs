#![allow(dead_code)]
//! Shared deterministic helpers for `nuka-adapters-sqlcipher` Gate 1 TDD tests.
//! Zero wall-clock calls, zero network calls, zero real secrets or PII.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use nuka_adapters_sqlcipher::error::StorageError;
use nuka_adapters_sqlcipher::migrations::{apply_ephemeral_migrations, apply_vault_migrations};
use nuka_adapters_sqlcipher::pragmas::{
    ConnectionRole, apply_after_connect_pragmas, format_rfc3339_utc,
};
use nuka_adapters_sqlcipher::vector_fts::EMBEDDING_DIM;
use nuka_domain::{ScopedUserCtx, TenantId, UserId};
use nuka_infra_common::crypto::aead::{
    AadColumnContext, DekWrapContext, encrypt_column_aead, wrap_dek,
};
use nuka_infra_common::crypto::kdf::{
    derive_app_aead_kek, derive_audit_hmac_key, derive_blind_index_key, derive_seed_512,
    derive_server_ed25519_audit_seed, derive_sqlcipher_dek, derive_sqlcipher_vault_kek,
};
use nuka_ports::{Clock, FakeClock};
use rusqlite::Connection;

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

/// Standard public BIP-39 24-word all-zero entropy test vector (NOT a real secret).
pub const TEST_MNEMONIC_24: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";

/// Fixed deterministic epoch start: 2026-12-25T12:00:00.000Z.
pub const BASE_UNIX_MILLIS: i64 = 1_798_200_000_000;

/// RAII temporary directory using PID + atomic counter (zero `SystemTime::now()`).
pub struct TestTempDir {
    path: PathBuf,
}

impl TestTempDir {
    pub fn new(prefix: &str) -> Self {
        let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("nuka_step4_{prefix}_{pid}_{seq}"));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create RAII temp dir");
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn join(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TestTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

pub fn fake_clock() -> Arc<FakeClock> {
    Arc::new(FakeClock::new(BASE_UNIX_MILLIS))
}

pub fn ts_at(clock: &dyn Clock) -> String {
    format_rfc3339_utc(clock).expect("format deterministic RFC3339 timestamp")
}

pub fn ts_plus(clock: &FakeClock, delta_ms: i64) -> String {
    let tmp = FakeClock::new(clock.now_unix_millis());
    let _ = tmp.advance_millis(delta_ms);
    format_rfc3339_utc(&tmp).expect("format future RFC3339 timestamp")
}

pub fn test_seed_a() -> [u8; 64] {
    derive_seed_512(TEST_MNEMONIC_24, "").expect("derive public test vector seed A")
}

pub fn test_seed_b() -> [u8; 64] {
    derive_seed_512(TEST_MNEMONIC_24, "nuka-rotation-vector-b")
        .expect("derive public test vector seed B")
}

pub fn det_nonce(seed: u8) -> [u8; 12] {
    [seed; 12]
}

pub fn det_key(seed: u8) -> [u8; 32] {
    [seed; 32]
}

pub fn det_embedding(dominant_dim: usize, val: i8) -> [i8; EMBEDDING_DIM] {
    let mut v = [0i8; EMBEDDING_DIM];
    v[dominant_dim % EMBEDDING_DIM] = val;
    v
}

pub fn det_f32_embedding(dominant_dim: usize) -> Vec<f32> {
    let mut v = vec![0.0f32; EMBEDDING_DIM];
    v[dominant_dim % EMBEDDING_DIM] = 1.0f32;
    v
}

pub fn scoped_ctx(tenant: &str, user: &str) -> ScopedUserCtx {
    ScopedUserCtx::new(
        TenantId::new(tenant).expect("valid tenant id"),
        UserId::new(user).expect("valid user id"),
    )
}

pub fn derive_tenant_material(
    seed_512: &[u8; 64],
    tenant_id: &str,
    sqlcipher_epoch: u32,
    audit_epoch: u32,
    blind_ver: u32,
) -> TenantCryptoMaterial {
    let vault_kek = derive_sqlcipher_vault_kek(seed_512, tenant_id).expect("vault kek");
    let sqlcipher_dek = derive_sqlcipher_dek(&vault_kek, tenant_id, sqlcipher_epoch).expect("dek");
    let app_aead_kek = derive_app_aead_kek(seed_512, tenant_id).expect("app aead kek");
    let audit_hmac_key =
        derive_audit_hmac_key(seed_512, tenant_id, audit_epoch).expect("audit hmac");
    let audit_ed25519_seed =
        derive_server_ed25519_audit_seed(seed_512, tenant_id, audit_epoch).expect("audit ed25519");
    let blind_key = derive_blind_index_key(seed_512, tenant_id, blind_ver).expect("blind key");
    TenantCryptoMaterial {
        vault_kek,
        sqlcipher_dek,
        app_aead_kek,
        audit_hmac_key,
        audit_ed25519_seed,
        blind_key,
    }
}

pub struct TenantCryptoMaterial {
    pub vault_kek: [u8; 32],
    pub sqlcipher_dek: [u8; 32],
    pub app_aead_kek: [u8; 32],
    pub audit_hmac_key: [u8; 32],
    pub audit_ed25519_seed: [u8; 32],
    pub blind_key: [u8; 32],
}

pub fn open_fresh_vault_file(path: &Path, key: &[u8; 32]) -> Result<Connection, StorageError> {
    let conn = Connection::open(path)?;
    apply_after_connect_pragmas(&conn, key, ConnectionRole::VaultWriter, true)?;
    apply_vault_migrations(&conn)?;
    Ok(conn)
}

pub fn open_fresh_ephemeral_file(path: &Path, key: &[u8; 32]) -> Result<Connection, StorageError> {
    let conn = Connection::open(path)?;
    apply_after_connect_pragmas(&conn, key, ConnectionRole::Ephemeral, true)?;
    apply_ephemeral_migrations(&conn)?;
    Ok(conn)
}

pub fn open_fresh_dual_in_dir(
    dir: &TestTempDir,
    vault_key: &[u8; 32],
    ephem_key: &[u8; 32],
) -> (Connection, Connection) {
    let vault =
        open_fresh_vault_file(&dir.join("nuka_vault.db"), vault_key).expect("open fresh vault db");
    let ephem = open_fresh_ephemeral_file(&dir.join("nuka_ephemeral.db"), ephem_key)
        .expect("open fresh ephemeral db");
    (vault, ephem)
}

#[allow(clippy::too_many_arguments)]
pub fn seed_tenant_and_owner(
    conn: &Connection,
    tenant_id: &str,
    user_id: &str,
    username_hmac: &str,
    now: &str,
    app_aead_kek: &[u8; 32],
    dek: &[u8; 32],
    nonce_seed: u8,
) {
    let name_enc = encrypt_column_aead(
        dek,
        &det_nonce(nonce_seed),
        &AadColumnContext {
            tenant_id: tenant_id.to_owned(),
            table: "tenants".to_owned(),
            row_id: tenant_id.to_owned(),
            column: "display_name_enc".to_owned(),
            key_version: 1,
        },
        b"Test Tenant",
    )
    .expect("encrypt tenant display_name");
    let user_enc = encrypt_column_aead(
        dek,
        &det_nonce(nonce_seed.wrapping_add(1)),
        &AadColumnContext {
            tenant_id: tenant_id.to_owned(),
            table: "users".to_owned(),
            row_id: user_id.to_owned(),
            column: "display_name_enc".to_owned(),
            key_version: 1,
        },
        b"Test Owner",
    )
    .expect("encrypt user display_name");
    let wrapped_dek = wrap_dek(
        app_aead_kek,
        &det_nonce(nonce_seed.wrapping_add(2)),
        &DekWrapContext {
            tenant_id: tenant_id.to_owned(),
            key_version: 1,
            key_purpose: "AEAD_DEK".to_owned(),
        },
        dek,
    )
    .expect("wrap dek");

    conn.execute(
        "INSERT INTO tenants(id, display_name_enc, created_at) VALUES (?1, ?2, ?3)",
        rusqlite::params![tenant_id, name_enc, now],
    )
    .expect("insert tenant");
    conn.execute(
        "INSERT INTO tenant_keys(tenant_id, key_version, key_purpose, wrapped_dek_enc, kdf_params_json, created_at)
         VALUES (?1, 1, 'AEAD_DEK', ?2, '{\"alg\":\"hkdf-sha256\"}', ?3)",
        rusqlite::params![tenant_id, wrapped_dek, now],
    )
    .expect("insert tenant_key AEAD_DEK");
    conn.execute(
        "INSERT INTO users(id, tenant_id, username_hmac, display_name_enc, role, active, created_at)
         VALUES (?1, ?2, ?3, ?4, 'OWNER', 1, ?5)",
        rusqlite::params![user_id, tenant_id, username_hmac, user_enc, now],
    )
    .expect("insert owner user");
}

pub fn count_tables(conn: &Connection) -> i64 {
    conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master
         WHERE type = 'table'
           AND name NOT LIKE 'sqlite_%'
           AND name NOT LIKE 'vec_rag_chunks_%'
           AND name NOT LIKE 'fts_rag_chunks_%'
           AND name NOT LIKE 'ephem_vec_rag_chunks_%'
           AND name NOT LIKE 'ephem_fts_rag_chunks_%'",
        [],
        |r| r.get(0),
    )
    .expect("count user tables")
}

pub fn scan_bytes_for_sentinel(dir: &Path, sentinel: &[u8]) -> Vec<String> {
    let mut hits = Vec::new();
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return hits,
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if (name.ends_with(".db")
            || name.ends_with("-wal")
            || name.ends_with("-shm")
            || name.ends_with("-journal"))
            && let Ok(bytes) = std::fs::read(&p)
            && bytes.windows(sentinel.len()).any(|w| w == sentinel)
        {
            hits.push(name.to_owned());
        }
    }
    hits
}
