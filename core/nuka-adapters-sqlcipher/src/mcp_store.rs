//! Encrypted persistence for Dual MCP registry (`mcp_servers_registry`) and
//! isolated L3 broker credentials (`l3_broker_credentials`) (F1B Step 2B, ADR-010, RNF-10).
//!
//! Security & determinism invariants:
//! - `#![deny(unsafe_code)]` (crate-level), zero wall-clock calls (`nuka_ports::Clock` only),
//!   zero SQL clock functions, zero `unwrap()`/`expect()` in production code.
//! - `endpoint_or_cmd_enc` and `credentials_enc` are encrypted with AES-256-GCM using the
//!   tenant's active `AEAD_DEK` (unwrapped via `derive_app_aead_kek(seed_512, tenant_id)`),
//!   canonical `nuka-aad-v1\0` `AadColumnContext` matching `reencrypt.rs`, and a fresh
//!   12-byte CSPRNG nonce (`ring::rand::SystemRandom`).
//! - Decryption resolves the `AEAD_DEK` matching each row's `key_version` so `REENCRYPT_ALL`
//!   remains 100% compatible across key rotations.
//! - `mcp_servers_registry` writes enforce `OWNER`/`ADMIN` RBAC and strict tenant isolation.
//! - `l3_broker_credentials` enforces Barrier 5 `(tenant_id, owner_user_id)` isolation on
//!   reads, overwrites, listings, and deletes; plaintext secrets are held only in `Zeroizing`.
//! - `freeze_mcp_server_on_pin_fail` atomically disables the server (`enabled = 0`) and
//!   appends a 0-PII `MCP_PIN_FAIL` audit event in the same `BEGIN IMMEDIATE` transaction.

use std::collections::BTreeMap;
use std::fmt;

use nuka_domain::autonomy::UserRole;
use nuka_domain::jcs::parse_json_no_float;
use nuka_domain::{DomainError, ScopedUserCtx};
use nuka_infra_common::crypto::aead::{
    AadColumnContext, DekWrapContext, decrypt_column_aead, encrypt_column_aead, unwrap_dek,
};
use nuka_infra_common::crypto::kdf::derive_app_aead_kek;
use nuka_ports::{Clock, FakeClock};
use ring::rand::{SecureRandom, SystemRandom};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::json;
use zeroize::Zeroizing;

use crate::audit::append_typed_audit_event_in_conn;
use crate::error::StorageError;
use crate::pool::DualStoragePool;
use crate::pragmas::format_rfc3339_utc;

const MCP_TABLE: &str = "mcp_servers_registry";
const MCP_ENDPOINT_COL: &str = "endpoint_or_cmd_enc";
const L3_CRED_TABLE: &str = "l3_broker_credentials";
const L3_CRED_COL: &str = "credentials_enc";
const ALLOWED_TRANSPORTS: &[&str] = &["stdio_sandboxed", "streamable_http_broker"];
const MAX_REASON_LEN: usize = 128;
const DEFAULT_PIN_FAIL_REASON: &str = "pin_verification_failed";

/// Input payload for inserting or updating an MCP server registration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpsertMcpServerInput {
    pub id: String,
    pub tenant_id: String,
    pub pack_name: String,
    pub capability_type: String,
    pub semver: String,
    pub transport: String,
    pub endpoint_or_cmd: String,
    pub artifact_sha256: String,
    pub server_capabilities_sha256: String,
    pub manifest_sha256: String,
    pub sandbox_profile_json: String,
    pub tools_policy_json: String,
    pub enabled: bool,
}

/// Decrypted record from `mcp_servers_registry`.
#[derive(Clone, PartialEq, Eq)]
pub struct McpServerRecord {
    pub id: String,
    pub tenant_id: String,
    pub pack_name: String,
    pub capability_type: String,
    pub semver: String,
    pub transport: String,
    pub endpoint_or_cmd: String,
    pub artifact_sha256: String,
    pub server_capabilities_sha256: String,
    pub manifest_sha256: String,
    pub sandbox_profile_json: String,
    pub tools_policy_json: String,
    pub key_version: u32,
    pub enabled: bool,
    pub updated_at: String,
}

impl fmt::Debug for McpServerRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("McpServerRecord")
            .field("id", &self.id)
            .field("tenant_id", &self.tenant_id)
            .field("pack_name", &self.pack_name)
            .field("capability_type", &self.capability_type)
            .field("semver", &self.semver)
            .field("transport", &self.transport)
            .field("endpoint_or_cmd", &"[REDACTED]")
            .field("artifact_sha256", &self.artifact_sha256)
            .field(
                "server_capabilities_sha256",
                &self.server_capabilities_sha256,
            )
            .field("manifest_sha256", &self.manifest_sha256)
            .field("key_version", &self.key_version)
            .field("enabled", &self.enabled)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

/// Non-secret metadata for an isolated L3 broker credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct L3BrokerCredentialMeta {
    pub id: String,
    pub tenant_id: String,
    pub owner_user_id: String,
    pub provider_scope: String,
    pub key_version: u32,
    pub rotated_at: Option<String>,
    pub created_at: String,
}

/// Decrypted L3 broker credential record; secret material is zeroized on drop and redacted in `Debug`.
pub struct L3BrokerCredentialRecord {
    pub meta: L3BrokerCredentialMeta,
    pub secret_bytes: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for L3BrokerCredentialRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("L3BrokerCredentialRecord")
            .field("meta", &self.meta)
            .field("secret_bytes", &"[REDACTED]")
            .finish()
    }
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

fn validate_non_empty(value: &str, field: &str) -> Result<(), StorageError> {
    if value.trim().is_empty() {
        return Err(StorageError::InvalidArgument(format!(
            "{field} must be non-empty"
        )));
    }
    Ok(())
}

fn validate_sha256_lower_hex(value: &str, field: &str) -> Result<(), StorageError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(StorageError::InvalidArgument(format!(
            "{field} must be 64 lowercase hexadecimal characters"
        )));
    }
    Ok(())
}

fn validate_transport(transport: &str) -> Result<(), StorageError> {
    if ALLOWED_TRANSPORTS.contains(&transport) {
        Ok(())
    } else {
        Err(StorageError::InvalidArgument(format!(
            "unsupported MCP transport `{transport}`"
        )))
    }
}

fn sanitize_reason_0pii(reason: &str) -> String {
    let sanitized: String = reason
        .trim()
        .chars()
        .take(MAX_REASON_LEN)
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':'))
        .collect();
    if sanitized.is_empty() {
        DEFAULT_PIN_FAIL_REASON.to_owned()
    } else {
        sanitized
    }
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

fn require_active_user(
    conn: &Connection,
    tenant_id: &str,
    user_id: &str,
) -> Result<UserRole, StorageError> {
    let row: Option<(String, i64)> = conn
        .query_row(
            "SELECT role, active FROM users WHERE tenant_id = ?1 AND id = ?2;",
            params![tenant_id, user_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    match row {
        Some((role_str, 1)) => parse_user_role(&role_str),
        _ => Err(StorageError::Domain(DomainError::Forbidden(
            "user not found or inactive in tenant".to_owned(),
        ))),
    }
}

fn require_owner_or_admin(
    conn: &Connection,
    tenant_id: &str,
    user_id: &str,
) -> Result<UserRole, StorageError> {
    let role = require_active_user(conn, tenant_id, user_id)?;
    match role {
        UserRole::Owner | UserRole::Admin => Ok(role),
        UserRole::Member | UserRole::Auditor => Err(StorageError::Domain(DomainError::Forbidden(
            "OWNER or ADMIN role required to manage MCP servers".to_owned(),
        ))),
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
    let dek = load_aead_dek_by_version(conn, tenant_id, app_aead_kek, active_kv)?;
    Ok((active_kv, dek))
}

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

fn decrypt_mcp_row(
    conn: &Connection,
    tenant_id: &str,
    app_aead_kek: &[u8; 32],
    dek_cache: &mut BTreeMap<u32, Zeroizing<[u8; 32]>>,
    raw: RawMcpServerRow,
) -> Result<McpServerRecord, StorageError> {
    let key_version = parse_key_version(raw.key_version_raw)?;
    if let std::collections::btree_map::Entry::Vacant(e) = dek_cache.entry(key_version) {
        let dek = load_aead_dek_by_version(conn, tenant_id, app_aead_kek, key_version)?;
        e.insert(dek);
    }
    let dek = dek_cache
        .get(&key_version)
        .ok_or_else(|| StorageError::Integrity("DEK cache lookup failed".to_owned()))?;
    let aad = AadColumnContext {
        tenant_id: tenant_id.to_owned(),
        table: MCP_TABLE.to_owned(),
        row_id: raw.id.clone(),
        column: MCP_ENDPOINT_COL.to_owned(),
        key_version,
    };
    let pt = Zeroizing::new(decrypt_column_aead(dek, &aad, &raw.endpoint_or_cmd_enc)?);
    let endpoint_or_cmd = std::str::from_utf8(&pt)
        .map_err(|_| {
            StorageError::Integrity(format!(
                "non-UTF-8 plaintext in {MCP_TABLE}.{MCP_ENDPOINT_COL} for `{}`",
                raw.id
            ))
        })?
        .to_owned();

    Ok(McpServerRecord {
        id: raw.id,
        tenant_id: raw.tenant_id,
        pack_name: raw.pack_name,
        capability_type: raw.capability_type,
        semver: raw.semver,
        transport: raw.transport,
        endpoint_or_cmd,
        artifact_sha256: raw.artifact_sha256,
        server_capabilities_sha256: raw.server_capabilities_sha256,
        manifest_sha256: raw.manifest_sha256,
        sandbox_profile_json: raw.sandbox_profile_json,
        tools_policy_json: raw.tools_policy_json,
        key_version,
        enabled: raw.enabled_raw != 0,
        updated_at: raw.updated_at,
    })
}

struct RawMcpServerRow {
    id: String,
    tenant_id: String,
    pack_name: String,
    capability_type: String,
    semver: String,
    transport: String,
    endpoint_or_cmd_enc: Vec<u8>,
    artifact_sha256: String,
    server_capabilities_sha256: String,
    manifest_sha256: String,
    sandbox_profile_json: String,
    tools_policy_json: String,
    key_version_raw: i64,
    enabled_raw: i64,
    updated_at: String,
}

fn map_raw_mcp_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<RawMcpServerRow> {
    Ok(RawMcpServerRow {
        id: r.get(0)?,
        tenant_id: r.get(1)?,
        pack_name: r.get(2)?,
        capability_type: r.get(3)?,
        semver: r.get(4)?,
        transport: r.get(5)?,
        endpoint_or_cmd_enc: r.get(6)?,
        artifact_sha256: r.get(7)?,
        server_capabilities_sha256: r.get(8)?,
        manifest_sha256: r.get(9)?,
        sandbox_profile_json: r.get(10)?,
        tools_policy_json: r.get(11)?,
        key_version_raw: r.get(12)?,
        enabled_raw: r.get(13)?,
        updated_at: r.get(14)?,
    })
}

fn load_mcp_server_in_conn(
    conn: &Connection,
    tenant_id: &str,
    server_id: &str,
    app_aead_kek: &[u8; 32],
) -> Result<Option<McpServerRecord>, StorageError> {
    let raw = conn
        .query_row(
            "SELECT id, tenant_id, pack_name, capability_type, semver, transport,
                    endpoint_or_cmd_enc, artifact_sha256, server_capabilities_sha256,
                    manifest_sha256, sandbox_profile_json, tools_policy_json,
                    key_version, enabled, updated_at
             FROM mcp_servers_registry
             WHERE tenant_id = ?1 AND id = ?2;",
            params![tenant_id, server_id],
            map_raw_mcp_row,
        )
        .optional()?;
    let Some(row) = raw else {
        return Ok(None);
    };
    let mut cache = BTreeMap::new();
    decrypt_mcp_row(conn, tenant_id, app_aead_kek, &mut cache, row).map(Some)
}

/// Inserts or updates a tenant-scoped MCP server entry with AEAD-encrypted `endpoint_or_cmd_enc`.
/// Enforces `OWNER`/`ADMIN` RBAC, triple-pin SHA-256 format, transport allowlist, and zero-float
/// `tools_policy_json`. Rejects cross-tenant overwrites fail-closed.
pub fn upsert_mcp_server(
    pool: &DualStoragePool,
    seed_512: &[u8; 64],
    ctx: &ScopedUserCtx,
    input: &UpsertMcpServerInput,
    clock: &dyn Clock,
) -> Result<McpServerRecord, StorageError> {
    let tenant_id = ctx.tenant_id().as_str().to_owned();
    let user_id = ctx.owner_user_id().as_str().to_owned();
    if input.tenant_id != tenant_id {
        return Err(StorageError::Domain(DomainError::Forbidden(
            "input tenant_id does not match caller context".to_owned(),
        )));
    }
    validate_non_empty(&input.id, "id")?;
    validate_non_empty(&input.pack_name, "pack_name")?;
    validate_non_empty(&input.capability_type, "capability_type")?;
    validate_non_empty(&input.semver, "semver")?;
    validate_non_empty(&input.endpoint_or_cmd, "endpoint_or_cmd")?;
    validate_transport(&input.transport)?;
    validate_sha256_lower_hex(&input.artifact_sha256, "artifact_sha256")?;
    validate_sha256_lower_hex(
        &input.server_capabilities_sha256,
        "server_capabilities_sha256",
    )?;
    validate_sha256_lower_hex(&input.manifest_sha256, "manifest_sha256")?;
    let _: serde_json::Value = serde_json::from_str(&input.sandbox_profile_json)?;
    let _ = parse_json_no_float(&input.tools_policy_json).map_err(StorageError::Domain)?;

    let now = format_rfc3339_utc(clock)?;
    let app_aead_kek = Zeroizing::new(derive_app_aead_kek(seed_512, &tenant_id)?);
    let inp = input.clone();

    pool.write_high_priority_sync(move |conn| {
        run_in_immediate_tx(conn, |c| {
            let _role = require_owner_or_admin(c, &tenant_id, &user_id)?;

            let existing_tenant: Option<String> = c
                .query_row(
                    "SELECT tenant_id FROM mcp_servers_registry WHERE id = ?1;",
                    params![inp.id],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(ref existing) = existing_tenant
                && existing != &tenant_id
            {
                return Err(StorageError::Domain(DomainError::Forbidden(
                    "mcp server id belongs to another tenant".to_owned(),
                )));
            }

            let (active_kv, dek) = load_active_aead_dek(c, &tenant_id, &app_aead_kek)?;
            let nonce = random_nonce_12()?;
            let aad = AadColumnContext {
                tenant_id: tenant_id.clone(),
                table: MCP_TABLE.to_owned(),
                row_id: inp.id.clone(),
                column: MCP_ENDPOINT_COL.to_owned(),
                key_version: active_kv,
            };
            let endpoint_enc =
                encrypt_column_aead(&dek, &nonce, &aad, inp.endpoint_or_cmd.as_bytes())?;
            let enabled_int: i64 = if inp.enabled { 1 } else { 0 };

            if existing_tenant.is_some() {
                c.execute(
                    "UPDATE mcp_servers_registry
                     SET pack_name = ?1,
                         capability_type = ?2,
                         semver = ?3,
                         transport = ?4,
                         endpoint_or_cmd_enc = ?5,
                         artifact_sha256 = ?6,
                         server_capabilities_sha256 = ?7,
                         manifest_sha256 = ?8,
                         sandbox_profile_json = ?9,
                         tools_policy_json = ?10,
                         key_version = ?11,
                         enabled = ?12,
                         updated_at = ?13
                     WHERE tenant_id = ?14 AND id = ?15;",
                    params![
                        inp.pack_name,
                        inp.capability_type,
                        inp.semver,
                        inp.transport,
                        endpoint_enc,
                        inp.artifact_sha256,
                        inp.server_capabilities_sha256,
                        inp.manifest_sha256,
                        inp.sandbox_profile_json,
                        inp.tools_policy_json,
                        i64::from(active_kv),
                        enabled_int,
                        now,
                        tenant_id,
                        inp.id,
                    ],
                )?;
            } else {
                c.execute(
                    "INSERT INTO mcp_servers_registry(
                        id, tenant_id, pack_name, capability_type, semver, transport,
                        endpoint_or_cmd_enc, artifact_sha256, server_capabilities_sha256,
                        manifest_sha256, sandbox_profile_json, tools_policy_json,
                        key_version, enabled, updated_at
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15);",
                    params![
                        inp.id,
                        tenant_id,
                        inp.pack_name,
                        inp.capability_type,
                        inp.semver,
                        inp.transport,
                        endpoint_enc,
                        inp.artifact_sha256,
                        inp.server_capabilities_sha256,
                        inp.manifest_sha256,
                        inp.sandbox_profile_json,
                        inp.tools_policy_json,
                        i64::from(active_kv),
                        enabled_int,
                        now,
                    ],
                )?;
            }

            Ok(McpServerRecord {
                id: inp.id,
                tenant_id,
                pack_name: inp.pack_name,
                capability_type: inp.capability_type,
                semver: inp.semver,
                transport: inp.transport,
                endpoint_or_cmd: inp.endpoint_or_cmd,
                artifact_sha256: inp.artifact_sha256,
                server_capabilities_sha256: inp.server_capabilities_sha256,
                manifest_sha256: inp.manifest_sha256,
                sandbox_profile_json: inp.sandbox_profile_json,
                tools_policy_json: inp.tools_policy_json,
                key_version: active_kv,
                enabled: inp.enabled,
                updated_at: now,
            })
        })
    })
}

/// Fetches a single MCP server record strictly scoped to `ctx.tenant_id()`.
pub fn get_mcp_server_scoped(
    pool: &DualStoragePool,
    seed_512: &[u8; 64],
    ctx: &ScopedUserCtx,
    server_id: &str,
) -> Result<Option<McpServerRecord>, StorageError> {
    validate_non_empty(server_id, "server_id")?;
    let tenant_id = ctx.tenant_id().as_str().to_owned();
    let sid = server_id.to_owned();
    let app_aead_kek = Zeroizing::new(derive_app_aead_kek(seed_512, &tenant_id)?);

    pool.read_vault_interactive(move |conn| {
        load_mcp_server_in_conn(conn, &tenant_id, &sid, &app_aead_kek)
    })
}

/// Lists all MCP server records strictly scoped to `ctx.tenant_id()`.
pub fn list_mcp_servers_scoped(
    pool: &DualStoragePool,
    seed_512: &[u8; 64],
    ctx: &ScopedUserCtx,
) -> Result<Vec<McpServerRecord>, StorageError> {
    let tenant_id = ctx.tenant_id().as_str().to_owned();
    let app_aead_kek = Zeroizing::new(derive_app_aead_kek(seed_512, &tenant_id)?);

    pool.read_vault_interactive(move |conn| {
        let mut stmt = conn.prepare(
            "SELECT id, tenant_id, pack_name, capability_type, semver, transport,
                    endpoint_or_cmd_enc, artifact_sha256, server_capabilities_sha256,
                    manifest_sha256, sandbox_profile_json, tools_policy_json,
                    key_version, enabled, updated_at
             FROM mcp_servers_registry
             WHERE tenant_id = ?1
             ORDER BY pack_name ASC, id ASC;",
        )?;
        let rows: Vec<RawMcpServerRow> = stmt
            .query_map(params![tenant_id], map_raw_mcp_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;

        let mut dek_cache = BTreeMap::new();
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(decrypt_mcp_row(
                conn,
                &tenant_id,
                &app_aead_kek,
                &mut dek_cache,
                row,
            )?);
        }
        Ok(out)
    })
}

/// Enables or disables a tenant-scoped MCP server entry. Requires `OWNER` or `ADMIN` role.
pub fn set_mcp_server_enabled(
    pool: &DualStoragePool,
    seed_512: &[u8; 64],
    ctx: &ScopedUserCtx,
    server_id: &str,
    enabled: bool,
    clock: &dyn Clock,
) -> Result<McpServerRecord, StorageError> {
    validate_non_empty(server_id, "server_id")?;
    let tenant_id = ctx.tenant_id().as_str().to_owned();
    let user_id = ctx.owner_user_id().as_str().to_owned();
    let sid = server_id.to_owned();
    let now = format_rfc3339_utc(clock)?;
    let app_aead_kek = Zeroizing::new(derive_app_aead_kek(seed_512, &tenant_id)?);

    pool.write_high_priority_sync(move |conn| {
        run_in_immediate_tx(conn, |c| {
            let _role = require_owner_or_admin(c, &tenant_id, &user_id)?;
            let enabled_int: i64 = if enabled { 1 } else { 0 };
            let updated = c.execute(
                "UPDATE mcp_servers_registry
                 SET enabled = ?1, updated_at = ?2
                 WHERE tenant_id = ?3 AND id = ?4;",
                params![enabled_int, now, tenant_id, sid],
            )?;
            if updated != 1 {
                return Err(StorageError::Domain(DomainError::Forbidden(
                    "mcp server not found in tenant".to_owned(),
                )));
            }
            load_mcp_server_in_conn(c, &tenant_id, &sid, &app_aead_kek)?.ok_or_else(|| {
                StorageError::Integrity(format!("mcp server `{sid}` missing after update"))
            })
        })
    })
}

/// Aggregates runtime pack states (`pack_name -> bool`) for `tenant_id`.
/// A pack is `true` if any registered server for that pack is enabled, else `false`.
pub fn list_pack_runtime_states(
    pool: &DualStoragePool,
    tenant_id: &str,
) -> Result<BTreeMap<String, bool>, StorageError> {
    validate_non_empty(tenant_id, "tenant_id")?;
    let tenant = tenant_id.to_owned();

    pool.read_vault_interactive(move |conn| {
        let mut stmt = conn.prepare(
            "SELECT pack_name, MAX(enabled)
             FROM mcp_servers_registry
             WHERE tenant_id = ?1
             GROUP BY pack_name
             ORDER BY pack_name ASC;",
        )?;
        let rows: Vec<(String, i64)> = stmt
            .query_map(params![tenant], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut map = BTreeMap::new();
        for (pack_name, max_enabled) in rows {
            map.insert(pack_name, max_enabled != 0);
        }
        Ok(map)
    })
}

/// Atomically freezes an MCP server (`enabled = 0`) upon pin verification failure and
/// appends a 0-PII `MCP_PIN_FAIL` event to `security_audit_logs` in the same transaction.
pub fn freeze_mcp_server_on_pin_fail(
    pool: &DualStoragePool,
    seed_512: &[u8; 64],
    tenant_id: &str,
    server_id: &str,
    reason_0pii: &str,
    clock: &dyn Clock,
) -> Result<(), StorageError> {
    validate_non_empty(tenant_id, "tenant_id")?;
    validate_non_empty(server_id, "server_id")?;
    let sanitized_reason = sanitize_reason_0pii(reason_0pii);
    let now_ms = clock.now_unix_millis();
    let now = format_rfc3339_utc(clock)?;
    let tenant = tenant_id.to_owned();
    let sid = server_id.to_owned();
    let seed_copy = Zeroizing::new(*seed_512);

    pool.write_high_priority_sync(move |conn| {
        let fixed_clock = FakeClock::new(now_ms);
        run_in_immediate_tx(conn, |c| {
            let updated = c.execute(
                "UPDATE mcp_servers_registry
                 SET enabled = 0, updated_at = ?1
                 WHERE tenant_id = ?2 AND id = ?3;",
                params![now, tenant, sid],
            )?;
            if updated != 1 {
                return Err(StorageError::Domain(DomainError::Forbidden(
                    "mcp server not found in tenant".to_owned(),
                )));
            }

            let meta = json!({
                "server_id": sid,
                "reason_code": sanitized_reason,
            })
            .to_string();
            append_typed_audit_event_in_conn(
                c,
                &tenant,
                "MCP_PIN_FAIL",
                Some("L2"),
                &meta,
                &seed_copy,
                &fixed_clock,
            )?;
            Ok(())
        })
    })
}

/// Inserts or rotates an isolated L3 broker credential scoped strictly to `(tenant_id, owner_user_id)`.
/// Rejects attempts by another user or tenant to overwrite an existing credential ID (Barrier 5).
pub fn upsert_l3_credential(
    pool: &DualStoragePool,
    seed_512: &[u8; 64],
    ctx: &ScopedUserCtx,
    credential_id: &str,
    provider_scope: &str,
    credentials_plaintext: &[u8],
    clock: &dyn Clock,
) -> Result<L3BrokerCredentialMeta, StorageError> {
    validate_non_empty(credential_id, "credential_id")?;
    validate_non_empty(provider_scope, "provider_scope")?;
    if credentials_plaintext.is_empty() {
        return Err(StorageError::InvalidArgument(
            "credentials_plaintext must be non-empty".to_owned(),
        ));
    }

    let tenant_id = ctx.tenant_id().as_str().to_owned();
    let owner_user_id = ctx.owner_user_id().as_str().to_owned();
    let cred_id = credential_id.to_owned();
    let scope = provider_scope.to_owned();
    let plaintext = Zeroizing::new(credentials_plaintext.to_vec());
    let now = format_rfc3339_utc(clock)?;
    let app_aead_kek = Zeroizing::new(derive_app_aead_kek(seed_512, &tenant_id)?);

    pool.write_high_priority_sync(move |conn| {
        run_in_immediate_tx(conn, |c| {
            let _role = require_active_user(c, &tenant_id, &owner_user_id)?;

            let existing: Option<(String, String, String)> = c
                .query_row(
                    "SELECT tenant_id, owner_user_id, created_at
                     FROM l3_broker_credentials
                     WHERE id = ?1;",
                    params![cred_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            if let Some((ref ex_tenant, ref ex_owner, _)) = existing
                && (ex_tenant != &tenant_id || ex_owner != &owner_user_id)
            {
                return Err(StorageError::Domain(DomainError::Forbidden(
                    "l3 broker credential id belongs to another owner or tenant".to_owned(),
                )));
            }

            let (active_kv, dek) = load_active_aead_dek(c, &tenant_id, &app_aead_kek)?;
            let nonce = random_nonce_12()?;
            let aad = AadColumnContext {
                tenant_id: tenant_id.clone(),
                table: L3_CRED_TABLE.to_owned(),
                row_id: cred_id.clone(),
                column: L3_CRED_COL.to_owned(),
                key_version: active_kv,
            };
            let credentials_enc = encrypt_column_aead(&dek, &nonce, &aad, &plaintext)?;

            let (rotated_at, created_at) = if let Some((_, _, orig_created_at)) = existing {
                c.execute(
                    "UPDATE l3_broker_credentials
                     SET provider_scope = ?1,
                         credentials_enc = ?2,
                         key_version = ?3,
                         rotated_at = ?4
                     WHERE tenant_id = ?5 AND owner_user_id = ?6 AND id = ?7;",
                    params![
                        scope,
                        credentials_enc,
                        i64::from(active_kv),
                        now,
                        tenant_id,
                        owner_user_id,
                        cred_id,
                    ],
                )?;
                (Some(now), orig_created_at)
            } else {
                c.execute(
                    "INSERT INTO l3_broker_credentials(
                        id, tenant_id, owner_user_id, provider_scope,
                        credentials_enc, key_version, rotated_at, created_at
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, ?7);",
                    params![
                        cred_id,
                        tenant_id,
                        owner_user_id,
                        scope,
                        credentials_enc,
                        i64::from(active_kv),
                        now,
                    ],
                )?;
                (None, now)
            };

            Ok(L3BrokerCredentialMeta {
                id: cred_id,
                tenant_id,
                owner_user_id,
                provider_scope: scope,
                key_version: active_kv,
                rotated_at,
                created_at,
            })
        })
    })
}

struct RawL3CredentialRow {
    id: String,
    tenant_id: String,
    owner_user_id: String,
    provider_scope: String,
    credentials_enc: Vec<u8>,
    key_version_raw: i64,
    rotated_at: Option<String>,
    created_at: String,
}

struct RawL3CredentialMetaRow {
    id: String,
    tenant_id: String,
    owner_user_id: String,
    provider_scope: String,
    key_version_raw: i64,
    rotated_at: Option<String>,
    created_at: String,
}

/// Decrypts an isolated L3 broker credential strictly matching `(tenant_id, owner_user_id, id)`.
/// Returns plaintext wrapped in `Zeroizing<Vec<u8>>`.
pub fn get_l3_credential_for_broker(
    pool: &DualStoragePool,
    seed_512: &[u8; 64],
    ctx: &ScopedUserCtx,
    credential_id: &str,
) -> Result<Option<L3BrokerCredentialRecord>, StorageError> {
    validate_non_empty(credential_id, "credential_id")?;
    let tenant_id = ctx.tenant_id().as_str().to_owned();
    let owner_user_id = ctx.owner_user_id().as_str().to_owned();
    let cred_id = credential_id.to_owned();
    let app_aead_kek = Zeroizing::new(derive_app_aead_kek(seed_512, &tenant_id)?);

    pool.read_vault_interactive(move |conn| {
        let row: Option<RawL3CredentialRow> = conn
            .query_row(
                "SELECT id, tenant_id, owner_user_id, provider_scope,
                        credentials_enc, key_version, rotated_at, created_at
                 FROM l3_broker_credentials
                 WHERE tenant_id = ?1 AND owner_user_id = ?2 AND id = ?3;",
                params![tenant_id, owner_user_id, cred_id],
                |r| {
                    Ok(RawL3CredentialRow {
                        id: r.get(0)?,
                        tenant_id: r.get(1)?,
                        owner_user_id: r.get(2)?,
                        provider_scope: r.get(3)?,
                        credentials_enc: r.get(4)?,
                        key_version_raw: r.get(5)?,
                        rotated_at: r.get(6)?,
                        created_at: r.get(7)?,
                    })
                },
            )
            .optional()?;
        let Some(raw) = row else {
            return Ok(None);
        };
        let key_version = parse_key_version(raw.key_version_raw)?;
        let dek = load_aead_dek_by_version(conn, &raw.tenant_id, &app_aead_kek, key_version)?;
        let aad = AadColumnContext {
            tenant_id: raw.tenant_id.clone(),
            table: L3_CRED_TABLE.to_owned(),
            row_id: raw.id.clone(),
            column: L3_CRED_COL.to_owned(),
            key_version,
        };
        let secret_bytes = Zeroizing::new(decrypt_column_aead(&dek, &aad, &raw.credentials_enc)?);

        Ok(Some(L3BrokerCredentialRecord {
            meta: L3BrokerCredentialMeta {
                id: raw.id,
                tenant_id: raw.tenant_id,
                owner_user_id: raw.owner_user_id,
                provider_scope: raw.provider_scope,
                key_version,
                rotated_at: raw.rotated_at,
                created_at: raw.created_at,
            },
            secret_bytes,
        }))
    })
}

/// Lists non-secret metadata for all L3 broker credentials owned by `ctx`.
/// Never loads or decrypts `credentials_enc`.
pub fn list_l3_credential_scopes(
    pool: &DualStoragePool,
    ctx: &ScopedUserCtx,
) -> Result<Vec<L3BrokerCredentialMeta>, StorageError> {
    let tenant_id = ctx.tenant_id().as_str().to_owned();
    let owner_user_id = ctx.owner_user_id().as_str().to_owned();

    pool.read_vault_interactive(move |conn| {
        let mut stmt = conn.prepare(
            "SELECT id, tenant_id, owner_user_id, provider_scope,
                    key_version, rotated_at, created_at
             FROM l3_broker_credentials
             WHERE tenant_id = ?1 AND owner_user_id = ?2
             ORDER BY id ASC;",
        )?;
        let rows: Vec<RawL3CredentialMetaRow> = stmt
            .query_map(params![tenant_id, owner_user_id], |r| {
                Ok(RawL3CredentialMetaRow {
                    id: r.get(0)?,
                    tenant_id: r.get(1)?,
                    owner_user_id: r.get(2)?,
                    provider_scope: r.get(3)?,
                    key_version_raw: r.get(4)?,
                    rotated_at: r.get(5)?,
                    created_at: r.get(6)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;

        let mut out = Vec::with_capacity(rows.len());
        for raw in rows {
            out.push(L3BrokerCredentialMeta {
                id: raw.id,
                tenant_id: raw.tenant_id,
                owner_user_id: raw.owner_user_id,
                provider_scope: raw.provider_scope,
                key_version: parse_key_version(raw.key_version_raw)?,
                rotated_at: raw.rotated_at,
                created_at: raw.created_at,
            });
        }
        Ok(out)
    })
}

/// Deletes an L3 broker credential strictly owned by `(tenant_id, owner_user_id)`.
/// Returns `Ok(true)` if a row was deleted, `Ok(false)` if none matched.
pub fn delete_l3_credential(
    pool: &DualStoragePool,
    _seed_512: &[u8; 64],
    ctx: &ScopedUserCtx,
    credential_id: &str,
    _clock: &dyn Clock,
) -> Result<bool, StorageError> {
    validate_non_empty(credential_id, "credential_id")?;
    let tenant_id = ctx.tenant_id().as_str().to_owned();
    let owner_user_id = ctx.owner_user_id().as_str().to_owned();
    let cred_id = credential_id.to_owned();

    pool.write_high_priority_sync(move |conn| {
        run_in_immediate_tx(conn, |c| {
            let _role = require_active_user(c, &tenant_id, &owner_user_id)?;
            let deleted = c.execute(
                "DELETE FROM l3_broker_credentials
                 WHERE tenant_id = ?1 AND owner_user_id = ?2 AND id = ?3;",
                params![tenant_id, owner_user_id, cred_id],
            )?;
            Ok(deleted > 0)
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_reason_strips_unsafe_chars_and_falls_back() {
        assert_eq!(
            sanitize_reason_0pii("capabilities_sha256_mismatch"),
            "capabilities_sha256_mismatch"
        );
        assert_eq!(sanitize_reason_0pii("bad\n\t /?*=reason"), "badreason");
        assert_eq!(sanitize_reason_0pii("   "), DEFAULT_PIN_FAIL_REASON);
        assert_eq!(sanitize_reason_0pii("???"), DEFAULT_PIN_FAIL_REASON);
        assert_eq!(sanitize_reason_0pii(&"a".repeat(200)).len(), MAX_REASON_LEN);
    }

    #[test]
    fn validate_sha256_lower_hex_rejects_uppercase_and_bad_len() {
        let valid = "0123456789abcdef".repeat(4);
        assert!(validate_sha256_lower_hex(&valid, "sha").is_ok());
        assert!(validate_sha256_lower_hex(&valid.to_uppercase(), "sha").is_err());
        assert!(validate_sha256_lower_hex("abc", "sha").is_err());
    }

    #[test]
    fn debug_impls_redact_sensitive_fields() {
        let rec = McpServerRecord {
            id: "s1".to_owned(),
            tenant_id: "t1".to_owned(),
            pack_name: "p1".to_owned(),
            capability_type: "cal".to_owned(),
            semver: "1.0.0".to_owned(),
            transport: "stdio_sandboxed".to_owned(),
            endpoint_or_cmd: "super-secret-cmd --token=xyz".to_owned(),
            artifact_sha256: "a".repeat(64),
            server_capabilities_sha256: "b".repeat(64),
            manifest_sha256: "c".repeat(64),
            sandbox_profile_json: "{}".to_owned(),
            tools_policy_json: "{}".to_owned(),
            key_version: 1,
            enabled: true,
            updated_at: "2027-01-01T00:00:00Z".to_owned(),
        };
        let dbg = format!("{rec:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("super-secret-cmd"));

        let cred = L3BrokerCredentialRecord {
            meta: L3BrokerCredentialMeta {
                id: "c1".to_owned(),
                tenant_id: "t1".to_owned(),
                owner_user_id: "u1".to_owned(),
                provider_scope: "caldav".to_owned(),
                key_version: 1,
                rotated_at: None,
                created_at: "2027-01-01T00:00:00Z".to_owned(),
            },
            secret_bytes: Zeroizing::new(b"top-secret-oauth-token".to_vec()),
        };
        let cred_dbg = format!("{cred:?}");
        assert!(cred_dbg.contains("[REDACTED]"));
        assert!(!cred_dbg.contains("top-secret-oauth-token"));
    }

    #[cfg(all(feature = "bundled-sqlcipher-vendored-openssl", feature = "sqlite-vec"))]
    mod db_tests {
        use super::*;
        use crate::admin_ops::init_vault_tenant;
        use crate::pool::{
            DEFAULT_HIGH_PRIORITY_CAPACITY, DEFAULT_LOW_PRIORITY_CAPACITY, DualStorageConfig,
        };
        use crate::reencrypt::{
            DiskSpaceProvider, ReencryptFaultInjection, ReencryptRequest, run_reencrypt_all,
        };
        use nuka_domain::{TenantId, UserId};
        use nuka_infra_common::crypto::kdf::derive_seed_512;
        use std::path::{Path, PathBuf};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicU64, Ordering};

        struct EnoughDisk;
        impl DiskSpaceProvider for EnoughDisk {
            fn free_bytes(&self, _path: &Path) -> Result<u64, StorageError> {
                Ok(10 * 1024 * 1024 * 1024)
            }
        }

        const TEST_MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
        const TEST_MNEMONIC_NEW: &str = "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title";
        static SEQ: AtomicU64 = AtomicU64::new(1);

        struct TmpDir(PathBuf);
        impl TmpDir {
            fn new(tag: &str) -> Self {
                let id = SEQ.fetch_add(1, Ordering::Relaxed);
                let p = std::env::temp_dir()
                    .join(format!("nuka_mcp_unit_{tag}_{}_{id}", std::process::id()));
                let _ = std::fs::remove_dir_all(&p);
                std::fs::create_dir_all(&p).expect("mkdir");
                Self(p)
            }
        }
        impl Drop for TmpDir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        fn open_initialized(
            tag: &str,
        ) -> (
            TmpDir,
            Arc<FakeClock>,
            [u8; 64],
            DualStoragePool,
            ScopedUserCtx,
        ) {
            let dir = TmpDir::new(tag);
            let clock = Arc::new(FakeClock::new(1_798_200_000_000));
            let seed = derive_seed_512(TEST_MNEMONIC, "").expect("seed");
            let cfg = DualStorageConfig {
                vault_path: dir.0.join("vault.db"),
                header_path: dir.0.join("vault_header.json"),
                ephemeral_path: dir.0.join("ephem.db"),
                tenant_id: "tnt_u".to_owned(),
                high_priority_capacity: DEFAULT_HIGH_PRIORITY_CAPACITY,
                low_priority_capacity: DEFAULT_LOW_PRIORITY_CAPACITY,
            };
            let pool = DualStoragePool::open_or_init(cfg, &seed, clock.clone()).expect("pool");
            init_vault_tenant(
                &pool,
                &seed,
                "tnt_u",
                "usr_u",
                "owner@test.invalid",
                "Owner",
                "Tenant",
                clock.as_ref(),
            )
            .expect("init");
            let ctx = ScopedUserCtx::new(
                TenantId::new("tnt_u").expect("tid"),
                UserId::new("usr_u").expect("uid"),
            );
            (dir, clock, seed, pool, ctx)
        }

        fn valid_input(id: &str, cmd: &str) -> UpsertMcpServerInput {
            UpsertMcpServerInput {
                id: id.to_owned(),
                tenant_id: "tnt_u".to_owned(),
                pack_name: "pack-personal".to_owned(),
                capability_type: "calendar".to_owned(),
                semver: "1.0.0".to_owned(),
                transport: "stdio_sandboxed".to_owned(),
                endpoint_or_cmd: cmd.to_owned(),
                artifact_sha256: "a".repeat(64),
                server_capabilities_sha256: "b".repeat(64),
                manifest_sha256: "c".repeat(64),
                sandbox_profile_json: r#"{"profile":"mcp_class_a"}"#.to_owned(),
                tools_policy_json: r#"{"calendar.list":"L0"}"#.to_owned(),
                enabled: true,
            }
        }

        #[test]
        fn upsert_update_rotate_and_reencrypt_all_compatibility() {
            let (dir, clock, seed, pool, ctx) = open_initialized("reencrypt");

            upsert_mcp_server(
                &pool,
                &seed,
                &ctx,
                &valid_input("srv_1", "/bin/mcp-v1"),
                clock.as_ref(),
            )
            .expect("insert");
            clock.advance_millis(1_000);
            let updated = upsert_mcp_server(
                &pool,
                &seed,
                &ctx,
                &valid_input("srv_1", "/bin/mcp-v2"),
                clock.as_ref(),
            )
            .expect("update");
            assert_eq!(updated.endpoint_or_cmd, "/bin/mcp-v2");

            let meta1 = upsert_l3_credential(
                &pool,
                &seed,
                &ctx,
                "cred_1",
                "scope.a",
                b"secret_v1",
                clock.as_ref(),
            )
            .expect("insert cred");
            assert!(meta1.rotated_at.is_none());

            clock.advance_millis(1_000);
            let meta2 = upsert_l3_credential(
                &pool,
                &seed,
                &ctx,
                "cred_1",
                "scope.b",
                b"secret_v2",
                clock.as_ref(),
            )
            .expect("rotate cred");
            assert!(meta2.rotated_at.is_some());
            assert_eq!(meta2.created_at, meta1.created_at);
            assert_eq!(meta2.provider_scope, "scope.b");

            // REENCRYPT_ALL must successfully decrypt and re-encrypt both tables using our exact AAD.
            let blobs_dir = dir.0.join("blobs");
            std::fs::create_dir_all(&blobs_dir).expect("blobs dir");
            let new_seed = derive_seed_512(TEST_MNEMONIC_NEW, "").expect("new seed");
            let vault_path = dir.0.join("vault.db");
            let header_path = dir.0.join("vault_header.json");
            let ephem_path = dir.0.join("ephem.db");
            let nukt_ledger_path = dir.0.join("tombstones_ledger.enc");
            let nukt_manifest_path = dir.0.join("tombstones_manifest.json");
            let checkpoint_path = dir.0.join("reencrypt.ckpt");
            drop(pool);
            let report = run_reencrypt_all(&ReencryptRequest {
                vault_path: &vault_path,
                header_path: &header_path,
                ephemeral_path: &ephem_path,
                blobs_dir: &blobs_dir,
                nukt_ledger_path: &nukt_ledger_path,
                nukt_manifest_path: &nukt_manifest_path,
                checkpoint_path: &checkpoint_path,
                tenant_id: "tnt_u",
                old_seed_512: &seed,
                new_seed_512: &new_seed,
                min_nukt_record_count: 0,
                clock: clock.as_ref(),
                disk_space: &EnoughDisk,
                fault: ReencryptFaultInjection::None,
            })
            .expect("reencrypt_all");
            assert!(report.new_key_version >= 2);
            assert!(report.columns_reencrypted >= 2);

            let pool_new = DualStoragePool::open_or_init(
                DualStorageConfig {
                    vault_path,
                    header_path,
                    ephemeral_path: ephem_path,
                    tenant_id: "tnt_u".to_owned(),
                    high_priority_capacity: DEFAULT_HIGH_PRIORITY_CAPACITY,
                    low_priority_capacity: DEFAULT_LOW_PRIORITY_CAPACITY,
                },
                &new_seed,
                clock.clone(),
            )
            .expect("reopen pool with new seed");

            let srv_after = get_mcp_server_scoped(&pool_new, &new_seed, &ctx, "srv_1")
                .expect("read srv")
                .expect("srv exists");
            assert_eq!(srv_after.endpoint_or_cmd, "/bin/mcp-v2");
            assert_eq!(srv_after.key_version, report.new_key_version);

            let cred_after = get_l3_credential_for_broker(&pool_new, &new_seed, &ctx, "cred_1")
                .expect("read cred")
                .expect("cred exists");
            assert_eq!(cred_after.secret_bytes.as_slice(), b"secret_v2");
            assert_eq!(cred_after.meta.key_version, report.new_key_version);
        }

        #[test]
        fn rejects_cross_tenant_and_empty_inputs_and_missing_freeze_target() {
            let (_dir, clock, seed, pool, ctx) = open_initialized("neg");
            let wrong_tenant_ctx = ScopedUserCtx::new(
                TenantId::new("tnt_other").expect("tid"),
                UserId::new("usr_u").expect("uid"),
            );
            assert!(
                upsert_mcp_server(
                    &pool,
                    &seed,
                    &wrong_tenant_ctx,
                    &valid_input("s1", "/bin/x"),
                    clock.as_ref(),
                )
                .is_err()
            );
            assert!(
                upsert_l3_credential(&pool, &seed, &ctx, "c1", "scope", b"", clock.as_ref())
                    .is_err()
            );
            assert!(
                freeze_mcp_server_on_pin_fail(
                    &pool,
                    &seed,
                    "tnt_u",
                    "missing_srv",
                    "mismatch",
                    clock.as_ref(),
                )
                .is_err()
            );
            // Cross-tenant overwrite of existing server id and credential id must fail closed.
            upsert_mcp_server(
                &pool,
                &seed,
                &ctx,
                &valid_input("srv_owned", "/bin/owned"),
                clock.as_ref(),
            )
            .expect("insert srv");
            upsert_l3_credential(
                &pool,
                &seed,
                &ctx,
                "cred_owned",
                "scope",
                b"secret",
                clock.as_ref(),
            )
            .expect("insert cred");
            let now = format_rfc3339_utc(clock.as_ref()).expect("now");
            pool.write_high_priority_sync(move |conn| {
                conn.execute(
                    "INSERT INTO tenants(id, display_name_enc, created_at) VALUES ('tnt_2', X'01', ?1);",
                    params![now],
                )?;
                conn.execute(
                    "INSERT INTO users(id, tenant_id, username_hmac, display_name_enc, role, active, created_at)
                     VALUES ('usr_2', 'tnt_2', 'hm2', X'01', 'OWNER', 1, ?1);",
                    params![now],
                )?;
                conn.execute(
                    "INSERT INTO users(id, tenant_id, username_hmac, display_name_enc, role, active, created_at)
                     VALUES ('usr_other_same_tnt', 'tnt_u', 'hm3', X'01', 'MEMBER', 1, ?1);",
                    params![now],
                )?;
                Ok(())
            })
            .expect("seed tenant 2");
            let ctx2 = ScopedUserCtx::new(
                TenantId::new("tnt_2").expect("tid"),
                UserId::new("usr_2").expect("uid"),
            );
            let mut input2 = valid_input("srv_owned", "/bin/hijack");
            input2.tenant_id = "tnt_2".to_owned();
            assert!(upsert_mcp_server(&pool, &seed, &ctx2, &input2, clock.as_ref()).is_err());
            let other_user_ctx = ScopedUserCtx::new(
                TenantId::new("tnt_u").expect("tid"),
                UserId::new("usr_other_same_tnt").expect("uid"),
            );
            assert!(
                upsert_l3_credential(
                    &pool,
                    &seed,
                    &other_user_ctx,
                    "cred_owned",
                    "scope",
                    b"hijack",
                    clock.as_ref(),
                )
                .is_err()
            );

            // G3-SEC-07: deactivated user must be rejected on delete_l3_credential.
            pool.write_high_priority_sync(move |conn| {
                conn.execute(
                    "UPDATE users SET active = 0 WHERE tenant_id = 'tnt_u' AND id = 'usr_other_same_tnt';",
                    [],
                )?;
                Ok(())
            })
            .expect("deactivate user");
            assert!(
                delete_l3_credential(&pool, &seed, &other_user_ctx, "cred_owned", clock.as_ref(),)
                    .is_err()
            );
        }
    }
}
