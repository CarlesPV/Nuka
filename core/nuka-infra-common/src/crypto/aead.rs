//! AES-256-GCM DB column encryption, DEK wrapping, and `vault_header.json` 4-epoch AAD sealing.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::crypto::{CryptoError, append_lp, tags};

pub(crate) const NONCE_LEN: usize = 12;
pub(crate) const TAG_LEN: usize = 16;

/// Canonical AAD context for `*_enc` database columns (`nuka-aad-v1\0`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AadColumnContext {
    pub tenant_id: String,
    pub table: String,
    pub row_id: String,
    pub column: String,
    pub key_version: u32,
}

/// Canonical AAD context for `tenant_keys.wrapped_dek_enc` (`nuka-dek-wrap-v1\0`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DekWrapContext {
    pub tenant_id: String,
    pub key_version: u32,
    pub key_purpose: String,
}

/// Four monotonic epochs bound into `vault_header.json` AAD (`nuka-vault-hdr-v1\0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultHeaderEpochs {
    pub sqlcipher_key_epoch: u32,
    pub auth_epoch: u32,
    pub audit_key_epoch: u32,
    pub blind_key_version: u32,
}

/// Sealed `vault_header.json` representation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultHeader {
    pub tenant_id: String,
    pub epochs: VaultHeaderEpochs,
    pub sealed_payload: Vec<u8>,
}

pub(crate) fn aead_seal(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| CryptoError::AeadError(format!("cipher init failed: {e}")))?;
    let ct = cipher
        .encrypt(
            &Nonce::from(*nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::AeadError("aes-gcm encrypt failed".to_owned()))?;
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub(crate) fn aead_open(key: &[u8; 32], aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if sealed.len() < NONCE_LEN + TAG_LEN {
        return Err(CryptoError::AeadError(
            "ciphertext shorter than nonce + tag".to_owned(),
        ));
    }
    let (nonce_bytes, ct) = sealed.split_at(NONCE_LEN);
    let nonce_arr: [u8; NONCE_LEN] = nonce_bytes
        .try_into()
        .map_err(|_| CryptoError::AeadError("invalid nonce length".to_owned()))?;
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| CryptoError::AeadError(format!("cipher init failed: {e}")))?;
    cipher
        .decrypt(&Nonce::from(nonce_arr), Payload { msg: ct, aad })
        .map_err(|_| CryptoError::AeadError("aes-gcm authentication failed".to_owned()))
}

pub fn build_column_aad(ctx: &AadColumnContext) -> Vec<u8> {
    let cap = tags::AAD.len()
        + 4
        + ctx.tenant_id.len()
        + 4
        + ctx.table.len()
        + 4
        + ctx.row_id.len()
        + 4
        + ctx.column.len()
        + 4;
    let mut aad = Vec::with_capacity(cap);
    aad.extend_from_slice(tags::AAD);
    append_lp(&mut aad, ctx.tenant_id.as_bytes());
    append_lp(&mut aad, ctx.table.as_bytes());
    append_lp(&mut aad, ctx.row_id.as_bytes());
    append_lp(&mut aad, ctx.column.as_bytes());
    aad.extend_from_slice(&ctx.key_version.to_be_bytes());
    aad
}

pub fn build_dek_wrap_aad(ctx: &DekWrapContext) -> Vec<u8> {
    let cap = tags::DEK_WRAP.len() + 4 + ctx.tenant_id.len() + 4 + 4 + ctx.key_purpose.len();
    let mut aad = Vec::with_capacity(cap);
    aad.extend_from_slice(tags::DEK_WRAP);
    append_lp(&mut aad, ctx.tenant_id.as_bytes());
    aad.extend_from_slice(&ctx.key_version.to_be_bytes());
    append_lp(&mut aad, ctx.key_purpose.as_bytes());
    aad
}

pub fn build_vault_header_aad(tenant_id: &str, epochs: VaultHeaderEpochs) -> Vec<u8> {
    let cap = tags::VAULT_HEADER.len() + 4 + tenant_id.len() + 16;
    let mut aad = Vec::with_capacity(cap);
    aad.extend_from_slice(tags::VAULT_HEADER);
    append_lp(&mut aad, tenant_id.as_bytes());
    aad.extend_from_slice(&epochs.sqlcipher_key_epoch.to_be_bytes());
    aad.extend_from_slice(&epochs.auth_epoch.to_be_bytes());
    aad.extend_from_slice(&epochs.audit_key_epoch.to_be_bytes());
    aad.extend_from_slice(&epochs.blind_key_version.to_be_bytes());
    aad
}

pub fn encrypt_column_aead(
    dek: &[u8; 32],
    nonce: &[u8; 12],
    ctx: &AadColumnContext,
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let aad = build_column_aad(ctx);
    aead_seal(dek, nonce, &aad, plaintext)
}

pub fn decrypt_column_aead(
    dek: &[u8; 32],
    ctx: &AadColumnContext,
    sealed: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let aad = build_column_aad(ctx);
    aead_open(dek, &aad, sealed)
}

pub fn wrap_dek(
    app_aead_kek: &[u8; 32],
    nonce: &[u8; 12],
    ctx: &DekWrapContext,
    dek: &[u8; 32],
) -> Result<Vec<u8>, CryptoError> {
    let aad = build_dek_wrap_aad(ctx);
    aead_seal(app_aead_kek, nonce, &aad, dek)
}

pub fn unwrap_dek(
    app_aead_kek: &[u8; 32],
    ctx: &DekWrapContext,
    sealed: &[u8],
) -> Result<[u8; 32], CryptoError> {
    let aad = build_dek_wrap_aad(ctx);
    let mut pt = aead_open(app_aead_kek, &aad, sealed)?;
    if pt.len() != 32 {
        pt.zeroize();
        return Err(CryptoError::AeadError(format!(
            "unwrapped DEK has invalid length {}",
            pt.len()
        )));
    }
    let mut dek = [0u8; 32];
    dek.copy_from_slice(&pt);
    pt.zeroize();
    Ok(dek)
}

pub fn seal_vault_header(
    sqlcipher_vault_kek: &[u8; 32],
    nonce: &[u8; 12],
    tenant_id: &str,
    epochs: VaultHeaderEpochs,
    payload: &[u8],
) -> Result<VaultHeader, CryptoError> {
    let aad = build_vault_header_aad(tenant_id, epochs);
    let sealed_payload = aead_seal(sqlcipher_vault_kek, nonce, &aad, payload)?;
    Ok(VaultHeader {
        tenant_id: tenant_id.to_owned(),
        epochs,
        sealed_payload,
    })
}

pub fn open_vault_header(
    sqlcipher_vault_kek: &[u8; 32],
    header: &VaultHeader,
    min_known_epochs: Option<VaultHeaderEpochs>,
) -> Result<Vec<u8>, CryptoError> {
    if let Some(min) = min_known_epochs
        && (header.epochs.sqlcipher_key_epoch < min.sqlcipher_key_epoch
            || header.epochs.auth_epoch < min.auth_epoch
            || header.epochs.audit_key_epoch < min.audit_key_epoch
            || header.epochs.blind_key_version < min.blind_key_version)
    {
        return Err(CryptoError::EpochDowngrade(
            "vault header epoch regression detected".to_owned(),
        ));
    }
    let aad = build_vault_header_aad(&header.tenant_id, header.epochs);
    aead_open(sqlcipher_vault_kek, &aad, &header.sealed_payload)
}
