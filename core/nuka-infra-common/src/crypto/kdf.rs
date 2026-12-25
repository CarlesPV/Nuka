//! BIP-39 NFKD seed derivation and unified HKDF-SHA256 `nuka-<domain>-v1\0` key hierarchy.

use std::num::NonZeroU32;

use bip39::{Language, Mnemonic};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::crypto::{CryptoError, append_lp, tags};

const BIP39_WORD_COUNT: usize = 24;
const BIP39_PBKDF2_ITERATIONS: u32 = 2048;

/// Computes HMAC-SHA256 over `msg` using `key`.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> Result<[u8; 32], CryptoError> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key)
        .map_err(|e| CryptoError::KdfError(format!("hmac init failed: {e}")))?;
    mac.update(msg);
    let out = mac.finalize().into_bytes();
    let mut tag = [0u8; 32];
    tag.copy_from_slice(&out);
    Ok(tag)
}

fn hkdf_sha256_32(ikm: &[u8], salt: &[u8], info: &[u8]) -> Result<[u8; 32], CryptoError> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut okm = [0u8; 32];
    hk.expand(info, &mut okm)
        .map_err(|e| CryptoError::KdfError(format!("hkdf expand failed: {e}")))?;
    Ok(okm)
}

fn info_with_u32(tag: &[u8], value: u32) -> Vec<u8> {
    let mut info = Vec::with_capacity(tag.len() + 4);
    info.extend_from_slice(tag);
    info.extend_from_slice(&value.to_be_bytes());
    info
}

/// Derives a 512-bit seed via PBKDF2-HMAC-SHA512 using NFKD-normalized mnemonic and passphrase.
pub fn derive_seed_512(mnemonic: &str, passphrase: &str) -> Result<[u8; 64], CryptoError> {
    let mnemonic_nfkd = Zeroizing::new(mnemonic.nfkd().collect::<String>());
    let parsed = Mnemonic::parse_in_normalized(Language::English, &mnemonic_nfkd)
        .map_err(|e| CryptoError::InvalidMnemonic(e.to_string()))?;
    drop(mnemonic_nfkd);

    if parsed.word_count() != BIP39_WORD_COUNT {
        return Err(CryptoError::InvalidMnemonic(format!(
            "expected {BIP39_WORD_COUNT} words, got {}",
            parsed.word_count()
        )));
    }

    let canonical_mnemonic = Zeroizing::new(parsed.to_string().nfkd().collect::<String>());
    let pass_nfkd = Zeroizing::new(passphrase.nfkd().collect::<String>());

    let mut salt_vec = Vec::with_capacity(8 + pass_nfkd.len());
    salt_vec.extend_from_slice(b"mnemonic");
    salt_vec.extend_from_slice(pass_nfkd.as_bytes());
    let salt = Zeroizing::new(salt_vec);

    let iterations = NonZeroU32::new(BIP39_PBKDF2_ITERATIONS)
        .ok_or_else(|| CryptoError::KdfError("invalid pbkdf2 iterations".to_owned()))?;
    let mut seed = [0u8; 64];
    ring::pbkdf2::derive(
        ring::pbkdf2::PBKDF2_HMAC_SHA512,
        iterations,
        &salt,
        canonical_mnemonic.as_bytes(),
        &mut seed,
    );

    Ok(seed)
}

/// Computes `tenant_salt = SHA-256("nuka-tenant-salt-v1\0" || lp(tenant_id))`.
pub fn derive_tenant_salt(tenant_id: &str) -> [u8; 32] {
    let mut buf = Vec::with_capacity(tags::TENANT_SALT.len() + 4 + tenant_id.len());
    buf.extend_from_slice(tags::TENANT_SALT);
    append_lp(&mut buf, tenant_id.as_bytes());
    Sha256::digest(&buf).into()
}

/// Derives `sqlcipher_vault_kek` (stable across `rekey`).
pub fn derive_sqlcipher_vault_kek(
    seed_512: &[u8; 64],
    tenant_id: &str,
) -> Result<[u8; 32], CryptoError> {
    let salt = derive_tenant_salt(tenant_id);
    hkdf_sha256_32(seed_512, &salt, tags::SQLCIPHER_VAULT_KEK)
}

/// Derives deterministic `sqlcipher_dek` for a given `sqlcipher_key_epoch`.
pub fn derive_sqlcipher_dek(
    sqlcipher_vault_kek: &[u8; 32],
    tenant_id: &str,
    sqlcipher_key_epoch: u32,
) -> Result<[u8; 32], CryptoError> {
    let salt = derive_tenant_salt(tenant_id);
    let info = info_with_u32(tags::SQLCIPHER_DEK, sqlcipher_key_epoch);
    hkdf_sha256_32(sqlcipher_vault_kek, &salt, &info)
}

/// Derives `app_aead_kek`, strictly decoupled from `sqlcipher_key_epoch`.
pub fn derive_app_aead_kek(seed_512: &[u8; 64], tenant_id: &str) -> Result<[u8; 32], CryptoError> {
    let salt = derive_tenant_salt(tenant_id);
    hkdf_sha256_32(seed_512, &salt, tags::APP_AEAD_KEK)
}

/// Derives per-blob `STREAM` AES-256-GCM subkey (`blob_key`).
pub fn derive_blob_key(
    dek: &[u8; 32],
    blob_id: &[u8; 16],
    tenant_id: &str,
    key_version: u32,
) -> Result<[u8; 32], CryptoError> {
    let mut info = Vec::with_capacity(tags::STREAM_BLOB.len() + 4 + tenant_id.len() + 4);
    info.extend_from_slice(tags::STREAM_BLOB);
    append_lp(&mut info, tenant_id.as_bytes());
    info.extend_from_slice(&key_version.to_be_bytes());
    hkdf_sha256_32(dek, blob_id, &info)
}

/// Derives `blind_index_key` for `blind_key_version`.
pub fn derive_blind_index_key(
    seed_512: &[u8; 64],
    tenant_id: &str,
    blind_key_version: u32,
) -> Result<[u8; 32], CryptoError> {
    let salt = derive_tenant_salt(tenant_id);
    let info = info_with_u32(tags::BLIND_IDX, blind_key_version);
    hkdf_sha256_32(seed_512, &salt, &info)
}

/// Derives `audit_hmac_key` for `audit_key_epoch`.
pub fn derive_audit_hmac_key(
    seed_512: &[u8; 64],
    tenant_id: &str,
    audit_key_epoch: u32,
) -> Result<[u8; 32], CryptoError> {
    let salt = derive_tenant_salt(tenant_id);
    let info = info_with_u32(tags::AUDIT_HMAC, audit_key_epoch);
    hkdf_sha256_32(seed_512, &salt, &info)
}

/// Derives split Ed25519 signing seed for `PASETO v4.public`.
pub fn derive_server_ed25519_paseto_seed(
    seed_512: &[u8; 64],
    tenant_id: &str,
    auth_epoch: u32,
) -> Result<[u8; 32], CryptoError> {
    let salt = derive_tenant_salt(tenant_id);
    let info = info_with_u32(tags::ED25519_PASETO, auth_epoch);
    hkdf_sha256_32(seed_512, &salt, &info)
}

/// Derives split Ed25519 signing seed for audit checkpoints, seals, and NUKT manifests.
pub fn derive_server_ed25519_audit_seed(
    seed_512: &[u8; 64],
    tenant_id: &str,
    audit_key_epoch: u32,
) -> Result<[u8; 32], CryptoError> {
    let salt = derive_tenant_salt(tenant_id);
    let info = info_with_u32(tags::ED25519_AUDIT, audit_key_epoch);
    hkdf_sha256_32(seed_512, &salt, &info)
}

fn audit_rotation_cross_sig_message(new_audit_pubkey: &[u8; 32], new_audit_epoch: u32) -> Vec<u8> {
    let mut msg = Vec::with_capacity(tags::ED25519_AUDIT.len() + 32 + 4);
    msg.extend_from_slice(tags::ED25519_AUDIT);
    msg.extend_from_slice(new_audit_pubkey);
    msg.extend_from_slice(&new_audit_epoch.to_be_bytes());
    msg
}

/// Cross-signs a new `server_ed25519_audit` public key using the previous epoch key.
pub fn create_audit_rotation_cross_sig(
    old_audit_seed: &[u8; 32],
    new_audit_pubkey: &[u8; 32],
    new_audit_epoch: u32,
) -> Result<[u8; 64], CryptoError> {
    let sk = SigningKey::from_bytes(old_audit_seed);
    let msg = audit_rotation_cross_sig_message(new_audit_pubkey, new_audit_epoch);
    Ok(sk.sign(&msg).to_bytes())
}

/// Verifies a cross-signed `server_ed25519_audit` epoch rotation.
pub fn verify_audit_rotation_cross_sig(
    old_audit_pubkey: &[u8; 32],
    new_audit_pubkey: &[u8; 32],
    new_audit_epoch: u32,
    signature: &[u8; 64],
) -> Result<(), CryptoError> {
    let vk = VerifyingKey::from_bytes(old_audit_pubkey)
        .map_err(|e| CryptoError::SignatureError(format!("invalid audit pubkey: {e}")))?;
    let sig = Signature::from_bytes(signature);
    let msg = audit_rotation_cross_sig_message(new_audit_pubkey, new_audit_epoch);
    vk.verify_strict(&msg, &sig)
        .map_err(|e| CryptoError::SignatureError(format!("cross-sig verification failed: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_sha256_produces_deterministic_32_byte_mac() {
        let mac1 = hmac_sha256(b"key", b"message").unwrap();
        let mac2 = hmac_sha256(b"key", b"message").unwrap();
        let mac3 = hmac_sha256(b"other", b"message").unwrap();
        assert_eq!(mac1, mac2);
        assert_ne!(mac1, mac3);
        assert_eq!(
            hex::encode(mac1),
            "6e9ef29b75fffc5b7abae527d58fdadb2fe42e7219011976917343065f58ed4a"
        );
    }

    #[test]
    fn derive_seed_rejects_12_word_mnemonic() {
        let m12 = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        assert!(derive_seed_512(m12, "").is_err());
    }
}
