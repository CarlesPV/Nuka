//! `ES256` ASN.1 DER *low-S*, Windows CNG P1363 normalization, RFC 8785 JCS 0-float signing,
//! Ed25519 audit signatures, and all canonical `nuka-<domain>-v1\0` payload builders.

use ed25519_dalek::{
    Signature as EdSignature, Signer as EdSigner, SigningKey as EdSigningKey,
    VerifyingKey as EdVerifyingKey,
};
use p256::ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::pkcs8::{DecodePublicKey, EncodePublicKey};
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::crypto::redaction::constant_time_eq;
use crate::crypto::{CryptoError, append_lp, tags};

const MAX_DR_ACK_EPOCH_LEAD: u64 = 16;

/// P-256 signing key wrapper exposing DER SPKI and *low-S* DER signatures.
#[derive(Debug, Clone)]
pub struct P256Keypair {
    signing_key: SigningKey,
    spki_der: Vec<u8>,
}

impl P256Keypair {
    pub fn from_seed(mut seed: [u8; 32]) -> Result<Self, CryptoError> {
        let signing_key = SigningKey::from_slice(&seed).map_err(|e| {
            seed.zeroize();
            CryptoError::SignatureError(format!("invalid p256 seed: {e}"))
        })?;
        seed.zeroize();
        let spki_der = signing_key
            .verifying_key()
            .to_public_key_der()
            .map_err(|e| CryptoError::SignatureError(format!("spki encode failed: {e}")))?
            .into_vec();
        Ok(Self {
            signing_key,
            spki_der,
        })
    }

    pub fn pubkey_spki_der(&self) -> Vec<u8> {
        self.spki_der.clone()
    }

    pub fn pubkey_spki_sha256_hex(&self) -> String {
        hex::encode(Sha256::digest(&self.spki_der))
    }

    pub fn sign_digest_der_low_s(&self, digest: &[u8; 32]) -> Result<Vec<u8>, CryptoError> {
        let sig: Signature = self
            .signing_key
            .sign_prehash(digest)
            .map_err(|e| CryptoError::SignatureError(format!("es256 sign failed: {e}")))?;
        let low = sig.normalize_s();
        Ok(low.to_der().as_bytes().to_vec())
    }
}

/// Normalizes a 64-byte IEEE P1363 (`r || s`, Windows CNG) ES256 signature into ASN.1 DER *low-S*.
pub fn p1363_to_der_low_s(p1363_sig: &[u8; 64]) -> Result<Vec<u8>, CryptoError> {
    let sig = Signature::from_slice(p1363_sig)
        .map_err(|e| CryptoError::SignatureError(format!("invalid p1363 signature: {e}")))?;
    let low = sig.normalize_s();
    Ok(low.to_der().as_bytes().to_vec())
}

fn verify_es256_with_vk(
    vk: &VerifyingKey,
    digest: &[u8; 32],
    sig_der: &[u8],
) -> Result<(), CryptoError> {
    let sig = Signature::from_der(sig_der)
        .map_err(|e| CryptoError::SignatureError(format!("invalid asn.1 der signature: {e}")))?;
    if sig.to_der().as_bytes() != sig_der {
        return Err(CryptoError::SignatureError(
            "non-canonical asn.1 der signature rejected".to_owned(),
        ));
    }
    if !constant_time_eq(&sig.to_bytes(), &sig.normalize_s().to_bytes()) {
        return Err(CryptoError::SignatureError(
            "high-S es256 signature rejected".to_owned(),
        ));
    }
    vk.verify_prehash(digest, &sig)
        .map_err(|e| CryptoError::SignatureError(format!("es256 verify failed: {e}")))
}

/// Verifies an `ES256` signature strictly requiring canonical ASN.1 DER and *low-S*.
pub fn verify_es256_der_low_s(
    pubkey_spki_der: &[u8],
    digest: &[u8; 32],
    sig_der: &[u8],
) -> Result<(), CryptoError> {
    let vk = VerifyingKey::from_public_key_der(pubkey_spki_der)
        .map_err(|e| CryptoError::SignatureError(format!("invalid p256 spki der: {e}")))?;
    verify_es256_with_vk(&vk, digest, sig_der)
}

/// Computes `SHA-256(domain_tag || body)`.
pub fn hash_domain_binary(domain_tag: &[u8], body: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(domain_tag);
    hasher.update(body);
    hasher.finalize().into()
}

fn validate_no_float_recursive(value: &Value) -> Result<(), CryptoError> {
    match value {
        Value::Number(n) => {
            if n.is_f64() {
                return Err(CryptoError::JcsError(
                    "floating-point numbers are forbidden in canonical JCS".to_owned(),
                ));
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                validate_no_float_recursive(item)?;
            }
            Ok(())
        }
        Value::Object(map) => {
            for v in map.values() {
                validate_no_float_recursive(v)?;
            }
            Ok(())
        }
        Value::Null | Value::Bool(_) | Value::String(_) => Ok(()),
    }
}

/// Computes `SHA-256(domain_tag || RFC8785_JCS_no_float(value))`.
pub fn hash_domain_jcs_no_float(domain_tag: &[u8], value: &Value) -> Result<[u8; 32], CryptoError> {
    validate_no_float_recursive(value)?;
    let canon = serde_json_canonicalizer::to_vec(value)
        .map_err(|e| CryptoError::JcsError(format!("rfc8785 canonicalization failed: {e}")))?;
    Ok(hash_domain_binary(domain_tag, &canon))
}

pub fn build_attest_payload(
    tenant_id: &str,
    server_url: &str,
    auth_epoch: u32,
    bootstrap_token: &str,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(tags::ATTEST);
    append_lp(&mut out, tenant_id.as_bytes());
    append_lp(&mut out, server_url.as_bytes());
    out.extend_from_slice(&auth_epoch.to_be_bytes());
    append_lp(&mut out, bootstrap_token.as_bytes());
    out
}

pub fn build_pair_payload(
    tenant_id: &str,
    server_url: &str,
    auth_epoch: u32,
    bootstrap_token: &str,
    device_pubkey_spki_der: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(tags::PAIR);
    append_lp(&mut out, tenant_id.as_bytes());
    append_lp(&mut out, server_url.as_bytes());
    out.extend_from_slice(&auth_epoch.to_be_bytes());
    append_lp(&mut out, bootstrap_token.as_bytes());
    append_lp(&mut out, device_pubkey_spki_der);
    out
}

pub fn derive_sas_code_6(
    tenant_id: &str,
    bootstrap_token: &str,
    spki_sha256_primary: &str,
    paseto_pubkey: &[u8],
    audit_pubkey: &[u8],
    device_spki_der: &[u8],
) -> String {
    let mut body = Vec::new();
    append_lp(&mut body, tenant_id.as_bytes());
    append_lp(&mut body, bootstrap_token.as_bytes());
    append_lp(&mut body, spki_sha256_primary.as_bytes());
    append_lp(&mut body, paseto_pubkey);
    append_lp(&mut body, audit_pubkey);
    append_lp(&mut body, device_spki_der);
    let digest = hash_domain_binary(tags::SAS, &body);
    let num = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) % 1_000_000;
    format!("{num:06}")
}

pub fn build_confirm_sas_payload(
    device_id: &str,
    bootstrap_token: &str,
    sas_code_6: &str,
    server_confirm_otp: &str,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(tags::CONFIRM_SAS);
    append_lp(&mut out, device_id.as_bytes());
    append_lp(&mut out, bootstrap_token.as_bytes());
    append_lp(&mut out, sas_code_6.as_bytes());
    append_lp(&mut out, server_confirm_otp.as_bytes());
    out
}

pub fn validate_server_confirm_otp(otp: &str) -> Result<(), CryptoError> {
    if otp.len() == 8 && otp.bytes().all(|b| b.is_ascii_digit()) {
        Ok(())
    } else {
        Err(CryptoError::PolicyError(
            "server_confirm_otp must be exactly 8 ASCII digits".to_owned(),
        ))
    }
}

pub fn build_boot_unlock_payload(
    nonce_32: &[u8; 32],
    unix_ts_utc: u64,
    host_spki_sha256_32: &[u8; 32],
    tenant_id: &str,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(tags::BOOT_UNLOCK.len() + 32 + 8 + 32 + 4 + tenant_id.len());
    out.extend_from_slice(tags::BOOT_UNLOCK);
    out.extend_from_slice(nonce_32);
    out.extend_from_slice(&unix_ts_utc.to_be_bytes());
    out.extend_from_slice(host_spki_sha256_32);
    append_lp(&mut out, tenant_id.as_bytes());
    out
}

pub fn validate_dr_ack_epoch_window(
    restored_epoch_id: u64,
    client_prev_known_epoch: u64,
) -> Result<(), CryptoError> {
    if client_prev_known_epoch <= restored_epoch_id.saturating_add(MAX_DR_ACK_EPOCH_LEAD) {
        Ok(())
    } else {
        Err(CryptoError::PolicyError(format!(
            "client_prev_known_epoch {client_prev_known_epoch} exceeds restored_epoch_id {restored_epoch_id} + {MAX_DR_ACK_EPOCH_LEAD}"
        )))
    }
}

pub fn sign_domain_jcs_es256(
    keypair: &P256Keypair,
    domain_tag: &[u8],
    value: &Value,
) -> Result<Vec<u8>, CryptoError> {
    let digest = hash_domain_jcs_no_float(domain_tag, value)?;
    keypair.sign_digest_der_low_s(&digest)
}

pub fn verify_domain_jcs_es256(
    pubkey_spki_der: &[u8],
    domain_tag: &[u8],
    value: &Value,
    sig_der: &[u8],
) -> Result<(), CryptoError> {
    let digest = hash_domain_jcs_no_float(domain_tag, value)?;
    verify_es256_der_low_s(pubkey_spki_der, &digest, sig_der)
}

pub fn verify_dual_domain_jcs_es256(
    pk1_spki_der: &[u8],
    pk2_spki_der: &[u8],
    domain_tag: &[u8],
    value: &Value,
    sig1_der: &[u8],
    sig2_der: &[u8],
) -> Result<(), CryptoError> {
    let vk1 = VerifyingKey::from_public_key_der(pk1_spki_der)
        .map_err(|e| CryptoError::SignatureError(format!("invalid p256 spki der: {e}")))?;
    let vk2 = VerifyingKey::from_public_key_der(pk2_spki_der)
        .map_err(|e| CryptoError::SignatureError(format!("invalid p256 spki der: {e}")))?;
    if constant_time_eq(
        vk1.to_sec1_point(true).as_bytes(),
        vk2.to_sec1_point(true).as_bytes(),
    ) {
        return Err(CryptoError::SignatureError(
            "dual es256 verification requires two distinct public keys".to_owned(),
        ));
    }
    let digest = hash_domain_jcs_no_float(domain_tag, value)?;
    verify_es256_with_vk(&vk1, &digest, sig1_der)?;
    verify_es256_with_vk(&vk2, &digest, sig2_der)
}

pub fn sign_domain_jcs_ed25519(
    seed_32: &[u8; 32],
    domain_tag: &[u8],
    value: &Value,
) -> Result<[u8; 64], CryptoError> {
    let digest = hash_domain_jcs_no_float(domain_tag, value)?;
    let sk = EdSigningKey::from_bytes(seed_32);
    Ok(sk.sign(&digest).to_bytes())
}

pub fn verify_domain_jcs_ed25519(
    pubkey_32: &[u8; 32],
    domain_tag: &[u8],
    value: &Value,
    sig_64: &[u8; 64],
) -> Result<(), CryptoError> {
    let digest = hash_domain_jcs_no_float(domain_tag, value)?;
    let vk = EdVerifyingKey::from_bytes(pubkey_32)
        .map_err(|e| CryptoError::SignatureError(format!("invalid ed25519 pubkey: {e}")))?;
    let sig = EdSignature::from_bytes(sig_64);
    vk.verify_strict(&digest, &sig)
        .map_err(|e| CryptoError::SignatureError(format!("ed25519 verify failed: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn dual_es256_rejects_same_ec_point_in_different_spki_encodings() {
        let kp = P256Keypair::from_seed([0x55u8; 32]).unwrap();
        let uncompressed_spki = kp.pubkey_spki_der();
        let vk = VerifyingKey::from_public_key_der(&uncompressed_spki).unwrap();
        let compressed_sec1 = vk.to_sec1_point(true);
        // Build SPKI DER wrapping compressed SEC1 point for the same EC key:
        // SEQUENCE { SEQUENCE { OID ecPublicKey, OID prime256v1 }, BIT STRING (0x00 || compressed_33B) }
        let mut compressed_spki = vec![
            0x30, 0x39, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
            0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x22, 0x00,
        ];
        compressed_spki.extend_from_slice(compressed_sec1.as_bytes());
        assert_ne!(uncompressed_spki, compressed_spki);

        let val = json!({"v": 1, "tenant_id": "tnt_a"});
        let sig = sign_domain_jcs_es256(&kp, tags::ARSOLP_DUAL, &val).unwrap();
        assert!(
            verify_dual_domain_jcs_es256(
                &uncompressed_spki,
                &compressed_spki,
                tags::ARSOLP_DUAL,
                &val,
                &sig,
                &sig
            )
            .is_err()
        );
    }
}
