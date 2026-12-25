//! Offline X.509 SPKI extraction and TUF `2-of-3` delegated CRL bundle verification.

use ed25519_dalek::{Signature, VerifyingKey};
use nuka_ports::Clock;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::crypto::redaction::constant_time_eq;
use crate::crypto::{CryptoError, append_lp, tags};

pub const DEFAULT_CRL_MAX_AGE_DAYS: u32 = 30;
pub const MIN_CRL_MAX_AGE_DAYS: u32 = 1;
pub const MAX_CRL_MAX_AGE_DAYS: u32 = 180;
const SECS_PER_DAY: i64 = 86_400;

/// Offline CRL verification outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CrlVerificationResult {
    VerifiedOfflineCrl,
    UnverifiedOffline,
    Revoked,
}

/// TUF `2-of-3` root-signed payload with `(pubkey, ed25519_sig)` pairs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TufRootManifest {
    pub payload: Vec<u8>,
    pub signatures: Vec<([u8; 32], [u8; 64])>,
}

/// Delegated `crl_signer_ed25519` bundle verifying device certificate revocation status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrlBundle {
    pub revoked_serials_hex: Vec<String>,
    pub issued_at_unix_secs: i64,
    pub max_age_days: u32,
    pub signature: [u8; 64],
}

/// Extracts SHA-256 fingerprint of a DER-encoded X.509 certificate's SPKI.
pub fn spki_sha256_from_x509_der(cert_der: &[u8]) -> Result<[u8; 32], CryptoError> {
    let (rem, cert) = x509_parser::parse_x509_certificate(cert_der)
        .map_err(|e| CryptoError::CertificateError(format!("x509 parse failed: {e}")))?;
    if !rem.is_empty() {
        return Err(CryptoError::CertificateError(
            "x509 certificate contains trailing bytes".to_owned(),
        ));
    }
    let spki_raw = cert.public_key().raw;
    Ok(Sha256::digest(spki_raw).into())
}

/// Verifies a strict `2-of-3` quorum of distinct trusted root Ed25519 keys.
pub fn verify_tuf_2_of_3(
    trusted_roots: &[[u8; 32]; 3],
    manifest: &TufRootManifest,
) -> Result<(), CryptoError> {
    let mut matched = [false; 3];
    for (pk, sig_bytes) in &manifest.signatures {
        let Some(idx) = trusted_roots
            .iter()
            .position(|root| constant_time_eq(root, pk))
        else {
            continue;
        };
        if matched[idx] {
            continue;
        }
        let vk = VerifyingKey::from_bytes(pk)
            .map_err(|e| CryptoError::CertificateError(format!("invalid tuf root pubkey: {e}")))?;
        let sig = Signature::from_bytes(sig_bytes);
        if vk.verify_strict(&manifest.payload, &sig).is_ok() {
            matched[idx] = true;
        }
    }
    let count = matched.into_iter().filter(|&m| m).count();
    if count >= 2 {
        Ok(())
    } else {
        Err(CryptoError::CertificateError(format!(
            "tuf 2-of-3 quorum not met (valid distinct signatures: {count})"
        )))
    }
}

/// Validates signed `OWNER` policy bounds (`1..=180` days) for `tenants.crl_max_age_days`.
pub fn validate_crl_max_age_policy(days: u32) -> Result<(), CryptoError> {
    if (MIN_CRL_MAX_AGE_DAYS..=MAX_CRL_MAX_AGE_DAYS).contains(&days) {
        Ok(())
    } else {
        Err(CryptoError::PolicyError(format!(
            "crl_max_age_days {days} outside allowed range {MIN_CRL_MAX_AGE_DAYS}..={MAX_CRL_MAX_AGE_DAYS}"
        )))
    }
}

fn normalize_serial_hex(serial: &str) -> String {
    let cleaned: String = serial
        .chars()
        .filter(|c| !matches!(c, ':') && !c.is_ascii_whitespace())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let trimmed = cleaned.trim_start_matches('0');
    if trimmed.is_empty() {
        "0".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Canonical bytes signed by `crl_signer_ed25519` for a `CrlBundle`.
pub fn crl_bundle_signing_bytes(bundle: &CrlBundle) -> Vec<u8> {
    let mut serials: Vec<String> = bundle
        .revoked_serials_hex
        .iter()
        .map(|s| normalize_serial_hex(s))
        .collect();
    serials.sort();
    serials.dedup();

    let mut out = Vec::with_capacity(tags::CRL_POLICY.len() + 8 + 4 + 4 + serials.len() * 16);
    out.extend_from_slice(tags::CRL_POLICY);
    out.extend_from_slice(&bundle.issued_at_unix_secs.to_be_bytes());
    out.extend_from_slice(&bundle.max_age_days.to_be_bytes());
    let count = u32::try_from(serials.len()).expect("CRL serial list exceeds u32::MAX");
    out.extend_from_slice(&count.to_be_bytes());
    for s in &serials {
        append_lp(&mut out, s.as_bytes());
    }
    out
}

/// Verifies a delegated CRL bundle and returns the device's offline CRL status.
pub fn verify_crl_bundle(
    bundle: &CrlBundle,
    delegated_signer_pubkey: &[u8; 32],
    device_serial_hex: &str,
    policy_max_age_days: u32,
    clock: &dyn Clock,
) -> Result<CrlVerificationResult, CryptoError> {
    validate_crl_max_age_policy(policy_max_age_days)?;
    let vk = VerifyingKey::from_bytes(delegated_signer_pubkey).map_err(|e| {
        CryptoError::CertificateError(format!("invalid delegated crl signer pubkey: {e}"))
    })?;
    let sig = Signature::from_bytes(&bundle.signature);
    let msg = crl_bundle_signing_bytes(bundle);
    vk.verify_strict(&msg, &sig)
        .map_err(|e| CryptoError::CertificateError(format!("crl bundle signature invalid: {e}")))?;

    let target_serial = normalize_serial_hex(device_serial_hex);
    if bundle
        .revoked_serials_hex
        .iter()
        .any(|s| normalize_serial_hex(s) == target_serial)
    {
        return Ok(CrlVerificationResult::Revoked);
    }

    let effective_max_days = bundle.max_age_days.min(policy_max_age_days);
    if effective_max_days == 0 {
        return Ok(CrlVerificationResult::UnverifiedOffline);
    }
    let now_s = i128::from(clock.now_unix_millis().div_euclid(1000));
    let issued_s = i128::from(bundle.issued_at_unix_secs);
    let max_age_s = i128::from(effective_max_days) * i128::from(SECS_PER_DAY);
    if now_s < issued_s || now_s - issued_s > max_age_s {
        return Ok(CrlVerificationResult::UnverifiedOffline);
    }

    Ok(CrlVerificationResult::VerifiedOfflineCrl)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use nuka_ports::FakeClock;

    #[test]
    fn verify_crl_bundle_normalizes_colon_and_leading_zero_serials() {
        assert_eq!(normalize_serial_hex("00:DE:AD:BE:EF"), "deadbeef");
        assert_eq!(normalize_serial_hex("0000"), "0");

        let clock = FakeClock::new(1_700_000_000_000);
        let sk = SigningKey::from_bytes(&[0x19u8; 32]);
        let pk = sk.verifying_key().to_bytes();
        let mut bundle = CrlBundle {
            revoked_serials_hex: vec!["00:DE:AD:BE:EF".to_owned(), "00:00".to_owned()],
            issued_at_unix_secs: 1_700_000_000,
            max_age_days: 30,
            signature: [0u8; 64],
        };
        bundle.signature = sk.sign(&crl_bundle_signing_bytes(&bundle)).to_bytes();

        assert_eq!(
            verify_crl_bundle(&bundle, &pk, "0000deadbeef", 30, &clock).unwrap(),
            CrlVerificationResult::Revoked
        );
        assert_eq!(
            verify_crl_bundle(&bundle, &pk, "0", 30, &clock).unwrap(),
            CrlVerificationResult::Revoked
        );
    }
}
