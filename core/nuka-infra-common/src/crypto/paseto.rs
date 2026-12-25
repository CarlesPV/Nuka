//! PASETO `v4.public` implemented directly on `ed25519-dalek` 3.0 (zero `pasetors`/`orion`)
//! with deterministic `nuka_ports::Clock` and `/auth/refresh` PoP verification.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use nuka_ports::Clock;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::crypto::redaction::constant_time_eq;
use crate::crypto::signing::verify_domain_jcs_es256;
use crate::crypto::{CryptoError, tags};

const PASETO_V4_PUBLIC_HEADER: &[u8] = b"v4.public.";
const ED25519_SIG_LEN: usize = 64;

pub const MAX_PASETO_TTL_SECS: i64 = 15 * 60;
pub const MAX_REFRESH_POP_SKEW_SECS: i64 = 300;

/// Access token claims carried in PASETO `v4.public`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasetoClaims {
    pub iss: String,
    pub aud: String,
    pub sub: String,
    pub tenant_id: String,
    pub device_id: String,
    pub session_id: String,
    pub auth_epoch: u32,
    pub jti: String,
    pub iat: i64,
    pub nbf: i64,
    pub exp: i64,
}

/// Public footer pinned into PASETO `v4.public` PAE.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasetoFooter {
    pub kid: String,
    pub auth_epoch: u32,
}

/// Payload signed for `POST /api/v1/auth/refresh` PoP (`nuka-refresh-pop-v1\0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefreshPopRequest {
    pub v: u32,
    pub tenant_id: String,
    pub device_id: String,
    pub session_id: String,
    pub refresh_token_sha256_hex: String,
    pub client_timestamp: i64,
}

/// Pre-Authentication Encoding (PAE) per the PASETO v4 specification.
pub fn paseto_pae(pieces: &[&[u8]]) -> Vec<u8> {
    let total_len = 8 + pieces.iter().map(|p| 8 + p.len()).sum::<usize>();
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&(pieces.len() as u64).to_le_bytes());
    for piece in pieces {
        out.extend_from_slice(&(piece.len() as u64).to_le_bytes());
        out.extend_from_slice(piece);
    }
    out
}

fn decode_b64url_canonical(input: &str) -> Result<Vec<u8>, CryptoError> {
    if input.is_empty() || input.contains('=') {
        return Err(CryptoError::PasetoError(
            "invalid or padded base64url segment".to_owned(),
        ));
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(input)
        .map_err(|e| CryptoError::PasetoError(format!("base64url decode failed: {e}")))?;
    if URL_SAFE_NO_PAD.encode(&decoded) != input {
        return Err(CryptoError::PasetoError(
            "non-canonical base64url encoding rejected".to_owned(),
        ));
    }
    Ok(decoded)
}

/// Issues a `v4.public.<payload>.<footer>` token enforcing `exp - iat <= 15 min`.
pub fn issue_paseto_v4_public(
    signing_seed: &[u8; 32],
    claims: &PasetoClaims,
    footer: &PasetoFooter,
    clock: &dyn Clock,
) -> Result<String, CryptoError> {
    if claims.iss.is_empty() || claims.aud.is_empty() || claims.jti.is_empty() {
        return Err(CryptoError::PasetoError(
            "iss, aud, and jti must be non-empty".to_owned(),
        ));
    }
    if footer.kid.is_empty() {
        return Err(CryptoError::PasetoError(
            "footer kid must be non-empty".to_owned(),
        ));
    }
    if claims.auth_epoch != footer.auth_epoch {
        return Err(CryptoError::PasetoError(
            "claims auth_epoch must match footer auth_epoch".to_owned(),
        ));
    }
    let ttl = claims
        .exp
        .checked_sub(claims.iat)
        .ok_or_else(|| CryptoError::PasetoError("exp/iat overflow".to_owned()))?;
    if ttl <= 0 || ttl > MAX_PASETO_TTL_SECS {
        return Err(CryptoError::PasetoError(format!(
            "invalid token ttl {ttl}s (must be 1..={MAX_PASETO_TTL_SECS})"
        )));
    }
    if claims.nbf > claims.exp {
        return Err(CryptoError::PasetoError(
            "nbf must not exceed exp".to_owned(),
        ));
    }
    let now_s = clock.now_unix_millis().div_euclid(1000);
    if now_s >= claims.exp {
        return Err(CryptoError::PasetoError(
            "cannot issue an already-expired token".to_owned(),
        ));
    }

    let payload_bytes = serde_json::to_vec(claims)
        .map_err(|e| CryptoError::PasetoError(format!("claims serialize failed: {e}")))?;
    let footer_bytes = serde_json::to_vec(footer)
        .map_err(|e| CryptoError::PasetoError(format!("footer serialize failed: {e}")))?;
    let m2 = paseto_pae(&[PASETO_V4_PUBLIC_HEADER, &payload_bytes, &footer_bytes, b""]);

    let sk = SigningKey::from_bytes(signing_seed);
    let sig = sk.sign(&m2).to_bytes();

    let mut body = Vec::with_capacity(payload_bytes.len() + ED25519_SIG_LEN);
    body.extend_from_slice(&payload_bytes);
    body.extend_from_slice(&sig);

    Ok(format!(
        "v4.public.{}.{}",
        URL_SAFE_NO_PAD.encode(&body),
        URL_SAFE_NO_PAD.encode(&footer_bytes)
    ))
}

/// Verifies a `v4.public.` token using deterministic `Clock` injection.
pub fn verify_paseto_v4_public(
    pubkey: &[u8; 32],
    token: &str,
    expected_iss: &str,
    expected_aud: &str,
    expected_kid: &str,
    min_auth_epoch: u32,
    clock: &dyn Clock,
) -> Result<PasetoClaims, CryptoError> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 4 || parts[0] != "v4" || parts[1] != "public" {
        return Err(CryptoError::PasetoError(
            "expected v4.public.<payload>.<footer>".to_owned(),
        ));
    }

    let body = decode_b64url_canonical(parts[2])?;
    let footer_bytes = decode_b64url_canonical(parts[3])?;
    if body.len() <= ED25519_SIG_LEN {
        return Err(CryptoError::PasetoError(
            "payload shorter than signature".to_owned(),
        ));
    }
    let (payload_bytes, sig_slice) = body.split_at(body.len() - ED25519_SIG_LEN);
    let sig_bytes: [u8; ED25519_SIG_LEN] = sig_slice
        .try_into()
        .map_err(|_| CryptoError::PasetoError("invalid signature length".to_owned()))?;

    let m2 = paseto_pae(&[PASETO_V4_PUBLIC_HEADER, payload_bytes, &footer_bytes, b""]);
    let vk = VerifyingKey::from_bytes(pubkey)
        .map_err(|e| CryptoError::PasetoError(format!("invalid ed25519 pubkey: {e}")))?;
    let sig = Signature::from_bytes(&sig_bytes);
    vk.verify_strict(&m2, &sig)
        .map_err(|e| CryptoError::PasetoError(format!("signature verification failed: {e}")))?;

    let footer: PasetoFooter = serde_json::from_slice(&footer_bytes)
        .map_err(|e| CryptoError::PasetoError(format!("invalid footer json: {e}")))?;
    let claims: PasetoClaims = serde_json::from_slice(payload_bytes)
        .map_err(|e| CryptoError::PasetoError(format!("invalid claims json: {e}")))?;

    if !constant_time_eq(footer.kid.as_bytes(), expected_kid.as_bytes()) {
        return Err(CryptoError::PasetoError("kid mismatch".to_owned()));
    }
    if footer.auth_epoch != claims.auth_epoch {
        return Err(CryptoError::PasetoError(
            "footer/claims auth_epoch mismatch".to_owned(),
        ));
    }
    if claims.auth_epoch < min_auth_epoch {
        return Err(CryptoError::PasetoError(
            "token auth_epoch revoked".to_owned(),
        ));
    }
    if claims.iss != expected_iss {
        return Err(CryptoError::PasetoError("iss mismatch".to_owned()));
    }
    if claims.aud != expected_aud {
        return Err(CryptoError::PasetoError("aud mismatch".to_owned()));
    }
    if claims.jti.is_empty() {
        return Err(CryptoError::PasetoError("jti must be non-empty".to_owned()));
    }

    let ttl = claims
        .exp
        .checked_sub(claims.iat)
        .ok_or_else(|| CryptoError::PasetoError("exp/iat overflow".to_owned()))?;
    if ttl <= 0 || ttl > MAX_PASETO_TTL_SECS {
        return Err(CryptoError::PasetoError(
            "token ttl exceeds maximum".to_owned(),
        ));
    }
    let now_s = clock.now_unix_millis().div_euclid(1000);
    if now_s < claims.nbf {
        return Err(CryptoError::PasetoError("token not yet valid".to_owned()));
    }
    if now_s >= claims.exp {
        return Err(CryptoError::PasetoError("token expired".to_owned()));
    }

    Ok(claims)
}

/// Computes lowercase hex SHA-256 of a 256-bit refresh token.
pub fn hash_refresh_token(token_32: &[u8; 32]) -> String {
    hex::encode(Sha256::digest(token_32))
}

/// Verifies `/auth/refresh` PoP (`nuka-refresh-pop-v1\0`) independent of access PASETO expiry.
pub fn verify_refresh_pop(
    request: &RefreshPopRequest,
    expected_refresh_sha256_hex: &str,
    device_spki_der: &[u8],
    sig_der: &[u8],
    clock: &dyn Clock,
) -> Result<(), CryptoError> {
    if request.v != 1 {
        return Err(CryptoError::PasetoError(format!(
            "unsupported refresh PoP version {}",
            request.v
        )));
    }
    if request.tenant_id.trim().is_empty()
        || request.device_id.trim().is_empty()
        || request.session_id.trim().is_empty()
        || request.refresh_token_sha256_hex.trim().is_empty()
        || expected_refresh_sha256_hex.trim().is_empty()
    {
        return Err(CryptoError::PasetoError(
            "refresh PoP identifiers and hash must be non-empty".to_owned(),
        ));
    }
    if !constant_time_eq(
        request.refresh_token_sha256_hex.as_bytes(),
        expected_refresh_sha256_hex.as_bytes(),
    ) {
        return Err(CryptoError::PasetoError(
            "refresh_token_sha256_hex mismatch".to_owned(),
        ));
    }
    let now_s = i128::from(clock.now_unix_millis().div_euclid(1000));
    let client_s = i128::from(request.client_timestamp);
    if (now_s - client_s).abs() > i128::from(MAX_REFRESH_POP_SKEW_SECS) {
        return Err(CryptoError::PasetoError(
            "refresh PoP client_timestamp skew exceeds 300s".to_owned(),
        ));
    }
    let value = serde_json::to_value(request)
        .map_err(|e| CryptoError::JcsError(format!("refresh PoP json failed: {e}")))?;
    verify_domain_jcs_es256(device_spki_der, tags::REFRESH_POP, &value, sig_der)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::signing::{P256Keypair, sign_domain_jcs_es256};
    use nuka_ports::FakeClock;

    #[test]
    fn verify_refresh_pop_rejects_bad_version_and_empty_ids() {
        let clock = FakeClock::new(1_700_000_000_000);
        let kp = P256Keypair::from_seed([0x33u8; 32]).unwrap();
        let hash = hash_refresh_token(&[0x44u8; 32]);
        let base = RefreshPopRequest {
            v: 1,
            tenant_id: "tnt_a".to_owned(),
            device_id: "dev_1".to_owned(),
            session_id: "ses_1".to_owned(),
            refresh_token_sha256_hex: hash.clone(),
            client_timestamp: 1_700_000_000,
        };

        let mut bad_ver = base.clone();
        bad_ver.v = 2;
        let sig = sign_domain_jcs_es256(
            &kp,
            tags::REFRESH_POP,
            &serde_json::to_value(&bad_ver).unwrap(),
        )
        .unwrap();
        assert!(verify_refresh_pop(&bad_ver, &hash, &kp.pubkey_spki_der(), &sig, &clock).is_err());

        let mut empty_tenant = base.clone();
        empty_tenant.tenant_id = "  ".to_owned();
        let s = sign_domain_jcs_es256(
            &kp,
            tags::REFRESH_POP,
            &serde_json::to_value(&empty_tenant).unwrap(),
        )
        .unwrap();
        assert!(
            verify_refresh_pop(&empty_tenant, &hash, &kp.pubkey_spki_der(), &s, &clock).is_err()
        );

        let mut empty_dev = base.clone();
        empty_dev.device_id = String::new();
        let s = sign_domain_jcs_es256(
            &kp,
            tags::REFRESH_POP,
            &serde_json::to_value(&empty_dev).unwrap(),
        )
        .unwrap();
        assert!(verify_refresh_pop(&empty_dev, &hash, &kp.pubkey_spki_der(), &s, &clock).is_err());

        let mut empty_ses = base.clone();
        empty_ses.session_id = String::new();
        let s = sign_domain_jcs_es256(
            &kp,
            tags::REFRESH_POP,
            &serde_json::to_value(&empty_ses).unwrap(),
        )
        .unwrap();
        assert!(verify_refresh_pop(&empty_ses, &hash, &kp.pubkey_spki_der(), &s, &clock).is_err());

        let mut empty_hash = base;
        empty_hash.refresh_token_sha256_hex = String::new();
        let s = sign_domain_jcs_es256(
            &kp,
            tags::REFRESH_POP,
            &serde_json::to_value(&empty_hash).unwrap(),
        )
        .unwrap();
        assert!(verify_refresh_pop(&empty_hash, "", &kp.pubkey_spki_der(), &s, &clock).is_err());
    }
}
