//! `tombstones_ledger.enc` (`NUKT`) append-only big-endian encrypted tombstone chain.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::crypto::aead::{aead_open, aead_seal};
use crate::crypto::redaction::constant_time_eq;
use crate::crypto::{CryptoError, append_lp, tags};

pub const NUKT_MAGIC: &[u8; 4] = b"NUKT";
pub const NUKT_VERSION: u16 = 1;

/// Anti-truncation manifest signed by `server_ed25519_audit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NuktManifest {
    pub tenant_id: String,
    pub record_count: u64,
    pub head_hash: [u8; 32],
    pub server_sig_ed25519: Vec<u8>,
}

/// Append-only `NUKT` ledger builder encrypted with `app_aead_kek`.
#[derive(Debug, Clone)]
pub struct NuktLedger {
    tenant_id: String,
    buf: Vec<u8>,
    record_count: u64,
    head_hash: [u8; 32],
}

fn build_header(tenant_id: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 2 + 4 + tenant_id.len());
    out.extend_from_slice(NUKT_MAGIC);
    out.extend_from_slice(&NUKT_VERSION.to_be_bytes());
    append_lp(&mut out, tenant_id.as_bytes());
    out
}

fn build_record_aad(tenant_id: &str, record_seq: u64, prev_hash: &[u8; 32]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(tags::TOMBSTONES.len() + 4 + tenant_id.len() + 8 + 32);
    aad.extend_from_slice(tags::TOMBSTONES);
    append_lp(&mut aad, tenant_id.as_bytes());
    aad.extend_from_slice(&record_seq.to_be_bytes());
    aad.extend_from_slice(prev_hash);
    aad
}

fn next_chain_hash(
    prev_hash: &[u8; 32],
    blind_key_version: u32,
    record_seq: u64,
    sealed: &[u8],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(prev_hash);
    hasher.update(blind_key_version.to_be_bytes());
    hasher.update(record_seq.to_be_bytes());
    hasher.update(sealed);
    hasher.finalize().into()
}

fn manifest_signing_bytes(tenant_id: &str, record_count: u64, head_hash: &[u8; 32]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(tags::TOMBSTONES.len() + 4 + tenant_id.len() + 8 + 32);
    msg.extend_from_slice(tags::TOMBSTONES);
    append_lp(&mut msg, tenant_id.as_bytes());
    msg.extend_from_slice(&record_count.to_be_bytes());
    msg.extend_from_slice(head_hash);
    msg
}

impl NuktLedger {
    pub fn new(tenant_id: impl Into<String>) -> Self {
        let tenant_id = tenant_id.into();
        let buf = build_header(&tenant_id);
        Self {
            tenant_id,
            buf,
            record_count: 0,
            head_hash: [0u8; 32],
        }
    }

    pub fn append(
        &mut self,
        app_aead_kek: &[u8; 32],
        nonce: &[u8; 12],
        blind_key_version: u32,
        plaintext: &[u8],
    ) -> Result<(), CryptoError> {
        let seq = self
            .record_count
            .checked_add(1)
            .ok_or_else(|| CryptoError::TombstoneError("record_seq overflow".to_owned()))?;
        let aad = build_record_aad(&self.tenant_id, seq, &self.head_hash);
        let sealed = aead_seal(app_aead_kek, nonce, &aad, plaintext)?;
        let body_len = 4usize
            .checked_add(8)
            .and_then(|v| v.checked_add(32))
            .and_then(|v| v.checked_add(sealed.len()))
            .ok_or_else(|| CryptoError::TombstoneError("record length overflow".to_owned()))?;
        let body_len_u32 = u32::try_from(body_len)
            .map_err(|_| CryptoError::TombstoneError("record exceeds u32::MAX".to_owned()))?;

        self.buf.extend_from_slice(&body_len_u32.to_be_bytes());
        self.buf.extend_from_slice(&blind_key_version.to_be_bytes());
        self.buf.extend_from_slice(&seq.to_be_bytes());
        self.buf.extend_from_slice(&self.head_hash);
        self.buf.extend_from_slice(&sealed);

        self.head_hash = next_chain_hash(&self.head_hash, blind_key_version, seq, &sealed);
        self.record_count = seq;
        Ok(())
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.buf.clone()
    }

    pub fn record_count(&self) -> u64 {
        self.record_count
    }

    pub fn head_hash(&self) -> [u8; 32] {
        self.head_hash
    }

    pub fn sign_manifest(
        &self,
        audit_ed25519_seed: &[u8; 32],
    ) -> Result<NuktManifest, CryptoError> {
        let sk = SigningKey::from_bytes(audit_ed25519_seed);
        let msg = manifest_signing_bytes(&self.tenant_id, self.record_count, &self.head_hash);
        let sig = sk.sign(&msg).to_bytes().to_vec();
        Ok(NuktManifest {
            tenant_id: self.tenant_id.clone(),
            record_count: self.record_count,
            head_hash: self.head_hash,
            server_sig_ed25519: sig,
        })
    }

    /// Verifies chain integrity and returns `(blind_key_version, plaintext)` for every record.
    #[allow(clippy::type_complexity)]
    pub fn verify_and_read_records(
        bytes: &[u8],
        app_aead_kek: &[u8; 32],
        expected_tenant_id: &str,
    ) -> Result<(Vec<(u32, Vec<u8>)>, [u8; 32]), CryptoError> {
        if bytes.len() < 10 {
            return Err(CryptoError::TombstoneError(
                "NUKT ledger shorter than header".to_owned(),
            ));
        }
        if &bytes[0..4] != NUKT_MAGIC {
            return Err(CryptoError::TombstoneError("invalid NUKT magic".to_owned()));
        }
        let ver = u16::from_be_bytes([bytes[4], bytes[5]]);
        if ver != NUKT_VERSION {
            return Err(CryptoError::TombstoneError(format!(
                "unsupported NUKT version {ver}"
            )));
        }
        let tenant_len = u32::from_be_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]) as usize;
        let header_end = 10usize
            .checked_add(tenant_len)
            .ok_or_else(|| CryptoError::TombstoneError("tenant_id length overflow".to_owned()))?;
        if bytes.len() < header_end {
            return Err(CryptoError::TombstoneError(
                "truncated NUKT tenant_id".to_owned(),
            ));
        }
        let tenant_id = std::str::from_utf8(&bytes[10..header_end])
            .map_err(|_| CryptoError::TombstoneError("invalid utf-8 tenant_id".to_owned()))?;
        if tenant_id != expected_tenant_id {
            return Err(CryptoError::TombstoneError(
                "NUKT tenant_id mismatch".to_owned(),
            ));
        }

        let mut offset = header_end;
        let mut expected_seq = 1u64;
        let mut current_hash = [0u8; 32];
        let mut records = Vec::new();

        while offset < bytes.len() {
            if bytes.len() - offset < 4 {
                return Err(CryptoError::TombstoneError(
                    "truncated NUKT record length".to_owned(),
                ));
            }
            let body_len = u32::from_be_bytes([
                bytes[offset],
                bytes[offset + 1],
                bytes[offset + 2],
                bytes[offset + 3],
            ]) as usize;
            offset += 4;
            if body_len < 4 + 8 + 32 || bytes.len() - offset < body_len {
                return Err(CryptoError::TombstoneError(
                    "truncated or invalid NUKT record body".to_owned(),
                ));
            }
            let body = &bytes[offset..offset + body_len];
            offset += body_len;

            let blind_key_version = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
            let seq = u64::from_be_bytes([
                body[4], body[5], body[6], body[7], body[8], body[9], body[10], body[11],
            ]);
            let prev_hash = &body[12..44];
            let sealed = &body[44..];

            if seq != expected_seq {
                return Err(CryptoError::TombstoneError(format!(
                    "NUKT record_seq mismatch: expected {expected_seq}, got {seq}"
                )));
            }
            if !constant_time_eq(prev_hash, &current_hash) {
                return Err(CryptoError::TombstoneError(
                    "NUKT prev_record_sha256 chain broken".to_owned(),
                ));
            }

            let aad = build_record_aad(tenant_id, seq, &current_hash);
            let pt = aead_open(app_aead_kek, &aad, sealed)?;
            records.push((blind_key_version, pt));
            current_hash = next_chain_hash(&current_hash, blind_key_version, seq, sealed);
            expected_seq = expected_seq
                .checked_add(1)
                .ok_or_else(|| CryptoError::TombstoneError("record_seq overflow".to_owned()))?;
        }

        Ok((records, current_hash))
    }

    /// Reconstructs an appendable `NuktLedger` from verified raw bytes without re-encrypting
    /// or altering existing nonces, `record_count`, or `head_hash`.
    #[allow(clippy::type_complexity)]
    pub fn from_verified_bytes(
        bytes: Vec<u8>,
        app_aead_kek: &[u8; 32],
        expected_tenant_id: &str,
    ) -> Result<(Self, Vec<(u32, Vec<u8>)>), CryptoError> {
        let (records, head_hash) =
            Self::verify_and_read_records(&bytes, app_aead_kek, expected_tenant_id)?;
        let record_count = u64::try_from(records.len())
            .map_err(|_| CryptoError::TombstoneError("record count overflow".to_owned()))?;
        let ledger = Self {
            tenant_id: expected_tenant_id.to_owned(),
            buf: bytes,
            record_count,
            head_hash,
        };
        Ok((ledger, records))
    }

    pub fn verify_and_read_all(
        bytes: &[u8],
        app_aead_kek: &[u8; 32],
        expected_tenant_id: &str,
    ) -> Result<(Vec<Vec<u8>>, [u8; 32]), CryptoError> {
        let (records, head_hash) =
            Self::verify_and_read_records(bytes, app_aead_kek, expected_tenant_id)?;
        let plaintexts = records.into_iter().map(|(_, pt)| pt).collect();
        Ok((plaintexts, head_hash))
    }

    pub fn verify_manifest_and_ledger(
        bytes: &[u8],
        app_aead_kek: &[u8; 32],
        manifest: &NuktManifest,
        audit_ed25519_pubkey: &[u8; 32],
        min_record_count: u64,
    ) -> Result<(), CryptoError> {
        if manifest.record_count < min_record_count {
            return Err(CryptoError::TombstoneError(format!(
                "NUKT anti-truncation violation: count {} < watermark {min_record_count}",
                manifest.record_count
            )));
        }
        let sig_bytes: [u8; 64] =
            manifest
                .server_sig_ed25519
                .as_slice()
                .try_into()
                .map_err(|_| {
                    CryptoError::SignatureError(
                        "invalid NUKT manifest ed25519 signature length".to_owned(),
                    )
                })?;
        let vk = VerifyingKey::from_bytes(audit_ed25519_pubkey)
            .map_err(|e| CryptoError::SignatureError(format!("invalid audit pubkey: {e}")))?;
        let sig = Signature::from_bytes(&sig_bytes);
        let msg = manifest_signing_bytes(
            &manifest.tenant_id,
            manifest.record_count,
            &manifest.head_hash,
        );
        vk.verify_strict(&msg, &sig).map_err(|e| {
            CryptoError::SignatureError(format!("NUKT manifest signature invalid: {e}"))
        })?;

        let (records, head_hash) =
            Self::verify_and_read_all(bytes, app_aead_kek, &manifest.tenant_id)?;
        let actual_count = u64::try_from(records.len())
            .map_err(|_| CryptoError::TombstoneError("record count overflow".to_owned()))?;
        if actual_count != manifest.record_count {
            return Err(CryptoError::TombstoneError(format!(
                "NUKT record count mismatch: ledger {actual_count} != manifest {}",
                manifest.record_count
            )));
        }
        if !constant_time_eq(&head_hash, &manifest.head_hash) {
            return Err(CryptoError::TombstoneError(
                "NUKT head_hash mismatch against signed manifest".to_owned(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_verified_bytes_preserves_exact_head_hash_and_allows_append() {
        let kek = [0x11u8; 32];
        let mut orig = NuktLedger::new("tnt_exact");
        orig.append(&kek, &[0x01; 12], 1, b"{\"subject_hmac\":\"s1\"}")
            .unwrap();
        orig.append(&kek, &[0x02; 12], 2, b"{\"subject_hmac\":\"s2\"}")
            .unwrap();
        let raw = orig.to_bytes();
        let orig_head = orig.head_hash();

        let (mut reopened, recs) = NuktLedger::from_verified_bytes(raw.clone(), &kek, "tnt_exact")
            .expect("reopen verified bytes");
        assert_eq!(reopened.to_bytes(), raw);
        assert_eq!(reopened.head_hash(), orig_head);
        assert_eq!(reopened.record_count(), 2);
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0].0, 1);
        assert_eq!(recs[1].0, 2);

        reopened
            .append(&kek, &[0x03; 12], 3, b"{\"subject_hmac\":\"s3\"}")
            .expect("append after reopen");
        assert_eq!(reopened.record_count(), 3);
        let (all_recs, final_hash) =
            NuktLedger::verify_and_read_records(&reopened.to_bytes(), &kek, "tnt_exact").unwrap();
        assert_eq!(all_recs.len(), 3);
        assert_eq!(final_hash, reopened.head_hash());
    }
}
