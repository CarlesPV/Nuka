//! `STREAM` (`NUKB`) chunked disk blob encryption with full-header AAD and truncation protection.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use zeroize::Zeroize;

use crate::crypto::CryptoError;
use crate::crypto::aead::TAG_LEN;
use crate::crypto::kdf::derive_blob_key;

pub const NUKB_MAGIC: &[u8; 4] = b"NUKB";
pub const NUKB_VERSION: u16 = 1;
pub const NUKB_DEFAULT_CHUNK_SIZE: u32 = 65_536;
const NUKB_HEADER_LEN: usize = 4 + 2 + 4 + 16 + 4 + 4; // 34 bytes

/// Header serialized at the start of every `NUKB` blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NukbHeader {
    pub key_version: u32,
    pub blob_id: [u8; 16],
    pub nonce_prefix: [u8; 4],
    pub chunk_size: u32,
}

fn serialize_header(header: &NukbHeader) -> [u8; NUKB_HEADER_LEN] {
    let mut buf = [0u8; NUKB_HEADER_LEN];
    buf[0..4].copy_from_slice(NUKB_MAGIC);
    buf[4..6].copy_from_slice(&NUKB_VERSION.to_be_bytes());
    buf[6..10].copy_from_slice(&header.key_version.to_be_bytes());
    buf[10..26].copy_from_slice(&header.blob_id);
    buf[26..30].copy_from_slice(&header.nonce_prefix);
    buf[30..34].copy_from_slice(&header.chunk_size.to_be_bytes());
    buf
}

fn parse_header(bytes: &[u8]) -> Result<(NukbHeader, [u8; NUKB_HEADER_LEN]), CryptoError> {
    if bytes.len() < NUKB_HEADER_LEN {
        return Err(CryptoError::StreamError(
            "stream shorter than NUKB header".to_owned(),
        ));
    }
    let mut raw = [0u8; NUKB_HEADER_LEN];
    raw.copy_from_slice(&bytes[..NUKB_HEADER_LEN]);
    if &raw[0..4] != NUKB_MAGIC {
        return Err(CryptoError::StreamError("invalid NUKB magic".to_owned()));
    }
    let ver = u16::from_be_bytes([raw[4], raw[5]]);
    if ver != NUKB_VERSION {
        return Err(CryptoError::StreamError(format!(
            "unsupported NUKB version {ver}"
        )));
    }
    let key_version = u32::from_be_bytes([raw[6], raw[7], raw[8], raw[9]]);
    let mut blob_id = [0u8; 16];
    blob_id.copy_from_slice(&raw[10..26]);
    let mut nonce_prefix = [0u8; 4];
    nonce_prefix.copy_from_slice(&raw[26..30]);
    let chunk_size = u32::from_be_bytes([raw[30], raw[31], raw[32], raw[33]]);
    if chunk_size == 0 {
        return Err(CryptoError::StreamError(
            "NUKB chunk_size must be > 0".to_owned(),
        ));
    }
    Ok((
        NukbHeader {
            key_version,
            blob_id,
            nonce_prefix,
            chunk_size,
        },
        raw,
    ))
}

fn chunk_nonce(prefix: &[u8; 4], chunk_index: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[0..4].copy_from_slice(prefix);
    n[4..12].copy_from_slice(&chunk_index.to_be_bytes());
    n
}

fn chunk_aad(raw_header: &[u8; NUKB_HEADER_LEN], chunk_index: u64, is_final: u8) -> [u8; 43] {
    let mut aad = [0u8; NUKB_HEADER_LEN + 8 + 1];
    aad[0..NUKB_HEADER_LEN].copy_from_slice(raw_header);
    aad[NUKB_HEADER_LEN..NUKB_HEADER_LEN + 8].copy_from_slice(&chunk_index.to_be_bytes());
    aad[NUKB_HEADER_LEN + 8] = is_final;
    aad
}

/// Encrypts `plaintext` into the `NUKB` chunked authenticated stream format.
pub fn stream_encrypt(
    dek: &[u8; 32],
    tenant_id: &str,
    header: &NukbHeader,
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if header.chunk_size == 0 {
        return Err(CryptoError::StreamError(
            "NUKB chunk_size must be > 0".to_owned(),
        ));
    }
    let chunk_size = header.chunk_size as usize;
    let raw_header = serialize_header(header);
    let mut blob_key = derive_blob_key(dek, &header.blob_id, tenant_id, header.key_version)?;
    let cipher = Aes256Gcm::new_from_slice(&blob_key).map_err(|e| {
        blob_key.zeroize();
        CryptoError::StreamError(format!("cipher init failed: {e}"))
    })?;
    blob_key.zeroize();

    let chunk_count = if plaintext.is_empty() {
        1
    } else {
        plaintext.len().div_ceil(chunk_size)
    };
    let mut out = Vec::with_capacity(NUKB_HEADER_LEN + plaintext.len() + chunk_count * TAG_LEN);
    out.extend_from_slice(&raw_header);

    if plaintext.is_empty() {
        let nonce = chunk_nonce(&header.nonce_prefix, 0);
        let aad = chunk_aad(&raw_header, 0, 1);
        let ct = cipher
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: &[],
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::StreamError("stream chunk encrypt failed".to_owned()))?;
        out.extend_from_slice(&ct);
        return Ok(out);
    }

    for (idx, chunk) in plaintext.chunks(chunk_size).enumerate() {
        let chunk_idx = u64::try_from(idx)
            .map_err(|_| CryptoError::StreamError("chunk index overflow".to_owned()))?;
        let is_final = u8::from(idx + 1 == chunk_count);
        let nonce = chunk_nonce(&header.nonce_prefix, chunk_idx);
        let aad = chunk_aad(&raw_header, chunk_idx, is_final);
        let ct = cipher
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: chunk,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::StreamError("stream chunk encrypt failed".to_owned()))?;
        out.extend_from_slice(&ct);
    }

    Ok(out)
}

/// Decrypts and verifies a `NUKB` authenticated stream blob (rejects flip, reorder, truncation, trailing bytes).
pub fn stream_decrypt(
    dek: &[u8; 32],
    tenant_id: &str,
    encoded: &[u8],
) -> Result<(NukbHeader, Vec<u8>), CryptoError> {
    let (header, raw_header) = parse_header(encoded)?;
    let body = &encoded[NUKB_HEADER_LEN..];
    if body.len() < TAG_LEN {
        return Err(CryptoError::StreamError(
            "stream body missing final chunk".to_owned(),
        ));
    }

    let chunk_ct_size = (header.chunk_size as usize)
        .checked_add(TAG_LEN)
        .ok_or_else(|| CryptoError::StreamError("chunk size overflow".to_owned()))?;

    let mut blob_key = derive_blob_key(dek, &header.blob_id, tenant_id, header.key_version)?;
    let cipher = Aes256Gcm::new_from_slice(&blob_key).map_err(|e| {
        blob_key.zeroize();
        CryptoError::StreamError(format!("cipher init failed: {e}"))
    })?;
    blob_key.zeroize();

    let mut out = Vec::with_capacity(body.len());
    let mut offset = 0usize;
    let mut chunk_idx = 0u64;

    loop {
        let remaining = body.len() - offset;
        if remaining < TAG_LEN {
            return Err(CryptoError::StreamError("truncated NUKB chunk".to_owned()));
        }
        let is_final = u8::from(remaining <= chunk_ct_size);
        let take = if is_final == 1 {
            remaining
        } else {
            chunk_ct_size
        };
        let ct_slice = &body[offset..offset + take];
        let nonce = chunk_nonce(&header.nonce_prefix, chunk_idx);
        let aad = chunk_aad(&raw_header, chunk_idx, is_final);
        let pt = cipher
            .decrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: ct_slice,
                    aad: &aad,
                },
            )
            .map_err(|_| {
                CryptoError::StreamError(format!("NUKB authentication failed at chunk {chunk_idx}"))
            })?;
        out.extend_from_slice(&pt);
        offset += take;
        if is_final == 1 {
            break;
        }
        chunk_idx = chunk_idx
            .checked_add(1)
            .ok_or_else(|| CryptoError::StreamError("chunk index overflow".to_owned()))?;
    }

    Ok((header, out))
}
