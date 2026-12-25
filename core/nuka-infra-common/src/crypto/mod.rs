//! Cryptographic primitives, canonical domain tags, redaction helpers, and tracing layer.
//! Zero `aws-lc-*`, zero `reqwest`, strict `nuka-<domain>-v1\0` separation.

pub mod aead;
pub mod kdf;
pub mod nukt;
pub mod paseto;
pub mod redaction;
pub mod signing;
pub mod stream;
pub mod x509_crl;

pub use redaction::{
    Redacted, RedactingJsonLayer, constant_time_eq, disable_core_dumps, mlock_slice, munlock_slice,
};

use thiserror::Error;

/// Canonical HKDF/AAD/signature domain separation tags (`nuka-<domain>-v1\0`).
pub mod tags {
    pub const TENANT_SALT: &[u8] = b"nuka-tenant-salt-v1\0";
    pub const SQLCIPHER_VAULT_KEK: &[u8] = b"nuka-sqlcipher-vault-kek-v1\0";
    pub const SQLCIPHER_DEK: &[u8] = b"nuka-sqlcipher-dek-v1\0";
    pub const APP_AEAD_KEK: &[u8] = b"nuka-app-aead-kek-v1\0";
    pub const STREAM_BLOB: &[u8] = b"nuka-stream-blob-v1\0";
    pub const BLIND_IDX: &[u8] = b"nuka-blind-idx-v1\0";
    pub const AUDIT_HMAC: &[u8] = b"nuka-audit-hmac-v1\0";
    pub const ED25519_PASETO: &[u8] = b"nuka-ed25519-paseto-v1\0";
    pub const ED25519_AUDIT: &[u8] = b"nuka-ed25519-audit-v1\0";
    pub const AAD: &[u8] = b"nuka-aad-v1\0";
    pub const DEK_WRAP: &[u8] = b"nuka-dek-wrap-v1\0";
    pub const VAULT_HEADER: &[u8] = b"nuka-vault-hdr-v1\0";
    pub const TOMBSTONES: &[u8] = b"nuka-tombstones-v1\0";
    pub const ATTEST: &[u8] = b"nuka-attest-v1\0";
    pub const PAIR: &[u8] = b"nuka-pair-v1\0";
    pub const SAS: &[u8] = b"nuka-sas-v1\0";
    pub const CONFIRM_SAS: &[u8] = b"nuka-confirm-sas-v1\0";
    pub const REFRESH_POP: &[u8] = b"nuka-refresh-pop-v1\0";
    pub const ROTATE_KEY: &[u8] = b"nuka-rotate-key-v1\0";
    pub const CRL_POLICY: &[u8] = b"nuka-crl-policy-v1\0";
    pub const ARSOLP_DUAL: &[u8] = b"nuka-arsolp-dual-v1\0";
    pub const L3_APPROVAL: &[u8] = b"nuka-l3-approval-v1\0";
    pub const L3_INQUIRY: &[u8] = b"nuka-l3-inquiry-v1\0";
    pub const L3_RECONCILE: &[u8] = b"nuka-l3-reconcile-v1\0";
    pub const DR_ACK: &[u8] = b"nuka-dr-ack-v1\0";
    pub const BOOT_UNLOCK: &[u8] = b"nuka-boot-unlock-v1\0";
    pub const AUDIT_CKPT: &[u8] = b"nuka-audit-ckpt-v1\0";
    pub const AUDIT_SEAL: &[u8] = b"nuka-audit-seal-v1\0";
}

/// Appends a length-prefixed slice (`u32_be(len) || bytes`) to `out`.
pub(crate) fn append_lp(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).expect("length-prefixed slice exceeds u32::MAX");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

/// Length-prefixes a byte slice as `u32_be(len) || bytes`.
pub fn lp_encode(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + bytes.len());
    append_lp(&mut out, bytes);
    out
}

/// Errors produced by cryptographic operations in `nuka-infra-common`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CryptoError {
    #[error("invalid mnemonic: {0}")]
    InvalidMnemonic(String),

    #[error("kdf error: {0}")]
    KdfError(String),

    #[error("aead error: {0}")]
    AeadError(String),

    #[error("epoch downgrade rejected: {0}")]
    EpochDowngrade(String),

    #[error("stream format error: {0}")]
    StreamError(String),

    #[error("tombstone ledger error: {0}")]
    TombstoneError(String),

    #[error("signature error: {0}")]
    SignatureError(String),

    #[error("jcs error: {0}")]
    JcsError(String),

    #[error("paseto error: {0}")]
    PasetoError(String),

    #[error("x509/crl/tuf error: {0}")]
    CertificateError(String),

    #[error("policy error: {0}")]
    PolicyError(String),

    #[error("memory lock error: {0}")]
    MlockError(String),
}
