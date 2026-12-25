//! Cryptographic domain tags, redaction helpers, and tracing layer stub.

use std::fmt;

/// Canonical HKDF/AAD/signature domain separation tags (`nuka-<domain>-v1\0`).
pub mod tags {
    pub const AAD: &[u8] = b"nuka-aad-v1\0";
    pub const VAULT_HEADER: &[u8] = b"nuka-vault-hdr-v1\0";
    pub const STREAM_BLOB: &[u8] = b"nuka-stream-blob-v1\0";
    pub const TOMBSTONES: &[u8] = b"nuka-tombstones-v1\0";
    pub const REFRESH_POP: &[u8] = b"nuka-refresh-pop-v1\0";
    pub const SAS: &[u8] = b"nuka-sas-v1\0";
    pub const DR_ACK: &[u8] = b"nuka-dr-ack-v1\0";
    pub const L3_APPROVAL: &[u8] = b"nuka-l3-approval-v1\0";
    pub const L3_INQUIRY: &[u8] = b"nuka-l3-inquiry-v1\0";
    pub const L3_RECONCILE: &[u8] = b"nuka-l3-reconcile-v1\0";
    pub const ARSOLP_DUAL: &[u8] = b"nuka-arsolp-dual-v1\0";
}

/// Wrapper preventing accidental secret or PII emission in `Debug` or `Display` logs.
pub struct Redacted<T>(T);

impl<T> Redacted<T> {
    pub const fn new(inner: T) -> Self {
        Self(inner)
    }

    pub fn expose(&self) -> &T {
        &self.0
    }
}

impl<T> fmt::Debug for Redacted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl<T> fmt::Display for Redacted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Placeholder for the JSON redacting tracing layer wired in F1A.
#[derive(Debug, Default, Clone, Copy)]
pub struct RedactingJsonLayer;
