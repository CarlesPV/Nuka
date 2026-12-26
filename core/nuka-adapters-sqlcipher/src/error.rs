//! Storage error type for `nuka-adapters-sqlcipher`.
//! Ensures keys, nonces, and raw SQL parameters are never exposed in error formatting.

use nuka_domain::DomainError;
use nuka_infra_common::crypto::CryptoError;

#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("sqlite error: {0}")]
    Sqlite(String),
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("domain error: {0}")]
    Domain(#[from] DomainError),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serde(String),
    #[error("schema version skew: vault={vault}, ephemeral={ephemeral}")]
    SchemaVersionSkew { vault: i32, ephemeral: i32 },
    #[error("integrity failure: {0}")]
    Integrity(String),
    #[error("checkpoint busy: {0} frames remain")]
    CheckpointBusy(i32),
    #[error(
        "insufficient disk space: required {required_bytes} bytes, available {available_bytes} bytes"
    )]
    InsufficientDiskSpace {
        required_bytes: u64,
        available_bytes: u64,
    },
    #[error("rekey failed: {0}")]
    Rekey(String),
    #[error("reencrypt failed: {0}")]
    Reencrypt(String),
    #[error("pool closed or backpressure rejected: {0}")]
    Pool(String),
    #[error("unsupported feature: {0}")]
    UnsupportedFeature(&'static str),
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
}

impl From<rusqlite::Error> for StorageError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Sqlite(err.to_string())
    }
}

impl From<serde_json::Error> for StorageError {
    fn from(err: serde_json::Error) -> Self {
        Self::Serde(err.to_string())
    }
}

impl From<StorageError> for DomainError {
    fn from(err: StorageError) -> Self {
        DomainError::PortFailure(err.to_string())
    }
}
