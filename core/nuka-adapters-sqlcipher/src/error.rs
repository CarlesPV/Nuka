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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage_error_display_and_conversions() {
        let serde_err: serde_json::Error =
            serde_json::from_str::<serde_json::Value>("{").unwrap_err();
        let err_serde = StorageError::from(serde_err);
        assert!(err_serde.to_string().contains("serialization error"));

        let err_crypto = StorageError::from(CryptoError::AeadError("tag mismatch".to_owned()));
        assert!(err_crypto.to_string().contains("crypto error"));

        let err_domain = StorageError::from(DomainError::Forbidden("denied".to_owned()));
        assert!(err_domain.to_string().contains("domain error"));

        let err_io = StorageError::from(std::io::Error::new(std::io::ErrorKind::NotFound, "nope"));
        assert!(err_io.to_string().contains("io error"));

        let variants = [
            StorageError::Sqlite("boom".to_owned()),
            StorageError::SchemaVersionSkew {
                vault: 1,
                ephemeral: 2,
            },
            StorageError::Integrity("bad".to_owned()),
            StorageError::CheckpointBusy(3),
            StorageError::InsufficientDiskSpace {
                required_bytes: 100,
                available_bytes: 10,
            },
            StorageError::Rekey("rk".to_owned()),
            StorageError::Reencrypt("re".to_owned()),
            StorageError::Pool("full".to_owned()),
            StorageError::UnsupportedFeature("vec0"),
            StorageError::InvalidArgument("arg".to_owned()),
        ];
        for err in variants {
            let msg = err.to_string();
            assert!(!msg.is_empty());
            let dom = DomainError::from(err);
            assert!(matches!(dom, DomainError::PortFailure(_)));
        }
    }
}
