//! Error types for `nuka-adapters-ai`.
//!
//! Invariant: error messages and `Debug` representations MUST NEVER include raw API keys,
//! bearer tokens, or `reasoning_content` payloads.

use std::path::PathBuf;
use thiserror::Error;

/// Failures raised by AI router, API key loader, preset validator, and model lock verifier.
#[derive(Debug, Error)]
pub enum AiAdapterError {
    #[error("API key file error for `{path}`: {reason}")]
    ApiKey { path: PathBuf, reason: String },

    #[error("invalid models lock manifest `{path}`: {reason}")]
    LockManifest { path: PathBuf, reason: String },

    #[error("artifact `{artifact_id}` verification failed: {reason}")]
    ArtifactVerification { artifact_id: String, reason: String },

    #[error("llama preset error in `{path}`: {reason}")]
    PresetConfig { path: PathBuf, reason: String },

    #[error("invalid llama router configuration: {0}")]
    InvalidConfig(String),

    #[error("llama router HTTP error (status {status}): {reason}")]
    HttpStatus { status: u16, reason: String },

    #[error("llama router transport error: {0}")]
    Transport(String),

    #[error("llama router response decode error: {0}")]
    ResponseDecode(String),

    #[error("I/O error at `{path}`: {reason}")]
    Io { path: PathBuf, reason: String },
}
