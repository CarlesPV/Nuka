//! Fail-closed Unix Domain Socket (UDS) JSON-line IPC client for `rag_ner_worker_py`.
//!
//! Security invariants:
//! - Session token loaded strictly via [`crate::api_key::load_api_key_file`] (exact `0600`,
//!   `O_NOFOLLOW`, regular file, non-empty, `Zeroizing<String>`).
//! - Rejects symlink socket paths before configuration and before every `connect`.
//! - Custom `Debug` always redacts the session token as `[REDACTED]`.
//! - Bounds read/write timeouts and caps response payload size (`max_response_bytes`).
//! - Fails closed on empty inputs, `> 16` rerank candidates, non-768 embedding vectors,
//!   non-finite floats, out-of-range rerank scores, and non-`ok` status responses.

use std::fmt;
use std::path::{Path, PathBuf};

use nuka_domain::DomainError;
use nuka_ports::{EmbeddingProvider, RerankProvider};
use serde::Deserialize;
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::api_key::{ApiKeySecret, load_api_key_file};
use crate::error::AiAdapterError;

/// Default per-request UDS read/write timeout in milliseconds.
pub const DEFAULT_RAG_WORKER_TIMEOUT_MS: u64 = 5_000;
/// Default maximum accepted UDS JSON-line response size (4 MiB).
pub const DEFAULT_RAG_WORKER_MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
/// Required MRL embedding dimension for `Qwen3-Embedding-0.6B`.
pub const RAG_EMBEDDING_DIM: usize = 768;
/// Maximum candidate count accepted per Stage-2 rerank request.
pub const MAX_RERANK_CANDIDATES: usize = 16;

/// Configuration for [`RagWorkerUdsClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RagWorkerUdsConfig {
    pub socket_path: PathBuf,
    pub token_file: PathBuf,
    pub timeout_ms: u64,
    pub max_response_bytes: usize,
}

impl RagWorkerUdsConfig {
    /// Creates a new configuration with Gate 0 default timeout (5 s) and response cap (4 MiB).
    pub fn new(socket_path: PathBuf, token_file: PathBuf) -> Self {
        Self {
            socket_path,
            token_file,
            timeout_ms: DEFAULT_RAG_WORKER_TIMEOUT_MS,
            max_response_bytes: DEFAULT_RAG_WORKER_MAX_RESPONSE_BYTES,
        }
    }
}

/// Health response returned by `rag_ner_worker_py` `op = "health"`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct RagWorkerHealth {
    pub worker: String,
    pub version: String,
    pub phase: String,
    pub offline_mode: bool,
    pub torch_loaded: bool,
    pub models_loaded: Vec<String>,
}

/// Fail-closed synchronous UDS JSON-line client for `rag_ner_worker_py`.
pub struct RagWorkerUdsClient {
    socket_path: PathBuf,
    session_token: ApiKeySecret,
    timeout_ms: u64,
    max_response_bytes: usize,
}

impl fmt::Debug for RagWorkerUdsClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RagWorkerUdsClient")
            .field("socket_path", &self.socket_path)
            .field("session_token", &"[REDACTED]")
            .field("timeout_ms", &self.timeout_ms)
            .field("max_response_bytes", &self.max_response_bytes)
            .finish()
    }
}

fn validate_socket_path_syntax(path: &Path) -> Result<(), AiAdapterError> {
    let raw = path.to_str().ok_or_else(|| {
        AiAdapterError::InvalidConfig("socket_path must be valid UTF-8".to_owned())
    })?;
    if raw.is_empty() {
        return Err(AiAdapterError::InvalidConfig(
            "socket_path must not be empty".to_owned(),
        ));
    }
    if raw.contains('\0') {
        return Err(AiAdapterError::InvalidConfig(
            "socket_path must not contain NUL bytes".to_owned(),
        ));
    }
    Ok(())
}

fn reject_symlink_if_exists(path: &Path) -> Result<(), AiAdapterError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(AiAdapterError::InvalidConfig(format!(
                    "socket_path `{}` must not be a symlink",
                    path.display()
                )));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(AiAdapterError::Io {
            path: path.to_path_buf(),
            reason: format!("failed to inspect socket_path metadata: {err}"),
        }),
    }
}

impl RagWorkerUdsClient {
    /// Validates configuration and loads the `0600` session token without following symlinks.
    pub fn from_config(config: RagWorkerUdsConfig) -> Result<Self, AiAdapterError> {
        if config.timeout_ms == 0 {
            return Err(AiAdapterError::InvalidConfig(
                "timeout_ms must be greater than zero".to_owned(),
            ));
        }
        if config.max_response_bytes == 0 {
            return Err(AiAdapterError::InvalidConfig(
                "max_response_bytes must be greater than zero".to_owned(),
            ));
        }
        validate_socket_path_syntax(&config.socket_path)?;
        reject_symlink_if_exists(&config.socket_path)?;

        let session_token = load_api_key_file(&config.token_file)?;

        Ok(Self {
            socket_path: config.socket_path,
            session_token,
            timeout_ms: config.timeout_ms,
            max_response_bytes: config.max_response_bytes,
        })
    }

    fn base_request(&self, op: &str) -> Map<String, Value> {
        let mut map = Map::new();
        map.insert("op".to_owned(), Value::String(op.to_owned()));
        map.insert(
            "session_token".to_owned(),
            Value::String(self.session_token.as_str().to_owned()),
        );
        map
    }

    #[cfg(unix)]
    fn send_request(&self, payload: &Value) -> Result<Value, DomainError> {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::os::unix::net::UnixStream;
        use std::time::Duration;

        // Re-check symlink status immediately before connecting (TOCTOU defense-in-depth).
        match std::fs::symlink_metadata(&self.socket_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(DomainError::PolicyViolation(
                        "RAG worker socket path must not be a symlink".to_owned(),
                    ));
                }
            }
            Err(err) => {
                return Err(DomainError::PortFailure(format!(
                    "RAG worker socket unavailable: {err}"
                )));
            }
        }

        let mut stream = UnixStream::connect(&self.socket_path).map_err(|err| {
            DomainError::PortFailure(format!("failed to connect to RAG worker UDS: {err}"))
        })?;

        let timeout = Duration::from_millis(self.timeout_ms);
        stream.set_read_timeout(Some(timeout)).map_err(|err| {
            DomainError::PortFailure(format!("failed to set UDS read timeout: {err}"))
        })?;
        stream.set_write_timeout(Some(timeout)).map_err(|err| {
            DomainError::PortFailure(format!("failed to set UDS write timeout: {err}"))
        })?;

        let mut encoded = Zeroizing::new(serde_json::to_vec(payload).map_err(|err| {
            DomainError::PortFailure(format!("failed to serialize RAG worker request: {err}"))
        })?);
        encoded.push(b'\n');

        stream.write_all(&encoded).map_err(|err| {
            DomainError::PortFailure(format!("failed to write RAG worker request: {err}"))
        })?;
        stream.flush().map_err(|err| {
            DomainError::PortFailure(format!("failed to flush RAG worker request: {err}"))
        })?;

        let limit = (self.max_response_bytes as u64).saturating_add(1);
        let mut reader = BufReader::new(stream.take(limit));
        let mut raw = Vec::new();
        reader.read_until(b'\n', &mut raw).map_err(|err| {
            DomainError::PortFailure(format!("failed to read RAG worker response: {err}"))
        })?;

        if raw.len() > self.max_response_bytes {
            return Err(DomainError::PolicyViolation(format!(
                "RAG worker response exceeded maximum of {} bytes",
                self.max_response_bytes
            )));
        }

        if raw.is_empty() {
            return Err(DomainError::PortFailure(
                "RAG worker returned an empty response".to_owned(),
            ));
        }

        let value: Value = serde_json::from_slice(&raw).map_err(|err| {
            DomainError::PortFailure(format!("failed to decode RAG worker JSON response: {err}"))
        })?;

        let status = value.get("status").and_then(Value::as_str);
        if status != Some("ok") {
            let reason = value
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("non-ok status");
            return Err(DomainError::PortFailure(format!(
                "RAG worker rejected request: {reason}"
            )));
        }

        Ok(value)
    }

    #[cfg(not(unix))]
    fn send_request(&self, _payload: &Value) -> Result<Value, DomainError> {
        Err(DomainError::PortFailure(
            "UDS IPC requires Linux/Unix".to_owned(),
        ))
    }

    /// Queries worker liveness, offline posture, and loaded models.
    pub fn health(&self, trace_id: Option<&str>) -> Result<RagWorkerHealth, DomainError> {
        let mut req = self.base_request("health");
        if let Some(tid) = trace_id {
            req.insert("trace_id".to_owned(), Value::String(tid.to_owned()));
        }
        let resp = self.send_request(&Value::Object(req))?;
        serde_json::from_value(resp).map_err(|err| {
            DomainError::PortFailure(format!("invalid RAG worker health response: {err}"))
        })
    }

    /// Requests unloading one named model (or all loaded models when `model` is `None`).
    pub fn unload(&self, model: Option<&str>) -> Result<Vec<String>, DomainError> {
        let mut req = self.base_request("unload");
        if let Some(name) = model {
            req.insert("model".to_owned(), Value::String(name.to_owned()));
        }
        let resp = self.send_request(&Value::Object(req))?;
        let unloaded_val = resp.get("unloaded").ok_or_else(|| {
            DomainError::PortFailure(
                "RAG worker unload response missing `unloaded` field".to_owned(),
            )
        })?;
        serde_json::from_value(unloaded_val.clone()).map_err(|err| {
            DomainError::PortFailure(format!("invalid RAG worker unload response: {err}"))
        })
    }
}

fn parse_embedding_vector(resp: &Value) -> Result<Vec<f32>, DomainError> {
    let raw_vec = if let Some(single) = resp.get("embedding") {
        single.as_array().ok_or_else(|| {
            DomainError::PortFailure("RAG worker `embedding` field must be an array".to_owned())
        })?
    } else if let Some(batch) = resp.get("embeddings") {
        let rows = batch.as_array().ok_or_else(|| {
            DomainError::PortFailure("RAG worker `embeddings` field must be an array".to_owned())
        })?;
        if rows.len() != 1 {
            return Err(DomainError::PortFailure(format!(
                "RAG worker `embeddings` batch must contain exactly 1 vector, got {}",
                rows.len()
            )));
        }
        rows[0].as_array().ok_or_else(|| {
            DomainError::PortFailure("RAG worker `embeddings[0]` entry must be an array".to_owned())
        })?
    } else {
        return Err(DomainError::PortFailure(
            "RAG worker embed response missing `embedding` or `embeddings` field".to_owned(),
        ));
    };

    if raw_vec.len() != RAG_EMBEDDING_DIM {
        return Err(DomainError::PortFailure(format!(
            "RAG worker embedding must have dimension {RAG_EMBEDDING_DIM}, got {}",
            raw_vec.len()
        )));
    }

    let mut out = Vec::with_capacity(RAG_EMBEDDING_DIM);
    for item in raw_vec {
        let val_f64 = item.as_f64().ok_or_else(|| {
            DomainError::PortFailure("RAG worker embedding contains non-numeric entry".to_owned())
        })?;
        if !val_f64.is_finite() {
            return Err(DomainError::PortFailure(
                "RAG worker embedding contains non-finite value".to_owned(),
            ));
        }
        let val_f32 = val_f64 as f32;
        if !val_f32.is_finite() {
            return Err(DomainError::PortFailure(
                "RAG worker embedding overflows f32".to_owned(),
            ));
        }
        out.push(val_f32);
    }

    Ok(out)
}

fn parse_rerank_scores(resp: &Value, expected_len: usize) -> Result<Vec<f32>, DomainError> {
    let raw_scores = resp
        .get("scores")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            DomainError::PortFailure("RAG worker rerank response missing `scores` array".to_owned())
        })?;

    if raw_scores.len() != expected_len {
        return Err(DomainError::PortFailure(format!(
            "RAG worker rerank score count mismatch: expected {expected_len}, got {}",
            raw_scores.len()
        )));
    }

    let mut out = Vec::with_capacity(expected_len);
    for item in raw_scores {
        let val_f64 = item.as_f64().ok_or_else(|| {
            DomainError::PortFailure(
                "RAG worker rerank score contains non-numeric entry".to_owned(),
            )
        })?;
        if !val_f64.is_finite() || !(0.0..=1.0).contains(&val_f64) {
            return Err(DomainError::PortFailure(format!(
                "RAG worker rerank score out of [0.0, 1.0]: {val_f64}"
            )));
        }
        let val_f32 = val_f64 as f32;
        if !val_f32.is_finite() || !(0.0..=1.0).contains(&val_f32) {
            return Err(DomainError::PortFailure(
                "RAG worker rerank score invalid after f32 conversion".to_owned(),
            ));
        }
        out.push(val_f32);
    }

    Ok(out)
}

impl EmbeddingProvider for RagWorkerUdsClient {
    fn embed_768(&self, text: &str) -> Result<Vec<f32>, DomainError> {
        if text.trim().is_empty() {
            return Err(DomainError::PolicyViolation(
                "embedding input text must not be empty or whitespace-only".to_owned(),
            ));
        }

        let mut req = self.base_request("embed");
        req.insert("text".to_owned(), Value::String(text.to_owned()));
        let resp = self.send_request(&Value::Object(req))?;
        parse_embedding_vector(&resp)
    }
}

impl RerankProvider for RagWorkerUdsClient {
    fn score(&self, query: &str, candidates: &[String]) -> Result<Vec<f32>, DomainError> {
        if candidates.is_empty() {
            return Ok(Vec::new());
        }
        if query.trim().is_empty() {
            return Err(DomainError::PolicyViolation(
                "rerank query must not be empty or whitespace-only".to_owned(),
            ));
        }
        if candidates.len() > MAX_RERANK_CANDIDATES {
            return Err(DomainError::PolicyViolation(format!(
                "rerank candidate count {} exceeds maximum of {MAX_RERANK_CANDIDATES}",
                candidates.len()
            )));
        }

        let mut req = self.base_request("rerank");
        req.insert("query".to_owned(), Value::String(query.to_owned()));
        req.insert(
            "candidates".to_owned(),
            Value::Array(candidates.iter().cloned().map(Value::String).collect()),
        );
        let resp = self.send_request(&Value::Object(req))?;
        parse_rerank_scores(&resp, candidates.len())
    }
}
