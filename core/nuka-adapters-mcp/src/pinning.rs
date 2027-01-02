//! Triple pinning, anti-TOCTOU binary verification, and canonical capabilities hashing.

use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use nuka_domain::DomainError;
use nuka_domain::jcs::{parse_json_no_float, sha256_jcs_no_float_hex};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Errors returned by Class A MCP pinning, protocol, transport, and ICS parsing.
#[derive(Debug, thiserror::Error)]
pub enum McpError {
    #[error(
        "MCP pin verification failed ({reason}): expected={expected_sha256}, observed={observed_sha256}"
    )]
    PinFail {
        reason: String,
        expected_sha256: String,
        observed_sha256: String,
    },

    #[error("Class B streamable_http_broker transport is deferred to F2")]
    ClassBDeferred,

    #[error("invalid MCP tool identifier: {0}")]
    InvalidToolName(String),

    #[error("MCP policy violation: {0}")]
    PolicyViolation(String),

    #[error("MCP protocol error: {0}")]
    Protocol(String),

    #[error("MCP operation timed out")]
    Timeout,

    #[error("MCP stdout exceeded configured maximum byte limit")]
    StdoutLimitExceeded,

    #[error("invalid ICS payload: {0}")]
    InvalidIcs(String),

    #[error("domain error: {0}")]
    Domain(#[from] DomainError),

    #[error("I/O error: {0}")]
    Io(String),
}

/// Triple SHA-256 pin required for every Class A MCP server (ADR-010).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpTriplePin {
    pub artifact_sha256: String,
    pub server_capabilities_sha256: String,
    pub manifest_sha256: String,
}

impl McpTriplePin {
    /// Validates that all three pin digests are 64 lowercase ASCII hexadecimal chars.
    pub fn validate(&self) -> Result<(), McpError> {
        validate_sha256_hex(&self.artifact_sha256, "artifact_sha256")?;
        validate_sha256_hex(
            &self.server_capabilities_sha256,
            "server_capabilities_sha256",
        )?;
        validate_sha256_hex(&self.manifest_sha256, "manifest_sha256")?;
        Ok(())
    }
}

/// Canonical descriptor of an MCP tool advertised via `tools/list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpToolDescriptor {
    pub name: String,
    pub description: String,
    pub input_schema_json: String,
}

/// Checks that `value` is exactly 64 lowercase ASCII hex characters.
pub(crate) fn validate_sha256_hex(value: &str, field: &'static str) -> Result<(), McpError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(McpError::PinFail {
            reason: format!("invalid {field}: expected 64 lowercase hex chars"),
            expected_sha256: value.to_owned(),
            observed_sha256: String::new(),
        });
    }
    Ok(())
}

/// Constant-time comparison of two SHA-256 hex strings.
pub(crate) fn constant_time_hex_eq(expected: &str, observed: &str) -> bool {
    if expected.len() != observed.len() {
        return false;
    }
    expected.as_bytes().ct_eq(observed.as_bytes()).into()
}

/// Anti-TOCTOU handle holding an open read-only file descriptor whose contents were
/// SHA-256 verified directly from that descriptor without following symlinks on Unix.
#[derive(Debug)]
pub struct VerifiedBinaryHandle {
    file: File,
    path: PathBuf,
    sha256_hex: String,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

impl VerifiedBinaryHandle {
    /// Opens `path` read-only, enforces absolute path with zero `..` or NUL bytes,
    /// rejects symlinks and non-regular files, streams SHA-256 from the open handle,
    /// and compares in constant time against `expected_sha256`.
    pub fn open_and_verify(path: &Path, expected_sha256: &str) -> Result<Self, McpError> {
        validate_sha256_hex(expected_sha256, "artifact_sha256")?;

        if path.as_os_str().is_empty() {
            return Err(McpError::PolicyViolation(
                "MCP binary path must not be empty".to_owned(),
            ));
        }
        if path.as_os_str().as_encoded_bytes().contains(&0) {
            return Err(McpError::PolicyViolation(
                "MCP binary path must not contain NUL bytes".to_owned(),
            ));
        }
        if !path.is_absolute() {
            return Err(McpError::PolicyViolation(
                "MCP binary path must be absolute".to_owned(),
            ));
        }
        if path.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err(McpError::PolicyViolation(
                "MCP binary path must not contain parent directory traversal".to_owned(),
            ));
        }

        let mut opts = OpenOptions::new();
        opts.read(true);

        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }

        let symlink_meta = std::fs::symlink_metadata(path)
            .map_err(|e| McpError::Io(format!("stat MCP binary failed: {e}")))?;
        if symlink_meta.file_type().is_symlink() {
            return Err(McpError::PolicyViolation(
                "MCP binary path must not be a symlink".to_owned(),
            ));
        }

        let mut file = opts
            .open(path)
            .map_err(|e| McpError::Io(format!("open MCP binary failed: {e}")))?;

        let meta = file
            .metadata()
            .map_err(|e| McpError::Io(format!("fstat MCP binary failed: {e}")))?;
        if !meta.file_type().is_file() {
            return Err(McpError::PolicyViolation(
                "MCP binary path must be a regular file".to_owned(),
            ));
        }

        #[cfg(unix)]
        let (dev, ino) = {
            use std::os::unix::fs::MetadataExt;
            if symlink_meta.dev() != meta.dev() || symlink_meta.ino() != meta.ino() {
                return Err(McpError::PolicyViolation(
                    "MCP binary changed between lstat and open".to_owned(),
                ));
            }
            (meta.dev(), meta.ino())
        };

        let mut hasher = Sha256::new();
        let mut buf = [0u8; 8192];
        loop {
            let n = file
                .read(&mut buf)
                .map_err(|e| McpError::Io(format!("read MCP binary failed: {e}")))?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }

        let observed = hex::encode(hasher.finalize());
        if !constant_time_hex_eq(expected_sha256, &observed) {
            return Err(McpError::PinFail {
                reason: "artifact_sha256 mismatch".to_owned(),
                expected_sha256: expected_sha256.to_owned(),
                observed_sha256: observed,
            });
        }

        Ok(Self {
            file,
            path: path.to_path_buf(),
            sha256_hex: observed,
            #[cfg(unix)]
            dev,
            #[cfg(unix)]
            ino,
        })
    }

    /// Defense-in-depth check ensuring the verified path still points to the exact same
    /// non-symlink regular file (device + inode on Unix) immediately before process spawn.
    pub fn verify_path_unchanged(&self) -> Result<(), McpError> {
        let meta = std::fs::symlink_metadata(&self.path)
            .map_err(|e| McpError::Io(format!("re-stat MCP binary failed: {e}")))?;
        if meta.file_type().is_symlink() {
            return Err(McpError::PolicyViolation(
                "MCP binary path was replaced with a symlink".to_owned(),
            ));
        }
        if !meta.file_type().is_file() {
            return Err(McpError::PolicyViolation(
                "MCP binary path is no longer a regular file".to_owned(),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.dev() != self.dev || meta.ino() != self.ino {
                return Err(McpError::PolicyViolation(
                    "MCP binary device/inode changed before spawn".to_owned(),
                ));
            }
        }
        Ok(())
    }

    /// Returns the verified lowercase SHA-256 hex digest.
    pub fn sha256_hex(&self) -> &str {
        &self.sha256_hex
    }

    /// Returns the verified absolute path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns a reference to the open read-only verified file descriptor.
    pub fn file(&self) -> &File {
        &self.file
    }
}

/// Computes deterministic, order-independent, zero-float RFC 8785 JCS SHA-256 over tool descriptors.
pub fn canonical_capabilities_sha256(tools: &[McpToolDescriptor]) -> Result<String, McpError> {
    let mut sorted: Vec<&McpToolDescriptor> = tools.iter().collect();
    sorted.sort_by(|a, b| a.name.cmp(&b.name));

    let mut seen = BTreeSet::new();
    let mut entries = Vec::with_capacity(sorted.len());

    for tool in sorted {
        if !seen.insert(tool.name.as_str()) {
            return Err(McpError::Protocol(format!(
                "duplicate MCP tool descriptor name: {}",
                crate::protocol::sanitize_error_fragment(&tool.name)
            )));
        }
        let schema_value = parse_json_no_float(&tool.input_schema_json)?;
        let mut obj = Map::new();
        obj.insert(
            "description".to_owned(),
            Value::String(tool.description.clone()),
        );
        obj.insert("input_schema".to_owned(), schema_value);
        obj.insert("name".to_owned(), Value::String(tool.name.clone()));
        entries.push(Value::Object(obj));
    }

    let array = Value::Array(entries);
    Ok(sha256_jcs_no_float_hex(&array)?)
}

/// Verifier enforcing triple SHA-256 pinning and rug-pull detection on `tools/list_changed`.
#[derive(Debug, Clone)]
pub struct McpPinVerifier {
    pin: McpTriplePin,
}

impl McpPinVerifier {
    pub fn new(pin: McpTriplePin) -> Self {
        Self { pin }
    }

    pub fn pin(&self) -> &McpTriplePin {
        &self.pin
    }

    /// Verifies raw manifest bytes against `manifest_sha256` in constant time.
    pub fn verify_manifest_bytes(&self, bytes: &[u8]) -> Result<(), McpError> {
        validate_sha256_hex(&self.pin.manifest_sha256, "manifest_sha256")?;
        let observed = hex::encode(Sha256::digest(bytes));
        if !constant_time_hex_eq(&self.pin.manifest_sha256, &observed) {
            return Err(McpError::PinFail {
                reason: "manifest_sha256 mismatch".to_owned(),
                expected_sha256: self.pin.manifest_sha256.clone(),
                observed_sha256: observed,
            });
        }
        Ok(())
    }

    /// Verifies advertised tool descriptors against `server_capabilities_sha256` in constant time.
    pub fn verify_capabilities(&self, tools: &[McpToolDescriptor]) -> Result<(), McpError> {
        validate_sha256_hex(
            &self.pin.server_capabilities_sha256,
            "server_capabilities_sha256",
        )?;
        let observed = canonical_capabilities_sha256(tools)?;
        if !constant_time_hex_eq(&self.pin.server_capabilities_sha256, &observed) {
            return Err(McpError::PinFail {
                reason: "server_capabilities_sha256 mismatch".to_owned(),
                expected_sha256: self.pin.server_capabilities_sha256.clone(),
                observed_sha256: observed,
            });
        }
        Ok(())
    }

    /// Re-verifies capabilities on `notifications/tools/list_changed` to catch rug-pulls.
    pub fn handle_tools_list_changed(
        &self,
        refreshed_tools: &[McpToolDescriptor],
    ) -> Result<(), McpError> {
        validate_sha256_hex(
            &self.pin.server_capabilities_sha256,
            "server_capabilities_sha256",
        )?;
        let observed = canonical_capabilities_sha256(refreshed_tools)?;
        if !constant_time_hex_eq(&self.pin.server_capabilities_sha256, &observed) {
            return Err(McpError::PinFail {
                reason: "rug-pull detected on notifications/tools/list_changed".to_owned(),
                expected_sha256: self.pin.server_capabilities_sha256.clone(),
                observed_sha256: observed,
            });
        }
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(1);

    #[test]
    fn verified_binary_handle_detects_inode_swap_and_symlink() {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("nuka_pin_sec02_{}_{seq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create dir");
        let bin = dir.join("server.sh");
        let content = b"#!/bin/sh\nexit 0\n";
        std::fs::write(&bin, content).expect("write bin");
        let sha = hex::encode(Sha256::digest(content));

        let handle = VerifiedBinaryHandle::open_and_verify(&bin, &sha).expect("open verified");
        handle
            .verify_path_unchanged()
            .expect("unchanged inode must pass");

        // Replace file atomically -> new inode must fail verify_path_unchanged
        let alt = dir.join("server_alt.sh");
        std::fs::write(&alt, content).expect("write alt");
        std::fs::rename(&alt, &bin).expect("rename over bin");
        assert!(handle.verify_path_unchanged().is_err());

        // Symlink must be rejected by both open_and_verify and verify_path_unchanged
        let link = dir.join("server_link.sh");
        std::os::unix::fs::symlink(&bin, &link).expect("create symlink");
        assert!(VerifiedBinaryHandle::open_and_verify(&link, &sha).is_err());
        let _ = std::fs::remove_file(&bin);
        std::os::unix::fs::symlink(&link, &bin).expect("replace with symlink");
        assert!(handle.verify_path_unchanged().is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
