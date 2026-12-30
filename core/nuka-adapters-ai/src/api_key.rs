//! Fail-closed `0600` API key file loader with `Zeroizing<String>` and redacted `Debug`.
//!
//! Secrets are never read from environment variables or command-line arguments.

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::path::Path;

use zeroize::Zeroizing;

use crate::error::AiAdapterError;

/// Maximum accepted size (in bytes) for an API key file.
pub const MAX_API_KEY_FILE_BYTES: u64 = 4096;

/// Wrapper holding a local router API key in zeroized memory with redacted `Debug`.
pub struct ApiKeySecret(Zeroizing<String>);

impl ApiKeySecret {
    /// Returns the trimmed secret value for HTTP `Authorization: Bearer` headers.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// Consumes the secret wrapper and returns the underlying zeroized string buffer.
    pub fn into_zeroizing(self) -> Zeroizing<String> {
        self.0
    }
}

impl fmt::Debug for ApiKeySecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApiKeySecret([REDACTED])")
    }
}

fn open_no_follow(path: &Path) -> Result<File, AiAdapterError> {
    let mut opts = OpenOptions::new();
    opts.read(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }

    opts.open(path).map_err(|err| AiAdapterError::ApiKey {
        path: path.to_path_buf(),
        reason: format!("failed to open key file safely: {err}"),
    })
}

/// Loads an API key strictly from a regular file with exact `0600` mode on Unix (`fstat`),
/// enforcing `O_NOFOLLOW`, `<= 4096` bytes, and non-empty valid UTF-8.
pub fn load_api_key_file(path: &Path) -> Result<ApiKeySecret, AiAdapterError> {
    let file = open_no_follow(path)?;
    let meta = file.metadata().map_err(|err| AiAdapterError::ApiKey {
        path: path.to_path_buf(),
        reason: format!("failed to stat key file descriptor: {err}"),
    })?;

    if !meta.file_type().is_file() {
        return Err(AiAdapterError::ApiKey {
            path: path.to_path_buf(),
            reason: "key file must be a regular file".to_owned(),
        });
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o7777;
        if mode != 0o600 {
            return Err(AiAdapterError::ApiKey {
                path: path.to_path_buf(),
                reason: format!("key file permissions must be exact 0600, found {mode:04o}"),
            });
        }
    }

    if meta.len() > MAX_API_KEY_FILE_BYTES {
        return Err(AiAdapterError::ApiKey {
            path: path.to_path_buf(),
            reason: format!("key file exceeds maximum size of {MAX_API_KEY_FILE_BYTES} bytes"),
        });
    }

    let mut raw = Zeroizing::new(Vec::with_capacity(
        usize::try_from(meta.len()).unwrap_or(128).min(4096),
    ));
    file.take(MAX_API_KEY_FILE_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|err| AiAdapterError::ApiKey {
            path: path.to_path_buf(),
            reason: format!("failed to read key file: {err}"),
        })?;

    if raw.len() as u64 > MAX_API_KEY_FILE_BYTES {
        return Err(AiAdapterError::ApiKey {
            path: path.to_path_buf(),
            reason: format!("key file grew past maximum size of {MAX_API_KEY_FILE_BYTES} bytes"),
        });
    }

    let text = Zeroizing::new(String::from_utf8(std::mem::take(&mut *raw)).map_err(|_| {
        AiAdapterError::ApiKey {
            path: path.to_path_buf(),
            reason: "key file must contain valid UTF-8".to_owned(),
        }
    })?);

    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(AiAdapterError::ApiKey {
            path: path.to_path_buf(),
            reason: "key file must not be empty or whitespace-only".to_owned(),
        });
    }
    if trimmed.chars().any(|ch| ch.is_control()) {
        return Err(AiAdapterError::ApiKey {
            path: path.to_path_buf(),
            reason: "key file must not contain control characters".to_owned(),
        });
    }

    Ok(ApiKeySecret(Zeroizing::new(trimmed.to_owned())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_key(label: &str, bytes: &[u8], mode: u32) -> (std::path::PathBuf, std::path::PathBuf) {
        let id = SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "nuka_ai_key_unit_{}_{}_{}",
            std::process::id(),
            id,
            label
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("test.key");
        fs::write(&path, bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        }
        let _ = mode;
        (dir, path)
    }

    #[test]
    fn rejects_invalid_utf8_and_control_bytes() {
        let (dir1, p1) = temp_key("bad_utf8", &[0xff, 0xfe], 0o600);
        assert!(load_api_key_file(&p1).is_err());
        let _ = fs::remove_dir_all(&dir1);

        let (dir2, p2) = temp_key("ctrl", b"abc\x00def", 0o600);
        assert!(load_api_key_file(&p2).is_err());
        let _ = fs::remove_dir_all(&dir2);

        let (dir3, p3) = temp_key("dir", b"unused", 0o600);
        assert!(load_api_key_file(&dir3).is_err());
        let _ = fs::remove_dir_all(&dir3);
        let _ = p3;
    }

    #[test]
    fn debug_format_is_redacted() {
        let (dir, path) = temp_key("redact", b"synthetic-unit-secret-value\n", 0o600);
        let secret = load_api_key_file(&path).unwrap();
        assert_eq!(format!("{secret:?}"), "ApiKeySecret([REDACTED])");
        let _ = fs::remove_dir_all(&dir);
    }
}
