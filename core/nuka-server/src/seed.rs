//! Strict `0600` file verification and zeroized BIP-39 seed loader.
//! Supports JSON (`{"mnemonic","passphrase"}`) and 1-2 line plaintext formats
//! from a `0600` file or stdin. Never logs or leaks secret material in errors.

use std::fs;
use std::io::Read;
use std::path::Path;

use nuka_infra_common::crypto::kdf::derive_seed_512;
use serde::Deserialize;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::ServerError;

const MAX_SEED_INPUT_BYTES: usize = 4096;

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct SeedJson {
    mnemonic: String,
    #[serde(default)]
    passphrase: String,
}

/// Atomically opens `path` without following symlinks on Unix (`O_NOFOLLOW`) and verifies
/// via `fstat` on the opened file descriptor that it is a regular file with exact `0600` mode.
pub fn open_strict_0600(path: &Path) -> Result<fs::File, ServerError> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path).map_err(|e| {
        #[cfg(unix)]
        if e.raw_os_error() == Some(libc::ELOOP) {
            return ServerError::PermissionDenied("secret file must not be a symlink".to_owned());
        }
        ServerError::Io(std::io::Error::new(
            e.kind(),
            format!("cannot open secret file: {e}"),
        ))
    })?;
    let meta = file.metadata().map_err(|e| {
        ServerError::Io(std::io::Error::new(
            e.kind(),
            format!("cannot stat secret file: {e}"),
        ))
    })?;
    if !meta.file_type().is_file() {
        return Err(ServerError::PermissionDenied(
            "secret file must be a regular file".to_owned(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode != 0o600 {
            return Err(ServerError::PermissionDenied(format!(
                "secret file permissions must be 0600 (found {mode:04o})"
            )));
        }
    }
    Ok(file)
}

/// Verifies that `path` is a regular file (not a symlink/directory) with exact `0600` mode on Unix.
pub fn verify_strict_0600(path: &Path) -> Result<(), ServerError> {
    open_strict_0600(path).map(|_| ())
}

/// Loads and derives a zeroized 512-bit BIP-39 seed from a strict `0600` file or `stdin_reader`.
pub fn load_seed_512(
    seed_file: Option<&Path>,
    stdin_reader: &mut dyn Read,
) -> Result<Zeroizing<[u8; 64]>, ServerError> {
    let mut raw_bytes = Zeroizing::new(Vec::new());
    match seed_file {
        Some(path) => {
            let file = open_strict_0600(path)?;
            file.take((MAX_SEED_INPUT_BYTES + 1) as u64)
                .read_to_end(&mut raw_bytes)?;
        }
        None => {
            stdin_reader
                .take((MAX_SEED_INPUT_BYTES + 1) as u64)
                .read_to_end(&mut raw_bytes)?;
        }
    }

    if raw_bytes.len() > MAX_SEED_INPUT_BYTES {
        return Err(ServerError::InvalidInput(
            "seed input exceeds maximum allowed size".to_owned(),
        ));
    }

    let raw_str = Zeroizing::new(
        std::str::from_utf8(&raw_bytes)
            .map_err(|_| ServerError::InvalidInput("seed input must be valid UTF-8".to_owned()))?
            .to_owned(),
    );
    let trimmed = raw_str.trim();
    if trimmed.is_empty() {
        return Err(ServerError::InvalidInput(
            "seed input must not be empty".to_owned(),
        ));
    }

    let (mnemonic, passphrase) = if trimmed.starts_with('{') {
        let parsed: SeedJson = serde_json::from_str(trimmed).map_err(|_| {
            ServerError::InvalidInput("invalid JSON seed payload format".to_owned())
        })?;
        (
            Zeroizing::new(parsed.mnemonic.trim().to_owned()),
            Zeroizing::new(parsed.passphrase.clone()),
        )
    } else {
        let mut lines = trimmed.lines();
        let m = lines.next().unwrap_or_default().trim();
        let p = lines.next().unwrap_or_default();
        if lines.next().is_some() {
            return Err(ServerError::InvalidInput(
                "plaintext seed input accepts at most 2 lines (mnemonic, optional passphrase)"
                    .to_owned(),
            ));
        }
        (Zeroizing::new(m.to_owned()), Zeroizing::new(p.to_owned()))
    };

    if mnemonic.is_empty() {
        return Err(ServerError::InvalidInput(
            "BIP-39 mnemonic must not be empty".to_owned(),
        ));
    }

    let seed = derive_seed_512(mnemonic.as_str(), passphrase.as_str())
        .map_err(|_| ServerError::InvalidInput("invalid BIP-39 mnemonic input".to_owned()))?;
    Ok(Zeroizing::new(seed))
}
