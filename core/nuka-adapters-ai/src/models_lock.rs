//! `models.lock.json` verifier with streaming SHA-256, constant-time compare,
//! banned extension rejection, magic-header checks, and prompt hygiene validation.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use serde::Deserialize;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::error::AiAdapterError;

const ZERO_DIGEST: [u8; 32] = [0u8; 32];
const HDF5_MAGIC: &[u8; 8] = b"\x89HDF\r\n\x1a\n";
const GGML_MAGICS: &[&[u8; 4]] = &[b"lmgg", b"ggml", b"ggjt", b"ggmf", b"ggla", b"GGUF"];
const CHUNK_SIZE: usize = 64 * 1024;
const MAX_MAGIC_INSPECT_BYTES: usize = 64 * 1024;
const MAX_TEXT_ARTIFACT_BYTES: u64 = 64 * 1024;

const BANNED_EXTENSIONS: &[&str] = &[
    "pkl",
    "pt",
    "ckpt",
    "joblib",
    "h5",
    "hdf5",
    "keras",
    "dill",
    "cloudpickle",
    "mar",
];

#[derive(Debug, Deserialize)]
struct LockManifest {
    #[allow(dead_code)]
    schema_version: Option<String>,
    artifacts: Vec<LockArtifact>,
}

/// Single entry declared in `models.lock.json`.
#[derive(Debug, Clone, Deserialize)]
pub struct LockArtifact {
    pub id: String,
    pub path: String,
    pub sha256: String,
    pub format: Option<String>,
    pub status: Option<String>,
    pub license: Option<String>,
}

/// Fail-closed artifact verifier backed by a parsed `models.lock.json`.
#[derive(Debug, Clone)]
pub struct ModelsLockVerifier {
    artifacts: BTreeMap<String, LockArtifact>,
}

impl ModelsLockVerifier {
    /// Parses a `models.lock.json` manifest from disk.
    ///
    /// Individual entries with `pending_download` status or banned extensions are
    /// loaded and rejected fail-closed when verified.
    pub fn from_file(lock_path: &Path) -> Result<Self, AiAdapterError> {
        let raw = fs::read(lock_path).map_err(|err| AiAdapterError::Io {
            path: lock_path.to_path_buf(),
            reason: err.to_string(),
        })?;
        let manifest: LockManifest =
            serde_json::from_slice(&raw).map_err(|err| AiAdapterError::LockManifest {
                path: lock_path.to_path_buf(),
                reason: format!("invalid JSON schema: {err}"),
            })?;

        if manifest.artifacts.is_empty() {
            return Err(AiAdapterError::LockManifest {
                path: lock_path.to_path_buf(),
                reason: "artifacts array must not be empty".to_owned(),
            });
        }

        let mut artifacts = BTreeMap::new();
        for entry in manifest.artifacts {
            let id = entry.id.trim().to_owned();
            if id.is_empty() {
                return Err(AiAdapterError::LockManifest {
                    path: lock_path.to_path_buf(),
                    reason: "artifact entry contains empty id".to_owned(),
                });
            }
            if artifacts.contains_key(&id) {
                return Err(AiAdapterError::LockManifest {
                    path: lock_path.to_path_buf(),
                    reason: format!("duplicate artifact id `{id}`"),
                });
            }
            artifacts.insert(id, entry);
        }

        Ok(Self { artifacts })
    }

    /// Returns the lock entry metadata for `artifact_id` if present.
    pub fn get(&self, artifact_id: &str) -> Option<&LockArtifact> {
        self.artifacts.get(artifact_id)
    }

    /// Verifies digest, extension, status, symlink safety, and magic header for `artifact_id`
    /// under `repo_root` in a single open (no TOCTOU re-open).
    pub fn verify_artifact(
        &self,
        artifact_id: &str,
        repo_root: &Path,
    ) -> Result<PathBuf, AiAdapterError> {
        let (path, _) = self.verify_and_read_artifact(artifact_id, repo_root, false)?;
        Ok(path)
    }

    /// Verifies and loads a UTF-8 versioned prompt template (`format == "prompt"`)
    /// in a single open with zero TOCTOU re-open.
    pub fn load_verified_prompt(
        &self,
        artifact_id: &str,
        repo_root: &Path,
    ) -> Result<String, AiAdapterError> {
        let (_, text) = self.verify_and_read_artifact(artifact_id, repo_root, true)?;
        text.ok_or_else(|| AiAdapterError::ArtifactVerification {
            artifact_id: artifact_id.to_owned(),
            reason: "prompt content missing after verification".to_owned(),
        })
    }

    fn verify_and_read_artifact(
        &self,
        artifact_id: &str,
        repo_root: &Path,
        require_prompt: bool,
    ) -> Result<(PathBuf, Option<String>), AiAdapterError> {
        let entry = self.artifacts.get(artifact_id).ok_or_else(|| {
            AiAdapterError::ArtifactVerification {
                artifact_id: artifact_id.to_owned(),
                reason: "artifact id not found in models.lock.json".to_owned(),
            }
        })?;

        let status = entry
            .status
            .as_deref()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if status == "pending_download" {
            return Err(AiAdapterError::ArtifactVerification {
                artifact_id: artifact_id.to_owned(),
                reason: "artifact is still pending_download".to_owned(),
            });
        }

        let rel_path = validate_relative_path(artifact_id, &entry.path)?;
        let ext = rel_path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .unwrap_or_default();
        let fmt = entry
            .format
            .as_deref()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();

        if require_prompt && fmt != "prompt" {
            return Err(AiAdapterError::ArtifactVerification {
                artifact_id: artifact_id.to_owned(),
                reason: format!("expected format `prompt`, found `{fmt}`"),
            });
        }

        if BANNED_EXTENSIONS.contains(&ext.as_str()) || BANNED_EXTENSIONS.contains(&fmt.as_str()) {
            return Err(AiAdapterError::ArtifactVerification {
                artifact_id: artifact_id.to_owned(),
                reason: format!("banned unsafe artifact extension/format `{}`", entry.path),
            });
        }

        let expected = parse_sha256_hex(artifact_id, &entry.sha256)?;
        if bool::from(expected.ct_eq(&ZERO_DIGEST)) {
            return Err(AiAdapterError::ArtifactVerification {
                artifact_id: artifact_id.to_owned(),
                reason: "all-zero placeholder SHA-256 rejected fail-closed".to_owned(),
            });
        }

        let (mut file, full_path, file_len) =
            open_verified_no_symlink(artifact_id, repo_root, &rel_path)?;

        let is_text = require_prompt || fmt == "prompt" || fmt == "jinja" || ext == "jinja";
        if is_text {
            if file_len > MAX_TEXT_ARTIFACT_BYTES {
                return Err(AiAdapterError::ArtifactVerification {
                    artifact_id: artifact_id.to_owned(),
                    reason: format!(
                        "text artifact exceeds maximum size of {MAX_TEXT_ARTIFACT_BYTES} bytes"
                    ),
                });
            }
            let mut bytes = Vec::with_capacity(usize::try_from(file_len).unwrap_or(1024));
            file.take(MAX_TEXT_ARTIFACT_BYTES + 1)
                .read_to_end(&mut bytes)
                .map_err(|err| AiAdapterError::ArtifactVerification {
                    artifact_id: artifact_id.to_owned(),
                    reason: format!("failed reading `{}`: {err}", rel_path.display()),
                })?;
            if bytes.len() as u64 > MAX_TEXT_ARTIFACT_BYTES {
                return Err(AiAdapterError::ArtifactVerification {
                    artifact_id: artifact_id.to_owned(),
                    reason: format!(
                        "text artifact grew past maximum size of {MAX_TEXT_ARTIFACT_BYTES} bytes"
                    ),
                });
            }

            let digest = Sha256::digest(&bytes);
            let mut actual = [0u8; 32];
            actual.copy_from_slice(&digest);
            if !bool::from(actual.ct_eq(&expected)) {
                return Err(AiAdapterError::ArtifactVerification {
                    artifact_id: artifact_id.to_owned(),
                    reason: "SHA-256 digest mismatch".to_owned(),
                });
            }
            if bytes.starts_with(HDF5_MAGIC) {
                return Err(AiAdapterError::ArtifactVerification {
                    artifact_id: artifact_id.to_owned(),
                    reason: "HDF5 magic header is forbidden".to_owned(),
                });
            }
            let text =
                String::from_utf8(bytes).map_err(|err| AiAdapterError::ArtifactVerification {
                    artifact_id: artifact_id.to_owned(),
                    reason: format!("template/prompt must be valid UTF-8: {err}"),
                })?;
            if fmt == "prompt" {
                if text.trim().is_empty() {
                    return Err(AiAdapterError::ArtifactVerification {
                        artifact_id: artifact_id.to_owned(),
                        reason: "prompt template must not be empty".to_owned(),
                    });
                }
                check_text_hygiene(artifact_id, &text)?;
            }
            return Ok((full_path, Some(text)));
        }

        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; CHUNK_SIZE];
        let mut head = Vec::with_capacity(
            MAX_MAGIC_INSPECT_BYTES
                .min(usize::try_from(file_len).unwrap_or(MAX_MAGIC_INSPECT_BYTES)),
        );
        loop {
            let n = file
                .read(&mut buf)
                .map_err(|err| AiAdapterError::ArtifactVerification {
                    artifact_id: artifact_id.to_owned(),
                    reason: format!("failed reading `{}`: {err}", rel_path.display()),
                })?;
            if n == 0 {
                break;
            }
            if head.len() < MAX_MAGIC_INSPECT_BYTES {
                let remaining = MAX_MAGIC_INSPECT_BYTES - head.len();
                head.extend_from_slice(&buf[..n.min(remaining)]);
            }
            hasher.update(&buf[..n]);
        }

        let digest = hasher.finalize();
        let mut actual = [0u8; 32];
        actual.copy_from_slice(&digest);
        if !bool::from(actual.ct_eq(&expected)) {
            return Err(AiAdapterError::ArtifactVerification {
                artifact_id: artifact_id.to_owned(),
                reason: "SHA-256 digest mismatch".to_owned(),
            });
        }

        validate_magic_bytes(artifact_id, &fmt, &ext, &head)?;
        Ok((full_path, None))
    }
}

fn open_verified_no_symlink(
    artifact_id: &str,
    repo_root: &Path,
    rel_path: &Path,
) -> Result<(File, PathBuf, u64), AiAdapterError> {
    let canon_root =
        repo_root
            .canonicalize()
            .map_err(|err| AiAdapterError::ArtifactVerification {
                artifact_id: artifact_id.to_owned(),
                reason: format!("failed to canonicalize repo_root: {err}"),
            })?;

    // Reject symlinks on any parent directory or leaf component under `repo_root`.
    let mut cur = repo_root.to_path_buf();
    for comp in rel_path.components() {
        cur.push(comp);
        let sym_meta =
            fs::symlink_metadata(&cur).map_err(|err| AiAdapterError::ArtifactVerification {
                artifact_id: artifact_id.to_owned(),
                reason: format!("failed to inspect `{}`: {err}", rel_path.display()),
            })?;
        if sym_meta.file_type().is_symlink() {
            return Err(AiAdapterError::ArtifactVerification {
                artifact_id: artifact_id.to_owned(),
                reason: format!("symlink forbidden at `{}`", rel_path.display()),
            });
        }
    }

    let full_path = repo_root.join(rel_path);
    let canon_target =
        full_path
            .canonicalize()
            .map_err(|err| AiAdapterError::ArtifactVerification {
                artifact_id: artifact_id.to_owned(),
                reason: format!("failed to resolve `{}`: {err}", rel_path.display()),
            })?;
    if !canon_target.starts_with(&canon_root) {
        return Err(AiAdapterError::ArtifactVerification {
            artifact_id: artifact_id.to_owned(),
            reason: format!("artifact `{}` escapes repo_root", rel_path.display()),
        });
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }

    let file = opts
        .open(&full_path)
        .map_err(|err| AiAdapterError::ArtifactVerification {
            artifact_id: artifact_id.to_owned(),
            reason: format!("failed to open `{}` safely: {err}", rel_path.display()),
        })?;
    let meta = file
        .metadata()
        .map_err(|err| AiAdapterError::ArtifactVerification {
            artifact_id: artifact_id.to_owned(),
            reason: format!("failed to stat `{}`: {err}", rel_path.display()),
        })?;
    if !meta.file_type().is_file() {
        return Err(AiAdapterError::ArtifactVerification {
            artifact_id: artifact_id.to_owned(),
            reason: format!("artifact `{}` is not a regular file", rel_path.display()),
        });
    }
    if meta.len() == 0 {
        return Err(AiAdapterError::ArtifactVerification {
            artifact_id: artifact_id.to_owned(),
            reason: format!("artifact `{}` is empty", rel_path.display()),
        });
    }

    Ok((file, full_path, meta.len()))
}

fn validate_relative_path(artifact_id: &str, raw: &str) -> Result<PathBuf, AiAdapterError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AiAdapterError::ArtifactVerification {
            artifact_id: artifact_id.to_owned(),
            reason: "empty artifact path".to_owned(),
        });
    }
    let path = Path::new(trimmed);
    if path.is_absolute() {
        return Err(AiAdapterError::ArtifactVerification {
            artifact_id: artifact_id.to_owned(),
            reason: "absolute artifact paths are forbidden".to_owned(),
        });
    }
    for comp in path.components() {
        if matches!(
            comp,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        ) {
            return Err(AiAdapterError::ArtifactVerification {
                artifact_id: artifact_id.to_owned(),
                reason: "path traversal is forbidden in artifact path".to_owned(),
            });
        }
    }
    Ok(path.to_path_buf())
}

fn parse_sha256_hex(artifact_id: &str, raw: &str) -> Result<[u8; 32], AiAdapterError> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 {
        return Err(AiAdapterError::ArtifactVerification {
            artifact_id: artifact_id.to_owned(),
            reason: "sha256 digest must be exactly 64 hex characters".to_owned(),
        });
    }
    let decoded = hex::decode(trimmed).map_err(|_| AiAdapterError::ArtifactVerification {
        artifact_id: artifact_id.to_owned(),
        reason: "sha256 digest contains invalid hex characters".to_owned(),
    })?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&decoded);
    Ok(out)
}

fn looks_like_pickle(head: &[u8]) -> bool {
    if head.is_empty() {
        return false;
    }
    // Pickle protocols 2..=5 start with PROTO (0x80) followed by version byte 2..=5.
    if head.len() >= 2 && head[0] == 0x80 && (2..=5).contains(&head[1]) {
        return true;
    }
    // Pickle protocol 0/1 common construct prefixes combined with stop/global markers.
    let first = head[0];
    if matches!(
        first,
        b'(' | b'}'
            | b']'
            | b'c'
            | b'g'
            | b'I'
            | b'S'
            | b'V'
            | b'K'
            | b'N'
            | b'p'
            | b'a'
            | b's'
            | b't'
            | b'e'
    ) {
        let trimmed = head.trim_ascii_end();
        let has_stop =
            trimmed.ends_with(b".") || head.windows(2).any(|w| w == b".\n" || w == b".\r");
        let has_global_or_reduce = head.starts_with(b"c")
            || head
                .windows(2)
                .any(|w| w == b"\nc" || w == b"tR" || w == b"S'" || w == b"S\"");
        let has_proto_module = [
            b"__builtin__".as_slice(),
            b"builtins",
            b"copy_reg",
            b"posix\nsystem",
            b"os\nsystem",
            b"subprocess",
        ]
        .iter()
        .any(|marker| head.windows(marker.len()).any(|w| w == *marker));
        if (has_stop && has_global_or_reduce) || has_proto_module {
            return true;
        }
    }
    false
}

fn validate_magic_bytes(
    artifact_id: &str,
    fmt: &str,
    ext: &str,
    head: &[u8],
) -> Result<(), AiAdapterError> {
    if head.starts_with(HDF5_MAGIC) {
        return Err(AiAdapterError::ArtifactVerification {
            artifact_id: artifact_id.to_owned(),
            reason: "HDF5 magic header is forbidden".to_owned(),
        });
    }

    if fmt == "gguf" || ext == "gguf" {
        if !head.starts_with(b"GGUF") {
            return Err(AiAdapterError::ArtifactVerification {
                artifact_id: artifact_id.to_owned(),
                reason: "missing GGUF magic header".to_owned(),
            });
        }
    } else if fmt == "ggml-bin" {
        let ok = head.len() >= 4 && GGML_MAGICS.iter().any(|m| head[..4] == m[..]);
        if !ok {
            return Err(AiAdapterError::ArtifactVerification {
                artifact_id: artifact_id.to_owned(),
                reason: "unexpected GGML magic header".to_owned(),
            });
        }
    } else if (fmt == "onnx" || ext == "onnx" || fmt == "voices-bin" || ext == "bin")
        && looks_like_pickle(head)
    {
        return Err(AiAdapterError::ArtifactVerification {
            artifact_id: artifact_id.to_owned(),
            reason: "binary artifact appears to contain pickle opcodes".to_owned(),
        });
    }

    Ok(())
}

fn is_emoji(cp: u32) -> bool {
    matches!(
        cp,
        0x1F300..=0x1F5FF
            | 0x1F600..=0x1F64F
            | 0x1F680..=0x1F6FF
            | 0x1F700..=0x1F77F
            | 0x1F780..=0x1F7FF
            | 0x1F800..=0x1F8FF
            | 0x1F900..=0x1F9FF
            | 0x1FA00..=0x1FA6F
            | 0x1FA70..=0x1FAFF
            | 0x2600..=0x26FF
            | 0x2700..=0x27BF
    )
}

fn check_text_hygiene(artifact_id: &str, text: &str) -> Result<(), AiAdapterError> {
    for ch in text.chars() {
        let cp = ch as u32;
        if matches!(cp, 0x2014 | 0x2013 | 0x2713) || is_emoji(cp) {
            return Err(AiAdapterError::ArtifactVerification {
                artifact_id: artifact_id.to_owned(),
                reason: format!("forbidden hygiene character U+{cp:04X} found in prompt"),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(label: &str) -> PathBuf {
        let id = SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "nuka_models_lock_unit_{}_{}_{}",
            std::process::id(),
            id,
            label
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sha(bytes: &[u8]) -> String {
        hex::encode(Sha256::digest(bytes))
    }

    #[test]
    fn rejects_traversal_unknown_id_and_prompt_hygiene() {
        let dir = temp_dir("extra");
        fs::create_dir_all(dir.join("prompts")).unwrap();
        let bad_prompt = "Hello \u{2014} world\n";
        fs::write(dir.join("prompts/bad.txt"), bad_prompt).unwrap();
        let p0_pickle = b"cos\nsystem\n(S'id'\ntR.";
        fs::write(dir.join("prompts/p0.onnx"), p0_pickle).unwrap();
        let p0_pickle_nl = b"cos\nsystem\n(S'id'\ntR.\n";
        fs::write(dir.join("prompts/p0_nl.onnx"), p0_pickle_nl).unwrap();

        let lock = serde_json::json!({
            "schema_version": "5.4.0",
            "artifacts": [
                { "id": "trav", "path": "../escape.txt", "sha256": sha(b"x"), "format": "prompt", "status": "pinned" },
                { "id": "bad-hygiene", "path": "prompts/bad.txt", "sha256": sha(bad_prompt.as_bytes()), "format": "prompt", "status": "pinned" },
                { "id": "p0-onnx", "path": "prompts/p0.onnx", "sha256": sha(p0_pickle), "format": "onnx", "status": "pinned" },
                { "id": "p0-nl-onnx", "path": "prompts/p0_nl.onnx", "sha256": sha(p0_pickle_nl), "format": "onnx", "status": "pinned" }
            ]
        });
        let lp = dir.join("models.lock.json");
        fs::write(&lp, serde_json::to_vec(&lock).unwrap()).unwrap();
        let v = ModelsLockVerifier::from_file(&lp).unwrap();
        assert!(v.verify_artifact("missing", &dir).is_err());
        assert!(v.verify_artifact("trav", &dir).is_err());
        assert!(v.load_verified_prompt("bad-hygiene", &dir).is_err());
        assert!(v.verify_artifact("p0-onnx", &dir).is_err());
        assert!(v.verify_artifact("p0-nl-onnx", &dir).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_artifact_and_symlink_parent_dir() {
        use std::os::unix::fs::symlink;

        let dir = temp_dir("symlink");
        let outside = temp_dir("outside");
        fs::create_dir_all(dir.join("prompts")).unwrap();
        let real_bytes = b"Safe prompt content.\n";
        let real_path = outside.join("real.txt");
        fs::write(&real_path, real_bytes).unwrap();
        let link_file = dir.join("prompts/link.txt");
        symlink(&real_path, &link_file).unwrap();
        let link_dir = dir.join("linked_dir");
        symlink(&outside, &link_dir).unwrap();

        let digest = sha(real_bytes);
        let lock = serde_json::json!({
            "schema_version": "5.4.0",
            "artifacts": [
                { "id": "sym-file", "path": "prompts/link.txt", "sha256": digest, "format": "prompt", "status": "pinned" },
                { "id": "sym-dir", "path": "linked_dir/real.txt", "sha256": digest, "format": "prompt", "status": "pinned" }
            ]
        });
        let lp = dir.join("models.lock.json");
        fs::write(&lp, serde_json::to_vec(&lock).unwrap()).unwrap();
        let v = ModelsLockVerifier::from_file(&lp).unwrap();
        assert!(v.verify_artifact("sym-file", &dir).is_err());
        assert!(v.verify_artifact("sym-dir", &dir).is_err());

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn accepts_valid_gguf_and_ggml_magic_and_jinja() {
        let dir = temp_dir("magic_ok");
        fs::create_dir_all(dir.join("models")).unwrap();
        let gguf = b"GGUF\x03\x00\x00\x00payload";
        let ggml = b"ggjt\x01\x00\x00\x00payload";
        let jinja = b"{% for m in messages %}{{ m.content }}{% endfor %}";
        fs::write(dir.join("models/m.gguf"), gguf).unwrap();
        fs::write(dir.join("models/s.bin"), ggml).unwrap();
        fs::write(dir.join("models/t.jinja"), jinja).unwrap();

        let lock = serde_json::json!({
            "schema_version": "5.4.0",
            "artifacts": [
                { "id": "m", "path": "models/m.gguf", "sha256": sha(gguf), "format": "gguf", "status": "pinned" },
                { "id": "s", "path": "models/s.bin", "sha256": sha(ggml), "format": "ggml-bin", "status": "pinned" },
                { "id": "t", "path": "models/t.jinja", "sha256": sha(jinja), "format": "jinja", "status": "pinned" }
            ]
        });
        let lp = dir.join("models.lock.json");
        fs::write(&lp, serde_json::to_vec(&lock).unwrap()).unwrap();
        let v = ModelsLockVerifier::from_file(&lp).unwrap();
        assert!(v.verify_artifact("m", &dir).is_ok());
        assert!(v.verify_artifact("s", &dir).is_ok());
        assert!(v.verify_artifact("t", &dir).is_ok());
        assert!(v.load_verified_prompt("t", &dir).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
