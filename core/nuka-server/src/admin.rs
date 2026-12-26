//! Unified `nuka-server admin` execution engine (all 9 subcommands).
//! Zero raw SQL, zero direct wall-clock calls, zero `unwrap()`/`expect()`.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use nuka_adapters_sqlcipher::admin_ops::{
    import_crl_bundle, init_vault_tenant, kill_switch_freeze, restore_dr_vault, revoke_device_bip39,
};
use nuka_adapters_sqlcipher::audit::verify_audit_chain;
use nuka_adapters_sqlcipher::pool::{
    DEFAULT_HIGH_PRIORITY_CAPACITY, DEFAULT_LOW_PRIORITY_CAPACITY, DualStorageConfig,
    DualStoragePool,
};
use nuka_adapters_sqlcipher::pragmas::format_rfc3339_utc;
use nuka_adapters_sqlcipher::reencrypt::{
    OsDiskSpaceProvider, ReencryptFaultInjection, ReencryptRequest, run_reencrypt_all,
};
use nuka_infra_common::crypto::x509_crl::CrlBundle;
use nuka_ports::Clock;
use ring::rand::{SecureRandom, SystemRandom};
use serde::Deserialize;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::cli::{AdminCommand, BackupAction, ExportTarget, ReencryptMode};
use crate::error::ServerError;
use crate::seed::{load_seed_512, verify_strict_0600};
use crate::{active_packs, compiled_sku};

const MPL2_RUST_ALLOWLIST: &[&str] = &[
    "symphonia =0.6.1",
    "symphonia-bundle-flac =0.6.1",
    "symphonia-bundle-mp3 =0.6.1",
    "symphonia-codec-aac =0.6.1",
    "symphonia-codec-pcm =0.6.1",
    "symphonia-codec-vorbis =0.6.1",
    "symphonia-core =0.6.1",
    "symphonia-format-isomp4 =0.6.1",
    "symphonia-format-mkv =0.6.1",
    "symphonia-format-ogg =0.6.1",
    "symphonia-format-riff =0.6.1",
    "symphonia-metadata =0.6.1",
    "symphonia-common =0.6.1",
];

const MPL2_PYTHON_ALLOWLIST: &[&str] = &["certifi", "tqdm", "pathspec"];

const EXCLUDED_BYO: &[&str] = &["SearXNG (AGPL-3.0)", "Valkey (BSD-3-Clause)"];

/// Captured output from an external command execution (e.g., `restic`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub status_code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Injectable external command runner for deterministic testing without spawning subprocesses.
pub trait CommandRunner: Send + Sync {
    fn run(&self, program: &str, args: &[String]) -> Result<CommandOutput, ServerError>;
}

/// Production command runner executing OS processes directly without a shell.
pub struct OsCommandRunner;

impl CommandRunner for OsCommandRunner {
    fn run(&self, program: &str, args: &[String]) -> Result<CommandOutput, ServerError> {
        let output = Command::new(program).args(args).output()?;
        Ok(CommandOutput {
            status_code: output.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }
}

#[derive(Debug, Deserialize)]
struct CrlBundleFile {
    revoked_serials_hex: Vec<String>,
    issued_at_unix_secs: i64,
    max_age_days: u32,
    signature_hex: String,
}

fn storage_config(data_dir: &Path, tenant_id: &str) -> DualStorageConfig {
    DualStorageConfig {
        vault_path: data_dir.join("nuka_vault.db"),
        header_path: data_dir.join("vault_header.json"),
        ephemeral_path: data_dir.join("nuka_ephemeral.db"),
        tenant_id: tenant_id.to_owned(),
        high_priority_capacity: DEFAULT_HIGH_PRIORITY_CAPACITY,
        low_priority_capacity: DEFAULT_LOW_PRIORITY_CAPACITY,
    }
}

fn write_json_atomic_0600(path: &Path, value: &Value) -> Result<(), ServerError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut rand_bytes = [0u8; 16];
    SystemRandom::new().fill(&mut rand_bytes).map_err(|_| {
        ServerError::Internal("CSPRNG failure generating temporary filename".to_owned())
    })?;
    let suffix = hex::encode(rand_bytes);
    let tmp = PathBuf::from(format!("{}.tmp.{suffix}", path.display()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp)?;
    let write_res = (|| -> Result<(), ServerError> {
        let mut bytes = serde_json::to_vec_pretty(value)?;
        bytes.push(b'\n');
        file.write_all(&bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err.into());
    }
    Ok(())
}

fn validate_restic_arg(value: &str, label: &str) -> Result<(), ServerError> {
    if value.is_empty() {
        return Err(ServerError::InvalidInput(format!(
            "{label} must not be empty"
        )));
    }
    if value.contains('\0') {
        return Err(ServerError::InvalidInput(format!(
            "{label} must not contain NUL bytes"
        )));
    }
    if value.starts_with('-') {
        return Err(ServerError::InvalidInput(format!(
            "{label} must not start with '-'"
        )));
    }
    Ok(())
}

fn copy_nukb_blobs(src_dir: &Path, dst_dir: &Path) -> Result<usize, ServerError> {
    if !src_dir.exists() {
        return Ok(0);
    }
    fs::create_dir_all(dst_dir)?;
    let mut copied = 0usize;
    for entry in fs::read_dir(src_dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        if path.extension().and_then(|e| e.to_str()) == Some("nukb")
            && let Some(name) = path.file_name()
        {
            let target = dst_dir.join(name);
            let tmp = PathBuf::from(format!("{}.tmp", target.display()));
            let _ = fs::remove_file(&tmp);

            let mut src_opts = OpenOptions::new();
            src_opts.read(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                src_opts.custom_flags(libc::O_NOFOLLOW);
            }
            let mut src_file = src_opts.open(&path)?;

            let mut dst_opts = OpenOptions::new();
            dst_opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                dst_opts.mode(0o600);
            }
            let mut dst_file = dst_opts.open(&tmp)?;
            let copy_res = (|| -> Result<(), ServerError> {
                std::io::copy(&mut src_file, &mut dst_file)?;
                dst_file.sync_all()?;
                Ok(())
            })();
            drop(dst_file);
            if let Err(err) = copy_res {
                let _ = fs::remove_file(&tmp);
                return Err(err);
            }
            fs::rename(&tmp, &target)?;
            copied += 1;
        }
    }
    Ok(copied)
}

fn decode_hex_fixed<const N: usize>(hex_str: &str, label: &str) -> Result<[u8; N], ServerError> {
    let bytes = hex::decode(hex_str.trim())
        .map_err(|_| ServerError::InvalidInput(format!("invalid hex for {label}")))?;
    bytes
        .try_into()
        .map_err(|_| ServerError::InvalidInput(format!("expected {N} bytes for {label}")))
}

fn remove_orphan_sockets(sockets_dir: &Path) -> Result<usize, ServerError> {
    if !sockets_dir.exists() {
        return Ok(0);
    }
    let mut removed = 0usize;
    for entry in fs::read_dir(sockets_dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_dir() || meta.file_type().is_symlink() {
            continue;
        }
        if path.extension().and_then(|e| e.to_str()) == Some("sock") {
            fs::remove_file(&path)?;
            removed += 1;
        }
    }
    Ok(removed)
}

pub(crate) fn open_existing_pool(
    data_dir: &Path,
    tenant_id: &str,
    seed: &Zeroizing<[u8; 64]>,
    clock: Arc<dyn Clock>,
) -> Result<DualStoragePool, ServerError> {
    let cfg = storage_config(data_dir, tenant_id);
    if !cfg.vault_path.exists() || !cfg.header_path.exists() {
        return Err(ServerError::NotFound(
            "vault database or vault_header.json not found in data_dir".to_owned(),
        ));
    }
    Ok(DualStoragePool::open_or_init(cfg, seed, clock)?)
}

/// Executes any of the 9 `nuka-server admin` subcommands returning structured JSON output.
pub fn execute_admin(
    cmd: AdminCommand,
    clock: Arc<dyn Clock>,
    stdin: &mut dyn Read,
    runner: &dyn CommandRunner,
) -> Result<Value, ServerError> {
    match cmd {
        AdminCommand::InitVault {
            data_dir,
            tenant_id,
            owner_user_id,
            owner_username,
            owner_name,
            tenant_name,
            seed_file,
        } => {
            fs::create_dir_all(&data_dir)?;
            let seed = load_seed_512(seed_file.as_deref(), stdin)?;
            let cfg = storage_config(&data_dir, &tenant_id);
            let pool = DualStoragePool::open_or_init(cfg, &seed, clock.clone())?;
            let report = init_vault_tenant(
                &pool,
                &seed,
                &tenant_id,
                &owner_user_id,
                &owner_username,
                &owner_name,
                &tenant_name,
                clock.as_ref(),
            )?;
            Ok(serde_json::to_value(report)?)
        }

        AdminCommand::RevokeDevice {
            bip39_recovery,
            data_dir,
            tenant_id,
            device_id,
            seed_file,
        } => {
            if !bip39_recovery {
                return Err(ServerError::Forbidden(
                    "revoke-device requires explicit --bip39-recovery authorization flag"
                        .to_owned(),
                ));
            }
            let seed = load_seed_512(seed_file.as_deref(), stdin)?;
            let pool = open_existing_pool(&data_dir, &tenant_id, &seed, clock.clone())?;
            let report = revoke_device_bip39(&pool, &seed, &tenant_id, &device_id, clock.as_ref())?;
            Ok(serde_json::to_value(report)?)
        }

        AdminCommand::ImportCrl {
            bundle,
            data_dir,
            tenant_id,
            crl_pubkey_hex,
            seed_file,
        } => {
            let signer_pk: [u8; 32] = decode_hex_fixed(&crl_pubkey_hex, "crl_pubkey_hex")?;
            let raw = fs::read(&bundle)?;
            let parsed: CrlBundleFile = serde_json::from_slice(&raw)?;
            let signature: [u8; 64] = decode_hex_fixed(&parsed.signature_hex, "signature_hex")?;
            let crl_bundle = CrlBundle {
                revoked_serials_hex: parsed.revoked_serials_hex,
                issued_at_unix_secs: parsed.issued_at_unix_secs,
                max_age_days: parsed.max_age_days,
                signature,
            };
            let seed = load_seed_512(seed_file.as_deref(), stdin)?;
            let pool = open_existing_pool(&data_dir, &tenant_id, &seed, clock.clone())?;
            let report = import_crl_bundle(
                &pool,
                &seed,
                &tenant_id,
                &crl_bundle,
                &signer_pk,
                clock.as_ref(),
            )?;
            Ok(serde_json::to_value(report)?)
        }

        AdminCommand::Backup { action } => match action {
            BackupAction::Now {
                data_dir,
                tenant_id,
                staging_dir,
                restic_repo,
                restic_password_file,
                seed_file,
            } => {
                // Validate restic arguments and password file permissions strictly BEFORE taking snapshot.
                if let Some(repo) = restic_repo.as_deref() {
                    let pw_path = restic_password_file.as_deref().ok_or_else(|| {
                        ServerError::InvalidInput(
                            "--restic-password-file is required when --restic-repo is specified"
                                .to_owned(),
                        )
                    })?;
                    let pw_str = pw_path.to_string_lossy();
                    let staging_str = staging_dir.to_string_lossy();
                    validate_restic_arg(repo, "--restic-repo")?;
                    validate_restic_arg(&pw_str, "--restic-password-file")?;
                    validate_restic_arg(&staging_str, "--staging-dir")?;
                    verify_strict_0600(pw_path)?;
                }

                fs::create_dir_all(&staging_dir)?;
                let seed = load_seed_512(seed_file.as_deref(), stdin)?;
                let pool = open_existing_pool(&data_dir, &tenant_id, &seed, clock.clone())?;
                let dest_db = staging_dir.join("nuka_vault.db");
                let dest_header = staging_dir.join("vault_header.json");
                let manifest = pool.online_backup_vault(&dest_db, &dest_header)?;
                let blobs_copied =
                    copy_nukb_blobs(&data_dir.join("blobs"), &staging_dir.join("blobs"))?;
                let completed_at = format_rfc3339_utc(clock.as_ref())?;

                let restic_snapshot = if let (Some(repo), Some(pw_path)) =
                    (restic_repo.as_deref(), restic_password_file.as_deref())
                {
                    let pw_str = pw_path.to_string_lossy();
                    let staging_str = staging_dir.to_string_lossy();
                    let args = vec![
                        format!("--repo={repo}"),
                        format!("--password-file={pw_str}"),
                        "backup".to_owned(),
                        "--exclude".to_owned(),
                        "nuka_ephemeral.db*".to_owned(),
                        "--exclude".to_owned(),
                        "nuka_ephemeral.db.key".to_owned(),
                        "--exclude".to_owned(),
                        "*.tmp".to_owned(),
                        "--json".to_owned(),
                        "--".to_owned(),
                        staging_str.into_owned(),
                    ];
                    let out = runner.run("restic", &args)?;
                    if out.status_code != 0 {
                        return Err(ServerError::CommandFailed(format!(
                            "restic backup exited with status {}",
                            out.status_code
                        )));
                    }
                    Some(
                        serde_json::from_str::<Value>(&out.stdout)
                            .unwrap_or_else(|_| json!({ "raw_ok": true })),
                    )
                } else {
                    None
                };

                let status_doc = json!({
                    "v": 1,
                    "tenant_id": tenant_id,
                    "completed_at": completed_at,
                    "vault_backup_exists": dest_db.exists(),
                    "header_backup_exists": dest_header.exists(),
                    "referenced_blob_count": manifest.referenced_blob_count,
                    "blobs_copied": blobs_copied,
                    "restic_invoked": restic_snapshot.is_some(),
                    "restic_result": restic_snapshot,
                });
                write_json_atomic_0600(&staging_dir.join("backup_status.json"), &status_doc)?;
                Ok(status_doc)
            }

            BackupAction::Status {
                data_dir,
                staging_dir,
            } => {
                let status_path = staging_dir.join("backup_status.json");
                let status_json = if status_path.exists() {
                    let bytes = fs::read(&status_path)?;
                    Some(serde_json::from_slice::<Value>(&bytes)?)
                } else {
                    None
                };
                Ok(json!({
                    "v": 1,
                    "data_dir_exists": data_dir.exists(),
                    "staging_dir_exists": staging_dir.exists(),
                    "vault_backup_exists": staging_dir.join("nuka_vault.db").exists(),
                    "header_backup_exists": staging_dir.join("vault_header.json").exists(),
                    "last_status": status_json,
                }))
            }
        },

        AdminCommand::RestoreDr {
            max_epoch,
            data_dir,
            tenant_id,
            min_nukt_records,
            seed_file,
        } => {
            let seed = load_seed_512(seed_file.as_deref(), stdin)?;
            let report = restore_dr_vault(
                &data_dir.join("nuka_vault.db"),
                &data_dir.join("vault_header.json"),
                &data_dir.join("nuka_ephemeral.db"),
                &data_dir.join("tombstones_ledger.enc"),
                &data_dir.join("tombstones_manifest.json"),
                &seed,
                &tenant_id,
                max_epoch,
                min_nukt_records,
                clock.as_ref(),
            )?;
            Ok(serde_json::to_value(report)?)
        }

        AdminCommand::Reencrypt {
            mode,
            data_dir,
            tenant_id,
            old_seed_file,
            new_seed_file,
            min_nukt_records,
        } => {
            let checkpoint_path = data_dir.join("reencrypt_checkpoint.json");
            match mode {
                ReencryptMode::Start => {
                    if checkpoint_path.exists() {
                        return Err(ServerError::Conflict(
                            "reencrypt checkpoint already exists; use `reencrypt resume`"
                                .to_owned(),
                        ));
                    }
                }
                ReencryptMode::Resume => {
                    if !checkpoint_path.exists() {
                        return Err(ServerError::NotFound(
                            "no reencrypt checkpoint found to resume".to_owned(),
                        ));
                    }
                }
            }
            let old_seed = load_seed_512(Some(&old_seed_file), stdin)?;
            let new_seed = load_seed_512(Some(&new_seed_file), stdin)?;
            let disk = OsDiskSpaceProvider;
            let report = run_reencrypt_all(&ReencryptRequest {
                vault_path: &data_dir.join("nuka_vault.db"),
                header_path: &data_dir.join("vault_header.json"),
                ephemeral_path: &data_dir.join("nuka_ephemeral.db"),
                blobs_dir: &data_dir.join("blobs"),
                nukt_ledger_path: &data_dir.join("tombstones_ledger.enc"),
                nukt_manifest_path: &data_dir.join("tombstones_manifest.json"),
                checkpoint_path: &checkpoint_path,
                tenant_id: &tenant_id,
                old_seed_512: &old_seed,
                new_seed_512: &new_seed,
                min_nukt_record_count: min_nukt_records,
                clock: clock.as_ref(),
                disk_space: &disk,
                fault: ReencryptFaultInjection::None,
            })?;
            Ok(json!({
                "v": 1,
                "tenant_id": tenant_id,
                "mode": match mode {
                    ReencryptMode::Start => "start",
                    ReencryptMode::Resume => "resume",
                },
                "new_key_version": report.new_key_version,
                "sqlcipher_key_epoch": report.new_header.sqlcipher_key_epoch,
                "auth_epoch": report.new_header.auth_epoch,
                "audit_key_epoch": report.new_header.audit_key_epoch,
                "blind_key_version": report.new_header.blind_key_version,
                "columns_reencrypted": report.columns_reencrypted,
                "blind_indexes_reindexed": report.blind_indexes_reindexed,
                "blobs_reencrypted": report.blobs_reencrypted,
                "ephemeral_recreated": report.ephemeral_recreated,
                "nukt_reencrypted": report.nukt_reencrypted,
                "seal_epoch_id": report.seal_epoch_id,
                "offline_dictionary_warning_emitted": report.offline_dictionary_warning_emitted,
                "runbook5_trigger_required": report.runbook5_trigger_required,
            }))
        }

        AdminCommand::AuditVerify {
            data_dir,
            tenant_id,
            seed_file,
        } => {
            let seed = load_seed_512(seed_file.as_deref(), stdin)?;
            let pool = open_existing_pool(&data_dir, &tenant_id, &seed, clock)?;
            let seed_for_verify = seed.clone();
            let report = pool.read_vault_interactive(|conn| {
                verify_audit_chain(conn, &tenant_id, &seed_for_verify)
            })?;
            Ok(serde_json::to_value(report)?)
        }

        AdminCommand::KillSwitch {
            data_dir,
            tenant_id,
            sockets_dir,
            seed_file,
        } => {
            let seed = load_seed_512(seed_file.as_deref(), stdin)?;
            let pool = open_existing_pool(&data_dir, &tenant_id, &seed, clock.clone())?;
            let report = kill_switch_freeze(&pool, &seed, &tenant_id, clock.as_ref())?;
            let sockets_removed = match sockets_dir.as_deref() {
                Some(dir) => remove_orphan_sockets(dir)?,
                None => 0,
            };
            let mut val = serde_json::to_value(report)?;
            if let Some(obj) = val.as_object_mut() {
                obj.insert("sockets_removed".to_owned(), json!(sockets_removed));
            }
            Ok(val)
        }

        AdminCommand::Export { target, output } => {
            let doc = match target {
                ExportTarget::Et64 => json!({
                    "v": 1,
                    "standard": "ET 64.4.d",
                    "product": "Nuka",
                    "version": env!("CARGO_PKG_VERSION"),
                    "sku": compiled_sku(),
                    "compiled_packs": active_packs(),
                    "languages": ["es", "en"],
                    "local_first": true,
                    "human_oversight": {
                        "levels": ["L0", "L1", "L2", "L3"],
                        "l3_requires_hardware_es256": true,
                        "l3_auto_retry": false,
                    },
                    "anti_ipi_barriers": 6,
                    "taint_isolation": {
                        "monotonic_is_tainted": true,
                        "cloud_byo_blocks_tainted": true,
                        "cloud_byo_requires_verified_lang_es_en": true,
                    },
                    "cryptography": {
                        "database": "SQLCipher AES-256-CBC (16 KiB pages)",
                        "columns": "AES-256-GCM",
                        "blobs": "STREAM NUKB AES-256-GCM",
                        "signatures": ["ES256 DER low-S", "Ed25519 (PASETO v4.public / Audit)"],
                    },
                    "eu_ai_act": {
                        "regulation": "Reg. (UE) 2026/1744",
                        "provider_role": "Provider (F4.0 B2B base)",
                        "workplace_emotion_inference": false,
                        "annex_iii_4a_4b_excluded": true,
                        "cv_screening_or_worker_scoring": false,
                        "diarization_default_enabled": false,
                    },
                    "rgpd_art_22_automated_decisions": false,
                    "cloud_byo": {
                        "default_enabled": false,
                        "eu_zdr_only": true,
                    },
                    "summary": {
                        "es": "Nuka opera localmente con supervision humana obligatoria L3 mediante firma hardware ES256, sin inferencia emocional ni decisiones automatizadas Art. 22 RGPD.",
                        "en": "Nuka operates locally with mandatory L3 human oversight via hardware ES256 signatures, zero emotion inference, and zero GDPR Art. 22 automated decisions.",
                    },
                }),
                ExportTarget::SbomInfo => json!({
                    "v": 1,
                    "product": "Nuka",
                    "version": env!("CARGO_PKG_VERSION"),
                    "sku": compiled_sku(),
                    "compiled_packs": active_packs(),
                    "copyright": "Copyright 2026 Carles Peiro (@CarlesPV)",
                    "license": "PolyForm-Noncommercial-1.0.0",
                    "brand_assets_license": "All Rights Reserved",
                    "mpl2_rust_allowlist": MPL2_RUST_ALLOWLIST,
                    "mpl2_python_allowlist": MPL2_PYTHON_ALLOWLIST,
                    "excluded_byo": EXCLUDED_BYO,
                    "excluded_dev_only": [
                        "evals/ (Promptfoo, Garak, PyRIT, DeepEval, CC0 datasets)",
                        "tools/",
                    ],
                    "mpl2_source_offer": "See NOTICE section 1 for full MPL-2.0 section 3.2 upstream source links and release source bundle.",
                }),
                ExportTarget::Openapi => crate::openapi::build_openapi_v1(),
            };
            if let Some(path) = output {
                write_json_atomic_0600(&path, &doc)?;
            }
            Ok(doc)
        }
    }
}
