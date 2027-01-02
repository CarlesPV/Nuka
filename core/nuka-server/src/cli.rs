//! Clap CLI definitions for `nuka-server` and unified `nuka-server admin`.

use std::net::SocketAddr;
use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};

#[derive(Debug, Parser)]
#[command(name = "nuka-server", version, about = "Nuka v5.4.0 hexagonal server")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Unified administrative CLI (no separate nuka-admin crate exists).
    Admin {
        #[command(subcommand)]
        action: AdminCommand,
    },
    /// Run the loopback-only HTTP API v1 server (default 127.0.0.1:8445).
    Serve {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        tenant_id: String,
        #[arg(long, default_value = "127.0.0.1:8445")]
        bind: SocketAddr,
        #[arg(long)]
        seed_file: Option<PathBuf>,
        /// Optional loopback llama-server router URL (e.g. http://127.0.0.1:8080).
        #[arg(long)]
        llama_url: Option<String>,
        /// Optional resident LLM model identifier (default: qwen3.5-4b).
        #[arg(long, default_value = "qwen3.5-4b")]
        llama_model: String,
        /// Optional strict 0600 API key file for llama-server.
        #[arg(long)]
        llama_api_key_file: Option<PathBuf>,
        /// Optional path to `models.lock.json` for fail-closed Jinja template SHA-256 startup verification.
        #[arg(long)]
        models_lock: Option<PathBuf>,
        /// Artifact ID in `models.lock.json` for the audited Jinja chat template.
        #[arg(long, default_value = "jinja-qwen35-audited")]
        jinja_artifact_id: String,
        /// Dev-only strict 0600 token file for `eval-harness` routes (compiled OFF in release).
        #[cfg(feature = "eval-harness")]
        #[arg(long)]
        eval_token_file: Option<PathBuf>,
        /// Dev-only strict 0600 canary file for `eval-harness` LLM07 prompt-leak tests (compiled OFF in release).
        #[cfg(feature = "eval-harness")]
        #[arg(long)]
        canary_file: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
pub enum AdminCommand {
    /// Initialize dual SQLCipher databases and vault_header.json.
    InitVault {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        tenant_id: String,
        #[arg(long, default_value = "usr_owner")]
        owner_user_id: String,
        #[arg(long, default_value = "owner@local.invalid")]
        owner_username: String,
        #[arg(long, default_value = "Owner")]
        owner_name: String,
        #[arg(long, default_value = "Nuka Vault")]
        tenant_name: String,
        #[arg(long)]
        seed_file: Option<PathBuf>,
    },
    /// Emergency device revocation (including sole OWNER).
    RevokeDevice {
        #[arg(long)]
        bip39_recovery: bool,
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        tenant_id: String,
        #[arg(long)]
        device_id: String,
        #[arg(long)]
        seed_file: Option<PathBuf>,
    },
    /// Sneakernet import of TUF-signed android_crl_bundle.json.
    ImportCrl {
        /// Path to the signed CRL bundle JSON file.
        bundle: PathBuf,
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        tenant_id: String,
        #[arg(long)]
        crl_pubkey_hex: String,
        #[arg(long)]
        seed_file: Option<PathBuf>,
    },
    /// Trigger or inspect atomic restic backup snapshot.
    Backup {
        #[command(subcommand)]
        action: BackupAction,
    },
    /// Deterministic HKDF epoch probe and disaster recovery restore.
    RestoreDr {
        #[arg(long, default_value_t = 128, value_parser = clap::value_parser!(u16).range(128..=4096))]
        max_epoch: u16,
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        tenant_id: String,
        #[arg(long, default_value_t = 0)]
        min_nukt_records: u64,
        #[arg(long)]
        seed_file: Option<PathBuf>,
    },
    /// Resumable REENCRYPT_ALL workflow (Runbook 2).
    Reencrypt {
        #[arg(value_enum)]
        mode: ReencryptMode,
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        tenant_id: String,
        #[arg(long)]
        old_seed_file: PathBuf,
        #[arg(long)]
        new_seed_file: PathBuf,
        #[arg(long, default_value_t = 0)]
        min_nukt_records: u64,
    },
    /// Verify security_audit_logs HMAC chain and audit_epoch_seals.
    AuditVerify {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        tenant_id: String,
        #[arg(long)]
        seed_file: Option<PathBuf>,
    },
    /// Emergency halt (< 100 ms): freeze queues and terminate workers.
    KillSwitch {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        tenant_id: String,
        #[arg(long)]
        sockets_dir: Option<PathBuf>,
        #[arg(long)]
        seed_file: Option<PathBuf>,
    },
    /// Export ET 64.4.d transparency sheet, SKU SBOM metadata, or frozen OpenAPI 3.1 spec.
    Export {
        #[arg(value_enum)]
        target: ExportTarget,
        #[arg(long)]
        output: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
pub enum BackupAction {
    /// Capture an atomic online backup snapshot and optionally invoke restic.
    Now {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        tenant_id: String,
        #[arg(long)]
        staging_dir: PathBuf,
        #[arg(long)]
        restic_repo: Option<String>,
        #[arg(long)]
        restic_password_file: Option<PathBuf>,
        #[arg(long)]
        seed_file: Option<PathBuf>,
    },
    /// Inspect latest staging backup status and snapshot files.
    Status {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        staging_dir: PathBuf,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ReencryptMode {
    Start,
    Resume,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ExportTarget {
    Et64,
    SbomInfo,
    Openapi,
}
